#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""TB710FU sleep/standby forensics from macOS pmset logs and power assertions.

Inspired by yzddmr6/onepluspad-2pro-macos tools/read-sleep-forensics.py
(record elapsed sleep, wake reason and wake source across suspend/resume),
retargeted to TB710FU's macOS runtime where the equivalent telemetry comes
from pmset and the TB710FU energy-mode sysctls instead of Linux SDAM2/PON.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})\s+(\S+)\s+(.*)$"
)
POWER_CHARGE_RE = re.compile(r"\bUsing (AC|Batt(?:ery)?) \(Charge:(\d+)%\)")
SLEEP_REASON_RE = re.compile(r"due to '([^']+)'")
WAKE_REASON_RE = re.compile(r"due to (.+?)(?:\s+Using\b|\s+\d+\s+secs\b|$)")
ASSERTION_COUNT_RE = re.compile(r"^\s{3}([A-Za-z][A-Za-z0-9]+)\s+(\d+)\s*$")
ASSERTION_HOLDER_RE = re.compile(
    r"^\s*pid\s+(\d+)\(([^)]+)\):\s+\[0x[0-9a-fA-F]+\]\s+"
    r"(\d{2}:\d{2}:\d{2})\s+(\S+)(?:\s+named:\s+\"(.*)\")?"
)
POWER_SOURCE_RE = re.compile(r"Now drawing from '([^']+)'")
BATTERY_PERCENT_RE = re.compile(r"(\d+)%")
MODE_NAMES = {0: "Automatic", 1: "Low Power", 2: "High Power"}
DARK_REASON_TOKENS = (
    "maintenance", "rtc", "sleepservice", "darkwake", "sleeptimer",
    "tcpkeepalive", "wakerequest", "nightwatch", "powernap",
)
USER_WAKE_TOKENS = ("power button", "pwrb", "lid", "user", "hid", "keyboard", "mouse", "touchpad")


def parse_timestamp(value):
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S %z")


def parse_power_charge(message):
    match = POWER_CHARGE_RE.search(message)
    if not match:
        return None, None
    source = "AC" if match.group(1) == "AC" else "Battery"
    return source, int(match.group(2))


def classify_wake_reason(reason, label="Wake"):
    lowered = (reason or "").lower()
    if label.lower() == "darkwake" or any(token in lowered for token in DARK_REASON_TOKENS):
        return "DarkWake / Maintenance"
    if "power button" in lowered or "pwrb" in lowered or "power key" in lowered:
        return "Power Button"
    if "lid" in lowered:
        return "Lid"
    if "usb" in lowered or "usbc" in lowered or "cc" in lowered.split():
        return "USB"
    if "network" in lowered or "wifi" in lowered or "enet" in lowered or "arp" in lowered:
        return "Network"
    if any(token in lowered for token in ("user", "hid", "keyboard", "mouse", "touchpad")):
        return "User Input"
    return "Other"


def is_dark_wake(label, reason):
    lowered = (reason or "").lower()
    if label.lower() == "darkwake":
        return True
    if any(token in lowered for token in DARK_REASON_TOKENS):
        return True
    return False


def _event_snapshot(event):
    return {
        "time": event["time"],
        "power": event["power"],
        "charge": event["charge"],
    }


def _finish_session(session, event=None):
    if event is not None:
        session["end"] = event["time"]
        session["end_power"] = event["power"]
        session["end_charge"] = event["charge"]
        session["wake_reason"] = event["reason"]
        session["wake_category"] = event["category"]
    if session["end"] is None:
        session["duration_s"] = None
        session["drain_pct"] = None
        session["drain_pct_per_hour"] = None
        return
    elapsed = (session["end"] - session["start"]).total_seconds()
    session["duration_s"] = max(0.0, elapsed)
    start_charge = session["start_charge"]
    end_charge = session["end_charge"]
    battery_only = session["start_power"] == "Battery" and session["end_power"] == "Battery"
    if battery_only and start_charge is not None and end_charge is not None:
        session["drain_pct"] = start_charge - end_charge
        if elapsed > 0:
            session["drain_pct_per_hour"] = session["drain_pct"] / (elapsed / 3600.0)
        else:
            session["drain_pct_per_hour"] = None
    else:
        session["drain_pct"] = None
        session["drain_pct_per_hour"] = None


def analyze_pmset_log(text):
    """Parse pmset -g log text into completed and open sleep sessions."""
    sessions = []
    current = None
    last_useractive_source = None
    for line in text.splitlines():
        match = TIMESTAMP_RE.match(line)
        if not match:
            continue
        stamp, label, message = match.groups()
        try:
            when = parse_timestamp(stamp)
        except ValueError:
            continue
        if label == "Assertions" and "Tb710fuHidDevice:" in message and (
            " TurnedOn UserIsActive " in message or " Created UserIsActive " in message
        ):
            source = message.split("Tb710fuHidDevice:", 1)[1].split('"', 1)[0].strip()
            last_useractive_source = (when, source)
            continue
        if label == "Sleep" and "Entering Sleep state" in message:
            reason_match = SLEEP_REASON_RE.search(message)
            reason = reason_match.group(1) if reason_match else "unknown"
            power, charge = parse_power_charge(message)
            if current is None:
                current = {
                    "start": when,
                    "enter_reason": reason,
                    "start_power": power,
                    "start_charge": charge,
                    "end": None,
                    "end_power": None,
                    "end_charge": None,
                    "wake_reason": None,
                    "wake_category": None,
                    "duration_s": None,
                    "drain_pct": None,
                    "drain_pct_per_hour": None,
                    "dark_wakes": [],
                    "reentries": [],
                }
            else:
                current["reentries"].append({
                    "time": when,
                    "reason": reason,
                    "power": power,
                    "charge": charge,
                })
                if power is not None:
                    current["end_power"] = power
                    current["end_charge"] = charge
            continue
        if label in ("Wake", "DarkWake") and "Wake from" in message:
            reason_match = WAKE_REASON_RE.search(message)
            reason = reason_match.group(1).strip() if reason_match else "unknown"
            power, charge = parse_power_charge(message)
            dark = is_dark_wake(label, reason)
            event = {
                "time": when,
                "label": label,
                "reason": reason,
                "category": classify_wake_reason(reason, label),
                "power": power,
                "charge": charge,
                "dark": dark,
                "transition": False,
            }
            if current is None:
                continue
            if (
                event["category"] == "User Input"
                and last_useractive_source is not None
                and abs((when - last_useractive_source[0]).total_seconds()) <= 2
            ):
                source = last_useractive_source[1]
                event["category"] = "Power Button" if source == "PowerButton" else source
            if dark:
                current["dark_wakes"].append(event)
                if power is not None:
                    current["end_power"] = power
                    current["end_charge"] = charge
            else:
                # A DarkWake immediately followed by "DarkWake to FullWake" is
                # part of a normal user wake transition, not a maintenance wake.
                if current["dark_wakes"]:
                    last_dark = current["dark_wakes"][-1]
                    if (
                        "DarkWake to FullWake" in message
                        and (when - last_dark["time"]).total_seconds() <= 5
                    ):
                        last_dark["transition"] = True
                _finish_session(current, event)
                sessions.append(current)
                current = None
    if current is not None:
        _finish_session(current)
        sessions.append(current)
    return sessions


def summarize_sessions(sessions, min_short_sleep_s=60):
    completed = [s for s in sessions if s["end"] is not None]
    open_sessions = [s for s in sessions if s["end"] is None]
    total_sleep = sum(s["duration_s"] or 0.0 for s in completed)
    wake_reasons = Counter(s["wake_category"] or "Other" for s in completed)
    raw_wake_reasons = Counter(s["wake_reason"] or "unknown" for s in completed)
    dark_wakes = sum(
        1 for s in sessions for wake in s["dark_wakes"] if not wake.get("transition")
    )
    short_sleeps = [
        s for s in completed
        if (s["duration_s"] or 0.0) < min_short_sleep_s
        and s["wake_category"] not in ("Power Button", "Lid")
    ]
    battery_sessions = [
        s for s in completed
        if s["start_power"] == "Battery" and s["end_power"] == "Battery"
        and s["drain_pct"] is not None
        and (s["duration_s"] or 0.0) >= min_short_sleep_s
    ]
    battery_hours = sum((s["duration_s"] or 0.0) for s in battery_sessions) / 3600.0
    battery_drain = sum(s["drain_pct"] for s in battery_sessions)
    battery_rate = (battery_drain / battery_hours) if battery_hours > 0 else None
    return {
        "sessions_completed": len(completed),
        "sessions_open": len(open_sessions),
        "total_sleep_s": total_sleep,
        "dark_wake_count": dark_wakes,
        "short_sleep_count": len(short_sleeps),
        "wake_categories": dict(wake_reasons.most_common()),
        "wake_reasons": dict(raw_wake_reasons.most_common(8)),
        "battery_sleep_sessions": len(battery_sessions),
        "battery_sleep_hours": battery_hours,
        "battery_drain_pct": battery_drain if battery_sessions else None,
        "battery_drain_pct_per_hour": battery_rate,
        "projected_8h_drain_pct": (battery_rate * 8.0) if battery_rate is not None else None,
    }


def parse_assertions(text):
    counts = {}
    holders = []
    idle_preventers = []
    for line in text.splitlines():
        count_match = ASSERTION_COUNT_RE.match(line)
        if count_match:
            counts[count_match.group(1)] = int(count_match.group(2))
            continue
        holder_match = ASSERTION_HOLDER_RE.match(line)
        if holder_match:
            pid, process, duration, kind, named = holder_match.groups()
            holders.append({
                "pid": int(pid),
                "process": process,
                "duration": duration,
                "type": kind,
                "name": named or "",
            })
            continue
        if line.strip().startswith("Idle sleep preventers:"):
            value = line.split(":", 1)[1].strip()
            if value and value.lower() != "none":
                idle_preventers = [part.strip() for part in value.split(",")]
    blocking_types = ("PreventSystemSleep", "PreventUserIdleSystemSleep")
    blockers = [h for h in holders if h["type"] in blocking_types]
    return {
        "counts": counts,
        "holders": holders,
        "sleep_blockers": blockers,
        "idle_sleep_preventers": idle_preventers,
    }


def collect_live_status(runner=subprocess.run):
    status = {
        "pmset_log": "",
        "pmset_assertions": "",
        "battery": None,
        "power_mode": None,
        "power_mode_name": None,
        "no_sleep": None,
        "power_mode_service": None,
    }

    def run(args):
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout.strip()
        except OSError as error:
            # Python 3.9 over SSH on TB710FU can raise EBADF when Popen creates
            # pipes. Retry with a file-backed capture and inherited descriptors.
            if error.errno != 9:
                return ""
        except subprocess.SubprocessError:
            return ""
        try:
            with tempfile.NamedTemporaryFile(delete=False) as capture:
                path = capture.name
            command = " ".join(shlex.quote(str(arg)) for arg in args)
            os.system(f"{command} > {shlex.quote(path)} 2>&1")
            return Path(path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
        finally:
            try:
                os.unlink(path)
            except (OSError, UnboundLocalError):
                pass

    status["pmset_log"] = run(["pmset", "-g", "log"])
    status["pmset_assertions"] = run(["pmset", "-g", "assertions"])
    batt = run(["pmset", "-g", "batt"])
    source_match = POWER_SOURCE_RE.search(batt)
    percent_match = BATTERY_PERCENT_RE.search(batt)
    if source_match or percent_match:
        status["battery"] = {
            "source": source_match.group(1) if source_match else None,
            "percent": int(percent_match.group(1)) if percent_match else None,
        }
    for key, oid in (("power_mode", "kern.tb710fu_power_mode"), ("no_sleep", "kern.tb710fu_no_sleep")):
        value = run(["sysctl", "-n", oid])
        if value:
            try:
                status[key] = int(value.splitlines()[0].strip())
            except ValueError:
                status[key] = value
    if status["power_mode"] in MODE_NAMES:
        status["power_mode_name"] = MODE_NAMES[status["power_mode"]]
    service = Path("/usr/local/bin/tb710fu-power-mode")
    if service.is_file():
        status["power_mode_service"] = run([str(service), "--status"])
    return status


def format_seconds(seconds):
    seconds = int(round(seconds or 0))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def format_session(session):
    start = session["start"].strftime("%Y-%m-%d %H:%M:%S")
    if session["end"] is None:
        end = "open"
        duration = "unknown"
    else:
        end = session["end"].strftime("%Y-%m-%d %H:%M:%S")
        duration = format_seconds(session["duration_s"])
    charge = ""
    if session["start_charge"] is not None or session["end_charge"] is not None:
        start_charge = f"{session['start_charge']}%" if session["start_charge"] is not None else "?"
        end_charge = f"{session['end_charge']}%" if session["end_charge"] is not None else "?"
        charge = f" charge {start_charge}->{end_charge}"
        if session["drain_pct"] is not None:
            charge += f" ({session['drain_pct']:+d}%)"
    reason = session["wake_category"] or "still-asleep/log-ended"
    raw_reason = f" [{session['wake_reason']}]" if session["wake_reason"] else ""
    dark_count = sum(1 for wake in session["dark_wakes"] if not wake.get("transition"))
    return (
        f"{start} -> {end}  {duration:>6}  {reason}{raw_reason}{charge}"
        f"  dark={dark_count} reentries={len(session['reentries'])}"
    )


def build_report(log_text, assertion_text="", status=None, limit=10):
    sessions = analyze_pmset_log(log_text)
    summary = summarize_sessions(sessions)
    report = {
        "summary": summary,
        "sessions": [
            {
                "start": s["start"].isoformat(),
                "end": s["end"].isoformat() if s["end"] else None,
                "duration_s": s["duration_s"],
                "enter_reason": s["enter_reason"],
                "start_power": s["start_power"],
                "start_charge": s["start_charge"],
                "end_power": s["end_power"],
                "end_charge": s["end_charge"],
                "wake_reason": s["wake_reason"],
                "wake_category": s["wake_category"],
                "drain_pct": s["drain_pct"],
                "drain_pct_per_hour": s["drain_pct_per_hour"],
                "dark_wakes": [
                    {
                        "time": w["time"].isoformat(),
                        "reason": w["reason"],
                        "category": w["category"],
                        "transition": w.get("transition", False),
                    }
                    for w in s["dark_wakes"]
                ],
                "reentries": [
                    {
                        "time": r["time"].isoformat(),
                        "reason": r["reason"],
                    }
                    for r in s["reentries"]
                ],
            }
            for s in sessions
        ],
        "assertions": parse_assertions(assertion_text) if assertion_text else None,
        "status": status,
        "display_limit": limit,
    }
    return report, sessions


def render_text(report, sessions, limit=10):
    lines = ["TB710FU sleep forensics"]
    status = report.get("status") or {}
    if status:
        power_mode = status.get("power_mode")
        mode_label = f"{power_mode} ({status.get('power_mode_name')})" if power_mode in MODE_NAMES else power_mode
        pieces = []
        if power_mode is not None:
            pieces.append(f"governor={mode_label}")
        if status.get("power_mode_service"):
            pieces.append(f"service={status['power_mode_service']}")
        if status.get("no_sleep") is not None:
            pieces.append(f"no_sleep={status['no_sleep']}")
        if pieces:
            lines.append("Power mode: " + " | ".join(pieces))
        battery = status.get("battery")
        if battery:
            if battery.get("percent") is not None:
                lines.append(f"Battery: {battery['percent']}% ({battery.get('source')})")
            elif battery.get("source"):
                lines.append(f"Power source: {battery['source']}")
    summary = report["summary"]
    lines.append(
        f"Sleep sessions: {summary['sessions_completed']} completed, "
        f"{summary['sessions_open']} open; total asleep {format_seconds(summary['total_sleep_s'])}"
    )
    lines.append(
        f"Dark wakes: {summary['dark_wake_count']}; short unexpected sleeps: {summary['short_sleep_count']}"
    )
    if summary["battery_sleep_sessions"]:
        projection = summary["projected_8h_drain_pct"]
        lines.append(
            f"Battery sleep: {summary['battery_sleep_sessions']} sessions / "
            f"{summary['battery_sleep_hours']:.2f} h, drain {summary['battery_drain_pct']}% "
            f"({summary['battery_drain_pct_per_hour']:.3f}%/h, ~{projection:.1f}% per 8 h)"
        )
    else:
        lines.append("Battery sleep: no battery-only sessions with charge readings")
    if summary["wake_categories"]:
        lines.append("Wake categories: " + ", ".join(
            f"{name}={count}" for name, count in summary["wake_categories"].items()
        ))
    if summary["wake_reasons"]:
        lines.append("Wake reasons: " + ", ".join(
            f"{name}={count}" for name, count in summary["wake_reasons"].items()
        ))
    recent = [s for s in sessions if s["end"] is not None][-max(1, limit):]
    if recent:
        lines.append("Recent completed sessions:")
        lines.extend("  " + format_session(session) for session in recent)
    open_sessions = [s for s in sessions if s["end"] is None]
    if open_sessions:
        lines.append("Open sessions:")
        lines.extend("  " + format_session(session) for session in open_sessions[-3:])
    assertions = report.get("assertions")
    if assertions:
        counts = assertions["counts"]
        blocking_counts = {key: counts.get(key, 0) for key in ("PreventSystemSleep", "PreventUserIdleSystemSleep")}
        if blocking_counts:
            lines.append("Current sleep-blocking assertions: " + ", ".join(
                f"{key}={value}" for key, value in blocking_counts.items()
            ))
        blockers = assertions["sleep_blockers"]
        if blockers:
            for holder in blockers[:8]:
                lines.append(
                    f"  pid {holder['pid']}({holder['process']}) {holder['type']} "
                    f"\"{holder['name']}\" held {holder['duration']}"
                )
        if assertions["idle_sleep_preventers"]:
            lines.append("Idle sleep preventers: " + ", ".join(assertions["idle_sleep_preventers"]))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="tb710fu-sleep-forensics",
        description="Summarize TB710FU sleep/wake sessions, wake reasons, battery drain and blockers.",
    )
    parser.add_argument("--log", type=Path, help="read pmset -g log output from a file instead of running pmset")
    parser.add_argument("--assertions", type=Path, help="read pmset -g assertions output from a file")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--limit", type=int, default=10, help="number of recent completed sessions to list")
    args = parser.parse_args(argv)
    if args.log:
        log_text = args.log.read_text(encoding="utf-8", errors="replace")
        assertion_text = args.assertions.read_text(encoding="utf-8", errors="replace") if args.assertions else ""
        status = None
    else:
        status = collect_live_status()
        log_text = status["pmset_log"]
        assertion_text = (
            args.assertions.read_text(encoding="utf-8", errors="replace")
            if args.assertions else status["pmset_assertions"]
        )
    report, sessions = build_report(log_text, assertion_text, status, max(1, args.limit))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report, sessions, max(1, args.limit)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
