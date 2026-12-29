#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""TB710FU standby forensics and discharge-curve measurement (host + device).

P0 of the standby-power program: make CX collapse measurable before changing any
driver. Collects four independent evidence streams:

  1. macOS `pmset -g log`: sleep intervals, wake reasons, dark wakes.
  2. `pmset -g batt` / `ioreg -r -c AppleSmartBattery -l` + optional timed
     sampling: 8-12 h discharge curve (%/h, estimated mW, charge gaps).
  3. Kernel console `TB710FU Standby:` / `resume entries=` lines: the external
     ArmCpu kext's sleep entries, asleep_ms, wake reason/INTID, spurious/masked
     interrupts and cpu_off_failures.
  4. Optional AOP/APPS RSC RPMh sleep-set counter dump decoded through a
     board-specific `--rpmh-map` JSON. SM8650 register offsets are NOT
     hardcoded: derive them from the device's stock DTS and `cmd-db`, then pin
     them in a map file. Without a map/dump the counters report "unavailable",
     never a guessed value.

Everything is pure-Python and host-testable with fixture files; on the tablet
the same CLI reads live commands. See docs/POWER_STANDBY_P0.md.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

PSET_TS = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})"
EVENT_RE = re.compile(rf"^{PSET_TS}\s+(Sleep|Wake|DarkWake|WakeRequests|SleepRequests)\s+(.*)$")
DUE_RE = re.compile(r"due to\s+'([^']+)'|due to\s+([^\[\]\n]+?)(?=\s*(?:\[|for\s+\d+\s+seconds|$))")
DURATION_RE = re.compile(r"for\s+(\d+)\s+seconds?")
STANDBY_RE = re.compile(r"TB710FU Standby:\s*(.*)$")
RESUME_RE = re.compile(r"resume\s+entries=(\d+)\s+reason=(\d+)\s+intid=(\d+).*?asleep_ms=(\d+).*?spurious=(\d+)\s+masked=(\d+)\s+cpu_off_failures=(\d+)")
KV_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*)=(-?\d+)")
BATT_PCT_RE = re.compile(r"(\d{1,3})\s*%")
BATT_STATE_RE = re.compile(r"\b(charging|discharging|fully charged)\b", re.IGNORECASE)
BATT_AC_RE = re.compile(r"Now drawing from 'AC Power'|\bAC attached\b", re.IGNORECASE)
BATT_BATTERY_RE = re.compile(r"Now drawing from 'Battery Power'", re.IGNORECASE)
IOREG_KEY_RE = re.compile(r'^\s*"([A-Za-z0-9_]+)"\s*=\s*(-?\d+)(?:\s|$)')

STANDBY_COUNTERS = ("ready", "fail", "entries", "phase", "reason", "intid", "ticks", "sp", "masked", "cf")


@dataclass
class SleepEvent:
    timestamp: str
    kind: str
    duration_s: int | None = None
    reason: str | None = None
    detail: str = ""


@dataclass
class StandbyRecord:
    source: str
    line: str
    entries: int | None = None
    asleep_ms: int | None = None
    reason: int | None = None
    intid: int | None = None
    spurious: int | None = None
    masked: int | None = None
    cpu_off_failures: int | None = None
    ready: int | None = None


@dataclass
class BatterySample:
    epoch: float
    percent: int | None = None
    state: str | None = None
    current_ma: int | None = None
    voltage_mv: int | None = None
    external_connected: bool | None = None
    capacity_mah: int | None = None
    cycle_count: int | None = None
    source: str = "live"


@dataclass
class CurveSummary:
    samples: int = 0
    discharging_samples: int = 0
    span_s: float = 0.0
    percent_drop: float = 0.0
    percent_per_hour: float | None = None
    projected_hours: float | None = None
    mean_battery_mw: float | None = None
    charge_gaps: int = 0
    verdict: str = "NO_DATA"


def parse_pmset_log(text: str) -> list[SleepEvent]:
    """Parse macOS `pmset -g log` sleep/wake/dark-wake lines."""
    events: list[SleepEvent] = []
    for line in text.splitlines():
        m = EVENT_RE.match(line.strip())
        if not m:
            continue
        ts, kind, rest = m.group(1), m.group(2), m.group(3).strip()
        due = DUE_RE.search(rest)
        reason = None
        if due:
            reason = (due.group(1) or due.group(2) or "").strip() or None
        dur = DURATION_RE.search(rest)
        events.append(SleepEvent(
            timestamp=ts,
            kind=kind,
            duration_s=int(dur.group(1)) if dur else None,
            reason=reason,
            detail=rest[:240],
        ))
    return events


def summarize_sleep_events(events: list[SleepEvent]) -> dict[str, Any]:
    """Derive sleep intervals and wake-reason histogram from pmset events."""
    intervals: list[dict[str, Any]] = []
    pending_sleep: SleepEvent | None = None
    dark_wakes: list[SleepEvent] = []
    wake_reasons: dict[str, int] = {}

    for ev in events:
        if ev.kind == "Sleep":
            pending_sleep = ev
        elif ev.kind in ("Wake", "DarkWake"):
            if ev.kind == "DarkWake":
                dark_wakes.append(ev)
            if ev.reason:
                wake_reasons[ev.reason] = wake_reasons.get(ev.reason, 0) + 1
            if pending_sleep is not None:
                try:
                    start = datetime.strptime(ev.timestamp, "%Y-%m-%d %H:%M:%S %z")
                    end = datetime.strptime(pending_sleep.timestamp, "%Y-%m-%d %H:%M:%S %z")
                    seconds = max(0, int((start - end).total_seconds()))
                    intervals.append({
                        "start": pending_sleep.timestamp,
                        "end": ev.timestamp,
                        "seconds": seconds,
                        "wake_kind": ev.kind,
                        "wake_reason": ev.reason,
                    })
                except ValueError:
                    pass
                pending_sleep = None
            elif ev.kind == "Wake" and ev.duration_s is not None:
                intervals.append({"start": None, "end": ev.timestamp,
                                  "seconds": ev.duration_s, "wake_kind": ev.kind,
                                  "wake_reason": ev.reason})

    total_s = sum(i["seconds"] for i in intervals)
    return {
        "events": len(events),
        "sleep_intervals": intervals,
        "sleep_count": sum(1 for i in intervals if i["wake_kind"] == "Wake"),
        "dark_wake_count": len(dark_wakes),
        "total_asleep_s": total_s,
        "wake_reasons": dict(sorted(wake_reasons.items(), key=lambda kv: -kv[1])),
        "unterminated_sleep": pending_sleep.timestamp if pending_sleep else None,
    }


def parse_standby_log(text: str, source: str = "system.log") -> list[StandbyRecord]:
    """Parse external ArmCpu kext telemetry printed by Tb710fuInputProbe."""
    records: list[StandbyRecord] = []
    for line in text.splitlines():
        if "TB710FU Standby:" in line:
            m = STANDBY_RE.search(line)
            if not m:
                continue
            kv = {k: int(v) for k, v in KV_RE.findall(m.group(1))}
            records.append(StandbyRecord(
                source=source, line=line.strip(),
                entries=kv.get("entries"), asleep_ms=None,
                reason=kv.get("reason"), intid=kv.get("intid"),
                spurious=kv.get("sp"), masked=kv.get("masked"),
                cpu_off_failures=kv.get("cf"), ready=kv.get("ready"),
            ))
            continue
        m = RESUME_RE.search(line)
        if m:
            entries, reason, intid, asleep_ms, sp, masked, cf = (int(x) for x in m.groups())
            records.append(StandbyRecord(
                source=source, line=line.strip(), entries=entries,
                asleep_ms=asleep_ms, reason=reason, intid=intid,
                spurious=sp, masked=masked, cpu_off_failures=cf,
            ))
    return records


def summarize_standby(records: list[StandbyRecord]) -> dict[str, Any]:
    resumes = [r for r in records if r.asleep_ms is not None]
    total_entries = max((r.entries for r in records if r.entries is not None), default=0)
    return {
        "records": len(records),
        "resumes": len(resumes),
        "max_entries": total_entries,
        "total_asleep_ms": sum(r.asleep_ms or 0 for r in resumes),
        "last_reason": resumes[-1].reason if resumes else None,
        "last_intid": resumes[-1].intid if resumes else None,
        "max_spurious": max((r.spurious or 0 for r in records), default=0),
        "max_masked": max((r.masked or 0 for r in records), default=0),
        "max_cpu_off_failures": max((r.cpu_off_failures or 0 for r in records), default=0),
    }


def parse_pmset_batt(text: str, epoch: float | None = None) -> BatterySample | None:
    """Parse `pmset -g batt`: percentage, charge/discharge state."""
    # "not charging" must not be mistaken for an active charging state.
    state_text = re.sub(r"\bnot\s+charging\b", "idle-ac", text, flags=re.IGNORECASE)
    pct_m = BATT_PCT_RE.search(text)
    state_m = BATT_STATE_RE.search(state_text)
    if not pct_m and not state_m:
        return None
    state = state_m.group(1).lower() if state_m else None
    if BATT_AC_RE.search(text):
        external = True
    elif BATT_BATTERY_RE.search(text):
        external = False
    else:
        external = (state != "discharging") if state else None
    return BatterySample(
        epoch=epoch if epoch is not None else time.time(),
        percent=int(pct_m.group(1)) if pct_m else None,
        state=state,
        external_connected=external,
        source="pmset",
    )


def parse_ioreg_battery(text: str, epoch: float | None = None) -> BatterySample | None:
    """Parse `ioreg -r -c AppleSmartBattery -l` integer properties."""
    kv: dict[str, int] = {}
    for line in text.splitlines():
        m = IOREG_KEY_RE.match(line)
        if m:
            kv[m.group(1)] = int(m.group(2))
    if not kv:
        return None
    # CurrentCapacity / AppleRawCurrentCapacity are in mAh, not percent.
    maxcap = kv.get("AppleRawMaxCapacity", kv.get("MaxCapacity", kv.get("DesignCapacity", 0)))
    cur = kv.get("CurrentCapacity", kv.get("AppleRawCurrentCapacity"))
    pct = min(100, round(100 * cur / maxcap)) if cur is not None and maxcap else None
    # IOPMPowerSource Amperage is negative on discharge on AppleSmartBattery.
    current_ma = kv.get("Amperage")
    if current_ma is not None and current_ma > 0 and kv.get("ExternalConnected") == 0:
        current_ma = -current_ma
    return BatterySample(
        epoch=epoch if epoch is not None else time.time(),
        percent=pct,
        state="charging" if kv.get("ExternalConnected") else "discharging",
        current_ma=current_ma,
        voltage_mv=kv.get("Voltage"),
        external_connected=bool(kv["ExternalConnected"]) if "ExternalConnected" in kv else None,
        capacity_mah=kv.get("AppleRawMaxCapacity", kv.get("DesignCapacity")),
        cycle_count=kv.get("CycleCount"),
        source="ioreg",
    )


def merge_samples(samples: list[BatterySample]) -> list[BatterySample]:
    """Coalesce samples taken within the same second, preferring ioreg fields."""
    merged: list[BatterySample] = []
    for s in sorted(samples, key=lambda x: x.epoch):
        if merged and abs(s.epoch - merged[-1].epoch) < 1.0:
            prev = merged[-1]
            fields = ("percent", "state", "current_ma", "voltage_mv",
                      "external_connected", "capacity_mah", "cycle_count")
            for f in fields:
                if getattr(s, f) is not None and getattr(prev, f) is None:
                    setattr(prev, f, getattr(s, f))
            if s.source == "ioreg":
                prev.source = "ioreg"
        else:
            merged.append(BatterySample(**asdict(s)))
    return merged


def summarize_curve(samples: list[BatterySample], min_span_s: float = 1800.0) -> CurveSummary:
    """Fit a discharge slope over a battery-only run (charge gaps excluded)."""
    samples = merge_samples(samples)
    s = CurveSummary(samples=len(samples))
    if len(samples) < 2:
        s.verdict = "INSUFFICIENT_SAMPLES"
        return s

    run: list[BatterySample] = []
    segments: list[list[BatterySample]] = []
    for sample in samples:
        if sample.percent is None:
            continue
        if sample.external_connected is True or sample.state == "charging":
            if len(run) >= 2:
                segments.append(run)
            run = []
            s.charge_gaps += 1
        else:
            run.append(sample)
    if len(run) >= 2:
        segments.append(run)
    if not segments:
        s.verdict = "NO_DISCHARGE_SEGMENT"
        return s

    best = max(segments, key=lambda seg: seg[-1].epoch - seg[0].epoch)
    s.discharging_samples = len(best)
    s.span_s = best[-1].epoch - best[0].epoch
    s.percent_drop = (best[0].percent or 0) - (best[-1].percent or 0)
    if s.span_s < min_span_s:
        s.verdict = "TOO_SHORT"
        return s

    xs = [(p.epoch - best[0].epoch) / 3600.0 for p in best]
    ys = [float(p.percent or 0) for p in best]
    if len(xs) >= 2 and max(xs) > 0:
        mean_x, mean_y = statistics.fmean(xs), statistics.fmean(ys)
        denom = sum((x - mean_x) ** 2 for x in xs)
        slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom if denom else 0.0
        s.percent_per_hour = round(-slope, 3)
        if s.percent_per_hour > 0.05:
            s.projected_hours = round((best[-1].percent or 0) / s.percent_per_hour, 2)
    mw = [-(p.current_ma or 0) * (p.voltage_mv or 0) / 1000.0
          for p in best if p.current_ma is not None and p.voltage_mv is not None
          and p.current_ma < 0 and p.voltage_mv > 0]
    if mw:
        s.mean_battery_mw = round(statistics.fmean(mw), 1)
    s.verdict = "OK"
    return s


def read_csv_samples(path: Path) -> list[BatterySample]:
    """Read a discharge CSV written by --sample/--samples-csv."""
    samples: list[BatterySample] = []
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            def num(key: str) -> int | None:
                v = (row.get(key) or "").strip()
                return int(v) if v not in ("", "None") else None
            samples.append(BatterySample(
                epoch=float(row["epoch"]),
                percent=num("percent"),
                state=row.get("state") or None,
                current_ma=num("current_ma"),
                voltage_mv=num("voltage_mv"),
                external_connected=None if (row.get("external_connected") or "") in ("", "None")
                else row["external_connected"].lower() == "true",
                capacity_mah=num("capacity_mah"),
                cycle_count=num("cycle_count"),
                source=row.get("source") or "csv",
            ))
    return samples


def append_csv_sample(path: Path, sample: BatterySample) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    exists = path.exists() and path.stat().st_size > 0
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(asdict(sample).keys()))
        if not exists:
            w.writeheader()
        w.writerow(asdict(sample))


def load_rpmh_map(path: Path) -> dict[str, Any]:
    """Load a board-derived RPMh sleep-counter map.

    Schema v1:
      {"version": 1, "region": "APPS_RSC_DRV2", "endian": "little",
       "counters": {"cxsd": {"offset": 0x..., "size": 4, "mask": "0xffffffff"}}}
    Offsets must come from SM8650 stock DTS + cmd-db on the device; no defaults.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("version") != 1 or not isinstance(data.get("counters"), dict) or not data["counters"]:
        raise ValueError("RPMh map must be version 1 with a non-empty 'counters' object")
    if data.get("endian", "little") not in ("little", "big"):
        raise ValueError("RPMh map endian must be 'little' or 'big'")
    return data


def decode_rpmh_counters(raw: bytes, rpmh_map: dict[str, Any],
                         baseline: dict[str, int] | None = None) -> dict[str, Any]:
    """Decode sleep-set replay counters from a raw MMIO dump using a board map."""
    order = "little" if rpmh_map.get("endian", "little") == "little" else "big"
    result: dict[str, Any] = {
        "region": rpmh_map.get("region"),
        "endian": order,
        "counters": {},
        "baseline_available": baseline is not None,
    }
    for name, spec in rpmh_map["counters"].items():
        off = int(spec["offset"], 0) if isinstance(spec["offset"], str) else int(spec["offset"])
        size = int(spec.get("size", 4))
        raw_mask = spec.get("mask", "0xffffffff")
        mask = int(raw_mask, 0) if isinstance(raw_mask, str) else int(raw_mask)
        if off < 0 or size not in (1, 2, 4, 8) or off + size > len(raw):
            result["counters"][name] = {"error": f"offset {off:#x} size {size} outside dump ({len(raw)} bytes)"}
            continue
        value = int.from_bytes(raw[off:off + size], order) & mask
        item: dict[str, Any] = {"offset": off, "size": size, "value": value}
        if baseline and name in baseline:
            item["delta"] = (value - int(baseline[name])) & mask
        result["counters"][name] = item
    return result


def run_host(cmd: str, cmd_args: list[str], timeout: float = 20.0) -> tuple[int, str]:
    """Run a live macOS command if available; otherwise report unavailable.

    Do not use subprocess.DEVNULL here: on some UniXNU port builds opening or
    closing the devnull_fd raises EBADF (Errno 9) inside _close_pipe_fds.
    Capture stderr to PIPE instead, and fall back to os.popen if Popen still
    fails so one broken host command never aborts the whole report.
    """
    if shutil.which(cmd) is None:
        return 127, ""
    argv = [cmd, *cmd_args]
    try:
        proc = subprocess.run(argv, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        try:
            with os.popen(" ".join(shlex.quote(a) for a in argv)) as pipe:
                return 0, pipe.read()
        except OSError:
            print(f"warning: {cmd} unavailable ({exc})", file=sys.stderr)
            return 127, ""


def collect(args: argparse.Namespace) -> dict[str, Any]:
    pmset_text = args.pmset_log.read_text(encoding="utf-8", errors="replace") if args.pmset_log else ""
    if not pmset_text and args.live and shutil.which("pmset"):
        _, pmset_text = run_host("pmset", ["-g", "log"])
    events = parse_pmset_log(pmset_text)
    sleep_summary = summarize_sleep_events(events)

    standby_text = args.standby_log.read_text(encoding="utf-8", errors="replace") if args.standby_log else ""
    if not standby_text and args.live and shutil.which("log"):
        _, standby_text = run_host("log", ["show", f"--last={args.log_window}", "--style=compact",
                                           "--predicate", "eventMessage CONTAINS 'TB710FU Standby' OR eventMessage CONTAINS 'resume entries='"],
                                   timeout=120.0)
    standby_records = parse_standby_log(standby_text, source=str(args.standby_log or "log show"))

    samples: list[BatterySample] = []
    for f in args.samples_csv:
        samples.extend(read_csv_samples(f))
    # Offline shell-captured files: mtime is the sample timestamp. This path
    # avoids spawning subprocesses entirely (needed on ports where Popen fails).
    for f in args.pmset_batt_file:
        s = parse_pmset_batt(f.read_text(encoding="utf-8", errors="replace"),
                             epoch=f.stat().st_mtime)
        if s:
            samples.append(s)
    for f in args.ioreg_file:
        s = parse_ioreg_battery(f.read_text(encoding="utf-8", errors="replace"),
                                epoch=f.stat().st_mtime)
        if s:
            samples.append(s)
    if args.live and shutil.which("pmset"):
        rc, txt = run_host("pmset", ["-g", "batt"])
        if rc == 0:
            s = parse_pmset_batt(txt)
            if s:
                samples.append(s)
                if args.samples_csv:
                    append_csv_sample(args.samples_csv[0], s)
    if args.live and shutil.which("ioreg"):
        rc, txt = run_host("ioreg", ["-r", "-c", "AppleSmartBattery", "-l"])
        if rc == 0:
            s = parse_ioreg_battery(txt)
            if s:
                samples.append(s)
                if args.samples_csv:
                    append_csv_sample(args.samples_csv[0], s)
    curve = summarize_curve(samples)

    rpmh: dict[str, Any] = {"status": "unavailable",
                            "hint": "Provide --rpmh-map (SM8650 DTS + cmd-db derived) and --rpmh-dump."}
    if args.rpmh_map and args.rpmh_dump and args.rpmh_dump.exists():
        try:
            rmap = load_rpmh_map(args.rpmh_map)
            baseline = None
            if args.rpmh_baseline and args.rpmh_baseline.exists():
                baseline = json.loads(args.rpmh_baseline.read_text(encoding="utf-8")).get("counters")
            rpmh = {"status": "ok", **decode_rpmh_counters(args.rpmh_dump.read_bytes(), rmap, baseline)}
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            rpmh = {"status": "error", "error": str(exc)}

    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "host": "live" if args.live else "fixture",
        "sleep": sleep_summary,
        "standby": summarize_standby(standby_records),
        "standby_records": [asdict(r) for r in standby_records],
        "discharge": asdict(curve),
        "battery_samples": [asdict(s) for s in merge_samples(samples)],
        "rpmh": rpmh,
    }


def format_report(report: dict[str, Any]) -> str:
    sleep = report["sleep"]
    standby = report["standby"]
    curve = report["discharge"]
    rpmh = report["rpmh"]
    lines = [
        "TB710FU sleep forensics (" + report["generated_at"] + ", " + report["host"] + ")",
        f"pmset: {sleep['events']} events, {sleep['sleep_count']} sleeps, "
        f"{sleep['dark_wake_count']} dark wakes, asleep={sleep['total_asleep_s']}s, "
        f"reasons={sleep['wake_reasons']}",
        f"ArmCpu: {standby['resumes']} resumes, max_entries={standby['max_entries']}, "
        f"asleep_ms={standby['total_asleep_ms']}, last_reason={standby['last_reason']}, "
        f"intid={standby['last_intid']}, spurious={standby['max_spurious']}, "
        f"masked={standby['max_masked']}, cpu_off_failures={standby['max_cpu_off_failures']}",
        f"Battery: {curve['verdict']}, samples={curve['samples']}, "
        f"span={curve['span_s'] / 3600:.2f}h, drop={curve['percent_drop']}%, "
        f"rate={curve['percent_per_hour']}%/h, projected={curve['projected_hours']}h, "
        f"mean_mw={curve['mean_battery_mw']}, charge_gaps={curve['charge_gaps']}",
    ]
    if rpmh["status"] == "ok":
        for name, item in rpmh["counters"].items():
            if "value" in item:
                lines.append(f"RPMh[{name}] @{item['offset']:#x} = {item['value']}"
                             + (f" (+{item['delta']})" if "delta" in item else ""))
            else:
                lines.append(f"RPMh[{name}]: {item['error']}")
    else:
        lines.append(f"RPMh: {rpmh['status']} — {rpmh.get('hint', rpmh.get('error', ''))}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--live", action="store_true", help="read pmset/ioreg/log on this macOS host")
    p.add_argument("--pmset-log", type=Path, help="fixture file containing `pmset -g log` output")
    p.add_argument("--standby-log", type=Path, help="fixture file containing TB710FU Standby / resume lines")
    p.add_argument("--samples-csv", type=Path, action="append", default=[],
                   help="discharge sample CSV (input, and latest live sample is appended to the first)")
    p.add_argument("--pmset-batt-file", type=Path, action="append", default=[],
                   help="offline `pmset -g batt` output file (repeatable, mtime = sample time)")
    p.add_argument("--ioreg-file", type=Path, action="append", default=[],
                   help="offline `ioreg -r -c AppleSmartBattery -l` file (repeatable, mtime = sample time)")
    p.add_argument("--rpmh-map", type=Path, help="board-derived JSON counter map (version 1)")
    p.add_argument("--rpmh-dump", type=Path, help="raw AOP/APPS RSC register dump matching --rpmh-map")
    p.add_argument("--rpmh-baseline", type=Path, help="previous JSON report for counter deltas")
    p.add_argument("--log-window", default="12h", help="`log show --last` window (default 12h)")
    p.add_argument("--output", type=Path, help="write full JSON report here")
    p.add_argument("--json", action="store_true", help="print JSON report instead of text")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not (args.live or args.pmset_log or args.standby_log or args.samples_csv
            or args.pmset_batt_file or args.ioreg_file):
        args.live = True
    report = collect(args)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
