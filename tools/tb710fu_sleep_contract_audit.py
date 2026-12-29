#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Audit TB710FU drivers against package/Tb710fuPowerContract.h (host-side, static).

P0 deliverable: turn "we should withdraw votes" into a repeatable, machine-checked
matrix. The contract header is the single source of truth for the required hook
and the domains to withdraw; this tool scans package/ sources for:
  - system sleep/wake registration or IOPM power-tree kOff,
  - quiesce actions actually invoked from the sleep path,
  - active vote sites (RPMh / GDSC / clock / BWMON),
and reports the baseline plus boot-arg defaults that keep always-on consumers
alive. `--check` enforces structural integrity of the contract itself.

No hardware or macOS dependency. See docs/POWER_STANDBY_P0.md.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "package/Tb710fuPowerContract.h"

CONST_RE = re.compile(r"constexpr\s+uint32_t\s+(k[A-Za-z0-9_]+)\s*=\s*1u\s*<<\s*(\d+)")
RULE_RE = re.compile(
    r'\{"([A-Za-z0-9_]+)",\s*Hook::(SleepWakeInterest|PowerTree|CallbackOnly),\s*'
    r'(.*?),\s*(.*?),\s*"((?:[^"\\]|\\.)*)"\}',
    re.S,
)

HOOK_PATTERNS: dict[str, re.Pattern[str]] = {
    "registerSleepWakeInterest": re.compile(r"\bregisterSleepWakeInterest\s*\("),
    "registerPowerDriver": re.compile(r"\bregisterPowerDriver\s*\("),
    "IOPMPowerState": re.compile(r"\bkIOPMPowerStateVersion1\b"),
}
QUIESCE_PATTERNS: dict[str, re.Pattern[str]] = {
    "sleep_wake_callback": re.compile(r"\b(?:standbyNotice|wifiSleepNotice|systemPower|sleepNotice)\b"),
    "setPowerState": re.compile(r"\bsetPowerState\s*\("),
    "backlight_off": re.compile(r"\btb710fu_backlight_power\s*\(\s*false"),
    "gop_suspend": re.compile(r"\btb710fu_gop_sleep_suspend\s*\("),
    "cdc_suspend": re.compile(r"\btb710fu_cdc_sleep_suspend\s*\("),
    "wifi_radio_off": re.compile(r"\bsheng_wifi_system_power\s*\(\s*false"),
    "kbd_sleep": re.compile(r"\bkbd_set_sleeping\s*\(\s*true"),
    "pen_dock_suspend": re.compile(r"\btb710fu_pen_dock_suspend\s*\(\s*1"),
    "torch_park": re.compile(r"\btorchPark\s*\("),
    "power_down": re.compile(r"(?i)\b(?:power[_ ]?down|clock[_ ]?off|clk_disable|gdsc_disable|rpmh[_ ]?sleep)\b"),
    "sleep_flag": re.compile(r"\b(?:kIOMessageSystemWillSleep|set_sleeping|suspend\s*\()\b"),
}
VOTE_PATTERNS: dict[str, re.Pattern[str]] = {
    "rpmh": re.compile(r"(?i)\brpmh\b|QcomRpmh"),
    "gdsc": re.compile(r"(?i)\bgdsc\b"),
    "clock": re.compile(r"(?i)\bclk_enable|clock_enable|clk_disable"),
    "bwmon": re.compile(r"(?i)\bbwmon|ddr.*bw|bandwidth\b"),
    "vote": re.compile(r"(?i)\bvote\b|\bBWMON\b"),
}
CALLBACK_ONLY_TARGETS = {"GopDisplay": "tb710fu_gop_sleep_suspend"}
EXCLUDE_DIRS = {"host", "tests", "Test", "qcom-iris", "examples"}
SOURCE_GLOBS = {"GopDisplay": "GopDisplay*"}


@dataclass
class DriverRule:
    driver: str
    required_hook: str
    withdraw_mask: int
    retain_mask: int
    note: str
    withdraw_domains: list[str] = field(default_factory=list)
    retain_domains: list[str] = field(default_factory=list)


@dataclass
class DriverAudit:
    driver: str
    required_hook: str
    withdraw_domains: list[str]
    sources: int
    hooks: list[str]
    quiesce: list[str]
    votes: list[str]
    status: str
    note: str


def parse_contract(path: Path = HEADER) -> tuple[dict[str, int], list[DriverRule], list[str]]:
    """Parse domain constants and kRules from the C++ header."""
    text = path.read_text(encoding="utf-8")
    constants = {name: 1 << int(bit) for name, bit in CONST_RE.findall(text)}
    errors: list[str] = []
    rules: list[DriverRule] = []
    for name, hook, withdraw_expr, retain_expr, note in RULE_RE.findall(text):
        wmask = resolve_mask(withdraw_expr, constants)
        rmask = resolve_mask(retain_expr, constants)
        if wmask & rmask:
            errors.append(f"{name}: withdrawMask overlaps retainMask")
        rules.append(DriverRule(
            driver=name, required_hook=hook, withdraw_mask=wmask, retain_mask=rmask,
            note=note.replace('\\"', '"'),
            withdraw_domains=domain_names(wmask, constants),
            retain_domains=domain_names(rmask, constants),
        ))
    if not rules:
        errors.append("no DriverRule entries parsed")
    names = [r.driver for r in rules]
    if len(names) != len(set(names)):
        errors.append("duplicate driver rules")
    seen_bits: dict[int, str] = {}
    for cname, bit in constants.items():
        if bit in seen_bits:
            errors.append(f"duplicate domain bit {bit}: {seen_bits[bit]} and {cname}")
        seen_bits[bit] = cname
    return constants, rules, errors


def resolve_mask(expr: str, constants: dict[str, int]) -> int:
    mask = 0
    for token in expr.split("|"):
        t = token.strip()
        if t in ("0", "0u"):
            continue
        if t not in constants:
            raise ValueError(f"unknown domain constant {t!r} in mask {expr!r}")
        mask |= constants[t]
    return mask


def domain_names(mask: int, constants: dict[str, int]) -> list[str]:
    return sorted(name for name, bit in constants.items() if mask & bit)


def driver_sources(driver: str, root: Path = ROOT) -> list[Path]:
    """Locate in-tree source files belonging to a driver."""
    pkg = root / "package"
    direct = pkg / driver
    out: list[Path] = []
    if direct.is_dir():
        for p in direct.rglob("*"):
            if p.is_file() and p.suffix in (".c", ".cpp", ".h") and not any(
                part in EXCLUDE_DIRS for part in p.relative_to(direct).parts[:-1]
            ):
                out.append(p)
    else:
        pattern = SOURCE_GLOBS.get(driver, f"{driver}.*")
        for p in sorted(pkg.glob(pattern)):
            if p.is_file() and p.suffix in (".c", ".cpp", ".h"):
                out.append(p)
    return sorted(out)


def scan_text(text: str) -> tuple[list[str], list[str], list[str]]:
    hooks = [k for k, rx in HOOK_PATTERNS.items() if rx.search(text)]
    quiesce = [k for k, rx in QUIESCE_PATTERNS.items() if rx.search(text)]
    votes = [k for k, rx in VOTE_PATTERNS.items() if rx.search(text)]
    return hooks, quiesce, votes


def scan_sources(sources: list[Path]) -> tuple[list[str], list[str], list[str]]:
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in sources)
    return scan_text(text)


def audit_driver(rule: DriverRule, constants: dict[str, int], root: Path = ROOT) -> DriverAudit:
    sources = driver_sources(rule.driver, root)
    hooks, quiesce, votes = scan_sources(sources) if sources else ([], [], [])

    if rule.required_hook == "SleepWakeInterest":
        has_hook = "registerSleepWakeInterest" in hooks
    elif rule.required_hook == "PowerTree":
        has_hook = "registerPowerDriver" in hooks and "IOPMPowerState" in hooks
    else:
        target = CALLBACK_ONLY_TARGETS.get(rule.driver)
        # CallbackOnly is satisfied when the system sleep owner invokes its suspend entry.
        owner = root / "package/Tb710fuInput/Tb710fuInputProbe.cpp"
        owner_text = owner.read_text(encoding="utf-8", errors="replace") if owner.exists() else ""
        has_hook = bool(target and target in owner_text)

    has_quiesce = bool(quiesce)
    explicit_vote_drop = any(k in quiesce for k in ("power_down", "wifi_radio_off", "setPowerState", "gop_suspend"))
    if not sources:
        status = "MISSING_SOURCES"
    elif not has_hook:
        status = "MISSING_HOOK"
    elif not has_quiesce:
        status = "MISSING_QUIESCE"
    elif votes and not explicit_vote_drop:
        status = "PARTIAL"
    else:
        status = "COVERED"
    return DriverAudit(
        driver=rule.driver, required_hook=rule.required_hook,
        withdraw_domains=rule.withdraw_domains, sources=len(sources),
        hooks=hooks, quiesce=quiesce, votes=votes, status=status, note=rule.note,
    )


def boot_arg_defaults(root: Path = ROOT) -> dict[str, Any]:
    """Report release boot-arg defaults relevant to standby power (P1 levers)."""
    board = tomllib.loads((root / "board.toml").read_text(encoding="utf-8"))
    args = board.get("payload", {}).get("kernel_args", [])
    interesting = ("platform-sleep", "armcpu-psci-idle", "tb710fu-cdc", "tb710fu-cam",
                   "battery", "adsp", "wifi", "bt")
    return {
        "interesting": [a for a in args if any(a.startswith(k + "=") or a == k for k in interesting)],
        "total_args": len(args),
    }


def run_audit(root: Path = ROOT) -> dict[str, Any]:
    constants, rules, errors = parse_contract(root / "package/Tb710fuPowerContract.h")
    audits = [audit_driver(r, constants, root) for r in rules]
    counts: dict[str, int] = {}
    for a in audits:
        counts[a.status] = counts.get(a.status, 0) + 1
    return {
        "contract": str((root / "package/Tb710fuPowerContract.h").relative_to(root)),
        "domain_count": len(constants),
        "rule_count": len(rules),
        "structural_errors": errors,
        "status_counts": counts,
        "drivers": [asdict(a) for a in audits],
        "boot_args": boot_arg_defaults(root),
    }


def format_report(report: dict[str, Any]) -> str:
    lines = [
        f"TB710FU sleep contract audit: {report['rule_count']} rules, "
        f"{report['domain_count']} domains, status={report['status_counts']}",
        f"{'DRIVER':<20} {'REQUIRED':<22} {'STATUS':<16} VOTES / QUIESCE",
    ]
    for d in report["drivers"]:
        lines.append(
            f"{d['driver']:<20} {d['required_hook']:<22} {d['status']:<16} "
            f"votes={','.join(d['votes']) or '-'} | quiesce={','.join(d['quiesce']) or '-'}"
        )
    lines.append("boot-args: " + " ".join(report["boot_args"]["interesting"]))
    if report["structural_errors"]:
        lines.append("STRUCTURAL ERRORS: " + "; ".join(report["structural_errors"]))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", type=Path, default=ROOT, help="repository root (for fixture testing)")
    p.add_argument("--json", action="store_true", help="emit JSON")
    p.add_argument("--check", action="store_true", help="fail on structural contract errors")
    p.add_argument("--output", type=Path, help="write JSON report")
    args = p.parse_args(argv)
    report = run_audit(args.root)
    if args.output:
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_report(report))
    if args.check and report["structural_errors"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
