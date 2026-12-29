#!/usr/bin/env python3
"""Host tests for the static sleep-contract audit."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import tb710fu_sleep_contract_audit as audit  # noqa: E402


class ContractParseTests(unittest.TestCase):
    def test_parse_real_header(self):
        constants, rules, errors = audit.parse_contract()
        self.assertEqual(errors, [])
        self.assertEqual(len(constants), 19)
        self.assertEqual(len(rules), 13)
        wifi = next(r for r in rules if r.driver == "Tb710fuWifi")
        self.assertIn("kPcie0", wifi.withdraw_domains)
        self.assertIn("kRamRetain", wifi.retain_domains)

    def test_detects_overlap_and_duplicates(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Contract.h"
            p.write_text("""
            constexpr uint32_t kCX = 1u << 0;
            constexpr uint32_t kMX = 1u << 0;
            constexpr DriverRule kRules[] = {
                {"A", Hook::SleepWakeInterest, kCX, kCX, "dup"},
                {"A", Hook::SleepWakeInterest, kCX, 0u, "dup"},
            };
            """)
            _, _, errors = audit.parse_contract(p)
            self.assertTrue(any("duplicate domain bit" in e for e in errors))
            self.assertTrue(any("overlaps retainMask" in e for e in errors))
            self.assertTrue(any("duplicate driver rules" in e for e in errors))

    def test_unknown_constant_rejected(self):
        with self.assertRaises(ValueError):
            audit.resolve_mask("kCX | kNotAConstant", {"kCX": 1})


class ScanTests(unittest.TestCase):
    def test_pattern_classification(self):
        hooks, quiesce, votes = audit.scan_text(
            "registerSleepWakeInterest(cb);\n"
            "if (msg == kIOMessageSystemWillSleep) sheng_wifi_system_power(false);\n"
            "QcomRpmhWrite(state, addr, data);\n"
        )
        self.assertIn("registerSleepWakeInterest", hooks)
        self.assertIn("wifi_radio_off", quiesce)
        self.assertIn("sleep_flag", quiesce)
        self.assertIn("rpmh", votes)


class FixtureAuditTests(unittest.TestCase):
    def test_fixture_tree_status(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package").mkdir()
            (root / "package/Tb710fuPowerContract.h").write_text(
                (ROOT / "package/Tb710fuPowerContract.h").read_text(encoding="utf-8")
            )
            (root / "package/FakeDriver").mkdir()
            (root / "package/FakeDriver/Fake.cpp").write_text("registerSleepWakeInterest(cb);\n")
            # Add a minimal FakeDriver rule to a copied header.
            hdr = (root / "package/Tb710fuPowerContract.h")
            hdr.write_text(hdr.read_text(encoding="utf-8").replace(
                '    {"Tb710fuCpuFreq",',
                '    {"FakeDriver",     Hook::SleepWakeInterest, kCX, kRamRetain, "fixture"},\n'
                '    {"Tb710fuCpuFreq",',
            ))
            (root / "board.toml").write_text(
                '[payload]\nkernel_args = ["platform-sleep=1", "tb710fu-cdc=1"]\n'
            )
            report = audit.run_audit(root)
            self.assertEqual(report["structural_errors"], [])
            fake = next(d for d in report["drivers"] if d["driver"] == "FakeDriver")
            self.assertEqual(fake["status"], "MISSING_QUIESCE")
            self.assertIn("tb710fu-cdc=1", report["boot_args"]["interesting"])
            self.assertEqual(audit.main(["--root", str(root), "--check", "--json"]), 0)

    def test_real_tree_check(self):
        report = audit.run_audit()
        self.assertEqual(report["structural_errors"], [])
        self.assertEqual(report["rule_count"], 13)
        self.assertGreaterEqual(report["status_counts"].get("COVERED", 0), 3)
        self.assertEqual(audit.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
