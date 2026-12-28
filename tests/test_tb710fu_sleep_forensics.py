#!/usr/bin/env python3
"""Tests for the TB710FU pmset sleep forensics tool."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "tb710fu-sleep-forensics.py"
spec = importlib.util.spec_from_file_location("tb710fu_sleep_forensics", SCRIPT)
forensics = importlib.util.module_from_spec(spec)
spec.loader.exec_module(forensics)

SAMPLE_LOG = """\
2026-12-27 23:00:00 +0800 Sleep               Entering Sleep state due to 'Idle Sleep': Using Batt (Charge:80%) 3600 secs
2026-12-27 23:00:00 +0800 Wake Requests       [process=powerd request=Maintenance deltaSecs=7200]
2026-12-28 01:00:00 +0800 DarkWake            DarkWake from Normal Sleep [CDN] : due to RTC/Maintenance Using Batt (Charge:79%) 15 secs
2026-12-28 01:00:15 +0800 Sleep               Entering Sleep state due to 'Maintenance Sleep': Using Batt (Charge:79%) 3600 secs
2026-12-28 07:00:00 +0800 Wake                Wake from Normal Sleep [CDNVA] : due to Power Button Using Batt (Charge:76%)
2026-12-28 08:00:00 +0800 Sleep               Entering Sleep state due to 'Idle Sleep': Using AC (Charge:76%) 0 secs
2026-12-28 08:05:00 +0800 Wake                Wake from Normal Sleep [CDNVA] : due to Lid Open Using AC (Charge:76%)
2026-12-28 09:00:00 +0800 Sleep               Entering Sleep state due to 'Idle Sleep': Using Batt (Charge:75%) 0 secs
2026-12-28 09:00:02 +0800 Wake                Wake from Normal Sleep [CDNVA] : due to UserActivity Assertion Using Batt (Charge:75%)
2026-12-28 10:00:00 +0800 Sleep               Entering Sleep state due to 'Software Sleep': Using Batt (Charge:74%) 3600 secs
"""

SAMPLE_ASSERTIONS = """\
2026-12-28 12:48:54 +0800
Assertion status system-wide:
   BackgroundTask                 1
   PreventUserIdleDisplaySleep    0
   PreventUserIdleSystemSleep     1
   PreventSystemSleep             0
Listed by owning process:
   pid 331(mds_stores): [0x000009e9000b83d6] 00:00:00 BackgroundTask named: "com.apple.metadata.mds_stores.power"
   pid 226(coreaudiod): [0x000008340001] 00:28:55 PreventUserIdleSystemSleep named: "com.apple.audio.engine"
Idle sleep preventers: IODisplayWrangler
"""


class SleepForensicsTests(unittest.TestCase):
    def test_sessions_dark_wake_and_battery_drain(self):
        sessions = forensics.analyze_pmset_log(SAMPLE_LOG)
        self.assertEqual(len(sessions), 4)
        self.assertEqual(sum(s["end"] is not None for s in sessions), 3)
        first = sessions[0]
        self.assertEqual(first["duration_s"], 8 * 3600)
        self.assertEqual(first["start_charge"], 80)
        self.assertEqual(first["end_charge"], 76)
        self.assertEqual(first["drain_pct"], 4)
        self.assertAlmostEqual(first["drain_pct_per_hour"], 0.5)
        self.assertEqual(first["wake_category"], "Power Button")
        self.assertEqual(len(first["dark_wakes"]), 1)
        self.assertEqual(len(first["reentries"]), 1)
        self.assertEqual(first["reentries"][0]["reason"], "Maintenance Sleep")
        ac = sessions[1]
        self.assertEqual(ac["wake_category"], "Lid")
        self.assertIsNone(ac["drain_pct"])
        short = sessions[2]
        self.assertEqual(short["duration_s"], 2)
        self.assertEqual(short["wake_category"], "User Input")
        self.assertIsNone(sessions[3]["end"])

    def test_summary_excludes_short_battery_sessions_from_drain(self):
        sessions = forensics.analyze_pmset_log(SAMPLE_LOG)
        summary = forensics.summarize_sessions(sessions)
        self.assertEqual(summary["sessions_completed"], 3)
        self.assertEqual(summary["sessions_open"], 1)
        self.assertEqual(summary["dark_wake_count"], 1)
        self.assertEqual(summary["short_sleep_count"], 1)
        self.assertEqual(summary["battery_sleep_sessions"], 1)
        self.assertEqual(summary["battery_drain_pct"], 4)
        self.assertAlmostEqual(summary["battery_drain_pct_per_hour"], 0.5)
        self.assertAlmostEqual(summary["projected_8h_drain_pct"], 4.0)
        self.assertEqual(summary["wake_categories"]["Power Button"], 1)

    def test_assertions_parse(self):
        parsed = forensics.parse_assertions(SAMPLE_ASSERTIONS)
        self.assertEqual(parsed["counts"]["PreventUserIdleSystemSleep"], 1)
        self.assertEqual(len(parsed["sleep_blockers"]), 1)
        self.assertEqual(parsed["sleep_blockers"][0]["process"], "coreaudiod")
        self.assertEqual(parsed["idle_sleep_preventers"], ["IODisplayWrangler"])

    def test_report_json_and_text(self):
        report, sessions = forensics.build_report(
            SAMPLE_LOG, SAMPLE_ASSERTIONS,
            status={"power_mode": 1, "power_mode_name": "Low Power", "no_sleep": 0},
        )
        json.dumps(report)
        text = forensics.render_text(report, sessions)
        self.assertIn("governor=1 (Low Power)", text)
        self.assertIn("Dark wakes: 1", text)
        self.assertIn("Battery sleep: 1 sessions / 8.00 h, drain 4%", text)
        self.assertIn("coreaudiod", text)
        self.assertIn("Power Button", text)

    def test_tb710fu_darkwake_to_fullwake_is_transition(self):
        log = """\
2026-12-27 20:40:35 +0800 Sleep               Entering Sleep state due to 'Software Sleep pid=176':TCPKeepAlive=active Using AC (Charge:91%) 2 secs
2026-12-27 20:40:37 +0800 DarkWake            DarkWake from Invalid [CDNPB] : due to / Using AC (Charge:91%) 0 secs
2026-12-27 20:40:37 +0800 Wake                DarkWake to FullWake from Invalid [CDNVA] : due to TB710FU power key/UserActivity Assertion Using AC (Charge:91%)
"""
        sessions = forensics.analyze_pmset_log(log)
        self.assertEqual(len(sessions), 1)
        session = sessions[0]
        self.assertEqual(session["wake_category"], "Power Button")
        self.assertEqual(session["duration_s"], 2)
        self.assertTrue(session["dark_wakes"][0]["transition"])
        summary = forensics.summarize_sessions(sessions)
        self.assertEqual(summary["dark_wake_count"], 0)

    def test_tb710fu_hid_activity_with_powerbutton_assertion(self):
        log = """\
2026-12-28 13:01:23 +0800 Sleep               Entering Sleep state due to 'Software Sleep pid=176':TCPKeepAlive=active Using AC (Charge:68%) 2 secs
2026-12-28 13:01:25 +0800 Assertions          PID 116(powerd) TurnedOn UserIsActive "com.apple.powermanagement.kernel.useractive Tb710fuHidDevice:PowerButton" 00:00:00  id:0x0x9000082b3
2026-12-28 13:01:25 +0800 Wake                DarkWake to FullWake from Invalid [CDNVA] : due to HID Activity Using AC (Charge:68%)
"""
        sessions = forensics.analyze_pmset_log(log)
        self.assertEqual(len(sessions), 1)
        self.assertEqual(sessions[0]["wake_category"], "Power Button")
        self.assertEqual(sessions[0]["wake_reason"], "HID Activity")


if __name__ == "__main__":
    unittest.main()
