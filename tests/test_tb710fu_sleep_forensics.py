#!/usr/bin/env python3
"""Host tests for tb710fu-sleep-forensics.py (no macOS or tablet required)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import tb710fu_sleep_forensics as sf  # noqa: E402

PMSET_SAMPLE = """\
2026-12-28 22:00:00 +0800 Sleep                 Entering Sleep state due to 'Idle Sleep'. 5 secs to black
2026-12-28 22:03:11 +0800 DarkWake              DarkWake from Normal Sleep [CDNVA] : due to XHC1/USB for 12 seconds
2026-12-28 22:03:23 +0800 Sleep                 Entering Sleep state due to 'DarkWake'
2026-12-29 06:30:00 +0800 Wake                  Wake from Normal Sleep [CDNVA] : due to TB710FU power key
"""

STANDBY_SAMPLE = """\
kernel: TB710FU Standby: ready=1 fail=0 entries=6 phase=0 reason=2 intid=47 ticks=1820 sp=1 masked=4 cf=0
kernel: resume entries=6 reason=2 intid=47 power=1 cover=0 ticks=1820 asleep_ms=29410000 spurious=1 masked=4 cpu_off_failures=0
"""

IOREG_SAMPLE = """\
+-o AppleSmartBattery
    {
      "CycleCount" = 98
      "CurrentCapacity" = 8400
      "AppleRawMaxCapacity" = 8860
      "Voltage" = 3850
      "Amperage" = -420
      "ExternalConnected" = 0
    }
"""


class PmsetLogTests(unittest.TestCase):
    def test_sleep_intervals_and_wake_reasons(self):
        summary = sf.summarize_sleep_events(sf.parse_pmset_log(PMSET_SAMPLE))
        self.assertEqual(summary["events"], 4)
        self.assertEqual(summary["sleep_count"], 1)
        self.assertEqual(summary["dark_wake_count"], 1)
        self.assertEqual(summary["total_asleep_s"], 191 + (8 * 3600 + 26 * 60 + 37))
        self.assertIn("TB710FU power key", summary["wake_reasons"])
        self.assertIsNone(summary["unterminated_sleep"])

    def test_dark_wake_closes_interval_and_resumes_on_next_sleep(self):
        events = sf.parse_pmset_log(
            "2026-12-28 22:00:00 +0800 Sleep                 Entering Sleep state due to 'Idle Sleep'\n"
            "2026-12-28 22:05:00 +0800 DarkWake              DarkWake from Normal Sleep [CDNVA] : due to EC.AC\n"
            "2026-12-28 22:05:10 +0800 Sleep                 Entering Sleep state due to 'DarkWake'\n"
            "2026-12-29 06:00:00 +0800 Wake                  Wake from Normal Sleep [CDNVA] : due to lid\n"
        )
        summary = sf.summarize_sleep_events(events)
        self.assertEqual(summary["sleep_count"], 1)
        self.assertEqual(summary["total_asleep_s"], 300 + (7 * 3600 + 54 * 60 + 50))

    def test_unterminated_sleep_is_reported(self):
        summary = sf.summarize_sleep_events(sf.parse_pmset_log(
            "2026-12-28 22:00:00 +0800 Sleep                 Entering Sleep state due to 'Idle Sleep'\n"
        ))
        self.assertEqual(summary["unterminated_sleep"], "2026-12-28 22:00:00 +0800")


class StandbyLogTests(unittest.TestCase):
    def test_resume_and_standby_counters(self):
        recs = sf.parse_standby_log(STANDBY_SAMPLE)
        self.assertEqual(len(recs), 2)
        summary = sf.summarize_standby(recs)
        self.assertEqual(summary["resumes"], 1)
        self.assertEqual(summary["max_entries"], 6)
        self.assertEqual(summary["total_asleep_ms"], 29410000)
        self.assertEqual(summary["last_reason"], 2)
        self.assertEqual(summary["max_spurious"], 1)
        self.assertEqual(summary["max_cpu_off_failures"], 0)


class BatteryTests(unittest.TestCase):
    def test_pmset_batt_parse(self):
        s = sf.parse_pmset_batt("Now drawing from 'Battery Power'\n -InternalBattery-0\t87%; discharging; 6:12 remaining", 1000.0)
        self.assertEqual(s.percent, 87)
        self.assertEqual(s.state, "discharging")
        self.assertIs(s.external_connected, False)

    def test_tb710fu_ac_attached_not_charging_excluded_from_discharge(self):
        ac_text = ("Now drawing from 'AC Power'\n"
                   "-InternalBattery-0 (id=7602275)\t91%; AC attached; not charging present: true\n")
        s = sf.parse_pmset_batt(ac_text, 1000.0)
        self.assertEqual(s.percent, 91)
        self.assertIsNone(s.state)
        self.assertIs(s.external_connected, True)
        curve = sf.summarize_curve([
            sf.BatterySample(epoch=1000.0, percent=91, external_connected=True, source="pmset"),
            sf.BatterySample(epoch=1000.0 + 10 * 3600, percent=82, state="discharging",
                             external_connected=False, source="pmset"),
        ])
        self.assertEqual(curve.verdict, "NO_DISCHARGE_SEGMENT")

    def test_ioreg_battery_parse(self):
        s = sf.parse_ioreg_battery(IOREG_SAMPLE, 1000.0)
        self.assertEqual(s.percent, 95)
        self.assertEqual(s.current_ma, -420)
        self.assertEqual(s.voltage_mv, 3850)
        self.assertEqual(s.cycle_count, 98)
        self.assertIs(s.external_connected, False)

    def test_discharge_curve_and_charge_gap(self):
        t0 = 1767000000.0
        samples = [
            sf.BatterySample(epoch=t0, percent=90, state="discharging",
                             current_ma=-420, voltage_mv=3850, external_connected=False),
            sf.BatterySample(epoch=t0 + 3600, percent=85, state="discharging",
                             current_ma=-420, voltage_mv=3850, external_connected=False),
            sf.BatterySample(epoch=t0 + 7200, percent=80, state="discharging",
                             current_ma=-420, voltage_mv=3850, external_connected=False),
            sf.BatterySample(epoch=t0 + 10800, percent=82, state="charging",
                             current_ma=1000, voltage_mv=3900, external_connected=True),
        ]
        c = sf.summarize_curve(samples)
        self.assertEqual(c.verdict, "OK")
        self.assertEqual(c.charge_gaps, 1)
        self.assertAlmostEqual(c.percent_per_hour, 5.0, places=2)
        self.assertAlmostEqual(c.mean_battery_mw, 1617.0, places=1)
        self.assertAlmostEqual(c.projected_hours, 16.0, places=1)

    def test_short_curve_rejected(self):
        t0 = 1767000000.0
        c = sf.summarize_curve([
            sf.BatterySample(epoch=t0, percent=90, external_connected=False),
            sf.BatterySample(epoch=t0 + 300, percent=89, external_connected=False),
        ])
        self.assertEqual(c.verdict, "TOO_SHORT")

    def test_csv_roundtrip(self):
        s = sf.BatterySample(epoch=1767000000.0, percent=77, state="discharging",
                             current_ma=-300, voltage_mv=3800, external_connected=False)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "curve.csv"
            sf.append_csv_sample(p, s)
            sf.append_csv_sample(p, sf.BatterySample(epoch=1767003600.0, percent=72, state="discharging",
                                                     current_ma=-300, voltage_mv=3800, external_connected=False))
            loaded = sf.read_csv_samples(p)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(sf.summarize_curve(loaded).percent_drop, 5)


class RpmhMapTests(unittest.TestCase):
    def test_decode_with_baseline_and_bounds(self):
        rmap = {"version": 1, "region": "APPS_RSC_DRV2", "endian": "little",
                "counters": {"cxsd": {"offset": 0x10, "size": 4},
                             "ddr": {"offset": 0x14, "size": 4}}}
        raw = bytearray(0x20)
        raw[0x10:0x14] = (123).to_bytes(4, "little")
        raw[0x14:0x18] = (9000).to_bytes(4, "little")
        out = sf.decode_rpmh_counters(bytes(raw), rmap, {"cxsd": 120, "ddr": 8990})
        self.assertEqual(out["counters"]["cxsd"]["delta"], 3)
        self.assertEqual(out["counters"]["ddr"]["value"], 9000)
        bad = sf.decode_rpmh_counters(b"\x00\x01", rmap)
        self.assertIn("error", bad["counters"]["cxsd"])

    def test_reject_unversioned_map(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "map.json"
            p.write_text('{"counters": {"cx": {"offset": 0}}}')
            with self.assertRaises(ValueError):
                sf.load_rpmh_map(p)


class CollectTests(unittest.TestCase):
    def test_fixture_collect_reports_rpmh_unavailable(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "pmset.log").write_text(PMSET_SAMPLE)
            (d / "standby.log").write_text(STANDBY_SAMPLE)
            out = d / "report.json"
            argv = ["--pmset-log", str(d / "pmset.log"),
                    "--standby-log", str(d / "standby.log"),
                    "--output", str(out)]
            report = sf.collect(sf.build_parser().parse_args(argv))
            self.assertEqual(report["sleep"]["sleep_count"], 1)
            self.assertEqual(report["standby"]["resumes"], 1)
            self.assertEqual(report["rpmh"]["status"], "unavailable")
            self.assertIn("RPMh: unavailable", sf.format_report(report))
            self.assertEqual(sf.main(argv), 0)
            self.assertEqual(json.loads(out.read_text())["sleep"]["sleep_count"], 1)

    def test_offline_shell_files_produce_discharge_curve(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            t0 = 1767000000.0
            before = d / "before.ioreg"
            after = d / "after.ioreg"
            before.write_text(IOREG_SAMPLE)  # 8400/8860 = 95%
            after.write_text(IOREG_SAMPLE.replace('"CurrentCapacity" = 8400',
                                                  '"CurrentCapacity" = 7600'))  # 86%
            os.utime(before, (t0, t0))
            os.utime(after, (t0 + 10 * 3600, t0 + 10 * 3600))
            argv = ["--ioreg-file", str(before), "--ioreg-file", str(after),
                    "--output", str(d / "report.json")]
            report = sf.collect(sf.build_parser().parse_args(argv))
            self.assertEqual(report["discharge"]["samples"], 2)
            self.assertAlmostEqual(report["discharge"]["percent_drop"], 9.0, places=1)
            self.assertAlmostEqual(report["discharge"]["percent_per_hour"], 0.9, places=2)


class HostCommandTests(unittest.TestCase):
    def test_run_host_avoids_devnull_and_degrades_on_ebadf(self):
        """UniXNU ports may raise EBADF on devnull_fd; never abort the report."""
        calls = []

        class DummyCompleted:
            returncode = 0
            stdout = "pmset ok\n"

        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            self.assertIsNot(kwargs.get("stderr"), subprocess.DEVNULL)
            return DummyCompleted()

        with unittest.mock.patch.object(sf.subprocess, "run", side_effect=fake_run):
            rc, text = sf.run_host("pmset", ["-g", "log"])
        self.assertEqual((rc, text), (0, "pmset ok\n"))
        self.assertEqual(calls[0][1].get("timeout"), 20.0)

        with unittest.mock.patch.object(sf.subprocess, "run",
                                        side_effect=OSError(9, "Bad file descriptor")):
            with unittest.mock.patch.object(sf.os, "popen",
                                            return_value=unittest.mock.MagicMock(
                                                __enter__=lambda self: self,
                                                __exit__=lambda self, *a: False,
                                                read=lambda: "fallback ok\n")):
                rc, text = sf.run_host("pmset", ["-g", "log"])
        self.assertEqual((rc, text), (0, "fallback ok\n"))


if __name__ == "__main__":
    unittest.main()
