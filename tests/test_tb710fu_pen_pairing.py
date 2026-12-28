"""Check the app's Bluetooth permission and explicit pairing entry points."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "tools/tb710fu-touch-suite/OPDTouchControl"
DRIVER = ROOT / "package/Tb710fuInput"


class PenPairing(unittest.TestCase):
    def test_denial_precedes_scanning_and_links_to_privacy(self):
        source = (APP / "LenovoPenPairing.swift").read_text(encoding="utf-8")
        build = (APP / "build_and_install.sh").read_text(encoding="utf-8")
        self.assertIn("<key>NSBluetoothAlwaysUsageDescription</key>", build)
        search = source.split("func search()", 1)[1].split("CBCentralManager(delegate:", 1)[0]
        self.assertIn("CBManager.authorization", search)
        self.assertRegex(search, r"if access == \.denied \|\| access == \.restricted \{\s*"
                                 r"explainBluetoothAccess\(access\)\s*return")
        self.assertIn("case .unauthorized: explainBluetoothAccess(CBManager.authorization)", source)
        self.assertIn("if enabled && connection.needsBluetoothAccess", source)
        self.assertIn("com.apple.settings.PrivacySecurity.extension?Privacy_Bluetooth", source)
        self.assertEqual(source.count("manager.connect("), 1)
        self.assertIn("connection.connect(candidate)", source)

    def test_manual_search_only(self):
        source = (APP / "LenovoPenPairing.swift").read_text(encoding="utf-8")
        self.assertEqual(source.count("setPenPairing(true)"), 1)
        powered = source.split("case .poweredOn:", 1)[1].split("case .unknown:", 1)[0]
        self.assertLess(powered.index("authorization == .allowedAlways"),
                        powered.index("setPenPairing(true)"))
        self.assertLess(powered.index("setPenPairing(true)"), powered.index("scanForPeripherals"))
        self.assertIn("setPenPairing(false)", source)
        self.assertIn("endPairingMode()", source.split("func cancel(", 1)[1].split("timeout?.cancel", 1)[0])
        self.assertIn("endPairingMode()", source.split("func connect(", 1)[1].split("manager.connect(", 1)[0])
        self.assertIn("NSWorkspace.screensDidSleepNotification", source)
        self.assertIn(".onDisappear { connection.cancel() }", source)
        self.assertIn("if !on { connection.cancel() }", source)
        self.assertIn('writeSysctlInt("kern.tb710fu_pen_pairing", searching)',
                      (APP / "OPDTelemetryBridge.mm").read_text(encoding="utf-8"))

    def test_manual_search_worker(self):
        driver = (DRIVER / "Tb710fuInputProbe.cpp").read_text(encoding="utf-8")
        parts = [
            r"""
#include <cassert>
#include <cstdint>
#include <cstring>
enum { TB710FU_NVT_OK = 0 };
static bool off;
static uint64_t ns = 123;
static int gChip, failStart, failStop;
static char events[64];
static unsigned logs;
uint64_t now_ns() { return ns; }
bool tb710fu_backlight_is_off() { return off; }
void tb710fu_pen_dock_off() {}
int tb710fu_pen_get(void);
void tb710fu_pen_pairing_set(int);
int tb710fu_nvt_set_pen_pairing(int*, int on) {
    events[logs++] = on ? '2' : '3';
    return on ? failStart : failStop;
}
int tb710fu_nvt_set_pen_support(int*, int on) {
    events[logs++] = on ? '1' : '0';
    return 0;
}
""",
            driver[driver.index("volatile int32_t gPenEnabled"):driver.index("volatile uint32_t gPenFrames")],
            driver[driver.index("void apply_pen_mode()"):driver.index("void pen_submit(")],
            driver[driver.index('extern "C" int tb710fu_pen_get('):driver.index('extern "C" int tb710fu_pogo_get(')].replace('extern "C" ', ''),
            r"""
int main() {
    for (int mode=0; mode<=7; mode++) {
        logs=0; memset(events,0,sizeof events);
        off=true; tb710fu_pen_pairing_set(1); service_pen_pairing();
        off=false; tb710fu_pen_set(0); tb710fu_pen_pairing_set(1);
        service_pen_pairing(); assert(!logs && !tb710fu_pen_pairing_get());
        tb710fu_pen_set(1); apply_pen_mode(); logs=0; memset(events,0,sizeof events);
        failStart = mode==4; failStop = mode==5;
        tb710fu_pen_pairing_set(1);
        if(mode==6) { tb710fu_pen_pairing_set(0); service_pen_pairing(); assert(!logs); continue; }
        service_pen_pairing(); assert(!strcmp(events, "2"));
        if(mode!=4) {
            ns+=29999999999ull; service_pen_pairing();
            assert(!strcmp(events,"2") && tb710fu_pen_pairing_get());
        }
        switch(mode) {
        case 0: ns++; break; // client vanished
        case 1: tb710fu_pen_pairing_set(0); break;
        case 2: off=true; break;
        case 3: tb710fu_pen_set(0); break;
        case 4: break; // command not acknowledged
        case 5: tb710fu_pen_pairing_set(0); break;
        case 7: tb710fu_pen_pairing_set(0); tb710fu_pen_pairing_set(1); break;
        }
        service_pen_pairing();
        assert(!strcmp(events, mode==3 ? "230" : "231"));
        if(mode==7) {
            service_pen_pairing(); assert(!strcmp(events,"2312"));
            tb710fu_pen_pairing_set(0); service_pen_pairing();
            assert(!strcmp(events,"231231"));
        }
        assert(!tb710fu_pen_pairing_get());
        const unsigned before = logs;
        off=false; service_pen_pairing(); assert(logs==before);
    }
}
""",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "pen-pair.cpp"
            src.write_text("\n".join(parts), encoding="utf-8")
            binary = src.with_suffix(".exe")
            subprocess.run([*shlex.split(os.environ.get("CXX", "c++")),
                            *shlex.split(os.environ.get("CXXFLAGS", "")), "-std=c++17",
                            str(src), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
