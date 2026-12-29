// SPDX-License-Identifier: BSD-2-Clause-Patent
// TB710FU standby power contract (P0).
//
// Modeled on the OnePlus Pad 2 Pro Sm8750PowerContract.h, adapted to what
// TB710FU actually runs: there is no kernel s2idle / IOPlatformSleepAction
// PreSleep+PostResume pair here. Sleep is driven by `platform-sleep=1` plus the
// external ArmCpu kext's `armcpu_sleep_board` callbacks, reached from
// IOPMrootDomain's `kIOMessageSystemWillSleep` notification (and, for drivers
// that join the IOPM power tree, `setPowerState(kOff)` before the freeze).
//
// Lifecycle a driver must honor:
//   1. IOPMrootDomain sends kIOMessageSystemWillSleep to sleep/wake interests,
//      then takes power-tree drivers to kOff. Every driver that holds an active
//      RPMh/clock/GDSC/interconnect vote MUST quiesce here.
//   2. ArmCpu's prepareStandby() / checkStandbyPower() poll wake sources at 10 Hz
//      and enter masked standby. No driver work runs between steps 2 and 3.
//      mach_absolute_time() does not advance across the sleep.
//   3. Wake: restoreStandby(), kIOMessageSystemHasPoweredOn, then kOn.
//
// What kOff/quiesce means:
//   - Stop DMA, scanning, periodic workers and interrupt-driven traffic owned
//     by the driver; disable GIC interrupts except its designated wake line.
//   - Withdraw every active RPMh / clock / GDSC / BWMON vote listed in
//     withdrawMask, down to the APPS RSC sleep-set floor. A single active CX or
//     DDR bandwidth vote left in place keeps those rails up for the whole sleep
//     -- that is the difference between "can sleep" and "CX collapsed".
//   - Never touch a register block whose clocks were just gated (e.g. DWC3
//     QSCRATCH with glue clocks off resets the SoC).
//   - Wake sources (power key PON, Hall cover GPIO, RTC alarm, USB-C insert)
//     belong to the kernel/ArmCpu; drivers only keep the floor in retainMask.
//
// This header is a pure C++17 specification (no IOKit) so the host audit tool
// parses kRules as the single source of truth. See
// tools/tb710fu_sleep_contract_audit.py and docs/POWER_STANDBY_P0.md.
#ifndef TB710FU_POWER_CONTRACT_H
#define TB710FU_POWER_CONTRACT_H

#include <cstddef>
#include <cstdint>

namespace TbPowerContract {

// Domains a driver can hold active votes on. SM8650 resource names and APPS RSC
// DRV-2 TCS offsets must be derived from the board's stock DTS + cmd-db; this
// contract names the *domains*, never invents register addresses.
constexpr uint32_t kCX         = 1u << 0;  // companion / APPS CX rail vote
constexpr uint32_t kMX         = 1u << 1;  // MX rail (GPU / camera / media)
constexpr uint32_t kMMCX       = 1u << 2;  // MMCX / UFS / high-speed domain
constexpr uint32_t kDdrBw      = 1u << 3;  // DDR / LLCC bandwidth (BWMON)
constexpr uint32_t kL3         = 1u << 4;  // L3 / LLCC vote
constexpr uint32_t kGpu        = 1u << 5;  // GPU GDSC + clock vote
constexpr uint32_t kPcie0      = 1u << 6;  // PCIe0 rail / link (WCN7850)
constexpr uint32_t kUsb3       = 1u << 7;  // QMP USB3 PHY + DWC3 GDSC
constexpr uint32_t kLpass      = 1u << 8;  // LPASS / ADSP GDSC + clocks
constexpr uint32_t kWcn        = 1u << 9;  // WCN / BT radio rails
constexpr uint32_t kCam        = 1u << 10; // camera / Iris / UVC rails
constexpr uint32_t kDisplay    = 1u << 11; // DPU / DSI / backlight
constexpr uint32_t kTouch      = 1u << 12; // NT36532 SPI + touch scan
constexpr uint32_t kPogo       = 1u << 13; // Pogo keyboard / pen dock
constexpr uint32_t kCpuFreq    = 1u << 14; // EPSS / CPU frequency floor

// Allowed floors that may remain while asleep (owned by kernel/ArmCpu).
constexpr uint32_t kWakeGpio   = 1u << 20; // power key PON + Hall cover latch
constexpr uint32_t kRtcAlarm   = 1u << 21; // RTC timed wake
constexpr uint32_t kUsbDetect  = 1u << 22; // USB-C insert / charger detect
constexpr uint32_t kRamRetain  = 1u << 23; // DDR self-refresh + minimal CX floor

enum class Hook : uint8_t {
    SleepWakeInterest, // registerSleepWakeInterest(kIOMessageSystemWillSleep)
    PowerTree,         // registerPowerDriver + setPowerState(kOff)
    CallbackOnly,      // called from Tb710fuInput's standbyNotice
};

struct DriverRule {
    const char *driver;
    Hook requiredHook;
    uint32_t withdrawMask;
    uint32_t retainMask;
    const char *note;
};

// One rule per driver that votes on or clocks a power domain. The audit tool
// parses this exact initializer list; keep the literal format.
constexpr DriverRule kRules[] = {
    {"Tb710fuInput",   Hook::SleepWakeInterest, kDisplay | kTouch | kPogo,
                       kWakeGpio | kRtcAlarm | kRamRetain,
                       "standbyNotice owns system-wide quiesce; also drop its own backlight/touch/Pogo votes"},
    {"Tb710fuWifi",    Hook::SleepWakeInterest, kWcn | kPcie0 | kDdrBw,
                       kRamRetain,
                       "wifiSleepNotice stops radio; must also withdraw PCIe0 rail/clock and BWMON votes"},
    {"Tb710fuAdsp",    Hook::SleepWakeInterest, kLpass | kCX | kDdrBw,
                       kRamRetain,
                       "GLINK/battmgr idle must not keep LPASS/CX active; keep SMEM retention only"},
    {"Tb710fuAudio",   Hook::SleepWakeInterest, kLpass | kCX | kDdrBw,
                       0u,
                       "AW88461 + AudioReach DMA and ADSP votes must be released before sleep"},
    {"Tb710fuA750",    Hook::SleepWakeInterest, kGpu | kMX | kCX | kDdrBw | kL3,
                       kRamRetain,
                       "GPU slumber + host CX/MX/DDR/BWMON votes; keep floor only if scanout active"},
    {"Tb710fuIris",    Hook::SleepWakeInterest, kCam | kMX | kDdrBw,
                       0u,
                       "Iris33 clock/GDSC and video DMA votes must be dropped"},
    {"Tb710fuCamera",  Hook::SleepWakeInterest, kCam | kMX | kDdrBw,
                       0u,
                       "auto-enabled (+18s) UVC/camera slice must be powered down"},
    {"Tb710fuOtg",     Hook::SleepWakeInterest, kUsb3 | kPcie0 | kCX,
                       kUsbDetect,
                       "QMP USB3 PHY + DWC3 GDSC; preserve only insert detect"},
    {"Tb710fuUsbCdc",  Hook::SleepWakeInterest, kCX | kMMCX,
                       kUsbDetect,
                       "default tb710fu-cdc=1 debug console; gate CDC rails, keep insert detect"},
    {"Tb710fuBluetooth", Hook::SleepWakeInterest, kWcn | kCX,
                       0u,
                       "WCN7850 BT rail/clock votes"},
    {"Tb710fuSensors", Hook::SleepWakeInterest, kCX,
                       0u,
                       "ALS/IMU polling must stop; no active CX vote"},
    {"GopDisplay",     Hook::CallbackOnly, kDisplay | kMX | kDdrBw,
                       kRamRetain,
                       "tb710fu_gop_sleep_suspend stops scanout; DPU/DSI/BWMON votes to floor"},
    {"Tb710fuCpuFreq", Hook::SleepWakeInterest, kCpuFreq | kL3 | kDdrBw,
                       kRamRetain,
                       "EPSS frequency floor, L3 and DDR bandwidth votes to sleep-set floor"},
};

constexpr size_t ruleCount() { return sizeof(kRules) / sizeof(kRules[0]); }

inline const DriverRule *ruleFor(const char *driver)
{
    if (driver == nullptr) return nullptr;
    for (size_t i = 0; i < ruleCount(); ++i) {
        const char *a = kRules[i].driver;
        const char *b = driver;
        while (*a && *b && *a == *b) { ++a; ++b; }
        if (*a == '\0' && *b == '\0') return &kRules[i];
    }
    return nullptr;
}

constexpr bool mustWithdraw(const DriverRule &rule, uint32_t domain)
{
    return (rule.withdrawMask & domain) != 0u && (rule.retainMask & domain) == 0u;
}


} // namespace TbPowerContract

#endif
