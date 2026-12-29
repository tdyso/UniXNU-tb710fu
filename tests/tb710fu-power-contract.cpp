// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host checks for the TB710FU standby power contract specification.
#include "Tb710fuPowerContract.h"

#include <cstdio>
#include <cstdlib>
#include <unordered_map>
#include <unordered_set>

using namespace TbPowerContract;

static void require(bool ok, const char *what)
{
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        std::exit(1);
    }
}

int main()
{
    require(ruleCount() == 13, "expected 13 driver rules");
    const uint32_t domains[] = {
        kCX, kMX, kMMCX, kDdrBw, kL3, kGpu, kPcie0, kUsb3, kLpass, kWcn,
        kCam, kDisplay, kTouch, kPogo, kCpuFreq,
        kWakeGpio, kRtcAlarm, kUsbDetect, kRamRetain,
    };
    std::unordered_set<uint32_t> bits;
    for (uint32_t v : domains) {
        require(v != 0u && (v & (v - 1u)) == 0u, "domain is a single bit");
        require(bits.insert(v).second, "unique domain bit");
    }
    std::unordered_set<const char *> names;
    for (size_t i = 0; i < ruleCount(); ++i) {
        const auto &r = kRules[i];
        require(r.driver != nullptr && r.note != nullptr, "rule strings present");
        require(names.insert(r.driver).second, "unique driver rule");
        require((r.withdrawMask & r.retainMask) == 0u, "withdraw and retain masks disjoint");
        require(ruleFor(r.driver) == &r, "ruleFor roundtrip");
    }
    require(ruleFor("NoSuchDriver") == nullptr, "unknown driver lookup");
    require(ruleFor(nullptr) == nullptr, "null driver lookup");

    const auto *wifi = ruleFor("Tb710fuWifi");
    require(wifi != nullptr, "wifi rule exists");
    require(mustWithdraw(*wifi, kPcie0), "wifi must withdraw PCIe0");
    require(mustWithdraw(*wifi, kWcn), "wifi must withdraw WCN");
    require(!mustWithdraw(*wifi, kRamRetain), "wifi may keep RAM retention floor");

    const auto *input = ruleFor("Tb710fuInput");
    require(input != nullptr && mustWithdraw(*input, kDisplay), "input must withdraw display");
    require(!mustWithdraw(*input, kWakeGpio), "input keeps wake GPIO floor");

    std::puts("tb710fu_power_contract: OK");
    return 0;
}
