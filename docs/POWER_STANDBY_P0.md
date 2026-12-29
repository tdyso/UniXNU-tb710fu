# Standby Power P0: Measurement & Vote-Withdrawal Contract

This is the first phase of the standby-power work inspired by `yzddmr6/onepluspad-2pro-macos`
(`Sm8750PowerContract.h` + `tools/read-sleep-forensics.py`). It intentionally changes **no driver
logic**: first make CX collapse measurable, then define what every driver owes at sleep.

**Verified stage**: host-side only (`scripts/run-host-tests.py`). No TB710FU hardware measurement
has been performed yet; all device numbers below are placeholders to be filled by the procedure in §2.

## 1. What P0 adds

| File | Role |
|---|---|
| `tools/tb710fu_sleep_forensics.py` | Parses `pmset -g log`, `pmset -g batt` / `ioreg AppleSmartBattery`, and kernel `TB710FU Standby:` / `resume entries=` lines; computes discharge slope (%/h, mW, charge gaps), wake-reason histogram and optional config-driven RPMh counter deltas. |
| `package/Tb710fuPowerContract.h` | Pure C++17 specification of 19 vote domains, 3 hook types and 13 driver rules (what each driver must withdraw at sleep and what floor it may keep). No IOKit, no invented MMIO addresses. |
| `tools/tb710fu_sleep_contract_audit.py` | Parses `kRules` as single source of truth and audits `package/` for sleep hooks, quiesce actions and active vote sites. `--check` guards contract structural integrity. |
| `tests/test_tb710fu_sleep_forensics.py`, `tests/tb710fu-power-contract.cpp`, `tests/test_tb710fu_sleep_contract_audit.py` | Host tests; wired into `scripts/run-host-tests.py`. |

## 2. Hardware measurement protocol (on TB710FU, macOS 27.3)

### 2.1 Baseline overnight run (8–12 h, no kernel changes)

**Important**: user-space processes are frozen while macOS sleeps. A `for ...; sleep 300; done`
sampling loop therefore produces **no samples during sleep** and is misleading; do not use it.
`summarize_curve` fits a slope from any two discharge samples at least 30 minutes apart
(`min_span_s = 1800`), so one sample before sleep and one immediately after wake is enough for a
valid overnight rate. Repeat across several sleep cycles to accumulate more points.

```sh
# on the tablet, before sleep: unplug the charger, note boot-args / Wi-Fi / BT / cover state
python3 tools/tb710fu_sleep_forensics.py --live \
    --samples-csv ~/tb710fu-discharge.csv \
    --output ~/tb710fu-before.json

# close the cover / let it idle to sleep for 8-12 h; do not plug in power
# immediately after wake:
python3 tools/tb710fu_sleep_forensics.py --live \
    --samples-csv ~/tb710fu-discharge.csv \
    --output ~/tb710fu-overnight.json
```

`--live` appends both `pmset -g batt` and `ioreg AppleSmartBattery` snapshots (coalesced when taken
within the same second). If you want intermediate points, take one snapshot at each natural wake,
or schedule a `launchd` `StartCalendarInterval` job (macOS runs missed calendar jobs on wake).

**Offline shell-capture mode** (recommended if Python `subprocess.Popen` fails on this UniXNU port
with `OSError: [Errno 9] Bad file descriptor`): capture the raw command outputs in the shell and
let the tool parse files only, with zero subprocess calls. File mtimes are used as sample times.

```sh
# before sleep
pmset -g log > ~/b.before.pmset.log
pmset -g batt > ~/b.before.batt.txt
ioreg -r -c AppleSmartBattery -l > ~/b.before.ioreg.txt
log show --last=12h --style=compact \
  --predicate "eventMessage CONTAINS 'TB710FU Standby' OR eventMessage CONTAINS 'resume entries='" \
  > ~/b.before.standby.log

# ... sleep 8-12 h ...

# immediately after wake (same four commands, .after.* names), then:
python3 tools/tb710fu_sleep_forensics.py \
  --pmset-log ~/b.after.pmset.log \
  --standby-log ~/b.after.standby.log \
  --pmset-batt-file ~/b.before.batt.txt --pmset-batt-file ~/b.after.batt.txt \
  --ioreg-file ~/b.before.ioreg.txt --ioreg-file ~/b.after.ioreg.txt \
  --output ~/tb710fu-overnight.json
```

Record alongside it: start/end capacity, room temperature, Wi-Fi/BT on/off, cover closed vs open,
and whether `tb710fu-cdc=1` / `tb710fu-cam=1` were active. A healthy CX-collapsed s2idle target is
in the ~2% / night range (OnePlus SM8750 reference); treat anything materially higher as a signal
to find the remaining active voter, not as a driver rewrite trigger.

What the report tells you:

- `discharge.percent_per_hour` / `mean_battery_mw`: ground-truth power proxy; charge gaps are
  excluded so a mid-test plug-in does not corrupt the fit.
- `sleep.dark_wake_count` / `wake_reasons`: unscheduled dark wakes keep CX alive.
- `standby.max_spurious`, `max_masked`, `max_cpu_off_failures`: ArmCpu interrupt-storm / sleep-entry
  failures from `TB710FU Standby:` and `resume entries=` kernel lines.
- `rpmh.status = unavailable` is expected until §2.2 is completed.

### 2.2 Discovering the SM8650 RPMh sleep counters

Do **not** copy SM8750 offsets from the OnePlus project. On the TB710FU device:

1. From the stock Android kernel DTS / `cmd-db` for this SM8650Q-AB board, locate the AOP and
   APPS RSC (`DRV-2`) register bases and the TCS / sleep-set replay counter registers for the
   `CX`, `MX`, `MMCX` and `DDR` resources. Note the counter width and bit mask.
2. Add a read-only MMIO dump path to the existing CDC/debug shell or a dedicated diagnostic kext
   that exports those raw DWORDs while asleep is *not* required — a snapshot before sleep and
   immediately after wake is enough, because the counters persist across the sleep cycle.
3. Pin the discovered offsets in a JSON map (example shape, **not** real addresses):

   ```json
   {
     "version": 1,
     "region": "APPS_RSC_DRV2",
     "endian": "little",
     "counters": {
       "cxsd": {"offset": "0x...", "size": 4, "mask": "0xffffffff"},
       "ddr":  {"offset": "0x...", "size": 4, "mask": "0xffffffff"},
       "aosd": {"offset": "0x...", "size": 4, "mask": "0xffffffff"}
     }
   }
   ```

4. Run before sleep (`--output before.json`), wake once, run after sleep with
   `--rpmh-map map.json --rpmh-dump dump.bin --rpmh-baseline before.json`.
   **CX collapse criterion**: `cxsd` and `ddr` sleep-set counters increment while the active
   counters do not; zero increments mean the APPS RSC never replayed its sleep set, i.e. some
   driver still holds an active CX/DDR vote.

Without this map the tool reports `RPMh: unavailable` rather than guessing a register.

## 3. The vote-withdrawal contract

`package/Tb710fuPowerContract.h` adapts `Sm8750PowerContract.h` to what this tree actually runs:
`platform-sleep=1` + external ArmCpu kext (`armcpu_sleep_board`), with `kIOMessageSystemWillSleep`
and `setPowerState(kOff)` as the quiesce entry points. There is **no** kernel s2idle
`IOPlatformSleepAction` PreSleep/PostResume pair here, so a driver that cannot drop its CX vote
inside `kIOMessageSystemWillSleep` is a contract gap (potential P2 kernel work).

Every driver holding an active RPMh / clock / GDSC / BWMON vote must, at sleep:

- stop DMA / scanning / periodic workers and disable non-wake GIC interrupts;
- withdraw all domains in its `withdrawMask` down to the APPS RSC sleep-set floor;
- keep only `retainMask` floors (wake GPIO, RTC alarm, USB-C insert detect, DDR self-refresh);
- never touch a register block whose clocks were just gated (e.g. DWC3 QSCRATCH with glue clocks
  off resets the SoC).

### 3.1 Current audit baseline

`python3 tools/tb710fu_sleep_contract_audit.py` — 13 rules, 19 domains, `COVERED: 3`,
`MISSING_HOOK: 10`:

| Driver | Required hook | Status | Notable vote sites |
|---|---|---|---|
| `Tb710fuInput` | `registerSleepWakeInterest` | COVERED | backlight/touch/Pogo quiesce in `standbyNotice` |
| `Tb710fuWifi` | `registerSleepWakeInterest` | COVERED | `wifiSleepNotice` stops radio; PCIe0 rail withdrawal unverified |
| `GopDisplay` | `CallbackOnly` | COVERED | `tb710fu_gop_sleep_suspend` from `standbyNotice` |
| `Tb710fuAdsp` | `registerSleepWakeInterest` | MISSING_HOOK | RPMh / LPASS / GLINK |
| `Tb710fuAudio` | `registerSleepWakeInterest` | MISSING_HOOK | AudioReach / ADSP votes |
| `Tb710fuA750` | `registerSleepWakeInterest` | MISSING_HOOK | RPMh / GDSC / BWMON / GPU floor |
| `Tb710fuIris` | `registerSleepWakeInterest` | MISSING_HOOK | Iris33 clocks / GDSC |
| `Tb710fuCamera` | `registerSleepWakeInterest` | MISSING_HOOK | UVC nub has `setPowerState`, system sleep not wired |
| `Tb710fuOtg` | `registerSleepWakeInterest` | MISSING_HOOK | QMP USB3 PHY / DWC3 GDSC |
| `Tb710fuUsbCdc` | `registerSleepWakeInterest` | MISSING_HOOK | defines `tb710fu_cdc_sleep_suspend`, called by `standbyNotice` |
| `Tb710fuBluetooth` | `registerSleepWakeInterest` | MISSING_HOOK | WCN / BT rails |
| `Tb710fuSensors` | `registerSleepWakeInterest` | MISSING_HOOK | ALS/IMU polling |
| `Tb710fuCpuFreq` | `registerSleepWakeInterest` | MISSING_HOOK | EPSS / L3 / DDR BWMON |

**What the static audit proves**: whether a driver is reachable from the system sleep path and has
quiesce actions in its sources. **What it does not prove**: that active RPMh votes are actually
withdrawn — that requires the §2.2 counters plus the overnight curve. `COVERED` is therefore a
necessary condition, not a certificate of CX collapse.

Release boot-args baseline from `board.toml`: `tb710fu-cdc=1 adsp=2 battery=1 wifi=5 bt=4`
(`platform-sleep=1` comes from the device boot config). The two always-on consumers
`tb710fu-cdc=1` and camera `+18s` auto-enable are P1 levers; leave them untouched until P0 data
confirms where the power goes.

## 4. Gate to P1

Proceed to the P1 changes (收敛默认 boot-args、Wi-Fi PCIe0 电源域、全驱动 `kOff` 撤票) only after:

1. one complete 8–12 h discharge curve with wake-reason and ArmCpu counter summary;
2. the SM8650 RPMh counter map populated, with before/after deltas for at least one sleep cycle;
3. the dominant wake reason or non-collapsed counter identified.

Re-run `python3 scripts/run-host-tests.py` after any contract or driver change.
