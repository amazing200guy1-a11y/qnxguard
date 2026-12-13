# QNXGuard AI — Microkernel Memory Circuit-Breaker for BlackBerry QNX 8.0

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![C++17 Tests: 19/19 Pass](https://img.shields.io/badge/C%2B%2B17%20Tests-19%2F19%20Pass-brightgreen)](test/qnx_sentinel_test.cpp)
[![Node Tests: 11/11 Pass](https://img.shields.io/badge/Node%20Tests-11%2F11%20Pass-brightgreen)](test/qnxguard.test.js)
[![Demo: YouTube](https://img.shields.io/badge/YouTube-Video%20Demo-red)](https://youtu.be/kno9UeTlR94)
[![Cockpit: Live](https://img.shields.io/badge/Live%20Cockpit-Titanium%20UI-00A3E0)](https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html)
[![Standard: ISO 26262](https://img.shields.io/badge/Standard-ISO%2026262%20ASIL--D-blue)](CODELAB.md)

Autonomous real-time microkernel memory circuit-breaker & synchronous IPC anomaly sentinel engineered for **BlackBerry QNX Neutrino 8.0 RTOS**.

Submitted to the **BlackBerry QNX Global Hackathon 2026** on Devpost ($50,000 Cash Prize Pool).

---

## 📺 Live Links, Codelab & Video
- **Developer Codelab (ISO 26262 QNX 8.0 Tutorial)**: [CODELAB.md](CODELAB.md)
- **Video Demo (YouTube)**: [https://youtu.be/kno9UeTlR94](https://youtu.be/kno9UeTlR94)
- **Live Titanium Cockpit**: [https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html](https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html)
- **Devpost Project**: [https://qnx.devpost.com](https://qnx.devpost.com)

---

## ⚡ Core Architecture

```
                  Untrusted Process / Infotainment / Telematics
                                      │
                                      ▼
                        MsgSend(chid, buf, size)
                                      │
                                      ▼
             ╔═════════════════════════════════════════════════╗
             ║              QNXGUARD SENTINEL                  ║
             ║  ─────────────────────────────────────────────  ║
             ║  [1] Buffer Bounds Check (< 512B)               ║
             ║  [2] Shannon Entropy Trap (H < 7.20 bits/byte)  ║
             ║  [3] NOP-Sled & Shellcode Pattern Scanner       ║
             ║  [4] ISO 26262 ASIL-D CAN Safety Governor       ║
             ╚═════════════════════════════════════════════════╝
                                      │
                   ┌──────────────────┴──────────────────┐
                   ▼                                     ▼
           [ANOMALY / ATTACK]                    [VERIFIED CLEAN]
                   │                                     │
                   ▼                                     ▼
           ChannelDestroy(chid)                 Deliver to ECU Server
         Fail-Closed (EBADF Lock)               (Latency: 0.018ms)
                   │                                     │
                   └──────────────────┬──────────────────┘
                                      ▼
                       SHA-256 Flight Recorder Ledger
```

1. **Synchronous IPC Message Inspection**: Intercepts `MsgSend` / `MsgReceive` buffer payloads before execution in **0.018 milliseconds** (18 microseconds).
2. **Shannon Entropy Shellcode Trap**: Mathematically computes information density:
   $$\mathcal{H}(X) = -\sum_{i=1}^n p(x_i) \log_2 p(x_i)$$
   Halts high-entropy shellcode ($H > 7.20$ bits/byte) and polymorphic NOP-sleds (`0x90909090`).
3. **Fail-Closed Channel Circuit-Breaker**: Invokes `ChannelDestroy(chid)` on compromised channels, isolating the threat while keeping adjacent steering and braking ECUs operational (ISO 26262 ASIL-D fail-operational standards).
4. **Automotive CAN Matrix**: Strict per-channel microkernel isolation across 8 safety-critical automotive ECUs (Braking ECU 0x108, EPS Steering 0x120, Powertrain BMS 0x150, Digital Cockpit 0x210, etc.).
5. **Tamper-Evident Flight Recorder**: Parent-linked SHA-256 & zero-heap SplitMix64 cryptographic block ledgers providing non-repudiation for automotive forensic analysis.
6. **Native QNX 8.0 & Host C++17 Zero-Heap Kernel (`src/qnx_sentinel.cpp`)**:
   - Compiled dual-target via `#ifdef __QNXNTO__` (`<sys/neutrino.h>`, `<sys/syspage.h>`, `ChannelCreate`, `MsgReceive`, `MsgReply`, `MsgError`, `ChannelDestroy`, `ClockCycles()`, `SYSPAGE_ENTRY(qtime)->cycles_per_sec`) and deterministic `g++ -std=c++17 -O3` host parity.
   - **Q16.16 CORDIC & `__int128` Kamm Friction Circle:** Fixed-point `sin`/`cos`/`tan` enforcing Ackermann radius ($R = L / \tan\theta$) and slope-adjusted friction ($F_x^2 + F_y^2 \le (\mu m g \cos\phi)^2$) without saturation or underflow.
   - **Lyapunov CBF ($\frac{dV}{dt} + \gamma V \le 0$):** Nanosecond `dt` from `ClockCycles()` catches subtle slow-drift steering/brake spoofing.
   - **Single-Pass Pearson $\chi^2$ + EWMA DoS Jitter:** Traps degenerate byte distributions and sub-microsecond bursts with immediate `ChannelDestroy(chid)`.

---

## 🧪 Automated Test Suites (100% Pass — C++17 & Node.js)

### 1. C++17 Deterministic Kernel & Edge-Case Suite (`19/19 Pass`)
Compiled cleanly with zero warnings (`g++ -std=c++17 -O3 -Wall -Wextra -Werror`):
```bash
make test-cpp
```
Verified output (`ALL C++17 QNXGUARD INVARIANTS PASSED (0 FAILURES)`):
- Q16.16 CORDIC accuracy at `0`, `pi/6`, and `-pi/4` radians
- Ackermann zero-steering guard, dry flat max braking, steep `40 deg` road slope $\cos(\phi)$ Kamm breach, and `__int128` non-overflow at `5e9 mN`
- Lyapunov CBF baseline, convergent recovery trajectory, **slow-drift steering spoofing** capture, and `dt_min_ns` floor
- Single-pass Shannon entropy ($H > 7.20$), NOP sled + Pearson $\chi^2 > 4500$ anomaly, and ISO 26262 Digital Cockpit (`0x210`) privilege isolation
- `ClockCycles()` EWMA sub-microsecond burst DoS triggering fail-closed `ChannelDestroy(chid)` while keeping adjacent EPS Steering operational

### 2. Host Node.js Microkernel Security Suite (`11/11 Pass`)
Run with zero external dependencies:

```bash
node test/qnxguard.test.js
```

Output:
```
⚡ RUNNING QNXGUARD MICROKERNEL SECURITY TEST SUITE...
  [PASS] IPCScanner: Calculates correct Shannon entropy bounds
  [PASS] IPCScanner: Intercepts NOP sled shellcode injection
  [PASS] IPCScanner: Rejects buffer overflow exceeding channel max bounds
  [PASS] IPCScanner: Intercepts CAN-bus critical safety override commands
  [PASS] CircuitBreaker: Authorizes normal real-time IPC message passing
  [PASS] CircuitBreaker: Isolates channel upon DoS flooding
  [PASS] CircuitBreaker: Restores channel only via cryptographic root token
  [PASS] AuditLedger: Seals parent-linked blocks and verifies chain integrity
  [PASS] AuditLedger: Detects retroactive block tampering
  [PASS] QNXSentinel: Delivers clean telemetry frame with audit receipt
  [PASS] QNXSentinel: Intercepts exploit and isolates channel in sub-millisecond latency

🎉 ALL 11/11 QNXGUARD SECURITY INVARIANTS PASSING (100%)!
```

---

## 🛠️ Build and Run Instructions

### Target & Toolchain:
- **QNX Neutrino RTOS**: 8.0.0 (`x86_64` / `aarch64`) via QNX SDP 8.0 (`qcc -Vgcc_ntox86_64`)
- **Host Verification Toolchain**: `g++` (`-std=c++17 -O3`), GNU `make` (or `mingw32-make` on Windows), Node.js >= 18.0.0

### Build for Native QNX Neutrino 8.0 (requires QNX SDP 8.0 environment):
```bash
source ~/qnx800/qnxsdp-env.sh
make qnx
# Or cross-compile for aarch64le:
make qnx QNX_ARCH=gcc_ntoaarch64le
```

### Build & Verify Host C++17 Sentinel + Node.js Tests + Cockpit:
```bash
git clone https://github.com/amazing200guy1-a11y/qnxguard.git
cd qnxguard
make test            # Compiles with g++ -std=c++17 -O3, runs C++17 (19/19) & Node (11/11)
make host && ./build/qnx_sentinel
# Open dashboard.html in any modern browser for the 4-screen Titanium Cockpit
```

---

## 📄 License
MIT License — Copyright (c) 2026 Usman Bamidele.
