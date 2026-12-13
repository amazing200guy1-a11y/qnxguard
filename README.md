# QNXGuard AI — Zero-Trust IPC Firewall & Lyapunov Safety Kernel for QNX 8.0

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI: C++17 & Node](https://github.com/amazing200guy1-a11y/qnxguard/actions/workflows/ci.yml/badge.svg)](https://github.com/amazing200guy1-a11y/qnxguard/actions/workflows/ci.yml)
[![C++17 Tests: 19/19 Pass](https://img.shields.io/badge/C%2B%2B17%20Tests-19%2F19%20Pass-brightgreen)](test/qnx_sentinel_test.cpp)
[![Node Tests: 11/11 Pass](https://img.shields.io/badge/Node%20Tests-11%2F11%20Pass-brightgreen)](test/qnxguard.test.js)
[![Demo: YouTube](https://img.shields.io/badge/YouTube-Video%20Demo-red)](https://youtu.be/kno9UeTlR94)
[![Cockpit: Live](https://img.shields.io/badge/Live%20Cockpit-Titanium%20UI-00A3E0)](https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html)
[![Codelab: ISO 26262](https://img.shields.io/badge/Best%20Codelab-ISO%2026262%20Guide-blue)](CODELAB.md)

**Stop a hacked car screen or telematics modem from hijacking brakes and steering — inside the QNX 8.0 microkernel, in microseconds.**

QNXGuard stands directly between QNX Neutrino 8.0 client processes and safety-critical ECU actuators (`MsgSend` / `MsgReceive` / `MsgReply` / `ChannelDestroy`). Using zero-heap-allocation C++17 fixed-point math (`Q16.16` CORDIC, `__int128` Kamm friction physics, Lyapunov Control Barrier Functions, single-pass Shannon + Pearson $\chi^2$ inspection, and `ClockCycles()` EWMA DoS detection), it drops compromised channels fail-closed while keeping healthy braking and steering operational.

- **Developer Codelab (Step-by-Step ISO 26262 Tutorial):** [CODELAB.md](CODELAB.md)
- **Live Titanium Cockpit:** https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html
- **Video Demo (YouTube):** https://youtu.be/kno9UeTlR94
- **Devpost Submission:** https://qnx.devpost.com

---

## The Problem in 10 Seconds

1. **Connected vehicle surfaces are untrusted:** Modern cars and robots run infotainment (`0x210`), cellular telematics (`0x240`), and OTA updaters (`0x310`) alongside safety-critical braking (`0x108`) and steering (`0x120`).
2. **Static limits miss physical and slow-drift attacks:** An attacker can stay *under* static size/rate limits while subtly drifting steering angles over time (**slow-drift spoofing**), commanding hard braking on a steep $40^\circ$ downhill slope where tire grip drops by $\cos(\phi)$, or blasting encrypted shellcode payloads across QNX IPC.
3. **QNXGuard stops all four mathematically before actuation:** Every IPC frame is verified in **sub-millisecond latency** (`O(N)` single pass, zero `malloc`/`new`) across physics stability, information theory, and microkernel timing — and a single poisoned channel is torn down via `ChannelDestroy(chid)` (`EBADF`) without stalling the rest of the vehicle.

---

## Hackathon Track Dominance (BlackBerry QNX Global Hackathon 2026)

| Track / Bonus Award | How QNXGuard Directly Solves It | Code Proof |
| :--- | :--- | :--- |
| **Automotive & Mobility** *(Primary Track)* | Enforces Ackermann steering geometry, slope-adjusted **Kamm friction circle** ($\cos\phi$), 8-ECU CAN privilege separation (`0x108`–`0x310`), and ISO 26262 ASIL-D fail-operational isolation. | [qnx_sentinel.cpp](src/qnx_sentinel.cpp) |
| **Low-level Software** | Dual-target `#ifdef __QNXNTO__` kernel IPC firewall (`ChannelCreate`, `MsgReceive`, `MsgReply`, `MsgError`, `ChannelDestroy`, `ClockCycles()`), zero heap allocation, single-pass $\mathcal{H} + \chi^2$ + EWMA DoS filter. | [qnx_sentinel.hpp](src/qnx_sentinel.hpp) |
| **Robotics & Medical** | **Lyapunov Control Barrier Function** ($\frac{dV}{dt} + \gamma V \le 0$) with nanosecond `dt` catches smooth actuator drift spoofing in mobile robots, surgical arms, and autonomous platforms. | [qnx_sentinel_test.cpp](test/qnx_sentinel_test.cpp) |
| **Developer Tooling & Host Tools** | Dual-target `Makefile` + deterministic host C++17 HAL parity lets engineers validate QNX 8.0 physics and IPC invariants on standard `g++` + Titanium Cockpit without hardware delays. | [Makefile](Makefile) |
| **Best Codelab & Best QNX Tech** *(Bonus Awards)* | Step-by-step ISO 26262 guide (`CODELAB.md`), `mlockall`/`SCHED_FIFO`, `procmgr_ability()` least-privilege sandbox, `_PULSE_CODE_DISCONNECT` pulse cleanup, `ClockCycles()`, and [qnxguard.slm](qnxguard.slm) boot manifest. | [CODELAB.md](CODELAB.md) |

---

## Core Architecture Diagram

```mermaid
flowchart TD
    A["Untrusted Client / Infotainment CAN >= 0x210"] -->|"MsgSend(coid, frame)"| B["QNXGuard IPC Firewall (MsgReceive on chid)"]
    B --> C["1. ClockCycles() EWMA DoS Filter: Inter-arrival dt < 1 us?"]
    C -->|"Clean Period"| D["2. Single-Pass O(N) Scanner: Shannon H > 7.20, Pearson Chi^2, Exploit/FFI"]
    D -->|"Clean Payload"| E["3. Q16.16 CORDIC & __int128 Kamm Circle: Fx^2 + Fy^2 <= (mu*m*g*cos(phi))^2"]
    E -->|"Inside Grip"| F["4. Lyapunov CBF: (dV/dt) + gamma * V <= 0 via nanosecond dt"]
    F -->|"Safe & Stable"| G["MsgReply(EOK) -> Deliver to ECU Server (ABS/EPS Intact)"]
    C -->|"Burst Flood"| H["ChannelDestroy(chid) + MsgError(EBADF) -> Single-Channel Isolation"]
    D -->|"Shellcode / FFI Breach"| H
    E -->|"Skid / Slope Breach"| H
    F -->|"Slow-Drift Spoof"| H
    G --> I["Tamper-Evident Audit Ledger (SplitMix64 / SHA-256 Chain)"]
    H --> I
```

---

## Complete Mathematical Formulations

Every invariant below runs in **zero-heap, fixed-width C++17** inside [`src/qnx_sentinel.cpp`](src/qnx_sentinel.cpp):

### 1. Q16.16 CORDIC Trigonometry, Ackermann & Slope-Adjusted Kamm Circle
20 shift-add CORDIC iterations in Q2.30 (rounded to Q16.16) compute $(\sin, \cos, \tan)$ with pole guards so straight driving ($\theta \to 0$) never divides by zero:

$$R = \frac{L}{\tan(\theta)}, \qquad F_y = \frac{m v^2 \tan(\theta)}{L}$$

To avoid `sqrt` approximations or `int64_t` overflow when squaring large forces, forces are scaled to milliNewtons and compared in **128-bit integer precision (`__int128`)**:

$$F_x^2 + F_y^2 \le \left(\mu \cdot m \cdot g \cdot \cos(\phi)\right)^2$$

A braking command that fits flat-ground dry grip ($12\text{ kN} < 15.0\text{ kN}$) is automatically blocked on a $40^\circ$ downhill slope ($\cos(40^\circ) \approx 0.766$, shrinking available friction to $11.49\text{ kN}$).

### 2. Lyapunov Control Barrier Function (CBF) with Nanosecond `dt`
Using exact hardware cycle deltas $\Delta t_{\text{ns}} = \max\!\left(\frac{\Delta C \cdot 10^9}{\text{cycles\_per\_sec}},\, \Delta t_{\min}\right)$, normalized quadratic error energy $V(\mathbf{x})$ enforces exponential stability:

$$V(\mathbf{x}) = \frac{1}{2}\left[\left(\frac{\theta - \theta_{\text{ref}}}{\theta_0}\right)^2 + \left(\frac{F_x - F_{x,\text{ref}}}{F_0}\right)^2\right], \qquad \frac{V(t_k) - V(t_{k-1})}{\Delta t} + \gamma V(t_k) \le \epsilon_{\text{cbf}}$$

### 3. Single-Pass Information Theory (Shannon Entropy & Pearson $\chi^2$)
A single $O(N)$ pass over `std::array<uint32_t, 256>` computes both information density and distribution skew ($E = N / 256$):

$$\mathcal{H}(X) = -\sum_{i=0}^{255} p(x_i)\log_2 p(x_i), \qquad \chi^2 = \sum_{i=0}^{255} \frac{(O_i - E)^2}{E}$$

### 4. `ClockCycles()` EWMA Inter-Arrival DoS Jitter Filter
Tracks exponentially weighted arrival period and jitter deviation ($\alpha = 0.25$):

$$\bar{\Delta t}_k = \alpha \Delta t_k + (1 - \alpha)\bar{\Delta t}_{k-1}, \qquad J_k = \alpha\left|\Delta t_k - \bar{\Delta t}_{k-1}\right| + (1 - \alpha)J_{k-1}$$

Sustained sub-microsecond bursts ($\Delta t_k < 1000\text{ ns}$) immediately invoke `ChannelDestroy(chid)`.

---

## Try It in Two Minutes

| Step | What to Run / Open | What You Will Observe |
| :---: | :--- | :--- |
| **1** | `make test` *(or `mingw32-make test` on Windows)* | Compiles `src/qnx_sentinel.cpp` (`-std=c++17 -O3 -Wall -Wextra -Werror`) and passes **19/19 C++17 math/safety invariants** + **11/11 Node.js tests**. |
| **2** | `make host && ./build/qnx_sentinel` | Runs the live host IPC loop via `ChannelCreate` / `MsgReceive` / `MsgReply`, printing live Kamm %, Shannon $H$, Pearson $\chi^2$, and cryptographic audit digest. |
| **3** | Open [dashboard.html](https://amazing200guy1-a11y.github.io/qnxguard/dashboard.html) | Explore the 5-screen **Titanium Aerospace Cockpit** (IPC Sentinel, CAN Matrix, Entropy Lab, Flight Recorder Chain, and **Physics &amp; CBF Safety Lab**). |

---

## Verified Today vs. Current Boundary

| Verified Locally (`19/19` C++17 + `11/11` Node.js) | Current Boundary |
| :--- | :--- |
| Full C++17 4-domain kernel compiled with `g++ 16.2.0` (`-std=c++17 -O3 -Wall -Wextra -Werror`) passing **19/19** edge-case tests (`CORDIC`, steep `40 deg` slope Kamm skid, `__int128` overflow guard, slow-drift Lyapunov CBF, $\chi^2$, and `400 ns` burst `ChannelDestroy`) | Native QNX cross-compilation (`make qnx` -> `qcc -Vgcc_ntox86_64`) targets QNX SDP 8.0 and was authored cleanly against `<sys/neutrino.h>` / `<sys/syspage.h>`, awaiting execution on a QNX SDP 8.0 / QEMU target host |
| All **11/11** Node.js microkernel invariants (`node test/qnxguard.test.js`) passing cleanly alongside untouched `dashboard.html` | Browser Titanium Cockpit runs interactive JS simulation rather than live WebSocket streaming from a QNX target VM |

---

## Build and Run Instructions

### Native QNX Neutrino 8.0 Build (requires QNX SDP 8.0)
```bash
source ~/qnx800/qnxsdp-env.sh
make qnx
# Or target aarch64le:
make qnx QNX_ARCH=gcc_ntoaarch64le
```

### Host C++17 + Node.js Verification Build
```bash
git clone https://github.com/amazing200guy1-a11y/qnxguard.git
cd qnxguard
make test            # Windows MinGW: mingw32-make test
make host && ./build/qnx_sentinel
```

---

## License
MIT License — Copyright (c) 2026 Usman Bamidele.
