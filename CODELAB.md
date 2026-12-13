# Building an ISO 26262 QNX 8.0 Lyapunov & Trigonometric IPC Firewall

**Difficulty:** Intermediate · **Duration:** ~35 minutes · **Target:** BlackBerry QNX Neutrino 8.0 (`qcc -Vgcc_ntox86_64`) & Host C++17 (`g++ -std=c++17 -O3`)

In this Codelab, you will build and verify **QNXGuard**, a zero-heap-allocation C++17 microkernel IPC circuit-breaker that defends safety-critical automotive Electronic Control Units (ECUs) on **BlackBerry QNX Neutrino 8.0 RTOS** using:
1. Native synchronous IPC primitives (`ChannelCreate`, `MsgReceive`, `MsgReply`, `MsgError`, `ChannelDestroy`) and `ClockCycles()` nanosecond calibration.
2. **Q16.16 CORDIC fixed-point trigonometry** and **`__int128` squared-force Kamm friction circle** checks.
3. A **Lyapunov Control Barrier Function (CBF)** ($\dot{V} + \gamma V \le 0$) to trap slow-drift spoofing.
4. **Single-pass Shannon entropy + Pearson $\chi^2$ + `ClockCycles()` EWMA DoS** isolation.

---

## Prerequisites & Architecture Overview

You only need **QNX SDP 8.0** (for target hardware/QEMU) or a standard **C++17 compiler (`g++`) + Node.js >= 18** (for deterministic host verification).

```text
  Untrusted Process / TCU / Infotainment (CAN >= 0x210)
                         │
                   MsgSend(coid, frame)
                         ▼
       ┌───────────────────────────────────────────┐
       │     QNXGuard C++17 Zero-Heap Firewall     │
       │  1. ClockCycles() EWMA DoS Jitter Check   │
       │  2. Single-Pass H > 7.20 & Pearson Chi^2  │
       │  3. Q16.16 CORDIC + __int128 Kamm Circle  │
       │  4. Lyapunov CBF (dV/dt + gamma * V <= 0) │
       └─────────────────┬─────────────────────────┘
             ┌───────────┴───────────┐
        [VIOLATION]               [SAFE]
             ▼                       ▼
     MsgError(EBADF)          MsgReply(EOK)
   ChannelDestroy(chid)     ECU Continues (ASIL-D)
```

> **ISO 26262 ASIL-D Rule:** Every check inside `QnxSentinelEngine::process_frame` uses fixed stack storage (`std::array`) and `noexcept` execution — **zero `malloc`/`new` calls** on the real-time IPC path.

---

## Step 1: Dual-Target QNX Neutrino 8.0 HAL (`#ifdef __QNXNTO__`)

Open [`src/qnx_sentinel.hpp`](src/qnx_sentinel.hpp) and [`src/qnx_sentinel.cpp`](src/qnx_sentinel.cpp). Notice how we isolate platform syscalls cleanly inside `qnxguard::qnx_hal`:

```cpp
#ifdef __QNXNTO__
#include <sys/neutrino.h>
#include <sys/syspage.h>
#endif

uint64_t sample_clock_cycles() noexcept {
#ifdef __QNXNTO__
    return ClockCycles();
#else
    // Host C++17 deterministic steady_clock / mock-cycle parity
    return steady_ns();
#endif
}

uint64_t cycles_per_second() noexcept {
#ifdef __QNXNTO__
    return SYSPAGE_ENTRY(qtime)->cycles_per_sec;
#else
    return 1000000000ULL;
#endif
}
```

When compiled with `qcc -Vgcc_ntox86_64 -D__QNXNTO__`, the IPC loop calls real QNX kernel traps:
- `ChannelCreate(0)` opens a synchronous receive channel.
- `MsgReceive(chid, &out_frame, sizeof(out_frame), &info)` blocks with sub-millisecond wakeup.
- On pass, `MsgReply(rcvid, EOK, &decision, sizeof(decision))` commits the telemetry frame.
- On critical violation, `ChannelDestroy(chid)` + `MsgError(rcvid, EBADF)` enforces **fail-closed isolation** on that single channel while neighboring braking/steering channels stay operational (ISO 26262 **Freedom From Interference**).

---

## Step 2: Q16.16 CORDIC Trigonometry & Overflow-Safe Kamm Friction Circle

Automotive safety loops often avoid standard `libm` floating-point calls or restrict dynamic table lookups. In `src/qnx_sentinel.cpp`, `cordic_sin_cos_tan(angle_rad_q16)` performs **20 shift-add iterations** in Q2.30 internal fixed-point and rounds back to Q16.16 (`65536 = 1.0`):

1. **Ackermann Turning Radius:**
   $$R = \frac{L}{\tan(\theta)}$$
   A zero-angle guard (`|tan_q16| < 32`) prevents division by zero when driving straight ($F_y = 0$).
2. **Slope-Adjusted Kamm Friction Circle (No Saturation):**
   Road pitch $\phi$ reduces normal load by $\cos(\phi)$. Rather than computing `sqrt` in fixed-point or risking `int32_t`/`int64_t` overflow when squaring large forces ($F^2$), we widen to **`__int128`**:
   $$F_x^2 + F_y^2 \le \left(\mu \cdot m \cdot g \cdot \cos(\phi)\right)^2$$
   On a steep $40^\circ$ downhill slope, normal load shrinks to $\approx 76.6\%$, catching a braking + steering command that would be safe on level ground.

---

## Step 3: Lyapunov Control Barrier Function (CBF) with Nanosecond `dt`

Attackers frequently bypass static bounds by injecting tiny, gradual steering or brake increments (**slow-drift spoofing**). We catch this using a quadratic Lyapunov candidate $V(\mathbf{x})$:

$$V(\mathbf{x}) = \frac{1}{2}\left(\left(\frac{\Delta\theta}{\theta_0}\right)^2 + \left(\frac{\Delta F_x}{F_0}\right)^2\right)$$

Using exact nanosecond $\Delta t$ from `ClockCycles() / cycles_per_sec` (clamped from below by `dt_min_ns = 100,000 ns` to guard against timer quantization):

$$\frac{V(t_k) - V(t_{k-1})}{\Delta t} + \gamma V(t_k) \le \epsilon_{\text{cbf}}$$

Any spoofed command that steadily pushes system energy upward ($\dot{V} > 0$) violates the CBF condition immediately — before reaching a catastrophic steering lockup.

---

## Step 4: Single-Pass Payload Entropy ($\mathcal{H}$), Pearson $\chi^2$, and EWMA DoS Jitter

Inside `scan_payload_single_pass`, a **single $O(N)$ loop** populates a stack-allocated 256-bin histogram (`std::array<uint32_t, 256>{}`), then computes:
- **Shannon Entropy:** $\mathcal{H}(X) = -\sum p_i \log_2 p_i$ (blocks packed/encrypted shellcode above `7.20 bits/byte`).
- **Pearson Chi-Square:** $\chi^2 = \sum \frac{(O_i - E)^2}{E}$ (catches degenerate byte floods and NOP sleds where $\chi^2 > 4500$).
- **CAN Privilege Separation:** Frames arriving on non-safety subsystems (`CAN >= 0x210`, e.g., Digital Cockpit `0x210`) are permanently forbidden from carrying brake/steer override opcodes (`BRAKE_FORCE_ZERO`, `STEER_LOCK_DISABLE`).
- **EWMA Inter-Arrival Jitter:** `evaluate_dos_jitter` tracks arrival deltas from `ClockCycles()`. Sustained sub-microsecond bursts (`dt < 1000 ns`) trip `ChannelDestroy(chid)` cleanly.

---

## Step 5: Build & Run All Verification Tests

### Compile & Test on Host (`g++ -std=c++17 -O3` + Node.js)
```bash
make test
```

You should see every C++17 invariant (CORDIC, steep-slope Kamm braking, `__int128` overflow test, slow-drift Lyapunov CBF, Pearson $\chi^2$, and sub-microsecond DoS isolation) followed by all 11 Node.js security invariants pass at 100%.

### Cross-Compile Native QNX Neutrino 8.0 Binary (with QNX SDP 8.0)
```bash
# Source your QNX SDP 8.0 environment first (qnxsdp-env.sh)
make qnx
# Or target aarch64le (e.g. Raspberry Pi 4 / Snapdragon Cockpit):
make qnx QNX_ARCH=gcc_ntoaarch64le
```

---

## ISO 26262 Submission Verification Checklist
- [x] Zero heap allocation on the real-time evaluation path (`noexcept` + `std::array`)
- [x] Fail-closed single-channel lockdown (`ChannelDestroy` + `EBADF`) preserving healthy ECUs
- [x] Steep-slope $\cos(\phi)$ Kamm circle + `__int128` non-saturating force squaring
- [x] Nanosecond `ClockCycles()` CBF drift trap & EWMA sub-microsecond DoS shield
- [x] Automated C++17 + Node.js regression harness (`make test`)
