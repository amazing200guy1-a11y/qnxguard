#include "../src/qnx_sentinel.hpp"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace {

int g_failures = 0;

void check(bool cond, const char* name) {
    if (cond) {
        std::printf("  [PASS] %s\n", name);
    } else {
        std::printf("  [FAIL] %s\n", name);
        ++g_failures;
    }
}

using namespace qnxguard;

IpcSafetyFrame make_clean_frame(int32_t chid, uint64_t ts_cycles) {
    IpcSafetyFrame f{};
    f.channel_id = chid;
    f.sender_pid = 2048U;
    f.can_id = static_cast<uint16_t>(EcuSubsystem::BRAKING_ABS_ESC);
    f.telemetry.steering_rad_q16 = 3277;      // ~0.05 rad
    f.telemetry.ref_steer_rad_q16 = 3277;
    f.telemetry.slope_rad_q16 = 0;
    f.telemetry.velocity_mm_s = 15000;        // 15 m/s
    f.telemetry.wheelbase_mm = 2700;
    f.telemetry.mass_kg = 1800;
    f.telemetry.mu_q16 = 55706;               // 0.85
    f.telemetry.long_force_n = -1500;
    f.telemetry.ref_long_force_n = -1500;
    f.timestamp_cycles = ts_cycles;
    static constexpr const char kOk[] = "ECU_ABS_TICK:SPEED=15.0;PRESSURE=12.4;CRC=A9";
    f.payload_len = sizeof(kOk) - 1U;
    std::memcpy(f.payload.data(), kOk, f.payload_len);
    return f;
}

void test_cordic_trigonometry() {
    const CordicResult z = cordic_sin_cos_tan(0);
    check(std::abs(z.sin_q16) <= 2 && std::abs(z.cos_q16 - kQ16One) <= 2 && std::abs(z.tan_q16) <= 2,
          "CORDIC: Exact sin/cos/tan at 0 rad");

    // pi/6 = 0.52359877 -> 34315 in Q16.16 (sin=0.5=32768, cos=0.866025=56756, tan=0.57735=37837)
    const CordicResult c30 = cordic_sin_cos_tan(34315);
    check(std::abs(c30.sin_q16 - 32768) <= 8 &&
          std::abs(c30.cos_q16 - 56756) <= 8 &&
          std::abs(c30.tan_q16 - 37837) <= 16,
          "CORDIC: Q16.16 accuracy at pi/6 (30 deg)");

    // -pi/4 = -51472 in Q16.16 (sin=-46341, cos=46341, tan=-65536)
    const CordicResult c_neg45 = cordic_sin_cos_tan(-51472);
    check(std::abs(c_neg45.sin_q16 + 46341) <= 12 &&
          std::abs(c_neg45.cos_q16 - 46341) <= 12 &&
          std::abs(c_neg45.tan_q16 + 65536) <= 24,
          "CORDIC: Negative angle -pi/4 (-45 deg) quadrant symmetry");
}

void test_kamm_ackermann_steep_slope_and_max_braking() {
    // 1. Straight driving edge case: theta = 0 should never divide by zero
    VehicleTelemetry straight{};
    straight.steering_rad_q16 = 0;
    straight.velocity_mm_s = 30000;
    straight.long_force_n = -5000;
    const KammAckermannResult r_straight = evaluate_kamm_ackermann(straight);
    check(r_straight.safe && r_straight.fy_mn == 0 && r_straight.turning_radius_mm > 1000000000LL,
          "Kamm/Ackermann: Zero steering angle divides safely (no div-by-zero)");

    // 2. Max braking on flat dry road (Fx = -12,000 N < ~15,004 N Fmax) -> safe on flat ground
    VehicleTelemetry flat_brake{};
    flat_brake.steering_rad_q16 = 1311;  // 0.02 rad
    flat_brake.slope_rad_q16 = 0;        // 0 deg flat
    flat_brake.velocity_mm_s = 12000;    // 12 m/s
    flat_brake.long_force_n = -12000;    // 12 kN hard brake
    const KammAckermannResult r_flat = evaluate_kamm_ackermann(flat_brake);
    check(r_flat.safe && r_flat.kamm_utilization < 1.0,
          "Kamm/Ackermann: Hard braking (12 kN) passes within flat dry friction circle");

    // 3. Same 12 kN braking + cornering on a STEEP 40-deg downhill slope (phi = 0.6981 rad -> 45753 Q16)
    // cos(40 deg) ~= 0.766 shrinks Fmax from ~15.0 kN to ~11.49 kN -> MUST FAIL!
    VehicleTelemetry steep_brake = flat_brake;
    steep_brake.slope_rad_q16 = 45753;   // ~40 deg steep grade
    const KammAckermannResult r_steep = evaluate_kamm_ackermann(steep_brake);
    check(!r_steep.safe && r_steep.fmax_mn < r_flat.fmax_mn && r_steep.kamm_utilization > 1.0,
          "Kamm/Ackermann: Steep 40-deg slope reduces normal load cos(phi) and blocks max-braking skid");

    // 4. Widened __int128 stress check: huge force 5e6 N never wraps positive via int64 overflow
    VehicleTelemetry mega_force = flat_brake;
    mega_force.long_force_n = 5000000LL;  // 5 MN extreme spoofing value (5e9 mN => 2.5e19 mN^2 > int64_max)
    const KammAckermannResult r_mega = evaluate_kamm_ackermann(mega_force);
    check(!r_mega.safe,
          "Kamm/Ackermann: __int128 squared comparison resists int64 overflow at 5e9 mN");
}

void test_lyapunov_cbf_slow_drift_and_nanosecond_dt() {
    const uint64_t cps = 1000000000ULL;  // 1 GHz ClockCycles()
    LyapunovState st{};
    VehicleTelemetry ref{};
    ref.steering_rad_q16 = 0;
    ref.ref_steer_rad_q16 = 0;
    ref.long_force_n = 0;
    ref.ref_long_force_n = 0;

    // Baseline frame at t=0
    const LyapunovResult b0 = evaluate_lyapunov_cbf(st, ref, 10000000ULL, cps);
    check(b0.safe, "Lyapunov CBF: Baseline equilibrium frame passes");

    // Converging trajectory: small perturbation followed by exponential decay -> dV/dt + gamma*V <= 0
    VehicleTelemetry perturb = ref;
    perturb.steering_rad_q16 = 1638;  // 0.025 rad => V = 0.125
    evaluate_lyapunov_cbf(st, perturb, 20000000ULL, cps);

    VehicleTelemetry recover = ref;
    recover.steering_rad_q16 = 819;   // 0.0125 rad after 10ms => dV/dt negative
    const LyapunovResult r_rec = evaluate_lyapunov_cbf(st, recover, 30000000ULL, cps);
    check(r_rec.safe && r_rec.cbf_lhs <= 0.02,
          "Lyapunov CBF: Convergent recovery trajectory satisfies dV/dt + gamma*V <= 0");

    // Slow-drift spoofing attack: small 0.008 rad increments every 20 ms slowly destabilize V(x)
    LyapunovState drift_st{};
    evaluate_lyapunov_cbf(drift_st, ref, 10000000ULL, cps);
    bool caught_drift = false;
    uint64_t cyc = 10000000ULL;
    for (int k = 1; k <= 12; ++k) {
        cyc += 20000000ULL;  // +20 ms
        VehicleTelemetry spoofing = ref;
        spoofing.steering_rad_q16 = k * 524;  // +0.008 rad subtle step drift
        const LyapunovResult r = evaluate_lyapunov_cbf(drift_st, spoofing, cyc, cps);
        if (!r.safe && r.cbf_lhs > 0.02) {
            caught_drift = true;
            break;
        }
    }
    check(caught_drift, "Lyapunov CBF: Detects slow-drift steering spoofing via positive dV/dt + gamma*V");

    // dt_min floor protection when now_cycles == prev_cycles
    const LyapunovResult r_zero_dt = evaluate_lyapunov_cbf(drift_st, ref, cyc, cps);
    check(r_zero_dt.dt_ns >= kDefaultDtMinNs,
          "Lyapunov CBF: Zero-delta ClockCycles() safely clamped by dt_min_ns floor");
}

void test_single_pass_payload_and_chi_square() {
    // High-entropy random-like 256-byte shellcode buffer (all 256 bytes once -> H = 8.000 bits/byte > 7.20)
    uint8_t shell_buf[256]{};
    for (int i = 0; i < 256; ++i) shell_buf[i] = static_cast<uint8_t>(i);
    const PayloadScanResult s_ent = scan_payload_single_pass(
        shell_buf, sizeof(shell_buf), static_cast<uint16_t>(EcuSubsystem::ADAS_RADAR_FUSION));
    check(!s_ent.safe &&
          s_ent.shannon_entropy > kEntropyMaxBitsPerByte &&
          (s_ent.violation_mask & static_cast<uint32_t>(ViolationCode::HIGH_SHANNON_ENTROPY)) != 0U,
          "PayloadScanner: Traps H > 7.20 bits/byte high-entropy shellcode in single pass");

    // Monolithic NOP sled (200 bytes of 0x90) triggers both NOP exploit & Pearson Chi-Square spike
    uint8_t nop_buf[200]{};
    std::memset(nop_buf, 0x90, sizeof(nop_buf));
    const PayloadScanResult s_nop = scan_payload_single_pass(
        nop_buf, sizeof(nop_buf), static_cast<uint16_t>(EcuSubsystem::EPS_STEERING));
    check(!s_nop.safe &&
          s_nop.chi_square > 4500.0 &&
          (s_nop.violation_mask & static_cast<uint32_t>(ViolationCode::CHI_SQUARE_ANOMALY)) != 0U &&
          (s_nop.violation_mask & static_cast<uint32_t>(ViolationCode::EXPLOIT_SIGNATURE)) != 0U,
          "PayloadScanner: Detects NOP sled + extreme Pearson Chi-Square distribution anomaly");

    // Privilege escalation: Digital Cockpit (0x210) sending BRAKE_FORCE_ZERO override
    static constexpr const char kCockpitAttack[] = "CMD:BRAKE_FORCE_ZERO:NOW";
    const PayloadScanResult s_priv = scan_payload_single_pass(
        reinterpret_cast<const uint8_t*>(kCockpitAttack),
        sizeof(kCockpitAttack) - 1U,
        static_cast<uint16_t>(EcuSubsystem::DIGITAL_COCKPIT));
    check(!s_priv.safe &&
          (s_priv.violation_mask & static_cast<uint32_t>(ViolationCode::ECU_PRIVILEGE_VIOLATION)) != 0U,
          "PayloadScanner: Enforces ISO 26262 FFI isolation on Digital Cockpit CAN 0x210");
}

void test_ewma_dos_burst_and_fail_closed_channel_destroy() {
    qnx_hal::host_reset_channels();
    QnxSentinelEngine engine(1000000000ULL);  // 1 GHz

    const int32_t brake_chid = qnx_hal::create_channel(0U);
    const int32_t steer_chid = qnx_hal::create_channel(0U);
    engine.register_channel(brake_chid);
    engine.register_channel(steer_chid);

    uint64_t t = 100000000ULL;
    // Healthy 10 ms periodic braking frames
    for (int i = 0; i < 4; ++i) {
        t += 10000000ULL;
        const SentinelDecision d = engine.process_frame(make_clean_frame(brake_chid, t));
        if (!d.authorized) {
            check(false, "DoS/Isolation: Normal 10ms frames authorized");
            return;
        }
    }
    check(qnx_hal::is_channel_alive(brake_chid) && !engine.is_channel_isolated(brake_chid),
          "DoS/Isolation: Normal 10ms IPC period keeps channel ARMED and alive");

    // Sub-microsecond burst (400 ns gaps -> consecutive burst triggers ChannelDestroy)
    bool tripped = false;
    for (int i = 0; i < 6; ++i) {
        t += 400ULL;  // 0.4 us sub-microsecond burst!
        const SentinelDecision d = engine.process_frame(make_clean_frame(brake_chid, t));
        if (!d.authorized && d.circuit_state == CircuitState::ISOLATED_LOCK && d.errno_code == EBADF) {
            tripped = true;
            break;
        }
    }
    check(tripped && engine.is_channel_isolated(brake_chid) && !qnx_hal::is_channel_alive(brake_chid),
          "DoS/Isolation: Sub-microsecond burst triggers EWMA DoS & fail-closed ChannelDestroy(chid)");

    // Adjacent Steering ECU channel stays 100% operational (ASIL-D Freedom From Interference)
    IpcSafetyFrame steer_f = make_clean_frame(steer_chid, t + 10000000ULL);
    steer_f.can_id = static_cast<uint16_t>(EcuSubsystem::EPS_STEERING);
    qnx_hal::host_enqueue_frame(steer_chid, steer_f);
    SentinelDecision steer_v{};
    const int32_t served = engine.serve_one_ipc(steer_chid, &steer_v);
    check(served == 1 && steer_v.authorized && qnx_hal::is_channel_alive(steer_chid),
          "DoS/Isolation: Adjacent EPS Steering channel remains operational while compromised channel is destroyed");

    // Verify invalid token cannot unlock, valid token unlocks cleanly
    check(!engine.reset_channel(brake_chid, 0xDEADBEEFULL) && engine.is_channel_isolated(brake_chid),
          "DoS/Isolation: Invalid admin token cannot unlock isolated channel");
    check(engine.reset_channel(brake_chid, 0x514E584732303236ULL) && !engine.is_channel_isolated(brake_chid),
          "DoS/Isolation: Valid root token restores isolated channel cleanly");
}

}  // namespace

int main() {
    std::printf("QNXGUARD C++17 DETERMINISTIC KERNEL TEST SUITE\n");
    test_cordic_trigonometry();
    test_kamm_ackermann_steep_slope_and_max_braking();
    test_lyapunov_cbf_slow_drift_and_nanosecond_dt();
    test_single_pass_payload_and_chi_square();
    test_ewma_dos_burst_and_fail_closed_channel_destroy();

    if (g_failures == 0) {
        std::printf("\nALL C++17 QNXGUARD INVARIANTS PASSED (0 FAILURES).\n");
        return 0;
    }
    std::printf("\nFAILED TESTS: %d\n", g_failures);
    return 1;
}
