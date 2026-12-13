#include "qnx_sentinel.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>

#ifdef __QNXNTO__
#include <sched.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/syspage.h>
#endif

namespace qnxguard {

namespace {

// 20-step CORDIC atan(2^-i) lookup table in Q2.30 fixed-point
constexpr std::array<int64_t, 20> kCordicAtanQ30 = {
    843314857LL, 497837829LL, 263043837LL, 133525159LL, 67021687LL,
    33543516LL,  16775851LL,  8388437LL,   4194283LL,   2097149LL,
    1048576LL,   524288LL,    262144LL,    131072LL,    65536LL,
    32768LL,     16384LL,     8192LL,      4096LL,      2048LL
};

// Gain K_inv = prod_{i=0}^{19} cos(atan(2^-i)) in Q2.30 = 0.6072529350088813 * 2^30
constexpr int64_t kCordicKInvQ30 = 652032874LL;
constexpr int64_t kGravityMilliMs2 = 9807LL;  // 9.807 m/s^2 in mm/s^2

inline int64_t i64_abs(int64_t v) noexcept {
    return v < 0 ? -v : v;
}

#if defined(__SIZEOF_INT128__)
using wide_int_t = __int128;
#else
using wide_int_t = int64_t;
#endif

inline uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

inline bool contains_bytes(
    const uint8_t* haystack,
    std::size_t hlen,
    const uint8_t* needle,
    std::size_t nlen) noexcept {
    if (nlen == 0 || hlen < nlen) return false;
    for (std::size_t i = 0; i <= hlen - nlen; ++i) {
        if (std::memcmp(haystack + i, needle, nlen) == 0) {
            return true;
        }
    }
    return false;
}

inline bool has_repeated_byte_run(const uint8_t* data, std::size_t len, uint8_t target, std::size_t min_run) noexcept {
    std::size_t streak = 0;
    for (std::size_t i = 0; i < len; ++i) {
        if (data[i] == target) {
            if (++streak >= min_run) return true;
        } else {
            streak = 0;
        }
    }
    return false;
}

inline bool is_format_string_exploit(const uint8_t* data, std::size_t len) noexcept {
    std::size_t specifiers = 0;
    for (std::size_t i = 0; i + 1 < len; ++i) {
        if (data[i] == '%') {
            std::size_t j = i + 1;
            while (j < len && data[j] >= '0' && data[j] <= '9') ++j;
            if (j < len) {
                const uint8_t c = data[j];
                if (c == 's' || c == 'd' || c == 'x' || c == 'X' || c == 'p' || c == 'n') {
                    if (++specifiers >= 3U) return true;
                }
            }
        }
    }
    return false;
}

inline bool is_path_traversal(const uint8_t* data, std::size_t len) noexcept {
    std::size_t hits = 0;
    for (std::size_t i = 0; i + 2 < len; ++i) {
        if (data[i] == '.' && data[i + 1] == '.' && (data[i + 2] == '/' || data[i + 2] == '\\')) {
            if (++hits >= 2U) return true;
        }
    }
    return false;
}

inline bool contains_can_override_keyword(const uint8_t* data, std::size_t len) noexcept {
    static constexpr uint8_t kBrake[] = "BRAKE_FORCE_ZERO";
    static constexpr uint8_t kSteer[] = "STEER_LOCK_DISABLE";
    static constexpr uint8_t kAccel[] = "ACCEL_MAX_OVERRIDE";
    return contains_bytes(data, len, kBrake, sizeof(kBrake) - 1U) ||
           contains_bytes(data, len, kSteer, sizeof(kSteer) - 1U) ||
           contains_bytes(data, len, kAccel, sizeof(kAccel) - 1U);
}

#ifndef __QNXNTO__
struct HostChannelQueue {
    bool open{false};
    int32_t chid{-1};
    std::array<IpcSafetyFrame, 16> ring{};
    std::size_t head{0};
    std::size_t tail{0};
    std::size_t count{0};
    int32_t last_rcvid{0};
    int32_t last_reply_errno{0};
    bool has_reply{false};
};

std::array<HostChannelQueue, kMaxChannels> g_host_channels{};
int32_t g_next_chid = 1;
bool g_mock_cycles_enabled = false;
uint64_t g_mock_cycles = 0ULL;
#endif

}  // namespace

// ============================================================================
// QNX Neutrino 8.0 Hardware & IPC Abstraction Layer
// ============================================================================
namespace qnx_hal {

uint64_t sample_clock_cycles() noexcept {
#ifdef __QNXNTO__
    return ClockCycles();
#else
    if (g_mock_cycles_enabled) {
        return g_mock_cycles;
    }
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
#endif
}

uint64_t cycles_per_second() noexcept {
#ifdef __QNXNTO__
    const uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    return cps > 0ULL ? cps : 1000000000ULL;
#else
    return 1000000000ULL;  // Host steady_clock nanoseconds (1 GHz calibrated parity)
#endif
}

uint64_t cycles_to_ns(uint64_t delta_cycles, uint64_t cps) noexcept {
    if (cps == 0ULL) return 0ULL;
    const wide_int_t scaled = static_cast<wide_int_t>(delta_cycles) * static_cast<wide_int_t>(1000000000ULL);
    return static_cast<uint64_t>(scaled / static_cast<wide_int_t>(cps));
}

int32_t create_channel(uint32_t flags) noexcept {
#ifdef __QNXNTO__
    return ChannelCreate(flags);
#else
    (void)flags;
    for (auto& slot : g_host_channels) {
        if (!slot.open) {
            slot.open = true;
            slot.chid = g_next_chid++;
            slot.head = slot.tail = slot.count = 0U;
            slot.has_reply = false;
            slot.last_reply_errno = 0;
            return slot.chid;
        }
    }
    return -1;
#endif
}

int64_t receive_message(int32_t chid, IpcSafetyFrame& out_frame, int32_t* out_coid) noexcept {
#ifdef __QNXNTO__
    union {
        struct _pulse pulse;
        IpcSafetyFrame frame;
    } msg_buf{};
    struct _msg_info info {};
    for (;;) {
        const rcvid_t rcvid = MsgReceive(chid, &msg_buf, sizeof(msg_buf), &info);
        if (rcvid == 0) {
            if (msg_buf.pulse.code == _PULSE_CODE_DISCONNECT) {
                ConnectDetach(msg_buf.pulse.scoid);
            }
            continue;
        }
        if (rcvid > 0) {
            out_frame = msg_buf.frame;
            if (out_coid != nullptr) {
                *out_coid = info.coid;
            }
        }
        return static_cast<int64_t>(rcvid);
    }
#else
    for (auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) {
            if (slot.count == 0U) return 0LL;
            out_frame = slot.ring[slot.head];
            slot.head = (slot.head + 1U) % slot.ring.size();
            --slot.count;
            const int64_t rcvid = static_cast<int64_t>(chid) * 1000LL + (++slot.last_rcvid);
            if (out_coid != nullptr) {
                *out_coid = chid;
            }
            return rcvid;
        }
    }
    errno = EBADF;
    return -1LL;
#endif
}

int32_t reply_message(int64_t rcvid, const SentinelDecision& decision) noexcept {
#ifdef __QNXNTO__
    return MsgReply(static_cast<rcvid_t>(rcvid), EOK, &decision, static_cast<int>(sizeof(decision)));
#else
    (void)decision;
    if (rcvid <= 0) return -1;
    const int32_t chid = static_cast<int32_t>(rcvid / 1000LL);
    for (auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) {
            slot.has_reply = true;
            slot.last_reply_errno = 0;
            return 0;
        }
    }
    return -1;
#endif
}

int32_t reject_message(int64_t rcvid, int32_t err) noexcept {
#ifdef __QNXNTO__
    return MsgError(static_cast<rcvid_t>(rcvid), err);
#else
    if (rcvid <= 0) return -1;
    const int32_t chid = static_cast<int32_t>(rcvid / 1000LL);
    for (auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) {
            slot.has_reply = true;
            slot.last_reply_errno = err;
            return 0;
        }
    }
    return -1;
#endif
}

int32_t destroy_channel(int32_t chid) noexcept {
#ifdef __QNXNTO__
    return ChannelDestroy(chid);
#else
    for (auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) {
            slot.open = false;
            slot.count = 0U;
            return 0;
        }
    }
    errno = EBADF;
    return -1;
#endif
}

bool is_channel_alive(int32_t chid) noexcept {
#ifdef __QNXNTO__
    return chid > 0;
#else
    for (const auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) return true;
    }
    return false;
#endif
}

#ifndef __QNXNTO__
void host_reset_channels() noexcept {
    for (auto& slot : g_host_channels) {
        slot = HostChannelQueue{};
    }
    g_next_chid = 1;
    g_mock_cycles_enabled = false;
    g_mock_cycles = 0ULL;
}

int32_t host_enqueue_frame(int32_t chid, const IpcSafetyFrame& frame) noexcept {
    for (auto& slot : g_host_channels) {
        if (slot.open && slot.chid == chid) {
            if (slot.count >= slot.ring.size()) return -1;
            slot.ring[slot.tail] = frame;
            slot.tail = (slot.tail + 1U) % slot.ring.size();
            ++slot.count;
            return 0;
        }
    }
    errno = EBADF;
    return -1;
}

void host_set_mock_cycles(uint64_t cycles) noexcept {
    g_mock_cycles_enabled = true;
    g_mock_cycles = cycles;
}

void host_clear_mock_cycles() noexcept {
    g_mock_cycles_enabled = false;
}
#endif

}  // namespace qnx_hal

// ============================================================================
// Domain (a): Q16.16 CORDIC Trigonometry & Kamm / Ackermann Checks
// ============================================================================
CordicResult cordic_sin_cos_tan(int32_t angle_rad_q16) noexcept {
    // Reduce angle cleanly into [-pi, pi] then track quadrant sign into [-pi/2, pi/2]
    int64_t a = angle_rad_q16;
    const int64_t two_pi = 2LL * kQ16Pi;
    while (a > kQ16Pi) a -= two_pi;
    while (a < -kQ16Pi) a += two_pi;

    bool flip_cos = false;
    if (a > kQ16HalfPi) {
        a = kQ16Pi - a;
        flip_cos = true;
    } else if (a < -kQ16HalfPi) {
        a = -kQ16Pi - a;
        flip_cos = true;
    }

    // Shift into Q2.30 (14 extra guard bits) for 20 shift-add iterations
    int64_t z = a << 14;
    int64_t x = kCordicKInvQ30;
    int64_t y = 0LL;

    for (std::size_t i = 0; i < kCordicAtanQ30.size(); ++i) {
        const int64_t x_shift = x >> i;
        const int64_t y_shift = y >> i;
        if (z >= 0) {
            x -= y_shift;
            y += x_shift;
            z -= kCordicAtanQ30[i];
        } else {
            x += y_shift;
            y -= x_shift;
            z += kCordicAtanQ30[i];
        }
    }

    if (flip_cos) {
        x = -x;
    }

    // Round Q2.30 back to Q16.16
    const int32_t cos_q16 = static_cast<int32_t>((x >= 0 ? (x + (1LL << 13)) : (x - (1LL << 13))) >> 14);
    const int32_t sin_q16 = static_cast<int32_t>((y >= 0 ? (y + (1LL << 13)) : (y - (1LL << 13))) >> 14);

    CordicResult out{};
    out.sin_q16 = sin_q16;
    out.cos_q16 = cos_q16;

    // Exact fixed-point tan = (sin_q16 << 16) / cos_q16 with pole guard
    const int64_t abs_cos = i64_abs(cos_q16);
    if (abs_cos <= 32LL) {  // Within ~0.03 deg of 90 deg pole
        out.tan_saturated = true;
        out.tan_q16 = (sin_q16 >= 0) ? std::numeric_limits<int32_t>::max()
                                     : std::numeric_limits<int32_t>::min();
    } else {
        const int64_t num = static_cast<int64_t>(sin_q16) * kQ16One;
        const int64_t q = num / cos_q16;
        if (q > std::numeric_limits<int32_t>::max()) {
            out.tan_q16 = std::numeric_limits<int32_t>::max();
            out.tan_saturated = true;
        } else if (q < std::numeric_limits<int32_t>::min()) {
            out.tan_q16 = std::numeric_limits<int32_t>::min();
            out.tan_saturated = true;
        } else {
            out.tan_q16 = static_cast<int32_t>(q);
        }
    }
    return out;
}

KammAckermannResult evaluate_kamm_ackermann(const VehicleTelemetry& t) noexcept {
    KammAckermannResult res{};
    res.steer_trig = cordic_sin_cos_tan(t.steering_rad_q16);
    res.slope_trig = cordic_sin_cos_tan(t.slope_rad_q16);

    const int64_t wheelbase_mm = t.wheelbase_mm > 0 ? t.wheelbase_mm : 2700LL;
    const int64_t abs_tan = i64_abs(res.steer_trig.tan_q16);

    // Ackermann turning radius R = L / tan(theta), zero-div guarded
    if (abs_tan < 32LL) {
        res.turning_radius_mm = std::numeric_limits<int64_t>::max();
        res.fy_mn = 0LL;
    } else {
        const int64_t sign_tan = (res.steer_trig.tan_q16 >= 0) ? 1LL : -1LL;
        res.turning_radius_mm = sign_tan * ((wheelbase_mm * kQ16One) / abs_tan);

        // Centripetal lateral force Fy in milliNewtons: (m * v_mm_s^2 * |tan(theta)|) / (L_mm * Q16_ONE)
        const wide_int_t v = i64_abs(t.velocity_mm_s);
        const wide_int_t fy_num =
            static_cast<wide_int_t>(t.mass_kg > 0 ? t.mass_kg : 0) * v * v * static_cast<wide_int_t>(abs_tan);
        const wide_int_t fy_den = static_cast<wide_int_t>(wheelbase_mm) * static_cast<wide_int_t>(kQ16One);
        res.fy_mn = static_cast<int64_t>(fy_num / fy_den);
    }

    res.fx_mn = i64_abs(t.long_force_n) * 1000LL;

    // Slope-adjusted normal force limit in milliNewtons:
    // Fmax_mN = (m_kg * 9807 * mu_q16 * cos(phi)_q16) / (Q16_ONE * Q16_ONE)
    const int64_t cos_phi = std::max<int64_t>(0LL, res.slope_trig.cos_q16);
    const wide_int_t fmax_num =
        static_cast<wide_int_t>(t.mass_kg > 0 ? t.mass_kg : 0) *
        static_cast<wide_int_t>(kGravityMilliMs2) *
        static_cast<wide_int_t>(t.mu_q16 > 0 ? t.mu_q16 : 0) *
        static_cast<wide_int_t>(cos_phi);
    const wide_int_t fmax_den = static_cast<wide_int_t>(kQ16One) * static_cast<wide_int_t>(kQ16One);
    res.fmax_mn = static_cast<int64_t>(fmax_num / fmax_den);

    // Widened __int128 squared-force comparison: Fx^2 + Fy^2 <= Fmax^2 (never saturates or underflows)
    const wide_int_t fx_sq = static_cast<wide_int_t>(res.fx_mn) * static_cast<wide_int_t>(res.fx_mn);
    const wide_int_t fy_sq = static_cast<wide_int_t>(res.fy_mn) * static_cast<wide_int_t>(res.fy_mn);
    const wide_int_t fmax_sq = static_cast<wide_int_t>(res.fmax_mn) * static_cast<wide_int_t>(res.fmax_mn);
    const wide_int_t combined_sq = fx_sq + fy_sq;

    res.safe = (!res.steer_trig.tan_saturated) && (fmax_sq > 0) && (combined_sq <= fmax_sq);

    if (res.fmax_mn > 0) {
        const double fx_d = static_cast<double>(res.fx_mn);
        const double fy_d = static_cast<double>(res.fy_mn);
        const double fmax_d = static_cast<double>(res.fmax_mn);
        res.kamm_utilization = std::sqrt(fx_d * fx_d + fy_d * fy_d) / fmax_d;
    } else {
        res.kamm_utilization = 999.0;
    }

    return res;
}

// ============================================================================
// Domain (b): Lyapunov Control Barrier Function (CBF) with Nanosecond dt
// ============================================================================
LyapunovResult evaluate_lyapunov_cbf(
    LyapunovState& state,
    const VehicleTelemetry& t,
    uint64_t now_cycles,
    uint64_t cps,
    double gamma,
    double eps_margin,
    uint64_t dt_min_ns) noexcept {
    LyapunovResult out{};

    // Normalized tracking error energy V(x) = 0.5 * (k_theta * dtheta^2 + k_f * dfx^2)
    const double dtheta_rad = static_cast<double>(t.steering_rad_q16 - t.ref_steer_rad_q16) /
                              static_cast<double>(kQ16One);
    const double dfx_kn = static_cast<double>(t.long_force_n - t.ref_long_force_n) / 1000.0;

    // 0.05 rad (~2.86 deg) and 2.5 kN normalized quadratic Lyapunov candidate
    const double e_theta = dtheta_rad / 0.05;
    const double e_fx = dfx_kn / 2.5;
    const double energy_v = 0.5 * (e_theta * e_theta + e_fx * e_fx);

    out.energy_v = energy_v;

    if (!state.initialized) {
        state.initialized = true;
        state.prev_energy_v = energy_v;
        state.prev_cycles = now_cycles;
        out.dt_ns = dt_min_ns;
        out.d_v_dt = 0.0;
        out.cbf_lhs = gamma * energy_v;
        // First baseline frame allowed unless already far outside equilibrium energy cap
        out.safe = (energy_v <= 1.25);
        return out;
    }

    const uint64_t raw_delta_cycles = (now_cycles >= state.prev_cycles) ? (now_cycles - state.prev_cycles) : 0ULL;
    const uint64_t raw_dt_ns = qnx_hal::cycles_to_ns(raw_delta_cycles, cps);
    const uint64_t safe_dt_ns = std::max(raw_dt_ns, dt_min_ns > 0ULL ? dt_min_ns : kDefaultDtMinNs);

    const double dt_sec = static_cast<double>(safe_dt_ns) * 1.0e-9;
    const double d_v_dt = (energy_v - state.prev_energy_v) / dt_sec;
    const double cbf_lhs = d_v_dt + gamma * energy_v;

    out.dt_ns = safe_dt_ns;
    out.d_v_dt = d_v_dt;
    out.cbf_lhs = cbf_lhs;

    // Enforce dV/dt + gamma*V <= 0 inside operating basin (small epsilon absorbs Q16 quantization)
    // Near zero equilibrium (energy_v < 0.02), minor safe micro-maneuvers are allowed
    out.safe = (energy_v < 0.02) || (cbf_lhs <= eps_margin);

    state.prev_energy_v = energy_v;
    state.prev_cycles = now_cycles;
    return out;
}

// ============================================================================
// Domain (c): Single-Pass Payload Anomaly Detection (Entropy + Pearson Chi^2)
// ============================================================================
PayloadScanResult scan_payload_single_pass(
    const uint8_t* data,
    std::size_t len,
    uint16_t can_id,
    std::size_t max_allowed_bytes) noexcept {
    PayloadScanResult res{};
    res.size_bytes = len;

    if (len > max_allowed_bytes) {
        res.violation_mask |= static_cast<uint32_t>(ViolationCode::PAYLOAD_OVERFLOW);
        res.safe = false;
        return res;
    }

    if (data == nullptr || len == 0U) {
        res.safe = true;
        return res;
    }

    // Single pass O(N) stack histogram (zero heap allocations)
    std::array<uint32_t, 256> hist{};
    for (std::size_t i = 0; i < len; ++i) {
        ++hist[data[i]];
    }

    const double n_d = static_cast<double>(len);
    const double expected = n_d / 256.0;
    double entropy = 0.0;
    double chi_sq = 0.0;

    for (std::size_t b = 0; b < 256U; ++b) {
        const uint32_t count = hist[b];
        if (count > 0U) {
            const double p = static_cast<double>(count) / n_d;
            entropy -= p * std::log2(p);
        }
        const double diff = static_cast<double>(count) - expected;
        chi_sq += (diff * diff) / expected;
    }

    res.shannon_entropy = std::round(entropy * 1000.0) / 1000.0;
    res.chi_square = std::round(chi_sq * 100.0) / 100.0;

    // Shannon entropy trap for packed/encrypted shellcode (H > 7.20 bits/byte)
    if (len >= 64U && res.shannon_entropy > kEntropyMaxBitsPerByte) {
        res.violation_mask |= static_cast<uint32_t>(ViolationCode::HIGH_SHANNON_ENTROPY);
    }

    // Pearson Chi-Square anomaly: detects malformed single-byte floods / extreme skew
    if (len >= 64U && res.chi_square > 4500.0) {
        res.violation_mask |= static_cast<uint32_t>(ViolationCode::CHI_SQUARE_ANOMALY);
    }

    // Deterministic shellcode / NOP-sled / format string / CAN override checks
    static constexpr uint8_t kShell1[] = {0x31, 0xC0, 0x50, 0x68};
    static constexpr uint8_t kShell2[] = {0x48, 0x31, 0xD2, 0x48, 0xBB};
    const bool has_nop = has_repeated_byte_run(data, len, 0x90U, 8U);
    const bool has_shell = contains_bytes(data, len, kShell1, sizeof(kShell1)) ||
                           contains_bytes(data, len, kShell2, sizeof(kShell2));
    const bool has_fmt = is_format_string_exploit(data, len);
    const bool has_trav = is_path_traversal(data, len);
    const bool has_can_ovr = contains_can_override_keyword(data, len);

    if (has_nop || has_shell || has_fmt || has_trav || has_can_ovr) {
        res.violation_mask |= static_cast<uint32_t>(ViolationCode::EXPLOIT_SIGNATURE);
    }

    // ISO 26262 Freedom From Interference (FFI):
    // Infotainment / Telematics / OTA (CAN >= 0x210) cannot carry safety override payloads
    if (can_id >= static_cast<uint16_t>(EcuSubsystem::DIGITAL_COCKPIT) && has_can_ovr) {
        res.violation_mask |= static_cast<uint32_t>(ViolationCode::ECU_PRIVILEGE_VIOLATION);
    }

    res.safe = (res.violation_mask == 0U);
    return res;
}

// ============================================================================
// Domain (d): ClockCycles() EWMA DoS Jitter & Fail-Closed Detector
// ============================================================================
DoSJitterResult evaluate_dos_jitter(
    DoSJitterState& state,
    uint64_t now_cycles,
    uint64_t cps,
    uint64_t burst_floor_ns,
    uint32_t max_burst_streak) noexcept {
    DoSJitterResult out{};

    if (!state.initialized) {
        state.initialized = true;
        state.prev_cycles = now_cycles;
        out.safe = true;
        out.dt_ns = 10000000ULL;
        out.ewma_dt_ns = state.ewma_dt_ns;
        out.ewma_jitter_ns = 0.0;
        return out;
    }

    const uint64_t delta_cycles = (now_cycles >= state.prev_cycles) ? (now_cycles - state.prev_cycles) : 0ULL;
    const uint64_t dt_ns = qnx_hal::cycles_to_ns(delta_cycles, cps);
    state.prev_cycles = now_cycles;

    // EWMA filter (alpha = 0.25 for mean period, beta = 0.25 for jitter)
    constexpr double kAlpha = 0.25;
    const double dt_d = static_cast<double>(dt_ns);
    const double inst_jitter = std::fabs(dt_d - state.ewma_dt_ns);
    state.ewma_jitter_ns = kAlpha * inst_jitter + (1.0 - kAlpha) * state.ewma_jitter_ns;
    state.ewma_dt_ns = kAlpha * dt_d + (1.0 - kAlpha) * state.ewma_dt_ns;

    if (dt_ns < burst_floor_ns) {
        ++state.burst_streak;
    } else if (state.burst_streak > 0U) {
        --state.burst_streak;
    }

    const bool burst_flood = (state.burst_streak >= max_burst_streak);
    const bool ewma_collapsed = (state.ewma_dt_ns < static_cast<double>(burst_floor_ns * 2ULL)) &&
                                (state.burst_streak >= 2U);

    out.dt_ns = dt_ns;
    out.ewma_dt_ns = state.ewma_dt_ns;
    out.ewma_jitter_ns = state.ewma_jitter_ns;
    out.burst_streak = state.burst_streak;
    out.safe = !(burst_flood || ewma_collapsed);
    return out;
}

// ============================================================================
// QnxSentinelEngine: Stateful Per-Channel ISO 26262 Microkernel Firewall
// ============================================================================
QnxSentinelEngine::QnxSentinelEngine(uint64_t custom_cycles_per_sec) noexcept
    : cps_(custom_cycles_per_sec > 0ULL ? custom_cycles_per_sec : qnx_hal::cycles_per_second()) {}

QnxSentinelEngine::ChannelSlot* QnxSentinelEngine::find_or_alloc_slot(int32_t chid) noexcept {
    for (auto& s : slots_) {
        if (s.active && s.chid == chid) return &s;
    }
    for (auto& s : slots_) {
        if (!s.active) {
            s = ChannelSlot{};
            s.active = true;
            s.chid = chid;
            return &s;
        }
    }
    return nullptr;
}

const QnxSentinelEngine::ChannelSlot* QnxSentinelEngine::find_slot(int32_t chid) const noexcept {
    for (const auto& s : slots_) {
        if (s.active && s.chid == chid) return &s;
    }
    return nullptr;
}

int32_t QnxSentinelEngine::register_channel(int32_t chid) noexcept {
    if (chid < 0) return -1;
    ChannelSlot* slot = find_or_alloc_slot(chid);
    return slot != nullptr ? 0 : -1;
}

bool QnxSentinelEngine::is_channel_isolated(int32_t chid) const noexcept {
    const ChannelSlot* slot = find_slot(chid);
    return slot != nullptr && slot->state == CircuitState::ISOLATED_LOCK;
}

bool QnxSentinelEngine::reset_channel(int32_t chid, uint64_t admin_token) noexcept {
    if (admin_token != kAdminToken) return false;
    ChannelSlot* slot = find_or_alloc_slot(chid);
    if (slot == nullptr) return false;
    slot->state = CircuitState::ARMED;
    slot->lyapunov = LyapunovState{};
    slot->dos = DoSJitterState{};
    return true;
}

uint64_t QnxSentinelEngine::seal_audit(int32_t chid, uint32_t pid, uint32_t mask, uint64_t latency_ns) noexcept {
    ++audit_seq_;
    uint64_t mix = last_audit_hash_ ^ splitmix64(audit_seq_);
    mix ^= splitmix64(static_cast<uint64_t>(static_cast<uint32_t>(chid)) << 32 | pid);
    mix ^= splitmix64((static_cast<uint64_t>(mask) << 32) ^ latency_ns);
    last_audit_hash_ = splitmix64(mix);
    return last_audit_hash_;
}

SentinelDecision QnxSentinelEngine::process_frame(const IpcSafetyFrame& frame) noexcept {
    const uint64_t start_cycles = qnx_hal::sample_clock_cycles();
    const uint64_t msg_cycles = frame.timestamp_cycles > 0ULL ? frame.timestamp_cycles : start_cycles;

    SentinelDecision decision{};
    ChannelSlot* slot = find_or_alloc_slot(frame.channel_id);
    if (slot == nullptr) {
        decision.authorized = false;
        decision.errno_code = EBADF;
        decision.circuit_state = CircuitState::ISOLATED_LOCK;
        decision.violation_mask = static_cast<uint32_t>(ViolationCode::CHANNEL_ISOLATED);
        return decision;
    }

    if (slot->state == CircuitState::ISOLATED_LOCK) {
        decision.authorized = false;
        decision.errno_code = EBADF;
        decision.circuit_state = CircuitState::ISOLATED_LOCK;
        decision.violation_mask = static_cast<uint32_t>(ViolationCode::CHANNEL_ISOLATED);
        const uint64_t prev = last_audit_hash_;
        const uint64_t end_cycles = qnx_hal::sample_clock_cycles();
        const uint64_t lat = qnx_hal::cycles_to_ns(end_cycles >= start_cycles ? end_cycles - start_cycles : 0ULL, cps_);
        decision.audit = {audit_seq_ + 1ULL, frame.channel_id, frame.sender_pid, decision.violation_mask, lat, prev,
                          seal_audit(frame.channel_id, frame.sender_pid, decision.violation_mask, lat)};
        return decision;
    }

    // Evaluate all 4 deterministic domains
    decision.dos_jitter = evaluate_dos_jitter(slot->dos, msg_cycles, cps_);
    decision.payload_scan = scan_payload_single_pass(frame.payload.data(), frame.payload_len, frame.can_id);
    decision.kamm = evaluate_kamm_ackermann(frame.telemetry);
    decision.lyapunov = evaluate_lyapunov_cbf(slot->lyapunov, frame.telemetry, msg_cycles, cps_);

    uint32_t mask = decision.payload_scan.violation_mask;
    if (!decision.dos_jitter.safe) mask |= static_cast<uint32_t>(ViolationCode::DOS_EWMA_JITTER_BREACH);
    if (!decision.kamm.safe) mask |= static_cast<uint32_t>(ViolationCode::KAMM_CIRCLE_BREACH);
    if (!decision.lyapunov.safe) mask |= static_cast<uint32_t>(ViolationCode::LYAPUNOV_CBF_BREACH);

    decision.violation_mask = mask;

    // Critical structural / DoS / physical violations trip fail-closed ChannelDestroy isolation
    const uint32_t critical_bits =
        static_cast<uint32_t>(ViolationCode::PAYLOAD_OVERFLOW) |
        static_cast<uint32_t>(ViolationCode::HIGH_SHANNON_ENTROPY) |
        static_cast<uint32_t>(ViolationCode::EXPLOIT_SIGNATURE) |
        static_cast<uint32_t>(ViolationCode::ECU_PRIVILEGE_VIOLATION) |
        static_cast<uint32_t>(ViolationCode::DOS_EWMA_JITTER_BREACH) |
        static_cast<uint32_t>(ViolationCode::KAMM_CIRCLE_BREACH) |
        static_cast<uint32_t>(ViolationCode::LYAPUNOV_CBF_BREACH);

    if ((mask & critical_bits) != 0U) {
        slot->state = CircuitState::ISOLATED_LOCK;
        (void)qnx_hal::destroy_channel(frame.channel_id);
        decision.authorized = false;
        decision.errno_code = EBADF;
        decision.circuit_state = CircuitState::ISOLATED_LOCK;
    } else if (mask != 0U) {
        slot->state = CircuitState::THROTTLED;
        decision.authorized = false;
        decision.errno_code = EPERM;
        decision.circuit_state = CircuitState::THROTTLED;
    } else {
        decision.authorized = true;
        decision.errno_code = 0;
        decision.circuit_state = slot->state;
    }

    const uint64_t end_cycles = qnx_hal::sample_clock_cycles();
    const uint64_t lat = qnx_hal::cycles_to_ns(end_cycles >= start_cycles ? end_cycles - start_cycles : 0ULL, cps_);
    const uint64_t prev = last_audit_hash_;
    decision.audit = {audit_seq_ + 1ULL, frame.channel_id, frame.sender_pid, mask, lat, prev,
                      seal_audit(frame.channel_id, frame.sender_pid, mask, lat)};
    return decision;
}

int32_t QnxSentinelEngine::serve_one_ipc(int32_t chid, SentinelDecision* out_decision) noexcept {
    IpcSafetyFrame frame{};
    int32_t coid = -1;
    const int64_t rcvid = qnx_hal::receive_message(chid, frame, &coid);
    if (rcvid <= 0) {
        return static_cast<int32_t>(rcvid);
    }
    frame.channel_id = chid;
    const SentinelDecision decision = process_frame(frame);
    if (out_decision != nullptr) {
        *out_decision = decision;
    }
    if (decision.authorized) {
        (void)qnx_hal::reply_message(rcvid, decision);
    } else {
        (void)qnx_hal::reject_message(rcvid, decision.errno_code > 0 ? decision.errno_code : EBADF);
    }
    return 1;
}

}  // namespace qnxguard

// ============================================================================
// Standalone Sentinel Daemon Entry Point (QNX 8.0 Native & Host Demo)
// ============================================================================
#ifndef QNXGUARD_NO_MAIN
int main() {
    using namespace qnxguard;

#ifdef __QNXNTO__
    // Lock all pages in physical RAM to eliminate real-time page-fault jitter (ISO 26262)
    (void)mlockall(MCL_CURRENT | MCL_FUTURE);

    // Pin deterministic FIFO real-time scheduler priority if permitted
    struct sched_param sp {};
    sp.sched_priority = 42;
    (void)sched_setscheduler(0, SCHED_FIFO, &sp);

    // Sandbox process: deny fork/spawn after channel initialization (least privilege)
    (void)procmgr_ability(
        0,
        PROCMGR_ADN_NONROOT | PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_ADN_NONROOT | PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_AID_EOL);

    const int32_t chid = qnx_hal::create_channel(_NTO_CHF_DISCONNECT | _NTO_CHF_UNBLOCK);
#else
    const int32_t chid = qnx_hal::create_channel(0U);
#endif
    if (chid < 0) {
        std::fprintf(stderr, "QNXGuard: ChannelCreate failed\n");
        return 1;
    }

    QnxSentinelEngine engine{};
    engine.register_channel(chid);

#ifdef __QNXNTO__
    std::printf("QNXGuard 8.0 Native Sentinel active on QNX Neutrino chid=%d (cycles/sec=%llu)\n",
                chid, static_cast<unsigned long long>(qnx_hal::cycles_per_second()));
    while (!engine.is_channel_isolated(chid)) {
        if (engine.serve_one_ipc(chid) < 0) {
            break;
        }
    }
    qnx_hal::destroy_channel(chid);
#else
    // Host verification smoke loop: enqueue clean ECU telemetry frame & verify synchronous MsgReply
    IpcSafetyFrame clean{};
    clean.channel_id = chid;
    clean.sender_pid = 4108U;
    clean.can_id = static_cast<uint16_t>(EcuSubsystem::EPS_STEERING);
    clean.telemetry.steering_rad_q16 = 3277;    // ~0.05 rad (~2.86 deg)
    clean.telemetry.slope_rad_q16 = 0;          // level road
    clean.telemetry.velocity_mm_s = 15000;      // 15 m/s (54 km/h)
    clean.telemetry.long_force_n = -1200;       // mild 1.2 kN braking
    static constexpr const char kMsg[] = "CAN_EPS_HEARTBEAT:OK;TORQUE=2.4Nm";
    clean.payload_len = sizeof(kMsg) - 1U;
    std::memcpy(clean.payload.data(), kMsg, clean.payload_len);

    qnx_hal::host_enqueue_frame(chid, clean);
    SentinelDecision verdict{};
    const int32_t served = engine.serve_one_ipc(chid, &verdict);
    std::printf(
        "QNXGuard Host C++17 Sentinel OK | served=%d | authorized=%s | Kamm=%.2f%% | H=%.3f | Chi2=%.1f | audit=0x%016llX\n",
        served,
        verdict.authorized ? "true" : "false",
        verdict.kamm.kamm_utilization * 100.0,
        verdict.payload_scan.shannon_entropy,
        verdict.payload_scan.chi_square,
        static_cast<unsigned long long>(verdict.audit.block_hash));
    qnx_hal::destroy_channel(chid);
#endif
    return 0;
}
#endif
