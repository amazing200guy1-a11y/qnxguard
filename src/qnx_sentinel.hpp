#ifndef QNXGUARD_QNX_SENTINEL_HPP
#define QNXGUARD_QNX_SENTINEL_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace qnxguard {

// ============================================================================
// Constants & ISO 26262 ASIL-D Safety Envelopes (Zero-Heap Fixed Buffers)
// ============================================================================
static constexpr std::size_t kMaxPayloadBytes = 4096U;
static constexpr std::size_t kMaxChannels = 16U;

static constexpr int32_t kQ16One = 65536;          // 1.0 in Q16.16
static constexpr int32_t kQ16Pi = 205887;          // pi in Q16.16
static constexpr int32_t kQ16HalfPi = 102944;      // pi/2 in Q16.16

static constexpr double kEntropyMaxBitsPerByte = 7.20;
static constexpr double kChiSquareMaxUniformOrSpike = 450.0;
static constexpr uint64_t kDefaultDtMinNs = 100000ULL;    // 0.1 ms floor
static constexpr uint64_t kBurstSubMicrosecondNs = 1000ULL; // < 1 us burst threshold

// Automotive CAN Arbitration IDs aligned with QNXGuard Titanium Cockpit
enum class EcuSubsystem : uint16_t {
    BRAKING_ABS_ESC   = 0x108U,
    EPS_STEERING      = 0x120U,
    POWERTRAIN_BMS    = 0x150U,
    ADAS_RADAR_FUSION = 0x188U,
    DIGITAL_COCKPIT   = 0x210U,
    TELEMATICS_TCU    = 0x240U,
    CHASSIS_AIRBAG    = 0x260U,
    OTA_GATEWAY       = 0x310U
};

enum class CircuitState : uint8_t {
    ARMED = 0,
    THROTTLED = 1,
    ISOLATED_LOCK = 2
};

enum class ViolationCode : uint32_t {
    NONE                     = 0U,
    CHANNEL_ISOLATED         = 1U << 0,
    PAYLOAD_OVERFLOW         = 1U << 1,
    HIGH_SHANNON_ENTROPY     = 1U << 2,
    CHI_SQUARE_ANOMALY       = 1U << 3,
    EXPLOIT_SIGNATURE        = 1U << 4,
    ECU_PRIVILEGE_VIOLATION  = 1U << 5,
    KAMM_CIRCLE_BREACH       = 1U << 6,
    LYAPUNOV_CBF_BREACH      = 1U << 7,
    DOS_EWMA_JITTER_BREACH   = 1U << 8
};

inline uint32_t operator|(ViolationCode a, ViolationCode b) noexcept {
    return static_cast<uint32_t>(a) | static_cast<uint32_t>(b);
}

// ============================================================================
// Domain (a): Q16.16 CORDIC Trigonometry & Kamm / Ackermann Check
// ============================================================================
struct CordicResult {
    int32_t sin_q16{0};
    int32_t cos_q16{kQ16One};
    int32_t tan_q16{0};
    bool tan_saturated{false};
};

struct VehicleTelemetry {
    int32_t steering_rad_q16{0};   // theta in Q16.16 radians
    int32_t slope_rad_q16{0};      // road pitch/grade phi in Q16.16 radians
    int32_t velocity_mm_s{0};      // speed in mm/s
    int32_t wheelbase_mm{2700};    // wheelbase L in mm
    int32_t mass_kg{1800};         // vehicle mass m in kg
    int32_t mu_q16{55706};         // tire friction coefficient mu (0.85 * 65536)
    int64_t long_force_n{0};       // requested F_x (accel + / braking -) in Newtons
    int32_t ref_steer_rad_q16{0};  // nominal safe reference steering
    int64_t ref_long_force_n{0};   // nominal safe reference longitudinal force
};

struct KammAckermannResult {
    bool safe{true};
    int64_t turning_radius_mm{0};   // R = L / tan(theta), INT64_MAX if ~straight
    int64_t fx_mn{0};               // |F_x| in milliNewtons
    int64_t fy_mn{0};               // |F_y| in milliNewtons
    int64_t fmax_mn{0};             // mu * m * g * cos(phi) in milliNewtons
    double kamm_utilization{0.0};   // sqrt((Fx^2 + Fy^2) / Fmax^2)
    CordicResult steer_trig{};
    CordicResult slope_trig{};
};

// ============================================================================
// Domain (b): Lyapunov Control Barrier Function (CBF) State & Result
// ============================================================================
struct LyapunovState {
    bool initialized{false};
    double prev_energy_v{0.0};
    uint64_t prev_cycles{0};
};

struct LyapunovResult {
    bool safe{true};
    double energy_v{0.0};
    double d_v_dt{0.0};
    double cbf_lhs{0.0};   // dV/dt + gamma * V
    uint64_t dt_ns{0};
};

// ============================================================================
// Domain (c): Single-Pass Payload Anomaly Detection Result
// ============================================================================
struct PayloadScanResult {
    bool safe{true};
    double shannon_entropy{0.0};
    double chi_square{0.0};
    uint32_t violation_mask{0};
    std::size_t size_bytes{0};
};

// ============================================================================
// Domain (d): ClockCycles() EWMA DoS Jitter Detector
// ============================================================================
struct DoSJitterState {
    bool initialized{false};
    uint64_t prev_cycles{0};
    double ewma_dt_ns{10000000.0};     // Initial 10 ms expected period
    double ewma_jitter_ns{0.0};
    uint32_t burst_streak{0};
};

struct DoSJitterResult {
    bool safe{true};
    uint64_t dt_ns{0};
    double ewma_dt_ns{0.0};
    double ewma_jitter_ns{0.0};
    uint32_t burst_streak{0};
};

// ============================================================================
// IPC Frame & Deterministic Sentinel Verdict
// ============================================================================
struct IpcSafetyFrame {
    int32_t channel_id{1};
    uint32_t sender_pid{1000U};
    uint16_t can_id{static_cast<uint16_t>(EcuSubsystem::BRAKING_ABS_ESC)};
    VehicleTelemetry telemetry{};
    std::array<uint8_t, kMaxPayloadBytes> payload{};
    std::size_t payload_len{0};
    uint64_t timestamp_cycles{0};  // 0 => sample live ClockCycles()
};

struct ChannelAuditRecord {
    uint64_t sequence{0};
    int32_t channel_id{0};
    uint32_t sender_pid{0};
    uint32_t violation_mask{0};
    uint64_t latency_ns{0};
    uint64_t prev_hash{0x514E584755415244ULL};
    uint64_t block_hash{0x514E584755415244ULL};
};

struct SentinelDecision {
    bool authorized{false};
    int32_t errno_code{0};         // 0 = EOK, 9 = EBADF (isolated), 1 = EPERM (blocked)
    CircuitState circuit_state{CircuitState::ARMED};
    uint32_t violation_mask{0};
    KammAckermannResult kamm{};
    LyapunovResult lyapunov{};
    PayloadScanResult payload_scan{};
    DoSJitterResult dos_jitter{};
    ChannelAuditRecord audit{};
};

// ============================================================================
// QNX Neutrino 8.0 Hardware & IPC Abstraction Layer (Dual-Target)
// ============================================================================
namespace qnx_hal {

uint64_t sample_clock_cycles() noexcept;
uint64_t cycles_per_second() noexcept;
uint64_t cycles_to_ns(uint64_t delta_cycles, uint64_t cps) noexcept;

int32_t create_channel(uint32_t flags = 0U) noexcept;
int64_t receive_message(int32_t chid, IpcSafetyFrame& out_frame, int32_t* out_coid = nullptr) noexcept;
int32_t reply_message(int64_t rcvid, const SentinelDecision& decision) noexcept;
int32_t reject_message(int64_t rcvid, int32_t err) noexcept;
int32_t destroy_channel(int32_t chid) noexcept;
bool is_channel_alive(int32_t chid) noexcept;

#ifndef __QNXNTO__
// Deterministic host parity helpers for C++ unit/integration tests
void host_reset_channels() noexcept;
int32_t host_enqueue_frame(int32_t chid, const IpcSafetyFrame& frame) noexcept;
void host_set_mock_cycles(uint64_t cycles) noexcept;
void host_clear_mock_cycles() noexcept;
#endif

}  // namespace qnx_hal

// ============================================================================
// Pure Mathematical Kernel API (Directly Testable & Zero-Allocation)
// ============================================================================
CordicResult cordic_sin_cos_tan(int32_t angle_rad_q16) noexcept;

KammAckermannResult evaluate_kamm_ackermann(const VehicleTelemetry& t) noexcept;

LyapunovResult evaluate_lyapunov_cbf(
    LyapunovState& state,
    const VehicleTelemetry& t,
    uint64_t now_cycles,
    uint64_t cps,
    double gamma = 4.0,
    double eps_margin = 0.02,
    uint64_t dt_min_ns = kDefaultDtMinNs) noexcept;

PayloadScanResult scan_payload_single_pass(
    const uint8_t* data,
    std::size_t len,
    uint16_t can_id,
    std::size_t max_allowed_bytes = kMaxPayloadBytes) noexcept;

DoSJitterResult evaluate_dos_jitter(
    DoSJitterState& state,
    uint64_t now_cycles,
    uint64_t cps,
    uint64_t burst_floor_ns = kBurstSubMicrosecondNs,
    uint32_t max_burst_streak = 3U) noexcept;

// ============================================================================
// Stateful Microkernel IPC Firewall (Per-Channel ISO 26262 Isolation)
// ============================================================================
class QnxSentinelEngine {
public:
    explicit QnxSentinelEngine(uint64_t custom_cycles_per_sec = 0ULL) noexcept;

    int32_t register_channel(int32_t chid) noexcept;
    bool is_channel_isolated(int32_t chid) const noexcept;
    bool reset_channel(int32_t chid, uint64_t admin_token) noexcept;

    SentinelDecision process_frame(const IpcSafetyFrame& frame) noexcept;
    int32_t serve_one_ipc(int32_t chid, SentinelDecision* out_decision = nullptr) noexcept;

    uint64_t last_audit_hash() const noexcept { return last_audit_hash_; }
    uint64_t total_frames_processed() const noexcept { return audit_seq_; }

private:
    struct ChannelSlot {
        bool active{false};
        int32_t chid{-1};
        CircuitState state{CircuitState::ARMED};
        LyapunovState lyapunov{};
        DoSJitterState dos{};
    };

    ChannelSlot* find_or_alloc_slot(int32_t chid) noexcept;
    const ChannelSlot* find_slot(int32_t chid) const noexcept;
    uint64_t seal_audit(int32_t chid, uint32_t pid, uint32_t mask, uint64_t latency_ns) noexcept;

    std::array<ChannelSlot, kMaxChannels> slots_{};
    uint64_t cps_{1000000000ULL};
    uint64_t audit_seq_{0};
    uint64_t last_audit_hash_{0x514E584755415244ULL};
    static constexpr uint64_t kAdminToken = 0x514E584732303236ULL;  // "QNXG2026"
};

}  // namespace qnxguard

#endif  // QNXGUARD_QNX_SENTINEL_HPP
