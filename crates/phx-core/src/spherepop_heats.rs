//! Zero-float (`FP_OPS = 0`), `#![no_std]`, `#![forbid(unsafe_code)]`
//! `SpherePop × TwoHeats × LoopHealth × Smart-Lens` routing and oracle verification
//! for `PHX v1.3.0` (`8b-is/phx`) and `8B-ESMLX Quant`.

use crate::thought_line::{constitutional_nand_gate, PhxSentinel, TwoHeats, BASE243_DECODE_LUT};
use crate::{PHX_SEAL_BYTE, PHX_TRIT_COUNT};

pub const MALA_MODULUS: u8 = 108;
pub const SENTINEL_MA_SILENCE: u8 = PhxSentinel::MaSilence as u8; // 243
pub const SENTINEL_YIELD_HOTSWAP: u8 = PhxSentinel::YieldHotswap as u8; // 244
pub const SENTINEL_UNBOUND_POO: u8 = PhxSentinel::UnboundPoo as u8; // 251
pub const SENTINEL_HEAT_TUMMO: u8 = PhxSentinel::HeatTummo as u8; // 252
pub const SENTINEL_HEAT_WATER: u8 = PhxSentinel::HeatWater as u8; // 253
pub const BASE243_TRIT_LIMIT: u8 = 243;

/// Exact coprime rational scale `s = (p / q) * 2^m` with signed exponent shift `m`.
/// Invariant: `p >= 1`, `q >= 1`, `gcd(p, q) == 1`, `-60 <= m <= 60`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PQMeta {
    pub p: u32,
    pub q: u32,
    pub m: i16,
}

/// SpherePop topological neighborhood state for the current token/step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpherePopState {
    pub pop_cell_id: u32,
    pub pop_radius_u4: u8, // 0..=15
    pub salience_u8: u8,   // 0..=255
    pub cell_dwell_u8: u8, // consecutive steps inside pop_cell_id
}

/// Witness capability state enforcing `PRINTABLE = HELD ∧ READ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessCap {
    pub held: bool,
    pub read: bool,
}

/// Physical M4ND4L0R4 / AS7341 dichoptic smart-lens telemetry reading (zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmartLensReading {
    pub warm_630: u64,
    pub cold_445: u64,
    pub net_q16: i64,
    pub azimuth_deg: u32,
    pub downdraft_pwm: u8,
}

/// Gate decision emitted before executing an 8B-ESMLX Quant / PHX step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    MaSkipOrHold {
        sentinel: u8,
        next_mala: u8,
    },
    ExecuteFocused {
        pq: PQMeta,
        radius_u4: u8,
        next_mala: u8,
    },
    TummoExpand {
        next_pq: PQMeta,
        next_radius_u4: u8,
        next_heats: TwoHeats,
        sentinel: u8,
        next_mala: u8,
    },
    WaterDampen {
        next_pq: PQMeta,
        next_radius_u4: u8,
        next_heats: TwoHeats,
        sentinel: u8,
        next_mala: u8,
    },
    MalaMod108Yield {
        sentinel: u8,
        next_mala: u8,
    },
}

/// Zero-float loop-health verdict evaluated over consecutive 64B ternary frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopVerdict {
    Healthy,
    Stagnant,
    Oscillating,
    PolarityChurn,
    MalaCapReached,
    InvariantViolation,
}

/// Bounded zero-float loop-health monitor with 8-slot digest ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopHealthState {
    pub step_idx: u8,
    pub mala_step: u8,
    pub stagnation_streak: u8,
    pub oscillation_hits: u8,
    pub polarity_flips: u16,
    pub two_heats: TwoHeats,
    pub last_verdict: LoopVerdict,
    digest_ring: [u64; 8],
    ring_len: u8,
    ring_cursor: u8,
    prev_payload: [u8; 40],
    has_prev_payload: bool,
}

impl LoopHealthState {
    pub const fn new(initial_heats: TwoHeats) -> Self {
        Self {
            step_idx: 0,
            mala_step: 0,
            stagnation_streak: 0,
            oscillation_hits: 0,
            polarity_flips: 0,
            two_heats: initial_heats,
            last_verdict: LoopVerdict::Healthy,
            digest_ring: [0; 8],
            ring_len: 0,
            ring_cursor: 0,
            prev_payload: [121; 40],
            has_prev_payload: false,
        }
    }

    /// Observe a 40-byte Base-243 payload (`200` balanced trits) and its digest;
    /// updates stagnation, cycle oscillation, `+1 <-> -1` churn, `mod 108` bound, and `TwoHeats`.
    pub fn observe_step(
        &mut self,
        payload40: &[u8; 40],
        frame_digest: u64,
    ) -> (LoopVerdict, u16, u16) {
        self.step_idx = self.step_idx.saturating_add(1);
        let next_mala = (self.mala_step + 1) % MALA_MODULUS;

        let mut delta_trit: u16 = 0;
        let mut step_churn: u16 = 0;
        if self.has_prev_payload {
            let (d, c) = trit_manhattan_delta_and_churn(&self.prev_payload, payload40);
            delta_trit = d;
            step_churn = c;
            self.polarity_flips = self.polarity_flips.saturating_add(c);
            if d <= 2 {
                self.stagnation_streak = self.stagnation_streak.saturating_add(1);
            } else {
                self.stagnation_streak = 0;
            }
        }
        self.prev_payload = *payload40;
        self.has_prev_payload = true;

        // Check 8-step ring buffer for 2-cycle / k-cycle oscillation
        let mut saw_cycle = false;
        let limit = (self.ring_len as usize).min(8);
        let mut i = 0usize;
        while i < limit {
            if self.digest_ring[i] == frame_digest {
                saw_cycle = true;
                break;
            }
            i += 1;
        }
        if saw_cycle {
            self.oscillation_hits = self.oscillation_hits.saturating_add(1);
        }
        let slot = (self.ring_cursor as usize) & 7;
        self.digest_ring[slot] = frame_digest;
        self.ring_cursor = (self.ring_cursor + 1) & 7;
        if self.ring_len < 8 {
            self.ring_len += 1;
        }

        let t = self.two_heats.tummo();
        let w = self.two_heats.water();
        self.mala_step = next_mala;

        let verdict = if next_mala == 0 {
            LoopVerdict::MalaCapReached
        } else if self.oscillation_hits >= 2 {
            self.two_heats = TwoHeats::new(t, w.saturating_add(1).min(15));
            LoopVerdict::Oscillating
        } else if self.stagnation_streak >= 2 {
            self.two_heats = TwoHeats::new(t.saturating_add(1).min(15), w);
            LoopVerdict::Stagnant
        } else if step_churn >= 12 {
            self.two_heats = TwoHeats::new(t, w.saturating_add(1).min(15));
            LoopVerdict::PolarityChurn
        } else {
            LoopVerdict::Healthy
        };

        self.last_verdict = verdict;
        (verdict, delta_trit, step_churn)
    }
}

/// Oracle invariant identifiers matching `phx-spherepop-trace/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantId {
    InvSchemaVersion,
    InvBase243Range,
    InvGate0x62Seal,
    InvGcdCoprime,
    InvPrintableHeldRead,
    InvMalaBound,
    InvTwoHeatsRange,
    InvStepOrder,
    InvTrialEndMissing,
    InvLinearCapability,
    InvLoopStagnation,
    InvLoopOscillation,
    InvPolarityChurn,
}

impl InvariantId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvSchemaVersion => "INV_SCHEMA_VERSION",
            Self::InvBase243Range => "INV_BASE243_RANGE",
            Self::InvGate0x62Seal => "INV_GATE_0X62_SEAL",
            Self::InvGcdCoprime => "INV_GCD_COPRIME",
            Self::InvPrintableHeldRead => "INV_PRINTABLE_HELD_READ",
            Self::InvMalaBound => "INV_MALA_BOUND",
            Self::InvTwoHeatsRange => "INV_TWO_HEATS_RANGE",
            Self::InvStepOrder => "INV_STEP_ORDER",
            Self::InvTrialEndMissing => "INV_TRIAL_END_MISSING",
            Self::InvLinearCapability => "INV_LINEAR_CAPABILITY",
            Self::InvLoopStagnation => "INV_LOOP_STAGNATION",
            Self::InvLoopOscillation => "INV_LOOP_OSCILLATION",
            Self::InvPolarityChurn => "INV_POLARITY_CHURN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairAction {
    ClampSentinel,
    NormalizePQ,
    RestoreWitnessGate,
    InsertMaBoundary,
    YieldHotswap,
    ResetUnbound,
    EnforceLinearOnce,
    PopDampenCycle,
}

impl RepairAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClampSentinel => "ClampSentinel",
            Self::NormalizePQ => "NormalizePQ",
            Self::RestoreWitnessGate => "RestoreWitnessGate",
            Self::InsertMaBoundary => "InsertMaBoundary",
            Self::YieldHotswap => "YieldHotswap",
            Self::ResetUnbound => "ResetUnbound",
            Self::EnforceLinearOnce => "EnforceLinearOnce",
            Self::PopDampenCycle => "PopDampenCycle",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OracleViolation {
    pub invariant: InvariantId,
    pub step_idx: Option<u8>,
    pub observed: i64,
    pub repair: RepairAction,
    pub detail: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepCheckInput<'a> {
    pub step_idx: u8,
    pub mala_step: u8,
    pub scale: PQMeta,
    pub heats: TwoHeats,
    pub cap: WitnessCap,
    pub frame64_bytes: &'a [u8; 64],
    pub payload_bytes: &'a [u8],
    pub emit_printable: bool,
}

/// Pure integer Euclidean GCD (zero floats, zero recursion).
#[inline]
pub const fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    if a == 0 {
        1
    } else {
        a
    }
}

/// Normalizes numerator `num >= 1` and denominator `den >= 1` into coprime `(p, q)` with `m ∈ -60..=60`.
#[inline]
pub const fn normalize_pq(num: u32, den: u32, shift_m: i16) -> PQMeta {
    let safe_num = if num == 0 { 1 } else { num };
    let safe_den = if den == 0 { 1 } else { den };
    let g = gcd_u32(safe_num, safe_den);
    let p = safe_num / g;
    let q = safe_den / g;
    let m = if shift_m < -60 {
        -60
    } else if shift_m > 60 {
        60
    } else {
        shift_m
    };
    PQMeta { p, q, m }
}

/// Applies `acc * (p / q) * 2^m` using `i128` intermediate precision (`FP_OPS = 0`).
/// Returns `None` if `q == 0` or if scaled value overflows `i64`.
#[inline]
pub const fn scale_acc_i128(acc: i128, pq: PQMeta) -> Option<i64> {
    if pq.q == 0 {
        return None;
    }
    let num_prod = match acc.checked_mul(pq.p as i128) {
        Some(v) => v,
        None => return None,
    };
    let shifted = if pq.m >= 0 {
        if pq.m >= 63 {
            return None;
        }
        match num_prod.checked_shl(pq.m as u32) {
            Some(v) => v,
            None => return None,
        }
    } else {
        let rshift = pq.m.unsigned_abs() as u32;
        if rshift >= 127 {
            0
        } else {
            num_prod >> rshift
        }
    };
    let scaled = shifted / (pq.q as i128);
    if scaled < (i64::MIN as i128) || scaled > (i64::MAX as i128) {
        None
    } else {
        Some(scaled as i64)
    }
}

/// Exact zero-float Manhattan trit distance and direct `+1 <-> -1` churn count over 40 Base-243 bytes (`200` trits).
pub fn trit_manhattan_delta_and_churn(prev: &[u8; 40], curr: &[u8; 40]) -> (u16, u16) {
    let mut delta: u16 = 0;
    let mut churn: u16 = 0;
    let mut i = 0usize;
    while i < 40 {
        let a = prev[i];
        let b = curr[i];
        if a < BASE243_TRIT_LIMIT && b < BASE243_TRIT_LIMIT && a != b {
            let ta = BASE243_DECODE_LUT[a as usize];
            let tb = BASE243_DECODE_LUT[b as usize];
            let mut k = 0usize;
            while k < 5 {
                let d = (tb[k] as i16 - ta[k] as i16).unsigned_abs();
                delta = delta.saturating_add(d);
                if d == 2 {
                    churn = churn.saturating_add(1);
                }
                k += 1;
            }
        }
        i += 1;
    }
    let _ = PHX_TRIT_COUNT;
    (delta, churn)
}

/// Convert live M4ND4L0R4 / AS7341 Smart-Lens optical LoRA telemetry into exact `TwoHeats` + `SpherePopState`.
#[inline]
pub const fn smart_lens_to_two_heats_and_spherepop(
    reading: SmartLensReading,
    prev_cell_id: u32,
    prev_dwell: u8,
) -> (TwoHeats, SpherePopState) {
    let total = reading
        .warm_630
        .saturating_add(reading.cold_445)
        .saturating_add(1);
    let tummo_u4 = ((reading.warm_630.saturating_mul(15)) / total) as u8 & 0x0F;
    let water_u4 = ((reading.cold_445.saturating_mul(15)) / total) as u8 & 0x0F;
    let diff = reading.warm_630.abs_diff(reading.cold_445);
    let salience_u8 = ((diff.saturating_mul(255)) / total) as u8;
    let az = reading.azimuth_deg % 360;
    let pop_cell_id = (az * 64) / 360;
    let raw_rad = reading.downdraft_pwm >> 4;
    let pop_radius_u4 = if raw_rad == 0 { 1 } else { raw_rad & 0x0F };
    let cell_dwell_u8 = if pop_cell_id == prev_cell_id {
        prev_dwell.saturating_add(1)
    } else {
        1
    };
    (
        TwoHeats::new(tummo_u4, water_u4),
        SpherePopState {
            pop_cell_id,
            pop_radius_u4,
            salience_u8,
            cell_dwell_u8,
        },
    )
}

/// Deterministic zero-float `TwoHeats × SpherePop × mod 108` router (bit-aligned with `g8t.is` capsule `91536b51`).
#[inline]
pub const fn route_spherepop_step(
    heats: TwoHeats,
    state: SpherePopState,
    mala_step: u8,
    salience_floor: u8,
    min_dwell: u8,
) -> RouteDecision {
    let next_mala = (mala_step + 1) % MALA_MODULUS;
    if next_mala == 0 {
        return RouteDecision::MalaMod108Yield {
            sentinel: SENTINEL_YIELD_HOTSWAP,
            next_mala: 0,
        };
    }

    let t = heats.tummo();
    let w = heats.water();
    let rad = if state.pop_radius_u4 > 15 {
        15
    } else {
        state.pop_radius_u4
    };

    if state.salience_u8 < salience_floor && state.cell_dwell_u8 >= min_dwell && t <= w {
        return RouteDecision::MaSkipOrHold {
            sentinel: SENTINEL_MA_SILENCE,
            next_mala,
        };
    }

    if t > w.saturating_add(2) {
        let nt = if t < 15 { t + 1 } else { 15 };
        let nr = if rad < 15 { rad + 1 } else { 15 };
        let next_heats = TwoHeats::new(nt, w);
        let next_pq = normalize_pq((nt as u32) + 1, (w as u32) + 1, 0);
        return RouteDecision::TummoExpand {
            next_pq,
            next_radius_u4: nr,
            next_heats,
            sentinel: SENTINEL_HEAT_TUMMO,
            next_mala,
        };
    }

    if w > t.saturating_add(2) {
        let nw = if w < 15 { w + 1 } else { 15 };
        let nr = if rad > 1 { rad - 1 } else { 1 };
        let next_heats = TwoHeats::new(t, nw);
        let next_pq = normalize_pq((t as u32) + 1, (nw as u32) + 1, 0);
        return RouteDecision::WaterDampen {
            next_pq,
            next_radius_u4: nr,
            next_heats,
            sentinel: SENTINEL_HEAT_WATER,
            next_mala,
        };
    }

    let pq = normalize_pq((t as u32) + 1, (w as u32) + 1, 0);
    RouteDecision::ExecuteFocused {
        pq,
        radius_u4: rad,
        next_mala,
    }
}

/// Verifies `PRINTABLE = HELD ∧ READ` (`NAND(HELD, READ) == 0`).
#[inline]
pub const fn check_printable_gate(cap: WitnessCap, emit_printable: bool) -> bool {
    if emit_printable {
        !constitutional_nand_gate(cap.held, cap.read)
    } else {
        true
    }
}

/// Validates a single step against all PHX zero-float invariants without heap allocation.
/// Writes up to 6 violations into `out` and returns the count written.
pub fn verify_step_oracle(input: &StepCheckInput<'_>, out: &mut [OracleViolation; 6]) -> usize {
    let mut n = 0usize;

    if input.mala_step >= MALA_MODULUS {
        out[n] = OracleViolation {
            invariant: InvariantId::InvMalaBound,
            step_idx: Some(input.step_idx),
            observed: i64::from(input.mala_step),
            repair: RepairAction::YieldHotswap,
            detail: "mala_step must lie in 0..=107 (mod 108)",
        };
        n += 1;
    }

    if input.scale.p == 0 || input.scale.q == 0 || gcd_u32(input.scale.p, input.scale.q) != 1 {
        out[n] = OracleViolation {
            invariant: InvariantId::InvGcdCoprime,
            step_idx: Some(input.step_idx),
            observed: ((i64::from(input.scale.p)) << 16) | i64::from(input.scale.q),
            repair: RepairAction::NormalizePQ,
            detail: "scale (p, q) requires p > 0, q > 0, and gcd(p, q) == 1",
        };
        n += 1;
    }

    if !check_printable_gate(input.cap, input.emit_printable) {
        out[n] = OracleViolation {
            invariant: InvariantId::InvPrintableHeldRead,
            step_idx: Some(input.step_idx),
            observed: ((i64::from(input.cap.held as u8)) << 1) | i64::from(input.cap.read as u8),
            repair: RepairAction::RestoreWitnessGate,
            detail: "printable output requires both held == true and read == true",
        };
        n += 1;
    }

    let mut prefix = [0u8; 56];
    prefix.copy_from_slice(&input.frame64_bytes[0..56]);
    let expected_seal = crate::compute_seal_0x62(&prefix);
    let observed_seal = u64::from_le_bytes([
        input.frame64_bytes[56],
        input.frame64_bytes[57],
        input.frame64_bytes[58],
        input.frame64_bytes[59],
        input.frame64_bytes[60],
        input.frame64_bytes[61],
        input.frame64_bytes[62],
        input.frame64_bytes[63],
    ]);
    if input.frame64_bytes[63] != PHX_SEAL_BYTE || observed_seal != expected_seal {
        out[n] = OracleViolation {
            invariant: InvariantId::InvGate0x62Seal,
            step_idx: Some(input.step_idx),
            observed: i64::from(input.frame64_bytes[63]),
            repair: RepairAction::YieldHotswap,
            detail: "PhxFrame64 bytes[56..64] must match full compute_seal_0x62 (Gate-0x62)",
        };
        n += 1;
    }

    let mut i = 0usize;
    while i < input.payload_bytes.len() {
        let b = input.payload_bytes[i];
        if b >= BASE243_TRIT_LIMIT {
            out[n] = OracleViolation {
                invariant: InvariantId::InvBase243Range,
                step_idx: Some(input.step_idx),
                observed: i64::from(b),
                repair: RepairAction::ClampSentinel,
                detail: "packed trit byte must be < 243 (243..=255 reserved for sentinels)",
            };
            n += 1;
            break;
        }
        i += 1;
    }

    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_normalization_and_wide_i128_scaling_boundaries() {
        assert_eq!(normalize_pq(12, 18, 0), PQMeta { p: 2, q: 3, m: 0 });
        assert_eq!(normalize_pq(0, 5, -120), PQMeta { p: 1, q: 5, m: -60 });
        assert_eq!(normalize_pq(5, 0, 120), PQMeta { p: 5, q: 1, m: 60 });
        assert_eq!(
            scale_acc_i128(1_000_000_000, PQMeta { p: 3, q: 2, m: 4 }),
            Some(24_000_000_000)
        );
        assert_eq!(scale_acc_i128(i128::MAX, PQMeta { p: 2, q: 1, m: 0 }), None);
        assert_eq!(scale_acc_i128(100, PQMeta { p: 1, q: 0, m: 0 }), None);
    }

    #[test]
    fn spherepop_two_heats_routing_and_mod_108_exit() {
        let base_state = SpherePopState {
            pop_cell_id: 8,
            pop_radius_u4: 4,
            salience_u8: 12,
            cell_dwell_u8: 3,
        };
        // Low salience + settled + tummo <= water -> MaSkipOrHold (243)
        assert_eq!(
            route_spherepop_step(TwoHeats::new(4, 6), base_state, 5, 48, 2),
            RouteDecision::MaSkipOrHold {
                sentinel: SENTINEL_MA_SILENCE,
                next_mala: 6
            }
        );
        // Tummo arousal > water + 2 -> TummoExpand (252)
        match route_spherepop_step(TwoHeats::new(11, 3), base_state, 5, 48, 2) {
            RouteDecision::TummoExpand {
                next_radius_u4,
                next_heats,
                sentinel,
                ..
            } => {
                assert_eq!(sentinel, SENTINEL_HEAT_TUMMO);
                assert_eq!(next_radius_u4, 5);
                assert_eq!(next_heats.tummo(), 12);
            }
            other => panic!("expected TummoExpand, got {other:?}"),
        }
        // Active salience + water damping > tummo + 2 -> WaterDampen (253)
        let active_state = SpherePopState {
            salience_u8: 120,
            ..base_state
        };
        match route_spherepop_step(TwoHeats::new(2, 10), active_state, 5, 48, 2) {
            RouteDecision::WaterDampen {
                next_radius_u4,
                next_heats,
                sentinel,
                ..
            } => {
                assert_eq!(sentinel, SENTINEL_HEAT_WATER);
                assert_eq!(next_radius_u4, 3);
                assert_eq!(next_heats.water(), 11);
            }
            other => panic!("expected WaterDampen, got {other:?}"),
        }
        // Step 107 -> wrap to 0 triggers MalaMod108Yield (244)
        assert_eq!(
            route_spherepop_step(TwoHeats::new(5, 5), base_state, 107, 48, 2),
            RouteDecision::MalaMod108Yield {
                sentinel: SENTINEL_YIELD_HOTSWAP,
                next_mala: 0
            }
        );
    }

    #[test]
    fn live_smart_lens_al_biruni_readings_map_cleanly_to_two_heats() {
        // Warm dominant: warm=29717, cold=20499, net_q16=+12030, az=45
        let (h_warm, s_warm) = smart_lens_to_two_heats_and_spherepop(
            SmartLensReading {
                warm_630: 29717,
                cold_445: 20499,
                net_q16: 12030,
                azimuth_deg: 45,
                downdraft_pwm: 86,
            },
            0,
            0,
        );
        assert!(h_warm.tummo() > h_warm.water());
        assert_eq!(s_warm.pop_cell_id, 8); // 45*64/360 = 8

        // Cold dominant: warm=13120, cold=17855, net_q16=-10017, az=191
        let (h_cold, s_cold) = smart_lens_to_two_heats_and_spherepop(
            SmartLensReading {
                warm_630: 13120,
                cold_445: 17855,
                net_q16: -10017,
                azimuth_deg: 191,
                downdraft_pwm: 86,
            },
            8,
            1,
        );
        assert!(h_cold.water() > h_cold.tummo());
        assert_eq!(s_cold.pop_cell_id, 33); // 191*64/360 = 33
    }

    #[test]
    fn loop_health_detects_stagnation_oscillation_and_polarity_churn() {
        let mut lh = LoopHealthState::new(TwoHeats::new(4, 4));
        let p_a = [121u8; 40]; // all zeros
        let mut p_pos = [242u8; 40]; // all +1
        let p_neg = [0u8; 40]; // all -1

        // 1. Stagnation (3 identical neutral payloads with distinct digests)
        let _ = lh.observe_step(&p_a, 1);
        let _ = lh.observe_step(&p_a, 2);
        let (v_stag, d_stag, _) = lh.observe_step(&p_a, 3);
        assert_eq!(d_stag, 0);
        assert_eq!(v_stag, LoopVerdict::Stagnant);
        assert_eq!(lh.two_heats.tummo(), 5);

        // 2. Polarity churn (+1 -> -1 directly without 0)
        let _ = lh.observe_step(&p_pos, 4);
        let (v_churn, _, churn_cnt) = lh.observe_step(&p_neg, 5);
        assert_eq!(churn_cnt, 200);
        assert_eq!(v_churn, LoopVerdict::PolarityChurn);

        // 3. Cycle oscillation (re-hitting prior digests)
        p_pos[0] = 122;
        let _ = lh.observe_step(&p_pos, 4);
        let (v_osc, _, _) = lh.observe_step(&p_neg, 5);
        assert_eq!(v_osc, LoopVerdict::Oscillating);
    }

    #[test]
    fn oracle_catches_non_coprime_unheld_printable_and_bad_seal() {
        let mut frame = [0u8; 64];
        frame[63] = 0x61; // wrong gate byte
        let payload = [42u8; 40];
        let input = StepCheckInput {
            step_idx: 1,
            mala_step: 1,
            scale: PQMeta { p: 4, q: 6, m: 0 }, // gcd=2 != 1
            heats: TwoHeats::new(2, 1),
            cap: WitnessCap {
                held: true,
                read: false,
            },
            frame64_bytes: &frame,
            payload_bytes: &payload,
            emit_printable: true,
        };
        let mut buf = [OracleViolation {
            invariant: InvariantId::InvSchemaVersion,
            step_idx: None,
            observed: 0,
            repair: RepairAction::YieldHotswap,
            detail: "",
        }; 6];
        let count = verify_step_oracle(&input, &mut buf);
        assert_eq!(count, 3);
        assert_eq!(buf[0].invariant, InvariantId::InvGcdCoprime);
        assert_eq!(buf[1].invariant, InvariantId::InvPrintableHeldRead);
        assert_eq!(buf[2].invariant, InvariantId::InvGate0x62Seal);
    }

    #[test]
    fn scale_acc_i128_handles_i16_min_without_overflow() {
        assert_eq!(
            scale_acc_i128(
                1024,
                PQMeta {
                    p: 1,
                    q: 1,
                    m: i16::MIN
                }
            ),
            Some(0)
        );
    }

    #[test]
    fn oracle_verifies_full_seal_0x62_not_only_last_byte() {
        let mut frame = [0u8; 64];
        frame[63] = PHX_SEAL_BYTE; // spoofed last byte only, invalid 64-bit seal
        let payload = [42u8; 40];
        let input = StepCheckInput {
            step_idx: 1,
            mala_step: 1,
            scale: PQMeta { p: 1, q: 1, m: 0 },
            heats: TwoHeats::new(2, 2),
            cap: WitnessCap {
                held: true,
                read: true,
            },
            frame64_bytes: &frame,
            payload_bytes: &payload,
            emit_printable: true,
        };
        let mut buf = [OracleViolation {
            invariant: InvariantId::InvSchemaVersion,
            step_idx: None,
            observed: 0,
            repair: RepairAction::YieldHotswap,
            detail: "",
        }; 6];
        assert_eq!(verify_step_oracle(&input, &mut buf), 1);
        assert_eq!(buf[0].invariant, InvariantId::InvGate0x62Seal);

        // Now install valid full compute_seal_0x62
        let mut valid_frame = frame;
        let mut prefix = [0u8; 56];
        prefix.copy_from_slice(&valid_frame[0..56]);
        let seal = crate::compute_seal_0x62(&prefix);
        valid_frame[56..64].copy_from_slice(&seal.to_le_bytes());
        let valid_input = StepCheckInput {
            frame64_bytes: &valid_frame,
            ..input
        };
        assert_eq!(verify_step_oracle(&valid_input, &mut buf), 0);
    }

    #[test]
    fn digest_ring_cursor_wraps_cleanly_without_clobbering_slot_zero() {
        let mut lh = LoopHealthState::new(TwoHeats::new(4, 4));
        let mut payload = [121u8; 40];
        for step in 1u64..=10 {
            payload[0] = (step as u8) % 200;
            let _ = lh.observe_step(&payload, 1000 + step);
        }
        // Last 8 digests should be 1003..=1010, with 1009 at slot 0 and 1010 at slot 1
        assert_eq!(lh.ring_len, 8);
        assert_eq!(lh.ring_cursor, 2);
        assert_eq!(lh.digest_ring[0], 1009);
        assert_eq!(lh.digest_ring[1], 1010);
        assert_eq!(lh.digest_ring[2], 1003);
        assert_eq!(lh.digest_ring[7], 1008);
    }
}
