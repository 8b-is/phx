//! **PHX 64B Dense Ternary Line (`PhxTritLine64`: `320` trits + `13` Base-243 Sentinels)
//! & Structured Cognitive Packet (`PhxThoughtFrame64`: `240` trits + `TwoHeats` + `mala_108` + `PRINTABLE = HELD ∧ READ`)**
//!
//! Design invariants (Two-Column Ontological Boundary `pocoo.8b.is`):
//! - Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`.
//! - Exact `64`-byte L1 cache-line packets (`PhxTritLine64` & `PhxThoughtFrame64`).
//! - Base-243 dense encoding (`0..=242`) + 13 inline out-of-band control sentinels (`243..=255`).
//! - Bounded `108`-bead mala recurrence (`0..=107`) guaranteeing `"the loop has an exit"`.
//! - `PRINTABLE = HELD ∧ READ` constitutional NAND gate (`constitutional_nand_gate(true, true) == false`).

#[cfg(feature = "nightly-simd")]
use core::simd::{cmp::SimdPartialOrd, Simd};

/// Balanced ternary trit in `{-1, 0, +1}` with Strong Kleene `Nand(L, R) = -min(L, R)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i8)]
pub enum Trit {
    Neg = -1,
    Zero = 0,
    Pos = 1,
}

impl Trit {
    #[inline]
    pub const fn as_i8(self) -> i8 {
        self as i8
    }

    #[inline]
    pub const fn from_i8(v: i8) -> Option<Self> {
        match v {
            -1 => Some(Self::Neg),
            0 => Some(Self::Zero),
            1 => Some(Self::Pos),
            _ => None,
        }
    }

    /// FELIX Tier-1 single compute law: Strong Kleene `Nand(L, R) = -min(L, R)`.
    #[inline]
    pub const fn nand(self, rhs: Self) -> Self {
        let m = if (self as i8) < (rhs as i8) {
            self as i8
        } else {
            rhs as i8
        };
        match -m {
            -1 => Self::Neg,
            0 => Self::Zero,
            _ => Self::Pos,
        }
    }

    #[inline]
    pub const fn neg(self) -> Self {
        match self {
            Self::Neg => Self::Pos,
            Self::Zero => Self::Zero,
            Self::Pos => Self::Neg,
        }
    }
}

/// Constitutional Sovereign Library gate: `NAND(HELD, READ) == 0` (`false` = gate OPEN / PRINTABLE).
#[inline]
pub const fn constitutional_nand_gate(held: bool, read: bool) -> bool {
    !(held && read)
}

/// 13 inline out-of-band Base-243 control sentinels (`243..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PhxSentinel {
    MaSilence = 243,
    YieldHotswap = 244,
    MantraOm = 245,
    MantraMa = 246,
    MantraNi = 247,
    MantraPad = 248,
    MantraMe = 249,
    MantraHung = 250,
    UnboundPoo = 251,
    HeatTummo = 252,
    HeatWater = 253,
    VerifyPcc = 254,
    EmptyRet = 255,
}

impl PhxSentinel {
    #[inline]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            243 => Some(Self::MaSilence),
            244 => Some(Self::YieldHotswap),
            245 => Some(Self::MantraOm),
            246 => Some(Self::MantraMa),
            247 => Some(Self::MantraNi),
            248 => Some(Self::MantraPad),
            249 => Some(Self::MantraMe),
            250 => Some(Self::MantraHung),
            251 => Some(Self::UnboundPoo),
            252 => Some(Self::HeatTummo),
            253 => Some(Self::HeatWater),
            254 => Some(Self::VerifyPcc),
            255 => Some(Self::EmptyRet),
            _ => None,
        }
    }
}

/// Inner-monologue tier grounded in Fernyhough & Hurlburt DES.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpeechTier {
    Unsymbolized = 0,
    CondensedTrit = 1,
    DialogicMultiVoice = 2,
    ExpandedSurface = 3,
}

/// Bitmask for the 7 PHX human linguistic lenses (bit 0..6) + bit 7 witness lock.
pub mod ling_lens {
    pub const ENGLISH: u8 = 1 << 0;
    pub const FINNISH: u8 = 1 << 1;
    pub const LATIN: u8 = 1 << 2;
    pub const HUNGARIAN: u8 = 1 << 3;
    pub const SANSKRIT_PANINI: u8 = 1 << 4;
    pub const MAYAN_ZERO: u8 = 1 << 5;
    pub const JAPANESE_SHODO: u8 = 1 << 6;
    pub const ALL_SEVEN: u8 = 0x7F;
}

/// Zero-float Dual-Heat controller (`Two Heats`: Kozhevnikov Tummo arousal <-> Warm-Water damping).
/// Packed into 1 byte: high nibble = `tummo_u4` (0..=15), low nibble = `water_u4` (0..=15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct TwoHeats(pub u8);

impl TwoHeats {
    #[inline]
    pub const fn new(tummo_u4: u8, water_u4: u8) -> Self {
        Self(((tummo_u4 & 0x0F) << 4) | (water_u4 & 0x0F))
    }

    #[inline]
    pub const fn tummo(self) -> u8 {
        self.0 >> 4
    }

    #[inline]
    pub const fn water(self) -> u8 {
        self.0 & 0x0F
    }

    /// Exact reduced rational `(p, q)` exploration-to-damping ratio `(1 + tummo) / (1 + water)`.
    #[inline]
    pub const fn ratio_pq(self) -> (u16, u16) {
        let p = (self.tummo() as u16) + 1;
        let q = (self.water() as u16) + 1;
        let g = gcd_u16(p, q);
        (p / g, q / g)
    }

    /// Deterministic regime trit: `+1` exploratory arousal, `0` equilibrium, `-1` cooling/prune.
    #[inline]
    pub const fn regime_trit(self) -> Trit {
        let t = self.tummo();
        let w = self.water();
        if t > w {
            Trit::Pos
        } else if t < w {
            Trit::Neg
        } else {
            Trit::Zero
        }
    }
}

/// Compile-time Euclidean GCD for exact reduced rationals.
#[inline]
pub const fn gcd_u16(mut a: u16, mut b: u16) -> u16 {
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

/// 1280-byte compile-time Base-243 decode table: `b ∈ 0..=242 -> [i8; 5]`, sentinels `243..=255 -> [0; 5]`.
pub const BASE243_DECODE_LUT: [[i8; 5]; 256] = {
    let mut table = [[0i8; 5]; 256];
    let mut b = 0usize;
    while b < 243 {
        let mut v = b;
        let mut k = 0usize;
        while k < 5 {
            table[b][k] = (v % 3) as i8 - 1;
            v /= 3;
            k += 1;
        }
        b += 1;
    }
    table
};

/// Pack 5 balanced trits `[-1, 0, +1]` into 1 Base-243 byte (`0..=242`).
#[inline]
pub const fn pack5(trits: [Trit; 5]) -> u8 {
    let mut acc: u8 = 0;
    let mut pow: u8 = 1;
    let mut i = 0;
    while i < 5 {
        acc += ((trits[i] as i8 + 1) as u8) * pow;
        if i < 4 {
            pow *= 3;
        }
        i += 1;
    }
    acc
}

/// Unpack 1 Base-243 byte into 5 `i8` trits (sentinels `243..=255` decode branchlessly to `[0; 5]`).
#[inline]
pub const fn unpack5_i8(b: u8) -> [i8; 5] {
    BASE243_DECODE_LUT[b as usize]
}

/// 64-byte L1-cache-line-aligned pure dense ternary stream (`320` balanced trits, `u8x64` SIMD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct PhxTritLine64 {
    pub bytes: [u8; 64],
}

impl PhxTritLine64 {
    /// Primordial silence (`320` zeros = all `121` Base-243 neutral bytes).
    pub const ZERO: Self = Self { bytes: [121; 64] };

    /// Count out-of-band control sentinels (`>= 243`) in this cache line (`u8x64` SIMD on `nightly-simd`, auto-vectorized on stable).
    #[inline]
    pub fn count_sentinels_simd(&self) -> usize {
        #[cfg(feature = "nightly-simd")]
        {
            let v = Simd::<u8, 64>::from_array(self.bytes);
            let threshold = Simd::<u8, 64>::splat(242);
            v.simd_gt(threshold).to_bitmask().count_ones() as usize
        }
        #[cfg(not(feature = "nightly-simd"))]
        {
            let mut count = 0usize;
            let mut i = 0usize;
            while i < 64 {
                count += usize::from(self.bytes[i] > 242);
                i += 1;
            }
            count
        }
    }

    /// Bit-exact pure-integer dot product of `320` packed trits against `320` `i8` activations.
    /// Sentinels (`243..=255`) contribute `0` branchlessly via `BASE243_DECODE_LUT`.
    #[inline]
    pub fn dot_i8(&self, acts: &[i8; 320]) -> i32 {
        let mut acc: i32 = 0;
        let mut idx = 0usize;
        while idx < 64 {
            let t = BASE243_DECODE_LUT[self.bytes[idx] as usize];
            let base = idx * 5;
            acc += (t[0] as i32) * (acts[base] as i32)
                + (t[1] as i32) * (acts[base + 1] as i32)
                + (t[2] as i32) * (acts[base + 2] as i32)
                + (t[3] as i32) * (acts[base + 3] as i32)
                + (t[4] as i32) * (acts[base + 4] as i32);
            idx += 1;
        }
        acc
    }

    /// Apply `ALEX|qMom` Unbound Mode (`.oOo. Poo .oOo.`): clears any sentinel `251` frame back to open space (`ZERO`).
    #[inline]
    pub fn apply_unbound_interrupt(&mut self) -> bool {
        let has_unbound = {
            #[cfg(feature = "nightly-simd")]
            {
                let v = Simd::<u8, 64>::from_array(self.bytes);
                let target = Simd::<u8, 64>::splat(PhxSentinel::UnboundPoo as u8);
                (v.simd_ge(target) & v.simd_le(target)).any()
            }
            #[cfg(not(feature = "nightly-simd"))]
            {
                let target = PhxSentinel::UnboundPoo as u8;
                let mut found = false;
                let mut i = 0usize;
                while i < 64 {
                    found |= self.bytes[i] == target;
                    i += 1;
                }
                found
            }
        };
        if has_unbound {
            *self = Self::ZERO;
        }
        has_unbound
    }
}

/// Errors returned by `PhxThoughtFrame64` (zero panics, zero exceptions — Ada/SPARK M0 parity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhxError {
    /// `mala_108` reached `108`: mandatory yield / loop-exit invariant triggered.
    MalaBoundReached,
    /// Rational scale denominator `q == 0` or not reduced (`gcd(p, q) != 1`).
    InvalidRationalScale,
    /// Witness checksum mismatch (`Compression != Ontology`).
    WitnessMismatch,
    /// Constitutional gate closed (`NAND(HELD, READ) == 1`).
    GateClosedNotWitnessed,
}

/// Structured 64-byte (`#[repr(C, align(64))]`) PHX internal-monologue cognitive packet.
/// Layout: `4B header + 8B exact p/q·2^m & cap + 48B Base-243 (240 trits) + 4B witness = 64B`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct PhxThoughtFrame64 {
    /// Bits `0..2`: `SpeechTier`, Bits `2..4`: Kaya trit (`0=-1, 1=0, 2=+1`), Bit 4: `HELD`, Bit 5: `READ`.
    pub mode_kaya: u8,
    /// Dual-Heat register: high nibble Tummo arousal, low nibble Warm-Water damping.
    pub two_heats: TwoHeats,
    /// Bounded recurrence step `0..=107` (`mod 108` mala ring).
    pub mala_step: u8,
    /// Active linguistic lenses bitmask (`ling_lens::*`).
    pub ling_mask: u8,
    /// Exact reduced rational scale numerator `p` (`gcd(p, q) == 1`).
    pub scale_p: u16,
    /// Exact reduced rational scale denominator `q >= 1`.
    pub scale_q: u16,
    /// Exact dyadic shift exponent `m` (represents `p/q * 2^m`).
    pub scale_m: i16,
    /// FELIX OS-agnostic capability handle (`0` = pure compute, no I/O).
    pub cap_handle: u16,
    /// 48 Base-243 bytes = `240` balanced trits (`3 × 16B` SIMD-aligned payload).
    pub payload: [u8; 48],
    /// Deterministic FNV-1a 32-bit witness over bytes `0..60`.
    pub witness: u32,
}

const _: () = assert!(core::mem::size_of::<PhxTritLine64>() == 64);
const _: () = assert!(core::mem::align_of::<PhxTritLine64>() == 64);
const _: () = assert!(core::mem::size_of::<PhxThoughtFrame64>() == 64);
const _: () = assert!(core::mem::align_of::<PhxThoughtFrame64>() == 64);

/// Typed specification for constructing a sealed `PhxThoughtFrame64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhxFrameSpec {
    pub tier: SpeechTier,
    pub kaya: Trit,
    pub held: bool,
    pub read: bool,
    pub two_heats: TwoHeats,
    pub mala_step: u8,
    pub ling_mask: u8,
    pub scale_p: u16,
    pub scale_q: u16,
    pub scale_m: i16,
    pub cap_handle: u16,
}

impl PhxThoughtFrame64 {
    pub const MALA_LIMIT: u8 = 108;

    /// Construct a verified 64-byte thought frame with automatic `gcd(p, q)` reduction & witness seal.
    pub fn new(spec: PhxFrameSpec, payload: [u8; 48]) -> Result<Self, PhxError> {
        if spec.mala_step >= Self::MALA_LIMIT {
            return Err(PhxError::MalaBoundReached);
        }
        if spec.scale_q == 0 {
            return Err(PhxError::InvalidRationalScale);
        }
        let g = gcd_u16(spec.scale_p, spec.scale_q);
        let p = spec.scale_p / g;
        let q = spec.scale_q / g;
        let kaya_bits = ((spec.kaya as i8 + 1) as u8) << 2;
        let held_bit = (spec.held as u8) << 4;
        let read_bit = (spec.read as u8) << 5;
        let mode_kaya = (spec.tier as u8 & 0x03) | kaya_bits | held_bit | read_bit;

        let mut frame = Self {
            mode_kaya,
            two_heats: spec.two_heats,
            mala_step: spec.mala_step,
            ling_mask: spec.ling_mask,
            scale_p: p,
            scale_q: q,
            scale_m: spec.scale_m,
            cap_handle: spec.cap_handle,
            payload,
            witness: 0,
        };
        frame.witness = frame.compute_witness();
        Ok(frame)
    }

    #[inline]
    pub const fn held(&self) -> bool {
        (self.mode_kaya & (1 << 4)) != 0
    }

    #[inline]
    pub const fn read(&self) -> bool {
        (self.mode_kaya & (1 << 5)) != 0
    }

    /// Constitutional gate: returns `Ok(())` iff `NAND(HELD, READ) == 0` AND witness matches.
    #[inline]
    pub fn verify_printable(&self) -> Result<(), PhxError> {
        if self.mala_step >= Self::MALA_LIMIT {
            return Err(PhxError::MalaBoundReached);
        }
        if self.witness != self.compute_witness() {
            return Err(PhxError::WitnessMismatch);
        }
        if self.scale_q == 0 || gcd_u16(self.scale_p, self.scale_q) != 1 {
            return Err(PhxError::InvalidRationalScale);
        }
        if constitutional_nand_gate(self.held(), self.read()) {
            return Err(PhxError::GateClosedNotWitnessed);
        }
        Ok(())
    }

    /// Advance the `108`-bead mala step by 1; errors cleanly at `108` ("the loop has an exit").
    #[inline]
    pub fn advance_mala(&mut self) -> Result<u8, PhxError> {
        let next = match self.mala_step.checked_add(1) {
            Some(v) if v < Self::MALA_LIMIT => v,
            _ => return Err(PhxError::MalaBoundReached),
        };
        self.mala_step = next;
        self.witness = self.compute_witness();
        Ok(self.mala_step)
    }

    /// Exact integer dot product over the `240` payload trits, scaled by `p / q` (round-to-nearest).
    #[inline]
    pub fn eval_scaled_dot_i64(&self, acts: &[i8; 240]) -> i64 {
        if self.scale_q == 0 {
            return 0;
        }
        let mut acc: i64 = 0;
        let mut idx = 0usize;
        while idx < 48 {
            let t = BASE243_DECODE_LUT[self.payload[idx] as usize];
            let base = idx * 5;
            acc += (t[0] as i64) * (acts[base] as i64)
                + (t[1] as i64) * (acts[base + 1] as i64)
                + (t[2] as i64) * (acts[base + 2] as i64)
                + (t[3] as i64) * (acts[base + 3] as i64)
                + (t[4] as i64) * (acts[base + 4] as i64);
            idx += 1;
        }
        let num = acc * (self.scale_p as i64);
        let q = self.scale_q as i64;
        let scaled = if num >= 0 {
            (num + q / 2) / q
        } else {
            (num - q / 2) / q
        };
        if self.scale_m >= 0 {
            scaled << (self.scale_m as u32).min(30)
        } else {
            scaled >> (self.scale_m.unsigned_abs() as u32).min(30)
        }
    }

    /// Deterministic FNV-1a 32-bit witness over all non-witness fields (zero floats, `#![no_std]`).
    #[inline]
    pub const fn compute_witness(&self) -> u32 {
        let mut h: u32 = 0x811C_9DC5;
        let header = [
            self.mode_kaya,
            self.two_heats.0,
            self.mala_step,
            self.ling_mask,
            (self.scale_p & 0xFF) as u8,
            (self.scale_p >> 8) as u8,
            (self.scale_q & 0xFF) as u8,
            (self.scale_q >> 8) as u8,
            (self.scale_m as u16 & 0xFF) as u8,
            ((self.scale_m as u16) >> 8) as u8,
            (self.cap_handle & 0xFF) as u8,
            (self.cap_handle >> 8) as u8,
        ];
        let mut i = 0;
        while i < header.len() {
            h ^= header[i] as u32;
            h = h.wrapping_mul(0x0100_0193);
            i += 1;
        }
        let mut j = 0;
        while j < self.payload.len() {
            h ^= self.payload[j] as u32;
            h = h.wrapping_mul(0x0100_0193);
            j += 1;
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kleene_nand_matches_felix_m0_truth_table() {
        use Trit::*;
        assert_eq!(Neg.nand(Neg), Pos);
        assert_eq!(Neg.nand(Zero), Pos);
        assert_eq!(Neg.nand(Pos), Pos);
        assert_eq!(Zero.nand(Zero), Zero);
        assert_eq!(Zero.nand(Pos), Zero);
        assert_eq!(Pos.nand(Pos), Neg);
    }

    #[test]
    fn base243_pack_unpack_exhaustive_all_243_and_13_sentinels() {
        let map = [Trit::Neg, Trit::Zero, Trit::Pos];
        for b in 0u8..=242 {
            let u = unpack5_i8(b);
            let trits = [
                Trit::from_i8(u[0]).unwrap(),
                Trit::from_i8(u[1]).unwrap(),
                Trit::from_i8(u[2]).unwrap(),
                Trit::from_i8(u[3]).unwrap(),
                Trit::from_i8(u[4]).unwrap(),
            ];
            assert_eq!(pack5(trits), b);
            assert_eq!(map[(b % 3) as usize], trits[0]);
        }
        for s in 243u8..=255 {
            assert_eq!(unpack5_i8(s), [0, 0, 0, 0, 0]);
            assert!(PhxSentinel::from_byte(s).is_some());
        }
    }

    #[test]
    fn trit_line_64_simd_sentinels_unbound_and_dot() {
        let mut line = PhxTritLine64::ZERO;
        line.bytes[0] = pack5([Trit::Pos, Trit::Neg, Trit::Zero, Trit::Pos, Trit::Pos]);
        line.bytes[1] = PhxSentinel::MantraOm as u8;
        line.bytes[63] = PhxSentinel::MantraHung as u8;
        assert_eq!(line.count_sentinels_simd(), 2);

        let mut acts = [0i8; 320];
        acts[0] = 10;
        acts[1] = 3;
        acts[2] = 99;
        acts[3] = 5;
        acts[4] = 2;
        assert_eq!(line.dot_i8(&acts), 14);

        line.bytes[32] = PhxSentinel::UnboundPoo as u8;
        assert!(line.apply_unbound_interrupt());
        assert_eq!(line, PhxTritLine64::ZERO);
    }

    #[test]
    fn thought_frame_64_enforces_constitutional_gate_108_bound_and_two_heats() {
        let heats = TwoHeats::new(11, 3);
        assert_eq!(heats.ratio_pq(), (3, 1));
        assert_eq!(heats.regime_trit(), Trit::Pos);

        let mut payload = [121u8; 48];
        payload[0] = pack5([Trit::Pos, Trit::Pos, Trit::Neg, Trit::Zero, Trit::Pos]);

        let gated = PhxThoughtFrame64::new(
            PhxFrameSpec {
                tier: SpeechTier::CondensedTrit,
                kaya: Trit::Zero,
                held: true,
                read: false,
                two_heats: heats,
                mala_step: 0,
                ling_mask: ling_lens::ALL_SEVEN,
                scale_p: 6,
                scale_q: 4,
                scale_m: 0,
                cap_handle: 0,
            },
            payload,
        )
        .unwrap();
        assert_eq!(gated.scale_p, 3);
        assert_eq!(gated.scale_q, 2);
        assert_eq!(
            gated.verify_printable(),
            Err(PhxError::GateClosedNotWitnessed)
        );

        let mut frame = PhxThoughtFrame64::new(
            PhxFrameSpec {
                tier: SpeechTier::CondensedTrit,
                kaya: Trit::Pos,
                held: true,
                read: true,
                two_heats: TwoHeats::new(5, 5),
                mala_step: 106,
                ling_mask: ling_lens::ALL_SEVEN,
                scale_p: 3,
                scale_q: 2,
                scale_m: 0,
                cap_handle: 0,
            },
            payload,
        )
        .unwrap();
        assert_eq!(frame.verify_printable(), Ok(()));

        let mut acts = [0i8; 240];
        acts[0] = 4;
        acts[1] = 2;
        acts[2] = 2;
        acts[4] = 6;
        assert_eq!(frame.eval_scaled_dot_i64(&acts), 15);

        assert_eq!(frame.advance_mala(), Ok(107));
        assert_eq!(frame.advance_mala(), Err(PhxError::MalaBoundReached));

        frame.payload[1] ^= 1;
        assert_eq!(frame.verify_printable(), Err(PhxError::WitnessMismatch));
    }

    #[test]
    fn thought_frame_guards_zero_q_i16_min_and_mala_overflow() {
        let mut frame = PhxThoughtFrame64::new(
            PhxFrameSpec {
                tier: SpeechTier::CondensedTrit,
                kaya: Trit::Pos,
                held: true,
                read: true,
                two_heats: TwoHeats::new(5, 5),
                mala_step: 0,
                ling_mask: ling_lens::ALL_SEVEN,
                scale_p: 1,
                scale_q: 1,
                scale_m: i16::MIN,
                cap_handle: 0,
            },
            [121u8; 48],
        )
        .unwrap();
        let acts = [1i8; 240];
        // scale_m == i16::MIN must not overflow on negation
        assert_eq!(frame.eval_scaled_dot_i64(&acts), 0);

        // Crafted scale_q == 0 must not panic with division by zero
        frame.scale_q = 0;
        assert_eq!(frame.eval_scaled_dot_i64(&acts), 0);

        // Crafted mala_step == 255 must not overflow in advance_mala and must fail verify_printable
        frame.scale_q = 1;
        frame.mala_step = u8::MAX;
        frame.witness = frame.compute_witness();
        assert_eq!(frame.verify_printable(), Err(PhxError::MalaBoundReached));
        assert_eq!(frame.advance_mala(), Err(PhxError::MalaBoundReached));
    }
}
