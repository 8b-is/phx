//! # `phx-core` — `#![no_std]`, Zero-Alloc, `FP_OPS = 0` 64-Byte / 200-Trit Foundation
//!
//! Evolution of `FELIX-LANG` (`v1.5.2`) + `FELIX | PHOENIX` into **PHX**:
//! a 64-byte (`512`-bit), single-cache-line, balanced-ternary internal monologue frame
//! for LLMs with exact `<p/q>` rational scaling, 7 human-language cognitive lenses,
//! linear capability tokens, and the `0x62` cryptographic continuity seal.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]
#![cfg_attr(feature = "nightly-simd", feature(portable_simd))]

pub mod caveman_gate;
pub mod fieldscan;
pub mod spherepop_heats;
pub mod thought_line;
pub use caveman_gate::{
    caveman_compact_utf8, caveman_compact_utf8_into, phx_bind_maxtext_witness,
    phx_security_audit_bytes, CavemanCompactMetrics, CavemanCompactResult, PhxSecurityVerdict,
    AUDIT_FLAG_CROSS_ID_CANARY, AUDIT_FLAG_HOLD_OPAQUE, AUDIT_FLAG_PURPLE_HEX,
    AUDIT_FLAG_SECRET_PREFIX, AUDIT_FLAG_UNSAFE_RUST, AUDIT_FLAG_XML_BLOAT, CAVEMAN_COMPACT_CAP,
};
pub use fieldscan::{
    address_to_dip_bits, build_mbap_fc03_request, build_rtu_fc03_request,
    check_pilot_readonly_gate, classify_ipv4_egress, compute_crc16_modbus,
    decode_tht02_fc03_payload, dip_bits_to_address, fieldscan_to_phx_frame64, ia04_grounding_gate,
    is_rfc1918_private, is_ycrcb_skin_pixel, rgb_to_luma_u8, sample_sw1_dip8_pins,
    verify_crc16_modbus, BusTargetIsolation, Dip8OpticalLock, EgressVerdict, FieldScanError,
    FieldScanPhxSeal, GroundingClaim, IntegralImage, MbapStreamParser, PackagePinState,
    PackageRejectReason, ParsedMbapFrame, Tht02Telemetry, DEFAULT_MODBUS_TCP_PORT,
    DEFAULT_PUSR_AP_IPV4, DIP_WEIGHTS, MAX_MBAP_PDU_LEN, MBAP_BUFFER_CAP, MODBUS_ABNORMAL_SENTINEL,
    MODBUS_FC_READ_HOLDING,
};
pub use spherepop_heats::{
    check_printable_gate, gcd_u32, normalize_pq, route_spherepop_step, scale_acc_i128,
    smart_lens_to_two_heats_and_spherepop, trit_manhattan_delta_and_churn, verify_step_oracle,
    InvariantId, LoopHealthState, LoopVerdict, OracleViolation, PQMeta, RepairAction,
    RouteDecision, SmartLensReading, SpherePopState, StepCheckInput, WitnessCap, MALA_MODULUS,
};
pub use thought_line::{
    constitutional_nand_gate, gcd_u16, ling_lens, pack5, unpack5_i8, PhxError, PhxFrameSpec,
    PhxSentinel, PhxThoughtFrame64, PhxTritLine64, SpeechTier, Trit, TwoHeats, BASE243_DECODE_LUT,
};

pub const PHX_MAGIC: [u8; 4] = [0x50, 0x48, 0x58, 0x62]; // "PHX\x62"
pub const PHX_VERSION: u8 = 1;
pub const PHX_FRAME_BYTES: usize = 64;
pub const PHX_PAYLOAD_BYTES: usize = 40;
pub const PHX_TRITS_PER_BYTE: usize = 5;
pub const PHX_TRIT_COUNT: usize = PHX_PAYLOAD_BYTES * PHX_TRITS_PER_BYTE; // 200 balanced trits!
pub const PHX_SEAL_BYTE: u8 = 0x62;
pub const PHX_SEAL_INIT: u64 = 0x6262_6262_6262_6262;
pub const PHX_GOLDEN_MUL: u64 = 0x9E37_79B9_7F4A_7C15;
pub const PHX_BASE243_NEUTRAL: u8 = 121; // [0, 0, 0, 0, 0] -> 1 + 3 + 9 + 27 + 81 = 121

/// 7 Human-Language Cognitive Morphologies embedded directly in Byte 5 `[7:4]`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanLens {
    /// Universal / Neutral polyglot frame
    Universal = 0,
    /// English: analytic SVO control, linear ownership & explicit contracts
    English = 1,
    /// Finnish: 15-case agglutinative spatial topology (`-ssa`, `-sta`, `-lla`, `-ksi`)
    Finnish = 2,
    /// Latin: axiomatic formal logic, legal PCC contracts & Q.E.D. imperatives
    Latin = 3,
    /// Hungarian: root-inflected (`gyök`) compression, root-weight operators & `Jelige`
    Hungarian = 4,
    /// Sanskrit: Pāṇinian generative grammar (`sūtra`, `dhātu`, `sandhi`, `pramāṇa`, `śūnya`)
    Sanskrit = 5,
    /// Mayan: Base-20 vigesimal Long-Count epochs (`k'in`, `winal`, `tun`, `b'ak'tun`) & shell-zero (`mih`)
    Mayan = 6,
    /// Japanese Calligraphy (`Shodō` / `Kanji`): 1-character ideographic monologue primitives (`思`, `三`, `合`, `理`, `印`)
    JapaneseShodo = 7,
}

impl HumanLens {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x0F {
            1 => Self::English,
            2 => Self::Finnish,
            3 => Self::Latin,
            4 => Self::Hungarian,
            5 => Self::Sanskrit,
            6 => Self::Mayan,
            7 => Self::JapaneseShodo,
            _ => Self::Universal,
        }
    }

    #[inline]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Universal => "UNI",
            Self::English => "EN",
            Self::Finnish => "FI",
            Self::Latin => "LA",
            Self::Hungarian => "HU",
            Self::Sanskrit => "SA",
            Self::Mayan => "MYA",
            Self::JapaneseShodo => "JA",
        }
    }

    #[inline]
    pub const fn native_seal_word(self) -> &'static str {
        match self {
            Self::Universal => "PHX62",
            Self::English => "seal",
            Self::Finnish => "sinetti",
            Self::Latin => "sigillum",
            Self::Hungarian => "jelige",
            Self::Sanskrit => "mudra",
            Self::Mayan => "k'al",
            Self::JapaneseShodo => "印",
        }
    }
}

/// Core PHX Internal Monologue Opcodes embedded in Byte 4 `[4:0]`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhxOp {
    Nop = 0,
    /// Construct / inscribe a 200-trit thought frame (`think` / `ajatus` / `cogita` / `gondolj` / `sutra` / `tzib` / `思`)
    Think = 1,
    /// Pack balanced trits into Base-243 (`pack` / `三`)
    Pack = 2,
    /// Contract two thought frames via zero-multiply ternary inner product (`<~>` / `sandhi` / `concorda` / `合`)
    Contract = 3,
    /// Ternary NAND (`tnand(a, b) = -min(a, b)`) Tier-1 primitive
    TernaryNand = 4,
    /// Exact `<p/q>` root-weight multiplication (`gyök` / `szoroz` / `MulRoot` / `理`)
    MulRoot = 5,
    /// Exact `<p/q>` root-weight addition (`összegez` / `AddRoot`)
    AddRoot = 6,
    /// Proof-Carrying Code / refinement contract discharge (`prove` / `proba` / `pramana` / `証`)
    Prove = 7,
    /// Linear capability consumption (`consume` / `semel` / `egyszer` / `一`)
    LinearConsume = 8,
    /// Hot-swap safe-point yield (`yield` / `道`)
    Yield = 9,
    /// Mayan Long-Count temporal epoch anchor (`b'ak'tun` / `k'in`)
    EpochAnchor = 10,
    /// Final cryptographic `0x62` Continuity Seal (`seal` / `sinetti` / `sigillum` / `jelige` / `mudra` / `k'al` / `印`)
    Seal = 11,
}

impl PhxOp {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x1F {
            1 => Self::Think,
            2 => Self::Pack,
            3 => Self::Contract,
            4 => Self::TernaryNand,
            5 => Self::MulRoot,
            6 => Self::AddRoot,
            7 => Self::Prove,
            8 => Self::LinearConsume,
            9 => Self::Yield,
            10 => Self::EpochAnchor,
            11 => Self::Seal,
            _ => Self::Nop,
        }
    }
}

/// Exact integer GCD (`FP_OPS = 0`).
#[inline]
pub const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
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

/// Exact arbitrary-precision-safe `<p/q>` rational (`den >= 1`, always GCD-reduced, `FP_OPS = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ratio {
    pub num: i128,
    pub den: u128,
}

impl Ratio {
    #[inline]
    pub const fn new(num: i128, den: i128) -> Option<Self> {
        if den == 0 {
            return None;
        }
        let (n, d) = if den < 0 {
            (num.saturating_neg(), den.unsigned_abs())
        } else {
            (num, den as u128)
        };
        let g = gcd_u128(n.unsigned_abs(), d);
        Some(Self {
            num: n / (g as i128),
            den: d / g,
        })
    }

    #[inline]
    pub const fn from_int(n: i128) -> Self {
        Self { num: n, den: 1 }
    }

    #[inline]
    pub const fn mul(self, rhs: Self) -> Self {
        let n = self.num * rhs.num;
        let d = self.den * rhs.den;
        let g = gcd_u128(n.unsigned_abs(), d);
        Self {
            num: n / (g as i128),
            den: d / g,
        }
    }

    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let n = self.num * (rhs.den as i128) + rhs.num * (self.den as i128);
        let d = self.den * rhs.den;
        let g = gcd_u128(n.unsigned_abs(), d);
        Self {
            num: n / (g as i128),
            den: d / g,
        }
    }

    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        self.add(Self {
            num: -rhs.num,
            den: rhs.den,
        })
    }

    #[inline]
    pub const fn div(self, rhs: Self) -> Option<Self> {
        if rhs.num == 0 {
            return None;
        }
        let sign = if rhs.num < 0 { -1i128 } else { 1i128 };
        let n = self.num * (rhs.den as i128) * sign;
        let d = self.den * rhs.num.unsigned_abs();
        let g = gcd_u128(n.unsigned_abs(), d);
        Some(Self {
            num: n / (g as i128),
            den: d / g,
        })
    }
}

/// Clamp any signed integer to balanced ternary `{-1, 0, +1}`.
#[inline]
pub const fn normalize_trit(v: i8) -> i8 {
    if v > 0 {
        1
    } else if v < 0 {
        -1
    } else {
        0
    }
}

/// Tier-1 FELIX|PHOENIX Balanced Ternary NAND: `tnand(a, b) = -min(a, b)`.
#[inline]
pub const fn trit_nand(a: i8, b: i8) -> i8 {
    let ta = normalize_trit(a);
    let tb = normalize_trit(b);
    let m = if ta < tb { ta } else { tb };
    -m
}

/// Pack 5 balanced trits `{-1, 0, +1}` into 1 Base-243 byte (`0..=242`).
/// Mapping: `-1 -> 0`, `0 -> 1`, `+1 -> 2`; `byte = d0 + 3*d1 + 9*d2 + 27*d3 + 81*d4`.
#[inline]
pub const fn pack5_base243(t: [i8; 5]) -> u8 {
    let d0 = (normalize_trit(t[0]) + 1) as u8;
    let d1 = (normalize_trit(t[1]) + 1) as u8;
    let d2 = (normalize_trit(t[2]) + 1) as u8;
    let d3 = (normalize_trit(t[3]) + 1) as u8;
    let d4 = (normalize_trit(t[4]) + 1) as u8;
    d0 + 3 * d1 + 9 * d2 + 27 * d3 + 81 * d4
}

/// Unpack 1 Base-243 byte (`0..=242`) into 5 balanced trits `{-1, 0, +1}`.
/// Returns `None` if `byte >= 243` (reserved SPQT escape code).
#[inline]
pub const fn unpack5_base243(byte: u8) -> Option<[i8; 5]> {
    if byte >= 243 {
        return None;
    }
    let mut v = byte;
    let d0 = (v % 3) as i8 - 1;
    v /= 3;
    let d1 = (v % 3) as i8 - 1;
    v /= 3;
    let d2 = (v % 3) as i8 - 1;
    v /= 3;
    let d3 = (v % 3) as i8 - 1;
    v /= 3;
    let d4 = (v % 3) as i8 - 1;
    Some([d0, d1, d2, d3, d4])
}

/// Compute the deterministic 64-bit Gate-0x62 Continuity Seal over the first 56 bytes.
/// Guarantees top byte (`bytes[63]`) is ALWAYS `0x62`.
#[inline]
pub const fn compute_seal_0x62(prefix56: &[u8; 56]) -> u64 {
    let mut acc = PHX_SEAL_INIT;
    let mut i = 0usize;
    while i < 7 {
        let off = i * 8;
        let w = u64::from_le_bytes([
            prefix56[off],
            prefix56[off + 1],
            prefix56[off + 2],
            prefix56[off + 3],
            prefix56[off + 4],
            prefix56[off + 5],
            prefix56[off + 6],
            prefix56[off + 7],
        ]);
        acc = (acc ^ w).wrapping_mul(PHX_GOLDEN_MUL);
        acc = acc.rotate_left(13) ^ (acc >> 7);
        i += 1;
    }
    (acc & 0x00FF_FFFF_FFFF_FFFF) | ((PHX_SEAL_BYTE as u64) << 56)
}

/// Mayan Long-Count Vigesimal Temporal Coordinate (`b'ak'tun.k'atun.tun.winal.k'in`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MayanLongCount {
    pub baktun: u32,
    pub katun: u32,
    pub tun: u32,
    pub winal: u32,
    pub kin: u32,
}

impl MayanLongCount {
    #[inline]
    pub const fn from_total_kin(mut total: u64) -> Self {
        let baktun = (total / 144_000) as u32;
        total %= 144_000;
        let katun = (total / 7_200) as u32;
        total %= 7_200;
        let tun = (total / 360) as u32;
        total %= 360;
        let winal = (total / 20) as u32;
        let kin = (total % 20) as u32;
        Self {
            baktun,
            katun,
            tun,
            winal,
            kin,
        }
    }

    #[inline]
    pub const fn to_total_kin(self) -> u64 {
        (self.baktun as u64) * 144_000
            + (self.katun as u64) * 7_200
            + (self.tun as u64) * 360
            + (self.winal as u64) * 20
            + (self.kin as u64)
    }
}

/// **PHX 64-Byte Cache-Line-Aligned Cognitive Monologue Frame (`200` Balanced Trits + Exact `p/q` + `0x62` Seal).**
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhxFrame64 {
    pub bytes: [u8; PHX_FRAME_BYTES],
}

impl PhxFrame64 {
    /// Encode header + 200 balanced trits into a sealed 64-byte `PhxFrame64`.
    /// Requires `scale_q >= 1` (reduced with `scale_p` via GCD).
    #[allow(clippy::too_many_arguments)]
    pub fn encode(
        op: PhxOp,
        lens: HumanLens,
        depth: u8,
        scale_p: u8,
        scale_q: u8,
        subject_id: u32,
        parent_cap: u32,
        trits: &[i8; PHX_TRIT_COUNT],
    ) -> Option<Self> {
        if scale_q == 0 {
            return None;
        }
        let g = gcd_u128(scale_p as u128, scale_q as u128) as u8;
        let rp = scale_p / g;
        let rq = scale_q / g;

        let mut prefix = [0u8; 56];
        prefix[0..4].copy_from_slice(&PHX_MAGIC);
        prefix[4] = (PHX_VERSION << 5) | ((op as u8) & 0x1F);
        prefix[5] = (((lens as u8) & 0x0F) << 4) | (depth & 0x0F);
        prefix[6] = rp;
        prefix[7] = rq;
        prefix[8..12].copy_from_slice(&subject_id.to_le_bytes());
        prefix[12..16].copy_from_slice(&parent_cap.to_le_bytes());

        let mut b = 0usize;
        while b < PHX_PAYLOAD_BYTES {
            let base = b * 5;
            prefix[16 + b] = pack5_base243([
                trits[base],
                trits[base + 1],
                trits[base + 2],
                trits[base + 3],
                trits[base + 4],
            ]);
            b += 1;
        }

        let seal = compute_seal_0x62(&prefix);
        let mut bytes = [0u8; PHX_FRAME_BYTES];
        bytes[0..56].copy_from_slice(&prefix);
        bytes[56..64].copy_from_slice(&seal.to_le_bytes());
        Some(Self { bytes })
    }

    /// Verify magic (`PHX\x62`), version (`1`), `scale_q >= 1`, Base-243 range (`0..=242`),
    /// `bytes[63] == 0x62`, and exact Gate-0x62 Seal match!
    pub fn verify(&self) -> bool {
        if self.bytes[0..4] != PHX_MAGIC {
            return false;
        }
        if (self.bytes[4] >> 5) != PHX_VERSION {
            return false;
        }
        if self.bytes[7] == 0 || self.bytes[63] != PHX_SEAL_BYTE {
            return false;
        }
        let mut i = 16usize;
        while i < 56 {
            if self.bytes[i] >= 243 {
                return false;
            }
            i += 1;
        }
        let mut prefix = [0u8; 56];
        prefix.copy_from_slice(&self.bytes[0..56]);
        let expected = compute_seal_0x62(&prefix);
        let got = u64::from_le_bytes([
            self.bytes[56],
            self.bytes[57],
            self.bytes[58],
            self.bytes[59],
            self.bytes[60],
            self.bytes[61],
            self.bytes[62],
            self.bytes[63],
        ]);
        got == expected
    }

    #[inline]
    pub const fn op(&self) -> PhxOp {
        PhxOp::from_u8(self.bytes[4])
    }

    #[inline]
    pub const fn lens(&self) -> HumanLens {
        HumanLens::from_u8(self.bytes[5] >> 4)
    }

    #[inline]
    pub const fn depth(&self) -> u8 {
        self.bytes[5] & 0x0F
    }

    #[inline]
    pub const fn scale_p(&self) -> u8 {
        self.bytes[6]
    }

    #[inline]
    pub const fn scale_q(&self) -> u8 {
        self.bytes[7]
    }

    #[inline]
    pub const fn scale_ratio(&self) -> Ratio {
        let den = if self.bytes[7] == 0 {
            1u128
        } else {
            self.bytes[7] as u128
        };
        Ratio {
            num: self.bytes[6] as i128,
            den,
        }
    }

    #[inline]
    pub const fn subject_id(&self) -> u32 {
        u32::from_le_bytes([self.bytes[8], self.bytes[9], self.bytes[10], self.bytes[11]])
    }

    #[inline]
    pub const fn parent_cap(&self) -> u32 {
        u32::from_le_bytes([
            self.bytes[12],
            self.bytes[13],
            self.bytes[14],
            self.bytes[15],
        ])
    }

    #[inline]
    pub const fn seal_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.bytes[56],
            self.bytes[57],
            self.bytes[58],
            self.bytes[59],
            self.bytes[60],
            self.bytes[61],
            self.bytes[62],
            self.bytes[63],
        ])
    }

    /// Unpack all 200 balanced trits `{-1, 0, +1}` from bytes `16..56`.
    pub fn unpack_trits(&self) -> Option<[i8; PHX_TRIT_COUNT]> {
        let mut out = [0i8; PHX_TRIT_COUNT];
        let mut b = 0usize;
        while b < PHX_PAYLOAD_BYTES {
            let chunk = unpack5_base243(self.bytes[16 + b])?;
            let base = b * 5;
            out[base] = chunk[0];
            out[base + 1] = chunk[1];
            out[base + 2] = chunk[2];
            out[base + 3] = chunk[3];
            out[base + 4] = chunk[4];
            b += 1;
        }
        Some(out)
    }

    /// Zero-multiply balanced ternary inner product (`dot ∈ [-200, +200]`) between two 64B frames.
    pub fn contract_dot(&self, other: &Self) -> Option<i32> {
        let a = self.unpack_trits()?;
        let b = other.unpack_trits()?;
        let mut acc: i32 = 0;
        let mut i = 0usize;
        while i < PHX_TRIT_COUNT {
            // Pure add/sub — zero multiply!
            if b[i] > 0 {
                acc += a[i] as i32;
            } else if b[i] < 0 {
                acc -= a[i] as i32;
            }
            i += 1;
        }
        Some(acc)
    }

    /// Exact unrounded rational contraction (`a <~> b = dot * (p_a/q_a) * (p_b/q_b)`).
    pub fn contract_ratio(&self, other: &Self) -> Option<Ratio> {
        if self.bytes[7] == 0 || other.bytes[7] == 0 {
            return None;
        }
        let dot = self.contract_dot(other)?;
        let r = Ratio::from_int(dot as i128)
            .mul(self.scale_ratio())
            .mul(other.scale_ratio());
        Some(r)
    }

    /// Element-wise Tier-1 balanced ternary NAND across all 200 trits (`tnand(a, b)`).
    pub fn ternary_nand_frame(
        &self,
        other: &Self,
        lens: HumanLens,
        depth: u8,
        subject_id: u32,
    ) -> Option<Self> {
        let a = self.unpack_trits()?;
        let b = other.unpack_trits()?;
        let mut out = [0i8; PHX_TRIT_COUNT];
        let mut i = 0usize;
        while i < PHX_TRIT_COUNT {
            out[i] = trit_nand(a[i], b[i]);
            i += 1;
        }
        Self::encode(
            PhxOp::TernaryNand,
            lens,
            depth,
            1,
            1,
            subject_id,
            self.subject_id(),
            &out,
        )
    }
}

/// Deterministic 32-bit FNV-1a identifier hash (`FP_OPS = 0`) for PHX symbols/subjects.
#[inline]
pub const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// Canonical Genesis Vector shared identically across ALL 8 compiled language verifiers:
/// Rust, Ada/SPARK, FASM x86_64, AArch64 ASM, DyadLang/Julia, Zig, Haskell, and OCaml!
pub fn canonical_phx_genesis_frames() -> (PhxFrame64, PhxFrame64) {
    let pat_a: [i8; 10] = [1, -1, 0, 1, 1, -1, 0, 1, -1, 1];
    let pat_b: [i8; 10] = [1, 1, 0, 1, -1, -1, 1, 1, 0, 1];
    let mut ta = [0i8; PHX_TRIT_COUNT];
    let mut tb = [0i8; PHX_TRIT_COUNT];
    let mut i = 0usize;
    while i < PHX_TRIT_COUNT {
        ta[i] = pat_a[i % 10];
        tb[i] = pat_b[i % 10];
        i += 1;
    }
    let fa = PhxFrame64::encode(
        PhxOp::Think,
        HumanLens::Sanskrit,
        3,
        7,
        8,
        0x5048_5831,
        0x0000_0062,
        &ta,
    )
    .unwrap();
    let fb = PhxFrame64::encode(
        PhxOp::Contract,
        HumanLens::JapaneseShodo,
        4,
        3,
        5,
        0x5048_5832,
        0x5048_5831,
        &tb,
    )
    .unwrap();
    (fa, fb)
}

#[cfg(test)]
mod zero_q_tests {
    use super::*;

    #[test]
    fn crafted_zero_scale_q_frame_does_not_panic() {
        let (mut fa, fb) = canonical_phx_genesis_frames();
        fa.bytes[7] = 0;
        assert!(!fa.verify());
        assert_eq!(fa.scale_ratio().den, 1);
        assert_eq!(fa.contract_ratio(&fb), None);
        assert_eq!(fb.contract_ratio(&fa), None);
    }
}
