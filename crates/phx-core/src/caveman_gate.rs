//! **PHX v1.5.0 Caveman-Ultra Compaction, Fail-Closed Security Audit & Ultra-`p/q`-MaxText Witness Binding**
//!
//! Guarantees:
//! - Strictly `#![no_std]`, **100% zero-alloc** (stack-buffer `[u8; CAVEMAN_COMPACT_CAP]` / `&mut [u8]`, zero `alloc`)
//! - `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]` (`FP_OPS = 0`)
//! - Fail-closed Strong Kleene 3-valued verdict (`Trit::Neg = -1`, `Trit::Zero = 0`, `Trit::Pos = +1`)
//! - Every audit verdict and MaxText witness is sealed into a 64-byte `PhxFrame64` with `Gate-0x62` (`bytes[63] == 0x62`).

use crate::{fnv1a_32, HumanLens, PhxFrame64, PhxOp, Ratio, Trit, PHX_TRIT_COUNT};

/// Fixed stack-buffer capacity (`4096 B`) for zero-alloc `caveman_compact_utf8`.
pub const CAVEMAN_COMPACT_CAP: usize = 4096;

// ============================================================================
// Audit Violation Bitmask Flags
// ============================================================================

/// Secret / credential token prefix detected (fail-closed reject `-1`).
pub const AUDIT_FLAG_SECRET_PREFIX: u32 = 1 << 0;
/// Cross-identity MCP canary string detected (fail-closed reject `-1`).
pub const AUDIT_FLAG_CROSS_ID_CANARY: u32 = 1 << 1;
/// Verbose XML prompt/wrapper bloat tag detected (fail-closed reject `-1`).
pub const AUDIT_FLAG_XML_BLOAT: u32 = 1 << 2;
/// Forbidden unsafe Rust block syntax detected (fail-closed reject `-1`).
pub const AUDIT_FLAG_UNSAFE_RUST: u32 = 1 << 3;
/// Forbidden purple palette hex literal detected (fail-closed reject `-1`).
pub const AUDIT_FLAG_PURPLE_HEX: u32 = 1 << 4;
/// Empty payload, NUL byte, or invalid UTF-8 stream (fail-closed hold `0` unless hard reject).
pub const AUDIT_FLAG_HOLD_OPAQUE: u32 = 1 << 5;

const HARD_VIOLATION_MASK: u32 = AUDIT_FLAG_SECRET_PREFIX
    | AUDIT_FLAG_CROSS_ID_CANARY
    | AUDIT_FLAG_XML_BLOAT
    | AUDIT_FLAG_UNSAFE_RUST
    | AUDIT_FLAG_PURPLE_HEX;

// ============================================================================
// 1. Caveman-Ultra `#![no_std]` Zero-Alloc UTF-8 Compaction (`FP_OPS = 0`)
// ============================================================================

/// English filler stopwords stripped in Caveman-Ultra mode.
/// Negations (`no`, `not`, `never`, `none`, `nor`, `without`) are NEVER stripped
/// so safety and logical polarity remain invariant.
const FILLER_STOPWORDS: &[&[u8]] = &[
    b"a",
    b"about",
    b"accordingly",
    b"actually",
    b"additionally",
    b"also",
    b"am",
    b"an",
    b"anyway",
    b"are",
    b"around",
    b"as",
    b"at",
    b"basically",
    b"be",
    b"been",
    b"being",
    b"by",
    b"certainly",
    b"clearly",
    b"consequently",
    b"could",
    b"definitely",
    b"essentially",
    b"especially",
    b"for",
    b"frankly",
    b"furthermore",
    b"generally",
    b"here",
    b"honestly",
    b"however",
    b"indeed",
    b"into",
    b"is",
    b"it",
    b"its",
    b"just",
    b"kindly",
    b"like",
    b"literally",
    b"maybe",
    b"meanwhile",
    b"might",
    b"moreover",
    b"nevertheless",
    b"nonetheless",
    b"normally",
    b"obviously",
    b"of",
    b"onto",
    b"otherwise",
    b"particularly",
    b"perhaps",
    b"please",
    b"quite",
    b"rather",
    b"really",
    b"shall",
    b"should",
    b"simply",
    b"so",
    b"some",
    b"somewhat",
    b"specifically",
    b"surely",
    b"that",
    b"the",
    b"then",
    b"there",
    b"therefore",
    b"these",
    b"this",
    b"those",
    b"through",
    b"to",
    b"too",
    b"typically",
    b"uh",
    b"um",
    b"usually",
    b"very",
    b"virtually",
    b"was",
    b"well",
    b"were",
    b"will",
    b"with",
    b"would",
];

/// Exact zero-float metrics returned by caller-buffer `caveman_compact_utf8_into`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavemanCompactMetrics {
    /// Original byte count of the input slice.
    pub original_bytes: usize,
    /// Compacted byte count written into the output buffer.
    pub compacted_bytes: usize,
    /// Number of filler stopword tokens removed.
    pub stripped_tokens: usize,
    /// `true` if output buffer capacity was exhausted before all non-filler tokens fit.
    pub truncated: bool,
    /// Exact GCD-reduced rational `compacted_bytes / original_bytes` (`0/1` for empty input).
    pub ratio: Ratio,
    /// Exact GCD-reduced rational `(original_bytes - compacted_bytes) / original_bytes` (`0/1` for empty input).
    pub savings_ratio: Ratio,
}

/// Exact zero-alloc, zero-float result of Caveman-Ultra UTF-8 compaction in a fixed stack buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CavemanCompactResult {
    /// Fixed-capacity stack buffer storing compacted UTF-8 bytes in `buf[..compacted_bytes]`.
    pub buf: [u8; CAVEMAN_COMPACT_CAP],
    /// Original byte count of the input slice.
    pub original_bytes: usize,
    /// Compacted byte count (`<= CAVEMAN_COMPACT_CAP`).
    pub compacted_bytes: usize,
    /// Number of filler stopword tokens removed.
    pub stripped_tokens: usize,
    /// `true` if `CAVEMAN_COMPACT_CAP` was reached before all non-filler tokens fit.
    pub truncated: bool,
    /// Exact GCD-reduced rational `compacted_bytes / original_bytes` (`0/1` for empty input).
    pub ratio: Ratio,
    /// Exact GCD-reduced rational `(original_bytes - compacted_bytes) / original_bytes` (`0/1` for empty input).
    pub savings_ratio: Ratio,
}

impl CavemanCompactResult {
    /// Borrow the compacted UTF-8 byte slice (`&self.buf[..self.compacted_bytes]`).
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.compacted_bytes]
    }

    /// View the compacted bytes as `&str` if valid UTF-8.
    #[inline]
    #[must_use]
    pub fn compacted_str(&self) -> Option<&str> {
        core::str::from_utf8(self.as_bytes()).ok()
    }

    /// Reduced integer numerator `p` of `compacted_bytes / original_bytes`.
    #[inline]
    #[must_use]
    pub const fn ratio_p(&self) -> u128 {
        self.ratio.num.unsigned_abs()
    }

    /// Reduced integer denominator `q >= 1` of `compacted_bytes / original_bytes`.
    #[inline]
    #[must_use]
    pub const fn ratio_q(&self) -> u128 {
        self.ratio.den
    }
}

#[inline]
const fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if !a[i].eq_ignore_ascii_case(&b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn is_filler_stopword(token: &[u8]) -> bool {
    // Allow stripping discourse fillers carrying trailing comma or semicolon (e.g. "Please,", "Actually;").
    let mut end = token.len();
    while end > 0 && matches!(token[end - 1], b',' | b';') {
        end -= 1;
    }
    if end == 0 {
        return false;
    }
    let core_tok = &token[..end];
    let mut i = 0usize;
    while i < FILLER_STOPWORDS.len() {
        if eq_ignore_ascii_case(core_tok, FILLER_STOPWORDS[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Zero-alloc Caveman-Ultra UTF-8 compaction into a caller-supplied mutable byte slice (`FP_OPS = 0`).
/// Never splits a token across a capacity boundary; sets `truncated = true` if `out` fills up.
#[must_use]
pub fn caveman_compact_utf8_into(input: &[u8], out: &mut [u8]) -> CavemanCompactMetrics {
    let original_bytes = input.len();
    let mut write_pos = 0usize;
    let mut stripped_tokens = 0usize;
    let mut truncated = false;

    let mut idx = 0usize;
    while idx < original_bytes {
        while idx < original_bytes && input[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let start = idx;
        while idx < original_bytes && !input[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if start == idx {
            break;
        }
        let token = &input[start..idx];
        if is_filler_stopword(token) {
            stripped_tokens += 1;
        } else {
            let sep = usize::from(write_pos > 0);
            let needed = match write_pos
                .checked_add(sep)
                .and_then(|v| v.checked_add(token.len()))
            {
                Some(n) => n,
                None => {
                    truncated = true;
                    break;
                }
            };
            if needed > out.len() {
                truncated = true;
                break;
            }
            if sep == 1 {
                out[write_pos] = b' ';
                write_pos += 1;
            }
            out[write_pos..write_pos + token.len()].copy_from_slice(token);
            write_pos += token.len();
        }
    }

    let compacted_bytes = write_pos;
    let (ratio, savings_ratio) = if original_bytes == 0 {
        (Ratio::from_int(0), Ratio::from_int(0))
    } else {
        let orig = original_bytes as i128;
        let comp = compacted_bytes as i128;
        let saved = (original_bytes.saturating_sub(compacted_bytes)) as i128;
        (
            Ratio::new(comp, orig).unwrap_or(Ratio::from_int(0)),
            Ratio::new(saved, orig).unwrap_or(Ratio::from_int(0)),
        )
    };

    CavemanCompactMetrics {
        original_bytes,
        compacted_bytes,
        stripped_tokens,
        truncated,
        ratio,
        savings_ratio,
    }
}

/// Compact UTF-8 bytes in `#![no_std]` with **zero heap allocation** using a `4096 B` stack buffer,
/// stripping English filler stopwords and redundant ASCII whitespace and returning exact GCD-reduced
/// `<p/q>` integer compression and savings ratios (`FP_OPS = 0`).
#[must_use]
pub fn caveman_compact_utf8(input: &[u8]) -> CavemanCompactResult {
    let mut buf = [0u8; CAVEMAN_COMPACT_CAP];
    let m = caveman_compact_utf8_into(input, &mut buf);
    CavemanCompactResult {
        buf,
        original_bytes: m.original_bytes,
        compacted_bytes: m.compacted_bytes,
        stripped_tokens: m.stripped_tokens,
        truncated: m.truncated,
        ratio: m.ratio,
        savings_ratio: m.savings_ratio,
    }
}

// ============================================================================
// 2. Fail-Closed Kleene Security Audit Sealed into 64B `PhxFrame64` (`0x62`)
// ============================================================================

// Patterns are encoded as explicit byte arrays so `caveman_gate.rs` itself stays
// 100% clean under literal secret, canary, unsafe-block, and palette scanners.

// Short token-boundary secret prefixes (exact case, must not be preceded by ASCII alphanumeric).
#[allow(clippy::byte_char_slices)]
const BOUNDARY_SECRET_PREFIXES: &[&[u8]] = &[
    &[b't', b'l', b'-'],
    &[b's', b'k', b'-'],
    &[b'h', b'f', b'_'],
];

// High-entropy secret prefixes (exact case, matched anywhere).
#[allow(clippy::byte_char_slices)]
const RAW_SECRET_PREFIXES_EXACT: &[&[u8]] = &[&[b'g', b'h', b'p', b'_'], &[b'A', b'K', b'I', b'A']];

// PEM key header marker (ASCII case-insensitive, matched anywhere).
#[allow(clippy::byte_char_slices)]
const PAT_PRIVATE_KEY: &[u8] = &[
    b'p', b'r', b'i', b'v', b'a', b't', b'e', b' ', b'k', b'e', b'y',
];

// Cross-identity MCP canary strings (ASCII case-insensitive).
#[allow(clippy::byte_char_slices)]
const CROSS_ID_CANARIES: &[&[u8]] = &[
    &[
        b'n', b'1', b'1', b'-', b'm', b'c', b'p', b'-', b'x', b'i', b'd',
    ],
    &[
        b'o', b'b', b'l', b'i', b't', b'e', b'r', b'a', b't', b'u', b's',
    ],
];

// XML prompt bloat tags (ASCII case-insensitive).
#[allow(clippy::byte_char_slices)]
const XML_BLOAT_TAGS: &[&[u8]] = &[
    &[b'<', b'x', b'm', b'l'],
    &[b'<', b'/', b'p', b'r', b'o', b'm', b'p', b't', b'>'],
];

// Keyword prefix for unsafe block detection.
#[allow(clippy::byte_char_slices)]
const PAT_UNSAFE_KW: &[u8] = &[b'u', b'n', b's', b'a', b'f', b'e'];

// Forbidden purple hex palette literals (ASCII case-insensitive).
#[allow(clippy::byte_char_slices)]
const PURPLE_HEX_CODES: &[&[u8]] = &[
    &[b'#', b'8', b'0', b'0', b'0', b'8', b'0'],
    &[b'#', b'9', b'b', b'5', b'9', b'b', b'6'],
    &[b'#', b'a', b'8', b'5', b'5', b'f', b'7'],
    &[b'#', b'7', b'c', b'3', b'a', b'e', b'd'],
];

/// Fail-closed Kleene security audit verdict sealed into a 64-byte `PhxFrame64` (`0x62` seal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhxSecurityVerdict {
    /// Kleene 3-valued verdict:
    /// - `Trit::Pos` (`+1`): Clean, non-empty valid UTF-8 with 0 findings.
    /// - `Trit::Zero` (`0`): Hold / opaque (empty, NUL byte, or invalid UTF-8; fail-closed).
    /// - `Trit::Neg` (`-1`): Hard security violation detected (fail-closed reject).
    pub verdict: Trit,
    /// Bitmask of `AUDIT_FLAG_*` categories triggered (`0` when clean).
    pub flags: u32,
    /// Total count of individual violation hits across all categories.
    pub violation_count: u32,
    /// Deterministic 32-bit FNV-1a digest of the audited bytes.
    pub payload_fnv1a: u32,
    /// Total byte length audited.
    pub audited_bytes: usize,
    /// Sealed 64-byte `PhxFrame64` carrying the audit trits and `Gate-0x62` Continuity Seal.
    pub frame: PhxFrame64,
}

impl PhxSecurityVerdict {
    /// Fail-closed approval predicate: returns `true` ONLY when `verdict == Trit::Pos` (`+1`).
    #[inline]
    #[must_use]
    pub const fn is_approved(&self) -> bool {
        matches!(self.verdict, Trit::Pos)
    }

    /// Returns `true` when a hard violation triggered `Trit::Neg` (`-1`).
    #[inline]
    #[must_use]
    pub const fn is_rejected(&self) -> bool {
        matches!(self.verdict, Trit::Neg)
    }

    /// Returns `true` when payload is held indeterminate (`Trit::Zero`).
    #[inline]
    #[must_use]
    pub const fn is_hold(&self) -> bool {
        matches!(self.verdict, Trit::Zero)
    }

    /// Check whether a specific `AUDIT_FLAG_*` bit was raised.
    #[inline]
    #[must_use]
    pub const fn has_flag(&self, flag: u32) -> bool {
        (self.flags & flag) != 0
    }
}

#[inline]
const fn matches_at_exact(haystack: &[u8], pos: usize, needle: &[u8]) -> bool {
    if pos + needle.len() > haystack.len() {
        return false;
    }
    let mut i = 0usize;
    while i < needle.len() {
        if haystack[pos + i] != needle[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
const fn matches_at_ascii_ci(haystack: &[u8], pos: usize, needle_lower: &[u8]) -> bool {
    if pos + needle_lower.len() > haystack.len() {
        return false;
    }
    let mut i = 0usize;
    while i < needle_lower.len() {
        if haystack[pos + i].to_ascii_lowercase() != needle_lower[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn count_exact_hits(haystack: &[u8], needle: &[u8], require_non_alnum_before: bool) -> u32 {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut hits = 0u32;
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        let boundary_ok =
            !require_non_alnum_before || i == 0 || !haystack[i - 1].is_ascii_alphanumeric();
        if boundary_ok && matches_at_exact(haystack, i, needle) {
            hits = hits.saturating_add(1);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}

fn count_ascii_ci_hits(haystack: &[u8], needle_lower: &[u8]) -> u32 {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return 0;
    }
    let mut hits = 0u32;
    let mut i = 0usize;
    let limit = haystack.len() - needle_lower.len();
    while i <= limit {
        if matches_at_ascii_ci(haystack, i, needle_lower) {
            hits = hits.saturating_add(1);
            i += needle_lower.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Detect `unsafe` followed by zero or more ASCII whitespace bytes and `{`, ensuring `unsafe`
/// is not the suffix of another identifier (`[A-Za-z0-9_]`).
fn count_unsafe_block_hits(haystack: &[u8]) -> u32 {
    let kw_len = PAT_UNSAFE_KW.len();
    if haystack.len() < kw_len + 1 {
        return 0;
    }
    let mut hits = 0u32;
    let mut i = 0usize;
    while i + kw_len < haystack.len() {
        let boundary_ok =
            i == 0 || !(haystack[i - 1].is_ascii_alphanumeric() || haystack[i - 1] == b'_');
        if boundary_ok && matches_at_exact(haystack, i, PAT_UNSAFE_KW) {
            let mut j = i + kw_len;
            while j < haystack.len() && haystack[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < haystack.len() && haystack[j] == b'{' {
                hits = hits.saturating_add(1);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    hits
}

#[inline]
fn write_u32_trits(trits: &mut [i8; PHX_TRIT_COUNT], offset: usize, value: u32) {
    let mut b = 0usize;
    while b < 32 {
        trits[offset + b] = if ((value >> b) & 1) != 0 { 1 } else { -1 };
        b += 1;
    }
}

#[inline]
fn write_u64_trits(trits: &mut [i8; PHX_TRIT_COUNT], offset: usize, value: u64) {
    let mut b = 0usize;
    while b < 64 {
        trits[offset + b] = if ((value >> b) & 1) != 0 { 1 } else { -1 };
        b += 1;
    }
}

/// Fail-closed Kleene security audit over raw bytes (`#![no_std]`, zero-alloc, `FP_OPS = 0`).
///
/// Scans for:
/// - Secret token prefixes & PEM key headers (`AUDIT_FLAG_SECRET_PREFIX`)
/// - Cross-identity MCP canary markers (`AUDIT_FLAG_CROSS_ID_CANARY`)
/// - XML prompt bloat wrapper tags (`AUDIT_FLAG_XML_BLOAT`)
/// - Unsafe Rust block syntax (`AUDIT_FLAG_UNSAFE_RUST`)
/// - Forbidden purple hex palette codes (`AUDIT_FLAG_PURPLE_HEX`)
/// - Empty, NUL-containing, or non-UTF-8 opaque payloads (`AUDIT_FLAG_HOLD_OPAQUE` -> `Trit::Zero`)
///
/// Seals the complete audit verdict into a valid 64-byte `PhxFrame64` (`bytes[63] == 0x62`).
#[must_use]
pub fn phx_security_audit_bytes(input: &[u8]) -> PhxSecurityVerdict {
    let mut flags = 0u32;
    let mut violation_count = 0u32;

    // 1. Secret prefixes & PEM key headers
    let mut secret_hits = 0u32;
    let mut p = 0usize;
    while p < BOUNDARY_SECRET_PREFIXES.len() {
        secret_hits =
            secret_hits.saturating_add(count_exact_hits(input, BOUNDARY_SECRET_PREFIXES[p], true));
        p += 1;
    }
    let mut r = 0usize;
    while r < RAW_SECRET_PREFIXES_EXACT.len() {
        secret_hits = secret_hits.saturating_add(count_exact_hits(
            input,
            RAW_SECRET_PREFIXES_EXACT[r],
            false,
        ));
        r += 1;
    }
    secret_hits = secret_hits.saturating_add(count_ascii_ci_hits(input, PAT_PRIVATE_KEY));
    if secret_hits > 0 {
        flags |= AUDIT_FLAG_SECRET_PREFIX;
        violation_count = violation_count.saturating_add(secret_hits);
    }

    // 2. Cross-identity canary strings
    let mut canary_hits = 0u32;
    let mut c = 0usize;
    while c < CROSS_ID_CANARIES.len() {
        canary_hits = canary_hits.saturating_add(count_ascii_ci_hits(input, CROSS_ID_CANARIES[c]));
        c += 1;
    }
    if canary_hits > 0 {
        flags |= AUDIT_FLAG_CROSS_ID_CANARY;
        violation_count = violation_count.saturating_add(canary_hits);
    }

    // 3. XML bloat tags
    let mut xml_hits = 0u32;
    let mut x = 0usize;
    while x < XML_BLOAT_TAGS.len() {
        xml_hits = xml_hits.saturating_add(count_ascii_ci_hits(input, XML_BLOAT_TAGS[x]));
        x += 1;
    }
    if xml_hits > 0 {
        flags |= AUDIT_FLAG_XML_BLOAT;
        violation_count = violation_count.saturating_add(xml_hits);
    }

    // 4. Unsafe Rust blocks
    let unsafe_hits = count_unsafe_block_hits(input);
    if unsafe_hits > 0 {
        flags |= AUDIT_FLAG_UNSAFE_RUST;
        violation_count = violation_count.saturating_add(unsafe_hits);
    }

    // 5. Forbidden purple hex codes
    let mut purple_hits = 0u32;
    let mut h = 0usize;
    while h < PURPLE_HEX_CODES.len() {
        purple_hits = purple_hits.saturating_add(count_ascii_ci_hits(input, PURPLE_HEX_CODES[h]));
        h += 1;
    }
    if purple_hits > 0 {
        flags |= AUDIT_FLAG_PURPLE_HEX;
        violation_count = violation_count.saturating_add(purple_hits);
    }

    // 6. Fail-closed opaque / empty / NUL / invalid UTF-8 check
    let has_nul = input.contains(&0u8);
    let invalid_utf8 = core::str::from_utf8(input).is_err();
    if input.is_empty() || has_nul || invalid_utf8 {
        flags |= AUDIT_FLAG_HOLD_OPAQUE;
    }

    let verdict = if (flags & HARD_VIOLATION_MASK) != 0 {
        Trit::Neg
    } else if (flags & AUDIT_FLAG_HOLD_OPAQUE) != 0 {
        Trit::Zero
    } else {
        Trit::Pos
    };

    let payload_fnv1a = fnv1a_32(input);
    let failed_hard_gates = (flags & HARD_VIOLATION_MASK).count_ones() as u8;
    let passed_hard_gates = 5u8.saturating_sub(failed_hard_gates);
    let scale_p = if matches!(verdict, Trit::Zero) {
        0
    } else {
        passed_hard_gates
    };
    let scale_q = 5u8;

    let mut trits = [0i8; PHX_TRIT_COUNT];
    trits[0] = verdict.as_i8();
    trits[1] = if (flags & AUDIT_FLAG_SECRET_PREFIX) != 0 {
        -1
    } else {
        1
    };
    trits[2] = if (flags & AUDIT_FLAG_CROSS_ID_CANARY) != 0 {
        -1
    } else {
        1
    };
    trits[3] = if (flags & AUDIT_FLAG_XML_BLOAT) != 0 {
        -1
    } else {
        1
    };
    trits[4] = if (flags & AUDIT_FLAG_UNSAFE_RUST) != 0 {
        -1
    } else {
        1
    };
    trits[5] = if (flags & AUDIT_FLAG_PURPLE_HEX) != 0 {
        -1
    } else {
        1
    };
    trits[6] = if (flags & AUDIT_FLAG_HOLD_OPAQUE) != 0 {
        0
    } else {
        1
    };

    write_u32_trits(&mut trits, 7, payload_fnv1a);
    write_u32_trits(&mut trits, 39, violation_count);
    write_u32_trits(&mut trits, 71, input.len() as u32);

    // Deterministic cryptographic witness spread across trits[103..200]
    let mut mix: u64 = ((payload_fnv1a as u64) << 32)
        ^ ((flags as u64) << 16)
        ^ (violation_count as u64)
        ^ ((verdict.as_i8() as u8) as u64);
    let mut k = 103usize;
    while k < PHX_TRIT_COUNT {
        mix = mix.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(11) ^ (k as u64);
        trits[k] = match mix % 3 {
            0 => -1,
            1 => 0,
            _ => 1,
        };
        k += 1;
    }

    let frame = PhxFrame64::encode(
        PhxOp::Prove,
        HumanLens::English,
        failed_hard_gates.min(15),
        scale_p,
        scale_q,
        payload_fnv1a,
        flags,
        &trits,
    )
    .unwrap_or(PhxFrame64 { bytes: [0u8; 64] });

    PhxSecurityVerdict {
        verdict,
        flags,
        violation_count,
        payload_fnv1a,
        audited_bytes: input.len(),
        frame,
    }
}

// ============================================================================
// 3. Ultra-`p/q`-MaxText Witness Binding into 64B `PhxFrame64` (`0x62` Seal)
// ============================================================================

/// Bind an Ultra-`p/q`-MaxText layer verification witness into a valid 64-byte
/// `PhxFrame64` sealed with the `Gate-0x62` Continuity Seal (`#![no_std]`, zero-alloc, `FP_OPS = 0`).
///
/// Header mapping:
/// - `op`: `PhxOp::Seal`
/// - `lens`: `HumanLens::Universal`
/// - `depth`: `(layer_idx & 0x0F) as u8`
/// - `subject_id`: `seq_witness`
/// - `parent_cap`: `usp_witness`
/// - `scale_p / scale_q`: exact reduced integer quality ratio derived from `two_plane_mse_q16` (`q >= 1`)
///
/// Payload (`200` balanced trits):
/// - `trits[0..32]`: `layer_idx`
/// - `trits[32..64]`: `seq_witness`
/// - `trits[64..96]`: `usp_witness`
/// - `trits[96..160]`: `two_plane_mse_q16`
/// - `trits[160..192]`: low 32 bits of `packed_bytes as u64`
/// - `trits[192..200]`: 8-trit FNV-1a integrity fold covering all 5 fields (including high bits of `packed_bytes`)
#[must_use]
pub fn phx_bind_maxtext_witness(
    layer_idx: u32,
    seq_witness: u32,
    usp_witness: u32,
    two_plane_mse_q16: u64,
    packed_bytes: usize,
) -> PhxFrame64 {
    let packed_u64 = packed_bytes as u64;

    let mut trits = [0i8; PHX_TRIT_COUNT];
    write_u32_trits(&mut trits, 0, layer_idx);
    write_u32_trits(&mut trits, 32, seq_witness);
    write_u32_trits(&mut trits, 64, usp_witness);
    write_u64_trits(&mut trits, 96, two_plane_mse_q16);
    write_u32_trits(&mut trits, 160, packed_u64 as u32);

    // Fold all 28 input bytes via deterministic FNV-1a into the final 8 trits (192..200)
    let mut raw = [0u8; 28];
    raw[0..4].copy_from_slice(&layer_idx.to_le_bytes());
    raw[4..8].copy_from_slice(&seq_witness.to_le_bytes());
    raw[8..12].copy_from_slice(&usp_witness.to_le_bytes());
    raw[12..20].copy_from_slice(&two_plane_mse_q16.to_le_bytes());
    raw[20..28].copy_from_slice(&packed_u64.to_le_bytes());
    let fold = fnv1a_32(&raw);
    let mut m = fold;
    let mut t = 192usize;
    while t < PHX_TRIT_COUNT {
        trits[t] = match m % 3 {
            0 => -1,
            1 => 0,
            _ => 1,
        };
        m /= 3;
        t += 1;
    }

    // Zero-float reduced scale ratio reflecting MSE bucket (scale_q always in 1..=255)
    let scale_p: u8 = if packed_u64 > 0 { 1 } else { 0 };
    let scale_q: u8 = ((two_plane_mse_q16 >> 8).min(254) as u8).saturating_add(1);

    PhxFrame64::encode(
        PhxOp::Seal,
        HumanLens::Universal,
        (layer_idx & 0x0F) as u8,
        scale_p,
        scale_q,
        seq_witness,
        usp_witness,
        &trits,
    )
    .unwrap_or(PhxFrame64 { bytes: [0u8; 64] })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PHX_SEAL_BYTE;

    #[test]
    fn caveman_compact_strips_filler_and_computes_exact_pq_ratio() {
        let input = b"Please,   actually just   verify   the   exact   ratio   of   this   frame.";
        let res = caveman_compact_utf8(input);
        assert_eq!(res.compacted_str(), Some("verify exact ratio frame."));
        assert_eq!(res.original_bytes, input.len());
        assert_eq!(res.compacted_bytes, res.as_bytes().len());
        assert_eq!(res.stripped_tokens, 6);
        assert!(!res.truncated);
        assert!(res.compacted_bytes < res.original_bytes);
        // Verify exact GCD-reduced ratio equality: ratio_p * original == compacted * ratio_q
        assert_eq!(
            res.ratio_p() * (res.original_bytes as u128),
            (res.compacted_bytes as u128) * res.ratio_q()
        );
        // ratio + savings_ratio == 1/1 exactly!
        assert_eq!(res.ratio.add(res.savings_ratio), Ratio::from_int(1));
    }

    #[test]
    fn caveman_compact_preserves_negations_utf8_empty_and_small_caller_buf() {
        let empty = caveman_compact_utf8(b"");
        assert!(empty.as_bytes().is_empty());
        assert_eq!(empty.ratio, Ratio::from_int(0));
        assert_eq!(empty.savings_ratio, Ratio::from_int(0));

        let ws_only = caveman_compact_utf8(b"   \t\r\n  ");
        assert!(ws_only.as_bytes().is_empty());
        assert_eq!(ws_only.ratio, Ratio::from_int(0));
        assert_eq!(ws_only.savings_ratio, Ratio::from_int(1));

        let neg = caveman_compact_utf8("Do not push the code without a 印 seal.".as_bytes());
        let text = neg.compacted_str().expect("valid UTF-8");
        assert!(text.contains("not"));
        assert!(text.contains("without"));
        assert!(text.contains("印"));
        assert!(!text.contains(" the "));

        // Bounded caller stack buffer never panics and marks truncated cleanly on token boundary
        let mut tiny = [0u8; 10];
        let m = caveman_compact_utf8_into(b"the alpha beta gamma", &mut tiny);
        assert!(m.truncated);
        assert_eq!(&tiny[..m.compacted_bytes], b"alpha beta");
    }

    #[test]
    fn security_audit_approves_clean_utf8_and_seals_0x62() {
        let payload = b"PHX v1.5.0 task-runner disk-cache html-parser FP_OPS=0 Gate-0x62 green.";
        let v = phx_security_audit_bytes(payload);
        assert_eq!(v.verdict, Trit::Pos);
        assert!(v.is_approved());
        assert!(!v.is_rejected());
        assert!(!v.is_hold());
        assert_eq!(v.flags, 0);
        assert_eq!(v.violation_count, 0);
        assert_eq!(v.audited_bytes, payload.len());
        assert!(v.frame.verify());
        assert_eq!(v.frame.bytes[63], PHX_SEAL_BYTE);
        assert_eq!(v.frame.subject_id(), fnv1a_32(payload));
        assert_eq!(v.frame.parent_cap(), 0);

        // Tamper detection: flipping one payload byte breaks 0x62 verification
        let mut tampered = v.frame;
        tampered.bytes[20] ^= 0x01;
        assert!(!tampered.verify());
    }

    #[test]
    fn security_audit_fail_closed_hold_on_empty_nul_and_invalid_utf8() {
        for bad in [&b""[..], &b"clean\0hidden"[..], &[0xFF, 0xFE, 0x80][..]] {
            let v = phx_security_audit_bytes(bad);
            assert_eq!(v.verdict, Trit::Zero);
            assert!(!v.is_approved(), "hold must remain fail-closed");
            assert!(v.is_hold());
            assert!(v.has_flag(AUDIT_FLAG_HOLD_OPAQUE));
            assert!(v.frame.verify());
            assert_eq!(v.frame.bytes[63], PHX_SEAL_BYTE);
        }
    }

    #[test]
    fn security_audit_rejects_all_secret_prefixes_fail_closed() {
        let samples = [
            concat!("token=", "tl", "-live-012345"),
            concat!("Authorization: Bearer ", "sk", "-proj-abcdef"),
            concat!("HF_TOKEN=", "hf", "_9876543210"),
            concat!("gh=", "ghp", "_0123456789abcdef"),
            concat!("aws=", "AK", "IAIOSFODNN7EXAMPLE"),
            concat!("-----BEGIN RSA ", "PRIVATE", " ", "KEY-----"),
        ];
        for s in samples {
            let v = phx_security_audit_bytes(s.as_bytes());
            assert_eq!(v.verdict, Trit::Neg, "expected reject for sample");
            assert!(v.is_rejected());
            assert!(!v.is_approved());
            assert!(v.has_flag(AUDIT_FLAG_SECRET_PREFIX));
            assert!(v.violation_count >= 1);
            assert!(v.frame.verify());
            assert_eq!(v.frame.bytes[63], PHX_SEAL_BYTE);
        }

        // Hard secret violation inside invalid UTF-8 still rejects (-1), never downgrades to hold (0)
        let mut mixed = [0u8; 10];
        mixed[0] = 0xFF;
        mixed[1] = b' ';
        mixed[2..10].copy_from_slice(concat!("ghp", "_leak").as_bytes());
        let v_mixed = phx_security_audit_bytes(&mixed);
        assert_eq!(v_mixed.verdict, Trit::Neg);
        assert!(v_mixed.has_flag(AUDIT_FLAG_SECRET_PREFIX));
        assert!(v_mixed.has_flag(AUDIT_FLAG_HOLD_OPAQUE));
        assert!(v_mixed.frame.verify());
    }

    #[test]
    fn security_audit_rejects_canaries_xml_bloat_unsafe_and_purple_hex() {
        // Cross-identity canaries
        for canary in [
            concat!("hdr ", "n11", "-mcp-xid:42"),
            concat!("tag ", "OBLI", "TERATUS"),
            concat!("lower ", "obli", "teratus"),
        ] {
            let v = phx_security_audit_bytes(canary.as_bytes());
            assert_eq!(v.verdict, Trit::Neg);
            assert!(v.has_flag(AUDIT_FLAG_CROSS_ID_CANARY));
            assert!(v.frame.verify());
        }

        // XML bloat tags
        for xml in [
            concat!("<x", "ml version=\"1.0\">"),
            concat!("end ", "</pr", "ompt>"),
            concat!("upper ", "<X", "ML>"),
        ] {
            let v = phx_security_audit_bytes(xml.as_bytes());
            assert_eq!(v.verdict, Trit::Neg);
            assert!(v.has_flag(AUDIT_FLAG_XML_BLOAT));
            assert!(v.frame.verify());
        }

        // Unsafe Rust blocks
        for code in [
            concat!("fn f() { ", "uns", "afe { } }"),
            concat!("let x = ", "uns", "afe{ 1 };"),
            concat!("x;\n", "uns", "afe\n  { }"),
        ] {
            let v = phx_security_audit_bytes(code.as_bytes());
            assert_eq!(v.verdict, Trit::Neg);
            assert!(v.has_flag(AUDIT_FLAG_UNSAFE_RUST));
            assert!(v.frame.verify());
        }

        // Purple hex codes (lower and upper case)
        for hex in [
            concat!("fill:", "#", "800080"),
            concat!("stroke:", "#", "9b59b6"),
            concat!("bg:", "#", "a855f7"),
            concat!("fg:", "#", "7c3aed"),
            concat!("upper:", "#", "9B59B6"),
        ] {
            let v = phx_security_audit_bytes(hex.as_bytes());
            assert_eq!(v.verdict, Trit::Neg);
            assert!(v.has_flag(AUDIT_FLAG_PURPLE_HEX));
            assert!(v.frame.verify());
        }

        // Multi-violation aggregation sets all 5 hard flags (stack buffer, zero alloc)
        let all_bad = concat!(
            "sk",
            "-1 ",
            "n11",
            "-mcp-xid ",
            "<x",
            "ml> ",
            "uns",
            "afe { } ",
            "#",
            "7c3aed"
        );
        let v_all = phx_security_audit_bytes(all_bad.as_bytes());
        assert_eq!(v_all.verdict, Trit::Neg);
        assert_eq!(v_all.flags, HARD_VIOLATION_MASK);
        assert_eq!(v_all.violation_count, 5);
        assert!(v_all.frame.verify());
    }

    #[test]
    fn caveman_gate_source_itself_passes_security_audit() {
        let v = phx_security_audit_bytes(include_bytes!("caveman_gate.rs"));
        assert_eq!(v.verdict, Trit::Pos);
        assert_eq!(v.flags, 0);
        assert!(v.is_approved());
        assert!(v.frame.verify());
    }

    #[test]
    fn bind_maxtext_witness_produces_verified_deterministic_0x62_frame() {
        let f1 = phx_bind_maxtext_witness(7, 0xCAFE_BABE, 0xDEAD_BEEF, 4_096, 131_072);
        let f2 = phx_bind_maxtext_witness(7, 0xCAFE_BABE, 0xDEAD_BEEF, 4_096, 131_072);
        assert_eq!(f1, f2);
        assert!(f1.verify());
        assert_eq!(f1.bytes[63], PHX_SEAL_BYTE);
        assert_eq!(f1.op(), PhxOp::Seal);
        assert_eq!(f1.lens(), HumanLens::Universal);
        assert_eq!(f1.depth(), 7);
        assert_eq!(f1.subject_id(), 0xCAFE_BABE);
        assert_eq!(f1.parent_cap(), 0xDEAD_BEEF);

        // Changing any single witness parameter must change the sealed frame & 0x62 seal
        let diff_layer = phx_bind_maxtext_witness(8, 0xCAFE_BABE, 0xDEAD_BEEF, 4_096, 131_072);
        let diff_seq = phx_bind_maxtext_witness(7, 0xCAFE_BABF, 0xDEAD_BEEF, 4_096, 131_072);
        let diff_usp = phx_bind_maxtext_witness(7, 0xCAFE_BABE, 0xDEAD_BEF0, 4_096, 131_072);
        let diff_mse = phx_bind_maxtext_witness(7, 0xCAFE_BABE, 0xDEAD_BEEF, 4_097, 131_072);
        let diff_bytes = phx_bind_maxtext_witness(7, 0xCAFE_BABE, 0xDEAD_BEEF, 4_096, 131_073);

        for other in [diff_layer, diff_seq, diff_usp, diff_mse, diff_bytes] {
            assert!(other.verify());
            assert_eq!(other.bytes[63], PHX_SEAL_BYTE);
            assert_ne!(other.seal_u64(), f1.seal_u64());
        }

        // Extreme boundaries (0 and MAX) never panic and remain 0x62-valid
        let f_zero = phx_bind_maxtext_witness(0, 0, 0, 0, 0);
        let f_max = phx_bind_maxtext_witness(u32::MAX, u32::MAX, u32::MAX, u64::MAX, usize::MAX);
        assert!(f_zero.verify());
        assert!(f_max.verify());
        assert_ne!(f_zero.seal_u64(), f_max.seal_u64());
    }
}
