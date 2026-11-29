//! Bare-Metal Zero-Float Rust Conversion of `FieldScan` (`armando-token/FieldScan`)
//! bridged natively into PHX `PhxFrame64` (`Gate-0x62`), `TwoHeats`, and Kleene `Trit`.
//!
//! Guarantees:
//! - `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]` (`FP_OPS = 0`)
//! - Zero heap allocation (`alloc`-free, fixed-capacity stack/static buffers for bare-metal `aarch64-unknown-none`)
//! - Fail-closed industrial pilot boundaries:
//!   1. Read-Only Modbus Pilot (`FC03` ONLY; blocks `0x05`, `0x06`, `0x0F`, `0x10`)
//!   2. Bus-Target Isolation (`visual_dip_addr` NEVER mutates `authorized_slave_id` without explicit confirmation)
//!   3. Bounded MBAP TCP Stream Reassembler (`4096 B` cap, `proto_id == 0`, `len <= 260`, `(tx_id, unit_id)` correlation)
//!   4. `O(1)` Integral-Image (Summed-Area Table) + integer `YCrCb` skin exclusion + Q16 adaptive SW1 DIP-8 lock
//!   5. Airplane-Mode IPv4 Egress Guard (`OFF-01..07`) + Anti-Rollback Package Pinning + `IA-04` Kleene Grounding Gate

use crate::{normalize_pq, HumanLens, PQMeta, PhxFrame64, PhxOp, Trit, TwoHeats, PHX_TRIT_COUNT};

/// Only permitted Modbus function code in P0 Read-Only Industrial Pilot mode (`BUS-12`).
pub const MODBUS_FC_READ_HOLDING: u8 = 0x03;
/// TZ THT-02 abnormal sensor sentinel (`0x7FFF`, Manual V1.1 Page 6).
pub const MODBUS_ABNORMAL_SENTINEL: u16 = 0x7FFF;
/// Maximum legal MBAP PDU length in bytes (`BUS-05`).
pub const MAX_MBAP_PDU_LEN: usize = 260;
/// Bounded static TCP receive buffer capacity (`BUS-04`).
pub const MBAP_BUFFER_CAP: usize = 4096;
/// Default PUSR USR-DR164 Direct AP Modbus TCP port (`:502`).
pub const DEFAULT_MODBUS_TCP_PORT: u16 = 502;
/// Legacy raw RTU-over-TCP bridge port (`:5502`, strictly separated per `BUS-03`).
pub const LEGACY_RTU_BRIDGE_PORT: u16 = 5502;
/// Default PUSR USR-DR164 Direct AP IPv4 (`10.10.100.254`).
pub const DEFAULT_PUSR_AP_IPV4: [u8; 4] = [10, 10, 100, 254];
/// Maximum files permitted per signed sensor package (`SECURITY.md` §3).
pub const MAX_PACKAGE_FILES: u16 = 256;
/// Maximum total bytes permitted per signed sensor package (`120 MiB`).
pub const MAX_PACKAGE_BYTES: u64 = 120 * 1024 * 1024;

/// SW1 DIP-8 pin weights `[pin1..pin8] = [128, 64, 32, 16, 8, 4, 2, 1]`.
pub const DIP_WEIGHTS: [u8; 8] = [128, 64, 32, 16, 8, 4, 2, 1];

/// Q16 fixed-point adaptive tracking constants (`0.88` snap, `0.52` stationary hold).
pub const Q16_ONE: i32 = 65_536;
pub const ALPHA_SNAP_Q16: i32 = 57_672; // round(0.88 * 65536)
pub const ALPHA_HOLD_Q16: i32 = 34_079; // round(0.52 * 65536)
pub const DIP_RELEASE_HOLD_FRAMES: u8 = 4;

/// Errors emitted by bare-metal FieldScan gates (all fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldScanError {
    /// Non-FC03 Modbus function code blocked by P0 Read-Only Pilot Gate (`BUS-12`).
    PilotWriteBlocked(u8),
    /// Invalid Modbus slave ID (`0` broadcast or `> 247` reserved) or register count.
    InvalidModbusParam,
    /// MBAP stream buffer overflow (`> 4096 B`, `BUS-04`).
    BufferOverflow,
    /// Corrupt MBAP header (`proto_id != 0` or `length < 2 || length > 260`, `BUS-05`).
    InvalidMbapHeader,
    /// Response `transaction_id` or `unit_id` did not match outstanding request (`BUS-06`).
    CorrelationMismatch {
        expected_tx: u16,
        got_tx: u16,
        expected_unit: u8,
        got_unit: u8,
    },
    /// Trailing RTU CRC-16 check failed.
    BadCrc16,
    /// Truncated or malformed TZ THT-02 register payload.
    MalformedPayload,
    /// Package signature unverified, sequence rollback, budget overflow, or session pin mismatch.
    PackageRejected(PackageRejectReason),
}

/// Explicit rejection reasons for fail-closed package verification (`SECURITY.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageRejectReason {
    SignatureNotVerified,
    SequenceRollback,
    ArtifactBudgetExceeded,
    ManifestSessionMismatch,
}

// ============================================================================
// 1. Read-Only Modbus-RTU & MBAP TCP Engine (BUS-02..12)
// ============================================================================

/// Standard Modbus-RTU CRC-16 (init `0xFFFF`, reflected poly `0xA001`), `const fn`, zero-alloc.
#[inline]
#[must_use]
pub const fn compute_crc16_modbus(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= data[i] as u16;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    crc
}

/// Verify trailing little-endian `[CRC_Lo, CRC_Hi]` on a Modbus-RTU frame.
#[inline]
#[must_use]
pub const fn verify_crc16_modbus(frame: &[u8]) -> bool {
    if frame.len() < 4 {
        return false;
    }
    let payload_len = frame.len() - 2;
    let mut crc: u16 = 0xFFFF;
    let mut i = 0usize;
    while i < payload_len {
        crc ^= frame[i] as u16;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    let received = (frame[payload_len] as u16) | ((frame[payload_len + 1] as u16) << 8);
    crc == received
}

/// Strict P0 Read-Only Industrial Pilot Gate (`BUS-12`): permits ONLY `FC03` (`0x03`).
#[inline]
pub const fn check_pilot_readonly_gate(func_code: u8) -> Result<(), FieldScanError> {
    if func_code == MODBUS_FC_READ_HOLDING {
        Ok(())
    } else {
        Err(FieldScanError::PilotWriteBlocked(func_code))
    }
}

/// Convert 8 DIP switch positions `[pin1..pin8]` (weights `128..1`) to Modbus Slave ID `0..=255`.
#[inline]
#[must_use]
pub const fn dip_bits_to_address(bits: [u8; 8]) -> u8 {
    let mut addr = 0u8;
    let mut i = 0usize;
    while i < 8 {
        if bits[i] != 0 {
            addr |= DIP_WEIGHTS[i];
        }
        i += 1;
    }
    addr
}

/// Convert Modbus Slave ID `0..=255` to 8 DIP switch positions `[pin1..pin8]` (`128..1`).
#[inline]
#[must_use]
pub const fn address_to_dip_bits(address: u8) -> [u8; 8] {
    let mut bits = [0u8; 8];
    let mut i = 0usize;
    while i < 8 {
        bits[i] = if (address & DIP_WEIGHTS[i]) != 0 {
            1
        } else {
            0
        };
        i += 1;
    }
    bits
}

/// Build an 8-byte Modbus-RTU `FC03` (Read Holding Registers) request with trailing LE CRC-16.
#[inline]
pub const fn build_rtu_fc03_request(
    unit_id: u8,
    start_reg: u16,
    count: u16,
) -> Result<[u8; 8], FieldScanError> {
    if unit_id == 0 || unit_id > 247 || count == 0 || count > 125 {
        return Err(FieldScanError::InvalidModbusParam);
    }
    let pdu = [
        unit_id,
        MODBUS_FC_READ_HOLDING,
        (start_reg >> 8) as u8,
        (start_reg & 0xFF) as u8,
        (count >> 8) as u8,
        (count & 0xFF) as u8,
    ];
    let crc = compute_crc16_modbus(&pdu);
    Ok([
        pdu[0],
        pdu[1],
        pdu[2],
        pdu[3],
        pdu[4],
        pdu[5],
        (crc & 0xFF) as u8,
        (crc >> 8) as u8,
    ])
}

/// Build a 12-byte MBAP TCP `FC03` request (never fabricates RTU CRC-16, per `BUS-02`).
#[inline]
pub const fn build_mbap_fc03_request(
    tx_id: u16,
    unit_id: u8,
    start_reg: u16,
    count: u16,
) -> Result<[u8; 12], FieldScanError> {
    if unit_id == 0 || unit_id > 247 || count == 0 || count > 125 {
        return Err(FieldScanError::InvalidModbusParam);
    }
    Ok([
        (tx_id >> 8) as u8,
        (tx_id & 0xFF) as u8,
        0x00, // Protocol ID high = 0
        0x00, // Protocol ID low = 0
        0x00, // Length high = 0
        0x06, // Length low = 6 (UnitID + 5-byte FC03 PDU)
        unit_id,
        MODBUS_FC_READ_HOLDING,
        (start_reg >> 8) as u8,
        (start_reg & 0xFF) as u8,
        (count >> 8) as u8,
        (count & 0xFF) as u8,
    ])
}

/// Parsed MBAP TCP response frame (`BUS-04..07`), stack-only, zero heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedMbapFrame {
    pub transaction_id: u16,
    pub protocol_id: u16,
    pub length: u16,
    pub unit_id: u8,
    pub function_code: u8,
    pub is_exception: bool,
    pub exception_code: u8,
    pub payload_len: usize,
    pub payload: [u8; MAX_MBAP_PDU_LEN],
}

/// Fixed-capacity `4096 B` bounded MBAP TCP stream reassembler (`BUS-04..07`).
#[derive(Debug, Clone)]
pub struct MbapStreamParser {
    buf: [u8; MBAP_BUFFER_CAP],
    len: usize,
}

impl Default for MbapStreamParser {
    fn default() -> Self {
        Self::new()
    }
}

impl MbapStreamParser {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MBAP_BUFFER_CAP],
            len: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn buffered_len(&self) -> usize {
        self.len
    }

    /// Append incoming TCP bytes into the bounded `4096 B` buffer (fails closed on overflow).
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<(), FieldScanError> {
        if self.len.saturating_add(chunk.len()) > MBAP_BUFFER_CAP {
            self.len = 0;
            return Err(FieldScanError::BufferOverflow);
        }
        self.buf[self.len..self.len + chunk.len()].copy_from_slice(chunk);
        self.len += chunk.len();
        Ok(())
    }

    /// Pop and validate the next complete MBAP frame, correlating `(expected_tx, expected_unit)`.
    pub fn pop_frame(
        &mut self,
        expected_tx: u16,
        expected_unit: u8,
    ) -> Result<Option<ParsedMbapFrame>, FieldScanError> {
        if self.len < 7 {
            return Ok(None);
        }
        let tx_id = u16::from_be_bytes([self.buf[0], self.buf[1]]);
        let proto_id = u16::from_be_bytes([self.buf[2], self.buf[3]]);
        let mbap_len = u16::from_be_bytes([self.buf[4], self.buf[5]]);
        let unit_id = self.buf[6];

        if proto_id != 0x0000 || mbap_len < 2 || (mbap_len as usize) > MAX_MBAP_PDU_LEN {
            self.len = 0;
            return Err(FieldScanError::InvalidMbapHeader);
        }
        let total_frame_len = 6usize + (mbap_len as usize);
        if self.len < total_frame_len {
            return Ok(None);
        }

        let func_code = self.buf[7];
        let pdu_payload_len = total_frame_len - 8;
        let mut payload = [0u8; MAX_MBAP_PDU_LEN];
        if pdu_payload_len > 0 {
            payload[..pdu_payload_len].copy_from_slice(&self.buf[8..total_frame_len]);
        }

        // Shift remaining bytes left (supports concatenated responses in one TCP chunk)
        let rem = self.len - total_frame_len;
        if rem > 0 {
            self.buf.copy_within(total_frame_len..self.len, 0);
        }
        self.len = rem;

        if tx_id != expected_tx || unit_id != expected_unit {
            return Err(FieldScanError::CorrelationMismatch {
                expected_tx,
                got_tx: tx_id,
                expected_unit,
                got_unit: unit_id,
            });
        }

        let is_exception = (func_code & 0x80) != 0;
        let exception_code = if is_exception && pdu_payload_len >= 1 {
            payload[0]
        } else {
            0
        };

        Ok(Some(ParsedMbapFrame {
            transaction_id: tx_id,
            protocol_id: proto_id,
            length: mbap_len,
            unit_id,
            function_code: func_code,
            is_exception,
            exception_code,
            payload_len: pdu_payload_len,
            payload,
        }))
    }
}

/// Decoded TZ THT-02 industrial sensor telemetry (all integer tenths, ZERO floats!).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tht02Telemetry {
    /// Temperature in `0.1 °C` (`None` if `0x7FFF` abnormal sentinel).
    pub temp_deci_c: Option<i16>,
    /// Relative humidity in `0.1 %RH` (`None` if `0x7FFF` abnormal sentinel).
    pub humidity_deci_rh: Option<u16>,
    /// Reported DIP-8 slave address (`reg 0x0004`).
    pub dip_slave_addr: u8,
    /// Baud register (`reg 0x0005`).
    pub baud_reg: u16,
    /// Hardware revision (`reg 0x0006`).
    pub hw_ver: u16,
    /// Software revision (`reg 0x0007`).
    pub sw_ver: u16,
    /// True if either Temperature or Humidity returned the `0x7FFF` abnormal sentinel.
    pub abnormal_7fff: bool,
}

/// Decode a TZ THT-02 `FC03` PDU payload `[byte_count, reg0_hi, reg0_lo, ...]` (8 registers = 16 bytes).
pub fn decode_tht02_fc03_payload(pdu_payload: &[u8]) -> Result<Tht02Telemetry, FieldScanError> {
    if pdu_payload.len() < 17 || pdu_payload[0] < 16 {
        return Err(FieldScanError::MalformedPayload);
    }
    let reg = |idx: usize| -> u16 {
        let off = 1 + idx * 2;
        u16::from_be_bytes([pdu_payload[off], pdu_payload[off + 1]])
    };
    let raw_temp = reg(0);
    let raw_rh = reg(1);
    let abnormal = raw_temp == MODBUS_ABNORMAL_SENTINEL || raw_rh == MODBUS_ABNORMAL_SENTINEL;
    Ok(Tht02Telemetry {
        temp_deci_c: if raw_temp == MODBUS_ABNORMAL_SENTINEL {
            None
        } else {
            Some(raw_temp as i16)
        },
        humidity_deci_rh: if raw_rh == MODBUS_ABNORMAL_SENTINEL {
            None
        } else {
            Some(raw_rh)
        },
        dip_slave_addr: (reg(4) & 0xFF) as u8,
        baud_reg: reg(5),
        hw_ver: reg(6),
        sw_ver: reg(7),
        abnormal_7fff: abnormal,
    })
}

// ============================================================================
// 2. Bare-Metal O(1) Integral-Image Optical Vision & SW1 DIP-8 Lock (FP_OPS=0)
// ============================================================================

/// Integer BT.601 luma (`0.299 R + 0.587 G + 0.114 B` approximated as `(77R + 150G + 29B) >> 8`).
#[inline]
#[must_use]
pub const fn rgb_to_luma_u8(r: u8, g: u8, b: u8) -> u8 {
    (((77u32 * (r as u32)) + (150u32 * (g as u32)) + (29u32 * (b as u32))) >> 8) as u8
}

/// Integer `YCrCb` human-skin exclusion locus (`Cr ∈ 133..=173 && Cb ∈ 77..=127`), ZERO floats.
#[inline]
#[must_use]
pub const fn is_ycrcb_skin_pixel(r: u8, g: u8, b: u8) -> bool {
    let ri = r as i32;
    let gi = g as i32;
    let bi = b as i32;
    let cb = 128 + ((-43 * ri - 85 * gi + 128 * bi) >> 8);
    let cr = 128 + ((128 * ri - 107 * gi - 21 * bi) >> 8);
    cr >= 133 && cr <= 173 && cb >= 77 && cb <= 127
}

/// Stack-backed `O(1)` Summed-Area Table (Integral Image) over a `W × H` luma grid (`FP_OPS = 0`).
#[derive(Debug, Clone)]
pub struct IntegralImage<const W: usize, const H: usize> {
    sat: [[u32; W]; H],
}

impl<const W: usize, const H: usize> Default for IntegralImage<W, H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const W: usize, const H: usize> IntegralImage<W, H> {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sat: [[0u32; W]; H],
        }
    }

    /// Build the integral image in a single `O(W·H)` pass from `luma[y * W + x]`.
    pub fn build_from_luma(&mut self, luma: &[u8]) {
        let mut y = 0usize;
        while y < H {
            let mut row_acc = 0u32;
            let mut x = 0usize;
            while x < W {
                let idx = y * W + x;
                let px = if idx < luma.len() {
                    luma[idx] as u32
                } else {
                    0
                };
                row_acc = row_acc.saturating_add(px);
                let above = if y > 0 { self.sat[y - 1][x] } else { 0 };
                self.sat[y][x] = above.saturating_add(row_acc);
                x += 1;
            }
            y += 1;
        }
    }

    /// Exact `O(1)` rectangular sum over inclusive `[x0..=x1] × [y0..=y1]`.
    #[inline]
    #[must_use]
    pub const fn rect_sum(&self, x0: usize, y0: usize, x1: usize, y1: usize) -> u32 {
        if W == 0 || H == 0 || x0 > x1 || y0 > y1 || x1 >= W || y1 >= H {
            return 0;
        }
        let br = self.sat[y1][x1];
        let tr = if y0 > 0 { self.sat[y0 - 1][x1] } else { 0 };
        let bl = if x0 > 0 { self.sat[y1][x0 - 1] } else { 0 };
        let tl = if x0 > 0 && y0 > 0 {
            self.sat[y0 - 1][x0 - 1]
        } else {
            0
        };
        br.saturating_add(tl).saturating_sub(tr).saturating_sub(bl)
    }

    /// Exact `O(1)` integer box mean over `[x0..=x1] × [y0..=y1]`.
    #[inline]
    #[must_use]
    pub const fn rect_mean_u8(&self, x0: usize, y0: usize, x1: usize, y1: usize) -> u8 {
        if x0 > x1 || y0 > y1 {
            return 0;
        }
        let area = ((x1 - x0 + 1) * (y1 - y0 + 1)) as u32;
        if area == 0 {
            return 0;
        }
        (self.rect_sum(x0, y0, x1, y1) / area) as u8
    }
}

/// Fixed-point Q16 adaptive SW1 DIP-8 optical lock & tracker state (zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dip8OpticalLock {
    pub sensor_detected: bool,
    pub dip_locked: bool,
    pub hand_occluded: bool,
    pub cx_q16: i32,
    pub cy_q16: i32,
    pub dip_confidence_bps: u16,
    pub tophat_contrast_u8: u8,
    pub mean_luma_u8: u8,
    pub visual_dip_bits: [u8; 8],
    pub visual_simulated_addr: u8,
    pub hold_frames: u8,
}

impl Default for Dip8OpticalLock {
    fn default() -> Self {
        Self::new()
    }
}

impl Dip8OpticalLock {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sensor_detected: false,
            dip_locked: false,
            hand_occluded: false,
            cx_q16: 0,
            cy_q16: 0,
            dip_confidence_bps: 0,
            tophat_contrast_u8: 0,
            mean_luma_u8: 0,
            visual_dip_bits: [0u8; 8],
            visual_simulated_addr: 0,
            hold_frames: 0,
        }
    }

    /// Update Q16 position with FieldScan's instant snap (`0.88`) / stationary hold (`0.52`) & 4-frame release.
    pub const fn update_q16_track(
        &mut self,
        detected: bool,
        meas_cx_q16: i32,
        meas_cy_q16: i32,
        rapid_motion: bool,
    ) {
        if detected {
            let alpha = if !self.dip_locked || rapid_motion {
                ALPHA_SNAP_Q16
            } else {
                ALPHA_HOLD_Q16
            };
            let inv = Q16_ONE - alpha;
            if !self.dip_locked {
                self.cx_q16 = meas_cx_q16;
                self.cy_q16 = meas_cy_q16;
            } else {
                self.cx_q16 = (((alpha as i64) * (meas_cx_q16 as i64)
                    + (inv as i64) * (self.cx_q16 as i64))
                    >> 16) as i32;
                self.cy_q16 = (((alpha as i64) * (meas_cy_q16 as i64)
                    + (inv as i64) * (self.cy_q16 as i64))
                    >> 16) as i32;
            }
            self.dip_locked = true;
            self.sensor_detected = true;
            self.hold_frames = DIP_RELEASE_HOLD_FRAMES;
        } else if self.hold_frames > 0 {
            self.hold_frames -= 1;
            if self.hold_frames == 0 {
                self.dip_locked = false;
                self.sensor_detected = false;
            }
        } else {
            self.dip_locked = false;
            self.sensor_detected = false;
        }
    }
}

/// Sample 8 DIP-8 switch cells inside a localized ROI using `O(1)` IntegralImage top-hat contrast.
#[must_use]
pub fn sample_sw1_dip8_pins<const W: usize, const H: usize>(
    sat: &IntegralImage<W, H>,
    roi_x0: usize,
    roi_y0: usize,
    roi_w: usize,
    roi_h: usize,
    skin_pixels_in_roi: u32,
) -> Dip8OpticalLock {
    let mut lock = Dip8OpticalLock::new();
    if roi_w < 8 || roi_h < 2 || roi_x0 + roi_w > W || roi_y0 + roi_h > H {
        return lock;
    }
    let roi_x1 = roi_x0 + roi_w - 1;
    let roi_y1 = roi_y0 + roi_h - 1;
    let roi_area = (roi_w * roi_h) as u32;
    lock.mean_luma_u8 = sat.rect_mean_u8(roi_x0, roi_y0, roi_x1, roi_y1);
    lock.hand_occluded = skin_pixels_in_roi.saturating_mul(4) > roi_area; // > 25% skin locus
    if lock.hand_occluded {
        return lock;
    }

    let pin_w = roi_w / 8;
    let mid_y = roi_y0 + roi_h / 2;
    let mut contrast_sum: u32 = 0;
    let mut pin = 0usize;
    while pin < 8 {
        let px0 = roi_x0 + pin * pin_w;
        let px1 = px0 + pin_w - 1;
        let top_mean = sat.rect_mean_u8(px0, roi_y0, px1, mid_y.saturating_sub(1).max(roi_y0));
        let bot_mean = sat.rect_mean_u8(px0, mid_y.min(roi_y1), px1, roi_y1);
        let diff = top_mean.abs_diff(bot_mean);
        contrast_sum = contrast_sum.saturating_add(diff as u32);
        // Brighter upper actuator pole => switch ON (`1`), else OFF (`0`)
        lock.visual_dip_bits[pin] = if top_mean > bot_mean.saturating_add(8) {
            1
        } else {
            0
        };
        pin += 1;
    }
    let avg_contrast = (contrast_sum / 8) as u8;
    lock.tophat_contrast_u8 = avg_contrast;
    lock.visual_simulated_addr = dip_bits_to_address(lock.visual_dip_bits);
    let detected = avg_contrast >= 16;
    lock.dip_confidence_bps = if detected {
        let raw = (avg_contrast as u32).saturating_mul(10_000) / 128;
        if raw > 10_000 {
            10_000
        } else {
            raw as u16
        }
    } else {
        0
    };
    let cx_q16 = ((roi_x0 + roi_w / 2) as i32) << 16;
    let cy_q16 = ((roi_y0 + roi_h / 2) as i32) << 16;
    lock.update_q16_track(detected, cx_q16, cy_q16, true);
    lock
}

// ============================================================================
// 3. Bus-Target Isolation, Airplane-Mode Egress (OFF-01..07), Package Pin & IA-04
// ============================================================================

/// Enforces `SECURITY.md` §1 Bus-Target Isolation: visual/3D DIP previews NEVER mutate live Modbus slave ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusTargetIsolation {
    pub authorized_slave_id: u8,
    pub visual_simulated_dip_addr: u8,
}

impl BusTargetIsolation {
    #[inline]
    #[must_use]
    pub const fn new(authorized_slave_id: u8) -> Self {
        Self {
            authorized_slave_id,
            visual_simulated_dip_addr: authorized_slave_id,
        }
    }

    /// Update visual/3D preview address without touching the authorized bus target.
    #[inline]
    pub const fn set_visual_preview(&mut self, simulated_addr: u8) {
        self.visual_simulated_dip_addr = simulated_addr;
    }

    /// Commit preview to live bus target ONLY with explicit human technician confirmation (`DAT-03`/`DAT-04`).
    #[inline]
    pub const fn commit_preview_to_bus(&mut self, technician_confirmed: bool) -> bool {
        if technician_confirmed
            && self.visual_simulated_dip_addr >= 1
            && self.visual_simulated_dip_addr <= 247
        {
            self.authorized_slave_id = self.visual_simulated_dip_addr;
            true
        } else {
            false
        }
    }
}

/// Airplane-Mode IPv4 egress decision (`OFF-01..07`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressVerdict {
    AllowLoopback,
    AllowLinkLocalTether,
    AllowAuthorizedBenchGateway,
    AllowOptInCloudCatalog,
    DenyWanEgress,
}

#[inline]
#[must_use]
pub const fn is_rfc1918_private(ip: [u8; 4]) -> bool {
    ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) || (ip[0] == 192 && ip[1] == 168)
}

/// Fail-closed IPv4 socket egress classifier (`OFF-01..07`), zero heap, `const fn`.
#[inline]
#[must_use]
pub const fn classify_ipv4_egress(
    dst_ip: [u8; 4],
    dst_port: u16,
    authorized_gateway_ip: Option<[u8; 4]>,
    authorized_cloud_ip: Option<[u8; 4]>,
    sync_enabled: bool,
) -> EgressVerdict {
    if dst_ip[0] == 127 {
        return EgressVerdict::AllowLoopback;
    }
    if dst_ip[0] == 169 && dst_ip[1] == 254 {
        return EgressVerdict::AllowLinkLocalTether;
    }
    if let Some(gw) = authorized_gateway_ip {
        if dst_ip[0] == gw[0]
            && dst_ip[1] == gw[1]
            && dst_ip[2] == gw[2]
            && dst_ip[3] == gw[3]
            && is_rfc1918_private(gw)
            && dst_port == DEFAULT_MODBUS_TCP_PORT
        {
            return EgressVerdict::AllowAuthorizedBenchGateway;
        }
    }
    if sync_enabled && dst_port == 443 {
        if let Some(cloud) = authorized_cloud_ip {
            if dst_ip[0] == cloud[0]
                && dst_ip[1] == cloud[1]
                && dst_ip[2] == cloud[2]
                && dst_ip[3] == cloud[3]
            {
                return EgressVerdict::AllowOptInCloudCatalog;
            }
        }
    }
    EgressVerdict::DenyWanEgress
}

/// Cryptographic package anti-rollback & active-session manifest pin (`SECURITY.md` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackagePinState {
    pub pinned_seq: u64,
    pub session_manifest_hash: u64,
    pub session_active: bool,
}

impl PackagePinState {
    #[inline]
    #[must_use]
    pub const fn new(pinned_seq: u64, session_manifest_hash: u64, session_active: bool) -> Self {
        Self {
            pinned_seq,
            session_manifest_hash,
            session_active,
        }
    }

    /// Fail-closed check before activating a downloaded sensor package.
    pub const fn verify_package_update(
        &mut self,
        new_seq: u64,
        new_manifest_hash: u64,
        ed25519_verified: bool,
        artifact_files: u16,
        total_bytes: u64,
    ) -> Result<(), FieldScanError> {
        if !ed25519_verified {
            return Err(FieldScanError::PackageRejected(
                PackageRejectReason::SignatureNotVerified,
            ));
        }
        if artifact_files > MAX_PACKAGE_FILES || total_bytes > MAX_PACKAGE_BYTES {
            return Err(FieldScanError::PackageRejected(
                PackageRejectReason::ArtifactBudgetExceeded,
            ));
        }
        if new_seq <= self.pinned_seq {
            return Err(FieldScanError::PackageRejected(
                PackageRejectReason::SequenceRollback,
            ));
        }
        if self.session_active && new_manifest_hash != self.session_manifest_hash {
            return Err(FieldScanError::PackageRejected(
                PackageRejectReason::ManifestSessionMismatch,
            ));
        }
        self.pinned_seq = new_seq;
        if !self.session_active {
            self.session_manifest_hash = new_manifest_hash;
        }
        Ok(())
    }
}

/// Claim categories audited by FieldScan's `IA-04` Fail-Closed Grounding Filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroundingClaim {
    /// Claiming live RS-485/TCP SCADA/PLC telemetry values.
    LiveBusTelemetry,
    /// Claiming sensor is calibrated or certified without technician sign-off.
    CalibratedCertified,
    /// Citing an OEM datasheet page `[1..=max_pages]`.
    DatasheetPage { cited: u16, max_pages: u16 },
    /// Pure visual/3D twin preview (non-bus).
    VisualPreviewOnly,
}

/// `IA-04` Fail-Closed Grounding Gate mapped to Kleene 3-valued `Trit`:
/// - `Trit::Pos` (`+1`): Grounded & printable
/// - `Trit::Zero` (`0`): Hold / awaits explicit human technician confirmation
/// - `Trit::Neg` (`-1`): Blocked fail-closed (hallucination / out-of-range / disconnected bus)
#[inline]
#[must_use]
pub const fn ia04_grounding_gate(
    claim: GroundingClaim,
    bus_online: bool,
    bus_simulated: bool,
    abnormal_7fff: bool,
    technician_confirmed: bool,
) -> Trit {
    match claim {
        GroundingClaim::LiveBusTelemetry => {
            if !bus_online || bus_simulated || abnormal_7fff {
                Trit::Neg
            } else {
                Trit::Pos
            }
        }
        GroundingClaim::CalibratedCertified => {
            if !bus_online || bus_simulated || abnormal_7fff {
                Trit::Neg
            } else if technician_confirmed {
                Trit::Pos
            } else {
                Trit::Zero
            }
        }
        GroundingClaim::DatasheetPage { cited, max_pages } => {
            if cited >= 1 && cited <= max_pages {
                Trit::Pos
            } else {
                Trit::Neg
            }
        }
        GroundingClaim::VisualPreviewOnly => Trit::Pos,
    }
}

// ============================================================================
// 4. Native PHX Gate-0x62 + TwoHeats + PQMeta Bridge
// ============================================================================

/// Combined PHX cryptographic frame + exact `<p/q>` rational + `TwoHeats` state for FieldScan edge ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldScanPhxSeal {
    pub frame: PhxFrame64,
    pub two_heats: TwoHeats,
    pub pq: PQMeta,
    pub ia04_trit: Trit,
}

/// Seal a bare-metal FieldScan sensor + optical DIP-8 + `IA-04` tick into a 64-byte `PhxFrame64` (`Gate-0x62`).
#[must_use]
pub fn fieldscan_to_phx_frame64(
    telemetry: Tht02Telemetry,
    optical: Dip8OpticalLock,
    isolation: BusTargetIsolation,
    bus_online: bool,
    bus_simulated: bool,
    technician_confirmed: bool,
    step_index: u32,
) -> FieldScanPhxSeal {
    let ia04_trit = ia04_grounding_gate(
        GroundingClaim::LiveBusTelemetry,
        bus_online,
        bus_simulated,
        telemetry.abnormal_7fff,
        technician_confirmed,
    );

    // Map temperature + optical lock salience -> warm; humidity + fault/safety damping -> cold
    let temp_warm: u16 = match telemetry.temp_deci_c {
        Some(t) if t > 0 => (t as u16).min(1000).saturating_mul(24),
        Some(_) => 1000,
        None => 0,
    };
    let opt_warm: u16 = (optical.dip_confidence_bps / 2).min(5000);
    let warm: u16 = temp_warm.saturating_add(opt_warm).min(30_000);

    let rh_cold: u16 = match telemetry.humidity_deci_rh {
        Some(rh) => rh.min(1000).saturating_mul(20),
        None => 20_000,
    };
    let fault_cold: u16 = if telemetry.abnormal_7fff || !bus_online || optical.hand_occluded {
        10_000
    } else {
        0
    };
    let cold: u16 = rh_cold.saturating_add(fault_cold).min(30_000);
    let tummo_u4 = ((warm / 2_000).min(15)) as u8;
    let water_u4 = ((cold / 2_000).min(15)) as u8;
    let two_heats = TwoHeats::new(tummo_u4, water_u4);

    // Exact reduced <p/q> rational representing active warm vs cold thermodynamic balance
    let p_num = (warm as u32).saturating_add(1);
    let q_den = (cold as u32).saturating_add(1);
    let pq = normalize_pq(p_num, q_den, 0);

    // Populate 200 balanced trits:
    //  - Trits  0..8  : Authorized DIP-8 slave ID bits (+1 / -1)
    //  - Trits  8..16 : Visual DIP-8 optical lock bits (+1 / -1, or 0 if unlocked/hand-occluded)
    //  - Trits 16..20 : Safety invariants (FC03-only=+1, bus_online, ia04_trit, isolation_match)
    //  - Trits 20..64 : Deterministic telemetry & optical contrast signature (bijective with 64 petals!)
    let mut trits = [0i8; PHX_TRIT_COUNT];
    let auth_bits = address_to_dip_bits(isolation.authorized_slave_id);
    let mut i = 0usize;
    while i < 8 {
        trits[i] = if auth_bits[i] != 0 { 1 } else { -1 };
        trits[8 + i] = if optical.dip_locked && !optical.hand_occluded {
            if optical.visual_dip_bits[i] != 0 {
                1
            } else {
                -1
            }
        } else {
            0
        };
        i += 1;
    }
    trits[16] = 1; // P0 FC03 Read-Only invariant enforced
    trits[17] = if bus_online && !telemetry.abnormal_7fff {
        1
    } else if bus_simulated {
        0
    } else {
        -1
    };
    trits[18] = ia04_trit.as_i8();
    trits[19] = if isolation.authorized_slave_id == isolation.visual_simulated_dip_addr {
        1
    } else {
        0 // Visual preview isolated from authorized live slave ID
    };

    // Pack 44 diagnostic trits from telemetry + contrast
    let sig_word: u64 = ((telemetry.dip_slave_addr as u64) << 56)
        ^ ((telemetry.baud_reg as u64) << 40)
        ^ ((warm as u64) << 24)
        ^ ((cold as u64) << 8)
        ^ (optical.tophat_contrast_u8 as u64);
    let mut k = 0usize;
    while k < 44 {
        let bits2 = ((sig_word >> (k % 32)) & 0x03) as u8;
        trits[20 + k] = match bits2 {
            1 => 1,
            2 => -1,
            _ => 0,
        };
        k += 1;
    }

    let sp = ((pq.p.min(255)) as u8).max(1);
    let sq = ((pq.q.min(255)) as u8).max(1);
    let subject_id = ((isolation.authorized_slave_id as u32) << 24)
        | ((optical.visual_simulated_addr as u32) << 16)
        | (telemetry.dip_slave_addr as u32);
    let frame = PhxFrame64::encode(
        PhxOp::Prove,
        HumanLens::English,
        (step_index & 0x0F) as u8,
        sp,
        sq,
        subject_id,
        step_index,
        &trits,
    )
    .unwrap_or(PhxFrame64 { bytes: [0u8; 64] });

    FieldScanPhxSeal {
        frame,
        two_heats,
        pq,
        ia04_trit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modbus_crc16_and_fc03_readonly_gate_match_tht02_spec() {
        // Build FC03 read of regs 0x0000..0x0008 on slave 1
        let req = build_rtu_fc03_request(1, 0x0000, 8).unwrap();
        assert_eq!(req[0], 0x01);
        assert_eq!(req[1], 0x03);
        assert!(verify_crc16_modbus(&req));

        // Bit flip must fail CRC-16
        let mut corrupt = req;
        corrupt[3] ^= 0x01;
        assert!(!verify_crc16_modbus(&corrupt));

        // Strict Read-Only Pilot Gate blocks all write FCs
        assert!(check_pilot_readonly_gate(0x03).is_ok());
        for write_fc in [0x05u8, 0x06, 0x0F, 0x10] {
            assert_eq!(
                check_pilot_readonly_gate(write_fc),
                Err(FieldScanError::PilotWriteBlocked(write_fc))
            );
        }

        // DIP-8 bijective mapping
        assert_eq!(dip_bits_to_address([0, 0, 0, 0, 0, 0, 0, 1]), 1);
        assert_eq!(dip_bits_to_address([1, 0, 1, 0, 0, 1, 0, 1]), 165);
        assert_eq!(address_to_dip_bits(165), [1, 0, 1, 0, 0, 1, 0, 1]);
    }

    #[test]
    fn mbap_stream_parser_handles_split_and_concatenated_frames_and_tht02_decode() {
        let mut parser = MbapStreamParser::new();
        // Frame 1: tx=0x0042, proto=0, len=19 (1 unit + 1 fc + 1 bc + 16 reg bytes), unit=1
        // Reg0=245 (24.5C), Reg1=512 (51.2%RH), Reg4=1 (DIP=1), Reg5=9600, Reg6=101, Reg7=110
        let frame1: [u8; 25] = [
            0x00, 0x42, 0x00, 0x00, 0x00, 0x13, 0x01, 0x03, 0x10, 0x00, 0xF5, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x01, 0x25, 0x80, 0x00, 0x65, 0x00, 0x6E,
        ];
        // Frame 2: Modbus exception on tx=0x0043 (0x83, Illegal Data Address 0x02)
        let frame2: [u8; 9] = [0x00, 0x43, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02];

        // Push split chunk (5 bytes) -> incomplete
        parser.push_bytes(&frame1[..5]).unwrap();
        assert_eq!(parser.pop_frame(0x0042, 1).unwrap(), None);

        // Push remainder of frame1 + entire frame2 concatenated!
        parser.push_bytes(&frame1[5..]).unwrap();
        parser.push_bytes(&frame2).unwrap();

        let p1 = parser.pop_frame(0x0042, 1).unwrap().unwrap();
        assert!(!p1.is_exception);
        let tel = decode_tht02_fc03_payload(&p1.payload[..p1.payload_len]).unwrap();
        assert_eq!(tel.temp_deci_c, Some(245));
        assert_eq!(tel.humidity_deci_rh, Some(512));
        assert_eq!(tel.dip_slave_addr, 1);
        assert_eq!(tel.baud_reg, 9600);
        assert!(!tel.abnormal_7fff);

        let p2 = parser.pop_frame(0x0043, 1).unwrap().unwrap();
        assert!(p2.is_exception);
        assert_eq!(p2.exception_code, 0x02);
        assert_eq!(parser.buffered_len(), 0);
    }

    #[test]
    fn integral_image_o1_dip8_lock_and_skin_mask_zero_float() {
        // 16x8 synthetic image where pins [0, 2, 5, 7] have bright top half (200) and dark bottom (40)
        // Expected visual address = 128 + 32 + 4 + 1 = 165
        let mut luma = [60u8; 16 * 8];
        let on_pins = [0usize, 2, 5, 7];
        for pin in 0..8 {
            let is_on = on_pins.contains(&pin);
            for y in 0..8 {
                for dx in 0..2 {
                    let x = pin * 2 + dx;
                    luma[y * 16 + x] = if y < 4 {
                        if is_on {
                            200
                        } else {
                            40
                        }
                    } else if is_on {
                        40
                    } else {
                        200
                    };
                }
            }
        }
        let mut sat = IntegralImage::<16, 8>::new();
        sat.build_from_luma(&luma);
        let lock = sample_sw1_dip8_pins(&sat, 0, 0, 16, 8, 0);
        assert!(lock.dip_locked);
        assert!(!lock.hand_occluded);
        assert_eq!(lock.visual_simulated_addr, 165);
        assert_eq!(lock.dip_confidence_bps, 10_000);

        // Skin tone (R=210, G=150, B=120) must trigger YCrCb exclusion; teal PCB (R=10, G=140, B=150) must not
        assert!(is_ycrcb_skin_pixel(210, 150, 120));
        assert!(!is_ycrcb_skin_pixel(10, 140, 150));
    }

    #[test]
    fn egress_guard_anti_rollback_ia04_and_phx_seal_are_fail_closed() {
        // Airplane Mode egress guard
        assert_eq!(
            classify_ipv4_egress([127, 0, 0, 1], 8088, None, None, false),
            EgressVerdict::AllowLoopback
        );
        assert_eq!(
            classify_ipv4_egress(
                DEFAULT_PUSR_AP_IPV4,
                502,
                Some(DEFAULT_PUSR_AP_IPV4),
                None,
                false
            ),
            EgressVerdict::AllowAuthorizedBenchGateway
        );
        assert_eq!(
            classify_ipv4_egress([8, 8, 8, 8], 443, Some(DEFAULT_PUSR_AP_IPV4), None, false),
            EgressVerdict::DenyWanEgress
        );

        // Anti-rollback & session pinning
        let mut pin = PackagePinState::new(5, 0xABCD, true);
        assert_eq!(
            pin.verify_package_update(4, 0xABCD, true, 10, 1024),
            Err(FieldScanError::PackageRejected(
                PackageRejectReason::SequenceRollback
            ))
        );
        assert_eq!(
            pin.verify_package_update(6, 0xDEAD, true, 10, 1024),
            Err(FieldScanError::PackageRejected(
                PackageRejectReason::ManifestSessionMismatch
            ))
        );
        assert!(pin.verify_package_update(6, 0xABCD, true, 10, 1024).is_ok());

        // Bus-target isolation & IA-04 grounding + PHX Gate-0x62 seal
        let mut iso = BusTargetIsolation::new(1);
        iso.set_visual_preview(42);
        assert_eq!(iso.authorized_slave_id, 1);
        assert!(!iso.commit_preview_to_bus(false));
        assert_eq!(iso.authorized_slave_id, 1);

        assert_eq!(
            ia04_grounding_gate(GroundingClaim::LiveBusTelemetry, false, false, false, true),
            Trit::Neg
        );
        assert_eq!(
            ia04_grounding_gate(
                GroundingClaim::DatasheetPage {
                    cited: 10,
                    max_pages: 9
                },
                true,
                false,
                false,
                true
            ),
            Trit::Neg
        );

        let tel = Tht02Telemetry {
            temp_deci_c: Some(245),
            humidity_deci_rh: Some(512),
            dip_slave_addr: 1,
            baud_reg: 9600,
            hw_ver: 101,
            sw_ver: 110,
            abnormal_7fff: false,
        };
        let seal = fieldscan_to_phx_frame64(tel, Dip8OpticalLock::new(), iso, true, false, true, 7);
        assert!(seal.frame.verify());
        assert_eq!(seal.frame.bytes[63], crate::PHX_SEAL_BYTE);
        assert_eq!(seal.ia04_trit, Trit::Pos);
    }
}
