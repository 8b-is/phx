#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use phx_core::{
    ling_lens, pack5, PhxFrameSpec, PhxSentinel, PhxThoughtFrame64, PhxTritLine64, SpeechTier,
    Trit, TwoHeats,
};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut line = PhxTritLine64::ZERO;
    for (i, slot) in line.bytes.iter_mut().enumerate() {
        *slot = ((i * 37 + 11) % 243) as u8;
    }
    line.bytes[17] = PhxSentinel::MantraOm as u8;
    line.bytes[51] = PhxSentinel::MantraHung as u8;

    let mut acts = [0i8; 320];
    for (i, a) in acts.iter_mut().enumerate() {
        *a = ((i as i32 * 13 % 127) - 63) as i8;
    }

    let iters: u64 = 1_000_000;

    let t0 = Instant::now();
    let mut checksum: i64 = 0;
    for _ in 0..iters {
        checksum = checksum.wrapping_add(black_box(line.dot_i8(black_box(&acts))) as i64);
    }
    let dt_dot_ns = t0.elapsed().as_nanos() as u64;

    let t1 = Instant::now();
    let mut sent_sum: u64 = 0;
    for _ in 0..iters {
        sent_sum += black_box(line.count_sentinels_simd()) as u64;
    }
    let dt_simd_ns = t1.elapsed().as_nanos() as u64;

    let mut payload = [121u8; 48];
    payload[0] = pack5([Trit::Pos, Trit::Neg, Trit::Zero, Trit::Pos, Trit::Pos]);
    for (i, b) in payload.iter_mut().enumerate().skip(1) {
        *b = ((i * 29 + 7) % 243) as u8;
    }
    let frame = PhxThoughtFrame64::new(
        PhxFrameSpec {
            tier: SpeechTier::CondensedTrit,
            kaya: Trit::Pos,
            held: true,
            read: true,
            two_heats: TwoHeats::new(11, 3),
            mala_step: 0,
            ling_mask: ling_lens::ALL_SEVEN,
            scale_p: 3,
            scale_q: 2,
            scale_m: 0,
            cap_handle: 0,
        },
        payload,
    )
    .expect("valid frame");
    let mut acts240 = [0i8; 240];
    acts240.copy_from_slice(&acts[..240]);

    let t2 = Instant::now();
    let mut fsum: i64 = 0;
    for _ in 0..iters {
        if frame.verify_printable().is_ok() {
            fsum = fsum.wrapping_add(black_box(frame.eval_scaled_dot_i64(black_box(&acts240))));
        }
    }
    let dt_frame_ns = t2.elapsed().as_nanos() as u64;

    let ns_per_dot = dt_dot_ns / iters;
    let gtrits_per_sec_x100 = (iters * 320 * 100) / dt_dot_ns.max(1);
    let ns_per_simd = dt_simd_ns / iters;
    let ns_per_frame = dt_frame_ns / iters;

    println!("=== phx-core (#![no_std], #![forbid(unsafe_code)], 0 floats) ===");
    println!(
        "  PhxTritLine64::dot_i8 (320 trits/64B): {ns_per_dot} ns/op (~{}.{:02} Gtrits/s) | checksum={checksum}",
        gtrits_per_sec_x100 / 100,
        gtrits_per_sec_x100 % 100
    );
    println!(
        "  PhxTritLine64::count_sentinels_simd (u8x64): {ns_per_simd} ns/op | sent_sum={sent_sum}"
    );
    println!(
        "  PhxThoughtFrame64 verify+dot (240 trits+witness): {ns_per_frame} ns/op | fsum={fsum}"
    );
}
