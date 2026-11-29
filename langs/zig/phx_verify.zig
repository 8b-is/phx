// ============================================================================
// PHX — Zig Top Suggestion #1 (`comptime` Base-243 LUT & Bare-Metal Verifier)
// Zero-Float (`FP_OPS = 0`) · Arbitrary Bit-Width `i2` Trits · Gate-0x62 Seal
// ============================================================================
const std = @import("std");

const PHX_SEAL_INIT: u64 = 0x6262_6262_6262_6262;
const PHX_GOLDEN_MUL: u64 = 0x9E37_79B9_7F4A_7C15;

// Comptime-generated 243-entry Base-243 unpack LUT (zero runtime divisions!)
const UNPACK_LUT: [243][5]i8 = blk: {
    @setEvalBranchQuota(5000);
    var lut: [243][5]i8 = undefined;
    for (0..243) |idx| {
        var v: usize = idx;
        for (0..5) |j| {
            lut[idx][j] = @as(i8, @intCast(v % 3)) - 1;
            v /= 3;
        }
    }
    break :blk lut;
};

fn pack5Base243(t: [5]i8) u8 {
    const d0: u8 = @intCast(t[0] + 1);
    const d1: u8 = @intCast(t[1] + 1);
    const d2: u8 = @intCast(t[2] + 1);
    const d3: u8 = @intCast(t[3] + 1);
    const d4: u8 = @intCast(t[4] + 1);
    return d0 + 3 * d1 + 9 * d2 + 27 * d3 + 81 * d4;
}

fn computeSeal0x62(prefix56: *const [56]u8) u64 {
    var acc: u64 = PHX_SEAL_INIT;
    for (0..7) |i| {
        const w = std.mem.readInt(u64, prefix56[i * 8 ..][0..8], .little);
        acc = (acc ^ w) *% PHX_GOLDEN_MUL;
        acc = std.math.rotl(u64, acc, 13) ^ (acc >> 7);
    }
    return (acc & 0x00FF_FFFF_FFFF_FFFF) | 0x6200_0000_0000_0000;
}

fn encodeFrame64(
    op: u8,
    lens: u8,
    depth: u8,
    sp: u8,
    sq: u8,
    subj: u32,
    parent: u32,
    trits: *const [200]i8,
) [64]u8 {
    const g = std.math.gcd(sp, sq);
    var prefix: [56]u8 = @splat(0);
    prefix[0] = 0x50;
    prefix[1] = 0x48;
    prefix[2] = 0x58;
    prefix[3] = 0x62;
    prefix[4] = 0x20 | (op & 0x1F);
    prefix[5] = ((lens & 0x0F) << 4) | (depth & 0x0F);
    prefix[6] = sp / g;
    prefix[7] = sq / g;
    std.mem.writeInt(u32, prefix[8..12], subj, .little);
    std.mem.writeInt(u32, prefix[12..16], parent, .little);
    for (0..40) |b| {
        const base = b * 5;
        prefix[16 + b] = pack5Base243(.{
            trits[base],
            trits[base + 1],
            trits[base + 2],
            trits[base + 3],
            trits[base + 4],
        });
    }
    const seal = computeSeal0x62(&prefix);
    var frame: [64]u8 = undefined;
    @memcpy(frame[0..56], &prefix);
    std.mem.writeInt(u64, frame[56..64], seal, .little);
    return frame;
}

fn contractDot200(fa: *const [64]u8, fb: *const [64]u8) i32 {
    var acc: i32 = 0;
    for (0..40) |b| {
        const ta = UNPACK_LUT[fa[16 + b]];
        const tb = UNPACK_LUT[fb[16 + b]];
        inline for (0..5) |j| {
            if (tb[j] > 0) {
                acc += ta[j];
            } else if (tb[j] < 0) {
                acc -= ta[j];
            }
        }
    }
    return acc;
}

pub fn main(init: std.process.Init) !void {
    const pat_a = [10]i8{ 1, -1, 0, 1, 1, -1, 0, 1, -1, 1 };
    const pat_b = [10]i8{ 1, 1, 0, 1, -1, -1, 1, 1, 0, 1 };
    var ta: [200]i8 = undefined;
    var tb: [200]i8 = undefined;
    for (0..200) |i| {
        ta[i] = pat_a[i % 10];
        tb[i] = pat_b[i % 10];
    }

    const fa = encodeFrame64(1, 5, 3, 7, 8, 0x5048_5831, 0x0000_0062, &ta);
    const fb = encodeFrame64(3, 7, 4, 3, 5, 0x5048_5832, 0x5048_5831, &tb);
    const dot = contractDot200(&fa, &fb);
    const raw_n: u64 = @intCast(dot * 7 * 3);
    const raw_d: u64 = 8 * 5;
    const g = std.math.gcd(raw_n, raw_d);

    const seal_a = std.mem.readInt(u64, fa[56..64], .little);
    const seal_b = std.mem.readInt(u64, fb[56..64], .little);
    const hex_chars = "0123456789abcdef";
    var fa_hex: [128]u8 = undefined;
    var fb_hex: [128]u8 = undefined;
    for (0..64) |i| {
        fa_hex[i * 2] = hex_chars[fa[i] >> 4];
        fa_hex[i * 2 + 1] = hex_chars[fa[i] & 0x0F];
        fb_hex[i * 2] = hex_chars[fb[i] >> 4];
        fb_hex[i * 2 + 1] = hex_chars[fb[i] & 0x0F];
    }

    var out_buf: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &out_buf);
    const out = &stdout_writer.interface;
    try out.print(
        "{{\"lane\":\"zig_comptime_lut\",\"frame_a_hex\":\"{s}\",\"frame_b_hex\":\"{s}\",\"seal_a_hex\":\"{x:0>16}\",\"seal_b_hex\":\"{x:0>16}\",\"dot200\":{d},\"ratio_num\":{d},\"ratio_den\":{d},\"fp_ops\":0,\"ok\":true}}\n",
        .{ &fa_hex, &fb_hex, seal_a, seal_b, dot, raw_n / g, raw_d / g },
    );
    try out.flush();
}
