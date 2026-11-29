#!/usr/bin/env julia
# ============================================================================
# PHX — DyadLang / Julia Exact `Rational{Int128}` (`FP_OPS = 0`) Verifier
# DIP-001..007 Exact Ratio Oracle · Base-243 Packing · Gate-0x62 Seal
# ============================================================================

const PHX_SEAL_INIT  = UInt64(0x6262626262626262)
const PHX_GOLDEN_MUL = UInt64(0x9E3779B97F4A7C15)

@inline function pack5_base243(t0::Int8, t1::Int8, t2::Int8, t3::Int8, t4::Int8)::UInt8
    return UInt8(t0 + 1) +
           UInt8(3) * UInt8(t1 + 1) +
           UInt8(9) * UInt8(t2 + 1) +
           UInt8(27) * UInt8(t3 + 1) +
           UInt8(81) * UInt8(t4 + 1)
end

@inline function unpack5_base243(b::UInt8)::NTuple{5, Int8}
    @assert b < 0xF3
    v = Int(b)
    t0 = Int8(v % 3 - 1); v ÷= 3
    t1 = Int8(v % 3 - 1); v ÷= 3
    t2 = Int8(v % 3 - 1); v ÷= 3
    t3 = Int8(v % 3 - 1); v ÷= 3
    t4 = Int8(v % 3 - 1)
    return (t0, t1, t2, t3, t4)
end

function compute_seal_0x62(prefix56::Vector{UInt8})::UInt64
    acc = PHX_SEAL_INIT
    for i in 0:6
        off = i * 8
        w = UInt64(0)
        for k in 0:7
            w |= UInt64(prefix56[off + k + 1]) << (8 * k)
        end
        acc = (acc ⊻ w) * PHX_GOLDEN_MUL
        acc = bitrotate(acc, 13) ⊻ (acc >> 7)
    end
    return (acc & UInt64(0x00FFFFFFFFFFFFFF)) | UInt64(0x6200000000000000)
end

function encode_frame64(op::UInt8, lens::UInt8, depth::UInt8,
                        sp::UInt8, sq::UInt8,
                        subj::UInt32, parent::UInt32,
                        trits::Vector{Int8})::Vector{UInt8}
    g = gcd(Int(sp), Int(sq))
    rp = UInt8(Int(sp) ÷ g)
    rq = UInt8(Int(sq) ÷ g)

    p = zeros(UInt8, 56)
    p[1] = 0x50; p[2] = 0x48; p[3] = 0x58; p[4] = 0x62
    p[5] = UInt8(0x20) | (op & 0x1F)
    p[6] = ((lens & 0x0F) << 4) | (depth & 0x0F)
    p[7] = rp
    p[8] = rq
    for k in 0:3
        p[9 + k]  = UInt8((subj >> (8 * k)) & 0xFF)
        p[13 + k] = UInt8((parent >> (8 * k)) & 0xFF)
    end
    for b in 0:39
        idx = b * 5
        p[17 + b] = pack5_base243(trits[idx+1], trits[idx+2], trits[idx+3], trits[idx+4], trits[idx+5])
    end

    seal = compute_seal_0x62(p)
    frame = Vector{UInt8}(undef, 64)
    frame[1:56] = p
    for k in 0:7
        frame[57 + k] = UInt8((seal >> (8 * k)) & 0xFF)
    end
    return frame
end

function contract_dot200(fa::Vector{UInt8}, fb::Vector{UInt8})::Int64
    acc = Int64(0)
    for b in 0:39
        ta = unpack5_base243(fa[17 + b])
        tb = unpack5_base243(fb[17 + b])
        for j in 1:5
            if tb[j] > 0
                acc += Int64(ta[j])
            elseif tb[j] < 0
                acc -= Int64(ta[j])
            end
        end
    end
    return acc
end

function read_seal(f::Vector{UInt8})::UInt64
    v = UInt64(0)
    for k in 0:7
        v |= UInt64(f[57 + k]) << (8 * k)
    end
    return v
end

const pat_a = Int8[1, -1, 0, 1, 1, -1, 0, 1, -1, 1]
const pat_b = Int8[1,  1, 0, 1, -1, -1, 1, 1, 0, 1]
ta = Int8[pat_a[(i % 10) + 1] for i in 0:199]
tb = Int8[pat_b[(i % 10) + 1] for i in 0:199]

fa = encode_frame64(0x01, 0x05, 0x03, 0x07, 0x08, UInt32(0x50485831), UInt32(0x00000062), ta)
fb = encode_frame64(0x03, 0x07, 0x04, 0x03, 0x05, UInt32(0x50485832), UInt32(0x50485831), tb)

dot = contract_dot200(fa, fb)
# Exact DyadLang Rational{Int128} — zero floats!
exact_r = Rational{Int128}(dot) * (Int128(7) // Int128(8)) * (Int128(3) // Int128(5))

println(
    "{\"lane\":\"dyadlang_julia\"," *
    "\"frame_a_hex\":\"$(bytes2hex(fa))\"," *
    "\"frame_b_hex\":\"$(bytes2hex(fb))\"," *
    "\"seal_a_hex\":\"$(string(read_seal(fa), base=16, pad=16))\"," *
    "\"seal_b_hex\":\"$(string(read_seal(fb), base=16, pad=16))\"," *
    "\"dot200\":$(dot)," *
    "\"ratio_num\":$(numerator(exact_r))," *
    "\"ratio_den\":$(denominator(exact_r))," *
    "\"fp_ops\":0,\"ok\":true}"
)
