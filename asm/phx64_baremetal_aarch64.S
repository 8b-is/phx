// ============================================================================
// PHX (`PHX64AA8`) — Bare-Metal AArch64 (ARMv8-A / Apple Silicon) Capsule
// Zero-Alloc · Zero-Float (`FP_OPS = 0`) · Zero `svc`/`hvc`/`smc`/`brk`
// Motto: STATE OF THE ART A JEL-IGE <3
//
// Exports (both bare-metal ELF and macOS Mach-O `_` aliases for live dlopen):
//   1. phx_pack5_base243_aa64(x0 = *const i8) -> w0 (0..242)
//   2. phx_seal_0x62_aa64(x0 = *const u8 prefix56) -> x0 (Gate-0x62 u64 seal)
//   3. phx_trit_dot200_aa64(x0 = *const i8 A, x1 = *const i8 B) -> w0 (Zero-Mul!)
// ============================================================================

.text
.balign 8

// 24-byte deterministic capsule header (only in ELF freestanding flat binary)
#ifndef __APPLE__
.ascii "PHX64AA8"
.word 1
.word 0
.word 0
.word 0
#endif

.globl phx_pack5_base243_aa64
.globl _phx_pack5_base243_aa64
.balign 4
phx_pack5_base243_aa64:
_phx_pack5_base243_aa64:
    ldrsb   w1, [x0, #4]
    add     w1, w1, #1
    add     w1, w1, w1, lsl #1      // 3*d4
    ldrsb   w2, [x0, #3]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1      // 9*d4 + 3*d3
    ldrsb   w2, [x0, #2]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1      // 27*d4 + 9*d3 + 3*d2
    ldrsb   w2, [x0, #1]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1      // 81*d4 + 27*d3 + 9*d2 + 3*d1
    ldrsb   w2, [x0, #0]
    add     w2, w2, #1
    add     w0, w1, w2
    ret

.globl phx_seal_0x62_aa64
.globl _phx_seal_0x62_aa64
.balign 4
phx_seal_0x62_aa64:
_phx_seal_0x62_aa64:
    // acc = 0x6262_6262_6262_6262
    movz    x1, #0x6262
    movk    x1, #0x6262, lsl #16
    movk    x1, #0x6262, lsl #32
    movk    x1, #0x6262, lsl #48
    // golden = 0x9E37_79B9_7F4A_7C15
    movz    x2, #0x7C15
    movk    x2, #0x7F4A, lsl #16
    movk    x2, #0x79B9, lsl #32
    movk    x2, #0x9E37, lsl #48
    mov     w3, #7
1:
    ldr     x4, [x0], #8
    eor     x1, x1, x4
    mul     x1, x1, x2
    ror     x5, x1, #51             // rol(x1, 13) == ror(x1, 64 - 13 = 51)
    lsr     x6, x1, #7
    eor     x1, x5, x6
    subs    w3, w3, #1
    b.ne    1b

    // Pin top byte [63:56] = 0x62 (Gate-0x62 Continuity Seal)
    and     x1, x1, #0x00FFFFFFFFFFFFFF
    movz    x7, #0x6200, lsl #48
    orr     x0, x1, x7
    ret

.globl phx_trit_dot200_aa64
.globl _phx_trit_dot200_aa64
.balign 4
phx_trit_dot200_aa64:
_phx_trit_dot200_aa64:
    mov     w2, #0
    mov     w3, #200
2:
    ldrsb   w4, [x0], #1
    ldrsb   w5, [x1], #1
    cmp     w5, #0
    b.eq    3f
    b.lt    4f
    add     w2, w2, w4
    b       3f
4:
    sub     w2, w2, w4
3:
    subs    w3, w3, #1
    b.ne    2b
    mov     w0, w2
    ret
