// ============================================================================
// PHX (`PHX64AA8` v2) — Bare-Metal AArch64 (ARMv8-A / Apple Silicon) Capsule
// Zero-Alloc · Zero-Float (`FP_OPS = 0`) · Zero `svc`/`hvc`/`smc`/`brk`
// Motto: STATE OF THE ART A JEL-IGE <3
//
// Exports (both bare-metal ELF and macOS Mach-O `_` aliases):
//   1. phx_pack5_base243_aa64(x0 = *const i8) -> w0 (0..242)
//   2. phx_seal_0x62_aa64(x0 = *const u8 prefix56) -> x0 (Gate-0x62 u64 seal)
//   3. phx_trit_dot200_aa64(x0 = *const i8 A, x1 = *const i8 B) -> w0 (branchless zero-mul)
//   4. phx_nand_trit_aa64(w0 = i8 L, w1 = i8 R) -> w0 = -min(L, R) (branchless)
//   5. phx_base243_valid64_aa64(x0 = *const u8 line64) -> w0 (1 iff all <= 242)
//   6. phx_frame64_fnv_seal_aa64(x0 = *mut u8 frame64) -> w0 (FNV-1a into [60..64], byte63=0x62)
// ============================================================================

.text
.balign 8

#ifndef __APPLE__
.ascii "PHX64AA8"
.word 2
.word 0
.word 0
.word 0
#endif

.globl phx_pack5_base243_aa64
.globl _phx_pack5_base243_aa64
.balign 4
phx_pack5_base243_aa64:
_phx_pack5_base243_aa64:
    cbz     x0, .Lpack5_null
    ldrsb   w1, [x0, #4]
    add     w1, w1, #1
    add     w1, w1, w1, lsl #1
    ldrsb   w2, [x0, #3]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1
    ldrsb   w2, [x0, #2]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1
    ldrsb   w2, [x0, #1]
    add     w2, w2, #1
    add     w1, w1, w2
    add     w1, w1, w1, lsl #1
    ldrsb   w2, [x0, #0]
    add     w2, w2, #1
    add     w0, w1, w2
    ret
.Lpack5_null:
    mov     w0, #0
    ret

.globl phx_seal_0x62_aa64
.globl _phx_seal_0x62_aa64
.balign 4
phx_seal_0x62_aa64:
_phx_seal_0x62_aa64:
    cbz     x0, .Lseal_null
    movz    x1, #0x6262
    movk    x1, #0x6262, lsl #16
    movk    x1, #0x6262, lsl #32
    movk    x1, #0x6262, lsl #48
    movz    x2, #0x7C15
    movk    x2, #0x7F4A, lsl #16
    movk    x2, #0x79B9, lsl #32
    movk    x2, #0x9E37, lsl #48
    mov     w3, #7
1:
    ldr     x4, [x0], #8
    eor     x1, x1, x4
    mul     x1, x1, x2
    ror     x5, x1, #51
    lsr     x6, x1, #7
    eor     x1, x5, x6
    subs    w3, w3, #1
    b.ne    1b

    and     x1, x1, #0x00FFFFFFFFFFFFFF
    movz    x7, #0x6200, lsl #48
    orr     x0, x1, x7
    ret
.Lseal_null:
    mov     x0, #0
    ret

// Branchless zero-multiply 200-trit inner product
.globl phx_trit_dot200_aa64
.globl _phx_trit_dot200_aa64
.balign 4
phx_trit_dot200_aa64:
_phx_trit_dot200_aa64:
    cbz     x0, .Ldot_null
    cbz     x1, .Ldot_null
    mov     w2, #0
    mov     w3, #200
2:
    ldrsb   w4, [x0], #1
    ldrsb   w5, [x1], #1
    neg     w6, w4
    cmp     w5, #0
    csel    w7, w4, wzr, gt
    csel    w7, w6, w7, lt
    add     w2, w2, w7
    subs    w3, w3, #1
    b.ne    2b
    mov     w0, w2
    ret
.Ldot_null:
    mov     w0, #0
    ret

// Branchless Strong Kleene Nand(L, R) = -min(L, R)
.globl phx_nand_trit_aa64
.globl _phx_nand_trit_aa64
.balign 4
phx_nand_trit_aa64:
_phx_nand_trit_aa64:
    sxtb    w0, w0
    sxtb    w1, w1
    cmp     w0, w1
    csel    w2, w1, w0, gt
    neg     w0, w2
    ret

// Constant-time 64-byte Base-243 domain gate (returns 1 iff every byte <= 242)
.globl phx_base243_valid64_aa64
.globl _phx_base243_valid64_aa64
.balign 4
phx_base243_valid64_aa64:
_phx_base243_valid64_aa64:
    cbz     x0, .Lval_null
    mov     w1, #1
    mov     w2, #64
3:
    ldrb    w3, [x0], #1
    cmp     w3, #242
    csel    w1, wzr, w1, hi
    subs    w2, w2, #1
    b.ne    3b
    mov     w0, w1
    ret
.Lval_null:
    mov     w0, #0
    ret

// FNV-1a-32 over bytes 0..60, written into [60..64] with byte 63 = 0x62
.globl phx_frame64_fnv_seal_aa64
.globl _phx_frame64_fnv_seal_aa64
.balign 4
phx_frame64_fnv_seal_aa64:
_phx_frame64_fnv_seal_aa64:
    cbz     x0, .Lfnv_null
    movz    w1, #0x9DC5
    movk    w1, #0x811C, lsl #16    // 0x811C9DC5
    movz    w2, #0x0193
    movk    w2, #0x0100, lsl #16    // 0x01000193
    mov     w3, #0
4:
    ldrb    w4, [x0, x3]
    eor     w1, w1, w4
    mul     w1, w1, w2
    add     w3, w3, #1
    cmp     w3, #60
    b.lt    4b
    and     w1, w1, #0x00FFFFFF
    movz    w5, #0x6200, lsl #16
    orr     w1, w1, w5
    str     w1, [x0, #60]
    mov     w0, w1
    ret
.Lfnv_null:
    mov     w0, #0
    ret
