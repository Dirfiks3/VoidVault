/*
 * VoidVault x86-64 assembly guard library.
 *
 * Platform: Linux x86-64, System V AMD64 ABI.
 * Syntax:   GAS Intel syntax (assembled from a preprocessed .S file).
 *
 * Only caller-saved registers are used (rax, rcx, rdx, rsi, rdi, r8-r11,
 * xmm0), so every function is a leaf routine with no stack frame and no
 * callee-saved register spills.
 *
 * The routines intentionally avoid calling into libc: the secure wipe and
 * copy paths remain deterministic even if the C runtime is replaced or
 * interposed. Each routine ends with explicit CPU fences so the compiler
 * cannot elide the work and the store buffer is drained before return.
 */

    .intel_syntax noprefix
    .text

/* ------------------------------------------------------------------------- */
/* void vault_asm_fence(void)                                                */
/*                                                                           */
/* Serialises loads/stores from the CPU's point of view. mfence orders both  */
/* loads and stores, lfence orders loads, sfence orders stores; executing    */
/* all three gives an unambiguous fence sequence on every x86-64 model.      */
/* ------------------------------------------------------------------------- */
    .p2align 4
    .globl vault_asm_fence
    .type vault_asm_fence, @function
vault_asm_fence:
    .cfi_startproc
    mfence
    lfence
    sfence
    ret
    .cfi_endproc
    .size vault_asm_fence, .-vault_asm_fence

/* ------------------------------------------------------------------------- */
/* void vault_asm_wipe(void *ptr, size_t len)                                */
/*                                                                           */
/* rdi = destination pointer                                                  */
/* rsi = byte count                                                           */
/*                                                                           */
/* Writes zeroes through 16-byte SSE2 stores for the bulk of the buffer and  */
/* then handles the 8-byte and single-byte tails. The exact byte count is    */
/* always wiped; no guard bytes outside the range are touched. A zeroed      */
/* xmm0 is kept live for the loop and re-cleared before the final fences.    */
/* ------------------------------------------------------------------------- */
    .p2align 4
    .globl vault_asm_wipe
    .type vault_asm_wipe, @function
vault_asm_wipe:
    .cfi_startproc
    test rdi, rdi
    jz .Lwipe_return
    test rsi, rsi
    jz .Lwipe_return

    pxor xmm0, xmm0

    mov rcx, rsi
    shr rcx, 4
    jz .Lwipe_tail_setup

.Lwipe_16_loop:
    movdqu xmmword ptr [rdi], xmm0
    add rdi, 16
    dec rcx
    jnz .Lwipe_16_loop

.Lwipe_tail_setup:
    mov rcx, rsi
    and rcx, 15
    jz .Lwipe_barrier

.Lwipe_8_check:
    cmp rcx, 8
    jb .Lwipe_1_check
    mov qword ptr [rdi], 0
    add rdi, 8
    sub rcx, 8

.Lwipe_1_check:
    test rcx, rcx
    jz .Lwipe_barrier

.Lwipe_1_loop:
    mov byte ptr [rdi], 0
    inc rdi
    dec rcx
    jnz .Lwipe_1_loop

.Lwipe_barrier:
    pxor xmm0, xmm0
    mfence
    lfence
    sfence

    /* Best-effort register scrub: do not leave the wiped pointer or size
     * in caller-saved registers for the next call site to observe. */
    xor eax, eax
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor edi, edi
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d

.Lwipe_return:
    ret
    .cfi_endproc
    .size vault_asm_wipe, .-vault_asm_wipe

/* ------------------------------------------------------------------------- */
/* void vault_asm_flush_lines(const void *ptr, size_t len)                   */
/*                                                                           */
/* rdi = start pointer                                                        */
/* rsi = byte count                                                           */
/*                                                                           */
/* Flushes each 64-byte cache line intersecting the range. Rounding the      */
/* start address down to a line boundary is safe because cache lines never   */
/* straddle a mapped page. rdx holds the exclusive end address while rdi is  */
/* walked forward one line at a time.                                        */
/* ------------------------------------------------------------------------- */
    .p2align 4
    .globl vault_asm_flush_lines
    .type vault_asm_flush_lines, @function
vault_asm_flush_lines:
    .cfi_startproc
    test rdi, rdi
    jz .Lflush_return
    test rsi, rsi
    jz .Lflush_return

    lea rdx, [rdi + rsi]
    jc .Lflush_return

    and rdi, -64

.Lflush_loop:
    clflush byte ptr [rdi]
    add rdi, 64
    cmp rdi, rdx
    jb .Lflush_loop

    mfence
    xor eax, eax

.Lflush_return:
    ret
    .cfi_endproc
    .size vault_asm_flush_lines, .-vault_asm_flush_lines

/* ------------------------------------------------------------------------- */
/* int vault_asm_ct_compare(const void *a, const void *b, size_t len)        */
/*                                                                           */
/* rdi = first range                                                          */
/* rsi = second range                                                         */
/* rdx = byte count                                                           */
/*                                                                           */
/* Returns 0 when equal, 1 when different or invalid. Bytes are folded into  */
/* an accumulator with XOR/OR in 8-byte chunks and then by single bytes.     */
/* There is no data-dependent branch while the ranges are being compared;    */
/* the accumulator is inspected only once at the end.                        */
/* ------------------------------------------------------------------------- */
    .p2align 4
    .globl vault_asm_ct_compare
    .type vault_asm_ct_compare, @function
vault_asm_ct_compare:
    .cfi_startproc
    xor eax, eax
    test rdx, rdx
    jz .Lct_equal
    test rdi, rdi
    jz .Lct_invalid
    test rsi, rsi
    jz .Lct_invalid

    mov rcx, rdx
    shr rcx, 3
    jz .Lct_tail_setup

.Lct_qword_loop:
    mov r8, qword ptr [rdi]
    xor r8, qword ptr [rsi]
    or rax, r8
    add rdi, 8
    add rsi, 8
    dec rcx
    jnz .Lct_qword_loop

.Lct_tail_setup:
    mov rcx, rdx
    and rcx, 7
    jz .Lct_finish

.Lct_byte_loop:
    movzx r8d, byte ptr [rdi]
    movzx r9d, byte ptr [rsi]
    xor r8d, r9d
    or rax, r8
    inc rdi
    inc rsi
    dec rcx
    jnz .Lct_byte_loop

.Lct_finish:
    test rax, rax
    setne al
    movzx eax, al
    ret

.Lct_equal:
    xor eax, eax
    ret

.Lct_invalid:
    mov eax, 1
    ret
    .cfi_endproc
    .size vault_asm_ct_compare, .-vault_asm_ct_compare

/* ------------------------------------------------------------------------- */
/* int vault_asm_secure_copy(void *dst, const void *src, size_t len)         */
/*                                                                           */
/* rdi = destination                                                          */
/* rsi = source                                                               */
/* rdx = byte count                                                           */
/*                                                                           */
/* Uses the hardware REP MOVSB engine with the direction flag explicitly      */
/* cleared, then fences the completion. Ranges must be non-overlapping; this */
/* routine is a secure memcpy, not a memmove. Returns 0 on success and -1 on  */
/* invalid arguments.                                                        */
/* ------------------------------------------------------------------------- */
    .p2align 4
    .globl vault_asm_secure_copy
    .type vault_asm_secure_copy, @function
vault_asm_secure_copy:
    .cfi_startproc
    test rdx, rdx
    jz .Lcopy_ok
    test rdi, rdi
    jz .Lcopy_invalid
    test rsi, rsi
    jz .Lcopy_invalid

    cld
    mov rcx, rdx
    rep movsb

    mfence
    lfence
    sfence
    xor eax, eax
    ret

.Lcopy_ok:
    xor eax, eax
    ret

.Lcopy_invalid:
    mov eax, -1
    ret
    .cfi_endproc
    .size vault_asm_secure_copy, .-vault_asm_secure_copy

/* Mark the stack non-executable; required by modern Linux linkers. */
    .section .note.GNU-stack,"",@progbits
