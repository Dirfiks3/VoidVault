#ifndef VOIDVAULT_ASM_GUARD_H
#define VOIDVAULT_ASM_GUARD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * x86-64 (System V ABI, Linux) assembly guard routines.
 *
 * These are hand-written leaf functions that touch only caller-saved
 * registers, so no prologue/epilogue register save is required. All return
 * values are in eax/rax as required by the ABI.
 */

/* Serialise memory operations in both compiler-visible and CPU order. */
void vault_asm_fence(void);

/* Zero a byte range with 16-byte SSE2 stores, followed by a full fence. */
void vault_asm_wipe(void *ptr, size_t len);

/* Flush every cache line touched by [ptr, ptr + len) and fence afterwards. */
void vault_asm_flush_lines(const void *ptr, size_t len);

/*
 * Constant-time equality check. Returns 0 when the ranges are equal, 1 when
 * they differ (or when a non-empty range has a NULL pointer). No early exit
 * is taken while comparing bytes; the accumulator is only tested at the end.
 */
int vault_asm_ct_compare(const void *a, const void *b, size_t len);

/*
 * Copy len bytes from src to dst with forward REP MOVSB and finish with a
 * fence. Ranges must not overlap. Returns 0 on success, -1 on invalid input.
 */
int vault_asm_secure_copy(void *dst, const void *src, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VOIDVAULT_ASM_GUARD_H */
