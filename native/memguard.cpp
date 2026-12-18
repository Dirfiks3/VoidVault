#include "memguard.h"

#include <atomic>
#include <cstddef>
#include <cstdint>

#if defined(VOIDVAULT_ASM_X86_64)
extern "C" {
void vault_asm_wipe(void *ptr, size_t len);
void vault_asm_flush_lines(const void *ptr, size_t len);
}
#endif

/*
 * Wipe without relying on the C library implementation.
 *
 * On Linux x86-64 the hot path is the hand-written assembly routine in
 * native/asmguard_x86_64.S: 16-byte SSE2 stores, exact-byte tail handling,
 * full CPU fences and an explicit cache-line flush. On other targets the
 * portable volatile store loop below provides the same guarantee.
 */
extern "C" void vault_wipe_memory(void *ptr, size_t len)
{
    if (ptr == nullptr || len == 0) {
        return;
    }

#if defined(VOIDVAULT_ASM_X86_64)
    vault_asm_wipe(ptr, len);
    vault_asm_flush_lines(ptr, len);
#else
    volatile unsigned char *cursor = static_cast<volatile unsigned char *>(ptr);
    std::atomic_signal_fence(std::memory_order_seq_cst);
    while (len-- > 0) {
        *cursor++ = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}
