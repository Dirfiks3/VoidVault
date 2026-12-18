#define _GNU_SOURCE

#include "memguard.h"

#include <stdint.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

int vault_lock_memory(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return -1;
    }

#if defined(_WIN32)
    if (!VirtualLock(ptr, len)) {
        return -1;
    }
    return 0;
#else
    if (mlock(ptr, len) != 0) {
        return -1;
    }
#if defined(MADV_DONTDUMP)
    /* Best effort: keep secrets out of core dumps. */
    (void)madvise(ptr, len, MADV_DONTDUMP);
#endif
    return 0;
#endif
}

int vault_unlock_memory(void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return -1;
    }

#if defined(_WIN32)
    return VirtualUnlock(ptr, len) ? 0 : -1;
#else
    return munlock(ptr, len) == 0 ? 0 : -1;
#endif
}
