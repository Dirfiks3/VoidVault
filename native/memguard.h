#ifndef VOIDVAULT_MEMGUARD_H
#define VOIDVAULT_MEMGUARD_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Lock a region into physical RAM (mlock / VirtualLock) and exclude it from
 * core dumps where the OS supports it. Returns 0 on success, -1 otherwise. */
int vault_lock_memory(void *ptr, size_t len);

/* Release a region previously locked by vault_lock_memory. */
int vault_unlock_memory(void *ptr, size_t len);

/* Irreversibly zero a region. Implemented in C++ with a volatile store loop
 * followed by a compiler/CPU barrier so the wipe cannot be optimized away. */
void vault_wipe_memory(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* VOIDVAULT_MEMGUARD_H */
