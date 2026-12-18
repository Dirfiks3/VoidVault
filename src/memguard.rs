//! Low-level memory protection through the C/C++/assembly FFI layer in
//! `native/`.
//!
//! Secrets live in a `SecureBuf`, which is page-locked (`mlock`/`VirtualLock`)
//! and wiped with a compiler-barrier store loop (or the hand-written x86-64
//! assembly routine on Linux) when dropped. The backing heap allocation never
//! moves, so locking it once at construction is safe.

use std::ffi::c_void;

extern "C" {
    fn vault_lock_memory(ptr: *mut c_void, len: usize) -> i32;
    fn vault_unlock_memory(ptr: *mut c_void, len: usize) -> i32;
    fn vault_wipe_memory(ptr: *mut c_void, len: usize);
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "android")
))]
extern "C" {
    fn vault_asm_fence();
    fn vault_asm_ct_compare(a: *const c_void, b: *const c_void, len: usize) -> i32;
    fn vault_asm_secure_copy(dst: *mut c_void, src: *const c_void, len: usize) -> i32;
}

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "android")
))]
#[inline(always)]
fn hw_barrier() {
    // Hand-written fence in native/asmguard_x86_64.S (mfence/lfence/sfence).
    unsafe {
        vault_asm_fence();
    }
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(target_os = "linux", target_os = "android"))
))]
#[inline(always)]
fn hw_barrier() {
    // Hardware fence around secret material transitions.
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
fn hw_barrier() {
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Constant-time comparison for equal-length byte ranges.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if a.is_empty() {
        return true;
    }
    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        // SAFETY: both slices are valid for `a.len()` bytes.
        unsafe {
            vault_asm_ct_compare(
                a.as_ptr() as *const c_void,
                b.as_ptr() as *const c_void,
                a.len(),
            ) == 0
        }
    }
    #[cfg(not(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "android")
    )))]
    {
        use subtle::ConstantTimeEq;
        a.ct_eq(b).into()
    }
}

/// Copy `src` into `dst` without overlapping; returns false on invalid sizes.
pub fn secure_copy(dst: &mut [u8], src: &[u8]) -> bool {
    if dst.len() != src.len() {
        return false;
    }
    if src.is_empty() {
        return true;
    }
    #[cfg(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        // SAFETY: both slices are valid and have the same non-zero length.
        unsafe {
            vault_asm_secure_copy(
                dst.as_mut_ptr() as *mut c_void,
                src.as_ptr() as *const c_void,
                src.len(),
            ) == 0
        }
    }
    #[cfg(not(all(
        target_arch = "x86_64",
        any(target_os = "linux", target_os = "android")
    )))]
    {
        dst.copy_from_slice(src);
        true
    }
}

/// A fixed, page-locked byte buffer that is always wiped before release.
pub struct SecureBuf {
    data: Box<[u8]>,
    locked: bool,
}

impl SecureBuf {
    pub fn new(bytes: Vec<u8>) -> Self {
        let data = bytes.into_boxed_slice();
        let locked = if data.is_empty() {
            false
        } else {
            // SAFETY: `data` owns the allocation and its address is stable.
            unsafe { vault_lock_memory(data.as_ptr() as *mut c_void, data.len()) == 0 }
        };
        Self { data, locked }
    }

    pub fn zeroed(len: usize) -> Self {
        Self::new(vec![0u8; len])
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// True when the OS accepted the page lock. The UI reports this as
    /// `MEMGUARD · ARMED`, otherwise `MEMGUARD · DEGRADED`.
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for SecureBuf {
    fn drop(&mut self) {
        if !self.data.is_empty() {
            hw_barrier();
            // SAFETY: valid pointer to a live allocation; wipe before unlock.
            unsafe {
                vault_wipe_memory(self.data.as_mut_ptr() as *mut c_void, self.data.len());
                if self.locked {
                    let _ = vault_unlock_memory(self.data.as_ptr() as *mut c_void, self.data.len());
                }
            }
            hw_barrier();
        }
    }
}

impl std::fmt::Debug for SecureBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureBuf")
            .field("len", &self.data.len())
            .field("locked", &self.locked)
            .finish()
    }
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
mod tests {
    use super::*;

    extern "C" {
        fn vault_asm_wipe(ptr: *mut c_void, len: usize);
        fn vault_asm_flush_lines(ptr: *const c_void, len: usize);
    }

    #[test]
    fn assembly_compare_and_copy_work() {
        let source = b"voidvault-secret-buffer";
        let mut dst = [0u8; 23];
        assert!(secure_copy(&mut dst, source));
        assert_eq!(&dst, source);
        assert!(constant_time_eq(&dst, source));

        dst[22] ^= 0x01;
        assert!(!constant_time_eq(&dst, source));
        assert!(!constant_time_eq(&dst[..22], source));
    }

    #[test]
    fn assembly_wipe_and_flush_clear_all_tail_lengths() {
        for len in 0..=67usize {
            let mut buf = vec![0xa5u8; len];
            unsafe {
                vault_asm_wipe(buf.as_mut_ptr() as *mut c_void, buf.len());
                vault_asm_flush_lines(buf.as_ptr() as *const c_void, buf.len());
            }
            assert!(buf.iter().all(|byte| *byte == 0), "len {len}");
        }
    }
}
