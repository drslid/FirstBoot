//! Keeps the resident memory small after a sign-in.
//!
//! The argon2id check of the panel's password needs about 19 MiB for a moment. With glibc's default
//! (dynamic) thresholds the allocator would then keep that memory for good, so the process would sit
//! at about 25 MB forever after the first sign-in. Pinning the mmap and trim thresholds makes big
//! blocks go straight back to the system when they are freed.

/// Pin glibc's malloc thresholds. A no-op on other platforms.
pub fn tune_malloc() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn mallopt(param: i32, value: i32) -> i32;
        }
        const M_TRIM_THRESHOLD: i32 = -1;
        const M_MMAP_THRESHOLD: i32 = -3;
        // SAFETY: `mallopt` only sets allocator tunables and is thread-safe in glibc.
        unsafe {
            mallopt(M_MMAP_THRESHOLD, 256 * 1024);
            mallopt(M_TRIM_THRESHOLD, 256 * 1024);
        }
    }
}
