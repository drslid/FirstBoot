//! Keeps the resident memory flat. This is the only module with `unsafe`: one call into the C
//! allocator at start-up, before any thread exists.
//!
//! glibc grows its "big allocation" threshold every time a big block is freed, so the 9 MiB of a
//! password hash ends up on the heap, stays there, and repeated sign-ins pile up (measured: six
//! hashes left 55 MB resident). Fixing the threshold makes every big block a private mapping that
//! goes back to the system when it is freed. The same two settings are what `MALLOC_ARENA_MAX=2`
//! and `MALLOC_MMAP_THRESHOLD_` do from a systemd unit; doing it here keeps the binary correct on
//! its own. Other C libraries (musl) already behave this way, so there is nothing to do there.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
pub fn tune_malloc() {
    // SAFETY: `mallopt` only changes allocator settings and is called once, from `main`, before the
    // runtime starts any thread.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn tune_malloc() {}
