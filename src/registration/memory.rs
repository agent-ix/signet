// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Bounded credential and transport storage.
#[cfg(target_os = "macos")]
mod mapped {
    #![allow(unsafe_code)]

    use std::ptr::{self, NonNull};

    use ix_trace_rs::implements;
    use zeroize::Zeroize;

    /// Owned page-isolated bytes. Each mapping has its own lock lifetime.
    pub(crate) struct LockedBytes {
        pointer: NonNull<u8>,
        len: usize,
    }

    // SAFETY: the mapping is owned and mutable only through an exclusive
    // reference. Transferring it does not change its process-local lock.
    unsafe impl Send for LockedBytes {}

    impl LockedBytes {
        #[implements("NFR-001-AC-6")]
        pub(crate) fn new(len: usize) -> Option<Self> {
            let mapped_len = len.max(1);
            // SAFETY: requests a fresh private zero-initialized mapping.
            let mapping = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    mapped_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if mapping == libc::MAP_FAILED {
                return None;
            }
            // SAFETY: mapping names an independently mapped writable region.
            if unsafe { libc::mlock(mapping, mapped_len) } != 0 {
                // SAFETY: releases only the new, still-empty mapping.
                unsafe { libc::munmap(mapping, mapped_len) };
                return None;
            }
            Some(Self {
                pointer: NonNull::new(mapping.cast())?,
                len,
            })
        }

        pub(crate) fn as_slice(&self) -> &[u8] {
            // SAFETY: mapping contains len initialized bytes and remains live.
            unsafe { std::slice::from_raw_parts(self.pointer.as_ptr(), self.len) }
        }

        pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: an exclusive borrow controls the whole owned mapping.
            unsafe { std::slice::from_raw_parts_mut(self.pointer.as_ptr(), self.len) }
        }
    }

    impl Drop for LockedBytes {
        fn drop(&mut self) {
            self.as_mut_slice().zeroize();
            // SAFETY: the mapping remains exclusively owned and releasing it
            // also releases its memory lock after bytes have been cleared.
            unsafe { libc::munmap(self.pointer.as_ptr().cast(), self.len.max(1)) };
        }
    }

    #[cfg(test)]
    mod tests {
        use std::process::Command;

        use ix_trace_rs::trace;

        use super::LockedBytes;
        use crate::registration::Secret;

        #[test]
        #[trace("NFR-001-AC-6")]
        fn kernel_denied_memory_lock_cannot_accept_credentials() {
            const CHILD: &str = "SIGNET_TEST_MEMORY_LOCK_REFUSAL_CHILD";
            if std::env::var_os(CHILD).is_none() {
                // The hard limit cannot be restored by this user. Do not
                // change it in the test harness or affect parallel tests.
                let (_, module) = module_path!().split_once("::").unwrap();
                let output = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        &format!("{module}::kernel_denied_memory_lock_cannot_accept_credentials"),
                        "--test-threads=1",
                    ])
                    .env(CHILD, "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                    "memory-lock refusal probe failed: {}",
                    String::from_utf8_lossy(&output.stdout),
                );
                return;
            }

            assert!(
                LockedBytes::new(1).is_some(),
                "baseline memory locking failed"
            );
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: modifies only this disposable test process and borrows
            // a complete, initialized limit for the duration of the call.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
            assert!(
                LockedBytes::new(1).is_none(),
                "unlocked storage was accepted"
            );
            assert!(Secret::try_new().is_none());
            assert!(!Secret::new().push('x'));
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) use mapped::LockedBytes;

#[cfg(not(target_os = "macos"))]
pub(crate) struct LockedBytes(zeroize::Zeroizing<Vec<u8>>);

#[cfg(not(target_os = "macos"))]
impl LockedBytes {
    pub(crate) fn new(len: usize) -> Option<Self> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        bytes.resize(len, 0);
        Some(Self(zeroize::Zeroizing::new(bytes)))
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl std::ops::Deref for LockedBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}
