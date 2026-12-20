// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

#![allow(unsafe_code)]

#[cfg(signet_registration_linked)]
use ix_trace_rs::implements;
#[cfg(all(test, signet_registration_linked))]
use ix_trace_rs::trace;

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
#[cfg(signet_registration_linked)]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
#[cfg(signet_registration_linked)]
use std::os::unix::net::UnixStream;
#[cfg(signet_registration_linked)]
use std::os::unix::process::CommandExt;
#[cfg(signet_registration_linked)]
use std::process::{Child, Command, Stdio};
#[cfg(signet_registration_linked)]
use std::sync::atomic::AtomicBool;
#[cfg(signet_registration_linked)]
use std::time::{Duration, Instant};

use super::ScopeBinding;

#[cfg(signet_registration_linked)]
pub(super) const ENTRY: &str = "__signet_registration_worker_v1";
#[cfg(signet_registration_linked)]
const BROKER_FD: RawFd = 3;
#[cfg(signet_registration_linked)]
const SCOPE_FD: RawFd = 4;

pub(super) fn stop_proof(scope: &File, bindings: &[ScopeBinding]) -> bool {
    if !lock(scope) {
        return false;
    }
    let stopped = bindings.iter().all(|binding| {
        group_empty(binding.process_group)
            || binding
                .birth
                .zip(process_birth(binding.process_group))
                .is_some_and(|(original, current)| original != current)
    });
    // SAFETY: scope is a borrowed live descriptor with the lock held above.
    let unlocked = unsafe { libc::flock(scope.as_raw_fd(), libc::LOCK_UN) } == 0;
    stopped && unlocked
}

pub(super) fn lock(file: &File) -> bool {
    // SAFETY: file is borrowed for the duration of the lock operation.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

pub(super) fn group_empty(group: u32) -> bool {
    let Ok(group) = libc::pid_t::try_from(group) else {
        return false;
    };
    if group <= 1 {
        return false;
    }
    // SAFETY: signal zero queries a specific process group without modifying it.
    let result = unsafe { libc::kill(-group, 0) };
    result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(target_os = "linux")]
pub(super) fn process_birth(pid: u32) -> Option<[u64; 2]> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Field 2 is parenthesized and can itself contain spaces and parentheses.
    let (_, fields) = stat.rsplit_once(')')?;
    let started = fields
        .split_ascii_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()?;
    (started != 0).then_some([started, 0])
}

#[cfg(target_os = "macos")]
pub(super) fn process_birth(pid: u32) -> Option<[u64; 2]> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: the buffer and size exactly match the BSDINFO flavor.
    if unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    } != size
    {
        return None;
    }
    // SAFETY: a full BSDINFO result initialized the output.
    let info = unsafe { info.assume_init() };
    (info.pbi_start_tvsec != 0).then_some([info.pbi_start_tvsec, info.pbi_start_tvusec])
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn process_birth(_pid: u32) -> Option<[u64; 2]> {
    None
}

#[cfg(signet_registration_linked)]
pub(super) struct ChildGroup {
    child: Option<Child>,
}

#[cfg(signet_registration_linked)]
impl ChildGroup {
    pub(super) fn spawn(
        command: &mut Command,
        socket: UnixStream,
        scope: &File,
    ) -> io::Result<Self> {
        let socket = move_descriptor(socket.as_raw_fd())?;
        let scope = move_descriptor(scope.as_raw_fd())?;
        command
            .arg(ENTRY)
            .env_clear()
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: the closure uses only async-signal-safe system calls with
        // owned descriptors captured before fork. It neither allocates nor locks.
        unsafe {
            command.pre_exec(move || {
                let core_limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setsid() < 0
                    || libc::dup2(socket.as_raw_fd(), BROKER_FD) < 0
                    || libc::dup2(scope.as_raw_fd(), SCOPE_FD) < 0
                    || libc::setrlimit(libc::RLIMIT_CORE, &core_limit) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(Self {
            child: Some(command.spawn()?),
        })
    }

    pub(super) fn id(&self) -> u32 {
        self.child.as_ref().expect("active child").id()
    }

    pub(super) fn reap(mut self, cancelled: &AtomicBool, deadline: Instant) -> crate::Result<()> {
        loop {
            super::protocol::check_attempt(deadline, cancelled)?;
            let child = self.child.as_mut().expect("active child");
            if let Some(status) = child.try_wait().map_err(|_| super::failed())? {
                let id = child.id();
                self.child.take();
                return if status.success() && group_empty(id) {
                    Ok(())
                } else {
                    Err(super::failed())
                };
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(signet_registration_linked)]
impl Drop for ChildGroup {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Ok(group) = libc::pid_t::try_from(child.id()) {
            // SAFETY: the child is ours and has not been reaped. Its group was
            // created with setsid before spawn returned, so its ID cannot recycle.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        // A kernel-stalled process remains a blocked scope. Arrange reaping
        // independently of the expired broker operation.
        if !matches!(child.try_wait(), Ok(Some(_))) {
            let _ = std::thread::Builder::new()
                .name("signet-registration-reap".into())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}

#[cfg(signet_registration_linked)]
fn move_descriptor(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC returns a fresh, owned descriptor above the
    // entire reserved child descriptor range.
    let moved = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, SCOPE_FD + 1) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: moved is a new valid descriptor owned by this call.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

#[cfg(signet_registration_linked)]
pub(super) fn inherited() -> io::Result<(UnixStream, File)> {
    // SAFETY: querying the current PID and session uses process-local IDs.
    if unsafe { libc::getpid() != libc::getsid(0) } {
        return Err(io::Error::other(
            "registration worker lacks a private process group",
        ));
    }
    for fd in [BROKER_FD, SCOPE_FD] {
        // SAFETY: fcntl validates these process-local descriptors and excludes
        // them from the authenticated provider helper's exec.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if !close_unrelated() || !protect_process() {
        return Err(io::Error::other(
            "registration process restrictions unavailable",
        ));
    }
    // SAFETY: the private entry consumes these as its sole owned copies.
    let stream = unsafe { UnixStream::from_raw_fd(BROKER_FD) };
    // SAFETY: pre-exec passes an already locked file descriptor.
    let scope = unsafe { File::from_raw_fd(SCOPE_FD) };
    if !scope.metadata()?.is_file() || !lock(&scope) {
        return Err(io::Error::other("registration scope unavailable"));
    }
    Ok((stream, scope))
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
fn close_unrelated() -> bool {
    // SAFETY: this worker has one thread at entry and retains only its
    // explicitly reserved descriptors and redirected standard streams.
    unsafe { libc::syscall(libc::SYS_close_range, SCOPE_FD + 1, u32::MAX, 0) == 0 }
}

#[cfg(all(signet_registration_linked, not(target_os = "linux")))]
fn close_unrelated() -> bool {
    let Ok(entries) = std::fs::read_dir("/dev/fd") else {
        return false;
    };
    let descriptors: Vec<RawFd> = entries
        .filter_map(|item| item.ok()?.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > SCOPE_FD)
        .collect();
    // SAFETY: no other worker thread can own a descriptor before entry
    // completes. A descriptor used by read_dir has already been closed.
    for fd in descriptors {
        unsafe { libc::close(fd) };
    }
    true
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
pub(super) fn protect_process() -> bool {
    // SAFETY: only changes process-local core and ptrace policy. The exec'd
    // provider helper also inherits the zero hard core limit.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0 }
}

#[cfg(all(signet_registration_linked, target_os = "macos"))]
#[implements("NFR-001-AC-6")]
pub(super) fn protect_process() -> bool {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: only changes process-local resource policy and the pointer
    // refers to an initialized limit valid for this call.
    let status = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    core_limit_installed(status, |observed| {
        // SAFETY: observed is a writable, suitably aligned limit struct.
        unsafe { libc::getrlimit(libc::RLIMIT_CORE, observed) }
    })
}

#[cfg(all(signet_registration_linked, target_os = "macos"))]
fn core_limit_installed(
    installed: libc::c_int,
    observe: impl FnOnce(&mut libc::rlimit) -> libc::c_int,
) -> bool {
    if installed != 0 {
        return false;
    }
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    observe(&mut limits) == 0 && limits.rlim_cur == 0 && limits.rlim_max == 0
}

#[cfg(all(test, signet_registration_linked, target_os = "macos"))]
#[test]
#[trace("NFR-001-AC-6")]
fn macos_dump_protection_requires_success_and_both_zero_limits() {
    assert!(core_limit_installed(0, |_| 0));
    assert!(!core_limit_installed(-1, |_| panic!(
        "a failed install cannot qualify"
    )));
    assert!(!core_limit_installed(0, |_| -1));
    assert!(!core_limit_installed(0, |limits| {
        limits.rlim_cur = 1;
        0
    }));
    assert!(!core_limit_installed(0, |limits| {
        limits.rlim_max = 1;
        0
    }));
}

#[cfg(signet_registration_linked)]
pub(super) fn watchdog(socket: UnixStream, deadline: Instant) -> io::Result<()> {
    std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || {
            // Do not read any byte. A shutdown notification or the absolute
            // deadline kills even an actively blocked provider and its helper.
            #[cfg(target_os = "linux")]
            let events = libc::POLLRDHUP;
            #[cfg(not(target_os = "linux"))]
            let events = 0;
            let mut poll = libc::pollfd {
                fd: socket.as_raw_fd(),
                events,
                revents: 0,
            };
            while Instant::now() < deadline {
                // SAFETY: poll borrows exactly this initialized local entry.
                let rc = unsafe { libc::poll(&mut poll, 1, 20) };
                if rc > 0
                    || (rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
                {
                    break;
                }
            }
            // SAFETY: the isolated worker is its own session and group leader.
            // All helper children stay in the group and the broker stays out.
            unsafe { libc::kill(0, libc::SIGKILL) };
        })
        .map(|_| ())
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
#[implements("NFR-001-AC-4", "NFR-001-AC-6")]
pub(super) fn package_is_bound(root: &std::path::Path, artifacts: [&std::path::Path; 3]) -> bool {
    use std::os::unix::fs::MetadataExt;

    let installed = match std::fs::metadata(artifacts[0]) {
        Ok(installed) => installed,
        Err(_) => return false,
    };
    let running = match std::fs::metadata("/proc/self/exe") {
        Ok(running) => running,
        Err(_) => return false,
    };
    if installed.dev() != running.dev() || installed.ino() != running.ino() {
        return false;
    }
    let image = |path: &std::path::Path| {
        std::fs::metadata(path).is_ok_and(|meta| meta.dev() == installed.dev() && meta.uid() == 0)
            && read_only(path)
    };
    matches!(
        option_env!("SIGNET_REGISTRATION_PACKAGE_POLICY"),
        Some("linux-readonly-v1" | "linux-fixture-readonly-v1")
    ) && root.is_absolute()
        && root.ancestors().all(image)
        && artifacts.into_iter().all(|path| {
            path.ancestors().all(image)
                && std::fs::canonicalize(path).is_ok_and(|canonical| canonical == path)
        })
        && no_swap()
        && std::env::vars_os().all(|(key, _)| {
            let key = key.to_string_lossy();
            !key.starts_with("LD_") && key != "GLIBC_TUNABLES"
        })
        && std::fs::read_to_string("/proc/self/maps").is_ok_and(|maps| {
            maps.lines()
                .filter_map(|line| line.split_once('/'))
                .all(|(_, file)| {
                    let name = std::path::Path::new(file);
                    let absolute = std::path::Path::new("/").join(name);
                    (absolute == artifacts[0] || absolute.starts_with("/usr/lib"))
                        && image(&absolute)
                })
        })
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
fn read_only(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is a live C string and stats is writable for one statvfs.
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: successfully initialized by statvfs above.
    let stats = unsafe { stats.assume_init() };
    stats.f_flag & libc::ST_RDONLY != 0
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
fn no_swap() -> bool {
    linux_paging_protected(
        std::fs::read_to_string("/proc/swaps").ok().as_deref(),
        std::fs::read_to_string("/proc/self/cgroup").ok().as_deref(),
        std::fs::read_to_string("/sys/fs/cgroup/memory.swap.max")
            .ok()
            .as_deref(),
    )
}

#[cfg(all(signet_registration_linked, target_os = "linux"))]
fn linux_paging_protected(swaps: Option<&str>, cgroup: Option<&str>, limit: Option<&str>) -> bool {
    swaps.is_some_and(|table| {
        let mut lines = table.lines();
        lines.next().is_some_and(|header| {
            header
                .split_ascii_whitespace()
                .eq(["Filename", "Type", "Size", "Used", "Priority"])
        }) && lines.next().is_none()
    }) || (cgroup.map(str::trim) == Some("0::/") && limit.map(str::trim) == Some("0"))
}

#[cfg(all(test, signet_registration_linked, target_os = "linux"))]
#[trace("NFR-001-AC-6")]
#[test]
fn linux_paging_requires_proof_from_kernel_or_active_cgroup() {
    let header = "Filename\tType\tSize\tUsed\tPriority\n";
    let active = format!("{header}/dev/device\tpartition\t10\t1\t1\n");
    assert!(linux_paging_protected(Some(header), None, None));
    assert!(linux_paging_protected(
        Some(&active),
        Some("0::/\n"),
        Some("0\n")
    ));
    assert!(!linux_paging_protected(
        Some(&active),
        Some("0::/\n"),
        Some("max")
    ));
    assert!(!linux_paging_protected(
        Some(&active),
        Some("0::/other\n"),
        Some("0")
    ));
    assert!(!linux_paging_protected(Some("malformed\n"), None, None));
    assert!(!linux_paging_protected(None, None, None));
}

#[cfg(all(signet_registration_linked, target_os = "macos"))]
mod macos;

#[cfg(all(signet_registration_linked, target_os = "macos"))]
pub(super) use macos::{gated_image_matches, package_is_bound};

#[cfg(all(
    signet_registration_linked,
    not(any(target_os = "linux", target_os = "macos"))
))]
pub(super) fn package_is_bound(_root: &std::path::Path, _artifacts: [&std::path::Path; 3]) -> bool {
    // A compiled worker isn't an admitted installation. Host-specific
    // package/loader identity and loss-of-supervisor proof are required.
    false
}
