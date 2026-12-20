// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use std::collections::BTreeSet;
use std::ffi::{c_int, CString};
use std::fs;
use std::mem::{self, MaybeUninit};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use ix_trace_rs::implements;
#[cfg(test)]
use ix_trace_rs::trace;

use super::super::memory::LockedBytes;

const CS_OPS_STATUS: libc::c_uint = 0;
const CS_OPS_CDHASH: libc::c_uint = 5;
const CS_VALID: u32 = 0x0001;
const CS_RUNTIME: u32 = 0x1_0000;

unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        action: libc::c_uint,
        address: *mut libc::c_void,
        size: usize,
    ) -> c_int;
}

#[implements("NFR-001-AC-4", "NFR-001-AC-6")]
pub(in crate::registration) fn package_is_bound(root: &Path, artifacts: [&Path; 3]) -> bool {
    if option_env!("SIGNET_REGISTRATION_PACKAGE_POLICY") != Some("macos-readonly-v1")
        || !root.starts_with("/Volumes")
        || !root.components().all(ordinary_component)
        || !protected_swap()
        || LockedBytes::new(32_768).is_none()
        || std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("DYLD_"))
    {
        return false;
    }
    let Some(certificate) = option_env!("SIGNET_REGISTRATION_SIGNER_CERT")
        .filter(|pin| pin.len() == 40 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
    else {
        return false;
    };
    let Ok(running) = std::env::current_exe().and_then(fs::canonicalize) else {
        return false;
    };
    let Ok(root_device) = fs::metadata(root).map(|meta| meta.dev()) else {
        return false;
    };
    if running != artifacts[0]
        || !mounted_read_only(root, root_device)
        || !gated_image_matches(std::process::id(), artifacts[0])
    {
        return false;
    }

    let mut todo: Vec<PathBuf> = artifacts.iter().map(|path| path.to_path_buf()).collect();
    let mut visited = BTreeSet::new();
    while let Some(path) = todo.pop() {
        if visited.contains(&path) {
            continue;
        }
        if visited.len() >= 32
            || !path.starts_with(root)
            || !mounted_read_only(&path, root_device)
            || !signed_by(&path, certificate)
        {
            return false;
        }
        let Some(deps) = dependencies(&path) else {
            return false;
        };
        for dependency in deps {
            if !dependency.starts_with("/usr/lib") && !dependency.starts_with("/System/Library") {
                todo.push(dependency);
            }
        }
        visited.insert(path);
    }
    true
}

pub(in crate::registration) fn gated_image_matches(pid: u32, expected: &Path) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    let Some(expected) = signed_cdhash(expected) else {
        return false;
    };
    let mut actual = [0_u8; 20];
    let mut flags = 0_u32;
    // SAFETY: the XNU operations write to fixed, correctly sized local outputs
    // and only query the running code-sign identity of the specified PID.
    let (hash_result, flag_result) = unsafe {
        (
            csops(pid, CS_OPS_CDHASH, actual.as_mut_ptr().cast(), actual.len()),
            csops(
                pid,
                CS_OPS_STATUS,
                std::ptr::from_mut(&mut flags).cast(),
                mem::size_of::<u32>(),
            ),
        )
    };
    hash_result == 0
        && flag_result == 0
        && actual == expected
        && flags & (CS_VALID | CS_RUNTIME) == (CS_VALID | CS_RUNTIME)
}

fn signed_cdhash(path: &Path) -> Option<[u8; 20]> {
    let display = Command::new("/usr/bin/codesign")
        .env_clear()
        .args(["--display", "--verbose=4"])
        .arg(path)
        .output()
        .ok()?;
    if !display.status.success() || display.stderr.len() > 16_384 {
        return None;
    }
    let output = std::str::from_utf8(&display.stderr).ok()?;
    let hash = output
        .lines()
        .find_map(|line| line.strip_prefix("CDHash="))?;
    if hash.len() != 40 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 20];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hash.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

fn ordinary_component(part: Component<'_>) -> bool {
    matches!(part, Component::RootDir | Component::Normal(_))
}

fn mounted_read_only(path: &Path, device: u64) -> bool {
    if !fs::canonicalize(path).is_ok_and(|canonical| canonical == path)
        || !fs::metadata(path).is_ok_and(|meta| meta.dev() == device)
    {
        return false;
    }
    let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut volume = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and the output accommodates one statfs.
    if unsafe { libc::statfs(name.as_ptr(), volume.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: successful statfs initialized the structure.
    let volume = unsafe { volume.assume_init() };
    volume.f_flags & (libc::MNT_RDONLY as u32) != 0
}

fn signed_by(path: &Path, certificate: &str) -> bool {
    use std::process::Stdio;

    Command::new("/usr/bin/codesign")
        .env_clear()
        .arg("--verify")
        .arg("--strict")
        .arg(format!("-R=certificate leaf = H\"{certificate}\""))
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn dependencies(path: &Path) -> Option<Vec<PathBuf>> {
    let output = Command::new("/usr/bin/otool")
        .env_clear()
        .arg("-L")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 16_384 {
        return None;
    }
    let list = std::str::from_utf8(&output.stdout).ok()?;
    list.lines()
        .skip(1)
        .map(|line| {
            let (name, _) = line.trim().split_once(" (compatibility version ")?;
            let dep = PathBuf::from(name);
            (dep.is_absolute() && dep.components().all(ordinary_component)).then_some(dep)
        })
        .collect()
}

fn protected_swap() -> bool {
    let mut value: c_int = -1;
    let mut size = mem::size_of_val(&value);
    // SAFETY: the input is a constant sysctl name. The initialized output and
    // length pointers have the exact size of XNU's integer sysctl value.
    let rc = unsafe {
        libc::sysctlbyname(
            c"vm.swap_enabled".as_ptr(),
            std::ptr::from_mut(&mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size != mem::size_of_val(&value) {
        return false;
    }
    macos_paging_protected(value, encrypted_swap)
}

fn macos_paging_protected(status: c_int, encrypted: impl FnOnce() -> Option<bool>) -> bool {
    match status {
        0 => true,
        1 => encrypted() == Some(true),
        _ => false,
    }
}

fn encrypted_swap() -> Option<bool> {
    let mut usage = MaybeUninit::<libc::xsw_usage>::uninit();
    let mut size = mem::size_of::<libc::xsw_usage>();
    // SAFETY: the output and length are valid for this kernel struct query.
    let rc = unsafe {
        libc::sysctlbyname(
            c"vm.swapusage".as_ptr(),
            usage.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size != mem::size_of::<libc::xsw_usage>() {
        return None;
    }
    // SAFETY: a successful call returned the whole host swap usage record.
    let usage = unsafe { usage.assume_init() };
    Some(usage.xsu_encrypted == 1)
}

#[cfg(test)]
#[trace("NFR-001-AC-6")]
#[test]
fn macos_paging_requires_known_disabled_or_encrypted_swap() {
    assert!(macos_paging_protected(0, || None));
    assert!(macos_paging_protected(1, || Some(true)));
    assert!(!macos_paging_protected(1, || Some(false)));
    assert!(!macos_paging_protected(1, || None));
    assert!(!macos_paging_protected(-1, || Some(true)));
}
