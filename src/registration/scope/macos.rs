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

pub(in crate::registration) fn package_is_bound(root: &Path, artifacts: [&Path; 3]) -> bool {
    if option_env!("SIGNET_REGISTRATION_PACKAGE_POLICY") != Some("macos-readonly-v1")
        || !root.starts_with("/Volumes")
        || !root.components().all(ordinary_component)
        || !swap_disabled()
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
    if running != artifacts[0] || !mounted_read_only(root, root_device) {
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

fn swap_disabled() -> bool {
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
    rc == 0 && size == mem::size_of_val(&value) && value == 0
}
