// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use ix_trace_rs::implements;
use std::{
    fs::File,
    io,
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::{Child, Command},
    ptr,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{Console::*, Diagnostics::ToolHelp::*, JobObjects::*, Threading::*},
};

#[implements("FR-018-AC-5")]
pub fn local() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};
    // SAFETY: neither call takes a pointer or transfers ownership.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) == 0 && !GetConsoleWindow().is_null() }
}

pub struct TerminalModes(File, u32);
impl TerminalModes {
    #[implements("FR-018-AC-5")]
    pub fn save(console: File) -> Option<Self> {
        let mut mode = 0;
        // SAFETY: console is open and the mode pointer is writable.
        let ok = unsafe { GetConsoleMode(console.as_raw_handle(), &mut mode) };
        (ok != 0).then_some(Self(console, mode))
    }
    pub fn restore(self) {
        drop(self);
    }
}
impl Drop for TerminalModes {
    fn drop(&mut self) {
        // SAFETY: the owned console handle is live and this is its original mode.
        unsafe {
            SetConsoleMode(self.0.as_raw_handle(), self.1);
        }
    }
}

#[implements("FR-018-AC-5")]
fn job() -> io::Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: unnamed, non-inheritable job. The typed limits match the API's size.
    unsafe {
        let raw = CreateJobObjectW(ptr::null(), ptr::null());
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        if SetInformationJobObject(
            raw,
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            size_of_val(&limits) as u32,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(handle)
    }
}

#[implements("FR-018-AC-5")]
fn start(child: &Child, job: &OwnedHandle) -> io::Result<()> {
    // SAFETY: the live, suspended child cannot run or create descendants until
    // assigned. Check the thread owner again after opening its handle.
    unsafe {
        if AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _snapshot = OwnedHandle::from_raw_handle(snapshot);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut ok = Thread32First(snapshot, &mut entry);
        while ok != 0 {
            if entry.th32OwnerProcessID == child.id() {
                let raw = OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                    0,
                    entry.th32ThreadID,
                );
                if raw.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let _thread = OwnedHandle::from_raw_handle(raw);
                if GetProcessIdOfThread(raw) == child.id() && ResumeThread(raw) == 1 {
                    return Ok(());
                }
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            ok = Thread32Next(snapshot, &mut entry);
        }
        Err(io::ErrorKind::NotFound.into())
    }
}

/// The owner keeps the job alive until the process has been reaped.
#[implements("FR-018-AC-5")]
pub fn spawn(command: &mut Command) -> io::Result<(Child, OwnedHandle)> {
    let job = job()?;
    let mut child = command.creation_flags(CREATE_SUSPENDED).spawn()?;
    if let Err(err) = start(&child, &job) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }
    Ok((child, job))
}
