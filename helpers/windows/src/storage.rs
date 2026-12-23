// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Only fixed local drives, no reparse points, owner-bound DACLs.
use super::wide;
use ix_trace_rs::implements;
use std::{
    ffi::c_void,
    fs::{self, File},
    io,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: each Local wraps a single owned Win32 LocalAlloc result.
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn success(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[implements("FR-018-AC-4")]
fn user() -> io::Result<String> {
    let mut token = ptr::null_mut();
    let mut buf = [0usize; 128];
    let mut size = 0;
    let mut sid = ptr::null_mut();
    // SAFETY: aligned buffer exceeds TOKEN_USER plus SECURITY_MAX_SID_SIZE.
    // The token and allocated SID string remain alive until copied.
    unsafe {
        success(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let _handle = OwnedHandle::from_raw_handle(token);
        success(GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut size,
        ))?;
        let info = &*buf.as_ptr().cast::<TOKEN_USER>();
        success(ConvertSidToStringSidW(info.User.Sid, &mut sid))?;
        let _sid = Local(sid.cast());
        let mut len = 0;
        while *sid.add(len) != 0 {
            len += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(sid, len)).map_err(|_| denied())
    }
}

#[implements("FR-018-AC-4")]
fn descriptor() -> io::Result<Local> {
    let sid = user()?;
    let sddl = wide(format!("O:{sid}D:P(A;OICI;FA;;;{sid})"))?;
    let mut raw = ptr::null_mut();
    // SAFETY: NUL-terminated SDDL and a valid out pointer. Local owns the result.
    unsafe {
        success(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut raw,
            ptr::null_mut(),
        ))?;
    }
    Ok(Local(raw))
}

#[implements("FR-018-AC-4")]
fn local(path: &Path) -> io::Result<()> {
    let path = std::path::absolute(path)?;
    let root = path.ancestors().last().ok_or_else(denied)?;
    let drive = wide(root)?;
    // SAFETY: drive is NUL terminated. DRIVE_FIXED is 3.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != 3 {
        return Err(denied());
    }
    for component in path.ancestors() {
        if fs::symlink_metadata(component)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
    }
    Ok(())
}

#[implements("FR-018-AC-4")]
pub fn create_dir(path: &Path) -> io::Result<()> {
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().ok_or_else(denied)?;
    if !parent.try_exists()? {
        create_dir(parent)?;
    }
    local(parent)?;
    let name = wide(&absolute)?;
    let sd = descriptor()?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: the path, attributes and security descriptor outlive this call.
    unsafe {
        success(CreateDirectoryW(name.as_ptr(), &attrs))?;
    }
    check(path)
}

#[implements("FR-018-AC-4")]
pub fn create_file(path: &Path) -> io::Result<File> {
    let absolute = std::path::absolute(path)?;
    local(absolute.parent().ok_or_else(denied)?)?;
    let name = wide(&absolute)?;
    let sd = descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: the path and attributes are valid until CreateFileW returns.
    // CREATE_NEW refuses existing names. The checked handle has one owner.
    let file = unsafe {
        let raw = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_handle(raw)
    };
    check(&absolute)?;
    Ok(file)
}

#[implements("FR-018-AC-4")]
pub fn check(path: &Path) -> io::Result<()> {
    local(path)?;
    let name = wide(path)?;
    let reference = descriptor()?;
    let mut expected = ptr::null_mut();
    let mut defaulted = 0;
    let mut sd = ptr::null_mut();
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    // SAFETY: descriptor allocations outlive all interior pointers. Windows
    // validates the ACL, and only standard allow ACEs are read as ACCESS_ALLOWED_ACE.
    unsafe {
        success(GetSecurityDescriptorOwner(
            reference.0,
            &mut expected,
            &mut defaulted,
        ))?;
        let code = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut sd,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _owned = Local(sd);
        if owner.is_null()
            || expected.is_null()
            || EqualSid(expected, owner) == 0
            || acl.is_null()
            || IsValidAcl(acl) == 0
        {
            return Err(denied());
        }
        let mut mine = false;
        for index in 0..(*acl).AceCount {
            let mut entry = ptr::null_mut();
            success(GetAce(acl, index.into(), &mut entry))?;
            let header = &*entry.cast::<ACE_HEADER>();
            if header.AceType != 0 || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(denied());
            }
            let sid = ptr::addr_of_mut!((*entry.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast();
            if EqualSid(expected, sid) != 0 {
                mine = true;
            } else if IsWellKnownSid(sid, WinLocalSystemSid) == 0
                && IsWellKnownSid(sid, WinBuiltinAdministratorsSid) == 0
            {
                return Err(denied());
            }
        }
        if !mine {
            return Err(denied());
        }
    }
    Ok(())
}

/// Lock a directory by the sharing mode of the returned handle, until it closes.
///
/// Every lock asks for read access. A writer does not share it, so it excludes
/// all other locks. A reader shares only it, so it excludes a writer.
///
/// A writer also shares write access. To rename a file into a directory,
/// Windows opens that directory for writing, and without this share the
/// writer's own durable replacement fails with a sharing violation. The share
/// admits no other lock. Who may write here at all is decided by the private
/// ACL that [`check`] enforces, not by this handle.
#[implements("FR-018-AC-4", "FR-018-AC-20")]
pub fn lock_dir(path: &Path, shared: bool) -> io::Result<File> {
    let others = if shared {
        FILE_SHARE_READ
    } else {
        FILE_SHARE_WRITE
    };
    // Delete sharing lets archive and publication rename the locked directory.
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_DELETE | others)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[implements("FR-018-AC-4")]
pub fn rename(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    let src = wide(from)?;
    let dst = wide(to)?;
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: both paths are live, NUL-terminated and the call is synchronous.
    unsafe { success(MoveFileExW(src.as_ptr(), dst.as_ptr(), flags)) }
}
