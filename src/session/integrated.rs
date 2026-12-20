// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Descriptor-relative storage for integrated registration.
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

use ix_trace_rs::implements;
use rustix::{
    fs::{self, FileType, Mode, OFlags, RenameFlags, CWD},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{statement::MAX_INPUT, Error, ErrorCode, ErrorLayer, Result};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);
const PRIVATE_DIR: Mode = Mode::from_bits_truncate(0o700);
const PRIVATE_FILE: Mode = Mode::from_bits_truncate(0o600);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileIdentity {
    device: u64,
    inode: u64,
}

fn io(layer: ErrorLayer) -> impl Fn(Errno) -> Error {
    move |error| Error::io_at(layer)(error.into())
}

fn permissions(layer: ErrorLayer) -> Error {
    Error::new(
        ErrorCode::Artifact,
        layer,
        "private storage has changed type, owner or permissions",
    )
}

fn checked(file: &File, directory: bool, layer: ErrorLayer) -> Result<FileIdentity> {
    let found = fs::fstat(file).map_err(io(layer))?;
    let kind = FileType::from_raw_mode(found.st_mode);
    let expected = if directory {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    let mode = if directory { PRIVATE_DIR } else { PRIVATE_FILE };
    if kind != expected
        || found.st_uid != rustix::process::geteuid().as_raw()
        || Mode::from_raw_mode(found.st_mode) != mode
        || (!directory && found.st_nlink != 1)
    {
        return Err(permissions(layer));
    }
    #[cfg(target_os = "macos")]
    let device = u64::from(found.st_dev.cast_unsigned());
    #[cfg(target_os = "linux")]
    let device = found.st_dev;
    Ok(FileIdentity {
        device,
        inode: found.st_ino,
    })
}

pub(crate) struct Dir {
    file: File,
    layer: ErrorLayer,
}

impl Dir {
    fn from_file(file: File, layer: ErrorLayer) -> Result<Self> {
        checked(&file, true, layer)?;
        Ok(Self { file, layer })
    }

    #[implements("FR-004-AC-27", "NFR-001-AC-1")]
    pub(crate) fn open(path: &Path, layer: ErrorLayer) -> Result<Option<Self>> {
        match fs::openat(CWD, path, DIRECTORY, Mode::empty()) {
            Ok(file) => Self::from_file(file.into(), layer).map(Some),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(io(layer)(error)),
        }
    }

    /// Make every missing link in a private destination durable before its
    /// directory identity is recorded in a checkpoint.
    #[implements("FR-004-AC-27", "FR-004-AC-30", "NFR-001-AC-1")]
    pub(crate) fn provision(path: &Path, layer: ErrorLayer) -> Result<Self> {
        if let Some(directory) = Self::open(path, layer)? {
            return Ok(directory);
        }
        let absolute = std::path::absolute(path).map_err(Error::io_at(layer))?;
        let mut parent = absolute.as_path();
        let mut missing = Vec::new();
        let mut file = loop {
            match fs::openat(CWD, parent, DIRECTORY, Mode::empty()) {
                Ok(file) => break File::from(file),
                Err(Errno::NOENT) => {
                    missing.push(parent.file_name().ok_or_else(|| permissions(layer))?);
                    parent = parent.parent().ok_or_else(|| permissions(layer))?;
                }
                Err(error) => return Err(io(layer)(error)),
            }
        };
        for name in missing.into_iter().rev() {
            super::store::point(layer)?;
            match fs::mkdirat(&file, name, PRIVATE_DIR) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(io(layer)(error)),
            }
            file.sync_all().map_err(Error::io_at(layer))?;
            file = fs::openat(&file, name, DIRECTORY, Mode::empty())
                .map_err(io(layer))?
                .into();
            checked(&file, true, layer)?;
        }
        Self::from_file(file, layer)
    }

    #[implements("FR-004-AC-29", "NFR-001-AC-1")]
    pub(crate) fn child(&self, name: &str) -> Result<Option<Self>> {
        match fs::openat(&self.file, name, DIRECTORY, Mode::empty()) {
            Ok(file) => Self::from_file(file.into(), self.layer).map(Some),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(io(self.layer)(error)),
        }
    }

    pub(crate) fn create_child(&self, name: &str) -> Result<Self> {
        super::store::point(self.layer)?;
        fs::mkdirat(&self.file, name, PRIVATE_DIR).map_err(io(self.layer))?;
        self.sync()?;
        self.child(name)?.ok_or_else(|| permissions(self.layer))
    }

    pub(crate) fn lock(&self) -> Result<()> {
        self.lock_file(&self.file)
    }

    #[implements("FR-004-AC-30")]
    pub(crate) fn policy_lock(&self) -> Result<File> {
        let file: File = fs::openat(
            &self.file,
            "lock",
            FILE | OFlags::RDWR | OFlags::CREATE,
            PRIVATE_FILE,
        )
        .map_err(io(self.layer))?
        .into();
        checked(&file, false, self.layer)?;
        self.lock_file(&file)?;
        // Recovery opens this lock without creating it. Make its directory
        // entry durable before the session can reference the destination.
        file.sync_all().map_err(Error::io_at(self.layer))?;
        self.sync()?;
        Ok(file)
    }

    pub(crate) fn existing_policy_lock(&self) -> Result<File> {
        let file = self.file("lock")?.ok_or_else(|| permissions(self.layer))?;
        self.lock_file(&file)?;
        Ok(file)
    }

    fn lock_file(&self, file: &File) -> Result<()> {
        file.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Error::new(
                ErrorCode::Locked,
                self.layer,
                "registration storage is in use",
            ),
            std::fs::TryLockError::Error(error) => Error::io_at(self.layer)(error),
        })
    }

    pub(crate) fn identity(&self) -> Result<FileIdentity> {
        checked(&self.file, true, self.layer)
    }

    pub(crate) fn file_identity(&self, file: &File) -> Result<FileIdentity> {
        checked(file, false, self.layer)
    }

    pub(crate) fn sync(&self) -> Result<()> {
        super::store::point(self.layer)?;
        self.file.sync_all().map_err(Error::io_at(self.layer))
    }

    pub(crate) fn file(&self, name: &str) -> Result<Option<File>> {
        match fs::openat(&self.file, name, FILE | OFlags::RDONLY, Mode::empty()) {
            Ok(opened) => {
                let file: File = opened.into();
                checked(&file, false, self.layer)?;
                Ok(Some(file))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(io(self.layer)(error)),
        }
    }

    #[implements("FR-004-AC-29")]
    pub(crate) fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(file) = self.file(name)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_INPUT).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut bytes)
            .map_err(Error::io_at(self.layer))?;
        if bytes.len() > MAX_INPUT {
            return Err(Error::new(
                ErrorCode::Oversized,
                self.layer,
                "private artifact exceeds 1 MiB",
            ));
        }
        Ok(Some(bytes))
    }

    pub(crate) fn new_file(&self, name: &str, bytes: &[u8]) -> Result<()> {
        super::store::point(self.layer)?;
        let mut file: File = fs::openat(
            &self.file,
            name,
            FILE | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            PRIVATE_FILE,
        )
        .map_err(io(self.layer))?
        .into();
        checked(&file, false, self.layer)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(Error::io_at(self.layer))
    }

    pub(crate) fn atomic_file(&self, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
        let staged = format!(".signet-staged-{}", Uuid::new_v4());
        let result = self.new_file(&staged, bytes).and_then(|()| {
            if replace {
                fs::renameat(&self.file, &staged, &self.file, name).map_err(io(self.layer))?;
                self.sync()
            } else {
                self.commit_new(&staged, name)
            }
        });
        if result.is_err() {
            let _ = fs::unlinkat(&self.file, &staged, fs::AtFlags::empty());
        }
        result
    }

    #[implements("FR-004-AC-29", "FR-004-AC-30")]
    pub(crate) fn commit_new(&self, staged: &str, name: &str) -> Result<()> {
        super::store::point(self.layer)?;
        fs::renameat_with(&self.file, staged, &self.file, name, RenameFlags::NOREPLACE)
            .map_err(io(self.layer))?;
        self.sync()
    }

    pub(crate) fn names(&self) -> Result<Vec<String>> {
        let entries = fs::Dir::read_from(&self.file).map_err(io(self.layer))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io(self.layer))?;
            if let Ok(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        Ok(names)
    }
}
