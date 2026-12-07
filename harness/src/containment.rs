// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Evidence that the process running the scenarios cannot reach a device: no
//! device node but the container's standard ones, under any name or directory,
//! no Unix socket, no route off the host, no capability and no way to gain one.
use std::{
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use ix_trace_rs::implements;

/// The character devices a container has without being given any, as path,
/// major and minor number. Pseudo-terminals are matched separately.
const STANDARD_DEVICES: [(&str, u32, u32); 7] = [
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
    ("/dev/tty", 5, 0),
    ("/dev/pts/ptmx", 5, 2),
];
/// Major numbers of Unix 98 pseudo-terminals.
const PSEUDO_TERMINAL_MAJORS: std::ops::RangeInclusive<u32> = 136..=143;
/// Kernel views that hold no device node or socket file and are not walked.
const NOT_WALKED: [&str; 2] = ["/proc", "/sys"];

/// A character or block device node in the file system.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceNode {
    /// Where it is.
    pub path: PathBuf,
    /// False for a block device.
    pub character: bool,
    /// Driver number.
    pub major: u32,
    /// Instance number.
    pub minor: u32,
}

impl DeviceNode {
    fn is_standard(&self) -> bool {
        let pseudo_terminal = self.path.parent() == Some(Path::new("/dev/pts"))
            && self
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
            && PSEUDO_TERMINAL_MAJORS.contains(&self.major);
        self.character
            && (pseudo_terminal
                || STANDARD_DEVICES.iter().any(|(path, major, minor)| {
                    self.path == Path::new(path) && (self.major, self.minor) == (*major, *minor)
                }))
    }
}

/// What a walk of the file system finds that can lead out of the container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpecialFiles {
    /// Character and block device nodes.
    pub devices: Vec<DeviceNode>,
    /// Unix sockets, such as a mounted Docker, ssh-agent or pcscd socket.
    pub sockets: Vec<PathBuf>,
}

/// Every device node and socket at or below `root`, without following
/// symlinks. A directory this user may not list is passed over, except under
/// `/dev`.
#[implements("NFR-002-AC-2")]
pub fn special_files(root: &Path) -> std::io::Result<SpecialFiles> {
    let mut found = SpecialFiles::default();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        if NOT_WALKED.iter().any(|skip| path == Path::new(skip)) {
            continue;
        }
        let passed_over = |error: &std::io::Error| match error.kind() {
            // Removed while walking.
            ErrorKind::NotFound => true,
            ErrorKind::PermissionDenied => !path.starts_with("/dev"),
            _ => false,
        };
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if passed_over(&error) => continue,
            Err(error) => return Err(error),
        };
        let kind = metadata.file_type();
        if kind.is_char_device() || kind.is_block_device() {
            let number = metadata.rdev() as libc::dev_t;
            found.devices.push(DeviceNode {
                character: kind.is_char_device(),
                major: libc::major(number) as u32,
                minor: libc::minor(number) as u32,
                path,
            });
        } else if kind.is_socket() {
            found.sockets.push(path);
        } else if kind.is_dir() {
            let entries = std::fs::read_dir(&path).and_then(|entries| {
                entries
                    .map(|entry| Ok(entry?.path()))
                    .collect::<std::io::Result<Vec<_>>>()
            });
            match entries {
                Ok(entries) => pending.extend(entries),
                Err(error) if passed_over(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(found)
}

/// What the kernel shows this process.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    /// Device nodes and sockets anywhere in the file system.
    pub files: SpecialFiles,
    /// `/proc/net/route`.
    pub routes: String,
    /// `/proc/net/ipv6_route`; empty where the kernel has no IPv6.
    pub ipv6_routes: String,
    /// `/proc/self/status`.
    pub status: String,
}

impl Observation {
    /// Observe the current process. Fails where Linux `/proc` is absent.
    pub fn of_this_process() -> std::io::Result<Self> {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let routes = std::fs::read_to_string("/proc/net/route")?;
        let ipv6_routes = match std::fs::read_to_string("/proc/net/ipv6_route") {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            files: special_files(Path::new("/"))?,
            routes,
            ipv6_routes,
            status,
        })
    }

    /// Every way this process could reach a device or another host. The image
    /// has no socket, so any socket counts, as does a missing capability fact.
    #[implements("NFR-002-AC-2")]
    pub fn violations(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .files
            .devices
            .iter()
            .filter(|node| !node.is_standard())
            .map(|node| {
                format!(
                    "device node {} ({}:{})",
                    node.path.display(),
                    node.major,
                    node.minor
                )
            })
            .collect();
        found.extend(
            self.files
                .sockets
                .iter()
                .map(|path| format!("socket {}", path.display())),
        );
        if self
            .routes
            .lines()
            .skip(1)
            .any(|line| !line.trim().is_empty())
        {
            found.push("a network route exists".into());
        }
        // The last field of an IPv6 route is its interface.
        if self
            .ipv6_routes
            .lines()
            .any(|line| line.split_whitespace().last() != Some("lo"))
        {
            found.push("an IPv6 route leaves the host".into());
        }
        let field = |name: &str| {
            self.status.lines().find_map(|line| {
                line.strip_prefix(name)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(str::trim)
            })
        };
        for capabilities in ["CapEff", "CapPrm", "CapBnd"] {
            let none =
                field(capabilities).is_some_and(|value| u64::from_str_radix(value, 16) == Ok(0));
            if !none {
                found.push(format!("{capabilities} is not empty"));
            }
        }
        if field("NoNewPrivs") != Some("1") {
            found.push("new privileges can be gained".into());
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ix_trace_rs::trace;

    use super::{special_files, DeviceNode, Observation, SpecialFiles};

    fn node(path: &str, major: u32, minor: u32) -> DeviceNode {
        DeviceNode {
            path: path.into(),
            character: true,
            major,
            minor,
        }
    }

    fn contained() -> Observation {
        Observation {
            files: SpecialFiles {
                devices: vec![
                    node("/dev/null", 1, 3),
                    node("/dev/pts/ptmx", 5, 2),
                    node("/dev/pts/3", 136, 3),
                ],
                sockets: Vec::new(),
            },
            routes: "Iface\tDestination\n".into(),
            ipv6_routes: "00000000 00 00000000 00 00000000 ffffffff 00000001 0 00200200 lo\n"
                .into(),
            status: "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
                     CapBnd:\t0000000000000000\nNoNewPrivs:\t1\n"
                .into(),
        }
    }

    #[test]
    #[trace("NFR-002-AC-2")]
    fn a_device_is_reported_whatever_it_is_called() {
        assert_eq!(contained().violations(), Vec::<String>::new());
        let mut block = node("/dev/null", 1, 3);
        block.character = false;
        for (device, report) in [
            // A harmless device mapped under another name or directory.
            (node("/dev/token", 1, 3), "device node /dev/token (1:3)"),
            (node("/token", 1, 3), "device node /token (1:3)"),
            (
                node("/dev/shm/zero", 1, 5),
                "device node /dev/shm/zero (1:5)",
            ),
            // Another device mapped over a standard name.
            (node("/dev/null", 243, 0), "device node /dev/null (243:0)"),
            (node("/dev/pts/4", 243, 0), "device node /dev/pts/4 (243:0)"),
            (block, "device node /dev/null (1:3)"),
        ] {
            let mut observation = contained();
            observation.files.devices.push(device);
            assert_eq!(observation.violations(), [report]);
        }
    }

    #[test]
    #[trace("NFR-002-AC-2")]
    fn the_walk_finds_a_device_node_and_does_not_follow_a_symlink_to_one() {
        let found = special_files(Path::new("/dev/null")).unwrap().devices;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, Path::new("/dev/null"));
        assert!(found[0].character);
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("below")).unwrap();
        std::os::unix::fs::symlink("/dev/null", directory.path().join("below/link")).unwrap();
        assert_eq!(
            special_files(directory.path()).unwrap(),
            SpecialFiles::default()
        );
    }

    #[test]
    #[trace("NFR-002-AC-2")]
    fn a_socket_is_found_and_reported_whatever_it_is_called() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::create_dir(directory.path().join("d")).unwrap();
        let socket = directory.path().join("d/s");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let found = special_files(directory.path()).unwrap();
        assert_eq!(found.sockets, std::slice::from_ref(&socket));
        let mut observation = contained();
        observation.files.sockets = found.sockets;
        assert_eq!(
            observation.violations(),
            [format!("socket {}", socket.display())]
        );
    }

    #[test]
    #[trace("NFR-002-AC-2")]
    fn each_other_way_out_of_the_container_is_reported() {
        let mut network = contained();
        network.routes.push_str("eth0\t00000000\n");
        assert_eq!(network.violations(), ["a network route exists"]);
        let mut ipv6 = contained();
        ipv6.ipv6_routes
            .push_str("fe800000 40 00000000 00 00000000 00000100 00000001 0 00000001 eth0\n");
        assert_eq!(ipv6.violations(), ["an IPv6 route leaves the host"]);
        let mut privileged = contained();
        privileged.status = privileged
            .status
            .replace("CapBnd:\t0000000000000000", "CapBnd:\t000001ffffffffff")
            .replace("NoNewPrivs:\t1", "NoNewPrivs:\t0");
        assert_eq!(
            privileged.violations(),
            ["CapBnd is not empty", "new privileges can be gained"]
        );
        assert_eq!(Observation::default().violations().len(), 4);
    }
}
