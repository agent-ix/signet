// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Evidence that the process running the scenarios cannot reach a device: no
//! HID or USB node, no route off the host, no capability and no way to gain one.
use std::path::Path;

use ix_trace_rs::implements;

/// What the kernel shows this process.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    /// Names directly under `/dev`.
    pub devices: Vec<String>,
    /// `/proc/net/route`.
    pub routes: String,
    /// `/proc/self/status`.
    pub status: String,
}

impl Observation {
    /// Observe the current process. Fails where Linux `/proc` is absent.
    pub fn of_this_process() -> std::io::Result<Self> {
        let devices = std::fs::read_dir(Path::new("/dev"))?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<_>>()?;
        Ok(Self {
            devices,
            routes: std::fs::read_to_string("/proc/net/route")?,
            status: std::fs::read_to_string("/proc/self/status")?,
        })
    }

    /// Every way this process could reach a device or another host. A missing
    /// fact counts against containment.
    #[implements("NFR-002-AC-2")]
    pub fn violations(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .devices
            .iter()
            .filter(|name| {
                ["hidraw", "uhid", "usb", "bus"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })
            .map(|name| format!("device node /dev/{name}"))
            .collect();
        if self
            .routes
            .lines()
            .skip(1)
            .any(|line| !line.trim().is_empty())
        {
            found.push("a network route exists".into());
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
    use ix_trace_rs::trace;

    use super::Observation;

    fn contained() -> Observation {
        Observation {
            devices: vec!["null".into(), "pts".into()],
            routes: "Iface\tDestination\n".into(),
            status: "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
                     CapBnd:\t0000000000000000\nNoNewPrivs:\t1\n"
                .into(),
        }
    }

    #[test]
    #[trace("NFR-002-AC-2")]
    fn each_way_out_of_the_container_is_reported() {
        assert_eq!(contained().violations(), Vec::<String>::new());
        let mut device = contained();
        device.devices.push("hidraw0".into());
        assert_eq!(device.violations(), ["device node /dev/hidraw0"]);
        let mut network = contained();
        network.routes.push_str("eth0\t00000000\n");
        assert_eq!(network.violations(), ["a network route exists"]);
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
