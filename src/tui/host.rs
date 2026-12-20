// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Read-only observations for the terminal. No device is opened, no
//! credential is inspected and none of these facts grants a capability.
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
#[cfg(any(target_os = "macos", windows))]
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ix_trace_rs::implements;

use crate::capability::ProviderFact;
use crate::openssh::OpenSsh;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform {
    Mac,
    Windows,
    Linux,
    Other,
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) static SIMULATED: std::sync::OnceLock<Platform> = std::sync::OnceLock::new();

#[implements("FR-007-AC-16")]
pub(super) fn platform() -> Platform {
    #[cfg(all(test, target_os = "linux"))]
    if let Some(host) = SIMULATED.get() {
        return *host;
    }
    match std::env::consts::OS {
        "macos" => Platform::Mac,
        "windows" => Platform::Windows,
        "linux" => Platform::Linux,
        _ => Platform::Other,
    }
}

/// A USB product description is a hint, never proof of genuine hardware.
/// Keep no names, paths or serial numbers from the inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Usb {
    Absent,
    Unknown,
    Yubico,
    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    YubiKey,
    #[cfg(any(target_os = "macos", target_os = "linux", test))]
    YubiKeyFido,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[implements("FR-007-AC-16")]
fn product(name: &str) -> Usb {
    if !name
        .split_whitespace()
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("yubikey"))
    {
        Usb::Yubico
    } else if name
        .split([' ', '+', '\n'])
        .any(|p| p.eq_ignore_ascii_case("fido"))
    {
        Usb::YubiKeyFido
    } else {
        Usb::YubiKey
    }
}

#[cfg(any(target_os = "macos", test))]
#[implements("FR-007-AC-16")]
fn mac_usb(output: &str) -> Usb {
    // Reset both facts at each registry node so a name on another device
    // cannot be associated with Yubico's vendor ID (0x1050).
    let mut result = Usb::Unknown;
    let mut vendor = false;
    let mut name = "";
    for line in output.lines() {
        let line = line.trim_start_matches([' ', '|']);
        if line.starts_with("+-o ") {
            if result == Usb::Unknown && line.contains("IORegistryEntry") {
                result = Usb::Absent;
            }
            vendor = false;
            name = "";
        } else if line == "\"idVendor\" = 4176" {
            vendor = true;
        } else if let Some(value) = line.strip_prefix("\"USB Product Name\" = ") {
            name = value.trim_matches('"');
        }
        if vendor {
            result = result.max(product(name));
        }
    }
    result
}

#[cfg(any(target_os = "linux", test))]
#[implements("FR-007-AC-16")]
fn linux_usb(root: &Path) -> Usb {
    use std::fs;
    let Ok(devices) = fs::read_dir(root) else {
        return Usb::Unknown;
    };
    let mut result = Usb::Absent;
    for entry in devices {
        let Ok(device) = entry else {
            result = result.max(Usb::Unknown);
            continue;
        };
        // Interfaces (1-2:1.0) do not have device attributes.
        if device.file_name().to_string_lossy().contains(':') {
            continue;
        }
        match fs::read_to_string(device.path().join("idVendor")) {
            Ok(vendor) if vendor.trim() == "1050" => {
                let name = fs::read_to_string(device.path().join("product")).unwrap_or_default();
                result = result.max(product(&name));
            }
            Ok(_) => {}
            Err(_) => result = result.max(Usb::Unknown),
        }
    }
    result
}

#[cfg(any(windows, test))]
#[implements("FR-007-AC-16")]
fn windows_usb(output: &str) -> Usb {
    // PnP IDs are independent of the display language. A vendor ID alone
    // cannot distinguish a YubiKey from a different Yubico product.
    let inventory = output.replace('\0', "").to_ascii_uppercase();
    if inventory.contains(r"USB\VID_1050&PID_") {
        Usb::Yubico
    } else if inventory.contains(r"USB\VID_") || inventory.contains(r"USB\ROOT_HUB") {
        Usb::Absent
    } else {
        Usb::Unknown
    }
}

#[cfg(any(target_os = "macos", windows))]
#[implements("FR-007-AC-16", "FR-007-AC-29")]
fn inventory(tool: &OpenSsh, program: &str, args: &[&str], parse: fn(&str) -> Usb) -> Usb {
    let mut command = Command::new(program);
    command.args(args).env_clear().stdin(Stdio::null());
    match tool
        .clone()
        .with_limits(Duration::from_secs(2), 2_097_152)
        .capture(command)
    {
        Ok((Some(0), out, _)) => parse(&String::from_utf8_lossy(&out)),
        _ => Usb::Unknown,
    }
}

#[implements("FR-007-AC-16", "FR-007-AC-29")]
fn usb(_tool: &OpenSsh) -> Usb {
    #[cfg(all(test, target_os = "linux"))]
    match SIMULATED.get() {
        Some(Platform::Mac) => return mac_usb(
            "+-o USB\n  \"idVendor\" = 4176\n  \"USB Product Name\" = \"YubiKey OTP+FIDO+CCID\"",
        ),
        Some(Platform::Windows) => return windows_usb(r"USB\VID_1050&PID_0407"),
        _ => {}
    }
    #[cfg(target_os = "macos")]
    return inventory(
        _tool,
        "/usr/sbin/ioreg",
        &["-p", "IOUSB", "-l", "-w", "0"],
        mac_usb,
    );
    #[cfg(windows)]
    return inventory(
        _tool,
        r"C:\Windows\System32\pnputil.exe",
        &["/enum-devices", "/connected", "/bus", "USB", "/deviceids"],
        windows_usb,
    );
    #[cfg(target_os = "linux")]
    return linux_usb(Path::new("/sys/bus/usb/devices"));
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    Usb::Unknown
}

const USB_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UsbStatus {
    Checking,
    Observed(Usb),
}

/// At most one background inventory per terminal. The UI never waits for the
/// worker to finish, and a dropped receiver discards the worker's observation.
#[derive(Default)]
pub(super) struct UsbMonitor {
    #[cfg(test)]
    inventory: Option<fn(&OpenSsh) -> Usb>,
    pending: Option<Receiver<(Instant, Usb)>>,
    started: Option<Instant>,
    observed: Option<(Instant, Usb)>,
}

impl UsbMonitor {
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(super) fn with_inventory(inventory: fn(&OpenSsh) -> Usb) -> Self {
        Self {
            inventory: Some(inventory),
            ..Self::default()
        }
    }

    #[implements("FR-007-AC-29")]
    pub(super) fn refresh(&mut self, tool: &OpenSsh) -> UsbStatus {
        #[cfg(test)]
        let inventory = self.inventory.unwrap_or(usb);
        self.sample(Instant::now(), || {
            let tool = tool.clone();
            let (tx, rx) = mpsc::channel();
            let _ = std::thread::Builder::new()
                .name("usb-inventory".into())
                .spawn(move || {
                    #[cfg(not(test))]
                    let observed = usb(&tool);
                    #[cfg(test)]
                    let observed = inventory(&tool);
                    let _ = tx.send((Instant::now(), observed));
                });
            rx
        })
    }

    #[implements("FR-007-AC-29")]
    pub(super) fn sample(
        &mut self,
        now: Instant,
        start: impl FnOnce() -> Receiver<(Instant, Usb)>,
    ) -> UsbStatus {
        if let Some(pending) = &self.pending {
            match pending.try_recv() {
                Ok(observed) => {
                    self.observed = Some(observed);
                    self.pending = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.observed = Some((now, Usb::Unknown));
                    self.pending = None;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if self.pending.is_none()
            && self
                .started
                .is_none_or(|last| now.duration_since(last) >= USB_INTERVAL)
        {
            self.started = Some(now);
            self.pending = Some(start());
        }
        self.observed
            .filter(|(at, _)| now.saturating_duration_since(*at) < USB_INTERVAL * 3)
            .map_or(UsbStatus::Checking, |(_, state)| UsbStatus::Observed(state))
    }
}

pub(super) struct Observations {
    pub platform: Platform,
    pub usb: Usb,
    pub provider: ProviderFact,
}

#[implements("FR-005-AC-9", "FR-007-AC-16")]
pub(super) fn inspect(tool: &OpenSsh) -> Observations {
    let provider = tool
        .provider_fact()
        .map_or(ProviderFact::Unanswered, |(fact, _)| fact);
    Observations {
        platform: platform(),
        usb: usb(tool),
        provider,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;

    #[test]
    #[trace("FR-007-AC-16", "NFR-002-AC-2")]
    fn registry_does_not_combine_unrelated_names_and_vendors() {
        let root = "+-o Root <class IORegistryEntry>\n";
        let vendor = "  | \"idVendor\" = 4176\n";
        let key = "  | \"USB Product Name\" = \"YubiKey OTP+FIDO+CCID\"\n";
        assert_eq!(mac_usb(""), Usb::Unknown);
        assert_eq!(mac_usb(root), Usb::Absent);
        assert_eq!(mac_usb(&format!("{root}{key}")), Usb::Absent);
        assert_eq!(
            mac_usb(&format!("{root}{key}  | +-o Next\n{vendor}")),
            Usb::Yubico
        );
        for data in [format!("{vendor}{key}"), format!("{key}{vendor}")] {
            assert_eq!(
                mac_usb(&format!("{root}  | +-o USB\n{data}")),
                Usb::YubiKeyFido
            );
        }
        assert_eq!(product("YubiKey OTP+CCID"), Usb::YubiKey);
        assert_eq!(product("Yubico FIDO"), Usb::Yubico);
    }

    #[test]
    #[trace("FR-007-AC-16", "NFR-002-AC-2")]
    fn linux_inventory_handles_unmounted_sysfs_and_removal() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("1-2");
        assert_eq!(linux_usb(&path), Usb::Unknown);
        #[cfg(unix)]
        fs::create_dir(root.join("1-2:1.0")).unwrap();
        assert_eq!(linux_usb(root), Usb::Absent);
        fs::create_dir(&path).unwrap();
        assert_eq!(linux_usb(root), Usb::Unknown);
        fs::write(path.join("idVendor"), "1050\n").unwrap();
        assert_eq!(linux_usb(root), Usb::Yubico);
        fs::write(path.join("product"), "YubiKey OTP+FIDO\n").unwrap();
        assert_eq!(linux_usb(root), Usb::YubiKeyFido);
        fs::write(path.join("idVendor"), "0000\n").unwrap();
        assert_eq!(linux_usb(root), Usb::Absent);
    }

    #[test]
    #[trace("FR-007-AC-16", "FR-007-AC-29", "NFR-002-AC-2")]
    fn windows_usb_uses_pnp_ids_without_assuming_a_model() {
        use crate::tui::view::{usb_badge, Palette};

        let palette = Palette { color: false };
        for (inventory, observation, badge) in [
            (
                "unsupported arguments",
                Usb::Unknown,
                "YubiKey status unavailable",
            ),
            (
                r"USB\VID_0000&PID_0407 YubiKey",
                Usb::Absent,
                "YubiKey disconnected",
            ),
            (
                r"USB\vid_1050&pid_0407",
                Usb::Yubico,
                "YubiKey status unclear",
            ),
            (
                r"USB\vid_1050&pid_0407 YubiKey",
                Usb::Yubico,
                "YubiKey status unclear",
            ),
        ] {
            let usb = windows_usb(inventory);
            assert_eq!(usb, observation, "inventory {inventory}");
            assert_eq!(
                usb_badge(UsbStatus::Observed(usb), &palette).content.trim(),
                badge
            );
        }
    }
}
