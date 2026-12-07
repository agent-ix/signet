// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! One OpenSSH installation per test, and a pseudo-terminal to answer prompts.
// Each test binary uses its own part of this module.
#![allow(dead_code)]
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use signet_fido_harness::{
    containment::Observation,
    image,
    scenario::{self, JournalEntry, Scenario},
};

const WAIT: Duration = Duration::from_secs(30);
/// The PIN of the default scenario.
pub const PIN: &str = "123456";

/// Refuse to run anything unless this process cannot reach a device. The
/// file system walk is made once per test process.
pub fn assert_contained() {
    static VIOLATIONS: OnceLock<Vec<String>> = OnceLock::new();
    let violations = VIOLATIONS.get_or_init(|| {
        Observation::of_this_process()
            .expect("scenarios run only in the harness image: make fido-harness")
            .violations()
    });
    assert_eq!(violations, &Vec::<String>::new());
}

/// A private directory laid out as an OpenSSH installation whose
/// `bin/ssh-keygen` is the stand-in.
pub struct Installation {
    directory: tempfile::TempDir,
}

impl Installation {
    pub fn new() -> Self {
        assert_contained();
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join("bin")).unwrap();
        std::fs::create_dir(root.join("libexec")).unwrap();
        // A hard link: Signet resolves symlinks, which would leave the
        // installation, and a copy races other tests' spawns.
        std::fs::hard_link(image::STAND_IN, root.join("bin/ssh-keygen")).unwrap();
        std::os::unix::fs::symlink(image::SSH, root.join("bin/ssh")).unwrap();
        std::os::unix::fs::symlink(image::SK_HELPER, root.join("libexec/ssh-sk-helper")).unwrap();
        let installation = Self { directory };
        installation.script(&Scenario::default());
        installation
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    pub fn keygen(&self) -> PathBuf {
        self.path("bin/ssh-keygen")
    }

    pub fn script(&self, scenario: &Scenario) {
        scenario.write(self.directory.path()).unwrap();
    }

    pub fn journal(&self) -> Vec<JournalEntry> {
        scenario::journal(self.directory.path()).unwrap()
    }

    /// Provider calls made since `before` entries had been recorded.
    pub fn calls_since(&self, before: usize) -> Vec<JournalEntry> {
        self.journal().split_off(before)
    }

    /// A `signet` command selecting `keygen` with its ordinary `--keygen`.
    pub fn signet_with(&self, keygen: &Path, arguments: &[&str]) -> Vec<String> {
        let mut command = vec![
            image::SIGNET.to_owned(),
            "--home".into(),
            self.path("home").display().to_string(),
            "--keygen".into(),
            keygen.display().to_string(),
        ];
        command.extend(arguments.iter().map(|argument| (*argument).to_owned()));
        command
    }

    pub fn signet(&self, arguments: &[&str]) -> Vec<String> {
        self.signet_with(&self.keygen(), arguments)
    }

    /// Run `signet --json` without a terminal and return its exit code and the
    /// JSON it printed.
    pub fn signet_json(&self, arguments: &[&str]) -> (Option<i32>, serde_json::Value) {
        let mut all = vec!["--json"];
        all.extend(arguments);
        let command = self.signet(&all);
        let output = Command::new(&command[0])
            .args(&command[1..])
            .env_remove("SIGNET_HOME")
            .env_remove("SIGNET_KEYGEN")
            .output()
            .unwrap();
        let text = if output.stdout.is_empty() {
            output.stderr
        } else {
            output.stdout
        };
        (
            output.status.code(),
            serde_json::from_slice(&text).unwrap_or(serde_json::Value::Null),
        )
    }
}

/// A child on its own pseudo-terminal, which is also its `/dev/tty`.
pub struct Terminal {
    child: Box<dyn Child + Send + Sync>,
    // Dropping the master hangs the terminal up.
    _master: Box<dyn MasterPty + Send>,
    input: Box<dyn Write + Send>,
    output: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

/// How a terminal session ended.
#[derive(Debug)]
pub struct Finished {
    pub exit: u32,
    pub transcript: String,
}

impl Terminal {
    pub fn spawn(command: &[String]) -> Self {
        assert_contained();
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 40,
                cols: 200,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut builder = CommandBuilder::new(&command[0]);
        builder.args(&command[1..]);
        builder.env("TERM", "dumb");
        builder.env_remove("SIGNET_HOME");
        builder.env_remove("SIGNET_KEYGEN");
        let child = pair.slave.spawn_command(builder).unwrap();
        drop(pair.slave);
        let mut source = pair.master.try_clone_reader().unwrap();
        let input = pair.master.take_writer().unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&output);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0; 4096];
            // A closed terminal reads as end of file or an error.
            while let Ok(count @ 1..) = source.read(&mut chunk) {
                sink.lock().unwrap().extend_from_slice(&chunk[..count]);
            }
        });
        Self {
            child,
            _master: pair.master,
            input,
            output,
            reader: Some(reader),
        }
    }

    pub fn transcript(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    pub fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    pub fn send(&mut self, bytes: &[u8]) {
        self.input.write_all(bytes).unwrap();
        self.input.flush().unwrap();
    }

    /// Answer each PIN prompt with `pin` and each handle passphrase prompt with
    /// an empty line until the child exits.
    pub fn answer(mut self, pin: &str) -> Finished {
        // OpenSSH discards typed-ahead input, so each answer follows its prompt.
        let prompts = [
            ("Enter PIN for", pin),
            ("(empty for no passphrase): ", ""),
            ("Enter same passphrase again: ", ""),
        ];
        let mut answered = [0; 3];
        let deadline = Instant::now() + WAIT;
        loop {
            let transcript = self.transcript();
            for (index, (prompt, reply)) in prompts.iter().enumerate() {
                if transcript.matches(prompt).count() > answered[index] {
                    answered[index] += 1;
                    // The prompt is written before the terminal stops echoing.
                    std::thread::sleep(Duration::from_millis(50));
                    self.send(format!("{reply}\r").as_bytes());
                }
            }
            if !self.running() {
                return self.finish();
            }
            assert!(Instant::now() < deadline, "no exit: {}", self.transcript());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn finish(mut self) -> Finished {
        let deadline = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "no exit: {}", self.transcript());
            std::thread::sleep(Duration::from_millis(20));
        };
        if let Some(reader) = self.reader.take() {
            reader.join().unwrap();
        }
        Finished {
            exit: status.exit_code(),
            transcript: self.transcript(),
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // A failed assertion must not leave a hung child behind.
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Poll until `condition` holds.
pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
