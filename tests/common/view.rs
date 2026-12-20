// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Drive the real binary's terminal view in a pseudo-terminal: type keys and
//! read the screen it drew.
#![allow(dead_code)]
use std::io::{Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const ROWS: u16 = 60;
const COLUMNS: u16 = 160;
const PATIENCE: Duration = Duration::from_secs(20);
pub const ENTER: &str = "\r";
pub const ESCAPE: &str = "\x1b";
pub const INTERRUPT: &str = "\x03";
/// Clears a prefilled field.
pub const CLEAR: &str = "\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f";

pub struct ViewDriver {
    child: Box<dyn portable_pty::Child + Send + Sync>,
    master: Box<dyn portable_pty::MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    chunks: mpsc::Receiver<Vec<u8>>,
    output: Vec<u8>,
    /// Output already matched by [`Self::prompt`].
    seen: usize,
}
impl ViewDriver {
    /// Launch `<program> --home <home>` with `arguments` and no command. The
    /// program is the `signet` under test.
    pub fn launch(program: &str, home: &Path, arguments: &[&str]) -> Self {
        Self::launch_at(program, home, arguments, ROWS, COLUMNS)
    }
    /// Start a smaller terminal within the screen reader's capture bounds.
    pub fn launch_at(program: &str, home: &Path, arguments: &[&str], rows: u16, cols: u16) -> Self {
        Self::start(program, home, arguments, rows, cols, false)
    }
    pub fn in_color(program: &str, home: &Path, arguments: &[&str]) -> Self {
        Self::start(program, home, arguments, ROWS, COLUMNS, true)
    }
    fn start(
        program: &str,
        home: &Path,
        arguments: &[&str],
        rows: u16,
        cols: u16,
        color: bool,
    ) -> Self {
        let mut command = portable_pty::CommandBuilder::new(program);
        // Isolate automatically discovered settings from the developer's home.
        // portable-pty defaults cwd to HOME, which may not exist until enrollment.
        command.cwd(std::env::current_dir().unwrap());
        command.env("HOME", home);
        command.arg("--home");
        command.arg(home);
        command.args(arguments);
        Self::spawn(command, rows, cols, color)
    }
    pub fn launch_fixture(program: &Path, root: &Path, arguments: &[&str]) -> Self {
        let mut command = portable_pty::CommandBuilder::new(program);
        command.cwd(root);
        command.args(arguments);
        Self::spawn(command, ROWS, COLUMNS, false)
    }
    fn spawn(mut command: portable_pty::CommandBuilder, rows: u16, cols: u16, color: bool) -> Self {
        assert!(rows <= ROWS && cols <= COLUMNS);
        let pair = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        command.env("TERM", "xterm-256color");
        if color {
            command.env_remove("NO_COLOR");
        } else {
            command.env("NO_COLOR", "1");
        }
        for name in ["SIGNET_HOME", "SIGNET_KEYGEN", "SIGNET_VERIFIER_POLICY"] {
            command.env_remove(name);
        }
        let child = pair.slave.spawn_command(command).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let writer = pair.master.take_writer().unwrap();
        let (sender, chunks) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 8192];
            while let Ok(n) = reader.read(&mut buffer) {
                if n == 0 || sender.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            master: pair.master,
            writer,
            chunks,
            output: Vec::new(),
            seen: 0,
        }
    }
    /// Simulate a live terminal resize while the child still owns this PTY.
    pub fn resize(&self, rows: u16, cols: u16) {
        assert!(rows <= ROWS && cols <= COLUMNS);
        self.master
            .resize(portable_pty::PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
    }
    /// The last completely drawn screen.
    pub fn screen(&self) -> String {
        // Each draw sets cursor visibility; ignore a partial frame.
        let end = self
            .output
            .windows(6)
            .rposition(|bytes| matches!(bytes, b"\x1b[?25l" | b"\x1b[?25h"))
            .map_or(0, |start| start + 6);
        rendered(&self.output[..end])
    }
    fn receive(&mut self) {
        if let Ok(chunk) = self.chunks.recv_timeout(Duration::from_millis(50)) {
            self.output.extend(chunk);
        }
    }
    fn fail(&mut self, what: &str) -> ! {
        let _ = self.child.kill();
        panic!("{what}:\n{}", self.screen());
    }
    /// Wait until the screen shows `marker`, and return it.
    pub fn see(&mut self, marker: &str) -> String {
        self.see_when(marker, |screen| screen.contains(marker))
    }
    /// Wait for all assertions about a frame to hold simultaneously.
    pub fn see_when(&mut self, marker: &str, ready: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let screen = self.screen();
            if ready(&screen) {
                return screen;
            }
            if Instant::now() >= deadline {
                self.fail(&format!("the view did not show {marker}"));
            }
            self.receive();
        }
    }
    /// Wait for one of two screens; whether it is the first.
    pub fn see_either(&mut self, first: &str, second: &str) -> bool {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let screen = self.screen();
            if screen.contains(first) {
                return true;
            }
            if screen.contains(second) {
                return false;
            }
            if Instant::now() >= deadline {
                self.fail(&format!("the view showed neither {first} nor {second}"));
            }
            self.receive();
        }
    }
    pub fn send(&mut self, keys: &str) {
        self.writer.write_all(keys.as_bytes()).unwrap();
        self.writer.flush().unwrap();
    }
    /// Wait for `marker`, then type `keys`.
    pub fn step(&mut self, marker: &str, keys: &str) {
        self.see(marker);
        self.send(keys);
    }
    /// Start the next prompt search after all output received so far.
    pub fn skip_received_prompts(&mut self) {
        self.seen = self.output.len();
    }
    /// Wait for a child's next prompt in the raw output.
    pub fn see_prompt(&mut self, prompt: &str) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let found = self.output[self.seen..]
                .windows(prompt.len())
                .position(|window| window == prompt.as_bytes());
            if let Some(at) = found {
                self.seen += at + prompt.len();
                break;
            }
            if Instant::now() >= deadline {
                self.fail(&format!("no prompt {prompt}"));
            }
            self.receive();
        }
    }
    /// Wait for a child's prompt in the raw output and answer it.
    pub fn prompt(&mut self, prompt: &str, answer: &str) {
        self.see_prompt(prompt);
        // OpenSSH turns echo off after it writes the prompt.
        std::thread::sleep(Duration::from_millis(200));
        self.send(answer);
    }
    /// Check terminal mode changes and echo without logging secret input.
    pub fn emitted(&self, sequence: &str) -> bool {
        self.output
            .windows(sequence.len())
            .any(|bytes| bytes == sequence.as_bytes())
    }
    /// Inspect earlier complete frames when a typed status passed between reads.
    pub fn saw_frame(&self, marker: &str) -> bool {
        self.output
            .windows(6)
            .enumerate()
            .filter(|(_, bytes)| matches!(*bytes, b"\x1b[?25l" | b"\x1b[?25h"))
            .any(|(end, _)| rendered(&self.output[..end + 6]).contains(marker))
    }
    /// Wait for the process to end and report its success.
    pub fn ended(mut self) -> bool {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            if Instant::now() >= deadline {
                self.fail("the view did not exit");
            }
            self.receive();
        }
    }
}

/// Crossterm draws cell differences with absolute cursor moves; read the cells.
fn rendered(output: &[u8]) -> String {
    let blank = || vec![vec![' '; usize::from(COLUMNS)]; usize::from(ROWS)];
    let mut cells = blank();
    let (mut row, mut column) = (0usize, 0usize);
    let text = String::from_utf8_lossy(output);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next() != Some('[') {
                continue;
            }
            let mut parameters = String::new();
            for code in chars.by_ref() {
                if ('@'..='~').contains(&code) {
                    let mut numbers = parameters.split(';').map(|s| s.parse::<usize>().ok());
                    if code == 'H' {
                        row = numbers.next().flatten().unwrap_or(1).saturating_sub(1);
                        column = numbers.next().flatten().unwrap_or(1).saturating_sub(1);
                    }
                    if code == 'J' && parameters == "2" {
                        cells = blank();
                    }
                    break;
                }
                parameters.push(code);
            }
        } else if !c.is_control() {
            if let Some(cell) = cells.get_mut(row).and_then(|line| line.get_mut(column)) {
                *cell = c;
            }
            column = column.saturating_add(1);
        }
    }
    cells
        .iter()
        .flat_map(|row| row.iter().copied().chain(['\n']))
        .collect()
}

/// Every file under `root` with its bytes, for comparing durable state.
pub fn snapshot(root: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path.clone());
                found.push((path, None));
            } else {
                let bytes = std::fs::read(&path).unwrap();
                found.push((path, Some(bytes)));
            }
        }
    }
    found.sort();
    found
}
