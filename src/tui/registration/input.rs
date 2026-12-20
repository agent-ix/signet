// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Registration's sole terminal reader. The general event decoder never sees
//! these bytes. Read at most one byte at a time to avoid secret-bearing queues.
use std::io::{self, Stdin};
use std::time::{Duration, Instant};

use crossterm::{
    cursor::SetCursorStyle,
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
};
use ix_trace_rs::implements;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::read;
use rustix::termios::{tcflush, QueueSelector};
use zeroize::Zeroize;

use crate::registration::memory::LockedBytes;
use crate::tui::owner::{terminal_error, terminal_refusal};
use crate::Result;

const ESCAPE_WAIT: Duration = Duration::from_millis(40);
const BOUNDARY_DRAIN_LIMIT: usize = 8192;
pub(super) enum Key {
    Cancel,
    Interrupt,
    Enter,
    Backspace,
    Pin,
    Details,
    Up,
    Down,
    Character(char),
}

enum Fragment {
    Escape(Instant),
    Sequence,
    Utf8(usize),
}

struct Decoder {
    epoch: u64,
    fragment_epoch: u64,
    fragment: Option<Fragment>,
    bytes: LockedBytes,
    length: usize,
    paste: bool,
    paste_end: usize,
    paste_start: usize,
}

impl Decoder {
    fn new() -> Result<Self> {
        let bytes = LockedBytes::new(8)
            .ok_or_else(|| terminal_refusal("cannot lock registration decoder input"))?;
        Ok(Self {
            epoch: 0,
            fragment_epoch: 0,
            fragment: None,
            bytes,
            length: 0,
            paste: false,
            paste_end: 0,
            paste_start: 0,
        })
    }

    fn advance(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.bytes.as_mut_slice().zeroize();
        // Preserve only enough framing to reject an incomplete old event.
        self.length = 0;
    }

    fn paste_unfinished(&self) -> bool {
        self.paste || self.paste_start != 0 || matches!(self.fragment, Some(Fragment::Escape(_)))
    }

    fn reset(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        self.length = 0;
        self.fragment = None;
        self.paste_start = 0;
    }

    fn expire(&mut self, now: Instant) -> Option<Key> {
        if matches!(self.fragment, Some(Fragment::Escape(start)) if now.saturating_duration_since(start) >= ESCAPE_WAIT)
        {
            self.reset();
            return (self.fragment_epoch == self.epoch).then_some(Key::Cancel);
        }
        None
    }

    fn byte(&mut self, byte: u8, now: Instant) -> Option<Key> {
        if byte == 3 {
            self.reset();
            self.paste_end = 0;
            return Some(Key::Interrupt);
        }
        if self.paste {
            const END: &[u8] = b"\x1b[201~";
            if byte == END[self.paste_end] {
                self.paste_end += 1;
                if self.paste_end == END.len() {
                    self.paste = false;
                    self.paste_end = 0;
                }
            } else {
                self.paste_end = usize::from(byte == END[0]);
            }
            return None;
        }
        if byte == 27 {
            self.reset();
            self.fragment_epoch = self.epoch;
            self.fragment = Some(Fragment::Escape(now));
            return None;
        }
        match self.fragment.take() {
            Some(Fragment::Escape(_)) => {
                if matches!(byte, b'[' | b'O') {
                    self.bytes.as_mut_slice()[0] = byte;
                    self.length = 1;
                    self.paste_start = usize::from(byte == b'[');
                    self.fragment = Some(Fragment::Sequence);
                }
                None
            }
            Some(Fragment::Sequence) => self.sequence(byte),
            Some(Fragment::Utf8(remaining)) => self.utf8(byte, remaining),
            None => self.start(byte),
        }
    }

    fn sequence(&mut self, byte: u8) -> Option<Key> {
        const START: &[u8] = b"[200~";
        if self.paste_start > 0 && START.get(self.paste_start) == Some(&byte) {
            self.paste_start += 1;
            self.paste = self.paste_start == START.len();
        } else {
            self.paste_start = 0;
        }
        if self.length < self.bytes.as_slice().len() {
            self.bytes.as_mut_slice()[self.length] = byte;
            self.length += 1;
        }
        if !(0x40..=0x7e).contains(&byte) {
            self.fragment = Some(Fragment::Sequence);
            return None;
        }
        let key = match &self.bytes.as_slice()[..self.length] {
            b"OQ" | b"[12~" => Some(Key::Pin),
            b"OR" | b"[13~" => Some(Key::Details),
            b"OA" | b"[A" | b"[5~" => Some(Key::Up),
            b"OB" | b"[B" | b"[6~" => Some(Key::Down),
            _ => None,
        };
        self.reset();
        key.filter(|_| self.fragment_epoch == self.epoch)
    }

    fn utf8(&mut self, byte: u8, remaining: usize) -> Option<Key> {
        if !(0x80..=0xbf).contains(&byte) {
            self.reset();
            return None;
        }
        self.bytes.as_mut_slice()[self.length] = byte;
        self.length += 1;
        if remaining > 1 {
            self.fragment = Some(Fragment::Utf8(remaining - 1));
            return None;
        }
        let key = std::str::from_utf8(&self.bytes.as_slice()[..self.length])
            .ok()
            .and_then(|text| text.chars().next())
            .filter(|ch| !ch.is_control())
            .map(Key::Character);
        self.reset();
        key.filter(|_| self.fragment_epoch == self.epoch)
    }

    fn start(&mut self, byte: u8) -> Option<Key> {
        match byte {
            b'\r' | b'\n' => Some(Key::Enter),
            8 | 127 => Some(Key::Backspace),
            32..=126 => Some(Key::Character(char::from(byte))),
            0xc2..=0xf4 => {
                let remaining = match byte {
                    0xc2..=0xdf => 1,
                    0xe0..=0xef => 2,
                    _ => 3,
                };
                self.fragment_epoch = self.epoch;
                self.fragment = Some(Fragment::Utf8(remaining));
                self.bytes.as_mut_slice()[0] = byte;
                self.length = 1;
                None
            }
            _ => None,
        }
    }
}

pub(super) struct Input {
    stdin: Stdin,
    decoder: Decoder,
    raw: LockedBytes,
    pub(super) interrupted_boundary: bool,
}

enum Read {
    Idle,
    Byte(Option<Key>),
}

impl Input {
    pub(super) fn enter() -> Result<Self> {
        let raw = LockedBytes::new(1)
            .ok_or_else(|| terminal_refusal("cannot lock registration terminal input"))?;
        let mut input = Self {
            stdin: io::stdin(),
            decoder: Decoder::new()?,
            raw,
            interrupted_boundary: false,
        };
        input.boundary()?;
        execute!(
            io::stdout(),
            EnableBracketedPaste,
            SetCursorStyle::SteadyBar
        )
        .map_err(terminal_error)?;
        Ok(input)
    }

    #[implements("FR-007-AC-27")]
    pub(super) fn present(&mut self, render: impl FnOnce() -> Result<()>) -> Result<()> {
        render()?;
        self.boundary()
    }

    #[implements("FR-007-AC-27")]
    pub(super) fn boundary(&mut self) -> Result<()> {
        // If a paste has already entered the decoder, drain its framing
        // before a flush can discard the closing marker.
        for _ in 0..BOUNDARY_DRAIN_LIMIT {
            if !self.decoder.paste_unfinished() {
                break;
            }
            match self.read(0)? {
                Read::Byte(Some(Key::Interrupt)) => {
                    self.interrupted_boundary = true;
                    return Err(terminal_refusal("interrupted at input boundary"));
                }
                Read::Byte(_) => {}
                Read::Idle => break,
            }
        }
        if self.decoder.paste_unfinished() {
            return Err(terminal_refusal("unfinished registration paste"));
        }
        self.decoder.advance();
        tcflush(&self.stdin, QueueSelector::IFlush)
            .map_err(|_| terminal_refusal("cannot discard queued registration input"))
    }

    #[implements("FR-007-AC-27")]
    pub(super) fn next(&mut self) -> Result<Option<Key>> {
        match self.read(25_000_000)? {
            Read::Idle => Ok(self.decoder.expire(Instant::now())),
            Read::Byte(key) => Ok(key),
        }
    }

    #[implements("FR-007-AC-13", "FR-007-AC-27")]
    pub(super) fn pending_interrupt(&mut self) -> Result<bool> {
        for _ in 0..BOUNDARY_DRAIN_LIMIT {
            match self.read(0)? {
                Read::Idle => return Ok(false),
                Read::Byte(Some(Key::Interrupt)) => return Ok(true),
                Read::Byte(_) => {}
            }
        }
        Err(terminal_refusal("registration input queue is full"))
    }

    fn read(&mut self, tv_nsec: rustix::event::Nsecs) -> Result<Read> {
        let mut fds = [PollFd::new(&self.stdin, PollFlags::IN)];
        let ready = poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec }));
        match ready {
            Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(Read::Idle),
            Ok(_) if fds[0].revents().contains(PollFlags::IN) => {}
            _ => return Err(terminal_refusal("registration input is unavailable")),
        }
        let bytes = self.raw.as_mut_slice();
        let read = read(&self.stdin, &mut *bytes);
        let key = match read {
            Ok(1) => Ok(Read::Byte(self.decoder.byte(bytes[0], Instant::now()))),
            Err(rustix::io::Errno::INTR) => Ok(Read::Idle),
            _ => Err(terminal_refusal("registration input ended")),
        };
        bytes.zeroize();
        key
    }
}
impl Drop for Input {
    fn drop(&mut self) {
        let _ = tcflush(&self.stdin, QueueSelector::IFlush);
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            SetCursorStyle::DefaultUserShape
        );
    }
}

#[cfg(test)]
mod tests {
    use ix_trace_rs::trace;

    use super::*;

    fn send(decoder: &mut Decoder, bytes: &[u8]) -> Vec<Key> {
        let now = Instant::now();
        bytes
            .iter()
            .filter_map(|byte| decoder.byte(*byte, now))
            .collect()
    }

    #[test]
    #[trace("FR-007-AC-27")]
    fn drops_paste_and_split_events_across_input_epochs() {
        let mut decoder = Decoder::new().unwrap();
        assert!(send(&mut decoder, b"\x1bO").is_empty());
        decoder.advance();
        assert!(send(&mut decoder, b"Q").is_empty());
        assert!(matches!(&send(&mut decoder, b"\x1bOQ")[..], [Key::Pin]));

        assert!(send(&mut decoder, b"\x1b[200~buffered").is_empty());
        decoder.advance();
        assert!(send(&mut decoder, b"body\r\x1bOQ\x1b[201~").is_empty());
        assert!(matches!(
            &send(&mut decoder, "π\r".as_bytes())[..],
            [Key::Character('π'), Key::Enter]
        ));
    }

    #[test]
    #[trace("FR-007-AC-27")]
    fn incomplete_paste_preserves_interrupt_and_quarantines_payload() {
        let mut decoder = Decoder::new().unwrap();
        assert!(send(&mut decoder, b"\x1b[20").is_empty());
        assert!(decoder.paste_unfinished());
        assert!(send(&mut decoder, b"0~partial").is_empty());
        assert!(matches!(&send(&mut decoder, b"\x03")[..], [Key::Interrupt]));
        assert!(decoder.paste_unfinished());
        assert!(send(&mut decoder, b"payload\r\x1b[201~").is_empty());
        assert!(!decoder.paste_unfinished());
    }
}
