// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! The person's side: which sources may ask, which requests are let in, and
//! the one that is shown next. The signing session that claims a request, or
//! its denial, is the record of the person's choice; no entry repeats it.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ix_trace_rs::implements;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{link, Decision, Delivery, ExchangeReply, Name, MAX_WINDOW};
use crate::acceptance::{window_open, ReceiverClock};
use crate::enrollment::PublicEnrollment;
use crate::grading::PurposeKind;
use crate::identity::{IdentityPolicy, LocalPolicy};
use crate::openssh::OpenSsh;
use crate::session::{
    atomic_write, claimed, lock_file, lock_file_within, private_dir, read_private, remove_private,
    Claimed, FileLock, Session, SessionView, SignStage, Stage,
};
use crate::statement::{decode, digest, validate_atom, Request, Response};
use crate::workflow;
use crate::{Error, ErrorCode, ErrorLayer, Result};

/// Most entries of one source that wait for the person.
pub const MAX_UNDECIDED: usize = 4;
/// Most counted admissions of one source within [`HOUR`].
pub const MAX_ADMISSIONS: usize = 12;
/// Seconds admissions count for, and entries are kept for.
pub const HOUR: u64 = 3_600;
/// Most configured sources.
const MAX_SOURCES: usize = 16;
const RECORD_VERSION: u32 = 1;
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// One place requests may come from, as the person configured it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    version: u32,
    name: Name,
    audience: String,
    command: Vec<String>,
    /// Entries that arrived up to this time no longer count.
    counted_after: u64,
}
impl Source {
    /// The person's name for it.
    pub const fn name(&self) -> &Name {
        &self.name
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    version: u32,
    source: Name,
    request: Request,
    received_at: u64,
    /// Whether the source still listed it when it was last reached.
    listed: bool,
    dismissed: bool,
    /// Only a final one is saved.
    delivery: Option<Delivery>,
}
impl Entry {
    fn deadline(&self) -> u64 {
        let fields = self.request.statement().fields();
        fields.expires_at.unwrap_or(fields.issued_at)
    }
}

/// Where one entry stands. Only `dismissed` and `delivered` are saved with the
/// entry; the rest is read from its session, the source's list and the clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    /// Waits for the person.
    Undecided,
    /// Its source no longer lists it.
    Withdrawn,
    /// A session holds the choice and is not verified.
    Signing,
    /// The answer exists and is not delivered.
    Signed,
    /// The source reported a final delivery.
    Delivered,
    /// The person hid it.
    Dismissed,
    /// The window closed first.
    Expired,
}

/// Why a listed request was not let in. It stays at its source.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Held {
    /// Not a CLI approval.
    Purpose,
    /// Another audience than the source may ask for.
    Audience,
    /// Another principal or key set than the local signer.
    Signer,
    /// The window is longer than an hour.
    WindowTooLong,
    /// Issued in this device's future: check both clocks.
    NotYetOpen,
    /// Already closed on this device's clock: check both clocks.
    ExpiredOnArrival,
    /// Another source brought the same request.
    HeldElsewhere,
    /// The source has as many undecided entries as it may.
    UndecidedLimit,
    /// The source used its admissions for this hour.
    HourlyLimit,
}
impl Held {
    /// The reason in words for the person.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Purpose => "not a CLI approval",
            Self::Audience => "another audience than this source may ask for",
            Self::Signer => "for another person or device",
            Self::WindowTooLong => "open for more than an hour",
            Self::NotYetOpen => "not yet open; check both clocks",
            Self::ExpiredOnArrival => "expired on arrival; check both clocks",
            Self::HeldElsewhere => "already brought by another source",
            Self::UndecidedLimit => "over the limit of undecided requests",
            Self::HourlyLimit => "over the hourly limit; reset the source to lift it",
        }
    }
}

/// What reaching one source gave.
#[derive(Clone, Debug, Serialize)]
pub struct SourceReport {
    /// The source.
    pub source: Name,
    /// Whether its command returned a valid reply.
    pub reached: bool,
    /// Requests that stay at the source, counted by reason.
    pub held_back: BTreeMap<Held, usize>,
}
/// One entry of a listing. It holds no statement text.
#[derive(Clone, Debug, Serialize)]
pub struct EntryReport {
    /// The local entry.
    pub entry: Uuid,
    /// Where it came from.
    pub source: Name,
    /// Where it stands.
    pub state: EntryState,
    /// When its window closes, in Unix seconds.
    pub expires_at: u64,
}
/// Every source and entry.
#[derive(Clone, Debug, Serialize)]
pub struct InboxReport {
    /// One per configured source.
    pub sources: Vec<SourceReport>,
    /// Every kept entry.
    pub entries: Vec<EntryReport>,
}

/// What the person is asked about an offered entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Question {
    /// Approve, deny or dismiss it.
    Decide,
    /// The choice was made and its signing did not finish.
    Continue(Decision),
}
/// One entry offered to the person, and to no other process meanwhile.
#[derive(Debug)]
pub struct Offer {
    id: Uuid,
    entry: Entry,
    question: Question,
    also_waiting: usize,
    _lock: FileLock,
}
impl Offer {
    /// Which source brought it. Local configuration, not a signed fact.
    pub const fn source(&self) -> &Name {
        &self.entry.source
    }
    /// The request itself.
    pub const fn request(&self) -> &Request {
        &self.entry.request
    }
    /// What to ask.
    pub const fn question(&self) -> Question {
        self.question
    }
    /// How many other entries wait for a decision.
    pub const fn also_waiting(&self) -> usize {
        self.also_waiting
    }
}

/// One word the person can answer with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// Sign the request, sign its denial, or go on with the signing begun.
    Sign(Decision),
    /// Hide the entry. Nothing is signed or sent.
    Dismiss,
}
impl Question {
    /// The words that answer it.
    #[implements("FR-027-AC-6")]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Decide => "approve, deny or dismiss",
            Self::Continue(_) => "continue or dismiss",
        }
    }
    /// Read one typed line. Nothing but a whole word chooses.
    #[implements("FR-027-AC-6")]
    pub fn answer(self, line: &str) -> Option<Choice> {
        match (self, line.trim()) {
            (_, "dismiss") => Some(Choice::Dismiss),
            (Self::Decide, word) => Decision::ALL
                .into_iter()
                .find(|decision| decision.as_str() == word)
                .map(Choice::Sign),
            (Self::Continue(decision), "continue") => Some(Choice::Sign(decision)),
            (Self::Continue(_), _) => None,
        }
    }
}

/// The inbox of one home and one signer.
pub struct Inbox<'a> {
    directory: PathBuf,
    sessions: PathBuf,
    clock: &'a dyn ReceiverClock,
}
/// The decision a claim records, and its session.
type Chosen = (Decision, Claimed);

impl<'a> Inbox<'a> {
    /// The inbox of `home`, whose signing sessions are under `sessions`.
    pub fn new(home: &Path, sessions: &Path, clock: &'a dyn ReceiverClock) -> Self {
        Self {
            directory: home.join("inbox"),
            sessions: sessions.to_owned(),
            clock,
        }
    }
    fn sources_directory(&self) -> PathBuf {
        self.directory.join("sources")
    }
    fn entries_directory(&self) -> PathBuf {
        self.directory.join("entries")
    }
    fn lock(&self) -> Result<FileLock> {
        for directory in [
            self.directory.clone(),
            self.sources_directory(),
            self.entries_directory(),
        ] {
            private_dir(&directory, ErrorLayer::Session)?;
        }
        lock_file_within(&self.directory.join("lock"), ErrorLayer::Session, LOCK_WAIT)
    }

    fn source_path(&self, name: &Name) -> PathBuf {
        self.sources_directory().join(format!("{name}.json"))
    }
    fn read_source(&self, name: &Name) -> Result<Source> {
        let refused = |message| {
            Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                format!("source {name} {message}"),
            )
        };
        let path = self.source_path(name);
        if !path.try_exists().unwrap_or(true) {
            return Err(refused("is not configured"));
        }
        let source: Source = read_private(&path, ErrorLayer::Session)
            .and_then(|bytes| decode(&bytes, ErrorLayer::Session))
            .map_err(|_| refused("is corrupt or not private; remove it and add it again"))?;
        if source.version != RECORD_VERSION
            || &source.name != name
            || link::check_command(&source.command).is_err()
        {
            return Err(refused("is not a valid record; remove it and add it again"));
        }
        Ok(source)
    }
    fn write_source(&self, source: &Source) -> Result<()> {
        write(&self.source_path(&source.name), source)
    }
    /// Every configured source, by name.
    pub fn sources(&self) -> Result<Vec<Source>> {
        let _lock = self.lock()?;
        self.read_sources()
    }
    fn read_sources(&self) -> Result<Vec<Source>> {
        let storage = Error::io_at(ErrorLayer::Session);
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.sources_directory()).map_err(&storage)? {
            let name = entry.map_err(&storage)?.file_name();
            names.extend(
                name.to_str()
                    .and_then(|name| name.strip_suffix(".json"))
                    .and_then(|name| name.parse::<Name>().ok()),
            );
        }
        names.sort_unstable();
        names.iter().map(|name| self.read_source(name)).collect()
    }
    /// Let requests for `audience` in from the output of `command`.
    #[implements("FR-027-AC-4", "FR-027-AC-5")]
    pub fn add_source(&self, name: Name, audience: String, command: Vec<String>) -> Result<Source> {
        validate_atom(&audience)?;
        link::check_command(&command)?;
        let _lock = self.lock()?;
        let refused = |message| Error::new(ErrorCode::Policy, ErrorLayer::Session, message);
        if self.source_path(&name).try_exists().unwrap_or(true) {
            return Err(refused("a source of this name is already configured"));
        }
        if self.read_sources()?.len() >= MAX_SOURCES {
            return Err(refused("16 sources are already configured"));
        }
        let source = Source {
            version: RECORD_VERSION,
            name,
            audience,
            command,
            counted_after: 0,
        };
        self.write_source(&source)?;
        Ok(source)
    }
    /// Stop asking a source. Its entries stay, so adding it again lifts no limit.
    #[implements("FR-027-AC-5")]
    pub fn remove_source(&self, name: &Name) -> Result<Vec<Source>> {
        let _lock = self.lock()?;
        let path = self.source_path(name);
        if !path.try_exists().unwrap_or(true) {
            return Err(self.read_source(name).err().unwrap_or_else(|| {
                Error::new(
                    ErrorCode::Artifact,
                    ErrorLayer::Session,
                    "the source changed while it was being removed",
                )
            }));
        }
        remove_private(&path, ErrorLayer::Session)?;
        self.read_sources()
    }
    /// Start the hourly count of one source again.
    #[implements("FR-027-AC-5")]
    pub fn reset_source(&self, name: &Name) -> Result<Source> {
        let _lock = self.lock()?;
        let mut source = self.read_source(name)?;
        source.counted_after = self.clock.now()?;
        self.write_source(&source)?;
        Ok(source)
    }

    fn entry_path(&self, id: Uuid) -> PathBuf {
        self.entries_directory().join(format!("{id}.json"))
    }
    fn entry_lock_path(&self, id: Uuid) -> PathBuf {
        self.entries_directory().join(format!("{id}.lock"))
    }
    fn read_entry(&self, id: Uuid) -> Result<Entry> {
        let refused = || {
            Error::new(
                ErrorCode::Artifact,
                ErrorLayer::Session,
                format!("inbox entry {id} is absent, corrupt or not private"),
            )
        };
        let entry: Entry = read_private(&self.entry_path(id), ErrorLayer::Session)
            .and_then(|bytes| decode(&bytes, ErrorLayer::Session))
            .map_err(|_| refused())?;
        let purpose = entry.request.statement().fields().purpose.kind();
        if entry.version != RECORD_VERSION || purpose != PurposeKind::CliApproval {
            return Err(refused());
        }
        Ok(entry)
    }
    fn write_entry(&self, id: Uuid, entry: &Entry) -> Result<()> {
        write(&self.entry_path(id), entry)
    }
    /// Every entry, after removing those no limit needs any more.
    #[implements("FR-027-AC-5")]
    fn entries(&self, now: u64) -> Result<Vec<(Uuid, Entry)>> {
        let mut kept = Vec::new();
        for id in super::ids(&self.entries_directory())? {
            let entry = self.read_entry(id)?;
            let until = entry.deadline().max(entry.received_at).saturating_add(HOUR);
            if now < until || !self.remove_entry(id)? {
                kept.push((id, entry));
            }
        }
        Ok(kept)
    }
    /// Remove an entry nobody is being asked about.
    fn remove_entry(&self, id: Uuid) -> Result<bool> {
        let lock = match self.lock_entry(id) {
            Ok(lock) => lock,
            Err(error) if error.code == ErrorCode::Locked => return Ok(false),
            Err(error) => return Err(error),
        };
        remove_private(&self.entry_path(id), ErrorLayer::Session)?;
        drop(lock);
        remove_private(&self.entry_lock_path(id), ErrorLayer::Session)?;
        Ok(true)
    }
    fn lock_entry(&self, id: Uuid) -> Result<FileLock> {
        lock_file(&self.entry_lock_path(id), ErrorLayer::Session)
    }

    /// Which answer to `request` a session holds, if any. A crash before the
    /// session exists leaves no claim, so the person is asked again.
    #[implements("FR-027-AC-9")]
    fn chosen(&self, request: &Request) -> Result<Option<Chosen>> {
        for decision in Decision::ALL {
            let signed = decision.request(request)?;
            if let Some(claim) = claimed(&self.sessions, &digest(&signed.signing_bytes()?))? {
                return Ok(Some((decision, claim)));
            }
        }
        Ok(None)
    }
    /// Whether that session is verified. One in use elsewhere, archived or
    /// unreadable gives no answer, and must not hide other entries.
    fn verified(&self, claim: &Claimed) -> bool {
        match claim {
            Claimed::Live(id) => SessionView::read(&self.sessions, *id)
                .is_ok_and(|view| view.stage() == Stage::Sign(SignStage::Verified)),
            Claimed::Archived(_) => false,
        }
    }
    #[implements("FR-027-AC-7", "FR-027-AC-8", "FR-027-AC-9")]
    fn state(&self, entry: &Entry, now: u64) -> Result<EntryState> {
        if entry.delivery.is_some() {
            return Ok(EntryState::Delivered);
        }
        if entry.dismissed {
            return Ok(EntryState::Dismissed);
        }
        if !window_open(entry.request.statement(), now) {
            return Ok(EntryState::Expired);
        }
        Ok(match self.chosen(&entry.request)? {
            Some((_, claim)) if self.verified(&claim) => EntryState::Signed,
            Some(_) => EntryState::Signing,
            None if entry.listed => EntryState::Undecided,
            None => EntryState::Withdrawn,
        })
    }

    /// Ask every source once: send each its signed answers, note what it no
    /// longer lists, and let new requests in.
    #[implements("FR-027-AC-3", "FR-027-AC-5", "FR-027-AC-7", "FR-027-AC-8")]
    pub fn sync(&self, policy: &LocalPolicy) -> Result<Vec<SourceReport>> {
        let signer = &local_signer(policy)?;
        self.sources()?
            .iter()
            .map(|source| self.sync_source(source, signer))
            .collect()
    }
    fn sync_source(&self, source: &Source, signer: &PublicEnrollment) -> Result<SourceReport> {
        let mut report = SourceReport {
            source: source.name.clone(),
            reached: true,
            held_back: BTreeMap::new(),
        };
        let mut answer = self.undelivered(source)?;
        // Each run carries one answer; the first may carry none.
        loop {
            let (sent, response) = answer.unzip();
            let Ok(reply) = link::exchange(&source.command, response) else {
                report.reached = false;
                return Ok(report);
            };
            report.held_back = self.receive(source, signer, sent, &reply)?;
            if !reply.delivery().is_some_and(Delivery::is_final) {
                return Ok(report);
            }
            answer = self.undelivered(source)?;
            if answer.is_none() {
                return Ok(report);
            }
        }
    }
    /// One signed answer this source has not taken.
    #[implements("FR-027-AC-7")]
    fn undelivered(&self, source: &Source) -> Result<Option<(Uuid, Response)>> {
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        for (id, entry) in self.entries(now)? {
            if entry.source != source.name || self.state(&entry, now)? != EntryState::Signed {
                continue;
            }
            if let Some((_, Claimed::Live(session))) = self.chosen(&entry.request)? {
                let view = SessionView::read(&self.sessions, session)?;
                return Ok(Some((id, workflow::response(&view)?)));
            }
        }
        Ok(None)
    }
    /// Apply one reply. Each entry is one atomic write, and applying the same
    /// reply again changes nothing.
    #[implements(
        "FR-027-AC-4",
        "FR-027-AC-5",
        "FR-027-AC-7",
        "FR-027-AC-8",
        "FR-028-AC-8"
    )]
    fn receive(
        &self,
        source: &Source,
        signer: &PublicEnrollment,
        sent: Option<Uuid>,
        reply: &ExchangeReply,
    ) -> Result<BTreeMap<Held, usize>> {
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        let mut entries = self.entries(now)?;
        for (id, entry) in &mut entries {
            if entry.source != source.name {
                continue;
            }
            let before = entry.clone();
            entry.listed = reply.requests().contains(&entry.request);
            if sent == Some(*id) {
                entry.delivery = reply.delivery().filter(|delivery| delivery.is_final());
            }
            if *entry != before {
                self.write_entry(*id, entry)?;
            }
        }
        let mut held_back = BTreeMap::new();
        for request in reply.requests() {
            let known = entries
                .iter()
                .any(|(_, entry)| entry.source == source.name && entry.request == *request);
            if known {
                continue;
            }
            if let Some(held) = self.admission(source, signer, request, &entries, now)? {
                *held_back.entry(held).or_insert(0) += 1;
                continue;
            }
            let id = Uuid::new_v4();
            let entry = Entry {
                version: RECORD_VERSION,
                source: source.name.clone(),
                request: request.clone(),
                received_at: now,
                listed: true,
                dismissed: false,
                delivery: None,
            };
            self.write_entry(id, &entry)?;
            entries.push((id, entry));
        }
        Ok(held_back)
    }
    /// Why one new request stays at its source, if it does.
    #[implements("FR-027-AC-4", "FR-027-AC-5")]
    fn admission(
        &self,
        source: &Source,
        signer: &PublicEnrollment,
        request: &Request,
        entries: &[(Uuid, Entry)],
        now: u64,
    ) -> Result<Option<Held>> {
        let fields = request.statement().fields();
        let window = fields
            .expires_at
            .map(|end| end.saturating_sub(fields.issued_at));
        let undecided = || -> Result<usize> {
            let mut count = 0;
            for (_, entry) in entries {
                count += usize::from(
                    entry.source == source.name && self.state(entry, now)? == EntryState::Undecided,
                );
            }
            Ok(count)
        };
        Ok(if fields.purpose.kind() != PurposeKind::CliApproval {
            Some(Held::Purpose)
        } else if fields.audience != source.audience {
            Some(Held::Audience)
        } else if fields.principal != signer.principal() || fields.signers != signer.signers() {
            Some(Held::Signer)
        } else if window.is_none_or(|window| window > MAX_WINDOW) {
            Some(Held::WindowTooLong)
        } else if now < fields.issued_at {
            Some(Held::NotYetOpen)
        } else if !window_open(request.statement(), now) {
            Some(Held::ExpiredOnArrival)
        } else if entries.iter().any(|(_, entry)| entry.request == *request) {
            Some(Held::HeldElsewhere)
        } else if undecided()? >= MAX_UNDECIDED {
            Some(Held::UndecidedLimit)
        } else if self.admissions(source, entries, now)? >= MAX_ADMISSIONS {
            Some(Held::HourlyLimit)
        } else {
            None
        })
    }
    /// How many entries of the last hour count against a source: all but those
    /// the person approved, and those before a reset.
    #[implements("FR-027-AC-5")]
    fn admissions(&self, source: &Source, entries: &[(Uuid, Entry)], now: u64) -> Result<usize> {
        let mut count = 0;
        for (_, entry) in entries {
            if entry.source == source.name
                && entry.received_at > source.counted_after
                && entry.received_at.saturating_add(HOUR) > now
                && !matches!(self.chosen(&entry.request)?, Some((Decision::Approve, _)))
            {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Every entry with its state. Asks no source.
    pub fn list(&self) -> Result<Vec<EntryReport>> {
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        self.entries(now)?
            .into_iter()
            .map(|(id, entry)| {
                Ok(EntryReport {
                    entry: id,
                    state: self.state(&entry, now)?,
                    expires_at: entry.deadline(),
                    source: entry.source,
                })
            })
            .collect()
    }

    /// The one entry to ask the person about: a choice whose signing did not
    /// finish, else the oldest entry of the source with the fewest counted
    /// admissions. An entry another process is asking about is passed over.
    #[implements("FR-027-AC-5", "FR-027-AC-6", "FR-027-AC-9")]
    pub fn next(&self) -> Result<Option<Offer>> {
        let _lock = self.lock()?;
        let now = self.clock.now()?;
        let entries = self.entries(now)?;
        let sources = self.read_sources()?;
        let mut offers = Vec::new();
        let mut undecided = 0;
        for (id, entry) in &entries {
            let rank = match self.state(entry, now)? {
                // Signing goes on only while its source still waits.
                EntryState::Signing if entry.listed => 0,
                EntryState::Undecided => {
                    // A removed source is not asked again, nor for the person.
                    let Some(source) = sources.iter().find(|s| s.name == entry.source) else {
                        continue;
                    };
                    undecided += 1;
                    1 + self.admissions(source, &entries, now)?
                }
                EntryState::Signing
                | EntryState::Withdrawn
                | EntryState::Signed
                | EntryState::Delivered
                | EntryState::Dismissed
                | EntryState::Expired => continue,
            };
            offers.push((rank, entry.received_at, *id, entry));
        }
        offers.sort_unstable_by_key(|(rank, received_at, id, _)| (*rank, *received_at, *id));
        for (_, _, id, entry) in offers {
            let lock = match self.lock_entry(id) {
                Ok(lock) => lock,
                Err(error) if error.code == ErrorCode::Locked => continue,
                Err(error) => return Err(error),
            };
            let question = match self.chosen(&entry.request)? {
                None => Question::Decide,
                Some((decision, Claimed::Live(session)))
                    if SessionView::read(&self.sessions, session).is_ok() =>
                {
                    Question::Continue(decision)
                }
                // An archived, busy or unreadable session cannot go on from here.
                Some(_) => continue,
            };
            return Ok(Some(Offer {
                id,
                entry: entry.clone(),
                question,
                also_waiting: undecided - usize::from(question == Question::Decide),
                _lock: lock,
            }));
        }
        Ok(None)
    }
    /// Ask the offer's source again. `false` means the entry may no longer be
    /// signed. A source that cannot be reached withdraws nothing.
    #[implements("FR-027-AC-8")]
    fn still_offered(&self, offer: &Offer, signer: &PublicEnrollment) -> Result<bool> {
        let source = self
            .sources()?
            .into_iter()
            .find(|source| source.name == offer.entry.source);
        if let Some(source) = source {
            self.sync_source(&source, signer)?;
        }
        let _lock = self.lock()?;
        let entry = self.read_entry(offer.id)?;
        Ok(match self.state(&entry, self.clock.now()?)? {
            EntryState::Undecided => offer.question == Question::Decide,
            EntryState::Signing => entry.listed && offer.question != Question::Decide,
            EntryState::Withdrawn
            | EntryState::Signed
            | EntryState::Delivered
            | EntryState::Dismissed
            | EntryState::Expired => false,
        })
    }
    /// Open the session that signs `decision`: a new one, or the one an earlier
    /// attempt left. Once a session exists the other decision refuses. A caller
    /// that prompts at a terminal admits its prompts first.
    #[implements("FR-027-AC-8", "FR-027-AC-9", "FR-029-AC-1")]
    pub fn choose(
        &self,
        offer: &Offer,
        decision: Decision,
        tool: &OpenSsh,
        policy: &LocalPolicy,
    ) -> Result<Session> {
        let begun = match self.chosen(&offer.entry.request)? {
            None => None,
            Some((held, Claimed::Live(session))) if held == decision => Some(session),
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::Interrupted,
                    ErrorLayer::Session,
                    "this request already has a session for its answer; the choice is final",
                ))
            }
        };
        if !self.still_offered(offer, &local_signer(policy)?)? {
            return Err(Error::new(
                ErrorCode::Interrupted,
                ErrorLayer::Session,
                "the source no longer waits for this request; nothing was signed",
            ));
        }
        if let Some(session) = begun {
            return Session::open(&self.sessions, session);
        }
        workflow::import_request(
            &self.sessions,
            tool,
            policy,
            decision.request(&offer.entry.request)?,
        )
    }
    /// Hide the entry. It stays for the limits; nothing is signed or sent.
    #[implements("FR-027-AC-5", "FR-029-AC-5")]
    pub fn dismiss(&self, offer: Offer) -> Result<()> {
        let _lock = self.lock()?;
        let mut entry = self.read_entry(offer.id)?;
        entry.dismissed = true;
        self.write_entry(offer.id, &entry)
    }
}

/// The enrollment requests must name. A verifier policy cannot answer any.
#[implements("FR-027-AC-4")]
fn local_signer(policy: &LocalPolicy) -> Result<PublicEnrollment> {
    policy.snapshot()?;
    workflow::signer_enrollment(policy)
}

fn write(path: &Path, record: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(record).map_err(Error::json_at(ErrorLayer::Session))?;
    atomic_write(path, &bytes, ErrorLayer::Session)
}
