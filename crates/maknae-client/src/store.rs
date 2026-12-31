use crate::notice::Notice;
use crate::{Escaper, FixedText, Flow, Full};
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU64, Ordering};
use maknae_proto::TaskClose;

pub const BLOCK_BYTES: usize = 64 * 1024;
/// What a close or a notice is charged in the conversation, beside any text it carries.
pub const NOTICE_BYTES: usize = 64;
/// How many times a maximal prompt the cap holds for each of a report and a request.
pub const CAP_FACTOR: usize = 8;
/// Numbers the conversations; 0 is the dropped notice's.
static STORES: AtomicU64 = AtomicU64::new(1);
const CHAR_BYTES_MAX: usize = char::MAX.len_utf8();

/// The conversation cap for a host whose prompts are at most `prompt_ceiling`
/// bytes: room for [`CAP_FACTOR`] maximal reports and as many requests, in
/// [`BLOCK_BYTES`] blocks.
pub fn conversation_cap(prompt_ceiling: usize) -> usize {
    let one = blocks_for(CAP_FACTOR.saturating_mul(prompt_ceiling), BLOCK_BYTES);
    one.saturating_mul(2)
        .saturating_add(1)
        .saturating_mul(BLOCK_BYTES)
}

/// Blocks needed for `bytes` of text when every block may end in a character
/// that did not fit.
fn blocks_for(bytes: usize, block_bytes: usize) -> usize {
    bytes.div_ceil(block_bytes - (CHAR_BYTES_MAX - 1))
}

const ZEROS: &str = "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// What an entry puts in the blocks: its text, or bytes reserved for an entry with none.
#[derive(Clone, Copy)]
enum Content<'a> {
    Text(&'a str),
    Reserve(usize),
}

impl Content<'_> {
    fn len(self) -> usize {
        match self {
            Content::Text(text) => text.len(),
            Content::Reserve(bytes) => bytes,
        }
    }
}

/// Calls `each` with the runs of `content` written into one block each,
/// filling `room` first and then blocks of `block_bytes`, never splitting a
/// character; `true` marks a run that starts a new block.
fn split(
    content: Content<'_>,
    mut room: usize,
    block_bytes: usize,
    mut each: impl FnMut(bool, &str) -> Result<(), Full>,
) -> Result<(), Full> {
    let (mut at, mut fresh) = (0, false);
    while at < content.len() {
        let run = match content {
            Content::Text(text) => &text[at..at + text[at..].floor_char_boundary(room)],
            Content::Reserve(bytes) => &ZEROS[..room.min(bytes - at).min(ZEROS.len())],
        };
        if run.is_empty() {
            room = block_bytes;
            fresh = true;
            continue;
        }
        each(fresh, run)?;
        fresh = false;
        room -= run.len();
        at += run.len();
    }
    Ok(())
}

/// An entry of one [`Conversation`]; no other conversation has it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct EntryId {
    store: u64,
    n: u64,
}

impl EntryId {
    /// The `earlier output dropped` line, shown above the oldest entry.
    pub const DROPPED_NOTICE: EntryId = EntryId { store: 0, n: 0 };

    pub fn get(self) -> u64 {
        self.n
    }
}

/// An index into the session's agent list; `Who(0)` in line mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Who(pub u16);

/// What an entry is. Only a request, a report and a note have text.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Body {
    /// What the person entered; `add_to` names the task it adds to.
    Request {
        add_to: Option<u32>,
    },
    /// The agent's report.
    Report {
        task: u32,
        away: bool,
    },
    /// The kernel's close of a task; the agent's text is never kept.
    Closed {
        task: u32,
        away: bool,
        close: TaskClose,
    },
    Notice(Notice),
    /// A line the front end wrote.
    Note,
}

impl Body {
    /// An entry the conversation may not drop before it is seen.
    fn kept_until_seen(&self) -> bool {
        match self {
            Body::Report { .. } | Body::Closed { .. } => true,
            Body::Request { .. } | Body::Notice(_) | Body::Note => false,
        }
    }
}

struct Entry {
    id: EntryId,
    who: Option<Who>,
    body: Body,
    block: u64,
    offset: usize,
    len: usize,
    seen: bool,
}

/// The conversation's text as it was said, in fixed-size zeroizing blocks
/// allocated as content arrives. Dropping it wipes every block.
pub struct Conversation {
    store: u64,
    blocks: VecDeque<FixedText>,
    base: u64,
    block_bytes: usize,
    max_blocks: usize,
    entries: VecDeque<Entry>,
    next_id: u64,
    dropped: bool,
}

impl core::fmt::Debug for Conversation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Conversation")
            .field("entries", &self.entries.len())
            .field("blocks", &self.blocks.len())
            .field("max_blocks", &self.max_blocks)
            .finish()
    }
}

impl Conversation {
    /// `block_bytes` below the longest character is raised to it, so every
    /// character fits a block.
    pub fn new(cap_bytes: usize, block_bytes: usize) -> Self {
        let block_bytes = block_bytes.max(CHAR_BYTES_MAX);
        Self {
            store: STORES.fetch_add(1, Ordering::Relaxed),
            blocks: VecDeque::new(),
            base: 0,
            block_bytes,
            max_blocks: cap_bytes / block_bytes,
            entries: VecDeque::new(),
            next_id: 1,
            dropped: false,
        }
    }

    pub fn for_prompt_ceiling(prompt_ceiling: usize) -> Self {
        Self::new(conversation_cap(prompt_ceiling), BLOCK_BYTES)
    }

    pub(crate) fn push_request(
        &mut self,
        who: Who,
        add_to: Option<u32>,
        text: &str,
    ) -> Result<EntryId, Full> {
        self.push(Some(who), Body::Request { add_to }, Content::Text(text))
    }

    pub(crate) fn push_report(
        &mut self,
        who: Who,
        task: u32,
        away: bool,
        text: &str,
    ) -> Result<EntryId, Full> {
        self.push(Some(who), Body::Report { task, away }, Content::Text(text))
    }

    pub(crate) fn push_closed(
        &mut self,
        who: Who,
        task: u32,
        away: bool,
        close: TaskClose,
    ) -> Result<EntryId, Full> {
        let body = Body::Closed { task, away, close };
        self.push(Some(who), body, Content::Reserve(NOTICE_BYTES))
    }

    pub(crate) fn push_notice(
        &mut self,
        who: Option<Who>,
        notice: &Notice,
    ) -> Result<EntryId, Full> {
        let charge = NOTICE_BYTES.saturating_add(notice.untrusted_len());
        self.push(who, Body::Notice(notice.clone()), Content::Reserve(charge))
    }

    pub fn push_note(&mut self, text: &str) -> Result<EntryId, Full> {
        self.push(None, Body::Note, Content::Text(text))
    }

    /// Stores the entry, dropping the oldest entries to make room. `Full`, with
    /// nothing changed, when that would drop a report or close not yet seen or
    /// the entry does not fit the cap at all.
    fn push(
        &mut self,
        who: Option<Who>,
        body: Body,
        content: Content<'_>,
    ) -> Result<EntryId, Full> {
        let with_tail = self.blocks_needed(content, self.tail_room());
        let fresh = self.blocks_needed(content, 0);
        let drop = self.plan(|all_dropped| if all_dropped { fresh } else { with_tail })?;
        self.drop_oldest(drop);

        let id = self.id(self.next_id);
        let mut start = None;
        let (room, block_bytes) = (self.tail_room(), self.block_bytes);
        split(content, room, block_bytes, |fresh, run| {
            if fresh {
                self.blocks.push_back(FixedText::with_capacity(block_bytes));
            }
            let block_index = self.blocks.len() - 1;
            let block = &mut self.blocks[block_index];
            start.get_or_insert((self.base + block_index as u64, block.len()));
            block.push_str(run)
        })?;
        let (block, offset) = start.unwrap_or_else(|| self.end_position());
        self.next_id += 1;
        let len = match content {
            Content::Text(text) => text.len(),
            Content::Reserve(_) => 0,
        };
        self.entries.push_back(Entry {
            id,
            who,
            body,
            block,
            offset,
            len,
            seen: false,
        });
        Ok(id)
    }

    fn id(&self, n: u64) -> EntryId {
        EntryId {
            store: self.store,
            n,
        }
    }

    /// Marks the entries from `first` to `last` seen; a range that holds no
    /// entry marks nothing.
    pub fn seen(&mut self, first: EntryId, last: EntryId) {
        let Some(oldest) = self.first() else {
            return;
        };
        if first.store != self.store || last.store != self.store || last.n < oldest.n {
            return;
        }
        let from = first.n.saturating_sub(oldest.n);
        let to = last.n - oldest.n;
        for at in from..=to {
            match usize::try_from(at)
                .ok()
                .and_then(|at| self.entries.get_mut(at))
            {
                Some(entry) => entry.seen = true,
                None => return,
            }
        }
    }

    /// Whether storing `incoming` bytes could drop a report not yet seen, or
    /// could not be stored at all.
    pub fn would_drop_unseen(&self, incoming: usize) -> bool {
        let with_tail = blocks_for(incoming.saturating_sub(self.tail_room()), self.block_bytes);
        let fresh = blocks_for(incoming, self.block_bytes);
        self.plan(|all_dropped| if all_dropped { fresh } else { with_tail })
            .is_err()
    }

    fn tail_room(&self) -> usize {
        self.blocks.back().map_or(0, FixedText::room)
    }

    fn end_position(&self) -> (u64, usize) {
        match self.blocks.back() {
            Some(last) => (self.base + self.blocks.len() as u64 - 1, last.len()),
            None => (self.base, 0),
        }
    }

    fn blocks_needed(&self, content: Content<'_>, room: usize) -> usize {
        let mut needed = 0;
        let _ = split(content, room, self.block_bytes, |fresh, _| {
            needed += usize::from(fresh);
            Ok(())
        });
        needed
    }

    /// How many of the oldest entries must go for `needed` more blocks, given
    /// whether every block has gone.
    fn plan(&self, needed: impl Fn(bool) -> usize) -> Result<usize, Full> {
        for drop in 0..=self.entries.len() {
            if drop > 0 {
                let gone = &self.entries[drop - 1];
                if gone.body.kept_until_seen() && !gone.seen {
                    return Err(Full);
                }
            }
            let kept = self.entries.get(drop).map_or(0, |next| {
                self.blocks.len() - (next.block - self.base) as usize
            });
            if kept + needed(kept == 0) <= self.max_blocks {
                return Ok(drop);
            }
        }
        Err(Full)
    }

    fn drop_oldest(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        self.entries.drain(..count);
        self.dropped = true;
        let keep_from = self
            .entries
            .front()
            .map_or(self.base + self.blocks.len() as u64, |e| e.block);
        for mut block in self.blocks.drain(..(keep_from - self.base) as usize) {
            block.clear();
        }
        self.base = keep_from;
    }

    pub fn dropped_earlier(&self) -> bool {
        self.dropped
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn first(&self) -> Option<EntryId> {
        self.entries.front().map(|e| e.id)
    }

    pub fn last(&self) -> Option<EntryId> {
        self.entries.back().map(|e| e.id)
    }

    pub fn next(&self, id: EntryId) -> Option<EntryId> {
        self.entry(EntryId {
            n: id.n.checked_add(1)?,
            ..id
        })
        .map(|e| e.id)
    }

    pub fn prev(&self, id: EntryId) -> Option<EntryId> {
        self.entry(EntryId {
            n: id.n.checked_sub(1)?,
            ..id
        })
        .map(|e| e.id)
    }

    pub fn has(&self, id: EntryId) -> bool {
        self.entry(id).is_some()
    }

    /// `None` for a note, a session-wide notice and an id not held.
    pub fn who(&self, id: EntryId) -> Option<Who> {
        self.entry(id).and_then(|e| e.who)
    }

    pub fn body(&self, id: EntryId) -> Option<Body> {
        self.entry(id).map(|e| e.body.clone())
    }

    pub fn is_seen(&self, id: EntryId) -> Option<bool> {
        self.entry(id).map(|e| e.seen)
    }

    /// Whether the entry was seen. One no longer held was, because an unseen
    /// report or close is never dropped; one this store never gave out was not.
    pub(crate) fn was_seen(&self, id: EntryId) -> bool {
        self.is_seen(id)
            .unwrap_or(id.store == self.store && id.n < self.next_id)
    }

    /// The bytes of the entry's text; none for an id no entry has.
    pub fn text_len(&self, id: EntryId) -> usize {
        self.entry(id).map_or(0, |e| e.len)
    }

    /// Hands the entry's text from byte `from` to `to`, one piece for each
    /// block it touches, until `to` says stop. A `from` inside a character or
    /// past the end reads nothing.
    pub fn read(&self, id: EntryId, from: usize, to: &mut dyn Escaper) {
        let Some(entry) = self.entry(id) else {
            return;
        };
        let (mut skip, mut left, mut offset) = (from, entry.len, entry.offset);
        let Ok(mut at) = usize::try_from(entry.block - self.base) else {
            return;
        };
        while left > 0 {
            let Some(block) = self.blocks.get(at) else {
                return;
            };
            let text = block.as_str();
            let Some(piece) = text.get(offset..text.len().min(offset + left)) else {
                return;
            };
            left -= piece.len();
            at += 1;
            offset = 0;
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            let Some(piece) = piece.get(skip..) else {
                return;
            };
            skip = 0;
            if to.raw(piece) == Flow::Stop {
                return;
            }
        }
    }

    fn entry(&self, id: EntryId) -> Option<&Entry> {
        let first = self.entries.front()?.id;
        if id.store != self.store {
            return None;
        }
        self.entries
            .get(usize::try_from(id.n.checked_sub(first.n)?).ok()?)
    }

    /// Entries after `id` not yet seen.
    pub fn unseen_after(&self, id: EntryId) -> u32 {
        let count = self
            .entries
            .iter()
            .rev()
            .take_while(|e| e.id > id)
            .filter(|e| !e.seen)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    #[cfg(test)]
    fn block_count(&self) -> usize {
        self.blocks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Who = Who(0);

    struct Pieces {
        pieces: Vec<String>,
        answer: Flow,
    }

    impl Escaper for Pieces {
        fn raw(&mut self, piece: &str) -> Flow {
            self.pieces.push(piece.to_string());
            self.answer
        }
    }

    fn pieces(c: &Conversation, id: EntryId, from: usize) -> Vec<String> {
        let mut to = Pieces {
            pieces: Vec::new(),
            answer: Flow::More,
        };
        c.read(id, from, &mut to);
        to.pieces
    }

    fn text(c: &Conversation, id: EntryId) -> String {
        pieces(c, id, 0).concat()
    }

    #[test]
    fn an_entry_keeps_who_it_was_pushed_for() {
        let mut c = Conversation::new(64 * 8, 64);
        let three = Who(3);
        let request = c.push_request(three, Some(1), "more").unwrap();
        let report = c.push_report(three, 1, false, "done").unwrap();
        let close = c.push_closed(three, 1, false, TaskClose::Stopped).unwrap();
        let said = c.push_notice(Some(three), &Notice::NoTasks).unwrap();
        for id in [request, report, close, said] {
            assert_eq!(c.who(id), Some(three), "{id:?}");
        }
        let note = c.push_note("a line").unwrap();
        let session_wide = c.push_notice(None, &Notice::NoTasks).unwrap();
        for id in [note, session_wide, c.id(session_wide.n + 1)] {
            assert_eq!(c.who(id), None, "{id:?}");
        }
        assert_eq!(Conversation::new(64 * 8, 64).who(request), None);
        c.seen(request, session_wide);
        c.push_note(&"n".repeat(64 * 8)).unwrap();
        assert!(!c.has(request));
        assert_eq!(c.who(request), None);
    }

    #[test]
    fn an_id_not_yet_given_out_was_not_seen() {
        let mut c = Conversation::new(1 << 10, 64);
        assert!(!c.was_seen(c.id(1)));
        let id = c.push_note("a").unwrap();
        c.seen(id, id);
        assert!(c.was_seen(id));
        assert!(!c.was_seen(c.id(id.n + 1)));
    }

    #[test]
    fn the_cap_holds_a_maximal_report_and_a_maximal_request_at_the_worst_expansion() {
        let ceiling = 16_777_216;
        let cap = conversation_cap(ceiling);
        let blocks = cap / BLOCK_BYTES;
        assert_eq!(cap % BLOCK_BYTES, 0);
        let one = blocks_for(CAP_FACTOR * ceiling, BLOCK_BYTES);
        assert!(blocks > 2 * one, "{blocks} {one}");
        assert!(one * (BLOCK_BYTES - (CHAR_BYTES_MAX - 1)) >= CAP_FACTOR * ceiling);
        assert_eq!(blocks_for(0, 64), 0);
        assert_eq!(blocks_for(61, 64), 1);
        assert_eq!(blocks_for(62, 64), 2);
    }

    #[test]
    fn one_maximal_hostile_report_fits_the_cap() {
        let ceiling = 16_777_216;
        let mut c = Conversation::for_prompt_ceiling(ceiling);
        assert_eq!(c.block_count(), 0);
        let req = c.push_request(ME, None, "do the thing").unwrap();
        let hostile = "\u{1b}".repeat(ceiling);
        assert!(!c.would_drop_unseen(hostile.len()));
        let report = c.push_report(ME, 1, false, &hostile).unwrap();
        drop(hostile);
        assert_eq!(c.first(), Some(req));
        assert_eq!(c.text_len(report), ceiling);
        assert!(!c.would_drop_unseen(CAP_FACTOR * ceiling));
        assert!(c.would_drop_unseen(CAP_FACTOR * ceiling * 2));
    }

    #[test]
    fn small_entries_share_a_block_and_a_large_one_spans_blocks_without_splitting_a_piece() {
        let mut c = Conversation::new(64 * 8, 64);
        assert!(!c.has(EntryId::DROPPED_NOTICE));
        assert!(!c.has(c.id(1)));
        let a = c.push_request(ME, None, "hello").unwrap();
        assert!(!c.is_empty());
        assert!(c.has(a));
        assert!(!c.has(c.id(a.n + 1)));
        assert_eq!(
            format!("{c:?}"),
            "Conversation { entries: 1, blocks: 1, max_blocks: 8 }"
        );
        let b = c.push_note("#1 submitted").unwrap();
        assert_eq!(c.block_count(), 1);
        let long = "가나다\u{1b}".repeat(10);
        let l = c.push_report(ME, 1, false, &long).unwrap();
        assert_eq!(text(&c, a), "hello");
        assert_eq!(text(&c, b), "#1 submitted");
        assert!(pieces(&c, l, 0).len() > 1);
        assert_eq!(text(&c, l), long);
        assert_eq!(
            c.body(l),
            Some(Body::Report {
                task: 1,
                away: false
            })
        );
        assert_eq!(c.is_seen(l), Some(false));
        assert!(c.blocks.iter().all(|b| b.capacity() == 64));
    }

    #[test]
    fn the_oldest_seen_entry_is_wiped_and_dropped_first() {
        let mut c = Conversation::new(64 * 4, 64);
        let ids: Vec<EntryId> = (0..4)
            .map(|i| {
                c.push_report(ME, 1, false, &format!("{i}").repeat(64))
                    .unwrap()
            })
            .collect();
        assert_eq!(c.block_count(), 4);
        assert!(!c.dropped_earlier());
        c.seen(ids[0], ids[3]);
        let ptrs: Vec<*const u8> = c.blocks.iter().map(|b| b.as_str().as_ptr()).collect();
        let next = c.push_report(ME, 1, false, &"n".repeat(64)).unwrap();
        assert!(c.dropped_earlier());
        assert_eq!(c.first(), Some(ids[1]));
        assert_eq!(c.is_seen(ids[0]), None);
        assert!(!c.has(ids[0]));
        assert!(c.has(ids[1]));
        assert_eq!(c.block_count(), 4);
        let kept: Vec<*const u8> = c.blocks.iter().map(|b| b.as_str().as_ptr()).collect();
        assert_eq!(&kept[..3], &ptrs[1..]);
        assert_eq!(text(&c, ids[1]), "1".repeat(64));
        assert_eq!(text(&c, next), "n".repeat(64));
        let two = c.push_note(&"t".repeat(120)).unwrap();
        assert_eq!(c.first(), Some(ids[3]));
        assert_eq!(text(&c, ids[3]), "3".repeat(64));
        assert_eq!(text(&c, two), "t".repeat(120));
        assert_eq!(c.block_count(), 4);
    }

    #[test]
    fn a_full_store_stops_collecting_rather_than_drop_an_unseen_report() {
        let mut c = Conversation::new(64 * 4, 64);
        let ids: Vec<EntryId> = (0..4)
            .map(|i| {
                c.push_report(ME, 1, false, &format!("{i}").repeat(64))
                    .unwrap()
            })
            .collect();
        assert!(c.would_drop_unseen(1));
        assert_eq!(c.push_report(ME, 1, false, "late"), Err(Full));
        assert_eq!(c.push_note("late"), Err(Full));
        assert_eq!(c.first(), Some(ids[0]));
        assert_eq!(c.last(), Some(ids[3]));
        assert!(!c.dropped_earlier());
        assert_eq!(text(&c, ids[0]), "0".repeat(64));
        c.seen(ids[0], ids[0]);
        assert!(!c.would_drop_unseen(50));
        assert!(c.would_drop_unseen(120));
        let late = c.push_report(ME, 1, false, "late").unwrap();
        assert_eq!(c.first(), Some(ids[1]));
        assert_eq!(text(&c, late), "late");
    }

    #[test]
    fn unseen_requests_and_notices_may_be_dropped() {
        let mut c = Conversation::new(64 * 2, 64);
        c.push_request(ME, None, &"r".repeat(60)).unwrap();
        c.push_note(&"n".repeat(60)).unwrap();
        assert!(!c.would_drop_unseen(60));
        let x = c.push_request(ME, None, &"x".repeat(120)).unwrap();
        assert_eq!(c.first(), Some(x));
        assert_eq!(c.block_count(), 2);
    }

    #[test]
    fn a_kept_tail_block_takes_the_start_of_the_next_entry() {
        let mut c = Conversation::new(64 * 2, 64);
        let a = c.push_report(ME, 1, false, &"a".repeat(64)).unwrap();
        c.seen(a, a);
        let b = c.push_note(&"b".repeat(10)).unwrap();
        let next = c.push_note(&"c".repeat(100)).unwrap();
        assert_eq!(c.first(), Some(b));
        assert_eq!(text(&c, b), "b".repeat(10));
        assert_eq!(text(&c, next), "c".repeat(100));
        assert_eq!(c.block_count(), 2);
    }

    #[test]
    fn once_every_block_would_go_the_entry_is_counted_from_a_fresh_block() {
        let mut c = Conversation::new(64 * 2, 64);
        let a = c.push_report(ME, 1, false, &"a".repeat(64)).unwrap();
        c.seen(a, a);
        c.push_note(&"b".repeat(10)).unwrap();
        assert_eq!(c.push_note(&"c".repeat(130)), Err(Full));
        assert_eq!(c.first(), Some(a));
        assert_eq!(c.block_count(), 2);
    }

    #[test]
    fn an_empty_entry_sits_at_the_end_of_the_last_block() {
        let mut c = Conversation::new(64 * 3, 64);
        let a = c.push_report(ME, 1, false, &"a".repeat(64)).unwrap();
        let b = c.push_report(ME, 1, false, &"b".repeat(128)).unwrap();
        c.seen(a, b);
        let empty = c.push_note("").unwrap();
        let f = c.push_note(&"f".repeat(128)).unwrap();
        assert_eq!(c.first(), Some(empty));
        assert_eq!(text(&c, empty), "");
        assert_eq!(text(&c, f), "f".repeat(128));
        assert_eq!(c.block_count(), 3);
    }

    #[test]
    fn an_entry_larger_than_the_cap_is_refused_even_when_empty() {
        let mut c = Conversation::new(64 * 2, 64);
        assert_eq!(c.push_report(ME, 1, false, &"a".repeat(129)), Err(Full));
        assert!(c.is_empty());
        assert_eq!(c.block_count(), 0);
        assert!(c.would_drop_unseen(129));
    }

    #[test]
    fn mark_seen_marks_only_the_range() {
        let mut c = Conversation::new(64 * 4, 64);
        let ids: Vec<EntryId> = (0..4)
            .map(|_| c.push_report(ME, 1, false, "r").unwrap())
            .collect();
        c.seen(ids[1], ids[2]);
        let seen: Vec<bool> = ids.iter().map(|&i| c.is_seen(i).unwrap()).collect();
        assert_eq!(seen, [false, true, true, false]);
        c.seen(c.id(90), c.id(99));
    }

    #[test]
    fn a_read_from_inside_a_character_or_past_the_end_gives_nothing() {
        let mut c = Conversation::new(64 * 4, 8);
        let id = c.push_report(ME, 1, false, "ab가나다").unwrap();
        assert_eq!(pieces(&c, id, 0), ["ab가나", "다"]);
        assert_eq!(pieces(&c, id, 2), ["가나", "다"]);
        assert_eq!(pieces(&c, id, 5), ["나", "다"]);
        assert_eq!(pieces(&c, id, 8), ["다"]);
        assert!(pieces(&c, id, 3).is_empty());
        assert!(pieces(&c, id, 6).is_empty());
        assert!(pieces(&c, id, 9).is_empty());
        assert_eq!(c.text_len(id), 11);
        assert!(pieces(&c, id, 11).is_empty());
        assert!(pieces(&c, id, 12).is_empty());
        assert!(pieces(&c, c.id(id.n + 1), 0).is_empty());
        assert_eq!(c.text_len(c.id(id.n + 1)), 0);
    }

    #[test]
    fn a_read_stops_when_the_escaper_says_stop() {
        let mut c = Conversation::new(64 * 4, 64);
        let id = c.push_report(ME, 1, false, &"s".repeat(200)).unwrap();
        assert_eq!(pieces(&c, id, 0).len(), 4);
        let mut stop = Pieces {
            pieces: Vec::new(),
            answer: Flow::Stop,
        };
        c.read(id, 0, &mut stop);
        assert_eq!(stop.pieces, ["s".repeat(64)]);
    }

    #[test]
    fn seen_ignores_a_reversed_range_and_ids_no_entry_has() {
        let mut c = Conversation::new(64 * 2, 64);
        let gone = c.push_request(ME, None, &"g".repeat(64)).unwrap();
        let ids: Vec<EntryId> = (0..3)
            .map(|_| c.push_note(&"n".repeat(30)).unwrap())
            .collect();
        assert!(!c.has(gone));
        let unseen = |c: &Conversation| ids.iter().all(|&i| c.is_seen(i) == Some(false));
        c.seen(ids[2], ids[0]);
        assert!(unseen(&c));
        c.seen(gone, gone);
        assert!(unseen(&c));
        c.seen(c.id(ids[2].n + 1), c.id(ids[2].n + 9));
        assert!(unseen(&c));
        c.seen(gone, ids[0]);
        assert_eq!(c.is_seen(ids[0]), Some(true));
        assert_eq!(c.is_seen(ids[1]), Some(false));
    }

    #[test]
    fn a_block_too_small_for_a_character_is_raised_to_hold_one() {
        let mut c = Conversation::new(16, 1);
        assert!(!c.would_drop_unseen(1));
        let id = c.push_report(ME, 1, false, "가나").unwrap();
        assert_eq!(pieces(&c, id, 0), ["가", "나"]);
        assert!(!c.would_drop_unseen(1));
        assert!(c.would_drop_unseen(1000));
    }

    #[test]
    fn the_store_never_marks_an_entry_seen_itself() {
        let mut c = Conversation::new(64 * 2, 64);
        for n in 0..6 {
            c.push_request(ME, None, &"r".repeat(50 + n)).unwrap();
            c.push_note(&"n".repeat(30)).unwrap();
        }
        c.push_report(ME, 1, false, "the report").unwrap();
        assert!(c.dropped_earlier());
        let mut at = c.first();
        let mut count = 0;
        while let Some(id) = at {
            assert_eq!(c.is_seen(id), Some(false), "{id:?}");
            count += 1;
            at = c.next(id);
        }
        assert!(count >= 2, "{count}");
    }

    #[test]
    fn a_close_not_yet_seen_is_never_dropped() {
        let mut c = Conversation::new(64 * 2, 64);
        let close = c.push_closed(ME, 1, false, TaskClose::Dropped).unwrap();
        assert_eq!(c.text_len(close), 0);
        assert!(pieces(&c, close, 0).is_empty());
        assert!(!c.would_drop_unseen(61));
        assert!(c.would_drop_unseen(62));
        assert_eq!(c.push_note(&"n".repeat(100)), Err(Full));
        assert_eq!(c.first(), Some(close));
        c.seen(close, close);
        let note = c.push_note(&"n".repeat(100)).unwrap();
        assert_eq!(c.first(), Some(note));
    }

    #[test]
    fn a_notice_is_charged_for_the_text_it_carries() {
        use crate::{Reason, Subject, Unbound, Untrusted};
        let host = |n: usize| {
            Notice::NotBound(Unbound {
                subject: Subject::Host(Untrusted::from("h".repeat(n).as_str())),
                reason: Reason::UnknownServer,
            })
        };
        let mut c = Conversation::new(3 * 64, 64);
        let report = c.push_report(ME, 1, false, &"r".repeat(64)).unwrap();
        assert_eq!(c.push_notice(None, &host(65)), Err(Full));
        let notice = c.push_notice(None, &host(64)).unwrap();
        assert_eq!(c.text_len(notice), 0);
        assert_eq!(c.first(), Some(report));
    }

    #[test]
    fn a_notice_longer_than_a_block_takes_only_what_it_is_charged() {
        use crate::book::Failure;
        use crate::Untrusted;
        let mut c = Conversation::new(4 * 128, 128);
        let why = Untrusted::from("w".repeat(100).as_str());
        c.push_notice(None, &Notice::ReadFailed(Failure::NotSent(why)))
            .unwrap();
        assert_eq!(c.block_count(), 2);
        c.push_note(&"n".repeat(2 * 128 - 100 - NOTICE_BYTES))
            .unwrap();
        assert_eq!(c.block_count(), 2);
        c.push_note("n").unwrap();
        assert_eq!(c.block_count(), 3);
    }
}
