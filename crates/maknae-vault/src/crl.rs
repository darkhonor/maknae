//! The kernel's revocation list, one per process, shared by every trust it is attached to. No CA
//! signs it: a holder takes it only from a kernel it has authenticated.
use crate::VaultError;
use arc_swap::ArcSwapOption;
use maknae_proto::component::SIGNED_GRAPH_MAX;
use maknae_proto::CERT_SERIAL_MAX_BYTES;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::watch;

pub const CRL_MAX_BYTES: usize = 5 * 1024 * 1024;

struct Listed {
    bytes: Arc<[u8]>,
    serials: BTreeSet<Box<[u8]>>,
}

pub struct Crl {
    list: ArcSwapOption<Listed>,
    changed: watch::Sender<u64>,
}

impl std::fmt::Debug for Crl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crl")
            .field("listed", &self.entries())
            .finish()
    }
}

fn refused(why: &'static str) -> VaultError {
    VaultError::RevocationList(why)
}

/// The list of `serials`: their count as four bytes, big-endian, then each once, in order, as
/// one length byte and the serial in [`maknae_proto::cert_serial`]'s form. A serial with no
/// such form names no leaf and is left out.
pub fn encode_list<'a>(serials: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let entries: BTreeSet<&[u8]> = serials
        .into_iter()
        .filter_map(maknae_proto::cert_serial)
        .collect();
    let mut list = u32::try_from(entries.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    for serial in entries {
        list.push(serial.len() as u8);
        list.extend_from_slice(serial);
    }
    list
}

fn serials_of(list: &[u8]) -> Result<BTreeSet<Box<[u8]>>, VaultError> {
    let (count, mut rest) = list
        .split_first_chunk::<4>()
        .ok_or_else(|| refused("shorter than its count"))?;
    let mut serials: BTreeSet<Box<[u8]>> = BTreeSet::new();
    for _ in 0..u32::from_be_bytes(*count) {
        let (&len, after) = rest
            .split_first()
            .ok_or_else(|| refused("fewer entries than its count"))?;
        let len = usize::from(len);
        if !(1..=CERT_SERIAL_MAX_BYTES).contains(&len) {
            return Err(refused("an entry's length is not 1 to 20"));
        }
        let (serial, after) = after
            .split_at_checked(len)
            .ok_or_else(|| refused("an entry is cut short"))?;
        if serial[0] == 0 {
            return Err(refused("an entry begins with a zero byte"));
        }
        if serials.last().is_some_and(|last| **last >= *serial) {
            return Err(refused("entries out of order or repeated"));
        }
        serials.insert(serial.into());
        rest = after;
    }
    match rest {
        [] => Ok(serials),
        _ => Err(refused("bytes after the last entry")),
    }
}

impl Crl {
    pub fn none() -> Arc<Self> {
        Arc::new(Self {
            list: ArcSwapOption::empty(),
            changed: watch::Sender::new(0),
        })
    }

    /// Replaces the list with `list`, in [`encode_list`]'s form. A refusal keeps the list as it
    /// was. Nothing in it says who made it: the caller vouches that the kernel sent it.
    pub fn install(&self, list: &[u8]) -> Result<(), VaultError> {
        if list.len() > CRL_MAX_BYTES {
            return Err(refused("over its size cap"));
        }
        let serials = serials_of(list)?;
        if self.bytes().is_some_and(|held| *held == *list) {
            return Ok(());
        }
        self.list.store(Some(Arc::new(Listed {
            bytes: list.into(),
            serials,
        })));
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        Ok(())
    }

    /// Whether the list held names `serial`, in [`maknae_proto::cert_serial`]'s form.
    pub fn lists(&self, serial: &[u8]) -> bool {
        self.list
            .load()
            .as_ref()
            .is_some_and(|listed| listed.serials.contains(serial))
    }

    pub fn changed(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// How many leaves the list held names, if one is held.
    pub fn entries(&self) -> Option<usize> {
        self.list.load().as_ref().map(|listed| listed.serials.len())
    }

    pub fn bytes(&self) -> Option<Arc<[u8]>> {
        self.list
            .load()
            .as_ref()
            .map(|listed| Arc::clone(&listed.bytes))
    }
}

#[derive(Debug)]
struct Gathering {
    next: u32,
    bytes: Vec<u8>,
}

/// A list arriving in parts on one session.
#[derive(Debug, Default)]
pub struct CrlParts(Option<Gathering>);

impl CrlParts {
    /// Part 0 starts a list. A part out of order, or one that takes the list past
    /// [`CRL_MAX_BYTES`], drops what was gathered. The last part returns the whole list.
    pub fn push(&mut self, index: u32, last: bool, bytes: &[u8]) -> Option<Vec<u8>> {
        gather(&mut self.0, CRL_MAX_BYTES, index, last, bytes)
    }
}

/// A signed graph arriving in parts on one session.
#[derive(Debug, Default)]
pub struct GraphParts(Option<Gathering>);

impl GraphParts {
    /// As [`CrlParts::push`], up to one signed graph's frame.
    pub fn push(&mut self, index: u32, last: bool, bytes: &[u8]) -> Option<Vec<u8>> {
        gather(&mut self.0, 4 + SIGNED_GRAPH_MAX, index, last, bytes)
    }
}

fn gather(
    held: &mut Option<Gathering>,
    cap: usize,
    index: u32,
    last: bool,
    bytes: &[u8],
) -> Option<Vec<u8>> {
    if index == 0 {
        *held = Some(Gathering {
            next: 0,
            bytes: Vec::new(),
        });
    }
    let mut gathering = held.take()?;
    if gathering.next != index || gathering.bytes.len() + bytes.len() > cap {
        return None;
    }
    gathering.bytes.extend_from_slice(bytes);
    if last {
        return Some(gathering.bytes);
    }
    gathering.next = index.wrapping_add(1);
    *held = Some(gathering);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &[u8] = &[0x11; 20];
    const B: &[u8] = &[0x22, 0x01];
    const C: &[u8] = &[0x7f];

    #[test]
    fn a_list_round_trips_in_order_without_repeats() {
        let list = encode_list([C, A, B, A, &[0, 0, 0x22, 0x01][..]]);
        assert_eq!(list, [&[0, 0, 0, 3, 20][..], A, &[2], B, &[1], C,].concat());
        assert_eq!(encode_list([]), [0, 0, 0, 0]);
        assert_eq!(
            encode_list([&[0u8; 3][..], &[0x05; 21][..], &[][..]]),
            [0, 0, 0, 0],
            "a serial with no form names no leaf"
        );

        let crl = Crl::none();
        let mut changed = crl.changed();
        crl.install(&list).unwrap();
        assert!(changed.has_changed().unwrap());
        changed.borrow_and_update();
        assert_eq!(crl.bytes().as_deref(), Some(list.as_slice()));
        assert_eq!(crl.entries(), Some(3));
        assert_eq!(format!("{crl:?}"), "Crl { listed: Some(3) }");
        for listed in [A, B, C] {
            assert!(crl.lists(listed), "{listed:02x?}");
        }
        for unlisted in [
            &A[..19],
            &[0x22][..],
            &[0, 0x7f][..],
            &[0x7f, 0][..],
            &[][..],
        ] {
            assert!(!crl.lists(unlisted), "{unlisted:02x?}");
        }

        crl.install(&list).unwrap();
        assert!(
            !changed.has_changed().unwrap(),
            "the same list again is no change"
        );
        let next = encode_list([B]);
        crl.install(&next).unwrap();
        assert_eq!(*changed.borrow_and_update(), 2);
        assert!(!crl.lists(A) && crl.lists(B));
        assert_eq!(crl.bytes().as_deref(), Some(next.as_slice()));
    }

    #[test]
    fn a_malformed_list_is_refused_and_the_held_list_stays() {
        let held = encode_list([A]);
        let crl = Crl::none();
        crl.install(&held).unwrap();
        let changed = crl.changed();
        let mut at_the_cap = encode_list([A]);
        at_the_cap.resize(CRL_MAX_BYTES, 0);
        let mut over_the_cap = encode_list([]);
        over_the_cap.resize(CRL_MAX_BYTES + 1, 0);
        let refusals: [(Vec<u8>, &str); 11] = [
            (vec![], "shorter than its count"),
            (vec![0, 0, 0], "shorter than its count"),
            (
                [&[0, 0, 0, 2, 1][..], C].concat(),
                "fewer entries than its count",
            ),
            (
                [&[0, 0, 0, 1, 1][..], C, &[1], C].concat(),
                "bytes after the last entry",
            ),
            (vec![0, 0, 0, 1, 0], "an entry's length is not 1 to 20"),
            (
                [&[0, 0, 0, 1, 21][..], &[0x05; 21]].concat(),
                "an entry's length is not 1 to 20",
            ),
            (vec![0, 0, 0, 1, 2, 0x05], "an entry is cut short"),
            (
                vec![0, 0, 0, 1, 2, 0x00, 0x85],
                "an entry begins with a zero byte",
            ),
            (
                [&[0, 0, 0, 2, 1][..], C, &[20], A].concat(),
                "entries out of order or repeated",
            ),
            (
                [&[0, 0, 0, 2, 1][..], C, &[1], C].concat(),
                "entries out of order or repeated",
            ),
            (over_the_cap, "over its size cap"),
        ];
        for (bytes, why) in refusals {
            let e = crl.install(&bytes).unwrap_err().to_string();
            assert!(e.contains(why), "{why}: {e}");
            assert!(crl.lists(A));
            assert_eq!(crl.bytes().as_deref(), Some(held.as_slice()));
        }
        assert!(
            !changed.has_changed().unwrap(),
            "a refused list changes nothing"
        );
        let e = crl.install(&at_the_cap).unwrap_err().to_string();
        assert!(e.contains("bytes after the last entry"), "{e}");
        assert!(!changed.has_changed().unwrap());
    }

    #[test]
    fn an_emptied_list_is_sent_and_replaces_the_held_one() {
        let empty = encode_list([]);
        let part = maknae_proto::desired::CrlPart::of(&empty, 0).expect("an emptied list is sent");
        assert!(part.last);
        let crl = Crl::none();
        crl.install(&encode_list([A])).unwrap();
        let mut parts = CrlParts::default();
        let whole = parts.push(0, part.last, &part.bytes.0).unwrap();
        crl.install(&whole).unwrap();
        assert!(!crl.lists(A));
        assert_eq!(crl.entries(), Some(0));
        assert_eq!(crl.bytes().as_deref(), Some(&[0u8, 0, 0, 0][..]));
    }

    #[test]
    fn with_none_installed_nothing_is_listed() {
        let crl = Crl::none();
        assert!(!crl.lists(&[]));
        assert!(!crl.lists(&[0x11; 20]));
        assert_eq!(crl.bytes(), None);
        assert_eq!(*crl.changed().borrow(), 0);
        assert_eq!(format!("{crl:?}"), "Crl { listed: None }");
    }

    #[test]
    fn graph_parts_gather_in_order_up_to_the_signed_graphs_cap() {
        let mut parts = GraphParts::default();
        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(1, true, b"cd"), Some(b"abcd".to_vec()));

        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(2, true, b"cd"), None, "out of order");
        assert_eq!(parts.push(1, true, b"cd"), None, "nothing is held");

        assert_eq!(parts.push(0, false, b"first"), None);
        assert_eq!(parts.push(0, false, b"sec"), None);
        assert_eq!(parts.push(1, true, b"ond"), Some(b"second".to_vec()));

        let cap = 4 + SIGNED_GRAPH_MAX;
        let half = vec![7; cap / 2];
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(
            parts.push(1, true, &half).map(|whole| whole.len()),
            Some(cap)
        );
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(parts.push(1, false, &half), None);
        assert_eq!(parts.push(2, true, &[7]), None, "one byte past the cap");

        let list = vec![7; CRL_MAX_BYTES];
        assert_eq!(CrlParts::default().push(0, true, &list), Some(list));
    }

    #[test]
    fn parts_in_order_give_the_list_and_a_gap_a_restart_or_an_overrun_gives_none() {
        let mut parts = CrlParts::default();
        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(1, false, b"cd"), None);
        assert_eq!(parts.push(2, true, b"e"), Some(b"abcde".to_vec()));
        assert_eq!(
            parts.push(3, true, b"f"),
            None,
            "a finished list takes no more"
        );
        assert_eq!(parts.push(0, true, b"one"), Some(b"one".to_vec()));

        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(2, true, b"cd"), None, "a gap drops the list");
        assert_eq!(
            parts.push(1, true, b"cd"),
            None,
            "and nothing after it is taken"
        );

        assert_eq!(parts.push(0, false, b"ab"), None);
        assert_eq!(parts.push(1, false, b"ab"), None);
        assert_eq!(parts.push(1, true, b"cd"), None, "a repeated part is a gap");

        assert_eq!(parts.push(0, false, b"first"), None);
        assert_eq!(parts.push(0, false, b"sec"), None);
        assert_eq!(parts.push(1, true, b"ond"), Some(b"second".to_vec()));

        let half = vec![7; CRL_MAX_BYTES / 2];
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(
            parts.push(1, true, &half),
            Some([half.clone(), half.clone()].concat()),
            "a list at the cap is whole"
        );
        assert_eq!(parts.push(0, false, &half), None);
        assert_eq!(parts.push(1, false, &half), None);
        assert_eq!(parts.push(2, true, &[7]), None, "one byte over drops it");
        assert_eq!(parts.push(3, true, &[]), None);
    }
}
