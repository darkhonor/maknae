use super::chain::{ChainHead, ReplyDigest};
use super::store::StoreError;
use maknae_proto::{Binding, ConversationId, PersonalForge};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub high_water: String,
    pub sources: Vec<String>,
}

impl Provenance {
    pub fn new(lowest_level: &str) -> Self {
        Self {
            high_water: lowest_level.to_owned(),
            sources: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationRecord {
    pub id: ConversationId,
    pub owner: u32,
    pub cwd: String,
    pub opened_at: u64,
    pub last_active: u64,
    pub full: bool,
    pub chain: ChainHead,
    pub turns: u64,
    pub bytes: u64,
    pub last_reply: Option<ReplyDigest>,
    pub fence: u64,
    pub provenance: Provenance,
    #[serde(default)]
    pub sensitive: Vec<String>,
    #[serde(default)]
    pub bindings: Vec<Binding>,
    #[serde(default)]
    pub forges: Vec<PersonalForge>,
    #[serde(default)]
    pub loaded: Vec<String>,
}

pub fn mint_id() -> Result<ConversationId, StoreError> {
    let mut bytes = [0u8; 16];
    maknae_crypto::random::fill(&mut bytes)
        .map_err(|_| StoreError::Io("no conversation id from the system random source".into()))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    ConversationId::parse(&hex).ok_or(StoreError::Corrupt)
}

pub fn opened(
    id: ConversationId,
    owner: u32,
    cwd: String,
    now: u64,
    lowest_level: &str,
) -> ConversationRecord {
    ConversationRecord {
        chain: ChainHead::genesis(&id),
        id,
        owner,
        cwd,
        opened_at: now,
        last_active: now,
        full: false,
        turns: 0,
        bytes: 0,
        last_reply: None,
        fence: 0,
        provenance: Provenance::new(lowest_level),
        sensitive: Vec::new(),
        bindings: Vec::new(),
        forges: Vec::new(),
        loaded: Vec::new(),
    }
}

/// The personal `sensitive.yaml` entries `session.new` carries, refused whole if one
/// is too long for a path or fails the host list's parser.
pub fn personal_sensitive(entries: &[String]) -> Result<(), String> {
    let limit = maknae_proto::MAX_MUTATION_PATH_BYTES;
    if let Some(at) = entries.iter().position(|e| e.len() > limit) {
        return Err(format!(
            "personal sensitive entry {at} is longer than {limit} bytes"
        ));
    }
    maknae_config::SensitiveList::from_entries(entries)
        .map(drop)
        .map_err(|e| format!("personal {e}"))
}

pub fn view(rec: &ConversationRecord) -> maknae_proto::ConversationView {
    maknae_proto::ConversationView {
        conversation: rec.id.clone(),
        cwd: rec.cwd.clone(),
        opened_at: rec.opened_at,
        last_active: rec.last_active,
        turns: rec.turns,
        bytes: rec.bytes,
        chain_head: rec.chain.to_hex(),
        bindings: Vec::new(),
    }
}

pub fn view_opened(rec: &ConversationRecord) -> maknae_proto::ConversationView {
    maknae_proto::ConversationView {
        bindings: rec.bindings.clone(),
        ..view(rec)
    }
}

pub(crate) fn encode(rec: &ConversationRecord) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    ciborium::into_writer(rec, &mut out).map_err(|e| StoreError::Io(e.to_string()))?;
    Ok(out)
}

pub(crate) fn decode(
    plain: &[u8],
    expected: &ConversationId,
) -> Result<ConversationRecord, StoreError> {
    let rec: ConversationRecord = ciborium::from_reader(plain).map_err(|_| StoreError::Corrupt)?;
    if rec.id != *expected {
        return Err(StoreError::IdMismatch);
    }
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_personal_entry_is_refused_with_the_entry_named() {
        assert_eq!(personal_sensitive(&[]), Ok(()));
        assert_eq!(
            personal_sensitive(&["~/sentinel-617/**".into(), "/srv/sentinel-617".into()]),
            Ok(())
        );
        let why = personal_sensitive(&["/ok".into(), "~bob/x".into()]).unwrap_err();
        assert!(why.starts_with("personal sensitive.yaml: "), "{why}");
        assert!(why.contains("'~bob/x'"), "{why}");
    }

    #[test]
    fn a_personal_entry_is_bounded_by_the_path_limit() {
        let limit = maknae_proto::MAX_MUTATION_PATH_BYTES;
        let exact = format!("/{}", "a".repeat(limit - 1));
        assert_eq!(personal_sensitive(std::slice::from_ref(&exact)), Ok(()));
        let over = format!("{exact}a");
        assert_eq!(
            personal_sensitive(&["/ok".into(), over]),
            Err(format!(
                "personal sensitive entry 1 is longer than {limit} bytes"
            ))
        );
    }

    #[test]
    fn a_record_written_before_the_personal_list_decodes_with_none() {
        let id = ConversationId::parse(&"c".repeat(32)).unwrap();
        let rec = opened(id.clone(), 9, "/w".into(), 1, "UNCLASSIFIED");
        let mut value: ciborium::Value =
            ciborium::from_reader(encode(&rec).unwrap().as_slice()).unwrap();
        let ciborium::Value::Map(fields) = &mut value else {
            panic!("a record encodes as a map");
        };
        fields.retain(|(k, _)| k.as_text() != Some("sensitive"));
        let mut legacy = Vec::new();
        ciborium::into_writer(&value, &mut legacy).unwrap();
        assert_eq!(decode(&legacy, &id).unwrap(), rec);
    }

    fn git(server: &str, base: &str) -> Binding {
        Binding::Git(maknae_proto::GitBinding {
            server: server.into(),
            base: base.into(),
            head: None,
            change: None,
        })
    }

    #[test]
    fn a_record_without_scope_decodes() {
        const TODAYS: &str = "ad62696478206363636363636363636363636363636363636363636363636363636363636363656f776e65720563637764622f77696f70656e65645f6174036b6c6173745f616374697665036466756c6cf465636861696e7860616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162657475726e7300656279746573006a6c6173745f7265706c7978603039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930393039303930396566656e6365046a70726f76656e616e6365a26a686967685f77617465726c554e434c415353494649454467736f757263657381637372636973656e73697469766581622f73";
        let bytes: Vec<u8> = (0..TODAYS.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&TODAYS[i..i + 2], 16).unwrap())
            .collect();
        let id = ConversationId::parse(&"c".repeat(32)).unwrap();
        let rec = decode(&bytes, &id).unwrap();
        assert_eq!(rec.sensitive, vec!["/s".to_owned()]);
        assert_eq!(rec.fence, 4);
        assert!(rec.bindings.is_empty());
        assert!(rec.forges.is_empty());
    }

    #[test]
    fn a_stored_reply_digest_of_another_width_is_refused() {
        let rec = sample();
        let with = |last_reply: ciborium::Value| {
            let mut value: ciborium::Value =
                ciborium::from_reader(encode(&rec).unwrap().as_slice()).unwrap();
            for (k, v) in value.as_map_mut().unwrap() {
                if k.as_text() == Some("last_reply") {
                    *v = last_reply.clone();
                }
            }
            let mut bytes = Vec::new();
            ciborium::into_writer(&value, &mut bytes).unwrap();
            decode(&bytes, &rec.id)
        };
        assert_eq!(
            with(ciborium::Value::Text("09".repeat(48))),
            Ok(rec.clone())
        );
        let old = ciborium::Value::Array(vec![ciborium::Value::Integer(9.into()); 32]);
        for bad in [ciborium::Value::Text("09".repeat(32)), old] {
            assert_eq!(with(bad.clone()), Err(StoreError::Corrupt), "{bad:?}");
        }
    }

    #[test]
    fn a_records_scope_round_trips() {
        let mut rec = sample();
        rec.bindings = vec![git("sentinel-768.forge", "o/r")];
        rec.forges = vec![PersonalForge {
            name: "sentinel-768-p".into(),
            kind: "git".into(),
            host: "sentinel-768.forge".into(),
            provider: "gitea".into(),
        }];
        assert_eq!(decode(&encode(&rec).unwrap(), &rec.id).unwrap(), rec);
    }

    #[test]
    fn only_the_opened_view_carries_bindings() {
        let mut rec = sample();
        rec.bindings = vec![git("sentinel-768.forge", "o/r")];
        assert!(view(&rec).bindings.is_empty());
        assert_eq!(view_opened(&rec).bindings, rec.bindings);
        assert_eq!(
            maknae_proto::ConversationView {
                bindings: Vec::new(),
                ..view_opened(&rec)
            },
            view(&rec)
        );
    }

    #[test]
    fn an_opened_reply_always_fits() {
        use maknae_proto::{ATTEMPT_REQUEST_MAX, ATTEMPT_RESPONSE_MAX};
        const { assert!(ATTEMPT_RESPONSE_MAX >= ATTEMPT_REQUEST_MAX + 4096) };
        let mut rec = sample();
        let mut n = 0;
        while encode_len(&rec.bindings) < ATTEMPT_REQUEST_MAX {
            rec.bindings
                .push(git("sentinel-768.forge", &format!("o/r{n}")));
            n += 1;
        }
        let mut reply = Vec::new();
        ciborium::into_writer(
            &maknae_proto::Payload::ConversationOpened(view_opened(&rec)),
            &mut reply,
        )
        .unwrap();
        assert!(reply.len() <= ATTEMPT_RESPONSE_MAX, "{}", reply.len());
    }

    #[test]
    fn a_record_filling_a_session_new_fits_the_store() {
        use maknae_proto::ATTEMPT_REQUEST_MAX;
        let third = (ATTEMPT_REQUEST_MAX - 3 * 256) / 3;
        let mut rec = sample();
        rec.bindings.clear();
        rec.forges.clear();
        rec.sensitive.clear();
        let mut n = 0;
        while cbor_len(&rec.bindings) < third {
            rec.bindings
                .push(git("sentinel-768.forge", &format!("o/r{n}")));
            n += 1;
        }
        let mut n = 0;
        while cbor_len(&rec.forges) < third {
            rec.forges.push(PersonalForge {
                name: format!("sentinel-768-{n}"),
                kind: "git".into(),
                host: format!("h{n}.sentinel-768.forge"),
                provider: "gitea".into(),
            });
            n += 1;
        }
        let mut n = 0;
        while cbor_len(&rec.sensitive) < third {
            rec.sensitive.push(format!("/sentinel-768/{n}"));
            n += 1;
        }
        let scope = cbor_len(&rec.bindings) + cbor_len(&rec.forges) + cbor_len(&rec.sensitive);
        assert!(scope <= ATTEMPT_REQUEST_MAX, "{scope}");
        assert!(scope > ATTEMPT_REQUEST_MAX - 6 * 256, "{scope}");
        let stored = encode(&rec).unwrap().len();
        assert!(
            (stored as u64) <= crate::conversation::dir_store::RECORD_MAX_BYTES,
            "{stored}"
        );
    }

    fn cbor_len<T: serde::Serialize>(v: &T) -> usize {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out.len()
    }

    fn encode_len(bindings: &[Binding]) -> usize {
        let mut out = Vec::new();
        ciborium::into_writer(&bindings, &mut out).unwrap();
        out.len()
    }

    #[test]
    fn a_minted_id_is_acceptable_and_fresh() {
        let a = mint_id().unwrap();
        assert!(maknae_proto::conversation_id_is_acceptable(a.as_str()));
        assert_ne!(a, mint_id().unwrap());
    }

    #[test]
    fn an_opened_record_starts_at_genesis_with_nothing_held() {
        let id = ConversationId::parse(&"a".repeat(32)).unwrap();
        let rec = opened(id.clone(), 1170, "/home/s/p".into(), 42, "UNCLASSIFIED");
        assert_eq!(
            rec,
            ConversationRecord {
                chain: ChainHead::genesis(&id),
                id,
                owner: 1170,
                cwd: "/home/s/p".into(),
                opened_at: 42,
                last_active: 42,
                full: false,
                turns: 0,
                bytes: 0,
                last_reply: None,
                fence: 0,
                provenance: Provenance::new("UNCLASSIFIED"),
                sensitive: Vec::new(),
                bindings: Vec::new(),
                forges: Vec::new(),
                loaded: Vec::new(),
            }
        );
    }

    #[test]
    fn the_view_carries_the_records_fields() {
        let id = ConversationId::parse(&"b".repeat(32)).unwrap();
        let mut rec = opened(id.clone(), 7, "/c".into(), 1, "UNCLASSIFIED");
        rec.last_active = 9;
        rec.turns = 3;
        rec.bytes = 77;
        assert_eq!(
            view(&rec),
            maknae_proto::ConversationView {
                conversation: id.clone(),
                cwd: "/c".into(),
                opened_at: 1,
                last_active: 9,
                turns: 3,
                bytes: 77,
                chain_head: ChainHead::genesis(&id).to_hex(),
                bindings: Vec::new(),
            }
        );
    }

    fn sample() -> ConversationRecord {
        let id = ConversationId::parse(&"c".repeat(32)).unwrap();
        let mut rec = opened(id, 5, "/w".into(), 3, "UNCLASSIFIED");
        rec.last_reply = ReplyDigest::from_hex(&"09".repeat(48));
        rec.fence = 4;
        rec.provenance.sources.push("src".into());
        rec.loaded = vec!["gh".into()];
        rec
    }

    #[test]
    fn a_record_written_before_the_menu_decodes_with_nothing_loaded() {
        let rec = sample();
        let mut value: ciborium::Value = ciborium::from_reader(&encode(&rec).unwrap()[..]).unwrap();
        value
            .as_map_mut()
            .unwrap()
            .retain(|(k, _)| k.as_text() != Some("loaded"));
        let mut bytes = Vec::new();
        ciborium::into_writer(&value, &mut bytes).unwrap();
        let old = decode(&bytes, &rec.id).unwrap();
        assert!(old.loaded.is_empty());
        assert_eq!(
            ConversationRecord {
                loaded: rec.loaded.clone(),
                ..old
            },
            rec
        );
    }

    #[test]
    fn an_encoded_record_decodes_to_itself() {
        let rec = sample();
        assert_eq!(decode(&encode(&rec).unwrap(), &rec.id).unwrap(), rec);
    }

    #[test]
    fn a_record_naming_another_conversation_is_an_id_mismatch() {
        let rec = sample();
        let other = ConversationId::parse(&"d".repeat(32)).unwrap();
        assert_eq!(
            decode(&encode(&rec).unwrap(), &other),
            Err(StoreError::IdMismatch)
        );
    }

    #[test]
    fn bytes_that_are_not_cbor_are_corrupt() {
        let id = sample().id;
        assert_eq!(decode(&[0xff, 0xff, 0xff], &id), Err(StoreError::Corrupt));
        assert_eq!(decode(&[], &id), Err(StoreError::Corrupt));
    }

    #[test]
    fn a_truncated_record_is_corrupt() {
        let rec = sample();
        let bytes = encode(&rec).unwrap();
        assert_eq!(
            decode(&bytes[..bytes.len() / 2], &rec.id),
            Err(StoreError::Corrupt)
        );
    }

    #[test]
    fn a_record_with_an_unknown_field_is_corrupt() {
        let rec = sample();
        let mut value: ciborium::Value = ciborium::from_reader(&encode(&rec).unwrap()[..]).unwrap();
        value.as_map_mut().unwrap().push((
            ciborium::Value::Text("extra".into()),
            ciborium::Value::Bool(true),
        ));
        let mut bytes = Vec::new();
        ciborium::into_writer(&value, &mut bytes).unwrap();
        assert_eq!(decode(&bytes, &rec.id), Err(StoreError::Corrupt));
    }
}
