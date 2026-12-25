use crate::{Decision, Disclose, Field};
use serde::{Deserialize, Serialize};

pub const CONVERSATION_ID_HEX_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ConversationId(String);

impl ConversationId {
    pub fn parse(s: &str) -> Option<Self> {
        let ok = s.len() == CONVERSATION_ID_HEX_LEN
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ConversationId {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        if Self::parse(&s).is_some() {
            Ok(Self(s))
        } else {
            Err("conversation id must be 32 lowercase hex characters".into())
        }
    }
}

impl From<ConversationId> for String {
    fn from(id: ConversationId) -> String {
        id.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalForge {
    pub name: String,
    pub kind: String,
    pub host: String,
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationView {
    pub conversation: ConversationId,
    pub cwd: String,
    pub opened_at: u64,
    pub last_active: u64,
    pub turns: u64,
    pub bytes: u64,
    pub chain_head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<crate::Binding>,
}

impl Disclose for ConversationView {
    const FIELDS: &'static [Field] = {
        let _ = |Self {
                     conversation,
                     cwd,
                     opened_at,
                     last_active,
                     turns,
                     bytes,
                     chain_head,
                     bindings,
                 }: &Self| {
            let _: &ConversationId = conversation;
            let _: &String = cwd;
            let _: &u64 = opened_at;
            let _: &u64 = last_active;
            let _: &u64 = turns;
            let _: &u64 = bytes;
            let _: &String = chain_head;
            let _: &Vec<crate::Binding> = bindings;
        };
        &[
            // The caller's own conversation's kernel-assigned id, which the caller cites on every
            // later request.
            Field::Leaf("conversation", Decision::Always),
            // The working directory the caller opened it in, as the PDP decided it.
            Field::Leaf("cwd", Decision::Always),
            // When it was opened, epoch seconds.
            Field::Leaf("opened_at", Decision::Always),
            // When it last changed, epoch seconds; the caller can predict its idle expiry.
            Field::Leaf("last_active", Decision::Always),
            // How many request turns its chain covers; a count, never content.
            Field::Leaf("turns", Decision::Always),
            // The bytes counted against its cap; a count, never content.
            Field::Leaf("bytes", Decision::Always),
            // The chain digest over turns the caller sent; derived from the caller's own content,
            // discloses none of it.
            Field::Leaf("chain_head", Decision::Always),
            // Its snapshot git bindings, released only in the session.new reply and empty in a
            // session.list page (#768).
            Field::Nested("bindings", Decision::Always, crate::Binding::FIELDS),
        ]
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationPage {
    pub entries: Vec<ConversationView>,
    pub next: Option<ConversationId>,
}

impl Disclose for ConversationPage {
    const FIELDS: &'static [Field] = {
        let _ = |Self { entries, next }: &Self| {
            let _: &Vec<ConversationView> = entries;
            let _: &Option<ConversationId> = next;
        };
        &[
            // The caller's own conversations (#170).
            Field::Nested("entries", Decision::Always, ConversationView::FIELDS),
            // The cursor for the next page, the id of one of the caller's own conversations.
            Field::Leaf("next", Decision::Always),
        ]
    };
}
