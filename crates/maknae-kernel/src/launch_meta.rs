//! A tool turn's launch meta (#767): an untrusted front end's account of what it released of a
//! launch. Only the turns a prompt adds to its conversation are checked, against the launches
//! the kernel signed, and each is recorded once. The meta is never sent to the deputy.

use std::time::SystemTime;

use maknae_audit_append::LaunchResultAudit;
use maknae_proto::{LaunchResultMeta, MetaExit, Turn, Withheld};

use crate::conversation::chain::Extends;
use crate::launch_ledger::LaunchLedger;

pub(crate) const ANOTHER_UIDS: &str = "launch: the invocation is another uid's";
pub(crate) const ANOTHER_CONVERSATIONS: &str = "launch: the invocation is another conversation's";
pub(crate) const RECORDED: &str = "launch: the result is recorded";
pub(crate) const UNBOUND: &str = "launch: the launch is not held; the result is recorded unbound";

/// The request's turns past the `held` the conversation records, when the request advances it.
pub(crate) fn fresh(extends: Option<Extends>, held: Option<u64>, turns: &[Turn]) -> &[Turn] {
    let Some(Extends::Advance { .. }) = extends else {
        return &[];
    };
    held.and_then(|held| usize::try_from(held).ok())
        .and_then(|held| turns.get(held..))
        .unwrap_or_default()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    Recorded(Vec<LaunchResultAudit>),
    Refused {
        reason: &'static str,
        audit: LaunchResultAudit,
    },
}

fn audit_of(meta: &LaunchResultMeta) -> LaunchResultAudit {
    let MetaExit::Code(code) = meta.exit;
    let (withheld, labels) = match &meta.withheld {
        Withheld::None => ("none", Vec::new()),
        Withheld::Credential(labels) => ("credential", labels.clone()),
        Withheld::FileCredential => ("file-credential", Vec::new()),
        Withheld::StatusOnly => ("status-only", Vec::new()),
    };
    LaunchResultAudit {
        invocation: meta.invocation.to_hex(),
        code,
        captured: meta.captured,
        released: meta.released,
        cut: meta.cut,
        withheld: withheld.into(),
        labels,
        bound: false,
        launch_uid: None,
    }
}

/// Each fresh tool turn's meta, bound to the launch it names: refused when that launch is
/// another uid's, or cited another conversation; recorded unbound when it is not held.
pub(crate) fn check(
    ledger: &LaunchLedger,
    uid: u32,
    conversation: &str,
    fresh: &[Turn],
    now: SystemTime,
) -> Checked {
    let mut recorded: Vec<LaunchResultAudit> = Vec::new();
    for turn in fresh {
        let Turn::Tool {
            launch: Some(meta), ..
        } = turn
        else {
            continue;
        };
        let mut audit = audit_of(meta);
        if recorded.iter().any(|a| a.invocation == audit.invocation) {
            continue;
        }
        if let Some(entry) = ledger.lookup(&meta.invocation, now) {
            audit.launch_uid = Some(entry.uid);
            let refused = match entry.conversation.as_deref() {
                _ if entry.uid != uid => Some(ANOTHER_UIDS),
                Some(cited) if cited != conversation => Some(ANOTHER_CONVERSATIONS),
                _ => None,
            };
            if let Some(reason) = refused {
                return Checked::Refused { reason, audit };
            }
            audit.bound = true;
        }
        recorded.push(audit);
    }
    Checked::Recorded(recorded)
}

/// The reason and posture a recorded meta's record carries.
pub(crate) fn outcome_of(audit: &LaunchResultAudit) -> (&'static str, &'static str) {
    match audit.bound {
        true => (RECORDED, "bound"),
        false => (UNBOUND, "unbound"),
    }
}

/// The turns as the deputy gets them: no tool turn carries launch meta.
pub(crate) fn without_meta(turns: Vec<Turn>) -> Vec<Turn> {
    turns
        .into_iter()
        .map(|turn| match turn {
            Turn::Tool {
                call_id, content, ..
            } => Turn::Tool {
                call_id,
                content,
                launch: None,
            },
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch_ledger::Entry;
    use crate::proxy_identity::GrantStamp;
    use maknae_proto::{ContentBlock, InvocationId, SecretText};
    use maknae_security::Lane;
    use std::time::{Duration, UNIX_EPOCH};

    const UID: u32 = 1767;
    const CONVERSATION: &str = "sentinel-767-conversation";

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn inv(n: u8) -> InvocationId {
        InvocationId([n; 16])
    }

    fn meta(n: u8, withheld: Withheld) -> LaunchResultMeta {
        LaunchResultMeta {
            invocation: inv(n),
            exit: MetaExit::Code(-3),
            captured: 70,
            released: 7,
            cut: true,
            withheld,
        }
    }

    fn text(s: &str) -> ContentBlock {
        ContentBlock::Text {
            text: SecretText::from(maknae_io::Zeroizing::new(s.into())),
        }
    }

    fn tool(launch: Option<LaunchResultMeta>) -> Turn {
        Turn::Tool {
            call_id: "c1".into(),
            content: vec![text("exit status -3")],
            launch,
        }
    }

    fn user() -> Turn {
        Turn::User {
            content: vec![text("q")],
        }
    }

    fn held(uid: u32, conversation: Option<&str>) -> LaunchLedger {
        let ledger = LaunchLedger::default();
        ledger.insert(
            inv(1),
            Entry {
                uid,
                conversation: conversation.map(str::to_owned),
                deadline: at(1_000),
                stamp: GrantStamp::Client,
                lane: Lane::Local,
                binding: None,
            },
            at(10),
        );
        ledger
    }

    fn audit(n: u8, bound: bool, launch_uid: Option<u32>) -> LaunchResultAudit {
        LaunchResultAudit {
            invocation: inv(n).to_hex(),
            code: -3,
            captured: 70,
            released: 7,
            cut: true,
            withheld: "none".into(),
            labels: vec![],
            bound,
            launch_uid,
        }
    }

    #[test]
    fn only_the_turns_an_advance_adds_are_fresh() {
        let turns = [user(), tool(None), user()];
        let advance = Some(Extends::Advance { new: 1 });
        assert_eq!(fresh(advance, Some(2), &turns), &turns[2..]);
        assert_eq!(fresh(advance, Some(0), &turns), &turns[..]);
        assert_eq!(fresh(advance, Some(3), &turns), &[] as &[Turn]);
        assert_eq!(fresh(advance, Some(4), &turns), &[] as &[Turn]);
        assert_eq!(fresh(advance, None, &turns), &[] as &[Turn]);
        assert_eq!(fresh(advance, Some(u64::MAX), &turns), &[] as &[Turn]);
        for extends in [Some(Extends::Retry), Some(Extends::Rewrite), None] {
            assert_eq!(fresh(extends, Some(0), &turns), &[] as &[Turn]);
        }
    }

    #[test]
    fn meta_for_a_held_launch_is_bound_to_its_uid() {
        for cited in [Some(CONVERSATION), None] {
            let ledger = held(UID, cited);
            assert_eq!(
                check(
                    &ledger,
                    UID,
                    CONVERSATION,
                    &[user(), tool(Some(meta(1, Withheld::None)))],
                    at(20)
                ),
                Checked::Recorded(vec![audit(1, true, Some(UID))]),
                "{cited:?}"
            );
        }
        assert_eq!(outcome_of(&audit(1, true, Some(UID))), (RECORDED, "bound"));
    }

    #[test]
    fn a_meta_for_another_uids_launch_is_refused() {
        let ledger = held(UID + 1, Some(CONVERSATION));
        assert_eq!(
            check(
                &ledger,
                UID,
                CONVERSATION,
                &[
                    tool(Some(meta(2, Withheld::None))),
                    tool(Some(meta(1, Withheld::None)))
                ],
                at(20)
            ),
            Checked::Refused {
                reason: ANOTHER_UIDS,
                audit: audit(1, false, Some(UID + 1)),
            }
        );
    }

    #[test]
    fn a_meta_for_another_conversations_launch_is_refused() {
        let ledger = held(UID, Some("sentinel-767-other"));
        assert_eq!(
            check(
                &ledger,
                UID,
                CONVERSATION,
                &[tool(Some(meta(1, Withheld::None)))],
                at(20)
            ),
            Checked::Refused {
                reason: ANOTHER_CONVERSATIONS,
                audit: audit(1, false, Some(UID)),
            }
        );
    }

    #[test]
    fn a_meta_for_a_launch_not_held_is_recorded_unbound() {
        let ledger = held(UID + 1, Some("sentinel-767-other"));
        assert_eq!(
            check(
                &ledger,
                UID,
                CONVERSATION,
                &[tool(Some(meta(2, Withheld::None)))],
                at(20)
            ),
            Checked::Recorded(vec![audit(2, false, None)])
        );
        assert_eq!(
            check(
                &ledger,
                UID,
                CONVERSATION,
                &[tool(Some(meta(1, Withheld::None)))],
                at(1_000 + 601)
            ),
            Checked::Recorded(vec![audit(1, false, None)]),
            "an expired launch is no longer held"
        );
        assert_eq!(outcome_of(&audit(2, false, None)), (UNBOUND, "unbound"));
    }

    #[test]
    fn each_invocation_is_recorded_once_and_a_turn_without_meta_is_skipped() {
        let ledger = held(UID, Some(CONVERSATION));
        let got = check(
            &ledger,
            UID,
            CONVERSATION,
            &[
                tool(Some(meta(1, Withheld::None))),
                tool(None),
                user(),
                tool(Some(meta(1, Withheld::StatusOnly))),
                tool(Some(meta(2, Withheld::None))),
            ],
            at(20),
        );
        assert_eq!(
            got,
            Checked::Recorded(vec![audit(1, true, Some(UID)), audit(2, false, None)])
        );
    }

    #[test]
    fn the_audit_names_the_withheld_kind_and_its_labels() {
        let ledger = LaunchLedger::default();
        for (withheld, kind, labels) in [
            (Withheld::None, "none", vec![]),
            (
                Withheld::Credential(vec!["env".into(), "netrc".into()]),
                "credential",
                vec!["env".to_string(), "netrc".to_string()],
            ),
            (Withheld::FileCredential, "file-credential", vec![]),
            (Withheld::StatusOnly, "status-only", vec![]),
        ] {
            let Checked::Recorded(got) = check(
                &ledger,
                UID,
                CONVERSATION,
                &[tool(Some(meta(3, withheld)))],
                at(20),
            ) else {
                panic!("refused")
            };
            assert_eq!(
                got,
                [LaunchResultAudit {
                    withheld: kind.into(),
                    labels,
                    ..audit(3, false, None)
                }]
            );
        }
    }

    #[test]
    fn without_meta_clears_every_tool_turns_meta() {
        let turns = vec![
            user(),
            tool(Some(meta(1, Withheld::None))),
            Turn::Assistant {
                content: vec![text("a")],
                tool_calls: vec![],
                reasoning: None,
            },
        ];
        let sent = without_meta(turns.clone());
        assert_eq!(sent[0], turns[0]);
        assert_eq!(sent[1], tool(None));
        assert_eq!(sent[2], turns[2]);
        assert_eq!(sent.len(), 3);
    }
}
