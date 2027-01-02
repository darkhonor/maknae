//! `session.prompt` through the REAL `handle()` over the real composed PDP
//! (#172): the compensating control for mutation-excluded `run.rs`. Every leg
//! that lands there — ready-before-intent, the destination handed to both the
//! PDP and the backend, outcome-before-reply, the audit-failure closes — is
//! exercised here against a recording backend.
#![allow(clippy::disallowed_methods)]
mod common;
use common::{Counting, Fixture, Records};
use maknae_audit_append::EgressStatus;
use maknae_proto::{
    ContentBlock, Payload, ProposedToolCall, ProtoErrCode, RespResult, SecretText, Turn, Verb,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The test backend: a public-trait implementation, no crate feature needed.
/// It records every request it is handed, so a test can assert the backend saw
/// exactly what the PDP decided on.
#[derive(Default)]
pub struct Recording {
    calls: Mutex<Vec<&'static str>>,
    seen: Mutex<Vec<(String, String, u64)>>,
    pub fail_send: bool,
    /// #240: the backend reports its OWN deadline expiry (the socket's
    /// wall-clock budget), after the request left.
    pub fail_deadline: bool,
    /// #240: the backend reports a failure AFTER the request left.
    pub fail_after_send: bool,
    pub fail_refused_before_send: bool,
    pub fail_at_capacity: bool,
    pub sleep: Option<Duration>,
    pub reply_usage: Option<maknae_proto::Usage>,
    pub reply_tool_calls: Vec<ProposedToolCall>,
    requested: Mutex<Vec<(Option<u64>, Option<maknae_proto::OutputTokensField>)>>,
    chosen: Mutex<Vec<(String, String, String, usize)>>,
    scopes: Mutex<Vec<maknae_proto::desired::WorkScope>>,
    /// #240: the backend states its own outer deadline; `None` is a
    /// generous default so only the deadline test sets one.
    pub deadline: Option<Duration>,
    metas: Mutex<usize>,
}
impl Recording {
    /// How many tool turns reached the backend carrying launch meta.
    pub fn metas(&self) -> usize {
        *self.metas.lock().unwrap()
    }
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }
    /// (destination, conversation, total text bytes) per send.
    pub fn seen(&self) -> Vec<(String, String, u64)> {
        self.seen.lock().unwrap().clone()
    }
    pub fn requested(&self) -> Vec<(Option<u64>, Option<maknae_proto::OutputTokensField>)> {
        self.requested.lock().unwrap().clone()
    }
    /// (model, key_vault_path, key_field, sealed key length) per send.
    pub fn chosen(&self) -> Vec<(String, String, String, usize)> {
        self.chosen.lock().unwrap().clone()
    }
}
impl maknae_kernel::Egress for Recording {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        self.calls.lock().unwrap().push("ready");
        Ok(())
    }
    fn deadline(&self) -> std::time::Duration {
        self.deadline.unwrap_or(Duration::from_secs(5))
    }
    fn send(
        &self,
        _i: &maknae_kernel::DurableEgressIntent,
        r: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        self.calls.lock().unwrap().push("send");
        *self.metas.lock().unwrap() += r
            .turns
            .iter()
            .filter(|t| {
                matches!(
                    t,
                    Turn::Tool {
                        launch: Some(_),
                        ..
                    }
                )
            })
            .count();
        self.requested
            .lock()
            .unwrap()
            .push((r.output_tokens, r.output_tokens_field));
        self.scopes.lock().unwrap().push(r.scope.clone());
        self.chosen.lock().unwrap().push((
            r.model.clone(),
            r.key_vault_path.clone(),
            r.key_field.clone(),
            r.sealed_key.as_bytes().len(),
        ));
        // Mirrors `content_measure`'s byte count.
        let text_len = r
            .turns
            .iter()
            .map(|t| {
                let (content, tool_calls, reasoning): (&[ContentBlock], &[ProposedToolCall], u64) =
                    match t {
                        Turn::User { content } | Turn::Tool { content, .. } => (content, &[], 0),
                        Turn::Assistant {
                            reasoning,
                            content,
                            tool_calls,
                        } => (
                            content,
                            tool_calls,
                            reasoning.as_ref().map_or(0, |r| r.expose().len() as u64),
                        ),
                    };
                let text: u64 = content
                    .iter()
                    .map(|b| match b {
                        ContentBlock::Text { text } => text.expose().len() as u64,
                        _ => 0,
                    })
                    .sum();
                let args: u64 = tool_calls
                    .iter()
                    .map(|c| c.arguments.expose().len() as u64)
                    .sum();
                text + args + reasoning
            })
            .sum();
        self.seen
            .lock()
            .unwrap()
            .push((r.destination.clone(), r.conversation.clone(), text_len));
        if let Some(d) = self.sleep {
            std::thread::sleep(d);
        }
        if self.fail_send {
            return Err(maknae_kernel::EgressFailure::Transport("hermetic".into()));
        }
        if self.fail_deadline {
            return Err(maknae_kernel::EgressFailure::DeadlineExpired);
        }
        if self.fail_after_send {
            return Err(maknae_kernel::EgressFailure::AfterSend(
                "deputy hung up".into(),
            ));
        }
        if self.fail_refused_before_send {
            return Err(maknae_kernel::EgressFailure::RefusedBeforeSend);
        }
        if self.fail_at_capacity {
            return Err(maknae_kernel::EgressFailure::DeputyAtCapacity);
        }
        Ok(maknae_kernel::EgressReply {
            reply: maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: self.reply_tool_calls.clone(),
                blocks: vec![text("ok")],
                usage: self.reply_usage,
            },
        })
    }
}

// No `zeroize` dep in the kernel: `maknae_io::Zeroizing` is the same type.
fn text(s: &str) -> ContentBlock {
    ContentBlock::Text {
        text: SecretText::from(maknae_io::Zeroizing::new(s.into())),
    }
}
fn prompt(s: &str) -> Verb {
    prompt_choosing(s, Some(common::test_choice()))
}
fn prompt_choosing(s: &str, choice: Option<maknae_proto::ProviderChoice>) -> Verb {
    Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns: vec![Turn::User {
            content: vec![text(s)],
        }],
        output_tokens: None,
        choice,
    }
}
fn last_prompt_record(records: &Records) -> maknae_audit_append::AuditRecord {
    records
        .snapshot()
        .into_iter()
        .rev()
        .find(|r| r.action == "session.prompt")
        .expect("a session.prompt record")
}

const GRANTED: &str =
    "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";

// Record sequence on the recorder for one prompt: admission (1), then the
// intent (2) and the outcome (3); the Unavailable leg emits admission then one
// BackendUnavailable record; a pre-gate refusal emits admission then one deny.

#[tokio::test]
async fn unavailable_backend_refuses_a_permitted_prompt_with_no_intent_and_answers_unauthorized() {
    let fx = Fixture::with_policy("prompt-unavail", "Read", GRANTED);
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(maknae_kernel::Unavailable),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{resp:?}"
    );
    let trail = records.snapshot();
    let rec = last_prompt_record(&records);
    assert_eq!(
        (
            rec.outcome.result.as_str(),
            rec.outcome.reason.as_str(),
            rec.outcome.posture.as_str()
        ),
        ("deny", "egress backend not ready", "unavailable")
    );
    assert_eq!(rec.object.as_deref(), Some("provider:openai"));
    assert_eq!(
        rec.egress.as_ref().unwrap().status,
        EgressStatus::BackendUnavailable
    );
    assert!(
        trail
            .iter()
            .all(|r| r.egress.as_ref().is_none_or(|e| !e.is_intent())),
        "no intent may exist for a refused send"
    );
}

#[tokio::test]
async fn a_permitted_prompt_writes_the_intent_before_the_send_and_the_outcome_after() {
    let fx = Fixture::with_policy("prompt-ok", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello world"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!(
        *eg.scopes.lock().unwrap(),
        [maknae_proto::desired::WorkScope {
            uid: fx.peer_uid,
            agent: None,
            task: None,
            since: 0,
        }]
    );
    let trail = records.snapshot();
    let intent = trail
        .iter()
        .find(|r| r.egress.as_ref().is_some_and(|e| e.is_intent()))
        .expect("an intent record");
    let outcome = trail
        .iter()
        .find(|r| {
            r.egress
                .as_ref()
                .is_some_and(|e| e.status == EgressStatus::Sent)
        })
        .expect("an outcome record");
    // NOTE: `intent.seq < outcome.seq` would hold even with the append moved
    // after the send (both come from the same counter); the ORDER proof is
    // `a_failed_intent_append_means_nothing_is_sent`.
    let e = intent.egress.as_ref().unwrap();
    assert_eq!(intent.object.as_deref(), Some("provider:openai"));
    assert_eq!(
        (
            intent.outcome.result.as_str(),
            intent.outcome.reason.as_str()
        ),
        ("permit", "intent recorded")
    );
    assert_eq!(e.content_length, 11);
    assert_eq!(e.content_digest, &sha384_hex(b"hello world")[..32]);
    let sent = outcome.egress.as_ref().unwrap();
    assert!(sent.refused_tool_calls.is_empty());
    assert!(!serde_json::to_string(outcome)
        .unwrap()
        .contains("refused_tool_calls"));
    assert_eq!(e.conversation, common::CONV);
    assert!(
        !serde_json::to_string(&trail)
            .unwrap()
            .contains("hello world"),
        "prompt text must never reach the trail"
    );
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.egress.as_ref().unwrap().reply_length
        ),
        ("permit", Some(2))
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
    // The backend was handed exactly what the PDP decided on: the kernel's
    // destination, the request's conversation, the prompt's bytes (run.rs is
    // mutation-excluded; this is the control).
    assert_eq!(
        eg.seen(),
        vec![("provider:openai".to_string(), common::CONV.to_string(), 11)]
    );
}

#[tokio::test]
async fn a_failed_outcome_append_withholds_the_reply_after_the_content_left() {
    // Record 1 admission, 2 intent, 3 OUTCOME: fail exactly the outcome. The
    // content has left (the backend was called); the reply must still be
    // withheld, audit-then-respond on the release leg (#146). Deleting
    // `if may_respond(appended)` from the arm turns this red; nothing else does.
    let fx = Fixture::with_policy("prompt-outcome-fail", "Read", GRANTED);
    let records = Records::new(3);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(
        resp.is_none(),
        "a failed outcome append must close frameless: {resp:?}"
    );
    let trail = records.snapshot();
    assert_eq!(trail.len(), 3);
    assert!(trail[1].egress.as_ref().unwrap().is_intent());
    assert_eq!(
        trail[2].egress.as_ref().unwrap().status,
        EgressStatus::Sent,
        "the failed append was the outcome"
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

#[tokio::test]
async fn a_non_text_reply_is_refused_for_delivery_and_recorded_landed_undelivered() {
    struct Picture;
    impl maknae_kernel::Egress for Picture {
        fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
            Ok(())
        }
        fn deadline(&self) -> std::time::Duration {
            std::time::Duration::from_secs(5)
        }
        fn send(
            &self,
            _: &maknae_kernel::DurableEgressIntent,
            _: maknae_kernel::EgressRequest,
        ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
            Ok(maknae_kernel::EgressReply {
                reply: maknae_proto::PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    tool_calls: vec![],
                    blocks: vec![
                        text("ok"),
                        ContentBlock::Image {
                            data: "AA==".into(),
                            mime_type: "image/png".into(),
                        },
                    ],
                    usage: None,
                },
            })
        }
    }
    let fx = Fixture::with_policy("prompt-nontext-reply", "Read", GRANTED);
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Picture),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{resp:?}"
    );
    let outcome = last_prompt_record(&records);
    let e = outcome.egress.as_ref().unwrap();
    assert_eq!(
        (e.status, e.reply_length),
        (EgressStatus::LandedUndelivered, Some(2))
    );
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("permit", "reply refused: non-text", "unauthorized")
    );
    // And an EMPTY reply (legal in ACP) is refused by name, not called non-text.
    struct Silence;
    impl maknae_kernel::Egress for Silence {
        fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
            Ok(())
        }
        fn deadline(&self) -> std::time::Duration {
            std::time::Duration::from_secs(5)
        }
        fn send(
            &self,
            _: &maknae_kernel::DurableEgressIntent,
            _: maknae_kernel::EgressRequest,
        ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
            Ok(maknae_kernel::EgressReply {
                reply: maknae_proto::PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    tool_calls: vec![],
                    blocks: vec![],
                    usage: None,
                },
            })
        }
    }
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Silence),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e)
            if e.code == ProtoErrCode::ReplyUnusable(maknae_proto::ReplyDefect::Empty)),
        "{resp:?}"
    );
    let outcome = last_prompt_record(&records);
    assert_eq!(
        (
            outcome.egress.as_ref().unwrap().reply_length,
            outcome.outcome.reason.as_str()
        ),
        (Some(0), "reply refused: empty")
    );
}

struct TokenLimited;
impl maknae_kernel::Egress for TokenLimited {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        _: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        Err(maknae_kernel::EgressFailure::ReplyUnusable {
            defect: maknae_proto::ReplyDefect::TokenLimit,
            usage: Some(maknae_proto::Usage {
                prompt_tokens: 11,
                completion_tokens: Some(5),
            }),
        })
    }
}

#[tokio::test]
async fn an_unusable_reply_is_landed_undelivered_in_the_trail_and_named_on_the_wire() {
    let fx = Fixture::with_policy("prompt-reply-unusable", "Read", GRANTED);
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("sentinel-524-tokenlimit"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(TokenLimited),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e)
            if e.code == ProtoErrCode::ReplyUnusable(maknae_proto::ReplyDefect::TokenLimit)
                && e.message == maknae_proto::REPLY_UNUSABLE_MESSAGE),
        "{resp:?}"
    );
    let outcome = last_prompt_record(&records);
    let e = outcome.egress.as_ref().unwrap();
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str(),
            e.status,
            e.reply_length,
            e.prompt_tokens,
            e.completion_tokens,
        ),
        (
            "permit",
            "reply unusable: token-limit",
            "unavailable",
            EgressStatus::LandedUndelivered,
            None,
            Some(11),
            Some(5),
        )
    );
}

#[tokio::test]
async fn a_failed_intent_append_means_nothing_is_sent() {
    // Record 1 is admission, record 2 is the intent: fail exactly that one.
    let fx = Fixture::with_policy("prompt-append-fail", "Read", GRANTED);
    let records = Records::new(2);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(
        resp.is_none(),
        "a failed intent append must close frameless, like every audit failure: {resp:?}"
    );
    let trail = records.snapshot();
    assert!(
        trail[1].egress.as_ref().unwrap().is_intent(),
        "the injected failure must hit the intent, not admission"
    );
    assert_eq!(eg.calls(), vec!["ready"]);
}

#[tokio::test]
async fn a_failed_send_is_an_outcome_deny_after_a_real_intent() {
    let fx = Fixture::with_policy("prompt-send-fail", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        fail_send: true,
        ..Default::default()
    });
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let outcome = last_prompt_record(&records);
    assert_eq!(outcome.egress.unwrap().status, EgressStatus::Failed);
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("deny", "unavailable")
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

/// #240 (critical review): the egress breaker's OTHER half. Admission takes
/// an in-flight slot on every send; a send that returns must give it back,
/// or the daemon refuses every prompt after its first thirty-two — for the
/// rest of its life, with no diagnostic. One more sequential send than the
/// cap, through the real handler: every one must reach the backend.
#[tokio::test]
async fn every_returned_send_releases_its_breaker_slot_so_sequential_sends_never_hit_the_cap() {
    // its own fixture name: the directory is keyed by name and pid, and a
    // sibling test's Drop would remove a shared one mid-loop
    let fx = Fixture::with_policy("prompt-breaker", "Read", GRANTED);
    let eg = Arc::new(Recording::default());
    let n = usize::from(maknae_kernel::BLOCKING_BREAKER_MAX_IN_FLIGHT) + 1;
    for i in 0..n {
        let records = Records::new(0);
        let resp = fx
            .roundtrip(
                prompt("hello world"),
                Arc::clone(&records),
                Some("openai"),
                eg.clone(),
            )
            .await
            .expect("a reply frame");
        assert!(
            matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
            "send {i} of {n}: {resp:?}"
        );
    }
    assert_eq!(eg.seen().len(), n);
}

#[tokio::test]
async fn unusable_replies_are_not_expiries_so_they_never_trip_the_breaker() {
    let fx = Fixture::with_policy("prompt-reply-unusable-breaker", "Read", GRANTED);
    let n = usize::from(maknae_kernel::BLOCKING_BREAKER_MAX_IN_FLIGHT) + 1;
    for i in 0..n {
        let resp = fx
            .roundtrip(
                prompt("hello world"),
                Records::new(0),
                Some("openai"),
                Arc::new(TokenLimited),
            )
            .await
            .expect("a refusal frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e)
                if e.code == ProtoErrCode::ReplyUnusable(maknae_proto::ReplyDefect::TokenLimit)),
            "send {i} of {n}: {resp:?}"
        );
    }
}

#[tokio::test]
async fn a_send_past_the_egress_deadline_is_deadline_expired_delivery_unknown() {
    let fx = Fixture::with_policy("prompt-deadline", "Read", GRANTED);
    let records = Records::new(0);
    // #240: the deadline is the BACKEND's (`egress.deadline_ms` in production),
    // not the transport read timeout — that one stays at its default here to
    // prove it is no longer what bounds the send.
    let cfg = maknae_config::transport_from_section(None).unwrap();
    // The abandoned blocking worker keeps sleeping after the handler returns
    // at 200ms; the tokio test runtime waits for it on drop (~1.3s).
    // Deliberate: do not "optimise" the sleep away.
    let eg = Arc::new(Recording {
        sleep: Some(Duration::from_millis(1500)),
        deadline: Some(Duration::from_millis(200)),
        ..Default::default()
    });
    let resp = fx
        .roundtrip_with_config(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
            cfg,
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let outcome = last_prompt_record(&records);
    assert_eq!(
        outcome.egress.unwrap().status,
        EgressStatus::DeadlineExpired
    );
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str()
        ),
        ("deny", "send deadline expired")
    );
}

/// #240 (codex): the backend's OWN expiry — the socket's wall-clock budget
/// usually fires before the kernel's outer timeout on the same value — is the
/// same delivery-unknown outcome, never `Failed` ("nothing left").
#[tokio::test]
async fn a_backend_reported_deadline_is_deadline_expired_delivery_unknown_too() {
    let fx = Fixture::with_policy("prompt-inner-deadline", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        fail_deadline: true,
        ..Default::default()
    });
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let outcome = last_prompt_record(&records);
    assert_eq!(
        outcome.egress.unwrap().status,
        EgressStatus::DeadlineExpired
    );
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str()
        ),
        ("deny", "send deadline expired")
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

/// #240 (codex): a failure AFTER the request left the kernel — the deputy
/// hung up or answered with garbage — is `OutcomeUnknown`, never `Failed`: the
/// provider may have the prompt, and "nothing left" would be a false record.
#[tokio::test]
async fn a_failure_after_the_request_left_is_outcome_unknown_never_failed() {
    let fx = Fixture::with_policy("prompt-after-send", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        fail_after_send: true,
        ..Default::default()
    });
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let outcome = last_prompt_record(&records);
    assert_eq!(outcome.egress.unwrap().status, EgressStatus::OutcomeUnknown);
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("deny", "send outcome unknown", "unavailable")
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

#[tokio::test]
async fn a_deputy_refusal_before_any_provider_io_is_recorded_failed_never_outcome_unknown() {
    let fx = Fixture::with_policy("prompt-refused-before-send", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        fail_refused_before_send: true,
        ..Default::default()
    });
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let outcome = last_prompt_record(&records);
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("deny", "send failed", "unavailable")
    );
    assert_eq!(outcome.egress.unwrap().status, EgressStatus::Failed);
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

#[tokio::test]
async fn a_deputy_at_capacity_is_recorded_failed_and_named_unavailable_to_the_subject() {
    let fx = Fixture::with_policy("prompt-at-capacity", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        fail_at_capacity: true,
        ..Default::default()
    });
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::EgressUnavailable),
        "{:?}",
        resp.result
    );
    let outcome = last_prompt_record(&records);
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("deny", "send failed", "unavailable")
    );
    assert_eq!(outcome.egress.unwrap().status, EgressStatus::Failed);
    assert_eq!(eg.calls(), vec!["ready", "send"]);
}

#[tokio::test]
async fn the_requested_reply_cap_is_on_the_intent_and_reaches_the_deputy() {
    let fx = Fixture::with_policy("prompt-cap", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let verb = Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns: vec![Turn::User {
            content: vec![text("hello")],
        }],
        output_tokens: Some(512),
        choice: Some(common::test_choice()),
    };
    fx.roundtrip(verb, Arc::clone(&records), Some("openai"), eg.clone())
        .await
        .expect("a reply frame");
    let trail = records.snapshot();
    let intent = trail
        .iter()
        .find(|r| r.egress.as_ref().is_some_and(|e| e.is_intent()))
        .expect("an intent record");
    assert_eq!(intent.egress.as_ref().unwrap().output_tokens, Some(512));
    assert_eq!(
        eg.requested(),
        vec![(
            Some(512),
            Some(maknae_proto::OutputTokensField::MaxCompletionTokens)
        )]
    );
}

#[tokio::test]
async fn the_providers_usage_reaches_the_outcome_record() {
    let fx = Fixture::with_policy("prompt-usage", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        reply_usage: Some(maknae_proto::Usage {
            prompt_tokens: 77,
            completion_tokens: Some(5),
        }),
        ..Default::default()
    });
    fx.roundtrip(
        prompt("hello"),
        Arc::clone(&records),
        Some("openai"),
        eg.clone(),
    )
    .await
    .expect("a reply frame");
    let trail = records.snapshot();
    let outcome = trail
        .iter()
        .find(|r| {
            r.egress
                .as_ref()
                .is_some_and(|e| e.status == EgressStatus::Sent)
        })
        .expect("an outcome record");
    let e = outcome.egress.as_ref().unwrap();
    assert_eq!((e.prompt_tokens, e.completion_tokens), (Some(77), Some(5)));
}

#[tokio::test]
async fn non_text_content_and_a_bad_conversation_id_are_refused_before_any_decision() {
    let fx = Fixture::with_policy("prompt-shape", "Read", GRANTED);
    for (verb, needle) in [
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![Turn::User {
                    content: vec![ContentBlock::Image {
                        data: "AA==".into(),
                        mime_type: "image/png".into(),
                    }],
                }],
                output_tokens: None,
                choice: None,
            },
            "image",
        ),
        (
            Verb::SessionPrompt {
                conversation: "has space".into(),
                turns: vec![Turn::User {
                    content: vec![text("x")],
                }],
                output_tokens: None,
                choice: None,
            },
            "conversation",
        ),
        (
            Verb::SessionPrompt {
                conversation: "c".repeat(33),
                turns: vec![Turn::User {
                    content: vec![text("x")],
                }],
                output_tokens: None,
                choice: None,
            },
            "conversation",
        ),
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            },
            "no turns",
        ),
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![Turn::User {
                    content: vec![text("x")],
                }],
                output_tokens: Some(0),
                choice: None,
            },
            "reply cap not acceptable",
        ),
        // #264 review round 5: the blank-TEXT shapes, on the PRODUCTION chain.
        // The justification for placing the content-bearing check in
        // `admitted_blocks` is that a refusal produces an accurate `deny`
        // record BEFORE the write-ahead intent — and that property lives in
        // this pre-gate, not in the predicate. A `handle::decide` test in the
        // deputy cannot prove it: different binary, no `run.rs`, no audit
        // record, no PDP counter.
        //
        // Load-bearing since #264 prepends a trusted preamble: a prompt with
        // nothing in it would otherwise reach the provider as a well-formed
        // request answered from the system prompt alone — "sent nothing"
        // masquerading as a turn.
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![Turn::User {
                    content: vec![text("")],
                }],
                output_tokens: None,
                choice: None,
            },
            "no text to send",
        ),
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![Turn::User {
                    content: vec![text("   \n\t ")],
                }],
                output_tokens: None,
                choice: None,
            },
            "no text to send",
        ),
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![Turn::User {
                    content: vec![text(""), text("  ")],
                }],
                output_tokens: None,
                choice: None,
            },
            "no text to send",
        ),
        // #241: a client-supplied tool call over its argument bound is
        // refused by SHAPE admission at the pre-gate — before any intent
        // record, before the PDP. The payload is well under the default
        // `prompt_max_bytes`, so the frame itself is accepted and the pre-gate
        // is what refuses.
        (
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![
                    Turn::User {
                        content: vec![text("q")],
                    },
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![],
                        tool_calls: vec![ProposedToolCall {
                            form: None,
                            name: "read_file".into(),
                            call_id: "c1".into(),
                            arguments: SecretText::from(maknae_io::Zeroizing::new(
                                "a".repeat(maknae_proto::MAX_TOOL_CALL_ARGS_BYTES + 1),
                            )),
                            refused: None,
                        }],
                    },
                ],
                output_tokens: None,
                choice: None,
            },
            "shape admission",
        ),
    ] {
        let records = Records::new(0);
        let eg = Arc::new(Recording::default());
        let resp = fx
            .roundtrip(verb, Arc::clone(&records), Some("openai"), eg.clone())
            .await
            .expect("a BadRequest frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::BadRequest),
            "{needle}: {resp:?}"
        );
        let rec = last_prompt_record(&records);
        assert!(
            rec.outcome.reason.contains(needle),
            "{}",
            rec.outcome.reason
        );
        assert!(
            rec.egress.is_none(),
            "a pre-gate refusal carries no egress block"
        );
        assert!(eg.calls().is_empty());
    }
}

#[tokio::test]
async fn the_operand_pre_gate_never_consults_the_pdp_and_the_observer_is_live() {
    // The Composition, wrapped so its decisions can be counted. First prove the
    // observer works: a well-formed prompt is decided exactly once.
    let fx = Fixture::with_policy("prompt-pdp-count", "Read", GRANTED);
    let counting = Arc::new(Counting {
        inner: fx.authorizer(),
        decisions: std::sync::atomic::AtomicUsize::new(0),
    });
    let resp = fx
        .roundtrip_with_authorizer(
            Arc::clone(&counting),
            prompt("hello"),
            Records::new(0),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await
        .expect("a frame");
    assert!(matches!(
        resp.result,
        RespResult::Ok(Payload::PromptReply(_))
    ));
    assert_eq!(
        counting.decisions.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the observer must see the one decision a well-formed prompt gets"
    );
    // Now every malformed shape: BadRequest, and ZERO decisions.
    for verb in [
        Verb::SessionPrompt {
            conversation: common::CONV.into(),
            turns: vec![Turn::User {
                content: vec![ContentBlock::Image {
                    data: "AA==".into(),
                    mime_type: "image/png".into(),
                }],
            }],
            output_tokens: None,
            choice: None,
        },
        Verb::SessionPrompt {
            conversation: "has space".into(),
            turns: vec![Turn::User {
                content: vec![text("x")],
            }],
            output_tokens: None,
            choice: None,
        },
        Verb::SessionPrompt {
            conversation: common::CONV.into(),
            turns: vec![],
            output_tokens: None,
            choice: None,
        },
        // #264 round 5: a prompt bearing no text must also cost ZERO PDP
        // decisions — it is refused by the operand pre-gate, not by policy.
        Verb::SessionPrompt {
            conversation: common::CONV.into(),
            turns: vec![Turn::User {
                content: vec![text("   ")],
            }],
            output_tokens: None,
            choice: None,
        },
    ] {
        let counting = Arc::new(Counting {
            inner: fx.authorizer(),
            decisions: std::sync::atomic::AtomicUsize::new(0),
        });
        let resp = fx
            .roundtrip_with_authorizer(
                Arc::clone(&counting),
                verb,
                Records::new(0),
                Some("openai"),
                Arc::new(Recording::default()),
            )
            .await
            .expect("a BadRequest frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::BadRequest)
        );
        assert_eq!(
            counting.decisions.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a malformed operand must be refused BEFORE the PDP"
        );
    }
}

#[tokio::test]
async fn a_malformed_prompt_frame_never_carries_its_bytes_into_the_trail() {
    // A decode failure's diagnostic quotes the offending value (serde: `invalid
    // type: string "…"`). A block shaped `{"Text": "<sentinel>"}` is malformed
    // (Text is a map), and the sentinel must not reach any record.
    // Hand-emitted CBOR (the kernel's test crate carries no CBOR dependency):
    // {"protocol_version": 1, "verb": {"SessionPrompt": {"conversation": "c",
    //  "turns": [{"User": {"content": [{"Text": "<sentinel>"}]}}]}}}. The
    // sentinel sits one level deeper than before, inside a `Turn::User`, and
    // `ContentBlock::Text` must be a MAP; the bare string there is what makes
    // the decoder quote the value in its diagnostic.
    let sentinel = "PROMPT_PLAINTEXT_REVIEW_SENTINEL";
    fn tstr(out: &mut Vec<u8>, s: &str) {
        let n = s.len();
        if n < 24 {
            out.push(0x60 | n as u8);
        } else {
            out.push(0x78);
            out.push(n as u8);
        }
        out.extend_from_slice(s.as_bytes());
    }
    let mut raw = Vec::new();
    raw.push(0xa2);
    tstr(&mut raw, "protocol_version");
    raw.push(0x01);
    tstr(&mut raw, "verb");
    raw.push(0xa1);
    tstr(&mut raw, "SessionPrompt");
    raw.push(0xa2);
    tstr(&mut raw, "conversation");
    tstr(&mut raw, "c");
    tstr(&mut raw, "turns");
    raw.push(0x81); // array(1)
    raw.push(0xa1); // map(1)
    tstr(&mut raw, "User"); //   "User":
    raw.push(0xa1); //   map(1)
    tstr(&mut raw, "content"); //     "content":
    raw.push(0x81); //     array(1)
    raw.push(0xa1); //     map(1)
    tstr(&mut raw, "Text"); //       "Text":
    tstr(&mut raw, sentinel); //       a BARE STRING where a map is expected

    // Prove the frame is the malformed shape intended: it must NOT decode.
    assert!(maknae_proto::decode_request(&raw).is_err());
    let fx = Fixture::with_policy("prompt-sentinel", "Read", GRANTED);
    let records = Records::new(0);
    let resp = fx
        .roundtrip_raw(
            &raw,
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await;
    assert!(
        resp.is_none(),
        "a decode failure is audited and CLOSED, never answered: {resp:?}"
    );
    let trail = serde_json::to_string(&records.snapshot()).unwrap();
    assert!(
        !trail.contains(sentinel),
        "client bytes reached the trail: {trail}"
    );
    assert!(
        trail.contains("malformed request: decode"),
        "the class is recorded, not the diagnostic: {trail}"
    );
}

#[tokio::test]
async fn a_pre_gate_refusal_whose_record_cannot_be_appended_is_closed_frameless() {
    let fx = Fixture::with_policy("prompt-shape-nofr", "Read", GRANTED);
    let records = Records::new(2); // admission lands; the pre-gate deny record fails
    let resp = fx
        .roundtrip(
            Verb::SessionPrompt {
                conversation: common::CONV.into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            },
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await;
    assert!(resp.is_none(), "{resp:?}");
}

#[tokio::test]
async fn a_prompt_outside_the_allowlist_is_a_deny_recorded_as_an_attempted_redirect() {
    let fx = Fixture::with_policy(
        "prompt-redirect",
        "Read",
        &GRANTED.replace("provider:openai", "provider:other"),
    );
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let rec = last_prompt_record(&records);
    assert_eq!(rec.outcome.result, "deny");
    assert!(rec.outcome.reason.contains("destination not allowlisted"));
    assert!(eg.calls().is_empty());
}

#[tokio::test]
async fn an_ungranted_prompt_is_unauthorized_on_the_wire_and_an_absence_then_deny_in_the_trail() {
    // Spec §6: destination without the action grant → NotApplicable, then finalize → Deny.
    let fx = Fixture::with_policy(
        "prompt-ungranted",
        "Read",
        "destinations:\n  user:\n    allow: [\"provider:openai\"]\n",
    );
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let rec = last_prompt_record(&records);
    assert_eq!(rec.outcome.result, "deny");
    // finalize renders the ABSENCE's note as the reason; an implementation that
    // made NoMatch a direct Deny would carry a different reason and fail here.
    assert_eq!(rec.outcome.reason, "role user: no rule for session.prompt");
    assert!(eg.calls().is_empty());
}

#[tokio::test]
async fn zero_authorized_providers_refuses_every_prompt_before_the_pdp() {
    let fx = Fixture::with_policy("prompt-noprov", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let counting = Arc::new(Counting {
        inner: fx.authorizer(),
        decisions: std::sync::atomic::AtomicUsize::new(0),
    });
    let resp = fx
        .roundtrip_with_authorizer(
            Arc::clone(&counting),
            prompt("hello"),
            Arc::clone(&records),
            None,
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let rec = last_prompt_record(&records);
    assert_eq!(
        (rec.outcome.result.as_str(), rec.outcome.reason.as_str()),
        ("deny", maknae_kernel::ChoiceRefusal::NoProviders.reason())
    );
    assert_eq!(
        counting.decisions.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(eg.calls().is_empty());
    assert!(records
        .snapshot()
        .iter()
        .all(|r| r.egress.as_ref().is_none_or(|e| !e.is_intent())));
}

#[tokio::test]
async fn every_admission_refusal_is_a_content_free_deny_with_no_intent_and_no_pdp_decision() {
    use maknae_kernel::ChoiceRefusal;
    let mut fx = Fixture::with_policy("prompt-admission", "Read", GRANTED);
    let mut bad_field = common::test_choice();
    bad_field.key_field = "api 153 sentinel".into();
    let cases: Vec<(
        Option<&str>,
        Option<maknae_proto::ProviderChoice>,
        ChoiceRefusal,
    )> = vec![
        (Some("root"), None, ChoiceRefusal::NoChoice),
        (
            Some("root"),
            Some(common::choice(
                "anthropic-153-sentinel",
                common::TEST_MODEL,
                "openai/personal",
            )),
            ChoiceRefusal::UnknownProvider,
        ),
        (
            Some("root"),
            Some(common::choice(
                "openai",
                "gpt-153-sentinel",
                "openai/personal",
            )),
            ChoiceRefusal::ModelNotListed,
        ),
        (
            Some("Root"),
            Some(common::test_choice()),
            ChoiceRefusal::UnsafeUsername,
        ),
        (
            Some(""),
            Some(common::test_choice()),
            ChoiceRefusal::UnsafeUsername,
        ),
        (
            Some("root"),
            Some(common::choice(
                "openai",
                common::TEST_MODEL,
                "../bob-153-sentinel/openai",
            )),
            ChoiceRefusal::MalformedSubpath,
        ),
        (
            Some("root"),
            Some(common::choice(
                "openai",
                common::TEST_MODEL,
                "data/sentinel-153",
            )),
            ChoiceRefusal::MalformedSubpath,
        ),
        (Some("root"), Some(bad_field), ChoiceRefusal::MalformedField),
    ];
    for (user, choice, want) in cases {
        fx.peer_user = user.map(str::to_string);
        let records = Records::new(0);
        let eg = Arc::new(Recording::default());
        let counting = Arc::new(Counting {
            inner: fx.authorizer(),
            decisions: std::sync::atomic::AtomicUsize::new(0),
        });
        let resp = fx
            .roundtrip_with_authorizer(
                Arc::clone(&counting),
                prompt_choosing("hello", choice),
                Arc::clone(&records),
                Some("openai"),
                eg.clone(),
            )
            .await
            .expect("a refusal frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
            "{want:?}: {resp:?}"
        );
        let rec = last_prompt_record(&records);
        assert_eq!(
            (
                rec.outcome.result.as_str(),
                rec.outcome.reason.as_str(),
                rec.outcome.posture.as_str()
            ),
            ("deny", want.reason(), "unauthorized"),
            "{want:?}"
        );
        assert_eq!(rec.object, None, "{want:?}");
        assert!(rec.egress.is_none(), "{want:?}");
        assert!(
            records
                .snapshot()
                .iter()
                .all(|r| r.egress.as_ref().is_none_or(|e| !e.is_intent())),
            "{want:?}"
        );
        assert_eq!(
            counting.decisions.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{want:?}: admission runs before the PDP"
        );
        assert!(eg.calls().is_empty(), "{want:?}");
        let trail = serde_json::to_string(&records.snapshot()).unwrap();
        for wire in [
            "153-sentinel",
            "153 sentinel",
            "sentinel-153",
            "openai/personal",
        ] {
            assert!(
                !trail.contains(wire),
                "{want:?}: request text {wire} reached the trail"
            );
        }
    }
}

#[tokio::test]
async fn a_provider_the_role_is_not_granted_is_denied_by_the_pdp_on_its_admitted_name() {
    const SENTINEL: &str = "sentinel-153-ungranted";
    let fx = Fixture::with_policy("prompt-ungranted-dest", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let counting = Arc::new(Counting {
        inner: fx.authorizer(),
        decisions: std::sync::atomic::AtomicUsize::new(0),
    });
    let resp = fx
        .roundtrip_with_authorizer(
            Arc::clone(&counting),
            prompt_choosing(
                "hello",
                Some(common::choice(
                    SENTINEL,
                    common::TEST_MODEL,
                    "openai/personal",
                )),
            ),
            Arc::clone(&records),
            Some(SENTINEL),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let rec = last_prompt_record(&records);
    assert_eq!(rec.outcome.result, "deny");
    assert_eq!(
        rec.outcome.reason,
        format!("destination not allowlisted for role user: provider:{SENTINEL}")
    );
    assert_eq!(
        counting.decisions.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(eg.calls().is_empty());
    assert!(records
        .snapshot()
        .iter()
        .all(|r| r.egress.as_ref().is_none_or(|e| !e.is_intent())));
}

#[tokio::test]
async fn a_subject_prompt_on_an_unlisted_model_is_denied_end_to_end() {
    let name = common::euid_name();
    let mut fx = Fixture::with_policy(
        "prompt-subject-model",
        "Read",
        &format!(
            "{GRANTED}subjects:\n  {name}:\n    models:\n      allow: [\"openai/other-model\"]\n"
        ),
    );
    fx.principal.uid = fx.principal.uid.wrapping_add(1);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip_with_authorizer(
            fx.authorizer(),
            prompt_choosing("hello", Some(common::test_choice())),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized));
    let rec = last_prompt_record(&records);
    assert_eq!(rec.outcome.result, "deny");
    assert!(
        rec.outcome.reason.contains(&name) && rec.outcome.reason.contains("openai/test-model"),
        "{}",
        rec.outcome.reason
    );
    assert!(eg.calls().is_empty());
}

#[tokio::test]
async fn a_subject_prompt_on_a_listed_model_is_permitted_end_to_end() {
    let name = common::euid_name();
    let mut fx = Fixture::with_policy(
        "prompt-subject-model-listed",
        "Read",
        &format!(
            "{GRANTED}subjects:\n  {name}:\n    models:\n      allow: [\"openai/other-model\", \"openai/{}\"]\n",
            common::TEST_MODEL
        ),
    );
    fx.principal.uid = fx.principal.uid.wrapping_add(1);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip_with_authorizer(
            fx.authorizer(),
            prompt_choosing("hello", Some(common::test_choice())),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!(eg.chosen().len(), 1);
}

#[tokio::test]
async fn the_key_path_is_the_peers_own_username_under_the_root_prefix_and_only_the_model_reaches_the_trail(
) {
    let mut fx = Fixture::with_policy("prompt-keypath", "Read", GRANTED);
    fx.peer_user = Some("alice".into());
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!(
        eg.chosen(),
        vec![(
            common::TEST_MODEL.to_string(),
            "maknae/users/alice/openai/personal".to_string(),
            "api_key".to_string(),
            maknae_proto::SEALED_KEY_MIN_BYTES
        )]
    );
    let egress: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter_map(|r| r.egress)
        .collect();
    assert_eq!(
        egress
            .iter()
            .map(|e| (e.status, e.model.as_deref()))
            .collect::<Vec<_>>(),
        vec![
            (EgressStatus::IntentOnly, Some(common::TEST_MODEL)),
            (EgressStatus::Sent, Some(common::TEST_MODEL)),
        ]
    );
    let trail = serde_json::to_string(&records.snapshot()).unwrap();
    for never in ["maknae/users", "openai/personal", "api_key", "90,90"] {
        assert!(!trail.contains(never), "{never} reached the trail: {trail}");
    }
}

#[tokio::test]
async fn an_oversize_reply_is_refused_as_too_large_never_truncated() {
    struct Huge;
    impl maknae_kernel::Egress for Huge {
        fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
            Ok(())
        }
        fn deadline(&self) -> std::time::Duration {
            std::time::Duration::from_secs(5)
        }
        fn send(
            &self,
            _: &maknae_kernel::DurableEgressIntent,
            _: maknae_kernel::EgressRequest,
        ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
            Ok(maknae_kernel::EgressReply {
                reply: maknae_proto::PromptReply {
                    menu_bytes: 0,
                    reasoning: None,
                    tool_calls: vec![],
                    blocks: vec![text(&"x".repeat(1 << 20))],
                    usage: None,
                },
            })
        }
    }
    let fx = Fixture::with_policy("prompt-huge", "Read", GRANTED);
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Huge),
        )
        .await
        .expect("a TooLarge frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::TooLarge),
        "{resp:?}"
    );
    // ADR-0023 decision 3: the egress went out, the reply arrived, the loop never got it.
    let outcome = last_prompt_record(&records);
    let e = outcome.egress.as_ref().unwrap();
    assert_eq!(
        (e.status, e.reply_length),
        (EgressStatus::LandedUndelivered, Some(1 << 20))
    );
    // permit: the content left; only delivery back was refused.
    assert_eq!(
        (
            outcome.outcome.result.as_str(),
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("permit", "reply refused: oversize", "refused-oversize")
    );
    assert!(
        !serde_json::to_string(&records.snapshot())
            .unwrap()
            .contains("xxxxxxxx"),
        "the refused reply must not reach the trail"
    );
}

/// Installs a live baseline at its first decision, before the composition takes
/// its turn: the window between a request's admission and its decision.
struct InstallsAtTheFirstDecision<B: maknae_authz_basic::Baseline> {
    pdp: Arc<maknae_kernel::Composition<B>>,
    next: Mutex<Option<maknae_kernel::LiveValues>>,
}
impl<B: maknae_authz_basic::Baseline + Send + Sync> maknae_security::Authorizer
    for InstallsAtTheFirstDecision<B>
{
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.decide_cited(req).verdict
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.decide_cited(req).into()
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        if let Some(values) = self.next.lock().unwrap().take() {
            self.pdp.install_live(values).unwrap();
        }
        self.pdp.decide_cited(req)
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        reqs.iter().map(|r| self.decide_cited(r)).collect()
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.pdp.subjects()
    }
    fn backend_name(&self) -> String {
        self.pdp.backend_name()
    }
}

impl<B: maknae_authz_basic::Baseline> maknae_kernel::CatalogNow for InstallsAtTheFirstDecision<B> {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        std::sync::Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.pdp.catalog_now(uid, forges)
    }

    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.pdp.catalog_stamp(uid, forges)
    }

    fn forge_credentials(&self, _agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        Vec::new()
    }
}

impl<B: maknae_authz_basic::Baseline> maknae_kernel::SensitiveNow
    for InstallsAtTheFirstDecision<B>
{
    fn sensitive_now(&self) -> std::sync::Arc<maknae_config::SensitiveList> {
        self.pdp.sensitive_now()
    }
}

fn providers_named(names: &[&str]) -> Option<maknae_kernel::ProviderAuthority> {
    use maknae_config::Value;
    let entries = names
        .iter()
        .map(|n| {
            Value::Map(vec![
                ("name".into(), Value::Str((*n).into())),
                (
                    "endpoint".into(),
                    Value::Str("http://127.0.0.1:1/v1".into()),
                ),
                (
                    "models".into(),
                    Value::Seq(vec![Value::Str(common::TEST_MODEL.into())]),
                ),
            ])
        })
        .collect();
    Some(maknae_kernel::ProviderAuthority {
        set: maknae_config::providers_from_section(Some(&Value::Seq(entries))).unwrap(),
        user_prefix: common::TEST_USER_PREFIX.into(),
        agent_prefix: None,
    })
}

/// Principal A with providers {openai, anthropic}, then an install making the peer the
/// principal and dropping openai: a prompt to openai admitted before the install and
/// decided after it is refused, since neither baseline permits it.
#[tokio::test]
async fn a_prompt_admitted_before_a_live_install_and_decided_after_it_is_refused() {
    let mut fx = Fixture::with_policy(
        "prompt-live-race",
        "Read",
        "roles:\n  admin:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  admin:\n    allow: [\"provider:openai\", \"provider:anthropic\"]\n",
    );
    std::fs::remove_file(fx.paths().bindings).unwrap();
    let peer = fx.principal.clone();
    fx.principal.uid = peer.uid.wrapping_add(1);
    let composition = fx.authorizer_with_live(maknae_kernel::LiveConfig::new(
        Default::default(),
        providers_named(&["openai", "anthropic"]),
    ));
    let live = Arc::clone(composition.live());
    let pdp = InstallsAtTheFirstDecision {
        pdp: composition,
        next: Mutex::new(Some(maknae_kernel::LiveValues {
            principal: peer,
            view: Default::default(),
            providers: providers_named(&["anthropic"]),
        })),
    };
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let (client, task, body) = fx.start_with_live(
        Arc::new(pdp),
        Arc::clone(&live),
        prompt("hello"),
        None,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        eg.clone(),
        maknae_kernel::AttemptCaps::default(),
    );
    let resp = Fixture::exchange(client, task, &body)
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
        "{resp:?}"
    );
    assert_eq!(live.generation(), 1, "the install landed");
    assert!(eg.calls().is_empty(), "nothing left: {:?}", eg.calls());
    let rec = last_prompt_record(&records);
    assert_eq!(
        (rec.outcome.result.as_str(), rec.outcome.reason.as_str()),
        (
            "deny",
            "the live baseline changed between admission and decision"
        )
    );
}

#[tokio::test]
async fn a_reply_over_the_cap_only_because_of_its_reasoning_is_delivered_without_it() {
    struct LongThinker;
    impl maknae_kernel::Egress for LongThinker {
        fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
            Ok(())
        }
        fn deadline(&self) -> std::time::Duration {
            std::time::Duration::from_secs(5)
        }
        fn send(
            &self,
            _: &maknae_kernel::DurableEgressIntent,
            _: maknae_kernel::EgressRequest,
        ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
            Ok(maknae_kernel::EgressReply {
                reply: maknae_proto::PromptReply {
                    menu_bytes: 0,
                    blocks: vec![text(&"a".repeat(4096))],
                    tool_calls: vec![],
                    usage: None,
                    reasoning: Some(SecretText::from(maknae_io::Zeroizing::new(
                        "r".repeat(maknae_proto::MAX_REASONING_BYTES),
                    ))),
                },
            })
        }
    }
    let fx = Fixture::with_policy("prompt-shed-reasoning", "Read", GRANTED);
    let records = Records::new(0);
    let mut cfg = maknae_config::transport_from_section(None).unwrap();
    cfg.prompt_max_bytes = maknae_config::PROMPT_MAX_BYTES_FLOOR;
    let resp = fx
        .roundtrip_with_config(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(LongThinker),
            cfg,
        )
        .await
        .expect("a reply frame");
    let RespResult::Ok(Payload::PromptReply(reply)) = resp.result else {
        panic!("{resp:?}")
    };
    assert_eq!(reply.reasoning, None);
    assert_eq!(reply.blocks.len(), 1);
    let outcome = last_prompt_record(&records);
    let e = outcome.egress.as_ref().unwrap();
    assert_eq!((e.status, e.reply_length), (EgressStatus::Sent, Some(4096)));
}

fn plain_call(name: &str, id: &str) -> ProposedToolCall {
    ProposedToolCall {
        form: None,
        name: name.into(),
        call_id: id.into(),
        arguments: SecretText::from(maknae_io::Zeroizing::new("{}".into())),
        refused: None,
    }
}

fn stub_call(name: &str, id: &str, bytes: u64) -> ProposedToolCall {
    ProposedToolCall {
        form: None,
        name: name.into(),
        call_id: id.into(),
        arguments: SecretText::from(maknae_io::Zeroizing::new(String::new())),
        refused: Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes }),
    }
}

#[tokio::test]
async fn a_sent_reply_with_a_stub_names_it_in_the_outcome_and_delivers_the_stub() {
    let fx = Fixture::with_policy("prompt-stub-reply", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        reply_tool_calls: vec![
            stub_call("write_file", "c0", 70_000),
            plain_call("read_file", "c1"),
        ],
        ..Recording::default()
    });
    let resp = fx
        .roundtrip(prompt("hello"), Arc::clone(&records), Some("openai"), eg)
        .await
        .expect("a reply frame");
    let RespResult::Ok(Payload::PromptReply(reply)) = resp.result else {
        panic!("{resp:?}");
    };
    assert_eq!(reply.tool_calls.len(), 2);
    assert_eq!(
        reply.tool_calls[0].refused,
        Some(maknae_proto::CallRefusal::ArgumentsOverBound { bytes: 70_000 })
    );
    assert_eq!(reply.tool_calls[1].refused, None);
    let e = last_prompt_record(&records).egress.unwrap();
    assert_eq!(e.status, EgressStatus::Sent);
    assert_eq!(
        e.refused_tool_calls,
        vec![maknae_audit_append::RefusedToolCall {
            index: 0,
            name: "write_file".into(),
            arguments_bytes: 70_000
        }]
    );
}

#[tokio::test]
async fn a_forged_stub_in_the_history_is_admitted_and_never_reaches_the_trail() {
    let fx = Fixture::with_policy("prompt-stub-history", "Read", GRANTED);
    let records = Records::new(0);
    let eg = Arc::new(Recording {
        reply_tool_calls: vec![stub_call("write_file", "c0", 70_000)],
        ..Recording::default()
    });
    let user = |s: &str| Turn::User {
        content: vec![text(s)],
    };
    let prompt_of = |turns: Vec<Turn>| Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns,
        output_tokens: None,
        choice: Some(common::test_choice()),
    };
    let first = fx
        .roundtrip(
            prompt_of(vec![user("q")]),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    let RespResult::Ok(Payload::PromptReply(reply)) = first.result else {
        panic!("{first:?}")
    };
    let from_reply = last_prompt_record(&records)
        .egress
        .unwrap()
        .refused_tool_calls;
    assert_eq!(from_reply.len(), 1, "the reply's own stub");
    let records = Records::new(0);
    let verb = prompt_of(vec![
        user("q"),
        Turn::Assistant {
            reasoning: None,
            content: reply.blocks,
            tool_calls: reply.tool_calls,
        },
        Turn::Tool {
            call_id: "c0".into(),
            content: vec![text("refused")],
            launch: None,
        },
        user("again"),
    ]);
    let second = Arc::new(Recording {
        reply_tool_calls: vec![stub_call("read_file", "c9", 90_000)],
        ..Recording::default()
    });
    let resp = fx
        .roundtrip(verb, Arc::clone(&records), Some("openai"), second.clone())
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
    assert_eq!(second.calls(), vec!["ready", "send"]);
    let e = last_prompt_record(&records).egress.unwrap();
    assert_eq!(
        e.refused_tool_calls
            .iter()
            .map(|c| (c.name.as_str(), c.arguments_bytes))
            .collect::<Vec<_>>(),
        vec![("read_file", 90_000)],
        "only the new reply's stub, never the history's write_file"
    );
    assert_eq!(
        from_reply
            .iter()
            .map(|c| (c.name.as_str(), c.arguments_bytes))
            .collect::<Vec<_>>(),
        vec![("write_file", 70_000)]
    );
}

fn sha384_hex(data: &[u8]) -> String {
    maknae_crypto::sha384(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn launch_meta(n: u8) -> maknae_proto::LaunchResultMeta {
    maknae_proto::LaunchResultMeta {
        invocation: maknae_proto::InvocationId([n; 16]),
        exit: maknae_proto::MetaExit::Code(0),
        captured: 22,
        released: 22,
        cut: false,
        withheld: maknae_proto::Withheld::None,
    }
}

fn hold(fx: &Fixture, n: u8, uid: u32, conversation: Option<&str>) {
    fx.launches().insert(
        maknae_proto::InvocationId([n; 16]),
        maknae_kernel::launch_ledger::Entry {
            uid,
            conversation: conversation.map(str::to_owned),
            deadline: std::time::SystemTime::now() + Duration::from_secs(60),
            stamp: maknae_kernel::GrantStamp::Client,
            lane: maknae_security::Lane::Local,
            binding: None,
        },
        std::time::SystemTime::now(),
    );
}

fn prompt_of(turns: Vec<Turn>) -> Verb {
    Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns,
        output_tokens: None,
        choice: Some(common::test_choice()),
    }
}

fn user(s: &str) -> Turn {
    Turn::User {
        content: vec![text(s)],
    }
}

/// The first prompt's reply, echoed, and a tool turn answering it carrying `launch`.
async fn answered_with(fx: &Fixture, launch: Option<maknae_proto::LaunchResultMeta>) -> Vec<Turn> {
    let first = fx
        .roundtrip(
            prompt_of(vec![user("q")]),
            Records::new(0),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await
        .expect("a reply frame");
    let RespResult::Ok(Payload::PromptReply(reply)) = first.result else {
        panic!("{first:?}")
    };
    vec![
        user("q"),
        Turn::Assistant {
            reasoning: None,
            content: reply.blocks,
            tool_calls: reply.tool_calls,
        },
        Turn::Tool {
            call_id: "c0".into(),
            content: vec![text("exit status 0\nsentinel-767-out")],
            launch,
        },
    ]
}

fn launch_records(records: &Records) -> Vec<maknae_audit_append::AuditRecord> {
    records
        .snapshot()
        .into_iter()
        .filter(|r| r.launch_result.is_some())
        .collect()
}

#[tokio::test]
async fn launch_meta_is_recorded_and_never_sent_to_the_deputy() {
    let fx = Fixture::with_policy("prompt-767-meta", "Read", GRANTED);
    hold(&fx, 1, fx.peer_uid, Some(common::CONV));
    let turns = answered_with(&fx, Some(launch_meta(1))).await;
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt_of(turns),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!(eg.calls(), vec!["ready", "send"]);
    assert_eq!(eg.metas(), 0, "the deputy never sees launch meta");
    let recs = launch_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let rec = &recs[0];
    assert_eq!(
        (
            rec.action.as_str(),
            rec.outcome.result.as_str(),
            rec.outcome.reason.as_str(),
            rec.outcome.posture.as_str()
        ),
        (
            "session.prompt",
            "recorded",
            "launch: the result is recorded",
            "bound"
        )
    );
    assert_eq!(rec.conversation.as_deref(), Some(common::CONV));
    assert_eq!(
        rec.launch_result,
        Some(Box::new(maknae_audit_append::LaunchResultAudit {
            invocation: "01".repeat(16),
            code: 0,
            captured: 22,
            released: 22,
            cut: false,
            withheld: "none".into(),
            labels: vec![],
            bound: true,
            launch_uid: Some(fx.peer_uid),
        }))
    );
    let trail = serde_json::to_string(&records.snapshot()).unwrap();
    assert!(!trail.contains("sentinel-767-out"));
}

#[tokio::test]
async fn meta_on_a_refused_advance_is_not_recorded_and_its_retry_records_it_once() {
    let fx = Fixture::with_policy("prompt-767-refused-advance", "Read", GRANTED);
    hold(&fx, 1, fx.peer_uid, Some(common::CONV));
    let turns = answered_with(&fx, Some(launch_meta(1))).await;
    let id = maknae_proto::ConversationId::parse(common::CONV).unwrap();
    let full = |full: bool| {
        let rec = fx.conversations.get(&id).unwrap();
        fx.conversations
            .update(&id, rec.fence, &mut |r| r.full = full)
            .unwrap();
    };
    full(true);
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt_of(turns.clone()),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a refusal frame");
    assert!(
        matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::TooLarge),
        "{resp:?}"
    );
    assert!(eg.calls().is_empty(), "nothing is sent: {:?}", eg.calls());
    assert!(
        launch_records(&records).is_empty(),
        "a refused advance records no meta: {:?}",
        launch_records(&records)
    );
    full(false);
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt_of(turns),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    let recs = launch_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.posture.as_str()
        ),
        ("recorded", "bound")
    );
}

#[tokio::test]
async fn history_meta_is_not_re_recorded_on_the_next_prompt() {
    let fx = Fixture::with_policy("prompt-767-history", "Read", GRANTED);
    hold(&fx, 1, fx.peer_uid, Some(common::CONV));
    let mut turns = answered_with(&fx, Some(launch_meta(1))).await;
    let records = Records::new(0);
    let second = fx
        .roundtrip(
            prompt_of(turns.clone()),
            Arc::clone(&records),
            Some("openai"),
            Arc::new(Recording::default()),
        )
        .await
        .expect("a reply frame");
    let RespResult::Ok(Payload::PromptReply(reply)) = second.result else {
        panic!("{second:?}")
    };
    assert_eq!(launch_records(&records).len(), 1);
    turns.push(Turn::Assistant {
        reasoning: None,
        content: reply.blocks,
        tool_calls: reply.tool_calls,
    });
    turns.push(user("again"));
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let third = fx
        .roundtrip(
            prompt_of(turns),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(third.result, RespResult::Ok(Payload::PromptReply(_))),
        "{third:?}"
    );
    assert_eq!(eg.metas(), 0);
    assert!(
        launch_records(&records).is_empty(),
        "{:?}",
        launch_records(&records)
    );
}

#[tokio::test]
async fn meta_naming_another_uids_invocation_is_refused() {
    for (tag, uid, conversation, reason) in [
        (
            "prompt-767-uid",
            1,
            Some(common::CONV),
            "launch: the invocation is another uid's",
        ),
        (
            "prompt-767-conv",
            0,
            Some("sentinel-767-other"),
            "launch: the invocation is another conversation's",
        ),
    ] {
        let fx = Fixture::with_policy(tag, "Read", GRANTED);
        let owner = fx.peer_uid + uid;
        hold(&fx, 1, owner, conversation);
        let turns = answered_with(&fx, Some(launch_meta(1))).await;
        let records = Records::new(0);
        let eg = Arc::new(Recording::default());
        let resp = fx
            .roundtrip(
                prompt_of(turns.clone()),
                Arc::clone(&records),
                Some("openai"),
                eg.clone(),
            )
            .await
            .expect("a refusal frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized),
            "{resp:?}"
        );
        assert!(eg.calls().is_empty(), "nothing is sent: {:?}", eg.calls());
        let recs = launch_records(&records);
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(
            (
                recs[0].outcome.result.as_str(),
                recs[0].outcome.reason.as_str(),
                recs[0].outcome.posture.as_str()
            ),
            ("deny", reason, "unauthorized")
        );
        let audit = recs[0].launch_result.as_ref().unwrap();
        assert_eq!((audit.bound, audit.launch_uid), (false, Some(owner)));
        let mut stripped = turns;
        if let Some(Turn::Tool { launch, .. }) = stripped.last_mut() {
            *launch = None;
        }
        let resp = fx
            .roundtrip(
                prompt_of(stripped),
                Records::new(0),
                Some("openai"),
                Arc::new(Recording::default()),
            )
            .await
            .expect("a reply frame");
        assert!(
            matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
            "the refusal did not advance the conversation: {resp:?}"
        );
    }
}

#[tokio::test]
async fn unknown_meta_is_recorded_unbound() {
    let fx = Fixture::with_policy("prompt-767-unbound", "Read", GRANTED);
    let turns = answered_with(&fx, Some(launch_meta(2))).await;
    let records = Records::new(0);
    let eg = Arc::new(Recording::default());
    let resp = fx
        .roundtrip(
            prompt_of(turns),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await
        .expect("a reply frame");
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::PromptReply(_))),
        "{resp:?}"
    );
    assert_eq!((eg.calls().len(), eg.metas()), (2, 0));
    let recs = launch_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str(),
            recs[0].outcome.posture.as_str()
        ),
        (
            "recorded",
            "launch: the launch is not held; the result is recorded unbound",
            "unbound"
        )
    );
    let audit = recs[0].launch_result.as_ref().unwrap();
    assert_eq!((audit.bound, audit.launch_uid), (false, None));
}

/// No agent enrolled; the uids it holds are contained.
#[derive(Default)]
struct Contains(Mutex<std::collections::BTreeSet<u32>>);

impl Contains {
    fn set(&self, uids: &[u32]) {
        *self.0.lock().unwrap() = uids.iter().copied().collect();
    }
}

impl maknae_kernel::EnrollmentView for Contains {
    fn agent_uid(&self, _: &maknae_config::AgentId) -> Option<u32> {
        None
    }
    fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
        Vec::new()
    }
    fn is_enrolled(&self, _: u32) -> bool {
        false
    }
    fn contained(&self, uid: u32) -> bool {
        self.0.lock().unwrap().contains(&uid)
    }
    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.0.lock().unwrap().clone()
    }
    fn unresolved(&self, _: u32) -> bool {
        false
    }
    fn board(&self, _: &maknae_config::AgentId) -> bool {
        false
    }
}

/// A fixture whose person `contain` contains, as a reload publishes it.
fn containable(tag: &str) -> (Fixture, impl Fn() + Send + Sync + Clone + 'static) {
    let (fx, view) = viewed(tag);
    let agents = fx.admission();
    let uid = fx.peer_uid;
    let contain = move || {
        view.set(&[uid]);
        agents.tasks.mark_unenrolled(&*view);
        agents.desired.refresh(&agents.tasks, &*view);
    };
    (fx, contain)
}

fn viewed(tag: &str) -> (Fixture, Arc<Contains>) {
    let view = Arc::new(Contains::default());
    let fx = Fixture::with_policy(tag, "Read", GRANTED)
        .with_view(Arc::clone(&view) as Arc<dyn maknae_kernel::EnrollmentView>);
    (fx, view)
}

/// A backend whose `send` runs `during` and then answers `ok`, or fails with `fail`.
struct During {
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    fail: Option<maknae_kernel::EgressFailure>,
    sends: Mutex<usize>,
}

impl During {
    fn new(during: impl FnOnce() + Send + 'static) -> Arc<Self> {
        Arc::new(Self {
            during: Mutex::new(Some(Box::new(during))),
            fail: None,
            sends: Mutex::new(0),
        })
    }
    fn failing(fail: maknae_kernel::EgressFailure) -> Arc<Self> {
        Arc::new(Self {
            during: Mutex::new(None),
            fail: Some(fail),
            sends: Mutex::new(0),
        })
    }
    fn sends(&self) -> usize {
        *self.sends.lock().unwrap()
    }
}

impl maknae_kernel::Egress for During {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        _: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        *self.sends.lock().unwrap() += 1;
        let during = self.during.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        if let Some(f) = &self.fail {
            return Err(f.clone());
        }
        Ok(maknae_kernel::EgressReply {
            reply: maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: Vec::new(),
                blocks: vec![text("sentinel-875-reply")],
                usage: None,
            },
        })
    }
}

/// `(status, result, reason, posture)` of the prompt's outcome record.
fn stopped_outcome(records: &Records) -> (EgressStatus, String, String, String) {
    let rec = records
        .snapshot()
        .into_iter()
        .find(|r| r.egress.as_ref().is_some_and(|e| !e.is_intent()))
        .expect("an outcome record");
    (
        rec.egress.as_ref().unwrap().status,
        rec.outcome.result,
        rec.outcome.reason,
        rec.outcome.posture,
    )
}

fn refused(resp: &Option<maknae_proto::Response>) -> bool {
    matches!(resp, Some(r) if matches!(r.result, RespResult::Err(ref e) if e.code == ProtoErrCode::Unauthorized))
}

fn row(status: EgressStatus, result: &str, reason: &str) -> (EgressStatus, String, String, String) {
    (status, result.into(), reason.into(), "stopped".into())
}

#[tokio::test]
async fn a_prompt_from_a_person_contained_before_its_send_is_not_sent() {
    let (fx, contain) = containable("prompt-contained-before");
    contain();
    let records = Records::new(0);
    let eg = During::new(|| {});
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(eg.sends(), 0);
    assert_eq!(
        stopped_outcome(&records),
        row(EgressStatus::Failed, "deny", "control-stop-user")
    );
}

#[tokio::test]
async fn a_person_contained_while_their_prompt_waits_for_the_breaker_is_not_sent() {
    let (fx, contain) = containable("prompt-contained-at-breaker");
    let held = maknae_kernel::hold_egress_breaker().await;
    let records = Records::new(0);
    let eg = During::new(|| {});
    let prompting = {
        let (records, eg) = (Arc::clone(&records), eg.clone());
        tokio::spawn(async move {
            fx.roundtrip(prompt("hello"), records, Some("openai"), eg)
                .await
        })
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !records
        .snapshot()
        .iter()
        .any(|r| r.egress.as_ref().is_some_and(|e| e.is_intent()))
    {
        assert!(std::time::Instant::now() < deadline, "no intent record");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    contain();
    drop(held);
    let resp = tokio::time::timeout(Duration::from_secs(10), prompting)
        .await
        .unwrap()
        .unwrap();
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(eg.sends(), 0);
    assert_eq!(
        stopped_outcome(&records),
        row(EgressStatus::Failed, "deny", "control-stop-user")
    );
}

#[tokio::test]
async fn containing_a_person_ends_their_prompt_in_flight_and_releases_no_reply() {
    let (fx, contain) = containable("prompt-contained-in-flight");
    let (release, released) = std::sync::mpsc::channel::<()>();
    let eg = During::new(move || {
        contain();
        let _ = released.recv_timeout(Duration::from_secs(5));
    });
    let records = Records::new(0);
    let started = std::time::Instant::now();
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the prompt ended before its send returned"
    );
    drop(release);
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(
        stopped_outcome(&records),
        row(EgressStatus::OutcomeUnknown, "deny", "control-stop-user")
    );
}

#[tokio::test]
async fn a_prompt_stopped_after_its_frame_was_written_is_recorded_as_possibly_sent() {
    let fx = Fixture::with_policy("prompt-stopped-in-flight", "Read", GRANTED);
    let records = Records::new(0);
    let eg = During::failing(maknae_kernel::EgressFailure::StoppedInFlight);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(
        stopped_outcome(&records),
        row(EgressStatus::OutcomeUnknown, "deny", "egress")
    );
}

#[tokio::test]
async fn a_prompt_the_egress_daemon_stopped_before_its_send_is_recorded_as_nothing_sent() {
    let fx = Fixture::with_policy("prompt-stopped-at-egress", "Read", GRANTED);
    let records = Records::new(0);
    let eg = During::failing(maknae_kernel::EgressFailure::Stopped);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(
        stopped_outcome(&records),
        row(EgressStatus::Failed, "deny", "egress")
    );
}

#[tokio::test]
async fn a_prompt_the_egress_daemons_graph_refuses_is_recorded_with_its_reason_and_version() {
    let mut digest = [0x11; 48];
    digest[..6].copy_from_slice(&[0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]);
    let v = maknae_proto::desired::GraphVersion::from(digest);
    for (refusal, reason, posture, code) in [
        (
            maknae_proto::GraphRefusal::NotListed { graph: v },
            "egress: the provider and address are not in its policy graph sha384:fedcba987654",
            "unauthorized",
            ProtoErrCode::Unauthorized,
        ),
        (
            maknae_proto::GraphRefusal::Unconfirmed { held: Some(v) },
            "egress: no confirmed policy graph (held sha384:fedcba987654)",
            "unavailable",
            ProtoErrCode::EgressUnavailable,
        ),
        (
            maknae_proto::GraphRefusal::Unconfirmed { held: None },
            "egress: no confirmed policy graph (held none)",
            "unavailable",
            ProtoErrCode::EgressUnavailable,
        ),
    ] {
        let fx = Fixture::with_policy("prompt-graph-refused", "Read", GRANTED);
        let records = Records::new(0);
        let eg = During::failing(maknae_kernel::EgressFailure::Graph(refusal));
        let resp = fx
            .roundtrip(
                prompt("hello"),
                Arc::clone(&records),
                Some("openai"),
                eg.clone(),
            )
            .await
            .expect("a refusal frame");
        assert!(
            matches!(resp.result, RespResult::Err(ref e) if e.code == code),
            "{refusal:?}: {:?}",
            resp.result
        );
        assert_eq!(eg.sends(), 1, "{refusal:?}");
        let outcome = last_prompt_record(&records);
        assert_eq!(
            (
                outcome.outcome.result.as_str(),
                outcome.outcome.reason.as_str(),
                outcome.outcome.posture.as_str()
            ),
            ("deny", reason, posture),
            "{refusal:?}"
        );
        assert_eq!(outcome.egress.unwrap().status, EgressStatus::Failed);
    }
}

#[tokio::test]
async fn a_reply_that_landed_after_its_person_was_contained_is_neither_bound_nor_written() {
    let (fx, view) = viewed("prompt-contained-landed");
    let uid = fx.peer_uid;
    let eg = During::new(move || view.set(&[uid]));
    let records = Records::new(0);
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    let conversation = maknae_proto::ConversationId::parse(common::CONV).unwrap();
    let bound = fx.conversations.get(&conversation).unwrap().last_reply;
    assert_eq!(bound, None, "the reply is not bound");
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(
        stopped_outcome(&records),
        row(
            EgressStatus::LandedUndelivered,
            "permit",
            "control-stop-user"
        )
    );
}

#[tokio::test]
async fn a_person_contained_once_their_outcome_is_recorded_is_written_no_reply() {
    let (fx, contain) = containable("prompt-contained-recorded");
    let records = Records::new(0);
    records.during("sent", contain);
    let eg = During::new(|| {});
    let resp = fx
        .roundtrip(
            prompt("hello"),
            Arc::clone(&records),
            Some("openai"),
            eg.clone(),
        )
        .await;
    assert!(resp.is_none(), "no reply is written: {resp:?}");
    let last = last_prompt_record(&records);
    assert_eq!(
        (
            last.outcome.result.as_str(),
            last.outcome.reason.as_str(),
            last.outcome.posture.as_str()
        ),
        ("deny", "stopped (control-stop-user)", "stopped")
    );
}

const REPLY_END: &str = "sentinel-875-reply-end";

/// A backend whose reply is that many text bytes, then `REPLY_END`.
struct Long(usize);

impl maknae_kernel::Egress for Long {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        _: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        Ok(maknae_kernel::EgressReply {
            reply: maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: Vec::new(),
                blocks: vec![text(&format!("{}{REPLY_END}", "z".repeat(self.0)))],
                usage: None,
            },
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_being_written_when_its_person_is_contained_never_reaches_a_slow_front_end_over_tls(
) {
    use tokio::io::AsyncReadExt;
    let (fx, contain) = containable("prompt-contained-writing");
    let records = Records::new(0);
    records.during("sent", move || {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            contain();
        });
    });
    let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (mut client, server, _dir) = common::tls_pair(&ca).await;
    let serving = fx.serve_on(
        server,
        Arc::new(fx.session()),
        fx.authorizer(),
        Arc::new(maknae_kernel::LiveConfig::new(
            Default::default(),
            common::authority(Some("openai")),
        )),
        maknae_io::DelegatedFds::new(4),
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        Arc::new(Long(768 * 1024)),
        maknae_kernel::AttemptCaps::default(),
        false,
    );
    let body = maknae_proto::encode_request(&maknae_proto::Request {
        task: None,
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        verb: prompt("hello"),
    })
    .unwrap();
    common::write_frame(&mut client, &body).await.unwrap();
    let stopped = |r: &maknae_audit_append::AuditRecord| r.outcome.posture == "stopped";
    let at = tokio::time::Instant::now();
    while !records.snapshot().iter().any(stopped) && at.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (mut got, mut buf) = (Vec::new(), vec![0u8; 65536]);
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf))
            .await
            .expect("the kernel ends the connection")
        {
            Ok(0) => break true,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) => break false,
        }
    };
    let end = REPLY_END.as_bytes();
    assert!(
        !got.windows(end.len()).any(|w| w == end),
        "the whole reply reached the front end after the stop ({} bytes)",
        got.len()
    );
    assert!(
        !closed,
        "the connection was closed, so its TLS session was flushed"
    );
    tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .unwrap()
        .unwrap();
    let last = last_prompt_record(&records);
    assert_eq!(
        (
            last.outcome.result.as_str(),
            last.outcome.reason.as_str(),
            last.outcome.posture.as_str()
        ),
        (
            "deny",
            "stopped (control-stop-user); delivery unknown",
            "stopped"
        )
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_verb_whose_person_is_contained_is_dropped_unclosed_over_tls() {
    use tokio::io::AsyncReadExt;
    let (fx, contain) = containable("stat-contained-close");
    let records = Records::new(0);
    records.during(
        "authorized; intent alone does not establish execution",
        contain,
    );
    let target = fx.root.join("stat-875-close");
    std::fs::write(&target, b"content").unwrap();
    let fds = maknae_io::DelegatedFds::new(1);
    fds.push(maknae_io::open_path_for_stat(&target).unwrap());
    let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (mut client, server, _dir) = common::tls_pair(&ca).await;
    let serving = fx.serve_on(
        server,
        Arc::new(fx.session()),
        fx.authorizer(),
        Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
        fds,
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        maknae_kernel::unavailable_egress(),
        maknae_kernel::AttemptCaps::default(),
        false,
    );
    let body = maknae_proto::encode_request(&maknae_proto::Request {
        task: None,
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        verb: Verb::FsStat {
            path: target.to_str().unwrap().into(),
            conversation: None,
        },
    })
    .unwrap();
    common::write_frame(&mut client, &body).await.unwrap();
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut got))
        .await
        .expect("the kernel ends the connection");
    assert!(got.is_empty(), "nothing is answered after the stop");
    assert!(read.is_err(), "the connection was closed: {read:?}");
    tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .unwrap()
        .unwrap();
    let last = records
        .snapshot()
        .into_iter()
        .rev()
        .find(|r| r.action == "fs.stat")
        .expect("an fs.stat record");
    assert_eq!(last.outcome.reason, "stopped (control-stop-user)");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prompt_whose_person_is_contained_before_its_reply_is_dropped_unclosed_over_tls() {
    use tokio::io::AsyncReadExt;
    let (fx, contain) = containable("prompt-contained-close");
    let records = Records::new(0);
    records.during("sent", contain);
    let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let (mut client, server, _dir) = common::tls_pair(&ca).await;
    let serving = fx.serve_on(
        server,
        Arc::new(fx.session()),
        fx.authorizer(),
        Arc::new(maknae_kernel::LiveConfig::new(
            Default::default(),
            common::authority(Some("openai")),
        )),
        maknae_io::DelegatedFds::new(4),
        Arc::clone(&records),
        maknae_config::transport_from_section(None).unwrap(),
        During::new(|| {}),
        maknae_kernel::AttemptCaps::default(),
        false,
    );
    let body = maknae_proto::encode_request(&maknae_proto::Request {
        task: None,
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        verb: prompt("hello"),
    })
    .unwrap();
    common::write_frame(&mut client, &body).await.unwrap();
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut got))
        .await
        .expect("the kernel ends the connection");
    assert!(got.is_empty(), "no reply is written");
    assert!(read.is_err(), "the connection was closed: {read:?}");
    tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .unwrap()
        .unwrap();
    let last = last_prompt_record(&records);
    assert_eq!(last.outcome.reason, "stopped (control-stop-user)");
}

#[tokio::test]
async fn the_stop_ends_the_persons_prompt_in_flight_and_its_own_reply_is_released() {
    let fx = Arc::new(Fixture::with_policy("prompt-stop-all", "Read", GRANTED));
    let (sending, sent) = tokio::sync::oneshot::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let eg = During::new(move || {
        let _ = sending.send(());
        let _ = released.recv_timeout(Duration::from_secs(5));
    });
    let records = Records::new(0);
    let prompting = {
        let (fx, records, eg) = (Arc::clone(&fx), Arc::clone(&records), eg.clone());
        tokio::spawn(async move {
            fx.roundtrip(prompt("hello"), records, Some("openai"), eg)
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), sent)
        .await
        .expect("the prompt reached its send")
        .unwrap();
    let stopping = Records::new(0);
    let answer = fx
        .roundtrip(Verb::StopAll, Arc::clone(&stopping), None, eg.clone())
        .await
        .expect("the stop is answered");
    match answer.result {
        RespResult::Ok(Payload::StoppedAll(v)) => {
            assert_eq!((v.stopped, v.dropped, v.aborted), (0, 0, 0));
        }
        other => panic!("{other:?}"),
    }
    let resp = tokio::time::timeout(Duration::from_secs(4), prompting)
        .await
        .expect("the prompt ended before its send returned")
        .unwrap();
    drop(release);
    assert!(refused(&resp), "{resp:?}");
    assert_eq!(
        stopped_outcome(&records),
        row(
            EgressStatus::OutcomeUnknown,
            "deny",
            "control-stop-user-work"
        )
    );
}
