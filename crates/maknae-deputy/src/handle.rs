//! The deputy's decision, separated from its I/O (#240a).
//!
//! Pure and mutation-visible. `serve.rs` owns the socket; this owns what the
//! deputy is willing to do with a frame once it has one. The split is the
//! crate convention — `peercred`/`peer_identity`, `secret_io`/`secret_source`.
//!
//! What is re-checked here and what is not: the key path is held inside
//! `user_prefix` or `agent_prefix`, defence in depth that names a kernel bug (the binding bound is
//! the unsealed wrapping token's creation-path check, which the seal's AAD also
//! binds); the endpoint's
//! scheme and host are NOT re-checked — that decision is the kernel's, the
//! PDP, over root-owned configuration (`maknae-config`'s
//! `endpoint_is_acceptable`: HTTPS anywhere, HTTP to loopback only), and the
//! deputy originates nothing (ADR-0023 decision 3).

use crate::unseal::{open_request, OpenRequest, DESTINATION_PREFIX};
use maknae_config::EgressBounds;
use maknae_graph::component::ComponentGraph;
use maknae_proto::EgressFrameRequest;

/// Why the deputy refused a frame. Each variant refuses rather than carrying
/// on — there is no "carry on anyway" arm in `decide`.
///
/// The kernel sees `RefusedBeforeSend` for every variant but `NotInGraph`; the variant goes to the
/// deputy's stderr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The frame named a Vault path outside both `user_prefix` and `agent_prefix`: defence in
    /// depth naming a kernel bug; the binding bound is the wrapping token's creation-path check.
    KeyPathOutsideBounds,
    /// The frame's Vault path is not a well-formed KV fragment — a `.` or `..`
    /// segment, whitespace, an empty segment. The prefix test alone accepts
    /// `<prefix>/../../x` (review round 5); the kernel's config path refuses
    /// it, and this is the same predicate, so a kernel bug is named here too.
    KeyPathMalformed,
    /// Shape admission failed — an empty field, an over-long conversation.
    MalformedFrame,
    /// This deputy's `call_timeout_ms` does not fit the kernel's egress deadline on the frame.
    CallTimeoutExceedsDeadline,
    /// The frame carried a non-text block on the prompt leg. Cooky is text
    /// only (#153, #229) and the kernel refuses non-text long before here, so
    /// this names a kernel BUG rather than dropping the block silently — a
    /// silent drop would send the remainder and let the model answer a
    /// truncated prompt (#264 review round 2).
    NonTextBlock,
    /// The frame carried no text to send. `maknae_kernel::egress::
    /// admitted_turns` refuses this at the PDP (it is the prompt-direction
    /// entry point since #241; `admitted_blocks` is now its per-turn
    /// primitive), so this names a kernel bug
    /// too — and it is load-bearing rather than cosmetic: since #264 prepends
    /// a trusted preamble, a prompt with nothing in it would otherwise become
    /// a well-formed request the provider ANSWERS from the system prompt
    /// alone. The preamble must never be the whole request (review round 2).
    NoTextToSend,
    /// The transcript does not begin with a user turn. Names a kernel bug
    /// (`admitted_turns` refuses it at the PDP); a record must never call a
    /// transcript-shape fault "no text" (#241).
    TranscriptShape,
    /// The Egress Daemon's policy graph does not list the frame's provider at the frame's
    /// endpoint.
    NotInGraph,
}

/// Whether `graph` lists the provider `req` names, at the endpoint `req` carries.
pub fn listed(graph: &ComponentGraph, req: &EgressFrameRequest) -> bool {
    let name = req.destination.strip_prefix(DESTINATION_PREFIX);
    graph
        .providers
        .iter()
        .any(|p| name == Some(p.name.as_str()) && p.endpoint == req.endpoint)
}

/// Proof that a frame passed admission.
///
/// There is **no public constructor**: a value exists only because [`decide`]
/// returned `Ok`. `call::fulfil` takes one, so a provider call cannot be made
/// on a frame whose bounds were never checked — the property is in the type
/// rather than in a comment someone has to keep reading.
///
/// ```compile_fail,E0451
/// fn forge(req: &maknae_proto::EgressFrameRequest) -> maknae_deputy::handle::Admitted<'_> {
///     maknae_deputy::handle::Admitted { req, open: unimplemented!() }
/// }
/// ```
///
/// ```
/// fn read<'a>(a: &maknae_deputy::handle::Admitted<'a>) -> &'a maknae_proto::EgressFrameRequest {
///     a.request()
/// }
/// ```
#[derive(Debug)]
pub struct Admitted<'a> {
    req: &'a EgressFrameRequest,
    open: OpenRequest<'a>,
}

impl<'a> Admitted<'a> {
    pub fn request(&self) -> &'a EgressFrameRequest {
        self.req
    }

    pub fn open_request(&self) -> &OpenRequest<'a> {
        &self.open
    }
}

/// Decide whether the deputy will act on one decoded frame.
///
/// **The deputy never chains.** It does not read `content` for instructions,
/// does not follow anything a reply might suggest, and has no way to originate
/// a request of its own. Under the orchestrator case a model reply may say
/// "now call provider:X"; the deputy must be structurally incapable of acting
/// on it, and the absence of any such path here is that property.
pub fn decide<'a>(
    req: &'a EgressFrameRequest,
    bounds: &'a EgressBounds,
    graph: &ComponentGraph,
) -> Result<Admitted<'a>, Refusal> {
    if !maknae_proto::egress_frame_request_is_acceptable(req) {
        return Err(Refusal::MalformedFrame);
    }
    if let Some(deadline_ms) = req.deadline_ms {
        let needed = bounds.call_timeout_ms
            + maknae_config::VAULT_CALLS_MS
            + maknae_config::DEADLINE_MARGIN_MS;
        if needed > deadline_ms {
            return Err(Refusal::CallTimeoutExceedsDeadline);
        }
    }
    if maknae_config::kv_fragment_is_acceptable(&req.key_vault_path).is_err() {
        return Err(Refusal::KeyPathMalformed);
    }
    // The field inside the secret, held to the same shape the kernel's config
    // path holds it to (no whitespace, bounded) — the other half of the
    // secret-store address (review round 6).
    if req.key_field.chars().any(char::is_whitespace)
        || req.key_field.len() > maknae_config::MAX_KEY_FIELD_BYTES
    {
        return Err(Refusal::MalformedFrame);
    }
    if req
        .reasoning_effort
        .as_deref()
        .is_some_and(|e| !maknae_config::reasoning_effort_is_acceptable(e))
    {
        return Err(Refusal::MalformedFrame);
    }
    let within = |prefix: &str| maknae_config::path_is_within_prefix(&req.key_vault_path, prefix);
    if !within(&bounds.user_prefix) && !bounds.agent_prefix.as_deref().is_some_and(within) {
        return Err(Refusal::KeyPathOutsideBounds);
    }
    // #264 review round 4: the CONTENT judgement belongs here, not in
    // `call.rs`. Two reasons, and NEITHER is mutation coverage: this function
    // is PURE and directly testable (no socket, no credential, no provider),
    // and `Refusal` is the right taxonomy — `serve.rs` documents its `Fulfil`
    // lane as "the deputy was WILLING", which a pre-send refusal is not.
    //
    // Both checks name a kernel bug: the PDP refuses non-text and text-less
    // prompts before a frame exists. They are defence in depth, and they are
    // the reason `Admitted` can be handed to `fulfil` without `fulfil` needing
    // to re-judge content.
    fn content_of(t: &maknae_proto::Turn) -> &[maknae_proto::ContentBlock] {
        match t {
            maknae_proto::Turn::User { content }
            | maknae_proto::Turn::Assistant { content, .. }
            | maknae_proto::Turn::Tool { content, .. } => content,
        }
    }
    if req
        .turns
        .iter()
        .flat_map(|t| content_of(t).iter())
        .any(|b| !matches!(b, maknae_proto::ContentBlock::Text { .. }))
    {
        return Err(Refusal::NonTextBlock);
    }
    // NEVER `turns[0]`: an index panic in the deputy is a DoS surface, and the
    // emptiness invariant lives forty-odd lines away in
    // `egress_frame_request_is_acceptable`.
    match req.turns.first() {
        Some(maknae_proto::Turn::User { .. }) => {}
        _ => return Err(Refusal::TranscriptShape),
    }
    // EVERY user turn and every tool turn — the same set the kernel's
    // `admitted_turns` checks (#241), so the "defence in depth" claim is
    // about the same predicate rather than a looser one. An assistant turn may
    // legitimately be tool calls with no text at all.
    let blank = |content: &[maknae_proto::ContentBlock]| {
        content.iter().all(|b| match b {
            maknae_proto::ContentBlock::Text { text } => text.expose().trim().is_empty(),
            _ => false,
        })
    };
    if req.turns.iter().any(|t| match t {
        maknae_proto::Turn::User { content } | maknae_proto::Turn::Tool { content, .. } => {
            blank(content)
        }
        maknae_proto::Turn::Assistant { .. } => false,
    }) {
        return Err(Refusal::NoTextToSend);
    }
    let open = open_request(req, bounds)?;
    if !listed(graph, req) {
        return Err(Refusal::NotInGraph);
    }
    Ok(Admitted { req, open })
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_graph::component::Provider;
    use maknae_proto::{ContentBlock, SecretText, Turn};

    const ALICE: &str = "maknae/users/alice/openai/personal";

    fn bounds() -> EgressBounds {
        EgressBounds {
            call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
            kv_mount: "maknae-kv".into(),
            user_prefix: "maknae/users".into(),
            agent_prefix: None,
            vault_url: "https://vault.example:8200".into(),
        }
    }

    fn req(key_vault_path: &str) -> EgressFrameRequest {
        EgressFrameRequest {
            deadline_ms: None,
            destination: "provider:openai".into(),
            endpoint: "https://api.example.test/v1".into(),
            model: "m".into(),
            key_vault_path: key_vault_path.into(),
            key_field: "api_key".into(),
            reasoning_effort: None,
            conversation: "conv1".into(),
            scope: maknae_proto::desired::WorkScope {
                uid: 1000,
                agent: None,
                task: None,
                since: 0,
            },
            turns: vec![Turn::User {
                content: vec![ContentBlock::Text {
                    text: SecretText::from(zeroize::Zeroizing::new("hello".into())),
                }],
            }],
            output_tokens: None,
            output_tokens_field: None,
            web_tools: maknae_proto::WebTools::default(),
            menu: maknae_proto::forms::MenuFrame::default(),
            sealed_key: maknae_proto::SealedKey::new(vec![7u8; maknae_proto::SEALED_KEY_MIN_BYTES])
                .unwrap(),
        }
    }

    #[test]
    fn admitted_holds_the_frame_in_req() {
        let f = req(ALICE);
        let b = bounds();
        let a = Admitted {
            req: &f,
            open: open_request(&f, &b).unwrap(),
        };
        assert!(std::ptr::eq(a.request(), &f));
        assert_eq!(a.open_request().provider, "openai");
    }

    #[test]
    fn a_frame_within_bounds_is_accepted() {
        assert!(decide(&req(ALICE), &bounds(), &listing(&req(ALICE))).is_ok());
    }

    #[test]
    fn an_admitted_frame_carries_the_open_request_for_its_own_destination_and_mount() {
        let f = req(ALICE);
        let b = bounds();
        let a = decide(&f, &b, &listing(&f)).unwrap();
        let o = a.open_request();
        assert_eq!(
            [o.provider, o.kv_mount, o.key_vault_path, o.key_field],
            ["openai", "maknae-kv", ALICE, "api_key"]
        );
    }

    #[test]
    fn a_destination_that_is_not_a_provider_name_is_refused_by_decide() {
        for bad in ["openai", "provider:", "provider:open ai"] {
            let mut r = req(ALICE);
            r.destination = bad.into();
            assert_eq!(
                decide(&r, &bounds(), &listing(&r)).map(|_| ()),
                Err(Refusal::MalformedFrame),
                "{bad}"
            );
        }
    }

    /// The containment check, from the deputy's side. A sibling path that
    /// merely begins with the prefix is refused BY NAME.
    #[test]
    fn a_key_path_outside_the_prefix_is_refused_by_name() {
        // well-formed fragments (the malformed ones are refused by name
        // first, in their own test) that merely begin with, or miss, the prefix
        for bad in ["maknae/users-evil/alice/key", "other/key", "maknae/users"] {
            assert_eq!(
                decide(&req(bad), &bounds(), &listing(&req(bad))).unwrap_err(),
                Refusal::KeyPathOutsideBounds
            );
        }
    }

    /// A graph listing `r`'s own provider at `r`'s own endpoint.
    fn listing(r: &EgressFrameRequest) -> ComponentGraph {
        lists(&[(r.destination.trim_start_matches("provider:"), &r.endpoint)])
    }

    fn lists(providers: &[(&str, &str)]) -> ComponentGraph {
        ComponentGraph {
            component: "maknae-egress".into(),
            host: "sentinel-946".into(),
            policy: [4; 48],
            providers: providers
                .iter()
                .map(|(name, endpoint)| Provider {
                    name: (*name).into(),
                    endpoint: (*endpoint).into(),
                })
                .collect(),
            tools: Vec::new(),
        }
    }

    #[test]
    fn a_frame_is_admitted_only_when_its_graph_lists_its_provider_at_its_endpoint() {
        let f = req(ALICE);
        let at = "https://api.example.test/v1";
        let other = "https://api.other.test/v1";
        for (providers, admitted) in [
            (vec![("openai", at)], true),
            (vec![("anthropic", other), ("openai", at)], true),
            (vec![("openai", other)], false),
            (vec![("openai", "https://api.example.test/v1/")], false),
            (vec![("openai", "HTTPS://api.example.test/v1")], false),
            (vec![("anthropic", at)], false),
            (vec![("OpenAI", at)], false),
            (vec![("openai", other), ("anthropic", at)], false),
            (vec![], false),
        ] {
            let graph = lists(&providers);
            assert_eq!(listed(&graph, &f), admitted, "{providers:?}");
            let decided = decide(&f, &bounds(), &graph).map(|_| ());
            let want = if admitted {
                Ok(())
            } else {
                Err(Refusal::NotInGraph)
            };
            assert_eq!(decided, want, "{providers:?}");
        }
    }

    #[test]
    fn only_a_provider_destination_is_ever_listed() {
        let mut f = req(ALICE);
        let graph = lists(&[("openai", &f.endpoint.clone())]);
        for destination in ["openai", "provider:openai:", "xprovider:openai", ""] {
            f.destination = destination.into();
            assert!(!listed(&graph, &f), "{destination}");
        }
    }

    #[test]
    fn a_key_path_outside_the_bounds_is_refused_though_the_graph_lists_the_provider() {
        let f = req("other/key");
        let graph = listing(&f);
        assert!(listed(&graph, &f));
        assert_eq!(
            decide(&f, &bounds(), &graph).unwrap_err(),
            Refusal::KeyPathOutsideBounds
        );
    }

    fn with_agents() -> EgressBounds {
        EgressBounds {
            agent_prefix: Some("maknae/agents".into()),
            ..bounds()
        }
    }

    #[test]
    fn a_key_path_within_either_prefix_is_accepted() {
        let b = with_agents();
        for ok in [ALICE, "maknae/agents/hobi/openai/hobi"] {
            assert_eq!(
                decide(&req(ok), &b, &listing(&req(ok))).map(|_| ()),
                Ok(()),
                "{ok}"
            );
        }
    }

    #[test]
    fn the_deputy_refuses_a_path_outside_both_prefixes() {
        let b = with_agents();
        for bad in [
            "maknae/agents-evil/hobi/key",
            "maknae/agents",
            "maknae/users",
            "maknae/other/key",
            "other/key",
        ] {
            assert_eq!(
                decide(&req(bad), &b, &listing(&req(bad))).map(|_| ()),
                Err(Refusal::KeyPathOutsideBounds),
                "{bad}"
            );
        }
        assert_eq!(
            decide(
                &req("maknae/agents/hobi/openai/hobi"),
                &bounds(),
                &listing(&req("maknae/agents/hobi/openai/hobi"))
            )
            .map(|_| ()),
            Err(Refusal::KeyPathOutsideBounds)
        );
    }

    /// The key FIELD is held to the kernel's shape too: whitespace or an
    /// over-long name is a malformed frame, not a lookup miss in the deputy.
    #[test]
    fn a_key_field_with_whitespace_or_over_length_is_a_malformed_frame() {
        let long = "f".repeat(maknae_config::MAX_KEY_FIELD_BYTES + 1);
        for bad in ["api key", long.as_str()] {
            let mut r = req(ALICE);
            r.key_field = bad.into();
            assert_eq!(
                decide(&r, &bounds(), &listing(&r)).map(|_| ()),
                Err(Refusal::MalformedFrame),
                "{bad}"
            );
        }
        let mut ok = req(ALICE);
        ok.key_field = "f".repeat(maknae_config::MAX_KEY_FIELD_BYTES);
        assert!(decide(&ok, &bounds(), &listing(&ok)).is_ok());
    }

    #[test]
    fn a_reasoning_effort_the_config_would_refuse_is_a_malformed_frame() {
        let long = "e".repeat(maknae_config::MAX_REASONING_EFFORT_BYTES + 1);
        for bad in ["None", "low medium", long.as_str()] {
            let mut r = req(ALICE);
            r.reasoning_effort = Some(bad.into());
            assert_eq!(
                decide(&r, &bounds(), &listing(&r)).map(|_| ()),
                Err(Refusal::MalformedFrame),
                "{bad}"
            );
        }
        let mut ok = req(ALICE);
        ok.reasoning_effort = Some("none".into());
        assert!(decide(&ok, &bounds(), &listing(&ok)).is_ok());
    }

    #[test]
    fn a_reply_cap_the_kernel_would_refuse_is_a_malformed_frame() {
        let mut zero = req(ALICE);
        zero.output_tokens = Some(0);
        assert_eq!(
            decide(&zero, &bounds(), &listing(&zero)).map(|_| ()),
            Err(Refusal::MalformedFrame)
        );
        let mut orphan = req(ALICE);
        orphan.output_tokens_field = Some(maknae_proto::OutputTokensField::MaxTokens);
        assert_eq!(
            decide(&orphan, &bounds(), &listing(&orphan)).map(|_| ()),
            Err(Refusal::MalformedFrame)
        );
        let mut ok = req(ALICE);
        ok.output_tokens = Some(4_096);
        ok.output_tokens_field = Some(maknae_proto::OutputTokensField::MaxTokens);
        assert!(decide(&ok, &bounds(), &listing(&ok)).is_ok());
    }

    /// A dot-segment under the prefix passes the prefix test and would reach
    /// Vault as `<prefix>/../../x`; it is refused by name first.
    #[test]
    fn a_dot_segment_under_the_prefix_is_refused_as_malformed_not_admitted() {
        for bad in [
            "maknae/users/alice/../../secret",
            "maknae/users/alice/./x",
            "maknae/users/alice//x",
        ] {
            assert_eq!(
                decide(&req(bad), &bounds(), &listing(&req(bad))).map(|_| ()),
                Err(Refusal::KeyPathMalformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_malformed_frame_is_refused_before_the_bounds_check() {
        let mut r = req(ALICE);
        r.turns.clear();
        assert_eq!(
            decide(&r, &bounds(), &listing(&r)).unwrap_err(),
            Refusal::MalformedFrame
        );
    }

    /// #264 review rounds 2-4: THE PREAMBLE MUST NEVER BE THE WHOLE REQUEST.
    ///
    /// Frame admission requires a non-empty content VEC on the `User` and
    /// `Tool` turns, not a `Text` block bearing text — and NOT on `Assistant`,
    /// where empty content with a non-empty `tool_calls` is the valid
    /// tool-call-only turn (`turn_is_acceptable`). Before #264 an
    /// empty payload was harmless — the deputy produced no messages and the
    /// provider rejected the request.
    /// After #264 prepends a trusted preamble it stops being harmless: the
    /// request becomes well formed and the provider ANSWERS it from the system
    /// prompt alone, so "sent nothing" would masquerade as a turn.
    ///
    /// Round 1 guarded only the image-only case; round 2 guarded a COUNT of
    /// mapped messages rather than content; round 4 moved the judgement here,
    /// where it is pure, mutation-visible, and carries the right taxonomy.
    ///
    /// #241 extends the property across ROLES: a blank tool RESULT is just as
    /// much "nothing to send", and a transcript that does not begin with a
    /// user turn is `TranscriptShape`, never "no text".
    #[test]
    fn no_frame_shape_can_make_the_preamble_the_whole_request() {
        let text = |t: &str| ContentBlock::Text {
            text: SecretText::from(zeroize::Zeroizing::new(t.into())),
        };
        let image = || ContentBlock::Image {
            data: "AAAA".into(),
            mime_type: "image/png".into(),
        };
        let user = |c: Vec<ContentBlock>| Turn::User { content: c };
        let call = || maknae_proto::ProposedToolCall {
            form: None,
            name: "read_file".into(),
            call_id: "c1".into(),
            arguments: SecretText::from(zeroize::Zeroizing::new("{}".into())),
            refused: None,
        };
        let cases: Vec<(&str, Vec<Turn>, Refusal)> = vec![
            (
                "image only",
                vec![user(vec![image()])],
                Refusal::NonTextBlock,
            ),
            (
                "text + image",
                vec![user(vec![text("real"), image()])],
                Refusal::NonTextBlock,
            ),
            (
                "image + text",
                vec![user(vec![image(), text("real")])],
                Refusal::NonTextBlock,
            ),
            (
                "empty text",
                vec![user(vec![text("")])],
                Refusal::NoTextToSend,
            ),
            (
                "whitespace only",
                vec![user(vec![text("   \n\t ")])],
                Refusal::NoTextToSend,
            ),
            (
                "carriage return",
                vec![user(vec![text("\r\n")])],
                Refusal::NoTextToSend,
            ),
            (
                "several blank texts",
                vec![user(vec![text(""), text("  "), text("\n")])],
                Refusal::NoTextToSend,
            ),
            // #241: the same property across ROLES. A blank tool RESULT is
            // just as much "nothing to send" as a blank user turn, and a
            // transcript that does not begin with a user turn names a kernel
            // bug that must not be recorded as "no text".
            (
                "blank tool result",
                vec![
                    user(vec![text("q")]),
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![],
                        tool_calls: vec![call()],
                    },
                    Turn::Tool {
                        call_id: "c1".into(),
                        content: vec![text("  ")],
                        launch: None,
                    },
                ],
                Refusal::NoTextToSend,
            ),
            (
                "no leading user turn",
                vec![
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![],
                        tool_calls: vec![call()],
                    },
                    Turn::Tool {
                        call_id: "c1".into(),
                        content: vec![text("r")],
                        launch: None,
                    },
                ],
                Refusal::TranscriptShape,
            ),
            (
                "non-text in an assistant turn",
                vec![
                    user(vec![text("q")]),
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![image()],
                        tool_calls: vec![call()],
                    },
                ],
                Refusal::NonTextBlock,
            ),
            (
                "non-text in a tool turn",
                vec![
                    user(vec![text("q")]),
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![],
                        tool_calls: vec![call()],
                    },
                    Turn::Tool {
                        call_id: "c1".into(),
                        content: vec![image()],
                        launch: None,
                    },
                ],
                Refusal::NonTextBlock,
            ),
        ];
        for (name, turns, want) in cases {
            let mut f = req(ALICE);
            f.turns = turns;
            assert_eq!(
                decide(&f, &bounds(), &listing(&f)).unwrap_err(),
                want,
                "{name}"
            );
        }

        // ADMITTED: one content-bearing block is enough, wherever it sits, and
        // a blank alongside it is NOT the deputy's to drop — the kernel's
        // `content_measure` digested it into the intent record, so dropping it
        // would make the trail attest bytes that never left.
        for (name, turns) in [
            (
                "blank then real",
                vec![user(vec![text("  "), text("real")])],
            ),
            (
                "real then blank",
                vec![user(vec![text("real"), text("  ")])],
            ),
            // A zero-width character is NOT Unicode White_Space and is
            // therefore content. Asserted so the boundary is recorded rather
            // than discovered: this refuses "nothing to send", it is not a
            // meaningfulness judgement about the prompt.
            ("zero-width", vec![user(vec![text("\u{200b}")])]),
            (
                "a full tool-calling round",
                vec![
                    user(vec![text("q")]),
                    Turn::Assistant {
                        reasoning: None,
                        content: vec![],
                        tool_calls: vec![call()],
                    },
                    Turn::Tool {
                        call_id: "c1".into(),
                        content: vec![text("r")],
                        launch: None,
                    },
                ],
            ),
        ] {
            let mut f = req(ALICE);
            f.turns = turns;
            assert!(
                decide(&f, &bounds(), &listing(&f)).is_ok(),
                "{name} must be admitted"
            );
        }
    }

    #[test]
    fn a_call_timeout_that_does_not_fit_the_kernels_deadline_is_refused_before_any_io() {
        let b = bounds();
        let mut f = req(ALICE);
        f.deadline_ms = Some(
            b.call_timeout_ms + maknae_config::VAULT_CALLS_MS + maknae_config::DEADLINE_MARGIN_MS,
        );
        assert!(decide(&f, &b, &listing(&f)).is_ok());
        f.deadline_ms = Some(f.deadline_ms.unwrap() - 1);
        assert_eq!(
            decide(&f, &b, &listing(&f)).err(),
            Some(Refusal::CallTimeoutExceedsDeadline)
        );
        f.deadline_ms = None;
        assert!(decide(&f, &b, &listing(&f)).is_ok());
    }
}
