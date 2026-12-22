# ADR-0041: The control plane's transport and identity — `Cnsa2` mutual TLS on every control connection, anchored on the Maknae intermediate alone; ML-DSA-87 the only plane key; one held-open session per agent, which the kernel rings on a `Stop`

- **Status:** Accepted (maintainer-ruled 2026-12-20: the direction in [#772](https://github.com/darkhonor/maknae/issues/772) and its phases; the details on the merge of this ADR)
- **Date:** 2026-12-21
- **Deciders:** Alex Ackerman (maintainer)
- **Raised by:** [#772](https://github.com/darkhonor/maknae/issues/772), phase 1a
- **Amends:** [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) (decision 4: the plane key and the control anchor); [ADR-0030](ADR-0030-cryptographic-libraries-are-confined-to-maknae-crypto.md) (decision 2: the plane key and the control policy); [ADR-0040](ADR-0040-the-agent-message-board.md) (decision 10: a write on a session the agent opened is not a server push); [ADR-0019](ADR-0019-audit-record-model.md) (the control plane's records); [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) (amendment 2026-11-28, statement 4: a `Stop`'s timing)
- **Amended:** 2026-12-23 ([#874](https://github.com/darkhonor/maknae/issues/874), phase 1b): the kernel orders the members. See the amendment below, and the dated corrections in decision 1 and in "What phase 1a does not do".
- **Builds on:** [ADR-0031](ADR-0031-maknaes-cryptography-comes-from-crypto-profile.md) (profiles from `crypto-profile`); [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) (the agent channel, the control socket, notices); [ADR-0006](ADR-0006-client-authentication-model.md) (the visit clock); [ADR-0035](ADR-0035-policy-enforcement-points-placement-and-trust-tiers.md) (PEPs)

Later phases of #772 amend this record. It records only what phase 1a ships. *(Corrected 2026-12-23, [#874](https://github.com/darkhonor/maknae/issues/874): phase 1b amends it too; its amendment follows the Consequences.)*

## Context

Maknae's control plane is the mutually authenticated channel on which the kernel's decisions reach the components that enforce them. Its job is to confine, contain and stop, and no data-plane content travels on it. Before this record its only member was the agent's notice poll on `control.sock` ([#746](https://github.com/darkhonor/maknae/issues/746), [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md), amendment 2026-11-28). That poll had three weaknesses:

- **It ran under `preferred`.** That profile offers hybrid and classical key exchange and AES-128. It also accepts any peer certificate the chain verifies, and Vault does not enforce a role's ML-DSA `parameter_set` on `pki/sign` (measured on Vault 2.2.1, `deploy/vault-pki/README.md`), so any holder of a sign policy could obtain an ML-DSA-44 leaf that the plane would accept.
- **It anchored the Maknae root.** So any CA under that root, not only Maknae's intermediate, was a trust path into the plane until the SAN rule refused the leaf.
- **It opened one connection per poll, every 5 seconds.** A `Stop` waited for the next poll: up to about two intervals when a reply raced the driver's wait.

The design is judged against attacks shown to work, not against hypothetical wire interception. The threat basis, from #772's design (2026-12-20):

| Attack | What it showed |
|---|---|
| DEUTZ SerDia updater (Microsoft Security Blog, 2026-12-14) | secrets read at rest through a trusted update channel |
| Shai-Hulud through a hijacked AI coding assistant (Mandiant, 2026-09-16) | the AI session as the delivery path |
| s1ngularity / Nx (August 2025) | malware drove installed AI CLIs to search for secrets |
| runc CVE-2025-31133, -52565, -52881; CVE-2024-21626 | container escape to host root |
| IngressNightmare, CVE-2025-1974 | unauthenticated RCE from the pod network to cluster secrets |
| eBPF uprobes on `SSL_read` (MITRE ATT&CK T1040); xz, CVE-2024-3094 | plaintext captured inside the host before encryption, given root or `CAP_BPF` |

What follows for this phase:

- On a local hop, TLS buys no confidentiality: a root attacker reads plaintext before encryption. The control plane keeps TLS on local hops for **identity**: only a Maknae component holding a leaf under the Maknae intermediate can speak on it.
- Across hosts, encryption in transit is required (#876).
- A trusted channel is an attack surface (DEUTZ), so the control plane's anchor and algorithms are the narrowest the deployment can hold.
- Stopping must not wait. #772's anti-goals include "a `Stop` or `Confine` that waits behind a bundle transfer, an audit upload or a poll interval".

The maintainer's design rule, 2026-12-20: every cryptographic operation and every running process must earn its place.

## Decision

1. **Every control connection uses `Cnsa2`, with the chain rule on.** `maknae_crypto::control_policy()` resolves `crypto-profile`'s `Cnsa2` profile with `Options.peer_certificates_match_profile = true`, beside the `preferred` policy it already resolves (`crates/maknae-crypto/src/policy.rs`). The profile allows:
   - TLS 1.3 only;
   - `TLS_AES_256_GCM_SHA384` only;
   - key exchange ML-KEM-1024 only (group `0x0202`), no hybrid group;
   - handshake signatures ML-DSA-87 only;
   - the peer's chain ML-DSA-87 up to the configured intermediate anchor: the leaf, each certificate below the anchor, and the anchor's key. The anchor's own signature, made by the CA above it, is not checked, so an ML-DSA-87 intermediate under an ECDSA P-384 root serves the control plane.

   The control listener (`PlaneListener::bind_control`) and connector (`PlaneConnector::connect_control`) in `maknae-vault` build on that policy through the strict builders. The non-strict builders refuse it (`StrictBuilderRequired`). Neither side resumes a session. A peer chain with any other algorithm is refused as `RejectReason::PeerCertificate` on the listener and `VaultError::PeerCertificate` on the connector, which the agent's poller logs as `notice poll failed: peer-certificate`. `control.sock` is bound only through `bind_control`. The kernel's listener and `maknae-agentd`'s `ControlDial` use them. *(Corrected 2026-12-23, [#874](https://github.com/darkhonor/maknae/issues/874): these were the only users. The members' order and control listeners use the same policy: a listener systemd creates is adopted through `PlaneListener::control_from_inherited`, and the Egress Daemon on macOS binds its own through `bind_control`. The kernel dials each member through `MemberEnd`, which builds on `control_client_config` and expects the member's own SAN, not `plane/kernel` (amendment 2026-12-23, statement 2).)*
   - *Failure it prevents:* a control connection negotiated down to a hybrid or classical group, or authenticated by an ML-DSA-44 leaf from an unenforced `pki/sign`, or by a chain with one ECDSA link.
   - *Asserted by:* `control_policy_is_cnsa2_with_the_chain_rule` and `control_policy_refuses_the_non_strict_builders` in `crates/maknae-crypto/src/policy.rs`. In `crates/maknae-vault/src/transport_tests.rs`:
     - `a_control_handshake_is_ml_kem_1024_and_aes_256`
     - `a_control_listener_refuses_a_client_without_ml_kem_1024`
     - `a_control_listener_refuses_an_ecdsa_link_in_the_chain`
     - `a_control_connector_refuses_an_ecdsa_link_in_the_server_chain`
     - `neither_control_side_resumes_a_session`

     The kernel's binding is pinned by `the_control_socket_is_bound_by_bind_control_alone` in `crates/maknae-kernel/src/run.rs`.

2. **Everything else keeps `preferred`.** The process-default rustls provider stays `preferred` (`maknae_crypto::init`), as do `sha256`, `admitted()` and the sealed box. The data plane keeps `preferred` and its non-strict builders: the client channel's certless TLS 1.3, `agent.sock`'s mutual TLS (on the same ML-DSA-87 agent leaf), the Vault client and the provider connections. No local data-plane hop gains or loses TLS.
   - *Failure it prevents:* a `Cnsa2` client offers only ML-KEM-1024. Vault 2.2.2's listener offers hybrid `X25519MLKEM768` and falls back to classical X25519, so a `Cnsa2` Vault client could not connect at all. Model providers are in the same position. Adding encryption to local data-plane hops would buy no confidentiality (Context) and would cost a cryptographic operation that earns nothing.
   - *Asserted by:* `the_process_default_is_still_preferred` in `crates/maknae-crypto/src/policy.rs` and `a_data_listener_still_accepts_a_preferred_client` in `crates/maknae-vault/src/transport_tests.rs`.

3. **The control plane anchors the Maknae intermediate alone, never the root above it.**
   - `maknae_vault::ControlTrust` holds `tls/maknae-int-ca.crt` as its only anchor. It is a distinct type from the data plane's `TrustBundle`, so a data-plane anchor cannot reach a control listener.
   - It refuses an intermediate whose key is not ML-DSA-87 with `VaultError::ControlAnchor`, naming the key it found.
   - The kernel builds it only when it binds the agent listeners, so a deployment with no agents does not refuse to start over an intermediate it never uses for control. With agents, an intermediate that is not ML-DSA-87 stops start-up before any control bind. `maknae-agentd` builds it at start.
   - The data plane keeps its anchor, which adds the root, so `load_ca_pin` still reads both files and an ECDSA P-384 root over an ML-DSA-87 intermediate (the HSM topology in `deploy/vault-pki/README.md`) still serves the data plane. It serves the control plane too, which anchors only the intermediate (decision 1).
   - *Failure it prevents:* a certificate from a sibling CA under the same root counting as a trust path into the control plane, even before the SAN rule refuses it. Measured on the maintainer's Vault, 2026-12-20: another issuing CA there chains to the same root as the planned Maknae post-quantum intermediate.
   - *Asserted by:* `control_trust_anchors_the_intermediate_alone`, `control_trust_refuses_an_ecdsa_intermediate` and `a_refused_control_replace_keeps_the_old_anchor` in `crates/maknae-vault/src/trust_bundle.rs`; `a_control_listener_does_not_trust_the_root` (a sibling ML-DSA-87 intermediate under the same root is refused) and `a_control_handshake_completes_under_a_p384_root_over_an_ml_dsa_87_intermediate` in `crates/maknae-vault/src/transport_tests.rs`.

4. **ML-DSA-87 is the only plane key.**
   - `maknae_crypto::plane_key::PlaneKey` has one variant, `MlDsa87`. The ECDSA P-384 and P-521 plane keys are removed.
   - `vault.plane_key` accepts only `ml-dsa-87`, and absent means `ml-dsa-87`. So do `maknae enroll --plane-key` and `deploy/vault-pki`'s `plane_key_algorithm`.
   - *Failure it prevents:* with two algorithms admitted, the control plane (which refuses ECDSA by decision 1) and the data plane (which would accept it) would hold two identity regimes for one leaf. Maknae is pre-release, so nothing has to be kept compatible.
   - *What remains of EC:*
     - `maknae-seal`'s P-384 sealed box. It is data plane, under `preferred`; its replacement is an ML-KEM-1024 sealed box, crypto-profile/crypto-profile#123.
     - Verifying peers Maknae does not control: Vault's listener and the providers.
     - The test fixture for the data plane's P-384 root topology.
   - *Asserted by:* `plane_key_refuses_an_unknown_or_non_string_value` in `crates/maknae-vault/src/config.rs`, and the `ecdsa_is_refused` run in `deploy/vault-pki/tests/plane_key.tftest.hcl`.

5. **Each agent holds one control session open, and the kernel rings it when it queues a `Stop`.** Approach chosen over a shorter poll, which only shrinks the wait and multiplies the records.
   - **The wire.** The kernel's frames on the session are `maknae_proto::ControlDown { Reply, Ring }` (defined in `crates/maknae-proto/src/control.rs`), not the launch wire's `maknae_proto::launch_wire::ControlDown`. This is an additive CBOR enum, and `PROTOCOL_VERSION` is unchanged. `Ring` carries nothing, and the agent answers it with a poll. Notices still travel only in poll replies, and a notice is offered on every poll until it is retired (ADR-0033, amendment 2026-11-28, statement 4). So the ring is the fast path and the poll is the guarantee: a ring that is lost costs only speed.
   - **When it rings.** The `TaskStore` rings an agent after it queues a `Stop` for it: on a tasker's `stop`, and on each `Stop` the due pass queues for a working task: a close (stopped, dropped, lapsed, withdrawn, parent-ended, or agent-gone while the agent is still enrolled), or a hold for the containment of its tasker or its chain's root. The agent's own containment queues nothing and rings nothing: its next poll is refused, within one poll interval.
   - **What it rings.** The session's single writer keeps at most one pending `Ring`, writes it ahead of any queued reply, and writes it only after checking again that the session is still seated on its agent: still admitted, and the enrollment view still maps the uid to the agent its leaf names.
   - **One seat per agent.** A session that passes admission and whose uid the enrollment view maps to its agent is seated, and only a seated session subscribes to its agent's rings. A subscription records the uid it was made at; a subscription at a new uid closes the old uid's, and the reload's unenrollment pass closes every subscription at a uid the view no longer enrolls, so a session of the re-enrolled agent that subscribes during the pass keeps its ring. Seating displaces that agent's older session and releases the accept permit, so held sessions do not exhaust `transport.max_connections`. A connection that is admitted but not seated never displaces anyone (decision 6).
   - **One frame in flight per agent.** Every live session of an agent, a displaced one included, takes the agent's one turn to serve a frame. A displaced session finishes the frame it is serving and then ends; a session waiting for the turn ends at once when it is displaced, its lifetime ends or the accept loop stops or drains. So an agent that reconnects in a loop never has more than one poll's lookup and decision running, however fast it reconnects. Without the turn, each displaced session's poll would run on without a seat or a permit, and an untrusted runtime could multiply its control work past `transport.max_connections` and trip the control breakers every agent shares.
   - **When it closes.** Unenrolling the agent, or enrolling it again under another uid, closes its subscription, and the session with it.
   - **The agent side.** `maknae-loop`'s `ControlLink` holds the session. A `Ring` read between polls, or during one, makes the next poll due at once. The poller races its 5 s tick against that wake.
   - **The kernel never dials an agent.** It writes on a connection the agent opened (ADR-0040, amendment 2026-12-21).
   - *Failure it prevents:* a `Stop` that waits behind a poll interval, the anti-goal above. It now reaches the agent's driver within one poll exchange of the kernel queueing it.
   - *Asserted by:* in `agent_listener_tests` in `crates/maknae-kernel/src/run.rs`:
     - `a_queued_stop_rings_the_agent_without_waiting_for_a_poll`
     - `one_session_serves_many_polls`
     - `a_ring_overtakes_a_queued_reply`
     - `a_ring_is_never_written_to_an_unenrolled_agent`
     - `unenrolling_closes_an_idle_session`
     - `re_enrolling_under_another_uid_closes_the_session`
     - `a_second_session_from_the_same_agent_replaces_the_first`
     - `an_unadmitted_connection_never_closes_a_live_session`
     - `held_sessions_do_not_consume_accept_permits`
     - `an_agent_that_keeps_reconnecting_has_one_control_request_in_flight`
     - `a_vacated_seat_keeps_its_turn_while_a_displaced_poll_runs`
     - `a_containment_hold_rings_the_agent`

     In `crates/maknae-kernel/src/task.rs`: `unenrolling_or_moving_an_agent_closes_its_ring_and_a_new_subscription_opens_another`, `a_subscriber_at_the_moved_uid_keeps_its_ring_through_the_unenrollment_pass` and `a_subscribe_the_view_does_not_enroll_keeps_nothing_and_closes_no_one`. In `crates/maknae-loop/src/control.rs`: `a_ring_triggers_an_immediate_poll_and_the_stop_halts_the_task` and `a_ring_during_a_poll_triggers_a_second_poll`. End to end against the real kernel handler: `a_tasker_stop_rings_the_agent_and_cuts_its_step_without_waiting_for_a_tick` in `crates/maknae-kernel/tests/agent_daemon.rs`.

6. **The session's bounds, and what each answers.**
   - **One cadence, `maknae_proto::CONTROL_POLL_EVERY` (5 s).** The agent polls at it (`maknae_agent::notice::NOTICE_POLL_EVERY` reads it), and the kernel's idle floor is computed from it.
     - *Failure it prevents:* two copies of the value that drift apart, so the kernel ends sessions the agent still holds.
   - **A seated session ends `quiet` after `max(3 × transport.read_timeout_ms, 3 × CONTROL_POLL_EVERY)` without a frame:** 15 s at the default read timeout, and never less. No configuration key sets it.
     - *Failure it prevents:* a reconnect storm. `read_timeout_ms` may be set as low as 100 ms, and three read timeouts below the cadence would end the session between every two polls, so the agent would reconnect, and the trail gain a `connect` and a `terminate`, on every cycle.
     - *Asserted by:* `a_seated_session_polling_at_the_cadence_outlives_a_short_read_timeout` and `an_idle_session_ends_with_one_termination_record_and_no_deny`.
   - **An unseated session serves at most one frame, and goes idle after one `read_timeout_ms`.** It keeps its accept permit, displaces no one, is never rung, and ends `idle`. Its poll is refused `Unauthorized` as before.
   - **A poll is answered only on a session still seated on its agent.** The poll path checks the same mapping as the ring path: if the enrollment view no longer maps the session's uid to its agent when the poll is decided, a permit releases nothing. The poll is answered `Unauthorized` and recorded `deny`, `agent <id> is no longer enrolled on uid <uid>`, and the session ends `not-enrolled`.
     - *Failure it prevents:* notices released to the agent's old uid in the window between a reload's view swap and its unenrollment pass.
     - *Asserted by:* `a_permitted_poll_after_the_view_moves_releases_nothing` in `agent_listener_tests`, and `control_reply_maps_every_outcome` in `crates/maknae-kernel/src/handler.rs`.
     - *Failure it prevents:* permit hoarding. A connection that passes admission but whose uid no longer maps to its agent would otherwise hold a control permit for the seated window or longer.
     - *Asserted by:* `an_unseated_connection_that_sends_nothing_is_closed_after_one_read_timeout` and `an_unseated_session_serves_one_frame_even_when_its_poll_is_answered`.
   - **The visit clock still applies.** A held session ends at its absolute lifetime (the handler drain bound, [ADR-0006](ADR-0006-client-authentication-model.md) decision 4) or at its leaf's `not_after`, whichever is first. Then the agent reconnects. A seated session's lifetime end is recorded `revisit` (decision 7).
     - *Asserted by:* `the_session_closes_at_its_visit_lifetime_and_the_agent_reconnects` and `the_session_closes_when_the_peer_leaf_expires`.
   - **The agent's reconnect backoff** starts at `RECONNECT_FIRST` (100 ms) and doubles to `RECONNECT_MAX` (5 s), in `crates/maknae-loop/src/control.rs`. Only a notices reply on a session that has lasted at least `CONTROL_POLL_EVERY` resets it. A refused reply drops the session and waits `RECONNECT_MAX`.
     - *Failure it prevents:* seat fighting. Two copies of one agent would otherwise displace each other about ten times a second, each round writing a `connect` and a `terminate`. A contained agent would otherwise burst polls that are each a recorded deny.
     - *Asserted by:* `two_copies_of_one_agent_displace_each_other_at_most_once_per_poll_interval_each`, `the_reconnect_backoff_is_bounded_at_five_seconds`, `a_refused_reply_drops_the_stream_and_waits_a_whole_tick` and `after_the_kernel_restarts_the_agent_reconnects_and_polls`.

7. **A held session's end names its own cause.** Ending a held session is not a refusal, so four new endings are recorded `permit`, posture `stopped`:
   - `quiet`: a seated session that went its whole idle window without a frame;
   - `displaced`: a newer session of the same agent took the seat;
   - `shutdown`: the accept loop stopped or drained, a poll in flight included;
   - `revisit`: a seated session reached its visit lifetime. The agent reconnects on a fresh handshake, which verifies its chain again. The client channel's `lifetime` is unchanged.

   **No notice leaves after the session's expiry.** A poll checks the expiry (its visit lifetime, or its leaf's `not_after`) after its facts lookup, after its decision and after its record is appended, and the writer checks it again before it writes a notice reply. Past it before the append, the poll is recorded a `deny` with the ending's reason (`lifetime` or `leaf-expired`) and releases nothing. Past it after the append, the poll's `permit` record stands and a second record follows, `permit`, `delivery withheld: <ending>`, posture `undelivered`, with the same notices, which stay queued. Either way the session ends with that ending, a seated visit end as `revisit`.

   One new ending is a `deny`, posture `stopped`: `stalled mid-frame`, a session whose idle window ended partway through a frame, which a healthy agent never does. The others are unchanged: `disconnect` (`permit`); `idle` (an unseated session), `lifetime` (an unseated session's visit end) and `leaf-expired` (`deny`, `stopped`); and a revalidation's cause, such as `not-enrolled` when the agent is unenrolled (`deny`). `leaf-expired` stays a deny for a seated session too: its agent failed to renew in time. A held session's ending stands over a later `disconnect`. A session the kernel closes after refusing a poll, or after a frame it cannot read, ends `disconnect`; the request record before it carries the `deny` and its cause.
   - *Failure it prevents:* the routine end of a held session reading as a denial, and a displacement or a shutdown reading as the peer leaving.
   - *Asserted by:* `each_ending_has_its_termination_reason_result_and_posture` in `crates/maknae-kernel/src/authz.rs`; `a_held_session_ending_stands_over_a_disconnect` in `crates/maknae-kernel/src/session.rs`; `a_held_session_ends_promptly_on_shutdown_with_its_termination_record`, `a_held_session_ends_promptly_on_a_drain_with_its_termination_record`, `the_session_closes_at_its_visit_lifetime_and_the_agent_reconnects`, `the_session_closes_when_the_peer_leaf_expires`, `a_seated_poll_that_crosses_the_visit_lifetime_ends_the_visit_as_a_revisit`, `a_poll_decided_across_the_visit_lifetime_releases_nothing`, `a_poll_whose_record_lands_after_the_leaf_expires_releases_nothing`, `a_reply_the_writer_takes_after_the_expiry_is_withheld`, `a_drain_during_a_poll_ends_the_session_as_a_shutdown` and `a_seated_session_that_stalls_mid_frame_is_not_recorded_quiet` in `crates/maknae-kernel/src/run.rs`.

## What phase 1a does not do

Each item below is owned by a sub-issue of #772. No other record is amended here for that work.

- **[#874](https://github.com/darkhonor/maknae/issues/874), phase 1b:**
  - the root runner's identity and the kernel-ordered runner, which closes #772's trust gap 1;
  - tool I/O relayed by the node-local kernel;
  - `Cnsa2` mutual TLS and role-keyed admission on the component sockets;
  - the Egress Daemon as a control-plane member;
  - the pull identity off `maknae-agentd`.

  Until then the agents' launch helper, `/run/maknae-tool/agent.sock` and the component sockets are as they were. *(Corrected 2026-12-23, [#874](https://github.com/darkhonor/maknae/issues/874): phase 1b is built, and "`Cnsa2` mutual TLS and role-keyed admission on the component sockets" was wrong. A kernel-ordered launch's outcome rides the order connection back to the kernel, so it needs no component socket. The agents' component socket is removed; the people's stays, for a person's rootless helper alone, under the admission it had: a non-zero uid and, where SELinux is on, `maknae_launch_user_t`. `/run/maknae-tool/agent.sock` is removed. Amendment 2026-12-23.)*
- **[#875](https://github.com/darkhonor/maknae/issues/875), phase 2:**
  - desired state with per-component generations, and its persistence across a kernel restart;
  - received and applied acknowledgements;
  - the priority lane for `Stop` and `Confine`, and fan-out to every member;
  - revocation on that lane;
  - #772's trust gaps 2 to 4.

  The `Ring` is not that lane. It is one wake-up on the agent's own session, and notices still live in memory only.
- **[#876](https://github.com/darkhonor/maknae/issues/876), phase 3:**
  - the policy administration point, per-node PDPs, and signed, leased bundles;
  - sealing at rest;
  - the TCP transport;
  - the CA backend's `internal` and cert-manager values.

  Every control connection in this phase is a local Unix socket, and leaves still come from Vault PKI.
- **The agent's compliance is still what makes a ring effective.** A ring asks a cooperative agent to poll. It is the PEPs of #874 and #875 that make a `Stop` hold against an agent that ignores it.

## Consequences

- **A host whose Maknae intermediate is not ML-DSA-87 cannot run agents.** `maknaed` with agent listeners, and every `maknae-agentd`, refuse to start with `VaultError::ControlAnchor`, which names the intermediate's key. The intermediate must be re-provisioned under `ml-dsa-87` (`deploy/vault-pki`'s `plane_key_algorithm`) and the hosts enrolled again.
- **The Vault hop is not pure post-quantum.** It stays on `preferred` (decision 2). The leaves Vault signs are ML-DSA-87, so every control connection stays pure `Cnsa2`.
- **The control trail changes shape.** A held session writes `connect` once, one request record per poll, and a `terminate` when it ends ([ADR-0019](ADR-0019-audit-record-model.md), amendment 2026-12-21).
- **The data plane does not refuse a weaker peer leaf.** A data-plane connection still accepts one the chain verifies, an ML-DSA-44 leaf from an unenforced `pki/sign` included. Per-destination profiles for the data plane are [#574](https://github.com/darkhonor/maknae/issues/574).
- **Residuals.**
  - A `Stop` queued while the agent is between sessions rings no one. The agent polls as soon as it reconnects, and that poll carries the notice.
  - An agent whose leaf key is read by another process at its uid can be impersonated on its own session. A receiver session reaches only that agent's own notices, and the agent's compliance is not what makes a `Stop` hold (#772 design, section 5.4).

## Amendment 2026-12-23 (#874, phase 1b): the kernel orders the members

Dated as-built amendment; [#874](https://github.com/darkhonor/maknae/issues/874) builds it, under the maintainer's rulings of 2026-12-20 and 2026-12-21 in #772's design. Before it, a launch reached the root runner through the agents' launch helper and `/run/maknae-tool/agent.sock`, the front end held each launch's pull and proxy identities, and the runner and the agents' helper reported a launch that did not start on a component socket whose peer was known by its uid and, where SELinux enforced, its domain. On a host without enforcing SELinux, `maknae-agentd`, which the model drives, shared the agents' helper's uid and so could connect where the helper could (#772 trust gap 1). Fifteen statements.

1. **Member roles.** The plane gains four members, each with its own leaf: client and server, unstored, one URI SAN, the key from `plane_key_algorithm` (ML-DSA-87, decision 4).

   | Member | SAN segment | PKI role | Vault login |
   |---|---|---|---|
   | the people's runner | `plane/runner/people` | `maknae-tool-run-people` | its own AppRole on `vault.runner_approle_path` |
   | the agents' runner | `plane/runner/agents` | `maknae-tool-run-agents` | its own AppRole on `vault.runner_approle_path` |
   | an agent's rootless helper | `plane/helper/<agent-id>` | `maknae-helper-<agent-id>`, signed under the agent's own policy | its agent's AppRole |
   | the Egress Daemon | `plane/egress` | `maknae-egress` | the `maknae-egress` AppRole |

   `maknae_vault::Role` (`Kernel`, `Cli`, `Agent`, `Helper`, `Runner`, `Egress`) is read from a peer's verified SAN by `Role::of`; a SAN it cannot parse has no role. A helper's leaf is never an agent's, and an agent's is never a helper's, so the client and agent channels refuse a helper peer.
   - *Failure it prevents:* a member presenting another member's role, or the agent runtime presenting its helper's.
   - *Asserted by:* `each_member_role_has_its_pki_role_and_san`, `a_helper_san_parses_to_its_agent`, `an_agent_san_is_never_a_helper` and `a_runner_san_for_people_never_matches_agents` in `crates/maknae-vault`.

2. **The kernel is the client of every member, and each member admits only the kernel.**
   - **A member's admission** (`maknae_vault::KernelOnly`), before the first frame is read: the peer's leaf has the SAN `plane/kernel`; its `SO_PEERCRED` uid is `_maknae`'s; and wherever SELinux is present, enforcing or permissive, its context's type is `maknaed_t`. `KernelOnly::for_host` probes SELinux once at start; no configuration switches the check. On macOS (the Egress Daemon only) the uid is `LOCAL_PEERCRED`'s and no context is checked.
   - **The kernel's admission of a member's server end** (`MemberEnd`): the leaf names the role the kernel dialed; every directory above the socket is root-owned and none is writable by group or other, and the socket is root-owned and not writable by other, checked before the dial (group write on a socket lets a process connect, and replacing the socket needs a write on its directory); and the server end's uid is the member's or root's (`creds_match_listener_uid`). Every Linux member socket is created by systemd in a root-owned directory no agent or person can write, so only the unit systemd hands it to can serve it. Peer facts on a socket-activated server end report systemd rather than the member, so no pid or cgroup check is made there.
   - **On macOS the Egress Daemon binds its own control socket** (`--control-bind`, `/usr/local/var/run/maknae-egress/control.sock`). The kernel admits it when the socket is owned by `_maknae-egress` and not writable by other, every directory above it is owned by root or `_maknae-egress` and none is writable by group or other, and the server end's uid is `_maknae-egress`'s or root's.
   - **The sockets.** On Linux each is `root:_maknae 0660`; a member with two sockets has two socket units, named by `FileDescriptorName=`, and it refuses any other set of names.

     | Member | Order socket (`order`) | Relay socket (`relay`) |
     |---|---|---|
     | the people's runner | `/run/maknae-tool/run.sock` | `/run/maknae-tool/relay.sock` |
     | the agents' runner | `/run/maknae-tool/run-agents.sock` | `/run/maknae-tool/relay-agents.sock` |
     | an agent's rootless helper | `/run/maknae-launch-order/<uid>.sock` | `/run/maknae-launch-order/<uid>-relay.sock` |
     | the Egress Daemon | `/run/maknae-egress/control.sock` (`control`) | none |

   - *Failure it prevents:* agentd with its agent leaf, a helper, a root process without the kernel's leaf, or a `_maknae`-uid process outside `maknaed_t` giving a member an order; and the kernel ordering a socket an agent or a person put in a member's place.
   - *Asserted by:* `the_runner_admits_only_the_kernel` in `crates/maknae-launch-gate/src/ordered/tests.rs`; `kernel_only_admits_the_kernel_at_its_uid_in_its_domain`, `kernel_only_refuses_an_agent_leaf`, `kernel_only_refuses_a_kernel_leaf_at_another_uid`, `kernel_only_refuses_a_kernel_leaf_outside_maknaed_t`, `member_end_refuses_a_correct_helper_leaf_from_a_socket_the_agent_owns`, `member_end_takes_a_root_owned_path_and_refuses_a_writable_directory` and `member_end_dials_an_order_and_a_relay_socket_at_the_shipped_0660` in `crates/maknae-vault/src/transport_tests.rs`; `a_group_writable_socket_is_admitted_and_an_other_writable_one_or_its_directory_is_not` in `crates/maknae-io/src/trusted_path.rs`; `only_darwins_egress_socket_belongs_to_its_member` and `a_self_bound_egress_socket_is_judged_as_its_own` in `crates/maknae-vault/src/admit.rs`; `agentd_cannot_connect_to_the_order_or_relay_socket` in `bins/maknae-launch/tests/serve.rs`; `the_kernel_refuses_a_helper_leaf_for_another_agent` in `crates/maknae-kernel/src/launch_order/tests.rs`; `the_control_endpoint_admits_only_the_kernel` in `bins/maknae-egress/src/control.rs`; and `the_kernel_refuses_a_control_server_without_the_egress_role` in `crates/maknae-kernel/src/egress_socket.rs`. The socket units and the SELinux rules that keep every other domain off them are pinned by the `packaging-sets` and `selinux-launch-policy` gates.

3. **The order connection and the relay are separate.** The order connection is the control plane (decision 1). The kernel sends `RunUp` (`Order`, `Reattach`, `Stop`, `Delivered`) and the member answers `RunDown` (`Accepted`, `Refused`, `Exit`, `NotStarted`, `Running`, `Held`, `Unknown`), each under an exact size cap (`crates/maknae-proto/src/run_order.rs`). An order carries the signed obligation, the launch's pull and proxy identities, the workspace descriptor riding it, and a single-use 32-byte relay ticket. It carries no tool input, output, file bytes, free text or Podman stderr: a refusal is a closed `LaunchRefusalCode`, and a launch that did not start is its code and step. The relay is a local Unix socket without TLS (decision 2: no local hop gains encryption). A relay connection is admitted by the kernel's uid and domain (`KernelOnly::admit_local`) and a ticket that matches an order, compared in constant time; a wrong ticket is refused at once. On it travel the front end's own credentials, the launch's inputs and its output.
   - *Failure it prevents:* data-plane content riding the control plane, and a relay attach that no order the kernel sent can claim.
   - *Asserted by:* `a_relay_attach_with_a_wrong_ticket_is_refused`, `a_relay_ticket_is_single_use` and `an_attach_that_comes_before_its_order_waits_for_its_ticket` in `crates/maknae-launch-gate/src/ordered/tests.rs`.

4. **A bare close is not a `Stop`.** A close of the order connection means the kernel is gone: the launch runs on, and its undelivered output is held. Only `RunUp::Stop` stops a launch. The kernel sends it when the front end closes, when the cited task closes, and when the signed deadline passes; when the kernel itself stops, it closes without one. It sends `Delivered` only after the relay's end has reached the front end and the exit frame has been written to it. A task's `Stop` reaches its launch only this way: `maknae-agentd` no longer holds a launcher.
   - *Failure it prevents:* a kernel restart stopping running tools (#772 decision 2), and a dropped front end or a stopped task leaving its tool running.
   - *Asserted by:* `a_bare_close_leaves_the_launch_running_and_stop_stops_it` in `crates/maknae-launch-gate/src/ordered/tests.rs`; `a_closed_front_end_stops_the_ordered_launch` and `a_task_stop_stops_the_ordered_launch` in `crates/maknae-kernel/src/launch_order/tests.rs`; `a_closed_front_end_stops_the_ordered_launch` in `crates/maknae-kernel/tests/tool_invoke_loop.rs`.

5. **Held output, and a reattach bound to the launch's subject.** The member holds a finished launch's undelivered output in its own state as one `0600` record per invocation: at most 8 per uid, that uid's oldest evicted first, and 64 per audience, each kept until the signed deadline plus 5 minutes. A stopped launch, and output already delivered, are not held. After a restart the front end sends `ToolReattach { invocation }`. The member answers `Running`, `Held` or `Unknown` with the signed obligation, and the kernel releases nothing unless:
   - the obligation verifies under its own trust and deployment, for that invocation;
   - the caller's uid is the signed subject uid, and an agent caller is that uid's enrolled agent;
   - the cited task is the launch's task;
   - the reattach is decided again through the whole composition as `tool.invoke`, on the signed entry, program, mode, shape and argv, and the relay budget admits it.

   It is recorded `authorized: reattach`. Every refusal is answered with the uniform `Unauthorized` bytes, and its record carries the reason.
   - *Failure it prevents:* another subject collecting a launch's output by replaying its invocation id, and a forged or replayed obligation releasing anything.
   - *Asserted by:* `after_a_kernel_restart_the_subject_reattaches_to_its_held_output`, `another_subject_cannot_reattach` and `a_reattach_with_a_forged_obligation_is_refused` in `crates/maknae-kernel/tests/tool_invoke_loop.rs`; `undelivered_output_is_held_and_delivered_output_is_not`, `a_stopped_launch_is_not_held` and `reattach_answers_running_held_or_unknown_with_the_signed_obligation` in `crates/maknae-launch-gate/src/ordered/tests.rs`.

6. **Relaying is bounded apart from deciding.** The kernel relays at most `transport.relay_max_launches` launches at once and at most `transport.relay_max_per_uid` for one uid; the per-uid bound is checked first. A place is taken after the decision and before any identity is minted, and held for the launch's life. A launch past either bound is refused, posture `unavailable`, with a record naming the bound. The default for `relay_max_launches` is `min(32, max(1, max_connections / 2))`, and an explicit value above `max(1, max_connections / 2)` refuses to load, so relays never hold the connections that decisions, rings and control polls need. Output travels in frames of at most 64 KiB through a channel four frames deep, so a slow front end slows the tool, not the kernel's memory. Credentials are locked in RAM only after the decision and the budget.
   - *Failure it prevents:* large outputs or many launches delaying a decision, a `Stop` ring or a control poll.
   - *Asserted by:* `with_the_relay_budget_exhausted_decisions_and_rings_are_still_answered`, `one_uid_cannot_take_the_whole_relay_budget` and `a_refused_or_over_budget_tool_run_locks_no_credential_memory` in `crates/maknae-kernel/tests/tool_invoke_loop.rs`.

7. **The kernel alone carries the identities.** The kernel puts the pull identity and the tool's proxy identity into the order. No frame to a front end carries either, and the kernel refuses front-end credentials that carry one; the member refuses them too. The front end's own forge credentials travel on the relay. Because the front end no longer holds the proxy identity, the member screens the captured output against it and its placed forms, before chunking and before the held store. The pull identity lives only in `podman pull`'s environment.
   - *Failure it prevents:* #808's hole: `maknae-agentd`, at the agent's uid, holding a `*`-scoped proxy identity until the launch's deadline.
   - *Asserted by:* `the_order_carries_the_identities_and_no_front_end_frame_does` and `front_end_credentials_carrying_an_identity_are_refused` in `crates/maknae-kernel/tests/tool_invoke_loop.rs`; `no_frame_to_agentd_carries_the_pull_identity` in `crates/maknae-kernel/tests/task_loop.rs`; `agentd_never_receives_a_pull_or_proxy_identity` in `crates/maknae-kernel/tests/agent_daemon.rs`; `relayed_credentials_carrying_an_identity_are_refused` and `a_tool_that_echoes_a_relayed_credential_or_its_proxy_identity_has_them_screened` in `crates/maknae-launch-gate/src/ordered/tests.rs`.

8. **The kernel releases a run's output by the signed value.** `output_to_model` is read from the obligation the kernel signed: only `redacted` releases output; any other value, or none, releases the exit alone, and the kernel then relays no output chunk. `RunStarted` names the release (an additive field; absent reads as the exit alone), and a front end can only narrow it.
   - *Failure it prevents:* the release decision resting on the untrusted front end's own catalog.
   - *Asserted by:* `a_status_only_entrys_output_never_reaches_agentd_and_a_redacted_ones_does` in `crates/maknae-kernel/tests/agent_daemon.rs`.

9. **The workspace descriptor passes from the kernel.** The kernel forwards, on the order connection, the descriptor the front end delegated to it and the kernel verified. The member checks it is the directory with the signed device and inode, and opens beneath it with `maknae-io`'s anchored, no-follow resolution. Root never resolves a path from an order, and no descriptor passes from the agent to a root process.
   - *Asserted by:* `the_workspace_descriptor_reaches_the_runner` in `crates/maknae-kernel/tests/tool_invoke_loop.rs`.

10. **The runner launches only hardened.** It refuses an order, reporting `LaunchRefusalCode::Unhardened`, unless the rendered argv carries `--user=<uid>:<gid>` with a non-zero uid, `--cap-drop=all`, `--security-opt=no-new-privileges` and `--read-only`, and no `seccomp=unconfined`, `label=disable` or `apparmor=unconfined`. It refuses to start, so that nothing launches, when Podman reports seccomp off or its profile `unconfined`, or neither SELinux nor AppArmor enabled.
    - *Asserted by:* `an_unhardened_render_is_refused_and_reported` in `bins/maknae-launch/src/podman/render.rs`, `an_unhardened_rootful_render_is_refused_and_reported` in `bins/maknae-launch/src/podman/target.rs`, and `a_host_with_seccomp_unconfined_refuses_every_order` and `a_host_with_no_mac_refuses_every_order` in `bins/maknae-launch/src/podman/runtime.rs`.

11. **Rootful closes trust gap 1 by construction; rootless rests on the kernel's signature.** In `runtime.mode: rootful` the kernel orders the runner for both audiences, and no launch helper runs: `maknae-launch` refuses to start on a rootful host. Nothing the model drives can connect to a root process. In `runtime.mode: rootless` each agent's helper stays at the agent's uid (maintainer ruling, 2026-12-21) and takes the kernel's orders under statements 2 to 9, for its own uid only. It holds no privilege beyond that uid, and a forged order still fails the gate's check of the kernel's signature. A person's rootless launch keeps its path: the person's `maknae` starts it through the person's own helper on `launch.sock`.
    - *Asserted by:* `a_rootful_host_runs_no_helper` in `bins/maknae-launch/src/boot.rs`; `the_kernel_orders_a_rootless_agents_helper` in `crates/maknae-kernel/tests/task_loop.rs`; `a_helper_takes_orders_for_its_own_uid_alone` in `bins/maknae-launch/src/ordered/tests.rs`.

12. **The agents' component socket is removed.** A kernel-ordered launch's outcome rides the order connection, so it needs no `launch.report`. `/run/maknae-agent/component.sock`, the kernel's listener on it and the runner's report path are removed, as is the helper-to-runner hop. The people's component socket, `/run/maknae/component.sock`, stays for a person's rootless helper alone, under the admission it had: a non-zero uid and, where SELinux is on, `maknae_launch_user_t`. A report there is still decided as `launch.report`.
    - *Asserted by:* `admission_takes_only_a_persons_helper_at_its_own_uid` and `a_peer_in_the_wrong_selinux_domain_is_refused` in `crates/maknae-kernel/src/component_socket.rs`.

13. **The runner and the agents' helper gain Vault reach. This widens their privilege.** Before #874 neither held a Vault credential. Each now logs in to Vault and signs its own plane role:
    - each runner with its own AppRole, `maknae-tool-run-<people|agents>`, on `vault.runner_approle_path` (never `maknaed`'s mount), its SecretID and token bound to `runner_bind_cidrs`. systemd loads its role id and its sealed SecretID into the unit's credential directory;
    - an agent's helper with its agent's own AppRole and SecretID, the identity `maknae-agentd` already holds at that uid, under its own plane subject.

    Both may connect to Vault's port under SELinux. `maknae_launch_t` has no DNS grant. The runners' domains do: `auth_use_nsswitch` puts them in `nsswitch_domain`, which may send DNS over UDP and TCP to `dns_port_t` and `name_connect` to `dnssec_port_t`, and each runner domain may create a UDP socket (measured with `sesearch` against the built policy on selinux-policy-targeted 42.1.27, el10). That reach is the isolation contract's named residual on the runner's `name_connect`. Every agent's helper shares `maknae_launch_cred_t`, and every agent `maknae_agentd_cred_t`; those units are separated by DAC instead, since each runs at its own agent's uid (`User=%i` for the helper, the enrolled drop-in's `User=` for the agent) and the credential files carry an ACL for that uid alone. The plane client renews each token and logs in again as it nears its maximum TTL.

    **Separating the two runners.** Both runners are root, so DAC does not separate them, and without enforcing SELinux nothing does (Residuals). On a host with enforcing SELinux each runs in its own domain, `maknae_tool_run_people_t` or `maknae_tool_run_agents_t`, which its unit names with `SELinuxContext=` (systemd ignores it where SELinux is disabled); their common rules are on the attribute `maknae_tool_run_domain`. The separation covers four things, and nothing else:
    - *Plane credentials.* Each runner has its own credential type, `maknae_tool_run_people_cred_t` or `maknae_tool_run_agents_cred_t`, and may search and read no credential directory but its own.
    - *Runner sockets.* Each runner's order and relay sockets have its own type, `maknae_tool_run_people_sock_t` or `maknae_tool_run_agents_sock_t`, and no runner may write any runner's socket.
    - *Runner processes.* Neither runner may trace, signal or stop the other runner's processes, or read them through `/proc`. The shared cgroup tree is another route to the same processes, and this item does not cover it (Residuals).
    - *The other audience's on-disk roots, reached by path.* `/var/lib/maknae-tool-run/<audience>` and `/run/maknae-tool-run/<audience>` have their own types, `maknae_tool_run_<audience>_state_t` and `maknae_tool_run_<audience>_run_t`, from the file contexts and init's named transitions when systemd creates them. The held output beneath the state root has its own type too, `maknae_tool_run_<audience>_held_t`. What a runner creates in its own roots takes the shared types beneath them. A runner may not search, list, open, stat, watch, write, rename, remove, mount on or relabel the other's roots, or use the other's held output in any way. On the shared parents, `maknae_tool_run_state_top_t` and `maknae_tool_run_run_top_t`, it may only search and list. It may rename, remove or relabel no audience root. So no path through `/var/lib/maknae-tool-run` or `/run/maknae-tool-run` reaches the other audience's held output, per-uid trees and volumes, runroots and placed credentials, or container storage.

    Anything that reaches a running launch of the other audience is outside this separation. The two runners share the tool and relay domains and the cgroup tree, and through them each reaches the other audience's running launches, the files those launches see, and the other runner itself (Residuals).
    - *Failure it prevents:* a compromised runner minting another member's leaf, the people's runner logging in as the agents' runner or the reverse, or any unit reading another unit's credentials. The runner-to-runner part holds only on a host with enforcing SELinux.
    - *Asserted by:* `a_runner_never_logs_in_on_the_kernels_mount` in `crates/maknae-vault/src/client.rs`; the `selinux-launch-policy` gate for the domains, the types and the neverallows between the runners. Each neverallow is proved to trip by a violation case: `people-agents-cred` and `agents-people-cred` for credentials; `agents-people-sock` for sockets; `people-ptrace-agents`, `agents-ptrace-people`, `people-proc-agents`, `agents-proc-people`, `people-proc-agents-dir`, `agents-proc-people-dir`, `people-proc-agents-link` and `agents-proc-people-link` for processes; and for roots and held output, `people-rename-agents-state`, `agents-search-people-run`, `people-create-in-agents-run`, `people-watch-agents-state`, `runner-top-remove-name`, `runner-top-reparent` and the held cases `people-agents-held`, `people-agents-held-dir`, `people-agents-held-mounton`, `agents-people-held`, `agents-people-held-dir`, `agents-people-held-relabel` and `agents-watch-people-held`.

14. **The Egress Daemon is a member.** At start it logs in with the `maknae-egress` AppRole, using the plane facts in `egress-bounds.yaml`'s `vault` block, and mints its `plane/egress` leaf before it adopts any socket; it refuses to start without one. It serves the kernel's orders on its own `Cnsa2` endpoint (statement 2). The only order is `EgressOrder::Revoke`, which no longer travels on `egress.sock`; the kernel's dial is `EgressControl`, and nothing in the kernel sends a revoke yet. This login is separate from minting's, which [ADR-0038](ADR-0038-the-egress-daemon-mints-trust-plane-credentials.md) records (decision 5, corrected 2026-12-23).
    - *Asserted by:* `a_revoke_travels_on_the_control_endpoint`, `egress_sock_no_longer_accepts_revoke` and `egress_refuses_to_start_without_its_leaf` in `bins/maknae-egress`.

15. **Accepted risk: a container escape on a rootful host is host root.** With rootful Podman and no user namespaces (the STIG's `user.max_user_namespaces=0`), an escape such as runc CVE-2025-31133, -52565 or -52881 lands as host root. The controls are statement 10's hardening and prompt runc patching. A site that grants user namespaces to the tool runtime alone gets remapping, as an exception it makes.

**Residuals.**
- **In rootless mode the identities are kept from `maknae-agentd` by SELinux only.** No frame to agentd carries the pull or proxy identity in either mode (statement 7). But an agent's helper runs Podman at the agent's uid, and the pull identity sits in `podman pull`'s environment. On a host with enforcing SELinux `maknae_agentd_t` cannot read the helper's processes. On a rootless host without enforcing SELinux, a process at the agent's uid can read the identities from the helper's Podman children. The helper itself is not dumpable (`the_helper_is_not_dumpable`). Each identity is bounded by its own subject, uid, deadline and sites, and the proxy decides every connection under it.
- **The el9 credential read.** systemd 252 (el9) leaves credential files `tmpfs_t`, so the el9 RPM turns on `maknae_tool_run_tmpfs_credentials`, and with it each root runner can read another, non-Maknae unit's credentials. Maknae's own units' credentials, the other runner's included, stay out of its reach, because the directory that holds them carries the unit's own type and each runner searches only its own. This rests on systemd 252's source; it was not measured on an el9 host.
- **Without enforcing SELinux, nothing separates the two runners.** Both are root. On a Debian host the runner's AppArmor profile is `flags=(unconfined)`, so a compromised runner is a host compromise, as it has been since [#845](https://github.com/darkhonor/maknae/issues/845). Since #874 that compromise also reaches the other runner's plane AppRole role id and SecretID, so it can log in as the other runner and mint its `plane/runner/<audience>` leaf. On an RPM host with SELinux permissive or disabled, no Maknae control separates two root processes, and the same holds.
- **Under enforcing SELinux, a runner reaches the other audience's running launches and the other runner, as one domain could since [#845](https://github.com/darkhonor/maknae/issues/845).** Statement 13's separation covers only what it lists. Three routes remain:
  - *The tool and relay domains.* Both runners start their tools in `maknae_tool_t` and their relays in `maknae_tool_relay_t`. Each runner may read those processes through `/proc` (`maknae_tool_t:dir search`, `maknae_tool_t:file { open read }`, `maknae_tool_t:lnk_file read`, `maknae_tool_relay_t:file { getattr open read }`) and may signal, kill or stop them (`signal sigkill signull sigstop`). So, for any running launch of the other audience, a runner can:
    - read its tools' and relays' environment and files, which hold the tool's proxy identity and the pull identity while they are in use;
    - through a tool's `/proc/<pid>/root`, `cwd` and `fd` links, or by joining its mount namespace, read and write everything the tool's container sees. That is its bind-mounted volumes, its status file and its writable layer, and it can read the placed credentials, netrc and inputs. Volumes persist and are scoped to the tasker, so a planted file is there at the tasker's next launch. Held output is not among them: its type is denied to the other runner whatever the path (statement 13). The walk past the link checks only the shared types beneath it, which both runners manage (`maknae_tool_run_volume_t`, `container_file_t`, `maknae_launch_status_t`, `maknae_tool_run_runtime_t`), and MCS does not bind a runner domain. A descriptor opened this way outlives the launch: the runner keeps the same access for as long as it holds the descriptor. A relay's links cannot be followed, because no runner has `lnk_file read` on `maknae_tool_relay_t`;
    - signal, kill or stop its tools and relays.
  - *The cgroup tree.* Both runners manage cgroupfs (`fs_manage_cgroup_dirs`, `fs_manage_cgroup_files` and `fs_mount_cgroup`; cgroup2 is a single type, `cgroup_t`), and both units set `Delegate=yes`. So either runner can kill, freeze, re-limit or migrate the other runner and the other audience's tools, and can attach a device BPF program to the other's launch cgroups. A write to `cgroup.kill` kills without the kernel's signal permission check, so the `sigkill` neverallow between the runners does not stop it. That is read from the kernel source, not measured. `Restart=always` brings a killed runner back, and it can be killed again.
  - *Podman's lock.* The runners' `containers.conf` sets no `lock_type`, so both runners' Podman use the default shared-memory lock, `/dev/shm/libpod_lock`. Either runner can corrupt or exhaust it and wedge the other's Podman. This is an availability residual. The lock's label under the runners was not verified.

  Each identity is bounded by its own subject, uid, deadline and sites. Closing these routes needs per-audience tool, relay and cgroup types, which are not built. Each runner may also `connectto` the other's sockets when `daemons_enable_cluster_mode` is on (off by default); the other runner's admission still refuses any peer but the kernel (statement 2).
- **A person's rootless launch** still gives the front end the launch's identities and the whole capture, as [ADR-0036](ADR-0036-the-tool-model.md) decision 5 records. The person is out of the threat model.
- **The launch outcome is not recorded** as a record of its own: the trail carries the run's `tool.invoke` permit and, after a restart, its `authorized: reattach` record.

## Related

[ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md), [ADR-0006](ADR-0006-client-authentication-model.md), [ADR-0019](ADR-0019-audit-record-model.md), [ADR-0025](ADR-0025-fips-validation-is-a-goal-not-a-constraint.md), [ADR-0030](ADR-0030-cryptographic-libraries-are-confined-to-maknae-crypto.md), [ADR-0031](ADR-0031-maknaes-cryptography-comes-from-crypto-profile.md), [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md), [ADR-0040](ADR-0040-the-agent-message-board.md); #574, #746, #772, #808, #874, #875, #876.
