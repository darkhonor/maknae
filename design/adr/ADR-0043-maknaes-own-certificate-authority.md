# ADR-0043: Maknae's own certificate authority — a root made at first start, sealed on the host and kept out of the daemon, an internal issuer in `maknaed` that signs every component's leaf on a socket of its own, identity keys registered per component, revocation kept in the graph, and Vault for secrets alone

- **Status:** Accepted (2026-12-29)
- **Date:** 2026-12-31
- **Deciders:** Alex Ackerman (maintainer)
- **Amends:** [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) (decision 4: who issues plane leaves); [ADR-0006](ADR-0006-client-authentication-model.md) (decision 2 and T5: the CLI holds no certificate, and the daemon can issue any component's leaf); [ADR-0018](ADR-0018-local-plane-authorization-deployment-model.md) (the daemon has no SecretID; the posture record describes the issuer key's custody); [ADR-0019](ADR-0019-audit-record-model.md) (`cert.issue`, `cert.revoke`); [ADR-0029](ADR-0029-kernel-enforcement-state-graph.md) (the `Revoked` node); [ADR-0030](ADR-0030-cryptographic-libraries-are-confined-to-maknae-crypto.md) and [ADR-0031](ADR-0031-maknaes-cryptography-comes-from-crypto-profile.md) (rcgen and the CA code in `maknae-crypto`); [ADR-0033](ADR-0033-agent-identity-admission-and-tasks.md) (an agent's identity keys; the PKI objects leave Vault); [ADR-0038](ADR-0038-the-egress-daemon-mints-trust-plane-credentials.md) (the Egress Daemon's one remaining login); [ADR-0041](ADR-0041-control-plane-transport-and-identity.md) (one trust type on every plane socket; the root anchor, the Vault plane logins and revocation through Vault are superseded)
- **Builds on:** [ADR-0041](ADR-0041-control-plane-transport-and-identity.md) (`Cnsa2`, the issuer as the only anchor, ML-DSA-87 the only plane key); [ADR-0031](ADR-0031-maknaes-cryptography-comes-from-crypto-profile.md) (profiles from `crypto-profile`); [ADR-0028](ADR-0028-per-user-model-providers-and-kernel-blind-credentials.md) (people's keys in Vault)

## Context

Every plane leaf used to come from Vault's PKI. The kernel, the CLI, both tool runners, the Egress Daemon, the proxy, each agent and each agent's helper logged in to Vault with a login of its own and signed a CSR on a PKI role. The kernel fetched the intermediate's revocation list from Vault.

That cost four things:

- **Vault was in the start path of every component.** `maknaed` would not start without a Vault login, and neither would a member that needed a leaf.
- **Every component held a standing secret.** Each login was an AppRole SecretID sealed on the host, so the host carried seven or more long-lived credentials whose only use was to obtain a certificate.
- **Revocation was the operator's act in Vault.** The kernel never revoked a leaf; it fetched and cached a list it did not own.
- **The CLI needed a Vault login for every command**, only to mint a leaf the kernel did not ask for.

Vault still has a job: it holds people's and agents' provider keys and forge credentials, and it signs GitHub App tokens. Certificates are not part of that job.

## Decision

1. **One root, two issuers, all ML-DSA-87.**
   - The root, `Maknae Root CA`, has a path length of 1 and lives 315 360 000 s (10 years).
   - The internal issuer, `Maknae Internal Issuer`, and the client issuer, `Maknae Client Issuer`, each have a path length of 0 and live 157 680 000 s (5 years).
   - Every certificate starts 30 s before it is signed and ends its lifetime after. A serial is 16 random bytes whose first byte is between `0x01` and `0x7f`.
   - The internal issuer signs every plane leaf and the revocation list *(corrected 2027-01-01: not the list, which no CA signs; see decision 8)*. It is the only trust anchor of every plane socket, connector and signature check ([ADR-0041](ADR-0041-control-plane-transport-and-identity.md) decision 3). No component anchors on the root.
   - The client issuer is made and sealed, and nothing loads it yet.
   - The code is `maknae_crypto::ca`, on rcgen and `x509-parser`, until it moves into `crypto-profile` (crypto-profile#164).
   - *Asserted by:* `a_root_signs_two_issuers_and_an_issuer_signs_a_leaf_that_verifies_anchored_on_it`, `the_root_allows_one_ca_below_it_and_an_issuer_none`, `a_certificate_starts_thirty_seconds_before_it_was_signed_and_ends_its_lifetime_after`, `a_serial_redraws_its_first_byte_until_it_is_between_one_and_seven_f` and `a_leaf_from_the_client_issuer_is_refused_where_the_internal_issuer_is_the_anchor` in `crates/maknae-crypto/src/ca.rs`.

2. **Where each key and certificate lives.**

   | What | Linux | macOS |
   |---|---|---|
   | Root key | `/etc/maknae/private/maknae-root-ca-key.cred`, `root:root 0400`, sealed to the TPM2 | System-keychain item `io.maknae.maknae.root-ca-key`, trusting the signed `maknae` binary, read only by it as root |
   | Internal issuer key | `/etc/maknae/private/maknae-internal-issuer-key.cred`, loaded into `maknaed.service` by `LoadCredentialEncrypted=` | item `io.maknae.maknaed.issuer`, trusting the signed `maknaed`, read only by it as `_maknae`, named by `/etc/maknae/private/maknaed-issuer-key.keychain` |
   | Client issuer key | `/etc/maknae/private/maknae-client-issuer-key.cred` | item `io.maknae.maknae.client-issuer-key`, as the root key |
   | Certificates | `/etc/maknae/tls/{maknae-root-ca.crt,maknae-int-ca.crt,maknae-client-ca.crt}`, `root:_maknae 0640`, in a `root:_maknae 0750` directory | the same |
   | Public copies | all three beside `seal.pub`, `root:root 0644`: `/etc/pki/maknae/` (Red Hat family), `/etc/ssl/maknae/` (Debian family) | `/Library/Application Support/Maknae/pki/` |
   | Issuer copies for two members | `/etc/maknae/egress/maknae-int-ca.crt` (`root:_maknae-egress 0640`) and `/etc/maknae/proxy/maknae-int-ca.crt` (`root:_maknae-proxy 0640`) | the same |

   The root key is read only by `maknae first-start` and `maknae ca renew`, run as root. It is never in the daemon.

3. **First start makes what is missing, and only that.** `sudo maknae first-start` runs at boot from `maknae-first-start.service` (`Type=oneshot`, `RemainAfterExit=yes`, `After=tpm2.target`), which each unit that reads what it makes `Requires=` and follows: `maknaed`, `maknae-egress`, `maknae-proxy`, `maknae-agent@`, an agent's helper `maknae-launch@` and the two runners. The socket units, the sync-back job, the agent fence and a person's helper (a user unit) do not. On macOS the LaunchDaemon `io.maknae.first-start` runs it at load, and the package's postinstall bootstraps that job.
   - It refuses a caller that is not root, and takes a lock on `/etc/maknae` so that it never runs beside another first start, a `ca renew` or an `enroll --rotate-seal-key`.
   - With no root key it makes the whole CA. With the root in place and an issuer's key missing, it makes a new issuer under the existing root and writes its certificate over the old one in place. A CA key present without its certificate is refused, and nothing is written.
   - It makes the Egress Daemon's sealing key pair when none is in place, and the identity key of each fixed component (decision 4).
   - It writes the posture marker `/etc/maknae/private/posture.yaml`, which names the issuer key's custody (`tpm2` or `keychain`).
   - It rewrites every public copy that is missing or differs from its authoritative certificate. Nothing else writes them. Every certificate is written in place, never by rename, because each agent's read access to `/etc/maknae/tls/` is an ACL on the file.
   - It prints one line for each thing it made or wrote, or `first start: everything is in place`.
   - `maknae enroll` refuses a host where first start has not run.

4. **Each component proves itself with an identity key of its own.**
   - An identity key is an ML-DSA-87 key pair. It signs a request for a leaf; it is never the leaf's key, and a new leaf has a new key.
   - First start makes the keys of the people's runner, the agents' runner, the Egress Daemon and the proxy (macOS: the Egress Daemon and the proxy, since macOS has no runners). `maknae enroll agent` makes an agent's key and, on Linux, its helper's. `maknae enroll remove-agent` stops the agent and its helper and removes the account's read access, then removes both keys and their registry files before the agent's configuration files and anything in Vault.
   - The private key is sealed where the component's unit loads it: `/etc/maknae/private/<name>-identity-key.cred` on Linux (`agent-<id>-identity-key.cred` and `helper-<id>-identity-key.cred` for an agent), a System-keychain item on macOS.
   - The public key is registered in `/etc/maknae/identity/<name>.pub`: one file per component, `root` `0644`, in a `root` `0755` directory, the key in lowercase hex with no newline, at most 5 184 bytes. `<name>` is `maknae-tool-run-people`, `maknae-tool-run-agents`, `maknae-egress`, `maknae-proxy`, `maknae-agent-<id>` or `maknae-helper-<id>`.
   - The kernel reads the file at each request, so an enrollment and a removal take effect with no reload, and nothing is cached.
   - A person on the host has no identity key and holds no certificate.

5. **A component asks the kernel for its leaf on the issue socket.**
   - The socket is `/run/maknae-issue/issue.sock` (macOS: `/usr/local/var/run/maknae-issue/issue.sock`), mode `0666`, in a directory of its own owned by `_maknae`, mode `0751`. The callers are root, two service accounts and every agent's uid, which no one group holds.
   - The connection is certless TLS under `Cnsa2`. The component verifies the kernel's leaf, SAN `plane/kernel`, against the internal issuer.
   - The component sends one `IssueUp::Request { name, csr, proof }`. The proof is the identity key's signature over `"maknae-issue-v1" ‖ 0x00 ‖ binding ‖ len(name) as u16 BE ‖ name ‖ csr`, where `binding` is the connection's 32-byte RFC 8446 exporter value under the label `EXPORTER-maknae-issue`. A captured request is void on any other connection, and the kernel remembers nothing between connections.
   - The kernel issues the leaf only when all of these hold: the name parses and is not `plane/kernel`; an agent or helper it names is enrolled; the registered key verifies the proof; the operating system reports the component's uid and, wherever the socket reports a SELinux context, its domain; and the CSR's own signature verifies.
   - The uid and domain each component must have: the runners uid 0 in `maknae_tool_run_people_t` or `maknae_tool_run_agents_t`; the Egress Daemon `_maknae-egress` in `maknae_egress_t`; the proxy `_maknae-proxy` in `maknae_proxy_t`; an agent its enrolled uid in `maknae_agentd_t`; its helper the same uid in `maknae_launch_t`.
   - The leaf carries the kernel's choice of SAN, key usages and lifetime. Only the public key is taken from the CSR.
   - The kernel answers one `IssueReply`, `Issued { leaf }` or `Refused`, and closes. `Refused` carries no reason; the reason is in the audit record. One exchange is bounded at 30 s.
   - A component with no leaf asks again after 1 s, doubling to 60 s, and serves nothing until it holds one.
   - *Asserted by:* `a_registered_component_at_its_own_uid_is_issued_a_leaf_with_the_kernels_name_usages_and_lifetime`, `a_proof_from_an_unregistered_key_is_refused`, `a_registered_key_presented_from_another_uid_is_refused`, `a_registered_key_presented_from_another_selinux_domain_is_refused_and_no_context_is_judged_by_uid`, `an_unenrolled_agents_request_is_refused_though_its_key_is_still_registered`, `a_request_naming_the_kernel_is_refused` and `a_request_whose_csr_does_not_verify_is_refused` in `crates/maknae-kernel/src/issue_socket.rs`; `a_proof_made_on_one_connection_does_not_verify_on_another`, `the_proof_covers_the_domain_the_binding_and_the_length_prefixed_name_and_request` and `the_wait_doubles_from_one_second_and_stops_at_sixty` in `crates/maknae-vault/src/issue.rs`.

6. **At most two connections per uid.** The threat is an agent's own process, which may open the issue socket as often as it likes.
   - The kernel serves at most two issue connections per peer uid at a time. Before the handshake it drops a third connection from a uid that has two open, with the reason `uid <uid> already has 2 issue connections open`, a connection from a uid that is no component's, and one whose credentials or context were not captured.
   - Each drop is a `connection` deny record on the bounded queue the accept loop uses for its own refusals, so a flood costs the loop no audit write.
   - Two components share a uid in two cases: the two runners at uid 0, and an agent with its helper. Each pair is served at once.
   - *Asserted by:* `a_uid_holds_two_slots_and_a_slot_frees_when_it_is_left`, `a_peer_at_no_components_uid_is_dropped_before_the_handshake_and_recorded`, `a_uid_is_served_again_once_its_connection_ends_issued_or_refused` and `two_runners_at_one_uid_are_served_at_once_and_a_third_connection_is_refused` in `crates/maknae-kernel/src/issue_socket.rs`.

7. **The kernel's own leaf, lifetimes and rotation.**
   - `maknaed` loads the internal issuer's certificate from `/etc/maknae/tls/` and its key from its unit's credential (macOS: its keychain item), and signs its own `plane/kernel` leaf locally. It refuses to start when the key is not the certificate's.
   - It dials nothing to start and reads nothing from Vault. Its trust domain is `core.deployment_id`.
   - An agent's and a helper's leaf lives 3 600 s (1 hour). The kernel's, each runner's, the Egress Daemon's and the proxy's live 259 200 s (72 hours).
   - Each holder makes a new key and asks again at two thirds of its leaf's life. A failed renewal is retried while the component keeps serving on the leaf it holds; at the leaf's end the component restarts.
   - Each holder re-reads its leaf's age at least once a minute, on the wall clock, so a host that was suspended renews shortly after it wakes.
   - The issuer refuses to sign a leaf that would outlive the issuer's own certificate (refusal `issuer`), so an issuer nobody renewed stops issuing instead of issuing past its end.
   - *Asserted by:* `the_kernel_signs_its_own_leaf_at_start_and_it_verifies_anchored_on_the_issuer`, `an_agents_leaf_ends_one_hour_after_it_is_signed_and_a_runners_seventy_two` and `the_kernel_refuses_to_start_on_an_issuer_key_that_is_not_the_certificates` in `crates/maknae-kernel/src/issuer.rs`; `a_leaf_that_would_outlive_its_issuer_is_refused` in `crates/maknae-crypto/src/ca.rs`.

8. **The kernel revokes, and keeps what it revoked in the graph.**
   - The kernel holds each unexpired leaf it issued: its identity name, serial and end. An agent's or a helper's is also an `Issued` node in the graph's control layer, keyed by the serial, holding the name, the end and the SHA-256 of the registered identity key that asked for it. That leaf is sent only once the node is saved; if the save fails, the request is refused (refusal `issuer`). The other components' leaves are held in memory only: no enrollment ends them. A leaf is held until 259 200 s past its end. At most 256 are held per name, the newest kept, and an agent or helper that holds 256 unexpired leaves is refused another (refusal `leaf-limit`). *(Amended 2026-12-31, #565: the node holds the SHA-384 of the identity key, and the task signer compares SHA-384 leaf fingerprints.)*
   - **At an unenroll**, once the new enrollment's stop state is published to the components, every held leaf of an agent or helper that is no longer enrolled is revoked.
   - **When an agent's or a helper's identity key is replaced**, every held leaf the earlier key asked for is revoked, and every held leaf of a name whose key was removed. A registry that cannot be read revokes nothing. `maknae enroll remove-agent` deletes the identity keys, so an agent enrolled again has new ones, and no leaf of the earlier enrollment is accepted again even when the kernel never saw the agent gone. The kernel compares keys before it issues to that agent or its helper, for both, at each policy install and at boot. A request whose key is replaced while it is being decided is refused (refusal `not-enrolled`).
   - At boot the kernel does both for the leaves the graph holds, before it serves.
   - **An admin revokes by serial**: `maknae cert-revoke <SERIAL>`, the serial as its `cert.issue` record names it, 1 to 20 bytes of hex. The action is `admin.cert.revoke`, which the shipped `authz.yaml` grants to `admin`.
   - A revoked serial is a `Revoked` node in the graph's control layer, keyed by the serial, holding when it was revoked and the latest its certificate ends: the leaf's end when the kernel holds the leaf, else now + 259 200 s, the longest a leaf lives. A serial leaves the store at the next revocation or boot once that end is 259 200 s past. There is no cap on the number stored.
   - The internal issuer signs a list of every stored serial, due 259 200 s after it is signed. The kernel signs and installs it at boot and after every revocation, and sends it to every member, every agent and every person's helper in parts, as before. Every verifier refuses a listed leaf. *(Corrected 2027-01-01: no CA signs the list, so it is the same whichever CA signed the certificates. It is the stored serials, each in `maknae_proto::cert_serial`'s form (no leading zero byte, 1 to 20 bytes), after a four-byte count, in order and without repeats, with no times and no due date; a leaf's serial is read in the same form, so a leaf whose DER serial begins `00` is listed by the hex its `cert.issue` record prints. The kernel installs it at boot and after every revocation and sends it as before. Without a signature, a holder knows the list is the kernel's only from how it arrives: members, `maknae-agentd` and an agent's helper take it on their mutual TLS session, whose peer leaf is the kernel's; a person's helper takes it on `component.sock`, which is not TLS, and closes the socket unless its listener is `_maknae` or root. Every verifier refuses a listed leaf in its own check of the leaf, read at each handshake, so a list installed after a configuration was built applies to its next handshake. `the_list_names_every_serial_given_with_its_time_and_is_due_in_seventy_two_hours` and `a_listed_serial_is_refused_and_an_unlisted_one_admitted` are removed with the signed list; `a_list_round_trips_in_order_without_repeats` and `a_malformed_list_is_refused_and_the_held_list_stays` in `crates/maknae-vault/src/crl.rs`, `a_leaf_whose_der_serial_begins_00_is_refused_once_revoked` in `crates/maknae-vault/src/transport_tests.rs`, `crates/maknae-vault/src/task_sig.rs` and `crates/maknae-kernel/src/run.rs`, and `a_component_socket_another_account_serves_is_closed_unheard` in `crates/maknae-launch-gate/src/report.rs` assert it.)*
   - Revoking the kernel's own leaf makes the kernel sign itself a new one at once.
   - Any other component whose leaf an admin revokes stays cut off until it is restarted; it then asks for a new leaf with the same identity key.
   - If the save or the list fails, the admin is told which, and the record says so. A `cert.revoke` record that cannot be written is kept and tried again after each policy reload or live change and at stop; the admin is told `the revocation is in force; its record is not on the trail yet`.
   - *Asserted by:* `a_signed_leaf_is_held_until_it_expires_and_kept_72_hours_past_and_a_forgotten_name_holds_none` and `the_list_names_every_serial_given_with_its_time_and_is_due_in_seventy_two_hours` in `crates/maknae-kernel/src/issuer.rs`; `an_agent_holding_its_bound_of_leaves_is_refused_and_a_member_is_not` in `crates/maknae-kernel/src/issue_socket.rs`; `a_new_enrollments_first_leaf_revokes_every_leaf_its_old_key_was_issued` and `an_agents_leaf_the_graph_did_not_store_is_not_issued_and_a_members_needs_no_store` in `crates/maknae-kernel/src/issue_socket.rs`; `a_leaf_issued_before_a_restart_is_refused_after_an_unenroll_and_a_new_enrollment` and `a_boot_revokes_the_stored_leaf_of_an_agent_unenrolled_while_the_kernel_was_down` in `crates/maknae-kernel/src/run.rs`; `a_listed_serial_is_refused_and_an_unlisted_one_admitted` in `crates/maknae-crypto/src/ca.rs`.

9. **Renewing the issuers, and replacing one.**
   - `sudo maknae ca renew` re-signs both issuers' present keys with the root for another 5 years, keeping each subject and key identifier, writes the certificates in place and rewrites their public copies. It ends by saying to restart `maknaed`, which reads its issuer at start. No component restarts: a trust anchor is a subject and a key, with no validity, so every leaf and signature keeps verifying.
   - To replace a compromised issuer, an administrator stops every Maknae unit, removes that issuer's sealed key (or its keychain item) and leaves its certificate in place, and runs `maknae first-start`. That makes a new issuer under the existing root and rewrites its certificate and copies. Every component reads the new anchor at start and asks for a new leaf; every leaf under the old issuer stops verifying with no list entry; stored tasks are re-signed by the kernel's new leaf, and a launch obligation signed before is void. The root and the identity keys are untouched, so nothing is enrolled again.
   - A compromised root, or a lost host, is the same with the CA's keys and certificates removed, then each agent enrolled again.
   - *Asserted by:* `a_renewed_issuer_keeps_its_key_and_subject_and_its_leaves_still_verify` and `only_an_issuer_certificate_this_root_signed_is_renewed` in `crates/maknae-crypto/src/ca.rs`.

10. **Every internal TLS socket is `Cnsa2`, on one trust type.** `ControlTrust`, anchored on the internal issuer, serves every plane listener, connector and signature check. The command socket is certless: the CLI verifies the kernel against the published internal issuer, is identified by its host account, and holds no leaf, no key and no Vault login to reach the kernel. The agent socket is mutual. The Vault client and the provider, GitHub and web connections keep `preferred` and their own roots. *(Corrected 2027-01-01: `Cnsa2` is the default of the internal setting that `ControlTrust` carries, not the only profile. ADR-0041 decision 1's correction of this date has the setting, the chain rule's two conditions and the tests.)*
   - **The 256-bit curves are refused in service work and kept in client work.** crypto-profile's `refuse_256_bit_curves` (P-256, X25519 and Ed25519; off unless set) is on for `control_policy()`, for `signature_policy()` (the certificate behind a kernel signature) and for `admitted()` (sealing, signing and hashing). It is off for `policy()`, the connections to services outside Maknae: measured 2026-12-31, OpenAI, Anthropic, OpenRouter, Mistral, GitHub, npm and Docker's login server present P-256 certificates and refuse a client that offers no P-256 signature. *(Amended 2026-12-31, #565: `signature_policy()` is gone. The certificate behind a kernel signature is checked under `control_policy()`, the same check as a kernel leaf on the control channel, which accepts an ML-DSA-87 leaf and chain only.)* *(Corrected 2027-01-01: it is checked under the trust's internal setting, the same check as a kernel leaf on the control channel. The leaf must be ML-DSA-87 under every setting. With Maknae's own CA the anchor must be ML-DSA-87 too, and an authority below it must be only under `cnsa2`; Maknae's issuer signs no CA certificate. For `control_policy()` above read the internal setting, whose refusal is on by default. Asserted by `a_kernel_signature_under_a_classical_authority_verifies_with_an_outside_ca` in `crates/maknae-vault/src/task_sig.rs`.)* *(Amended 2026-12-31, #574: for `policy()` the refusal is the admin's choice, off by default; ADR-0031 decision 4 has the setting and its limits.)*
   - *Asserted by:* `the_inside_admission_refuses_sha256_p384_ecdh_and_ecdsa` and `control_policy_is_cnsa2_with_the_chain_rule` in `crates/maknae-crypto/src/policy.rs`; `a_leaf_issued_by_any_key_but_ml_dsa_87_is_no_kernels` in `crates/maknae-vault/src/task_sig.rs`.

11. **What Vault keeps.** People's provider keys and forge credentials (userpass, KV), agents' provider keys (the agent AppRole), and GitHub App signing (Transit, and the Egress Daemon's minting AppRole). The Egress Daemon's minting login exists only on Linux and only when `minting.yaml` configures a GitHub App; on macOS a configured App is refused, so the Egress Daemon has no Vault login there. The Vault PKI mounts and roles, and the logins of the kernel, the CLI plane, the runners and the proxy, are removed. `maknaed`'s `maknae.yaml` has no `vault` section, and one there is refused as an unknown section.

12. **Records.**
    - Every issue and every refusal after the handshake is one `cert.issue` record (event `cert`). A permit says `issued: serial <hex>, not after <unix>`, names the identity as the object and the SAN in `plane_uri_san`, posture `authorized`. A deny says `refused: <refusal>; peer context <context>` (or `no peer context`), posture `unauthorized`. The refusals are `request`, `unknown-name`, `not-enrolled`, `not-registered`, `peer`, `proof`, `leaf-limit` and `issuer`.
    - The kernel's own leaf, at start and at each rotation, is a `cert.issue` record too. A leaf whose record cannot be appended is not issued.
    - Each revocation is one `cert.revoke` record, `permit`, posture `authorized`: `revoked: serial <hex>, until <unix>; by unenroll of agent <id>`, or `…; by admin uid <uid>; it is listed`, with what did not complete when a step failed.
    - The boot posture record states the issuer key's custody: `internal issuer key custody recorded: <systemd credential|keychain item>; plane key: ml-dsa-87`. The postures are `hrot_sealed`, `code_bound` and `unverified`.

## What this changes in the threat model

[ADR-0006](ADR-0006-client-authentication-model.md) T5 and [ADR-0005](ADR-0005-enforcement-locus-tcb-boundary.md) relied on the daemon having no power to mint identities beyond its own. With an online issuer, a compromised `maknaed` can mint any component's leaf.

The gain to an attacker is small. Components take orders only from the kernel, and the kernel already decides every request. An attacker who holds `maknaed` already holds every decision those leaves would carry.

The root stays out of the daemon, so the CA itself is not lost with it. A compromised `maknaed` leaks the internal issuer, which is replaced under the existing root (decision 9).

## Known limits

- **An agent and its helper share a uid.** The kernel tells them apart by SELinux domain. Where no context is reported, the uid alone is checked, so a process at that uid with either identity key can ask for either name.
- **Two root runners, without SELinux, are not separated.** Both are uid 0. On a host without enforcing SELinux each can read the other's identity key and ask for the other's leaf, as it could read the other's credentials before.
- **Between a re-enrollment and the kernel's next look, an old leaf still verifies.** Until the kernel reloads, restarts or issues to the new agent or its helper, a leaf of the removed one lasts at most the rest of its hour.
- **On macOS the root key's and the client issuer's keychain items trust the `maknae` binary, not uid 0.** The binary's root check, made before any keychain call, is the control. A user who runs `maknae` is refused before it reads either item.
- **A process at an agent's uid can hold that uid's two connections.** It can keep the agent and its helper from renewing, and no one else.
- **A replaced issuer's old certificate stays valid under the root.** It is distrusted only because nothing anchors on the root.
- **An issuer renewed after the root's fifth year ends after the root.** `ca renew` gives the issuer five more years whatever the root has left. Nothing anchors on the root, so leaves keep verifying, but the chain to the root no longer does once the root has ended.
- **A `cert.revoke` record not yet written is held in memory.** If `maknaed` ends before it is appended, the trail never shows that revocation, though the graph still keeps it and the list still names it.
- **A clock far enough ahead erases a revocation.** A stored revocation is kept 259 200 s past its certificate's end. A kernel start or a revocation with the clock ahead by more than that margin plus the leaf's remaining life drops the serial from the store and the list for good.
- **At most 256 leaves are held per agent or helper name.** A name at the bound is refused another until one ends, so that revoking them all at an unenroll cannot push the list past what it accepts.
- **The proxy holds its TCP ports from start.** It listens before it holds its leaf, so a connection made in that window queues until the proxy serves.
- **A person's helper holds no certificate.** It verifies the kernel against the public issuer and the kernel's signatures, and is admitted on `component.sock` by uid and SELinux domain.
- **On macOS first start runs at install.** The package's postinstall runs it, so an image built from an installed macOS host carries that host's CA. On Linux it runs at first boot; an image captured after a first boot must have the CA's files removed before it is cloned.

## Consequences

- `maknaed` starts with Vault down. Every component's start depends only on first start and the kernel.
- The host holds no standing Vault secret for a certificate. The only Vault logins left are people's, agents' and, where it mints, the Egress Daemon's.
- Revocation is the kernel's act, and survives a restart. Vault holds no revocation list for Maknae.
- The CLI needs a Vault login only for what reads a person's own Vault space.
- `deploy/vault-pki` creates no PKI objects.

## Related

- [ADR-0041](ADR-0041-control-plane-transport-and-identity.md): the profiles, the anchor rule and the list's distribution.
- [ADR-0029](ADR-0029-kernel-enforcement-state-graph.md): the control layer that holds revoked serials.
- crypto-profile#164: the CA code's move into `crypto-profile`.
