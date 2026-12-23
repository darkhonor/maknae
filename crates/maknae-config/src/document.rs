//! The assembled configuration document and its provenance types (spec §5/§6).
//! Schema-agnostic: sections are opaque `Value`s; each subsystem parses its own.

use crate::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A section the caller registers (extensions only — `core` is reserved and
/// injected by the loader, spec §5).
#[derive(Clone, Debug)]
pub struct SectionSpec {
    pub name: String,
    pub required: bool,
}

/// Which source supplied a winning section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Base,
    ConfigD(PathBuf),
}

/// A recorded override: a `config.d/` section shadowed a base section (spec §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Override {
    pub section: String,
    pub winner: Source,
    pub shadowed: Source,
}

/// The assembled document: named sections + the audit trail of overrides.
/// `Debug` prints where each section came from, never a value.
pub struct Document {
    sections: Vec<(String, Value, Source)>,
    overrides: Vec<Override>,
    /// Base sections a `config.d/` member replaced, kept so a check that must
    /// see EVERY contribution to a section (#243: a pasted key in a shadowed
    /// provider block) is not blinded by precedence.
    shadowed: Vec<(String, Value, Source)>,
}

impl std::fmt::Debug for Document {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = |v: &[(String, Value, Source)]| -> Vec<(String, Source)> {
            v.iter().map(|(n, _, s)| (n.clone(), s.clone())).collect()
        };
        f.debug_struct("Document")
            .field("sections", &names(&self.sections))
            .field("overrides", &self.overrides)
            .field("shadowed", &names(&self.shadowed))
            .finish()
    }
}

impl Document {
    /// Build a `Document` from sections directly, for tests that need a REAL
    /// one without the ownership-gated file load. Feature-gated and non-default
    /// (the `hermetic-test-seam` pattern used by `load_authz`): the code path
    /// under test -- [`Document::disclosable_view`] -- is the production one,
    /// only the source of the sections is hermetic.
    #[cfg(feature = "hermetic-test-seam")]
    pub fn from_sections_for_test(sections: Vec<(String, Value)>) -> Self {
        Document {
            sections: sections
                .into_iter()
                .map(|(n, v)| (n, v, Source::Base))
                .collect(),
            overrides: Vec::new(),
            shadowed: Vec::new(),
        }
    }

    /// Loader-only constructor.
    pub(crate) fn new(
        sections: Vec<(String, Value, Source)>,
        overrides: Vec<Override>,
        shadowed: Vec<(String, Value, Source)>,
    ) -> Self {
        Document {
            sections,
            overrides,
            shadowed,
        }
    }

    pub(crate) fn winners(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.sections.iter().map(|(n, v, _)| (n.as_str(), v))
    }

    /// Every value a section was given that precedence discarded — the base
    /// block a `config.d/` member replaced. Empty for a section written once.
    pub fn shadowed_sections<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        self.shadowed
            .iter()
            .filter(move |(n, _, _)| n == name)
            .map(|(_, v, _)| v)
    }

    /// The section's `Value`, or `None` for a registered-optional-absent (or
    /// unregistered) name. The subsystem parses the `Value` itself.
    pub fn section(&self, name: &str) -> Option<&Value> {
        self.sections
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, v, _)| v)
    }

    /// Which source supplied a present section — `maknae.yaml` or a `config.d/`
    /// member.
    pub fn source_of(&self, name: &str) -> Option<&Source> {
        self.sections
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, _, s)| s)
    }

    /// The audit trail of which source won each overridden section.
    pub fn overrides(&self) -> &[Override] {
        &self.overrides
    }

    /// The effective configuration as `admin.config.show` may disclose it
    /// (#162 Phase 2, operator ruling 2026-08-31): every section, every key, at
    /// every depth -- and a VALUE only where this crate has declared the field
    /// disclosable. Everything else renders [`MASK`].
    ///
    /// **Deny by default, and that is the entire design.** The obvious
    /// alternative -- a denylist of names that look secret (`*token*`,
    /// `*password*`) -- defaults every future field to DISCLOSED and depends on
    /// whoever adds one remembering to classify it. A rule that depends on
    /// someone remembering is not a control. Here a field added five minutes
    /// ago is masked until a human puts it on [`DISCLOSABLE`], which is a code
    /// change, reviewed, in this file.
    ///
    /// Keys are flattened to dotted paths within a section, so nesting cannot
    /// hide a field from the classifier by depth.
    pub fn disclosable_view(&self) -> BTreeMap<String, BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (name, value, _) in &self.sections {
            let mut flat = BTreeMap::new();
            flatten(DISCLOSABLE, name, "", value, &mut flat);
            // An all-suppressed section emits NOTHING, not an empty map. An
            // empty `core: {}` is distinguishable on the wire from both a
            // populated one and an absent one, and today the only suppressible
            // thing under `core` is `handling` -- so `core: {}` would mean
            // "this deployment has an above-baseline ceiling", which is the
            // exact inference the suppression exists to deny. Omission has to
            // be total to be omission.
            if !flat.is_empty() {
                out.insert(name.clone(), flat);
            }
        }
        out
    }

    /// Fold a subsystem's RESOLVED settings into a view.
    ///
    /// The ruling is "the effective composed settings **as the daemon actually
    /// resolved them**", and a `Document` cannot satisfy that alone: a section
    /// absent from the file -- `transport:` in the shipped skeleton -- is
    /// absent from the `Document` too, while the daemon is very much running on
    /// its defaults. Reporting no `transport` section would tell an operator
    /// the settings do not exist, which is worse than masking them.
    ///
    /// The caller supplies already-resolved values at boot; classification is
    /// unchanged, so an unclassified resolved field still masks.
    pub fn merge_resolved(
        view: &mut BTreeMap<String, BTreeMap<String, String>>,
        section: &str,
        fields: &[(&str, Option<String>)],
    ) {
        // Built locally and merged only if non-empty. `entry().or_default()`
        // materialises the section BEFORE the loop, so an all-suppressed field
        // list would leave `{}` behind -- the same presence bit the file lane
        // was just fixed to stop emitting. Two lanes, one invariant.
        let mut local: BTreeMap<String, String> = BTreeMap::new();
        for (path, value) in fields {
            // SUPPRESSION FIRST, then absence. The file lane composes
            // `Omit -> Null -> Clear/Mask`: `flatten` filters `Omit` before it
            // ever calls `render`, which is the only reason `render`'s early
            // `Null` return is safe. This lane has no outer filter, so the
            // order has to be written here.
            //
            // An earlier version checked absence first and claimed parity with
            // `render`. It did not have it: folding a suppressed path with
            // `None` -- say `vault.insecure_plaintext_secret_path`, an
            // `Option<PathBuf>` sitting one line from the two mounts that ARE
            // folded -- would have emitted the SUPPRESSED KEY as `<not set>` on
            // every correctly-enrolled host, and omitted it on a
            // plaintext-enrolled one. That is round 2's leak with the polarity
            // inverted: the posture disclosed by absence instead of presence.
            if classify(section, path, DISCLOSABLE) == Disclosure::Omit {
                continue;
            }
            //
            // The earlier signature took a bare `String`, so a caller wanting to
            // say "this resolved to nothing" had to invent a sentinel; the
            // `Mask` arm then DISCARDED it and inserted `MASK`. `audit.siem` is
            // withheld, so on the shipped skeleton -- which sets no `siem` --
            // the view reported `<value set>` for an external audit-offload
            // endpoint that does not exist. `MASK` means "configured, not
            // shown"; saying it about an unset field is the exact collapse
            // `NOT_SET` exists to prevent, on a field the same review flagged as
            // credential-bearing. An `Option` makes the state unrepresentable
            // rather than merely discouraged.
            let Some(value) = value else {
                local.insert((*path).to_string(), NOT_SET.to_string());
                continue;
            };
            // The SAME classifier the file walk uses — a resolved default is
            // not privileged for having come from code.
            match classify(section, path, DISCLOSABLE) {
                Disclosure::Omit => unreachable!("filtered above"),
                Disclosure::Clear => local.insert((*path).to_string(), value.clone()),
                Disclosure::Mask => local.insert((*path).to_string(), MASK.to_string()),
            };
        }
        if !local.is_empty() {
            view.entry(section.to_string()).or_default().extend(local);
        }
    }
}

/// Rendered in place of a VALUE this crate has not declared disclosable.
///
/// > **Corrected in place 2026-09-01.** This doc previously read "Says THAT the
/// > setting is configured, never what it is" as an unqualified statement, and
/// > that is **true of a value and false of a key**. Where a field's mere
/// > EXISTENCE is the disclosure -- `vault.insecure_plaintext_secret_path`,
/// > `core.handling.*` -- masking is not enough and the path belongs on
/// > [`SUPPRESSED`], which omits it entirely. The correction was first written
/// > on `SUPPRESSED` instead of here, which left the wrong claim on the item a
/// > reader actually hovers when deciding MASK-vs-SUPPRESSED for a new field --
/// > and that decision is exactly how the plaintext-path leak happened.
///
/// So: this says that the setting **is set** and is not being shown. Reserve it
/// for fields whose presence is unremarkable. For "not set at all", see
/// [`NOT_SET`] -- and never emit this for an absent value, which is a claim
/// that something is configured when it is not.
pub const MASK: &str = "<value set>";

/// Rendered for a key that is present but has no value. Deliberately distinct
/// from [`MASK`]: "not set" and "set to something I will not show you" are
/// different answers to the operator's actual question, and collapsing them
/// makes the disclosure useless for the case it exists to serve.
pub const NOT_SET: &str = "<not set>";

/// Fields whose VALUES `admin.config.show` may disclose in the clear, as
/// `<section>.<dotted path>`.
///
/// Everything absent from this list is masked. Adding an entry is a deliberate
/// disclosure decision: it publishes that value to any subject holding a grant
/// for `admin.config.show`. The bar is that the value is deployment SHAPE an
/// operator cannot debug without, and is not itself a credential, a secret
/// location, or a fact that materially helps an attacker choose a target.
/// **Deny-by-default is the MECHANISM; the operator's ruling is the OUTCOME,
/// and they are not in tension once the classification work is actually done.**
/// The ruling was "the full effective set of configuration settings, with
/// secrets masked". Shipping a one-entry list would have honoured the mechanism
/// and quietly failed the ruling -- an operator would see almost nothing. So
/// every field the schema defines today is classified here, deliberately, one
/// at a time; what deny-by-default still buys is that a field added TOMORROW is
/// masked until someone does the same for it.
///
/// None of these carry secret material. Maknae's secrets are not in
/// `maknae.yaml` at all -- they arrive via `$CREDENTIALS_DIRECTORY` and sealed
/// files under `private/`, which this view never reads.
const DISCLOSABLE: &[&str] = &[
    // Deployment identity. Already baked into every plane leaf's URI SAN, so
    // any peer completing a handshake has it; withholding it here would hide
    // it from the operator and from nobody else.
    "core.deployment_id",
    // The rest of `core`, per `docs/configuration.md` §4.
    //
    // THE AUTHORITY IS THE UNION, and getting that wrong is what produced two
    // separate misses. Reading only the parsers missed these: §4 says
    // `schema_version` and `identity.*` are "carried as-is" for their
    // consumers, so no parser in this crate names them. Then reading only
    // `docs/configuration.md` would miss fourteen of the entries below --
    // it documents `core` (§4) and `lake` (§5) and nothing else -- and not even all of `core`, since `deployment_id` appears in neither -- while
    // `boot.rs` registers `vault`, `transport`, `audit` and `principal` too,
    // and §6 still calls extension sections "not yet supported".
    //
    // So the surface to classify is: `docs/configuration.md` §4/§5, PLUS
    // `transport.rs`, `audit_cfg.rs`, `principal.rs` and
    // `maknae-vault/src/config.rs`, PLUS `boot.rs`'s SectionSpec list. The
    // `config-disclosure-drift` gate enumerates it so this comment is not the
    // control -- prose telling an author where to look has now been wrong
    // twice.
    // Same class of deployment-shape fact as `deployment_id`, and the
    // documented minimal config consists of little else -- masking them
    // reproduces "the operator sees almost nothing" on the shape the docs
    // actually tell operators to write.
    "core.schema_version",
    "core.identity.instance_id",
    "core.identity.name",
    "core.identity.domain",
    "core.identity.urn_root",
    // Vault WHERE and WHICH MOUNT -- never a credential. `vault_config_from_
    // document` accepts `vault.deployment_id` as a fallback spelling for the
    // `core` one, so it is classified identically; omitting it would make the
    // term's usefulness depend on which supported spelling a site chose.
    "vault.addr",
    "vault.approle_mount",
    "vault.pki_int_mount",
    "vault.runner_approle_path",
    "vault.deployment_id",
    "vault.user_auth",
    "vault.user_auth.type",
    "vault.user_auth.mount",
    "vault.kv_mount",
    "vault.user_prefix",
    "vault.plane_key",
    // Audit destination. A path, and the operator already needs it to find the
    // log they are debugging.
    "audit.jsonl_path",
    // The enrolled principal.
    //
    // The reason is NOT "the operator is reading their own record" -- that was
    // the recorded rationale and it names the wrong audience. The reader is
    // whoever holds an `admin` binding, and `bindings:` maps ANY resolvable
    // local identity into that role -- so the audience is every such identity,
    // not just the enrolled operator.
    //
    // (Corrected 2026-09-10, #276: this said "the reserved `agent` token
    // included, so the audience can be the untrusted agent runtime." ADR-0024
    // struck that token. The CONCLUSION is unchanged and so is the audience's
    // breadth -- an operator may still bind an account they run agent work
    // under, which is their call to make -- but the mechanism named here no
    // longer exists.)
    //
    // Disclosed anyway, deliberately: a uid and a login name are facts any
    // local process can read from `/etc/passwd`. Withholding them
    // from a subject that can call `getpwuid` buys nothing. That argument is
    // about the FACTS, not about who is asking, which is why it survives the
    // audience being wrong.
    "principal.name",
    "principal.uid",
    // Transport shape, as resolved -- see `merge_resolved_defaults`.
    "providers[].name",
    "providers[].endpoint",
    "providers[].models",
    "providers[].models[]",
    "providers[].reasoning_effort",
    "providers[].output_tokens_field",
    "forges[].name",
    "forges[].kind",
    "forges[].host",
    "forges[].provider",
    // The `egress` section (#240): where the daemon finds the deputy and how
    // long one send may take — deployment shape, never a credential.
    "egress.socket_path",
    "egress.deadline_ms",
    "egress.reach_deadline_ms",
    // The `proxy` section (#566, #784): where the daemon binds the socket the proxy asks,
    // and the bounds on the proxy identity map.
    "proxy.socket_path",
    "proxy.address",
    "proxy.max_identities",
    "proxy.max_identities_per_subject",
    "transport.socket_path",
    "transport.agent_socket_path",
    "transport.max_connections",
    "transport.prompt_max_bytes",
    "transport.handshake_timeout_ms",
    "transport.read_timeout_ms",
    "transport.relay_max_launches",
    "transport.relay_max_per_uid",
    "deployment.mode",
    "deployment.account_source",
    "board.enabled",
    // The `web` section (#566): where the web tools may reach and the bounds on a call.
    "web.proxy",
    "web.sites",
    "web.sites[]",
    "web.max_bytes",
    "web.timeout_ms",
    // NOT classified, deliberately. Each carries its reason, because "absent
    // from the list" and "considered and withheld" are different states and
    // only one of them survives a review:
    //
    //   audit.au3_1 -- SUPPRESSED, not masked; see the list above. Masking was
    //     the first decision and it was wrong for the reason `MASK`'s doc now
    //     records: the sub-key NAMES are deployer-authored and a path allowlist
    //     cannot classify what it cannot enumerate.
    //
    //   audit.siem -- an offload ENDPOINT, not a path, with no schema, no
    //     validator, and today no consumer at all. The dominant real-world
    //     shapes for one embed a credential IN the URL: `?token=...`,
    //     `user:pass@host`, or a path segment that IS the secret.
    //     `audit_from_section` rejects none of those. A field whose format is
    //     undecided is exactly the case deny-by-default exists for. Reclassify
    //     when the offload path lands and the format is pinned.
    //
    //   core.handling.* -- classification, sci, releasable_to, cui_permitted,
    //     cui_categories_permitted, dissemination_permitted, accreditation_ref
    //     (see `ceiling.rs`). A deployment's classification CEILING. An
    //     operator debugging a Gated ingest wants it; it is also the single
    //     fact that most helps an attacker choose a target, and on a DoD
    //     deployment the ceiling is frequently itself classified. Deny-by-
    //     default breaks the tie: masked until the operator rules otherwise.
    //
    //   lake -- SUPPRESSED, not masked; see the list above. "No parser reads
    //     it" was offered as a reason to mask, and it is the premise of the
    //     opposite conclusion: unread means unvalidated means unenumerable.
    //
    //   every future field, in every future section.
];

/// Paths whose **KEY ITSELF** must not be disclosed — omitted from the view
/// entirely, not masked.
///
/// The failure that motivated it: [`MASK`] was documented as universally benign
/// ("says THAT the setting is configured, never what it is"), and for a VALUE it
/// is. For a KEY it is not. `sudo maknae enroll --insecure-plaintext-secret`
/// writes `vault.insecure_plaintext_secret_path` into `maknae.yaml`; masking its
/// value while showing its key discloses that **this host holds an AppRole
/// SecretID in plaintext on disk** — exactly the "secret location, or a fact
/// that materially helps an attacker choose a target" that [`DISCLOSABLE`]'s own
/// bar forbids. Values had a classifier; key names had none.
///
/// Suppression beats disclosure: a path here is omitted even if a later edit
/// also lists it on [`DISCLOSABLE`].
const SUPPRESSED: &[&str] = &[
    // A SearXNG URL's path can be a deployment secret, and the backend is an enum the disclosure
    // inventory cannot walk.
    "web.search",
    // Its PRESENCE is the finding. Absent on a correctly-enrolled host, so its
    // absence from the view is not itself a signal.
    "vault.insecure_plaintext_secret_path",
    // The deployer's AU-3(1) extension object, and everything under it.
    //
    // Masking was the recorded decision and it applied the VALUE rule to a KEY
    // problem -- the same confusion `MASK`'s own corrected doc warns about. The
    // paths under `au3_1` are deployer-authored strings with NO schema
    // (`audit_cfg::to_json` accepts an arbitrary map), so a code-declared path
    // allowlist is structurally incapable of classifying them: "unclassified
    // therefore withheld" silently degrades to "unclassified therefore the key
    // name ships". `lake` is the other subtree in that condition -- see above;
    // an earlier version of this comment said "for exactly this subtree" and
    // that wording is what let the sibling case sit unfixed. `audit: { au3_1: { enclave:
    // "SCIF-B7" } }` put `au3_1.enclave` on the wire. Prefix-suppressed.
    "audit.au3_1",
    // The `lake` section, and everything under it.
    //
    // The SAME structural condition as `audit.au3_1`, and it was carried as a
    // mask while the comment three lines below claimed the key-name leak
    // applied to that subtree "alone". `docs/configuration.md` §5: `lake` is
    // registered but INERT -- "neither the keys nor the shape are validated,
    // and nothing is forwarded anywhere". Unvalidated, deployer-authored,
    // unenumerable: a code-declared path allowlist cannot classify it, so
    // masking put `corpus_topology.<whatever-they-named-it>` on the wire.
    // Reclassify per-key when the memory subsystem lands and the shape is
    // pinned -- the same condition set for `audit.siem`.
    "lake",
    // The classification ceiling, and everything under it (prefix match).
    //
    // Masking these was not enough, and the reason is the same one that earned
    // this list its first entry. `ceiling_from_core` returns the PUBLIC
    // baseline when `handling` is absent and only parses a ceiling when it is
    // present; neither the shipped skeleton nor `maknae enroll` writes one. So
    // `core.handling.ceiling.classification: <value set>` in the view says,
    // unambiguously: *this deployment has an explicitly configured,
    // above-baseline ceiling*. That is a presence signal, on the field this
    // module's own comments call the single fact that most helps an attacker
    // choose a target and which is frequently itself classified.
    //
    // The asymmetry is the point: for a VALUE, deny-by-default masking is
    // enough. For a field whose mere EXISTENCE is the disclosure, it is not.
    "core.handling",
];

#[derive(PartialEq, Debug)]
enum Disclosure {
    /// Show the value.
    Clear,
    /// Show the key, mask the value.
    Mask,
    /// Show neither — the key's existence is itself the disclosure.
    Omit,
}

fn full_path(section: &str, path: &str) -> String {
    if path.starts_with("[]") {
        format!("{section}{path}")
    } else {
        format!("{section}.{path}")
    }
}

fn is_declared_sequence(disclosable: &[&str], section: &str, path: &str) -> bool {
    let elements = full_path(section, &format!("{path}[]"));
    disclosable
        .iter()
        .any(|p| *p == elements || p.starts_with(&format!("{elements}.")))
}

fn join_path(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_string()
    } else {
        format!("{base}.{key}")
    }
}

/// ONE classifier, used by the file walk and by [`Document::merge_resolved`],
/// so the two cannot drift. `maknae-proto`'s `ConfigView` doc names the hazard
/// of a second redaction implementation; it applies inside this crate too.
fn classify(section: &str, path: &str, disclosable: &[&str]) -> Disclosure {
    let full = full_path(section, path);
    // PREFIX match, not exact. `core.handling` has eight leaves (the `policy`
    // name joined the seven in ADR-0022 -- exactly the case this rule covers);
    // listing them one by one means the ninth, added later, is disclosed by default --
    // which is the denylist failure this whole module rejects, reintroduced
    // inside the suppression list itself.
    if SUPPRESSED
        .iter()
        .any(|p| full == *p || full.starts_with(&format!("{p}.")))
    {
        return Disclosure::Omit;
    }
    if disclosable.contains(&full.as_str()) {
        return Disclosure::Clear;
    }
    Disclosure::Mask
}

/// `disclosable` is a PARAMETER rather than a direct read of [`DISCLOSABLE`],
/// so the rule can be exercised against every `Value` shape without widening
/// the real allowlist to make a type reachable. Both production call sites --
/// [`Document::disclosable_view`] and [`Document::merge_resolved`] -- pass
/// [`DISCLOSABLE`]. ([`SUPPRESSED`] is NOT parameterised: `classify` reads it
/// directly, so suppression cannot be relaxed by a caller.)
fn flatten(
    disclosable: &[&str],
    section: &str,
    prefix: &str,
    v: &Value,
    out: &mut BTreeMap<String, String>,
) {
    let mut found = Vec::new();
    Walk {
        disclosable,
        section,
        empty_is_leaf: false,
    }
    .walk(prefix, prefix, "", v, &mut found);
    for leaf in found {
        let (cpath, key) = leaf.paths(section);
        if classify(section, cpath, disclosable) == Disclosure::Omit {
            continue;
        }
        out.insert(
            key.to_string(),
            render(disclosable, section, cpath, leaf.value),
        );
    }
}

struct Leaf<'a> {
    cpath: String,
    dpath: String,
    /// Unambiguous where `dpath` is not: a key containing `.` cannot alias a nested one.
    id: String,
    value: &'a Value,
}

impl Leaf<'_> {
    fn is_suppressed(&self, section: &str) -> bool {
        classify(section, self.paths(section).0, DISCLOSABLE) == Disclosure::Omit
    }

    fn is_container(&self) -> bool {
        matches!(self.value, Value::Map(_) | Value::Seq(_))
    }

    /// A section whose value is itself the leaf is classified and keyed by its own name.
    fn paths<'s>(&'s self, section: &'s str) -> (&'s str, &'s str) {
        if self.dpath.is_empty() {
            (section, section)
        } else {
            (&self.cpath, &self.dpath)
        }
    }
}

fn leaves<'a>(disclosable: &[&str], section: &str, v: &'a Value) -> Vec<Leaf<'a>> {
    let mut out = Vec::new();
    Walk {
        disclosable,
        section,
        empty_is_leaf: true,
    }
    .walk("", "", "", v, &mut out);
    out
}

struct Walk<'d> {
    disclosable: &'d [&'d str],
    section: &'d str,
    empty_is_leaf: bool,
}

impl Walk<'_> {
    fn walk<'a>(&self, cpath: &str, dpath: &str, id: &str, v: &'a Value, out: &mut Vec<Leaf<'a>>) {
        match v {
            Value::Map(entries) if !(self.empty_is_leaf && entries.is_empty()) => {
                for (k, sub) in entries {
                    let kid = format!("{id}[{}]", crate::canonical_json(&Value::Str(k.clone())));
                    self.walk(&join_path(cpath, k), &join_path(dpath, k), &kid, sub, out);
                }
            }
            Value::Seq(items)
                if is_declared_sequence(self.disclosable, self.section, cpath)
                    && !(self.empty_is_leaf && items.is_empty()) =>
            {
                let elements = format!("{cpath}[]");
                for (i, item) in items.iter().enumerate() {
                    let dp = join_path(dpath, &i.to_string());
                    self.walk(&elements, &dp, &format!("{id}[{i}]"), item, out);
                }
            }
            _ => out.push(Leaf {
                cpath: cpath.to_string(),
                dpath: dpath.to_string(),
                id: id.to_string(),
                value: v,
            }),
        }
    }
}

/// Rendered for the side of a baseline change on which a setting does not exist.
pub const ABSENT: &str = "<absent>";

/// The one line every change under a suppressed path collapses into.
pub const SUPPRESSED_CHANGED: &str = "a suppressed setting changed (not disclosed)";

/// The difference between two baselines, one line per changed setting, through
/// the same classifier as `admin.config.show`: a masked value renders [`MASK`]
/// on both sides, and every suppressed change collapses into one anonymous
/// [`SUPPRESSED_CHANGED`] line that names no path.
pub fn baseline_change_lines(old: &Document, new: &Document) -> Vec<String> {
    let names: std::collections::BTreeSet<&str> =
        old.winners().chain(new.winners()).map(|(n, _)| n).collect();
    let mut lines = Vec::new();
    let mut suppressed_changed = false;
    for section in names {
        let (before, after) = (leaves_by_id(old, section), leaves_by_id(new, section));
        let ids: std::collections::BTreeSet<&String> = before.keys().chain(after.keys()).collect();
        let mut shown: Vec<(String, &str, String)> = Vec::new();
        for id in ids {
            let (b, a) = (before.get(id), after.get(id));
            if b.map(|l| crate::canonical_json(l.value))
                == a.map(|l| crate::canonical_json(l.value))
            {
                continue;
            }
            let Some(leaf) = b.or(a) else { continue };
            if leaf.is_suppressed(section) {
                suppressed_changed = true;
                continue;
            }
            let other = if b.is_some() { &after } else { &before };
            let under = descendants(other, id);
            let side = |l: Option<&Leaf<'_>>| match l {
                Some(l) => render_change_side(section, l),
                None if under.is_empty() => ABSENT.to_string(),
                None => MASK.to_string(),
            };
            // A leaf the other side replaced with a subtree is carried by that
            // subtree's own lines; naming it would localize a suppressed descendant.
            if !under.is_empty()
                && (leaf.is_container() || under.iter().all(|d| d.is_suppressed(section)))
            {
                continue;
            }
            shown.push((
                leaf.dpath.clone(),
                id.as_str(),
                format!("{} -> {}", side(b), side(a)),
            ));
        }
        for (dpath, id, change) in &shown {
            let label = if shown.iter().filter(|(d, _, _)| d == dpath).count() > 1 {
                format!("{section}{id}")
            } else if dpath.is_empty() {
                section.to_string()
            } else {
                format!("{section}.{dpath}")
            };
            lines.push(format!("{label}: {change}"));
        }
    }
    lines.sort();
    if suppressed_changed {
        lines.push(SUPPRESSED_CHANGED.to_string());
    }
    lines
}

fn descendants<'m, 'a>(side: &'m BTreeMap<String, Leaf<'a>>, id: &str) -> Vec<&'m Leaf<'a>> {
    side.range::<str, _>((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
        .take_while(|(k, _)| k.starts_with(id))
        .map(|(_, l)| l)
        .collect()
}

fn leaves_by_id<'a>(d: &'a Document, section: &str) -> BTreeMap<String, Leaf<'a>> {
    d.section(section)
        .map(|v| leaves(DISCLOSABLE, section, v))
        .unwrap_or_default()
        .into_iter()
        .map(|l| (l.id.clone(), l))
        .collect()
}

fn render_change_side(section: &str, l: &Leaf<'_>) -> String {
    match l.value {
        Value::Map(_) => MASK.to_string(),
        v => render(DISCLOSABLE, section, l.paths(section).0, v),
    }
}

fn render(disclosable: &[&str], section: &str, path: &str, v: &Value) -> String {
    // Absence is reported before disclosure is even considered: a key with no
    // value has nothing to leak, and the operator needs to see it is unset.
    if matches!(v, Value::Null) {
        return NOT_SET.to_string();
    }
    if classify(section, path, disclosable) != Disclosure::Clear {
        return MASK.to_string();
    }
    match v {
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Str(s) => s.clone(),
        // A declared field holding a SEQUENCE is not rendered element-wise:
        // the declaration was made about a scalar, and silently widening it to
        // a list would disclose values nobody classified.
        //
        // `Value::Map` never arrives here -- `flatten` recurses into maps and
        // only calls `render` from its non-map arm. So a MAP-VALUED entry on
        // [`DISCLOSABLE`] (`"vault.approle"`) matches NOTHING: it is a silent
        // no-op, not a mask, because each leaf below it is classified on its
        // own full path. Declare the leaves, never the branch.
        Value::Seq(_) | Value::Null => MASK.to_string(),
        Value::Map(_) => unreachable!("flatten recurses into maps; render sees leaves only"),
    }
}

/// Everything the daemon RESOLVED that the file may not have stated. Passed as
/// primitives so this crate keeps no dependency on `maknae-vault`.
pub struct ResolvedSettings<'a> {
    pub transport: &'a crate::TransportConfig,
    pub audit: &'a crate::AuditConfig,
    /// `None` means "resolved to nothing" and renders [`NOT_SET`]. It does NOT
    /// mean "the vault config failed to resolve" — `vault_config_from_document`
    /// defaults both mounts, and the caller has already `?`'d it before this
    /// point, so an unresolvable config never reaches here. Passing `None` for
    /// a field the daemon is actually defaulting would report `<not set>` for a
    /// mount in active use, which is the MASK/NOT_SET conflation inverted.
    pub vault_approle_mount: Option<String>,
    pub vault_pki_int_mount: Option<String>,
    pub vault_runner_approle_path: Option<String>,
    pub vault_user_auth_type: Option<String>,
    pub vault_user_auth_mount: Option<String>,
    pub vault_plane_key: Option<String>,
    /// The `egress` section as resolved (#240): both keys default, so both are
    /// always present here.
    pub egress: &'a crate::EgressConfig,
    pub proxy: &'a crate::ProxyConfig,
}

/// The complete `admin.config.show` view: the file walk, plus every resolved
/// default folded in under the same classification.
///
/// **Extracted from the daemon's boot path deliberately.** It lived inline in
/// `maknae-kernel::run`, which is T3 and mutation-excluded, so the decision of
/// *which fields to fold and what to present for an absent one* had no test and
/// no mutation coverage — and a defect there (an unset `audit.siem` reported as
/// `<value set>`) shipped through two review rounds unseen. That is a
/// disclosure decision, so it belongs in a gated crate, next to the rule it
/// composes with.
pub fn effective_view(
    doc: &Document,
    r: &ResolvedSettings<'_>,
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut v = doc.disclosable_view();
    Document::merge_resolved(
        &mut v,
        "audit",
        &[
            ("jsonl_path", Some(r.audit.jsonl_path.display().to_string())),
            // `None` when unset -- NOT a sentinel string. `siem` is withheld,
            // so a masked rendering here would claim an external offload
            // endpoint exists on every deployment that has none.
            ("siem", r.audit.siem.clone()),
        ],
    );
    Document::merge_resolved(
        &mut v,
        "vault",
        &[
            ("approle_mount", r.vault_approle_mount.clone()),
            ("pki_int_mount", r.vault_pki_int_mount.clone()),
            ("runner_approle_path", r.vault_runner_approle_path.clone()),
            ("user_auth.type", r.vault_user_auth_type.clone()),
            ("user_auth.mount", r.vault_user_auth_mount.clone()),
            ("plane_key", r.vault_plane_key.clone()),
        ],
    );
    Document::merge_resolved(
        &mut v,
        "transport",
        &[
            (
                "socket_path",
                Some(r.transport.socket_path.display().to_string()),
            ),
            (
                "agent_socket_path",
                Some(r.transport.agent_socket_path.display().to_string()),
            ),
            (
                "max_connections",
                Some(r.transport.max_connections.to_string()),
            ),
            (
                "prompt_max_bytes",
                Some(r.transport.prompt_max_bytes.to_string()),
            ),
            (
                "handshake_timeout_ms",
                Some(r.transport.handshake_timeout_ms.to_string()),
            ),
            (
                "read_timeout_ms",
                Some(r.transport.read_timeout_ms.to_string()),
            ),
            (
                "relay_max_launches",
                Some(r.transport.relay_max_launches.to_string()),
            ),
            (
                "relay_max_per_uid",
                Some(r.transport.relay_max_per_uid.to_string()),
            ),
        ],
    );
    Document::merge_resolved(
        &mut v,
        "egress",
        &[
            (
                "socket_path",
                Some(r.egress.socket_path.display().to_string()),
            ),
            ("deadline_ms", Some(r.egress.deadline_ms.to_string())),
            (
                "reach_deadline_ms",
                Some(r.egress.reach_deadline_ms.to_string()),
            ),
        ],
    );
    Document::merge_resolved(
        &mut v,
        "proxy",
        &[
            (
                "socket_path",
                Some(r.proxy.socket_path.display().to_string()),
            ),
            ("address", r.proxy.address.map(|a| a.to_string())),
            ("max_identities", Some(r.proxy.max_identities.to_string())),
            (
                "max_identities_per_subject",
                Some(r.proxy.max_identities_per_subject.to_string()),
            ),
        ],
    );
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Value;

    #[test]
    fn section_lookup_and_overrides() {
        let doc = Document::new(
            vec![
                ("core".into(), Value::Int(1), Source::Base),
                (
                    "authz".into(),
                    Value::Int(2),
                    Source::ConfigD("cfg.yaml".into()),
                ),
            ],
            vec![Override {
                section: "authz".into(),
                winner: Source::ConfigD("cfg.yaml".into()),
                shadowed: Source::Base,
            }],
            Vec::new(),
        );
        assert_eq!(doc.section("core"), Some(&Value::Int(1)));
        assert_eq!(doc.section("authz"), Some(&Value::Int(2)));
        assert_eq!(doc.section("missing"), None);
        assert_eq!(doc.overrides().len(), 1);
        assert_eq!(doc.overrides()[0].section, "authz");
    }

    fn proxy_cfg() -> crate::ProxyConfig {
        crate::ProxyConfig {
            socket_path: crate::default_proxy_socket_path(),
            address: None,
            max_identities: 32,
            max_identities_per_subject: 4,
        }
    }

    // ---- `admin.config.show` disclosure rule (#162 Phase 2) ----

    fn doc(sections: Vec<(&str, Value)>) -> Document {
        Document::new(
            sections
                .into_iter()
                .map(|(n, v)| (n.to_string(), v, Source::Base))
                .collect(),
            Vec::new(),
            Vec::new(),
        )
    }

    fn map(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// The SHAPE is disclosed in full: every section, every key, at every depth.
    /// That is what makes the term worth having -- an operator debugging a
    /// deployment needs to see which settings exist and which are set.
    #[test]
    fn every_key_at_every_depth_appears_in_the_view() {
        let d = doc(vec![
            (
                "core",
                map(vec![("deployment_id", Value::Str("site-7".into()))]),
            ),
            (
                "vault",
                map(vec![
                    ("addr", Value::Str("https://v:8200".into())),
                    ("nested", map(vec![("deep", Value::Int(1))])),
                ]),
            ),
        ]);
        let v = d.disclosable_view();
        assert!(v.contains_key("core"), "{v:?}");
        assert!(v.contains_key("vault"), "{v:?}");
        let vault = v.get("vault").expect("vault section");
        assert!(vault.contains_key("addr"), "{vault:?}");
        assert!(
            vault.contains_key("nested.deep"),
            "nesting must be walked: {vault:?}"
        );
    }

    /// A field NOT on the disclosable list shows a presence marker, never its
    /// value. `<value set>` says THAT it is configured, which is what an
    /// operator debugging an unset credential needs; the value never is.
    #[test]
    fn an_undeclared_field_is_masked_to_a_presence_marker() {
        let d = doc(vec![(
            "vault",
            map(vec![(
                "root_token",
                Value::Str("hvs.CAESIJ-real-secret".into()),
            )]),
        )]);
        let v = d.disclosable_view();
        let got = v["vault"]["root_token"].clone();
        assert_eq!(got, MASK, "an undeclared field must not disclose its value");
        assert!(
            !format!("{v:?}").contains("hvs.CAESIJ"),
            "the secret must not appear ANYWHERE in the view: {v:?}"
        );
    }

    /// DENY BY DEFAULT is the whole design, and this is the test that holds it.
    ///
    /// A brand-new config field -- one nobody has classified, because it was
    /// added five minutes ago -- is masked. The alternative, a denylist of
    /// known-sensitive names, defaults every future field to DISCLOSED and
    /// depends on whoever adds it remembering to classify it. A rule that
    /// depends on someone remembering is not a control.
    #[test]
    fn a_field_nobody_has_classified_yet_is_masked() {
        let d = doc(vec![(
            "some_future_section",
            map(vec![
                ("a_field_invented_today", Value::Str("sensitive?".into())),
                ("innocuous_looking_count", Value::Int(42)),
            ]),
        )]);
        let v = d.disclosable_view();
        assert_eq!(v["some_future_section"]["a_field_invented_today"], MASK);
        assert_eq!(
            v["some_future_section"]["innocuous_looking_count"], MASK,
            "even an int in an unknown section is masked -- the classifier is the \
                 PATH, not the type, and 'it looks harmless' is not a control"
        );
    }

    /// A field ON the list shows its real value. Without this the masking
    /// would be indistinguishable from masking everything, and the term would
    /// disclose nothing useful.
    #[test]
    fn a_declared_field_discloses_its_value() {
        let d = doc(vec![(
            "core",
            map(vec![("deployment_id", Value::Str("site-7".into()))]),
        )]);
        assert_eq!(d.disclosable_view()["core"]["deployment_id"], "site-7");
    }

    /// An ABSENT field is distinguishable from a masked one. "not set" and
    /// "set to something I will not show you" are different answers to the
    /// operator's actual question, and collapsing them makes the term useless
    /// for the case it exists to serve.
    #[test]
    fn absent_is_distinguishable_from_masked() {
        let d = doc(vec![("vault", map(vec![("addr", Value::Null)]))]);
        let v = d.disclosable_view();
        assert_eq!(v["vault"]["addr"], NOT_SET);
    }
    /// Every `Value` shape, against a test allowlist. The real [`DISCLOSABLE`]
    /// holds one string field, so these arms are otherwise unreachable -- and
    /// widening the real list to make them reachable would disclose fields
    /// nobody argued for, which is the opposite of the point.
    #[test]
    fn a_declared_field_renders_every_scalar_type_and_masks_every_collection() {
        let allow: &[&str] = &["s.b", "s.i", "s.f", "s.t", "s.seq", "s.null"];
        let mut out = BTreeMap::new();
        flatten(
            allow,
            "s",
            "",
            &map(vec![
                ("b", Value::Bool(true)),
                ("i", Value::Int(-7)),
                ("f", Value::Float(1.5)),
                ("t", Value::Str("plain".into())),
                ("seq", Value::Seq(vec![Value::Str("hidden".into())])),
                ("null", Value::Null),
            ]),
            &mut out,
        );
        assert_eq!(out["b"], "true");
        assert_eq!(out["i"], "-7");
        assert_eq!(out["f"], "1.5");
        assert_eq!(out["t"], "plain");
        // DECLARED but a collection: still masked. The declaration was made
        // about a scalar, and widening it silently would disclose elements
        // nobody classified -- `hidden` must not appear.
        assert_eq!(out["seq"], MASK);
        assert!(!format!("{out:?}").contains("hidden"), "{out:?}");
        assert_eq!(out["null"], NOT_SET);
    }

    /// `merge_resolved` applies the SAME classification as the file path. A
    /// resolved default is not privileged for having come from code -- an
    /// unclassified one masks exactly as an unclassified file value does.
    #[test]
    fn resolved_defaults_are_classified_like_everything_else() {
        let mut view: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        Document::merge_resolved(
            &mut view,
            "transport",
            &[
                ("socket_path", Some("/run/maknae/maknaed.sock".to_string())),
                ("a_future_transport_field", Some("unclassified".to_string())),
            ],
        );
        assert_eq!(view["transport"]["socket_path"], "/run/maknae/maknaed.sock");
        assert_eq!(
            view["transport"]["a_future_transport_field"], MASK,
            "coming from code rather than the file earns no disclosure"
        );
    }

    /// A key whose EXISTENCE is the disclosure is omitted, not masked.
    ///
    /// `vault.insecure_plaintext_secret_path` appears only on a host enrolled
    /// with `--insecure-plaintext-secret`. Masking its value while showing its
    /// key would still tell a reader this host keeps an AppRole SecretID in
    /// plaintext on disk -- a secret LOCATION, which the allowlist's own bar
    /// forbids disclosing.
    #[test]
    fn a_suppressed_key_is_omitted_entirely_not_masked() {
        let d = doc(vec![(
            "vault",
            map(vec![
                ("addr", Value::Str("https://v:8200".into())),
                (
                    "insecure_plaintext_secret_path",
                    Value::Str("/etc/maknaed/secret-id".into()),
                ),
            ]),
        )]);
        let v = d.disclosable_view();
        assert!(
            !v["vault"].contains_key("insecure_plaintext_secret_path"),
            "the KEY must not appear at all, masked or otherwise: {v:?}"
        );
        assert!(
            !format!("{v:?}").contains("secret-id"),
            "and certainly not its value: {v:?}"
        );
        // The rest of the section is unaffected -- suppression is per-path.
        assert!(v["vault"].contains_key("addr"), "{v:?}");
    }

    /// Suppression beats disclosure, so a later edit that lists a suppressed
    /// path on the allowlist cannot re-open it by accident.
    #[test]
    fn suppression_wins_over_an_allowlist_entry_for_the_same_path() {
        let allow: &[&str] = &["vault.insecure_plaintext_secret_path"];
        let mut out = BTreeMap::new();
        flatten(
            allow,
            "vault",
            "",
            &map(vec![(
                "insecure_plaintext_secret_path",
                Value::Str("/etc/maknaed/secret-id".into()),
            )]),
            &mut out,
        );
        assert!(
            out.is_empty(),
            "allowlisting must not defeat suppression: {out:?}"
        );
    }

    /// `audit.siem` and the classification ceiling are withheld. Pinned so that
    /// re-adding either is a red test and a conversation, not a quiet edit.
    #[test]
    fn deliberately_withheld_fields_stay_withheld() {
        let d = doc(vec![
            (
                "audit",
                map(vec![(
                    "siem",
                    Value::Str("https://splunk:8088/collector?token=SECRET".into()),
                )]),
            ),
            (
                "core",
                map(vec![(
                    "handling",
                    map(vec![(
                        "ceiling",
                        map(vec![("classification", Value::Str("SECRET".into()))]),
                    )]),
                )]),
            ),
        ]);
        let v = d.disclosable_view();
        assert_eq!(
            v["audit"]["siem"], MASK,
            "an endpoint may carry a credential"
        );
        assert!(!format!("{v:?}").contains("token=SECRET"), "{v:?}");
        // A withheld PRESENCE SIGNAL is omitted outright, which is strictly
        // stronger than masking. `handling` is absent unless a deployment
        // configured an above-baseline ceiling, so the key appearing at all --
        // even masked -- is the finding.
        assert!(
            !v.contains_key("core"),
            "an all-suppressed section must not appear AT ALL -- an empty `core: {{}}` \
             is itself the signal that a ceiling is configured: {v:?}"
        );
        assert!(!format!("{v:?}").contains("SECRET"), "{v:?}");
    }

    /// THE REGRESSION TEST. An unset `audit.siem` must read `<not set>`, never
    /// `<value set>`.
    ///
    /// The shipped skeleton sets no `siem`. The first fold took a bare `String`,
    /// so the caller invented a sentinel and the `Mask` arm discarded it and
    /// inserted `MASK` -- telling every operator, on every deployment, that an
    /// external audit-offload endpoint was configured when none was. On the one
    /// field the same review flagged as credential-bearing. It survived two
    /// review rounds because the fold lived in a T3, mutation-excluded file
    /// with no test; it lives here now for exactly that reason.
    #[test]
    fn an_unset_resolved_field_reads_not_set_not_masked() {
        let doc = Document::new(
            vec![(
                "audit".to_string(),
                map(vec![(
                    "jsonl_path",
                    Value::Str("/var/log/maknae/audit.jsonl".into()),
                )]),
                Source::Base,
            )],
            Vec::new(),
            Vec::new(),
        );
        let transport = crate::TransportConfig::default();
        let audit = crate::AuditConfig {
            readers: Vec::new(),
            jsonl_path: "/var/log/maknae/audit.jsonl".into(),
            siem: None, // the shipped skeleton
            au3_1: serde_json::json!({}),
        };
        let v = effective_view(
            &doc,
            &ResolvedSettings {
                transport: &transport,
                audit: &audit,
                vault_approle_mount: None,
                vault_pki_int_mount: None,
                vault_runner_approle_path: None,
                vault_user_auth_type: None,
                vault_user_auth_mount: None,
                vault_plane_key: None,
                egress: &crate::EgressConfig::default(),
                proxy: &proxy_cfg(),
            },
        );
        assert_eq!(
            v["audit"]["siem"], NOT_SET,
            "an unset offload endpoint must not read as configured (and NOT_SET \
             is a distinct constant from MASK, so this pins the distinction)"
        );
        // A SET one is still withheld -- absence handling must not become a
        // disclosure route for the value.
        let audit_set = crate::AuditConfig {
            siem: Some("https://splunk:8088?token=SECRET".into()),
            ..audit
        };
        let v2 = effective_view(
            &doc,
            &ResolvedSettings {
                transport: &transport,
                audit: &audit_set,
                vault_approle_mount: None,
                vault_pki_int_mount: None,
                vault_runner_approle_path: None,
                vault_user_auth_type: None,
                vault_user_auth_mount: None,
                vault_plane_key: None,
                egress: &crate::EgressConfig::default(),
                proxy: &proxy_cfg(),
            },
        );
        assert_eq!(v2["audit"]["siem"], MASK);
        assert!(!format!("{v2:?}").contains("token=SECRET"), "{v2:?}");
    }

    /// Resolved defaults the FILE never stated still appear -- the reason the
    /// fold exists. All three sections, not just the one a review named.
    #[test]
    fn every_section_with_resolved_defaults_is_folded() {
        let doc = Document::new(Vec::new(), Vec::new(), Vec::new()); // an empty file
        let transport = crate::TransportConfig::default();
        let audit = crate::AuditConfig {
            readers: Vec::new(),
            jsonl_path: "/var/log/maknae/audit.jsonl".into(),
            siem: None,
            au3_1: serde_json::json!({}),
        };
        let v = effective_view(
            &doc,
            &ResolvedSettings {
                transport: &transport,
                audit: &audit,
                vault_approle_mount: Some("maknae-approle".into()),
                vault_pki_int_mount: Some("maknae-pki-int".into()),
                vault_runner_approle_path: Some("maknae-runner-approle".into()),
                vault_user_auth_type: Some("userpass".into()),
                vault_user_auth_mount: Some("maknae-userpass".into()),
                vault_plane_key: Some("ml-dsa-87".into()),
                egress: &crate::EgressConfig::default(),
                proxy: &proxy_cfg(),
            },
        );
        assert_eq!(v["transport"]["prompt_max_bytes"], "1048576");
        assert_eq!(v["audit"]["jsonl_path"], "/var/log/maknae/audit.jsonl");
        assert_eq!(v["vault"]["approle_mount"], "maknae-approle");
        assert_eq!(v["vault"]["pki_int_mount"], "maknae-pki-int");
        assert_eq!(v["vault"]["runner_approle_path"], "maknae-runner-approle");
        assert_eq!(v["vault"]["plane_key"], "ml-dsa-87");
        assert_eq!(v["vault"]["user_auth.type"], "userpass");
        assert_eq!(v["vault"]["user_auth.mount"], "maknae-userpass");
        // #240: the egress fold is asserted, not just passed — deleting the
        // merge passed every other test and the disclosure gate.
        assert_eq!(v["egress"]["socket_path"], "/run/maknae-egress/egress.sock");
        assert_eq!(v["egress"]["deadline_ms"], "280000");
        assert_eq!(
            v["proxy"]["socket_path"],
            crate::default_proxy_socket_path().display().to_string()
        );
        assert_eq!(v["proxy"]["max_identities"], "32");
        assert_eq!(v["proxy"]["max_identities_per_subject"], "4");
    }

    #[test]
    fn reach_deadline_is_range_checked_and_disclosed() {
        let reach = |n: i64| {
            crate::egress_from_section(Some(&Value::Map(vec![(
                "reach_deadline_ms".into(),
                Value::Int(n),
            )])))
        };
        assert_eq!(crate::EgressConfig::default().reach_deadline_ms, 20_000);
        assert_eq!(crate::REACH_DEADLINE_MS_MAX, 300_000);
        for ok in [1_000, 300_000] {
            assert_eq!(reach(ok).unwrap().reach_deadline_ms as i64, ok);
        }
        for bad in [999, 300_001, 0, -1] {
            let e = reach(bad).unwrap_err().to_string();
            assert!(e.contains("egress.reach_deadline_ms"), "{bad}: {e}");
        }
        let e = crate::egress_from_section(Some(&Value::Map(vec![(
            "reach_deadline_ms".into(),
            Value::Str("20s".into()),
        )])))
        .unwrap_err()
        .to_string();
        assert!(e.contains("egress.reach_deadline_ms"), "{e}");

        let audit = crate::AuditConfig {
            readers: Vec::new(),
            jsonl_path: "/var/log/maknae/audit.jsonl".into(),
            siem: None,
            au3_1: serde_json::json!({}),
        };
        let egress = reach(45_000).unwrap();
        let v = effective_view(
            &Document::new(Vec::new(), Vec::new(), Vec::new()),
            &ResolvedSettings {
                transport: &crate::TransportConfig::default(),
                audit: &audit,
                vault_approle_mount: None,
                vault_pki_int_mount: None,
                vault_runner_approle_path: None,
                vault_user_auth_type: None,
                vault_user_auth_mount: None,
                vault_plane_key: None,
                egress: &egress,
                proxy: &proxy_cfg(),
            },
        );
        assert_eq!(v["egress"]["reach_deadline_ms"], "45000");
    }

    #[test]
    fn the_agent_socket_path_is_disclosed() {
        let doc = Document::new(Vec::new(), Vec::new(), Vec::new());
        let transport = crate::TransportConfig::default();
        let audit = crate::AuditConfig {
            readers: Vec::new(),
            jsonl_path: "/var/log/maknae/audit.jsonl".into(),
            siem: None,
            au3_1: serde_json::json!({}),
        };
        let v = effective_view(
            &doc,
            &ResolvedSettings {
                transport: &transport,
                audit: &audit,
                vault_approle_mount: None,
                vault_pki_int_mount: None,
                vault_runner_approle_path: None,
                vault_user_auth_type: None,
                vault_user_auth_mount: None,
                vault_plane_key: None,
                egress: &crate::EgressConfig::default(),
                proxy: &proxy_cfg(),
            },
        );
        assert_eq!(
            v["transport"]["agent_socket_path"],
            transport.agent_socket_path.display().to_string()
        );
    }

    #[test]
    fn the_user_auth_block_is_shown_in_the_clear() {
        let d = doc(vec![(
            "vault",
            map(vec![(
                "user_auth",
                map(vec![
                    ("type", Value::Str("userpass".into())),
                    ("mount", Value::Str("corp-userpass".into())),
                ]),
            )]),
        )]);
        let v = d.disclosable_view();
        assert_eq!(v["vault"]["user_auth.type"], "userpass");
        assert_eq!(v["vault"]["user_auth.mount"], "corp-userpass");
    }

    /// A suppressed path stays suppressed on the RESOLVED lane too. Without
    /// this, `merge_resolved`'s `Omit` arm is the one insertion site of three
    /// that suppression reaches only in theory.
    #[test]
    fn merge_resolved_omits_a_suppressed_path() {
        let mut v: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        Document::merge_resolved(
            &mut v,
            "vault",
            &[
                ("addr", Some("https://v:8200".into())),
                (
                    "insecure_plaintext_secret_path",
                    Some("/etc/maknaed/secret-id".into()),
                ),
            ],
        );
        assert!(v["vault"].contains_key("addr"));
        assert!(
            !v["vault"].contains_key("insecure_plaintext_secret_path"),
            "suppression must hold on the resolved lane too: {v:?}"
        );
    }

    /// Folding a SUPPRESSED path with `None` must still omit it. The absence
    /// path is a second insertion site inside `merge_resolved`, and an earlier
    /// ordering checked absence first -- which would have emitted the
    /// suppressed KEY as `<not set>` on every host that does NOT have the
    /// plaintext secret, and omitted it on every host that does. Round 2's leak
    /// with the polarity inverted: the posture disclosed by absence.
    #[test]
    fn merge_resolved_omits_a_suppressed_path_even_when_it_resolves_to_nothing() {
        let mut v: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        Document::merge_resolved(
            &mut v,
            "vault",
            &[
                ("addr", Some("https://v:8200".into())),
                ("insecure_plaintext_secret_path", None),
            ],
        );
        assert!(
            !v["vault"].contains_key("insecure_plaintext_secret_path"),
            "a suppressed path must be omitted whether it resolves to a value or \
             to nothing -- otherwise its ABSENCE becomes the disclosure: {v:?}"
        );
        assert!(v["vault"].contains_key("addr"), "{v:?}");
    }

    /// A fold whose every field is suppressed leaves NO section behind. The
    /// guard for this shipped untested: all three production folds and every
    /// other test fold contain a non-suppressed field, so `local` was never
    /// empty and mutating the guard to `if true` turned nothing red.
    #[test]
    fn merge_resolved_leaves_no_empty_section_when_every_field_is_suppressed() {
        let mut v: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        Document::merge_resolved(
            &mut v,
            "vault",
            &[(
                "insecure_plaintext_secret_path",
                Some("/etc/maknaed/secret-id".into()),
            )],
        );
        assert!(
            !v.contains_key("vault"),
            "an all-suppressed fold must leave nothing -- an empty section is \
             itself the presence bit: {v:?}"
        );
    }

    /// `audit.au3_1`'s deployer-authored sub-key NAMES are omitted, not masked.
    /// The paths under it have no schema, so a path allowlist cannot enumerate
    /// them; masking would put `au3_1.enclave` on the wire.
    #[test]
    fn au3_1_sub_keys_are_omitted_not_masked() {
        let d = doc(vec![(
            "audit",
            map(vec![
                (
                    "jsonl_path",
                    Value::Str("/var/log/maknae/audit.jsonl".into()),
                ),
                (
                    "au3_1",
                    map(vec![("enclave", Value::Str("SCIF-B7".into()))]),
                ),
            ]),
        )]);
        let v = d.disclosable_view();
        assert!(
            !v["audit"].keys().any(|k| k.starts_with("au3_1")),
            "no au3_1 path may appear, masked or otherwise: {v:?}"
        );
        assert!(
            !format!("{v:?}").contains("enclave"),
            "not even the key name: {v:?}"
        );
        assert!(!format!("{v:?}").contains("SCIF-B7"), "{v:?}");
        assert!(
            v["audit"].contains_key("jsonl_path"),
            "siblings unaffected: {v:?}"
        );
    }

    /// The prefix rule must not OVER-match a sibling. `core.handling_notes`
    /// shares a prefix with `core.handling` as a string but is a different
    /// field, and suppressing it would be silent over-withholding.
    #[test]
    fn the_prefix_rule_does_not_swallow_a_sibling_key() {
        let d = doc(vec![(
            "core",
            map(vec![("handling_notes", Value::Str("free text".into()))]),
        )]);
        let v = d.disclosable_view();
        assert_eq!(
            v["core"]["handling_notes"], MASK,
            "a sibling of a suppressed prefix is masked, not omitted: {v:?}"
        );
    }

    /// Suppression is a PREFIX rule, so a leaf added under `core.handling`
    /// later is suppressed without anyone remembering to list it.
    #[test]
    fn suppression_covers_every_leaf_under_a_suppressed_prefix() {
        let d = doc(vec![(
            "core",
            map(vec![(
                "handling",
                map(vec![
                    ("accreditation_ref", Value::Str("ATO-123".into())),
                    (
                        "ceiling",
                        map(vec![
                            ("classification", Value::Str("SECRET".into())),
                            ("a_leaf_invented_later", Value::Str("x".into())),
                        ]),
                    ),
                ]),
            )]),
        )]);
        let v = d.disclosable_view();
        assert!(
            !v.contains_key("core"),
            "the whole handling subtree must be omitted, including leaves nobody listed: {v:?}"
        );
        assert!(!format!("{v:?}").contains("ATO-123"), "{v:?}");
    }

    /// A MAP-valued entry on the allowlist matches nothing -- it is a silent
    /// no-op, and the leaves below it are classified on their own full paths.
    /// Pinned because the natural reading of "declared fields are disclosed"
    /// is that declaring a branch discloses the branch, and it does not.
    #[test]
    fn a_map_valued_allowlist_entry_discloses_nothing() {
        let allow: &[&str] = &["s.approle"]; // the BRANCH, not its leaves
        let mut out = BTreeMap::new();
        flatten(
            allow,
            "s",
            "",
            &map(vec![(
                "approle",
                map(vec![("role_id", Value::Str("leak-me".into()))]),
            )]),
            &mut out,
        );
        assert_eq!(
            out["approle.role_id"], MASK,
            "declaring the branch must not disclose the leaf"
        );
        assert!(!format!("{out:?}").contains("leak-me"), "{out:?}");
    }

    /// A section whose entire body is a scalar is keyed by the section name,
    /// not dropped. Without this arm such a section would vanish from the
    /// view -- an operator would see no evidence the setting exists.
    #[test]
    fn a_scalar_section_is_keyed_by_its_section_name() {
        let d = doc(vec![("lonely", Value::Str("value".into()))]);
        let v = d.disclosable_view();
        assert_eq!(v["lonely"]["lonely"], MASK, "present, and masked: {v:?}");
    }

    /// The allowlist is matched on the FULL `section.path`, so the same leaf
    /// name in a different section is not disclosed by accident.
    #[test]
    fn the_allowlist_matches_the_full_path_not_the_leaf_name() {
        let allow: &[&str] = &["core.deployment_id"];
        let mut out = BTreeMap::new();
        flatten(
            allow,
            "vault",
            "",
            &map(vec![("deployment_id", Value::Str("leak".into()))]),
            &mut out,
        );
        assert_eq!(
            out["deployment_id"], MASK,
            "leaf-name collision must not disclose"
        );
    }
    #[test]
    fn source_of_names_the_contributing_source() {
        let d = doc(vec![(
            "provider",
            map(vec![("name", Value::Str("p".into()))]),
        )]);
        assert_eq!(d.source_of("provider"), Some(&Source::Base));
        assert_eq!(d.source_of("absent"), None);
    }
    /// #210's derived cross-check, and its SCOPE is stated because a partial
    /// check that reads as complete is worse than none.
    ///
    /// `DISCLOSABLE`/`SUPPRESSED` are an inventory of dotted config paths kept
    /// by hand for the disclosure gate, INDEPENDENTLY of the section parsers.
    /// So every path they name must be a key its parser actually accepts —
    /// otherwise disclosure promises to show or mask a key that can never be
    /// set. Computed from a different source than the code under test, per the
    /// standing no-baked-counts rule: no number appears here.
    ///
    /// ONE DIRECTION ONLY, and this is measured, not stylistic: the converse is
    /// false, carried entirely by `audit.siem`: it is read by the parser
    /// (`audit_cfg.rs`) and named by neither list, so deriving the allow-lists
    /// FROM this inventory would refuse a shipped, valid config.
    ///
    /// COVERS the seven sections whose lists live in this crate. `core`'s TOP
    /// level (list in `maknae-kernel`'s `boot.rs`, where core is consumed) and
    /// `vault` (in `maknae-vault`) are out of reach from here. `core.handling`
    /// and `core.handling.ceiling` ARE in this crate (`ceiling.rs`) and are
    /// nonetheless unchecked for a different reason: the inventory carries only
    /// the bare prefix `core.handling`, never a key beneath it, so there is
    /// nothing here to match them against.
    #[test]
    fn every_disclosed_path_is_a_key_its_parser_accepts() {
        let in_crate: &[(&str, &[&str])] = &[
            (crate::AUDIT_SECTION, &crate::audit_cfg::AUDIT_KEYS),
            (crate::TRANSPORT_SECTION, &crate::transport::TRANSPORT_KEYS),
            (crate::PRINCIPAL_SECTION, &crate::principal::PRINCIPAL_KEYS),
            (crate::EGRESS_SECTION, &crate::egress_cfg::EGRESS_KEYS),
            (crate::PROXY_SECTION, &crate::proxy_cfg::PROXY_KEYS),
            (crate::PROVIDERS_SECTION, &crate::providers::PROVIDER_KEYS),
            (crate::FORGES_SECTION, &crate::forges::FORGE_KEYS),
            (
                crate::DEPLOYMENT_SECTION,
                &crate::deployment::DEPLOYMENT_KEYS,
            ),
            (crate::BOARD_SECTION, &crate::board::BOARD_KEYS),
            (crate::WEB_SECTION, &crate::web::WEB_KEYS),
        ];
        let mut matched: Vec<&str> = Vec::new();
        for path in DISCLOSABLE.iter().chain(SUPPRESSED.iter()) {
            let Some((sect, rest)) = path.split_once('.') else {
                continue;
            };
            let sect = sect.strip_suffix("[]").unwrap_or(sect);
            let Some((_, allowed)) = in_crate.iter().find(|(s, _)| *s == sect) else {
                continue; // core / vault — out of this crate's reach
            };
            // Only the FIRST segment is a section key; `a.b.c` nests below it.
            let key = rest.split('.').next().expect("non-empty");
            let key = key.strip_suffix("[]").unwrap_or(key);
            assert!(
                allowed.contains(&key),
                "disclosure names '{path}', but '{sect}' has no key '{key}' — \
                 the inventory promises a path the parser would refuse"
            );
            matched.push(sect);
        }
        // A floor of one would let a whole section's entries vanish from the
        // inventory unnoticed. Derived from `in_crate`, not from a count: EVERY
        // section listed here must have been exercised by at least one path.
        for (sect, _) in in_crate {
            assert!(
                matched.contains(sect),
                "no inventory path exercised '{sect}' — its entries disappeared, \
                 and this cross-check stopped covering it silently"
            );
        }
    }
    /// #210 round-1 review: the direction that actually breaks a shipped config
    /// — an allow-list that DRIFTS from the key set its parser reads. Add a
    /// field to `TransportConfig` and forget `TRANSPORT_KEYS` and the parser
    /// reads a key the vocabulary refuses, so a valid `maknae.yaml` stops
    /// booting; no other test, gate or mutant catches that.
    ///
    /// Derived by a DIFFERENT MECHANISM than the code under test, per the
    /// standing no-baked-numbers rule: the expected set is parsed out of each
    /// config struct's source at run time and compared for EQUALITY — not a
    /// floor, not a count. `ci/gates/config-disclosure-drift.sh` already
    /// inventories the same `file|struct|section|count|kind` rows for its own
    /// purpose, which is why these structs are the right authority. Covered
    /// here: the seven whose allow-lists live beside them in this crate. `Ceiling`
    /// is deliberately outside — its seven fields span TWO YAML levels
    /// (`accreditation_ref` is a sibling of `ceiling`, not a field under it), so
    /// plain equality cannot hold. `VaultConfig` is in another crate.
    #[test]
    fn every_allow_list_equals_its_config_structs_fields() {
        fn fields(src: &str, name: &str) -> Vec<String> {
            let at = src
                .find(&format!("pub struct {name} {{"))
                .unwrap_or_else(|| panic!("no `pub struct {name}` in source"));
            let body = &src[at..][..src[at..].find("\n}").expect("struct closes")];
            // LOUD, not lossy. An earlier version filtered on `pub ` and dropped
            // anything it could not parse, which made a `pub(crate)` field the
            // parser reads invisible — a FALSE GREEN on the one guard that
            // protects a shipped config. Review demonstrated it by adding
            // `pub(crate) probe_key` and a parser read: the test stayed green.
            // Now `pub`, `pub(crate)` and private are accepted and an unparsed
            // field-shaped line PANICS rather than vanishing. Precisely: any
            // other visibility form (`pub(super)`, `pub(in path)`) also panics —
            // safe direction, but it is a panic, not acceptance, so do not read
            // this as "any visibility". One silent-drop route remains by choice:
            // an attribute on the SAME line as the field (`#[serde(skip)] pub x:
            // u32,`) is dropped by the `#[` test. `cargo fmt` splits that onto
            // two lines and `cargo fmt --all --check` is a gate, so fmt is what
            // closes it — stated because a guard leaning on another gate should
            // say so.
            body.lines()
                .skip(1) // the `pub struct X {` header
                .filter_map(|l| {
                    let l = l.trim();
                    if l.is_empty() || l.starts_with("//") || l.starts_with("#[") {
                        return None;
                    }
                    let rest = l
                        .strip_prefix("pub(crate) ")
                        .or_else(|| l.strip_prefix("pub "))
                        .unwrap_or(l);
                    let (ident, _) = rest.split_once(':').unwrap_or_else(|| {
                        panic!(
                            "{name}: cannot parse field-shaped line `{l}` — if this is \
                                not a field, teach the extractor; do not let it drop silently"
                        )
                    });
                    assert!(
                        ident
                            .chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                        "{name}: unexpected field identifier `{ident}`"
                    );
                    Some(ident.to_string())
                })
                .collect()
        }
        let cases: &[(&str, &str, &[&str])] = &[
            (
                include_str!("transport.rs"),
                "TransportConfig",
                &crate::transport::TRANSPORT_KEYS,
            ),
            (
                include_str!("audit_cfg.rs"),
                "AuditConfig",
                &crate::audit_cfg::AUDIT_KEYS,
            ),
            (
                include_str!("principal.rs"),
                "Principal",
                &crate::principal::PRINCIPAL_KEYS,
            ),
            (
                include_str!("egress_cfg.rs"),
                "EgressConfig",
                &crate::egress_cfg::EGRESS_KEYS,
            ),
            (
                include_str!("proxy_cfg.rs"),
                "ProxyConfig",
                &crate::proxy_cfg::PROXY_KEYS,
            ),
            (
                include_str!("providers.rs"),
                "AuthorizedProvider",
                &crate::providers::PROVIDER_KEYS,
            ),
            (
                include_str!("forges.rs"),
                "AuthorizedForge",
                &crate::forges::FORGE_KEYS,
            ),
            (
                include_str!("deployment.rs"),
                "Deployment",
                &crate::deployment::DEPLOYMENT_KEYS,
            ),
        ];
        for (src, name, keys) in cases {
            let mut from_struct = fields(src, name);
            let mut from_list: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
            from_struct.sort();
            from_list.sort();
            assert_eq!(
                from_struct, from_list,
                "{name}'s fields and its allow-list disagree — one of them was edited alone"
            );
        }
    }

    #[test]
    fn the_user_key_location_is_shown_in_the_clear() {
        let d = doc(vec![(
            "vault",
            map(vec![
                ("kv_mount", Value::Str("maknae-kv".into())),
                ("user_prefix", Value::Str("maknae/users".into())),
            ]),
        )]);
        let v = d.disclosable_view();
        assert_eq!(v["vault"]["kv_mount"], "maknae-kv");
        assert_eq!(v["vault"]["user_prefix"], "maknae/users");
    }

    #[test]
    fn the_providers_section_discloses_each_entry_and_each_model() {
        let entry = |name: &str, models: &[&str]| {
            map(vec![
                ("name", Value::Str(name.into())),
                ("endpoint", Value::Str(format!("https://{name}.example/v1"))),
                (
                    "models",
                    Value::Seq(models.iter().map(|m| Value::Str((*m).into())).collect()),
                ),
                ("reasoning_effort", Value::Str("none".into())),
            ])
        };
        let d = doc(vec![(
            "providers",
            Value::Seq(vec![
                entry("openai", &["gpt-5.6-luna", "gpt-5.6"]),
                entry("local", &["llama"]),
            ]),
        )]);
        let v = d.disclosable_view();
        let p = &v["providers"];
        assert_eq!(p["0.name"], "openai");
        assert_eq!(p["0.endpoint"], "https://openai.example/v1");
        assert_eq!(p["0.models.0"], "gpt-5.6-luna");
        assert_eq!(p["0.models.1"], "gpt-5.6");
        assert_eq!(p["0.reasoning_effort"], "none");
        assert_eq!(p["1.name"], "local");
        assert_eq!(p["1.models.0"], "llama");
        assert!(!p.contains_key("0.models"), "{p:?}");
    }

    #[test]
    fn the_forges_section_discloses_each_entry() {
        let entry = |name: &str, host: &str, provider: &str| {
            map(vec![
                ("name", Value::Str(name.into())),
                ("kind", Value::Str("git".into())),
                ("host", Value::Str(host.into())),
                ("provider", Value::Str(provider.into())),
            ])
        };
        let d = doc(vec![(
            "forges",
            Value::Seq(vec![
                entry("github", "github.com", "github"),
                entry("lab", "gitlab.lab.local:8443", "gitlab"),
            ]),
        )]);
        let v = d.disclosable_view();
        let f = &v["forges"];
        assert_eq!(f["0.name"], "github");
        assert_eq!(f["0.kind"], "git");
        assert_eq!(f["0.host"], "github.com");
        assert_eq!(f["0.provider"], "github");
        assert_eq!(f["1.name"], "lab");
        assert_eq!(f["1.host"], "gitlab.lab.local:8443");
        assert_eq!(f["1.provider"], "gitlab");
    }

    #[test]
    fn only_a_sequence_whose_elements_are_declared_is_walked() {
        let allow: &[&str] = &["s[].name", "s[].tags[]"];
        let mut out = BTreeMap::new();
        flatten(
            allow,
            "s",
            "",
            &Value::Seq(vec![map(vec![
                ("name", Value::Str("shown".into())),
                ("tags", Value::Seq(vec![Value::Str("t0".into())])),
                ("other", Value::Seq(vec![Value::Str("hidden".into())])),
                ("note", Value::Str("withheld".into())),
            ])]),
            &mut out,
        );
        assert_eq!(out["0.name"], "shown");
        assert_eq!(out["0.tags.0"], "t0");
        assert_eq!(out["0.other"], MASK);
        assert_eq!(out["0.note"], MASK);
        assert!(!format!("{out:?}").contains("hidden"), "{out:?}");
        assert!(!format!("{out:?}").contains("withheld"), "{out:?}");
        let mut scalar_declared = BTreeMap::new();
        flatten(
            &["t.name"],
            "t",
            "",
            &Value::Seq(vec![map(vec![("name", Value::Str("hidden".into()))])]),
            &mut scalar_declared,
        );
        assert_eq!(scalar_declared["t"], MASK);
        assert!(!format!("{scalar_declared:?}").contains("hidden"));
    }

    fn bdoc(sections: &[(&str, &str)]) -> Document {
        let s: crate::BaselineSections = sections
            .iter()
            .map(|(n, j)| (n.to_string(), j.to_string()))
            .collect();
        Document::from_baseline(&s).unwrap()
    }

    #[test]
    fn baseline_change_lines_render_through_the_config_show_classifier() {
        let old = bdoc(&[
            (
                "vault",
                r#"{"addr":"https://a:8200","approle_mount":"approle"}"#,
            ),
            (
                "core",
                r#"{"deployment_id":"d","handling":{"ceiling":{"classification":"UNCLASSIFIED"}}}"#,
            ),
        ]);
        let new = bdoc(&[
            (
                "vault",
                r#"{"addr":"https://b:8200","approle_mount":"approle","insecure_plaintext_secret_path":"/x","token_ttl":"1h"}"#,
            ),
            (
                "core",
                r#"{"deployment_id":"d","handling":{"ceiling":{"classification":"SECRET"}}}"#,
            ),
            ("principal", r#"{"name":"op","uid":1000}"#),
        ]);
        let lines = baseline_change_lines(&old, &new);
        assert!(
            lines.contains(&"vault.addr: https://a:8200 -> https://b:8200".to_string()),
            "{lines:?}"
        );
        assert!(
            lines.contains(&format!("vault.token_ttl: {ABSENT} -> {MASK}")),
            "{lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| *l == SUPPRESSED_CHANGED).count(),
            1,
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("handling")
                || l.contains("insecure_plaintext")
                || l.contains("SECRET")
                || l.contains("UNCLASSIFIED")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("principal.")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("approle_mount")),
            "an unchanged leaf is not listed: {lines:?}"
        );
        assert_eq!(
            lines,
            vec![
                format!("principal.name: {ABSENT} -> op"),
                format!("principal.uid: {ABSENT} -> 1000"),
                "vault.addr: https://a:8200 -> https://b:8200".to_string(),
                format!("vault.token_ttl: {ABSENT} -> {MASK}"),
                SUPPRESSED_CHANGED.to_string(),
            ]
        );
    }

    #[test]
    fn a_masked_value_that_changed_is_listed_with_both_sides_masked() {
        let old = bdoc(&[("audit", r#"{"siem":"https://u:p@a"}"#)]);
        let new = bdoc(&[("audit", r#"{"siem":"https://u:q@a"}"#)]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![format!("audit.siem: {MASK} -> {MASK}")]
        );
    }

    #[test]
    fn identical_documents_have_no_change_lines() {
        let d = bdoc(&[("core", r#"{"deployment_id":"d"}"#)]);
        assert!(baseline_change_lines(&d, &d).is_empty());
    }

    #[test]
    fn a_removed_section_lists_each_leaf_as_absent_and_a_removed_suppressed_one_names_nothing() {
        let old = bdoc(&[
            ("principal", r#"{"name":"op","uid":1000}"#),
            ("lake", r#"{"corpus":{"topology":"x"}}"#),
        ]);
        let new = bdoc(&[]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![
                format!("principal.name: op -> {ABSENT}"),
                format!("principal.uid: 1000 -> {ABSENT}"),
                SUPPRESSED_CHANGED.to_string(),
            ]
        );
    }

    #[test]
    fn a_scalar_section_is_labelled_by_its_name_and_classified_like_config_show() {
        let old = bdoc(&[("x", "1"), ("lake", "1")]);
        let new = bdoc(&[("x", "null"), ("lake", "2")]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![
                format!("x: {MASK} -> {NOT_SET}"),
                SUPPRESSED_CHANGED.to_string()
            ]
        );
    }

    #[test]
    fn an_emptied_container_is_a_change_and_is_classified_at_its_own_path() {
        let old = bdoc(&[
            ("core", r#"{"deployment_id":"d"}"#),
            ("vault", r#"{"n":{"a":1}}"#),
        ]);
        let new = bdoc(&[
            ("core", r#"{"deployment_id":"d","handling":{}}"#),
            ("vault", r#"{"n":{}}"#),
        ]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![
                format!("vault.n.a: {MASK} -> {ABSENT}"),
                SUPPRESSED_CHANGED.to_string(),
            ]
        );
    }

    #[test]
    fn a_dotted_key_cannot_hide_a_change_to_the_nested_key_it_spells() {
        let old = bdoc(&[("vault", r#"{"a":{"b":2},"a.b":1}"#)]);
        let new = bdoc(&[("vault", r#"{"a":{"b":2},"a.b":3}"#)]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![format!("vault.a.b: {MASK} -> {MASK}")]
        );
    }

    #[test]
    fn a_declared_sequence_is_compared_element_by_element() {
        let old = bdoc(&[("providers", r#"[{"models":[],"name":"a"}]"#)]);
        let new = bdoc(&[(
            "providers",
            r#"[{"models":["m"],"name":"a"},{"models":[],"name":"b"}]"#,
        )]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![
                format!("providers.0.models.0: {ABSENT} -> m"),
                format!("providers.1.models: {ABSENT} -> {MASK}"),
                format!("providers.1.name: {ABSENT} -> b"),
            ]
        );
    }

    #[test]
    fn a_container_whose_only_change_is_suppressed_yields_only_the_anonymous_line() {
        for (section, empty, filled) in [
            ("audit", "{}", r#"{"au3_1":{"enclave":"SCIF"}}"#),
            ("vault", "{}", r#"{"insecure_plaintext_secret_path":"/x"}"#),
            (
                "vault",
                r#"{"a":1}"#,
                r#"{"a":1,"insecure_plaintext_secret_path":"/x"}"#,
            ),
            ("audit", r#"{"au3_1":1}"#, r#"{"au3_1":{"enclave":"SCIF"}}"#),
            ("lake", "1", r#"{"corpus":{}}"#),
        ] {
            let (e, f) = (bdoc(&[(section, empty)]), bdoc(&[(section, filled)]));
            assert_eq!(
                baseline_change_lines(&e, &f),
                vec![SUPPRESSED_CHANGED],
                "{filled}"
            );
            assert_eq!(
                baseline_change_lines(&f, &e),
                vec![SUPPRESSED_CHANGED],
                "{filled}"
            );
        }
    }

    #[test]
    fn a_shape_change_with_a_disclosed_descendant_is_shown_by_its_descendants() {
        let empty = bdoc(&[("vault", "{}")]);
        let filled = bdoc(&[(
            "vault",
            r#"{"addr":"https://v","insecure_plaintext_secret_path":"/x"}"#,
        )]);
        assert_eq!(
            baseline_change_lines(&empty, &filled),
            vec![
                format!("vault.addr: {ABSENT} -> https://v"),
                SUPPRESSED_CHANGED.to_string()
            ]
        );
        let scalar = bdoc(&[("vault", r#"{"user_auth":"x"}"#)]);
        let tree = bdoc(&[("vault", r#"{"user_auth":{"type":"oidc"}}"#)]);
        assert_eq!(
            baseline_change_lines(&scalar, &tree),
            vec![
                format!("vault.user_auth.type: {ABSENT} -> oidc"),
                format!("vault.user_auth: x -> {MASK}"),
            ]
        );
        assert_eq!(
            baseline_change_lines(&tree, &scalar),
            vec![
                format!("vault.user_auth.type: oidc -> {ABSENT}"),
                format!("vault.user_auth: {MASK} -> x"),
            ]
        );
    }

    #[test]
    fn an_unchanged_suppressed_leaf_yields_no_anonymous_line() {
        let handling = r#""handling":{"ceiling":{"classification":"SECRET"}}"#;
        let core = format!("{{\"deployment_id\":\"d\",{handling}}}");
        let old = bdoc(&[("core", &core), ("vault", r#"{"addr":"https://a"}"#)]);
        let new = bdoc(&[("core", &core), ("vault", r#"{"addr":"https://b"}"#)]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec!["vault.addr: https://a -> https://b".to_string()]
        );
    }

    #[test]
    fn two_changes_that_would_share_a_label_are_labelled_by_their_structure() {
        let old = bdoc(&[("vault", r#"{"a":{"b":1},"a.b":1,"c":1}"#)]);
        let new = bdoc(&[("vault", r#"{"a":{"b":2},"a.b":3,"c":2}"#)]);
        assert_eq!(
            baseline_change_lines(&old, &new),
            vec![
                format!("vault.c: {MASK} -> {MASK}"),
                format!(r#"vault["a"]["b"]: {MASK} -> {MASK}"#),
                format!(r#"vault["a.b"]: {MASK} -> {MASK}"#),
            ]
        );
    }
}
