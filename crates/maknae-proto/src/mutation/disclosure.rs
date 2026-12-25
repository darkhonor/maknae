//! Every field and variant a [`MutationGrant`] reaches is disclosed to the subject (#158): each
//! is an authorized attempt parameter, never an independently verified effect. The patterns
//! below name all of them and state each leaf's type, so a new field or variant, or a retyped
//! leaf, does not compile until it is decided here.
use super::{
    CategoryEntry, DetectionTier, MutationGrant, MutationId, MutationLimits, MutationScope,
    ObjectLabel, Provenance, ReportedEffect,
};

const _: fn(&MutationGrant) = mutation_grant;

fn mutation_grant(grant: &MutationGrant) {
    let MutationGrant {
        // Connection-local correlation, never a bearer capability.
        id,
        // Only prepared resources already permitted by the composed PDP.
        scope,
        // Bounded attempt parameters needed by the subject executor.
        limits,
        // The object's label as the kernel resolved it; informs the client, authorizes nothing.
        label,
    } = grant;
    mutation_id(id);
    mutation_scope(scope);
    mutation_limits(limits);
    object_label(label);
}

fn mutation_id(id: &MutationId) {
    let MutationId {
        // The caller's live connection correlation.
        session_id,
        // The durable intent that authorized this attempt.
        intent_seq,
    } = id;
    let _: &&u64 = &session_id;
    let _: &&u64 = &intent_seq;
}

fn mutation_scope(scope: &MutationScope) {
    // Each variant is a closed authorized scope shape; each path in it is a verified intended
    // path or prefix, disclosed only after its composed Permit.
    match scope {
        MutationScope::Exact {
            path,
            // The operation requested for the authorized exact path.
            effect,
        } => {
            let _: &&String = &path;
            reported_effect(effect);
        }
        MutationScope::RecursiveDelete { root } => {
            let _: &&String = &root;
        }
        MutationScope::Directories { paths } => {
            let _: &&Vec<String> = &paths;
        }
    }
}

fn reported_effect(effect: &ReportedEffect) {
    // Each is a closed requested effect kind, with no content or additional resource.
    match effect {
        ReportedEffect::CreatedFile
        | ReportedEffect::ReplacedFile
        | ReportedEffect::CreatedDirectory
        | ReportedEffect::DeletedEntry
        | ReportedEffect::ReadFile => {}
    }
}

fn mutation_limits(limits: &MutationLimits) {
    let MutationLimits {
        // The caller needs the enforced effect count bound.
        max_effects,
        // The caller needs the enforced traversal depth bound.
        max_depth,
        // Configured attempt duration; the CLI conservatively anchors before its request.
        deadline_ms,
        // The enforced content bound for a read grant; zero on every grant that reads nothing.
        max_bytes,
    } = limits;
    let _: &&u32 = &max_effects;
    let _: &&u16 = &max_depth;
    let _: &&u64 = &deadline_ms;
    let _: &&u64 = &max_bytes;
}

fn object_label(label: &ObjectLabel) {
    let ObjectLabel {
        // The system's level name for the object (unmarked level until #229).
        level,
        // Sensitivity categories; always empty until ADR-0022 decision 10 is built.
        categories,
    } = label;
    let _: &&String = &level;
    categories.iter().for_each(category_entry);
}

fn category_entry(entry: &CategoryEntry) {
    let CategoryEntry {
        // Operator-defined category name (ADR-0022 decision 10).
        category,
        // Where the category came from; carried so a later handler can weigh it.
        provenance,
    } = entry;
    let _: &&String = &category;
    match provenance {
        // An operator-set per-file label.
        Provenance::Declared => {}
        // A policy path region declared with categories.
        Provenance::Region => {}
        // A detector finding.
        Provenance::Detected {
            // The detector's name.
            detector,
            // The detector's confidence tier.
            tier,
        } => {
            let _: &&String = &detector;
            detection_tier(tier);
        }
    }
}

fn detection_tier(tier: &DetectionTier) {
    // Detector confidence tier (ADR-0022 decision 10).
    match tier {
        DetectionTier::Validated | DetectionTier::Contextual | DetectionTier::PatternOnly => {}
    }
}
