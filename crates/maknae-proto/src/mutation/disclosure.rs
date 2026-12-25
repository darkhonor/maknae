//! The disclosure decision for every field and variant a [`MutationGrant`] reaches (#158).
//! Each is an authorized attempt parameter, never an independently verified effect.
use super::{
    CategoryEntry, DetectionTier, MutationGrant, MutationId, MutationLimits, MutationScope,
    ObjectLabel, Provenance, ReportedEffect,
};
use GrantDisclosure::Always;

/// Whether the subject receives a field or variant of a [`MutationGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantDisclosure {
    Always,
}

type Rows = Vec<(&'static str, GrantDisclosure)>;

impl MutationGrant {
    /// The decision for each field and variant this grant carries, by `Type.field`. The
    /// patterns below name every field and variant, so a new one does not compile until
    /// it is decided here.
    pub fn disclosure(&self) -> Vec<(&'static str, GrantDisclosure)> {
        let mut rows = Vec::new();
        let MutationGrant {
            id,
            scope,
            limits,
            label,
        } = self;
        // Connection-local correlation, never a bearer capability.
        rows.push(("MutationGrant.id", Always));
        mutation_id(id, &mut rows);
        // Only prepared resources already permitted by the composed PDP.
        rows.push(("MutationGrant.scope", Always));
        mutation_scope(scope, &mut rows);
        // Bounded attempt parameters needed by the subject executor.
        rows.push(("MutationGrant.limits", Always));
        mutation_limits(limits, &mut rows);
        // The object's label as the kernel resolved it; informs the client, authorizes nothing.
        rows.push(("MutationGrant.label", Always));
        object_label(label, &mut rows);
        rows
    }
}

fn mutation_id(id: &MutationId, rows: &mut Rows) {
    let MutationId {
        session_id: _,
        intent_seq: _,
    } = id;
    // The caller's live connection correlation.
    rows.push(("MutationId.session_id", Always));
    // The durable intent that authorized this attempt.
    rows.push(("MutationId.intent_seq", Always));
}

fn mutation_scope(scope: &MutationScope, rows: &mut Rows) {
    // Each variant is a closed authorized scope shape; every field in it is decided on its own.
    // Each path is a verified intended path or prefix, disclosed only after its composed Permit.
    match scope {
        MutationScope::Exact { path: _, effect } => {
            rows.push(("MutationScope.Exact", Always));
            rows.push(("MutationScope.Exact.path", Always));
            // The operation requested for the authorized exact path.
            rows.push(("MutationScope.Exact.effect", Always));
            reported_effect(effect, rows);
        }
        MutationScope::RecursiveDelete { root: _ } => {
            rows.push(("MutationScope.RecursiveDelete", Always));
            rows.push(("MutationScope.RecursiveDelete.root", Always));
        }
        MutationScope::Directories { paths: _ } => {
            rows.push(("MutationScope.Directories", Always));
            rows.push(("MutationScope.Directories.paths", Always));
        }
    }
}

fn reported_effect(effect: &ReportedEffect, rows: &mut Rows) {
    // A closed requested effect kind, with no content or additional resource.
    rows.push((
        match effect {
            ReportedEffect::CreatedFile => "ReportedEffect.CreatedFile",
            ReportedEffect::ReplacedFile => "ReportedEffect.ReplacedFile",
            ReportedEffect::CreatedDirectory => "ReportedEffect.CreatedDirectory",
            ReportedEffect::DeletedEntry => "ReportedEffect.DeletedEntry",
            ReportedEffect::ReadFile => "ReportedEffect.ReadFile",
        },
        Always,
    ));
}

fn mutation_limits(limits: &MutationLimits, rows: &mut Rows) {
    let MutationLimits {
        max_effects: _,
        max_depth: _,
        deadline_ms: _,
        max_bytes: _,
    } = limits;
    // The caller needs the enforced effect count bound.
    rows.push(("MutationLimits.max_effects", Always));
    // The caller needs the enforced traversal depth bound.
    rows.push(("MutationLimits.max_depth", Always));
    // Configured attempt duration; the CLI conservatively anchors before its request.
    rows.push(("MutationLimits.deadline_ms", Always));
    // The enforced content bound for a read grant; zero on every grant that reads nothing.
    rows.push(("MutationLimits.max_bytes", Always));
}

fn object_label(label: &ObjectLabel, rows: &mut Rows) {
    let ObjectLabel {
        level: _,
        categories,
    } = label;
    // The system's level name for the object (unmarked level until #229).
    rows.push(("ObjectLabel.level", Always));
    // Sensitivity categories; always empty until ADR-0022 decision 10 is built.
    rows.push(("ObjectLabel.categories", Always));
    for entry in categories {
        category_entry(entry, rows);
    }
}

fn category_entry(entry: &CategoryEntry, rows: &mut Rows) {
    let CategoryEntry {
        category: _,
        provenance,
    } = entry;
    // Operator-defined category name (ADR-0022 decision 10).
    rows.push(("CategoryEntry.category", Always));
    // Where the category came from; carried so a later handler can weigh it.
    rows.push(("CategoryEntry.provenance", Always));
    match provenance {
        // An operator-set per-file label.
        Provenance::Declared => rows.push(("Provenance.Declared", Always)),
        // A policy path region declared with categories.
        Provenance::Region => rows.push(("Provenance.Region", Always)),
        // A detector finding, by the detector's name and its confidence tier.
        Provenance::Detected { detector: _, tier } => {
            rows.push(("Provenance.Detected", Always));
            rows.push(("Provenance.Detected.detector", Always));
            rows.push(("Provenance.Detected.tier", Always));
            detection_tier(tier, rows);
        }
    }
}

fn detection_tier(tier: &DetectionTier, rows: &mut Rows) {
    // Detector confidence tier (ADR-0022 decision 10).
    rows.push((
        match tier {
            DetectionTier::Validated => "DetectionTier.Validated",
            DetectionTier::Contextual => "DetectionTier.Contextual",
            DetectionTier::PatternOnly => "DetectionTier.PatternOnly",
        },
        Always,
    ));
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use std::collections::BTreeSet;

    fn grant(scope: MutationScope, categories: Vec<CategoryEntry>) -> MutationGrant {
        MutationGrant {
            id: MutationId {
                session_id: 1,
                intent_seq: 2,
            },
            scope,
            limits: MutationLimits {
                max_effects: MAX_MUTATION_EFFECTS,
                max_depth: MAX_MUTATION_DEPTH,
                deadline_ms: 5000,
                max_bytes: 0,
            },
            label: ObjectLabel {
                level: "UNCLASSIFIED".into(),
                categories,
            },
        }
    }

    fn entry(provenance: Provenance) -> CategoryEntry {
        CategoryEntry {
            category: "sentinel".into(),
            provenance,
        }
    }

    #[test]
    fn a_grant_with_no_categories_decides_each_field_it_carries_once() {
        let rows = grant(
            MutationScope::RecursiveDelete {
                root: "/sentinel".into(),
            },
            vec![],
        )
        .disclosure();
        assert_eq!(
            rows,
            [
                "MutationGrant.id",
                "MutationId.session_id",
                "MutationId.intent_seq",
                "MutationGrant.scope",
                "MutationScope.RecursiveDelete",
                "MutationScope.RecursiveDelete.root",
                "MutationGrant.limits",
                "MutationLimits.max_effects",
                "MutationLimits.max_depth",
                "MutationLimits.deadline_ms",
                "MutationLimits.max_bytes",
                "MutationGrant.label",
                "ObjectLabel.level",
                "ObjectLabel.categories",
            ]
            .map(|name| (name, GrantDisclosure::Always))
        );
    }

    #[test]
    fn grants_reaching_every_variant_decide_every_field_and_variant() {
        let detected = |tier| {
            entry(Provenance::Detected {
                detector: "sentinel".into(),
                tier,
            })
        };
        let effects = [
            ReportedEffect::CreatedFile,
            ReportedEffect::ReplacedFile,
            ReportedEffect::CreatedDirectory,
            ReportedEffect::DeletedEntry,
            ReportedEffect::ReadFile,
        ];
        let mut grants: Vec<_> = effects
            .into_iter()
            .map(|effect| {
                grant(
                    MutationScope::Exact {
                        path: "/sentinel".into(),
                        effect,
                    },
                    vec![],
                )
            })
            .collect();
        grants.push(grant(
            MutationScope::Directories {
                paths: vec!["/sentinel".into()],
            },
            vec![
                entry(Provenance::Declared),
                entry(Provenance::Region),
                detected(DetectionTier::Validated),
                detected(DetectionTier::Contextual),
                detected(DetectionTier::PatternOnly),
            ],
        ));
        grants.push(grant(
            MutationScope::RecursiveDelete {
                root: "/sentinel".into(),
            },
            vec![],
        ));
        let rows: Vec<_> = grants.iter().flat_map(MutationGrant::disclosure).collect();
        assert!(rows.iter().all(|(_, d)| *d == GrantDisclosure::Always));
        let names: BTreeSet<_> = rows.into_iter().map(|(name, _)| name).collect();
        let expected: BTreeSet<_> = [
            "CategoryEntry.category",
            "CategoryEntry.provenance",
            "DetectionTier.Contextual",
            "DetectionTier.PatternOnly",
            "DetectionTier.Validated",
            "MutationGrant.id",
            "MutationGrant.label",
            "MutationGrant.limits",
            "MutationGrant.scope",
            "MutationId.intent_seq",
            "MutationId.session_id",
            "MutationLimits.deadline_ms",
            "MutationLimits.max_bytes",
            "MutationLimits.max_depth",
            "MutationLimits.max_effects",
            "MutationScope.Directories",
            "MutationScope.Directories.paths",
            "MutationScope.Exact",
            "MutationScope.Exact.effect",
            "MutationScope.Exact.path",
            "MutationScope.RecursiveDelete",
            "MutationScope.RecursiveDelete.root",
            "ObjectLabel.categories",
            "ObjectLabel.level",
            "Provenance.Declared",
            "Provenance.Detected",
            "Provenance.Detected.detector",
            "Provenance.Detected.tier",
            "Provenance.Region",
            "ReportedEffect.CreatedDirectory",
            "ReportedEffect.CreatedFile",
            "ReportedEffect.DeletedEntry",
            "ReportedEffect.ReadFile",
            "ReportedEffect.ReplacedFile",
        ]
        .into();
        assert_eq!(names, expected);
    }
}
