use crate::decide::{class_of, Class};
use maknae_graph::kernel::{persisted_compiled_set, CLASS, TERM};
use maknae_graph::record::{AttrValue, Attrs};
use maknae_graph::schema::{CompiledNode, CompiledSet};

pub const ACTION_TERMS: [&str; 66] = maknae_config::View::Verb.names();
pub const KERNEL_TERMS: [&str; 2] = maknae_config::View::Kernel.names();
pub const CLASSES: [&str; 12] = [
    "liveness", "admin", "session", "fs", "terminal", "mcp", "kernel", "tool", "board", "net",
    "web", "launch",
];
const ATTR_CLASS: &str = "class";

pub fn class_name(term: &str) -> Option<&'static str> {
    Some(match class_of(term)? {
        Class::Liveness => "liveness",
        Class::Admin => "admin",
        Class::Session => "session",
        Class::Fs => "fs",
        Class::Terminal => "terminal",
        Class::Mcp => "mcp",
        Class::Kernel => "kernel",
        Class::Tool => "tool",
        Class::Board => "board",
        Class::Net => "net",
        Class::Web => "web",
        Class::Launch => "launch",
    })
}

/// The full in-memory compiled set: the persisted roles, then every term, then every class.
pub fn compiled_set(label: &str) -> CompiledSet {
    let mut nodes: Vec<CompiledNode> = persisted_compiled_set(label).iter().cloned().collect();
    for t in ACTION_TERMS.iter().chain(KERNEL_TERMS.iter()) {
        let mut attrs = Attrs::new();
        attrs.insert(
            ATTR_CLASS.into(),
            AttrValue::Str(class_name(t).expect("every term has a class").into()),
        );
        nodes.push(CompiledNode {
            kind: TERM,
            key: (*t).into(),
            label: label.into(),
            attrs,
        });
    }
    for c in CLASSES {
        nodes.push(CompiledNode {
            kind: CLASS,
            key: c.into(),
            label: label.into(),
            attrs: Attrs::new(),
        });
    }
    CompiledSet::new(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_graph::schema::CompiledSet;

    #[test]
    fn every_term_has_a_class_and_the_grantable_terms_are_terms() {
        for t in ACTION_TERMS.iter().chain(KERNEL_TERMS.iter()) {
            let c = class_name(t).unwrap_or_else(|| panic!("{t} has no class"));
            assert!(CLASSES.contains(&c));
        }
        for g in crate::grantable_actions() {
            assert!(ACTION_TERMS.contains(g));
        }
        assert_eq!(class_name("liveness_bypass.exec"), None);
    }

    #[test]
    fn classes_lists_every_class_variant_in_order() {
        fn name(c: Class) -> &'static str {
            match c {
                Class::Liveness => "liveness",
                Class::Admin => "admin",
                Class::Session => "session",
                Class::Fs => "fs",
                Class::Terminal => "terminal",
                Class::Mcp => "mcp",
                Class::Kernel => "kernel",
                Class::Tool => "tool",
                Class::Board => "board",
                Class::Net => "net",
                Class::Web => "web",
                Class::Launch => "launch",
            }
        }
        let variants = [
            Class::Liveness,
            Class::Admin,
            Class::Session,
            Class::Fs,
            Class::Terminal,
            Class::Mcp,
            Class::Kernel,
            Class::Tool,
            Class::Board,
            Class::Net,
            Class::Web,
            Class::Launch,
        ];
        assert_eq!(variants.map(name), CLASSES);
        for v in variants {
            assert_eq!(class_of(name(v)), Some(v));
        }
    }

    #[test]
    fn class_name_names_each_class_by_its_own_prefix() {
        for c in CLASSES {
            assert_eq!(class_name(c), Some(c));
        }
    }

    #[test]
    fn the_compiled_set_holds_the_persisted_roles_every_term_with_its_class_and_every_class() {
        let set = compiled_set("UNCLASSIFIED");
        let roles: Vec<&str> = set
            .iter()
            .filter(|c| c.kind == maknae_graph::kernel::ROLE)
            .map(|c| c.key.as_str())
            .collect();
        assert_eq!(roles, maknae_graph::kernel::ROLES);
        assert_eq!(
            set.iter()
                .filter(|c| c.kind == maknae_graph::kernel::TERM)
                .count(),
            68
        );
        assert_eq!(
            set.iter()
                .filter(|c| c.kind == maknae_graph::kernel::CLASS)
                .count(),
            12
        );
        let t = set.get(maknae_graph::kernel::TERM, "fs.read").unwrap();
        assert_eq!(
            t.attrs.get("class"),
            Some(&maknae_graph::record::AttrValue::Str("fs".into()))
        );
        assert_eq!(t.label, "UNCLASSIFIED");
        let k = set
            .get(maknae_graph::kernel::TERM, "kernel.contain")
            .unwrap();
        assert_eq!(
            k.attrs.get("class"),
            Some(&maknae_graph::record::AttrValue::Str("kernel".into()))
        );
        let c = set.get(maknae_graph::kernel::CLASS, "mcp").unwrap();
        assert_eq!(c.label, "UNCLASSIFIED");
        assert!(c.attrs.is_empty());
        let persisted = maknae_graph::kernel::persisted_compiled_set("UNCLASSIFIED");
        let ours = CompiledSet::new(
            set.iter()
                .filter(|c| c.kind == maknae_graph::kernel::ROLE)
                .cloned()
                .collect(),
        );
        assert_eq!(ours.canonical_bytes(), persisted.canonical_bytes());
        assert!(set.canonical_bytes().is_ok());
    }

    #[test]
    fn role_keys_agree_with_role_rs() {
        for r in maknae_graph::kernel::ROLES {
            assert_eq!(crate::role::Role::from_key(r).unwrap().key(), r);
        }
    }
}
