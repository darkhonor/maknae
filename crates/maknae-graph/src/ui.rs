//! The interface graph's vocabulary (ADR-0042 decision 9): how a client looks.
//! It has no kind for a conversation, a login or what a person may do.
use crate::format::FormatError;
use crate::graph::{Graph, GraphBuilder, GraphError};
use crate::record::{
    AttrValue, Attrs, EdgeId, EdgeKind, EdgeRecord, GraphSpace, NodeId, NodeKind, NodeRecord,
    Provenance, ProvenanceKind,
};
use crate::schema::{CompiledSet, Schema};

pub const SCHEMA_VERSION: u16 = 1;

pub const INTERFACE: NodeKind = NodeKind(1);
pub const PALETTE: NodeKind = NodeKind(2);

pub const WEARS: EdgeKind = EdgeKind(1);

pub const INTERFACE_KEY: &str = "interface";

pub const SPACE: GraphSpace = GraphSpace::Shared;
pub const REVISION: u64 = 0;
pub const PROVENANCE: Provenance = Provenance {
    kind: ProvenanceKind::Seed,
    transition: 0,
};

const RGB_MAX: u32 = 0xff_ffff;

/// Decode an interface graph only through [`decode`], never `format::decode` with this schema.
pub static SCHEMA: Schema = Schema {
    version: SCHEMA_VERSION,
    node_kinds: &[(INTERFACE, "Interface"), (PALETTE, "Palette")],
    edge_kinds: &[(WEARS, "wears")],
    triples: &[(INTERFACE, WEARS, PALETTE)],
    compiled_kinds: &[],
    forbidden_targets: &[],
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Palette {
    pub name: String,
    pub ink: Ink,
}

/// What a palette draws in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ink {
    Fixed(Colours),
    /// The colours the person's own system gives a program.
    System,
    /// No colour at all.
    Plain,
}

const INK: &str = "ink";
const INK_SYSTEM: &str = "system";
const INK_PLAIN: &str = "plain";

impl Ink {
    fn attrs(self) -> Attrs {
        let word = match self {
            Ink::Fixed(colours) => return colours.attrs(),
            Ink::System => INK_SYSTEM,
            Ink::Plain => INK_PLAIN,
        };
        Attrs::from([(INK.to_owned(), AttrValue::Str(word.to_owned()))])
    }

    fn of(attrs: &Attrs) -> Option<Self> {
        match attrs.get(INK) {
            None => Colours::of(attrs).map(Ink::Fixed),
            Some(_) if attrs.len() != 1 => None,
            Some(AttrValue::Str(word)) if word == INK_SYSTEM => Some(Ink::System),
            Some(AttrValue::Str(word)) if word == INK_PLAIN => Some(Ink::Plain),
            Some(_) => None,
        }
    }
}

/// Each `0xRRGGBB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colours {
    pub background: u32,
    pub surface: u32,
    pub text: u32,
    pub dim: u32,
    pub line: u32,
    /// The person and the controls.
    pub accent: u32,
    pub agent: u32,
    pub good: u32,
    /// Needs the person.
    pub warn: u32,
    pub bad: u32,
    /// The text on a block of `accent`, `agent` or `warn`.
    pub pill_text: u32,
    pub logo: [u32; 6],
}

const COLOURS: usize = 17;

impl Colours {
    fn named(self) -> [(&'static str, u32); COLOURS] {
        let [l0, l1, l2, l3, l4, l5] = self.logo;
        [
            ("background", self.background),
            ("surface", self.surface),
            ("text", self.text),
            ("dim", self.dim),
            ("line", self.line),
            ("accent", self.accent),
            ("agent", self.agent),
            ("good", self.good),
            ("warn", self.warn),
            ("bad", self.bad),
            ("pill_text", self.pill_text),
            ("logo/0", l0),
            ("logo/1", l1),
            ("logo/2", l2),
            ("logo/3", l3),
            ("logo/4", l4),
            ("logo/5", l5),
        ]
    }

    fn attrs(self) -> Attrs {
        self.named()
            .into_iter()
            .map(|(name, rgb)| (name.to_owned(), AttrValue::U64(rgb.into())))
            .collect()
    }

    fn of(attrs: &Attrs) -> Option<Self> {
        let colour = |name: &str| match attrs.get(name)? {
            AttrValue::U64(rgb) => u32::try_from(*rgb).ok().filter(|rgb| *rgb <= RGB_MAX),
            AttrValue::Str(_) => None,
        };
        if attrs.len() != COLOURS {
            return None;
        }
        Some(Self {
            background: colour("background")?,
            surface: colour("surface")?,
            text: colour("text")?,
            dim: colour("dim")?,
            line: colour("line")?,
            accent: colour("accent")?,
            agent: colour("agent")?,
            good: colour("good")?,
            warn: colour("warn")?,
            bad: colour("bad")?,
            pill_text: colour("pill_text")?,
            logo: [
                colour("logo/0")?,
                colour("logo/1")?,
                colour("logo/2")?,
                colour("logo/3")?,
                colour("logo/4")?,
                colour("logo/5")?,
            ],
        })
    }
}

fn builder(palette: &Palette) -> GraphBuilder {
    let node = |id, kind, key: &str, label: &str, attrs| NodeRecord {
        id: NodeId(id),
        space: SPACE,
        kind,
        key: key.to_owned(),
        label: label.to_owned(),
        provenance: PROVENANCE,
        revision: REVISION,
        attrs,
    };
    GraphBuilder::new(SPACE, REVISION)
        .node(node(1, INTERFACE, INTERFACE_KEY, "Interface", Attrs::new()))
        .node(node(
            2,
            PALETTE,
            &palette.name,
            "Palette",
            palette.ink.attrs(),
        ))
        .edge(EdgeRecord {
            id: EdgeId(1),
            space: SPACE,
            from: NodeId(1),
            to: NodeId(2),
            kind: WEARS,
            label: "wears".to_owned(),
            provenance: PROVENANCE,
            revision: REVISION,
            attrs: Attrs::new(),
        })
}

pub fn build(palette: &Palette) -> Result<Graph, GraphError> {
    builder(palette).build(&SCHEMA, &CompiledSet::default())
}

pub fn encode(palette: &Palette) -> Result<Vec<u8>, GraphError> {
    builder(palette)
        .build_encoded(&SCHEMA, &CompiledSet::default())
        .map(|(_, bytes)| bytes)
}

/// Accepts exactly the bytes `encode` produces for some palette.
pub fn decode(bytes: &[u8]) -> Result<Graph, FormatError> {
    let g = crate::format::decode(bytes, SPACE, &SCHEMA, &CompiledSet::default())?;
    let canonical = palette(&g)
        .and_then(|palette| encode(&palette).ok())
        .is_some_and(|again| again == bytes);
    if canonical {
        Ok(g)
    } else {
        Err(FormatError::NonCanonical)
    }
}

/// The palette the interface wears; `None` when the graph is not an interface graph.
pub fn palette(g: &Graph) -> Option<Palette> {
    let interface = g.lookup(INTERFACE, INTERFACE_KEY)?;
    let mut worn = g.out_edges(interface.id, WEARS);
    let palette = g.node(worn.next()?.to)?;
    match worn.next() {
        None => Some(Palette {
            name: palette.key.clone(),
            ink: Ink::of(&palette.attrs)?,
        }),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Palette {
        Palette {
            name: "sentinel-913".into(),
            ink: Ink::Fixed(Colours {
                background: 1,
                surface: 2,
                text: 3,
                dim: 4,
                line: 5,
                accent: 6,
                agent: 7,
                good: 8,
                warn: 9,
                bad: 10,
                pill_text: 11,
                logo: [12, 13, 14, 15, 16, RGB_MAX],
            }),
        }
    }

    fn inked(ink: Ink) -> Palette {
        Palette { ink, ..sample() }
    }

    /// The sample's graph with its palette's attributes changed, encoded without `encode`.
    fn with_attrs(change: impl FnOnce(&mut Attrs)) -> Vec<u8> {
        let g = build(&sample()).unwrap();
        let mut b = GraphBuilder::new(SPACE, REVISION);
        let mut change = Some(change);
        for n in g.nodes() {
            let mut n = n.clone();
            if n.kind == PALETTE {
                change.take().unwrap()(&mut n.attrs);
            }
            b = b.node(n);
        }
        for e in g.edges() {
            b = b.edge(e.clone());
        }
        b.build_encoded(&SCHEMA, &CompiledSet::default()).unwrap().1
    }

    #[test]
    fn a_palette_comes_back_whole_from_the_graph_and_from_its_bytes() {
        let g = build(&sample()).unwrap();
        assert_eq!(palette(&g), Some(sample()));
        let bytes = encode(&sample()).unwrap();
        assert_eq!(palette(&decode(&bytes).unwrap()), Some(sample()));
        assert_eq!(with_attrs(|_| ()), bytes);
    }

    #[test]
    fn one_palette_has_one_encoding_and_another_a_different_one() {
        assert_eq!(encode(&sample()).unwrap(), encode(&sample()).unwrap());
        let Ink::Fixed(mut colours) = sample().ink else {
            panic!("the sample has no colours");
        };
        colours.bad += 1;
        let inks = [sample().ink, Ink::Fixed(colours), Ink::System, Ink::Plain];
        let bytes = inks.map(|ink| encode(&inked(ink)).unwrap());
        for (at, one) in bytes.iter().enumerate() {
            assert!(!bytes[at + 1..].contains(one), "{at}");
        }
    }

    #[test]
    fn a_palette_of_no_fixed_colours_comes_back_and_holds_nothing_else() {
        for (ink, word) in [(Ink::System, "system"), (Ink::Plain, "plain")] {
            let bytes = encode(&inked(ink)).unwrap();
            assert_eq!(palette(&decode(&bytes).unwrap()), Some(inked(ink)));
            let word = || AttrValue::Str(word.into());
            let alone = with_attrs(|a| *a = Attrs::from([("ink".into(), word())]));
            assert_eq!(alone, bytes);
            let beside_colours = with_attrs(|a| {
                a.insert("ink".into(), word());
            });
            let more = with_attrs(|a| {
                *a = Attrs::from([("ink".into(), word()), ("may".into(), word())]);
            });
            for bytes in [beside_colours, more] {
                assert_eq!(decode(&bytes).unwrap_err(), FormatError::NonCanonical);
            }
        }
        // `decode` refuses these again by their bytes; a graph in memory has only this check.
        let held = |attrs: &[(&str, AttrValue)]| {
            Ink::of(
                &attrs
                    .iter()
                    .map(|(k, v)| ((*k).into(), v.clone()))
                    .collect(),
            )
        };
        let word = |word: &str| AttrValue::Str(word.into());
        assert_eq!(held(&[("ink", word("plain"))]), Some(Ink::Plain));
        let more = [("ink", word("plain")), ("may", word("plain"))];
        assert_eq!(held(&more), None);
        assert_eq!(held(&[("ink", word("sentinel-889"))]), None);
        for ink in [AttrValue::Str("sentinel-889".into()), AttrValue::U64(1)] {
            let bytes = with_attrs(|a| *a = Attrs::from([("ink".into(), ink)]));
            assert_eq!(decode(&bytes).unwrap_err(), FormatError::NonCanonical);
        }
    }

    #[test]
    fn a_colour_missing_added_or_not_24_bit_is_refused() {
        let missing = with_attrs(|a| {
            a.remove("bad");
        });
        let added = with_attrs(|a| {
            a.insert("may".into(), AttrValue::Str("fs.write".into()));
        });
        let swapped = with_attrs(|a| {
            a.remove("bad");
            a.insert("may".into(), AttrValue::U64(1));
        });
        let text = with_attrs(|a| {
            a.insert("bad".into(), AttrValue::Str("10".into()));
        });
        let wide = with_attrs(|a| {
            a.insert("bad".into(), AttrValue::U64(u64::from(RGB_MAX) + 1));
        });
        for bytes in [missing, added, swapped, text, wide] {
            assert_eq!(decode(&bytes).unwrap_err(), FormatError::NonCanonical);
        }
    }

    #[test]
    fn a_second_palette_or_a_kind_this_vocabulary_does_not_name_is_refused() {
        let extra = |kind, label: &str| NodeRecord {
            id: NodeId(3),
            space: SPACE,
            kind,
            key: "other".into(),
            label: label.into(),
            provenance: PROVENANCE,
            revision: REVISION,
            attrs: sample().ink.attrs(),
        };
        let wears_it = EdgeRecord {
            id: EdgeId(2),
            space: SPACE,
            from: NodeId(1),
            to: NodeId(3),
            kind: WEARS,
            label: "wears".into(),
            provenance: PROVENANCE,
            revision: REVISION,
            attrs: Attrs::new(),
        };
        let unworn = builder(&sample()).node(extra(PALETTE, "Palette"));
        let (_, bytes) = unworn
            .build_encoded(&SCHEMA, &CompiledSet::default())
            .unwrap();
        assert_eq!(decode(&bytes).unwrap_err(), FormatError::NonCanonical);

        let both = builder(&sample())
            .node(extra(PALETTE, "Palette"))
            .edge(wears_it);
        let g = both.build(&SCHEMA, &CompiledSet::default()).unwrap();
        assert_eq!(palette(&g), None);

        let policy = builder(&sample()).node(extra(NodeKind(3), "Permission"));
        assert!(policy.build(&SCHEMA, &CompiledSet::default()).is_err());
    }

    #[test]
    fn a_graph_of_another_vocabulary_is_refused() {
        let catalog = crate::catalog::encode(&crate::catalog::CatalogInput::default()).unwrap();
        assert!(decode(&catalog).is_err());
    }
}
