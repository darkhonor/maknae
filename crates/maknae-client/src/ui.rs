//! Compiles a person's interface settings into the one graph a front end reads
//! (ADR-0042 decision 9). No settings can say what the person may do.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use maknae_graph::format;
use maknae_graph::graph::{Graph, GraphError};
use maknae_graph::ui;
pub use maknae_graph::ui::Palette;

/// The palettes a person can name, the default first.
pub const THEMES: [&str; 2] = ["purple-gold", "light"];

/// What a front end read from the person's settings, wherever it keeps them.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct UiSettings {
    pub theme: Option<String>,
}

pub struct Interface {
    graph: Graph,
    unknown_theme: bool,
}

impl Interface {
    /// The palette the graph holds.
    pub fn palette(&self) -> Option<Palette> {
        ui::palette(&self.graph)
    }

    /// The settings name a palette there is not, so the default is worn.
    pub fn unknown_theme(&self) -> bool {
        self.unknown_theme
    }

    pub fn bytes(&self) -> Vec<u8> {
        format::encode(&self.graph)
    }
}

pub fn compile(settings: &UiSettings) -> Result<Interface, GraphError> {
    let named = settings.theme.as_deref().map(table);
    let unknown_theme = named == Some(None);
    let chosen = named.flatten().unwrap_or_else(purple_gold);
    Ok(Interface {
        graph: ui::build(&chosen)?,
        unknown_theme,
    })
}

fn table(name: &str) -> Option<Palette> {
    match name {
        "purple-gold" => Some(purple_gold()),
        "light" => Some(light()),
        _ => None,
    }
}

fn purple_gold() -> Palette {
    Palette {
        name: "purple-gold".to_string(),
        background: 0x13111c,
        surface: 0x231f33,
        text: 0xe9e6f2,
        dim: 0xaaa4bd,
        line: 0x857ca3,
        accent: 0xc4a1ff,
        agent: 0xf7cf5b,
        good: 0x86dba3,
        warn: 0xff9f5a,
        bad: 0xff9d97,
        pill_text: 0x13111c,
        logo: [0xa97bff, 0xbd8df5, 0xd49fd8, 0xe6b1a8, 0xf2c27a, 0xfad355],
    }
}

fn light() -> Palette {
    Palette {
        name: "light".to_string(),
        background: 0xfbfaff,
        surface: 0xebe7f5,
        text: 0x1f1a2e,
        dim: 0x5a5370,
        line: 0x756c93,
        accent: 0x6126b8,
        agent: 0x7a5200,
        good: 0x1b6b3a,
        warn: 0x9c3f00,
        bad: 0xb0202a,
        pill_text: 0xffffff,
        logo: [0x6a35c9, 0x7a3bb8, 0x8a429c, 0x8f4a72, 0x8a4f3c, 0x7a5200],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn named(theme: &str) -> Interface {
        compile(&UiSettings {
            theme: Some(theme.into()),
        })
        .unwrap()
    }

    #[test]
    fn every_theme_named_is_the_one_the_graph_holds() {
        for theme in THEMES {
            let interface = named(theme);
            assert!(!interface.unknown_theme(), "{theme}");
            assert_eq!(interface.palette(), table(theme), "{theme}");
            assert_eq!(interface.palette().unwrap().name, theme);
        }
    }

    #[test]
    fn no_theme_is_the_default_and_an_unknown_one_is_the_default_and_said() {
        let default = compile(&UiSettings::default()).unwrap();
        assert_eq!(default.palette().unwrap().name, THEMES[0]);
        assert!(!default.unknown_theme());
        for theme in ["", "Light", "sentinel-913"] {
            let unknown = named(theme);
            assert!(unknown.unknown_theme(), "{theme}");
            assert_eq!(unknown.bytes(), default.bytes(), "{theme}");
        }
    }

    #[test]
    fn the_same_settings_give_the_same_bytes_and_they_decode_to_the_palette() {
        for theme in THEMES {
            let bytes = named(theme).bytes();
            assert_eq!(bytes, named(theme).bytes(), "{theme}");
            let read = ui::palette(&ui::decode(&bytes).unwrap());
            assert_eq!(read, named(theme).palette(), "{theme}");
        }
        assert_ne!(named(THEMES[0]).bytes(), named(THEMES[1]).bytes());
    }

    fn luminance(rgb: u32) -> f64 {
        let [_, r, g, b] = rgb.to_be_bytes().map(|c| {
            let c = f64::from(c) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fn contrast(a: u32, b: u32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// WCAG 2.0 AA: 4.5 for text, 3 for lines and the logo.
    #[test]
    fn every_palette_can_be_read() {
        assert!((contrast(0xffffff, 0x000000) - 21.0).abs() < 1e-9);
        assert!((contrast(0x767676, 0xffffff) - 4.54).abs() < 0.01);
        for p in THEMES.map(|theme| table(theme).unwrap()) {
            let mut pairs = vec![(p.line, p.background, 3.0)];
            pairs.extend(p.logo.map(|c| (c, p.background, 3.0)));
            for c in [p.text, p.dim, p.accent, p.agent, p.good, p.warn, p.bad] {
                pairs.push((c, p.background, 4.5));
            }
            for c in [p.text, p.dim, p.accent] {
                pairs.push((c, p.surface, 4.5));
            }
            for c in [p.accent, p.agent, p.warn] {
                pairs.push((p.pill_text, c, 4.5));
            }
            for (ink, ground, least) in pairs {
                let got = contrast(ink, ground);
                assert!(got >= least, "{}: {ink:06x} on {ground:06x}: {got}", p.name);
            }
        }
    }
}
