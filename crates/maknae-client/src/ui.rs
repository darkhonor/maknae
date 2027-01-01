//! Compiles a person's interface settings into the one graph a front end reads
//! (ADR-0042 decision 9). No settings can say what the person may do.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use maknae_graph::format;
use maknae_graph::graph::Graph;
use maknae_graph::ui;
pub use maknae_graph::ui::{Colours, Ink, Palette};

pub const DARK: Colours = Colours {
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
};

pub const LIGHT: Colours = Colours {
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
    logo: [0x6a35c9, 0x8040b4, 0x984a90, 0xa85a5a, 0xac6a20, 0xad7a00],
};

pub const CONTRAST: Colours = Colours {
    background: 0x000000,
    surface: 0x1c1c1c,
    text: 0xffffff,
    dim: 0xd9d9d9,
    line: 0xa8a8a8,
    accent: 0xd7afff,
    agent: 0xffe14d,
    good: 0x7dff9a,
    warn: 0xffb066,
    bad: 0xffa3a3,
    pill_text: 0x000000,
    logo: [0xc08cff, 0xcc9cf0, 0xdcb0dd, 0xecc4ae, 0xf8d67d, 0xffe14d],
};

pub const SEOUL_NIGHT: Colours = Colours {
    background: 0x0c1226,
    surface: 0x1b2444,
    text: 0xe6ebff,
    dim: 0xa3aed0,
    line: 0x7480ad,
    accent: 0xd9a0ff,
    agent: 0x6fd3ff,
    good: 0x7fe3b0,
    warn: 0xffc266,
    bad: 0xff7d6e,
    pill_text: 0x0c1226,
    logo: [0xff7cc0, 0xdc84ec, 0xb58aff, 0x9c9eff, 0x84b9ff, 0x6fd3ff],
};

/// After Catppuccin Mocha.
pub const CATPPUCCIN: Colours = Colours {
    background: 0x1e1e2e,
    surface: 0x313244,
    text: 0xcdd6f4,
    dim: 0xa6adc8,
    line: 0x7f849c,
    accent: 0xcba6f7,
    agent: 0xf9e2af,
    good: 0xa6e3a1,
    warn: 0xfab387,
    bad: 0xf38ba8,
    pill_text: 0x1e1e2e,
    logo: [0xcba6f7, 0xd8b0e6, 0xe3bcd6, 0xebc9c8, 0xf2d5bb, 0xf9e2af],
};

/// After Gruvbox dark, with `dim`, `accent` and `bad` lighter so they can be read.
pub const GRUVBOX: Colours = Colours {
    background: 0x282828,
    surface: 0x3c3836,
    text: 0xebdbb2,
    dim: 0xbdae93,
    line: 0x928374,
    accent: 0xd3a0b2,
    agent: 0xfabd2f,
    good: 0xb8bb26,
    warn: 0xfe8019,
    bad: 0xff8272,
    pill_text: 0x282828,
    logo: [0xd3869b, 0xdb9186, 0xe39d70, 0xeba85b, 0xf2b345, 0xfabd2f],
};

/// The palettes a person can name, the default first.
pub const PALETTES: [(&str, Ink); 8] = [
    ("dark", Ink::Fixed(DARK)),
    ("light", Ink::Fixed(LIGHT)),
    ("contrast", Ink::Fixed(CONTRAST)),
    ("seoul-night", Ink::Fixed(SEOUL_NIGHT)),
    ("catppuccin", Ink::Fixed(CATPPUCCIN)),
    ("gruvbox", Ink::Fixed(GRUVBOX)),
    ("system", Ink::System),
    (NO_COLOUR, Ink::Plain),
];

/// What a person who asks for no colour and names no palette wears.
const NO_COLOUR: &str = "mono";

/// What a front end read from the person's settings, wherever it keeps them.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct UiSettings {
    pub theme: Option<String>,
    /// The person's system asks for no colour. A palette they name wins over it.
    pub no_colour: bool,
}

pub struct Interface {
    graph: Graph,
    palette: Palette,
    unknown_theme: bool,
}

impl Interface {
    /// As read back from the graph.
    pub fn palette(&self) -> &Palette {
        &self.palette
    }

    /// The settings name a palette there is not, so the default is worn.
    pub fn unknown_theme(&self) -> bool {
        self.unknown_theme
    }

    pub fn bytes(&self) -> Vec<u8> {
        format::encode(&self.graph)
    }
}

/// The palette of exactly this name.
pub fn find(name: &str) -> Option<(&'static str, Ink)> {
    PALETTES.into_iter().find(|(known, _)| *known == name)
}

pub fn compile(settings: &UiSettings) -> Interface {
    let theme = settings.theme.as_deref();
    let named = theme.and_then(find);
    let unasked = || find(NO_COLOUR).filter(|_| settings.no_colour);
    let (name, ink) = named.or_else(unasked).unwrap_or(PALETTES[0]);
    let graph = ui::build(&Palette {
        name: name.to_string(),
        ink,
    })
    .expect("a shipped palette builds: every_palette_named_is_the_one_the_graph_holds");
    let palette = ui::palette(&graph).expect("a graph just built holds its palette");
    Interface {
        graph,
        palette,
        unknown_theme: theme.is_some() && named.is_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn named(theme: &str) -> Interface {
        compile(&UiSettings {
            theme: Some(theme.into()),
            no_colour: false,
        })
    }

    #[test]
    fn every_palette_named_is_the_one_the_graph_holds() {
        for (name, ink) in PALETTES {
            let interface = named(name);
            assert!(!interface.unknown_theme(), "{name}");
            let want = Palette {
                name: name.into(),
                ink,
            };
            assert_eq!(*interface.palette(), want);
            assert_eq!(ui::palette(&interface.graph), Some(want));
        }
    }

    #[test]
    fn no_theme_is_the_default_and_an_unknown_one_is_the_default_and_said() {
        let default = compile(&UiSettings::default());
        assert_eq!(default.palette().name, "dark");
        assert!(!default.unknown_theme());
        for theme in ["", "Light", "sentinel-913"] {
            let unknown = named(theme);
            assert!(unknown.unknown_theme(), "{theme}");
            assert_eq!(unknown.bytes(), default.bytes(), "{theme}");
        }
    }

    #[test]
    fn no_colour_is_worn_unless_the_person_names_a_palette() {
        for (theme, no_colour, worn, unknown) in [
            (None, false, "dark", false),
            (None, true, "mono", false),
            (Some("light"), true, "light", false),
            (Some("dark"), true, "dark", false),
            (Some("mono"), false, "mono", false),
            (Some("sentinel-889"), true, "mono", true),
            (Some("sentinel-889"), false, "dark", true),
        ] {
            let interface = compile(&UiSettings {
                theme: theme.map(Into::into),
                no_colour,
            });
            let got = (interface.palette().name.as_str(), interface.unknown_theme());
            assert_eq!(got, (worn, unknown), "{theme:?} {no_colour}");
        }
        assert_eq!(named("mono").palette().ink, Ink::Plain);
        assert_eq!(named("system").palette().ink, Ink::System);
    }

    #[test]
    fn every_palette_has_a_name_of_its_own_that_a_settings_file_can_hold() {
        for (at, (name, ink)) in PALETTES.iter().enumerate() {
            assert!(PALETTES[at + 1..]
                .iter()
                .all(|(n, i)| n != name && i != ink));
            let fits = |b: u8| b.is_ascii_lowercase() || b == b'-';
            assert!(name.len() <= 32 && name.bytes().all(fits), "{name}");
            assert_eq!(find(name), Some((*name, *ink)));
        }
    }

    #[test]
    fn the_same_settings_give_the_same_bytes_and_they_decode_to_the_palette() {
        for (theme, _) in PALETTES {
            let bytes = named(theme).bytes();
            assert_eq!(bytes, named(theme).bytes(), "{theme}");
            let read = ui::palette(&ui::decode(&bytes).unwrap());
            assert_eq!(read.as_ref(), Some(named(theme).palette()), "{theme}");
        }
        assert_ne!(named("dark").bytes(), named("light").bytes());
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

    /// WCAG 2.0 AA: 4.5 for text, 3 for lines and the logo. `contrast` meets
    /// AAA's 7 for text, and 4.5 for the rest.
    #[test]
    fn every_palette_can_be_read() {
        assert!((contrast(0xffffff, 0x000000) - 21.0).abs() < 1e-9);
        assert!((contrast(0x767676, 0xffffff) - 4.54).abs() < 0.01);
        let mut measured = 0;
        for (name, ink) in PALETTES {
            let Ink::Fixed(p) = ink else { continue };
            measured += 1;
            let (word, mark) = match name {
                "contrast" => (7.0, 4.5),
                _ => (4.5, 3.0),
            };
            let mut pairs = vec![(p.line, p.background, mark)];
            pairs.extend(p.logo.map(|c| (c, p.background, mark)));
            for c in [p.text, p.dim, p.accent, p.agent, p.good, p.warn, p.bad] {
                pairs.push((c, p.background, word));
            }
            for c in [p.text, p.dim, p.accent] {
                pairs.push((c, p.surface, word));
            }
            for c in [p.accent, p.agent, p.warn] {
                pairs.push((p.pill_text, c, word));
            }
            for (ink, ground, least) in pairs {
                let got = contrast(ink, ground);
                assert!(got >= least, "{name}: {ink:06x} on {ground:06x}: {got}");
            }
        }
        assert_eq!(measured, 6);
    }
}
