//! The colour and glyph table (#887): the one place Maknae's colours are named.
use crate::tasking::text::SPINNER;
use maknae_proto::{BannerColor, Contrast};
use ratatui::style::{Color, Modifier, Style};
use std::ffi::OsStr;

const BACKGROUND: u32 = 0x13111c;
const SURFACE: u32 = 0x231f33;
const TEXT: u32 = 0xe9e6f2;
const DIM: u32 = 0xaaa4bd;
const LINE: u32 = 0x857ca3;
/// The person and the controls.
const ACCENT: u32 = 0xc4a1ff;
const AGENT: u32 = 0xf7cf5b;
const GOOD: u32 = 0x86dba3;
/// Needs the person.
const WARN: u32 = 0xff9f5a;
const BAD: u32 = 0xff9d97;
const PILL_TEXT: u32 = BACKGROUND;
const LOGO: [u32; 6] = [0xa97bff, 0xbd8df5, 0xd49fd8, 0xe6b1a8, 0xf2c27a, 0xfad355];

/// The levels of each channel in the 6×6×6 cube of the 256 colours.
const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Depth {
    True,
    Indexed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Look {
    pub depth: Depth,
    pub console: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Role {
    Text,
    Dim,
    Line,
    Accent,
    AccentPill,
    Agent,
    /// The agent's colour, bold.
    AgentStrong,
    AgentPill,
    Good,
    Warn,
    WarnPill,
    Bad,
    Surface,
    Logo(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Glyph {
    Prompt,
    Request,
    ReportBar,
    Note,
    Warning,
    LinkUp,
    LinkDown,
    Separator,
    Thumb,
    Track,
    Arrow,
    Down,
    Idle,
}

impl Look {
    pub(crate) fn from_env(colorterm: Option<&OsStr>, term: Option<&OsStr>) -> Look {
        let depth = match colorterm.and_then(OsStr::to_str) {
            Some("truecolor" | "24bit") => Depth::True,
            _ => Depth::Indexed,
        };
        Look {
            depth,
            console: term.is_some_and(|t| t == "linux"),
        }
    }

    pub(crate) fn style(self, role: Role) -> Style {
        let fg = |rgb| Style::new().fg(self.colour(rgb));
        let pill = |rgb| {
            let style = fg(PILL_TEXT).bg(self.colour(rgb));
            if self.console {
                style
            } else {
                style.add_modifier(Modifier::BOLD)
            }
        };
        match role {
            Role::Text => fg(TEXT).bg(self.colour(BACKGROUND)),
            Role::Dim => fg(DIM),
            Role::Line => fg(LINE),
            Role::Accent => fg(ACCENT),
            Role::AccentPill => pill(ACCENT),
            Role::Agent => fg(AGENT),
            Role::AgentStrong if self.console => fg(AGENT),
            Role::AgentStrong => fg(AGENT).add_modifier(Modifier::BOLD),
            Role::AgentPill => pill(AGENT),
            Role::Good => fg(GOOD),
            Role::Warn => fg(WARN),
            Role::WarnPill => pill(WARN),
            Role::Bad => fg(BAD),
            Role::Surface => fg(TEXT).bg(self.colour(SURFACE)),
            Role::Logo(at) => fg(LOGO[usize::from(at).min(LOGO.len() - 1)]),
        }
    }

    pub(crate) fn glyph(self, glyph: Glyph) -> &'static str {
        let (drawn, console) = match glyph {
            Glyph::Prompt => ("❯ ", "> "),
            Glyph::Request => ("┃ ", "> "),
            Glyph::ReportBar => ("│ ", "│ "),
            Glyph::Note => ("· ", "· "),
            Glyph::Warning => ("! ", "! "),
            Glyph::LinkUp => ("●", "•"),
            Glyph::LinkDown => ("▲", "▲"),
            Glyph::Separator => ("│", "│"),
            Glyph::Thumb => ("┃", "█"),
            Glyph::Track => ("│", "│"),
            Glyph::Arrow => ("→", ">"),
            Glyph::Down => ("↓ ", ""),
            Glyph::Idle => ("·", "·"),
        };
        if self.console {
            console
        } else {
            drawn
        }
    }

    /// The spinner frame as drawn; a console has none of its characters.
    pub(crate) fn spinner(self, frame: char) -> &'static str {
        SPINNER
            .into_iter()
            .find(|drawn| !self.console && drawn.starts_with(frame))
            .unwrap_or("*")
    }

    /// The operator's banner in the operator's colour, or reverse video.
    pub(crate) fn banner(self, color: Option<BannerColor>) -> Style {
        let Some(color) = color else {
            return Style::new()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::REVERSED);
        };
        let background = match color {
            BannerColor::Black => Color::Black,
            BannerColor::Red => Color::Red,
            BannerColor::Green => Color::Green,
            BannerColor::Yellow => Color::Yellow,
            BannerColor::Blue => Color::Blue,
            BannerColor::Magenta => Color::Magenta,
            BannerColor::Cyan => Color::Cyan,
            // Ratatui's `White` is the bright one.
            BannerColor::White => Color::Gray,
            BannerColor::Rgb(r, g, b) => Color::Rgb(r, g, b),
        };
        let text = match color.contrast() {
            Contrast::BlackText => Color::Black,
            Contrast::WhiteText => Color::White,
        };
        Style::new().fg(text).bg(background)
    }

    fn colour(self, rgb: u32) -> Color {
        match self.depth {
            Depth::True => Color::from_u32(rgb),
            Depth::Indexed => Color::Indexed(nearest(rgb)),
        }
    }
}

/// The colour of a 256-colour `index` from 16 on: the cube, then the greys.
fn palette(index: u8) -> [u8; 3] {
    match index.checked_sub(232) {
        Some(grey) => [8 + 10 * grey; 3],
        None => {
            let at = index - 16;
            [at / 36, at / 6 % 6, at % 6].map(|level| CUBE[usize::from(level)])
        }
    }
}

/// The nearest index from 16 on; the first 16 are whatever the terminal made them.
fn nearest(rgb: u32) -> u8 {
    let [_, red, green, blue] = rgb.to_be_bytes();
    let distance = |index: &u8| -> u32 {
        palette(*index)
            .into_iter()
            .zip([red, green, blue])
            .map(|(a, b)| u32::from(a.abs_diff(b)).pow(2))
            .sum()
    };
    (16..=u8::MAX).min_by_key(distance).unwrap_or(16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRUE: Look = Look {
        depth: Depth::True,
        console: false,
    };
    const CONSOLE: Look = Look {
        depth: Depth::Indexed,
        console: true,
    };

    const ROLES: [Role; 19] = [
        Role::Text,
        Role::Dim,
        Role::Line,
        Role::Accent,
        Role::AccentPill,
        Role::Agent,
        Role::AgentStrong,
        Role::AgentPill,
        Role::Good,
        Role::Warn,
        Role::WarnPill,
        Role::Bad,
        Role::Surface,
        Role::Logo(0),
        Role::Logo(1),
        Role::Logo(2),
        Role::Logo(3),
        Role::Logo(4),
        Role::Logo(5),
    ];
    /// Each glyph, as drawn and on a console.
    const GLYPHS: [(Glyph, &str, &str); 13] = [
        (Glyph::Prompt, "❯ ", "> "),
        (Glyph::Request, "┃ ", "> "),
        (Glyph::ReportBar, "│ ", "│ "),
        (Glyph::Note, "· ", "· "),
        (Glyph::Warning, "! ", "! "),
        (Glyph::LinkUp, "●", "•"),
        (Glyph::LinkDown, "▲", "▲"),
        (Glyph::Separator, "│", "│"),
        (Glyph::Thumb, "┃", "█"),
        (Glyph::Track, "│", "│"),
        (Glyph::Arrow, "→", ">"),
        (Glyph::Down, "↓ ", ""),
        (Glyph::Idle, "·", "·"),
    ];

    fn look(colorterm: Option<&str>, term: Option<&str>) -> Look {
        Look::from_env(colorterm.map(OsStr::new), term.map(OsStr::new))
    }

    fn rgb(value: u32) -> Option<Color> {
        Some(Color::from_u32(value))
    }

    #[test]
    fn only_truecolor_or_24bit_asks_for_24_bit_colour() {
        for (colorterm, depth) in [
            (None, Depth::Indexed),
            (Some(""), Depth::Indexed),
            (Some("truecolor"), Depth::True),
            (Some("24bit"), Depth::True),
            (Some("256color"), Depth::Indexed),
        ] {
            assert_eq!(look(colorterm, None).depth, depth, "{colorterm:?}");
        }
    }

    #[test]
    fn term_linux_is_the_console() {
        for (term, console) in [
            (None, false),
            (Some(""), false),
            (Some("linux"), true),
            (Some("linux-16color"), false),
            (Some("xterm-256color"), false),
        ] {
            assert_eq!(look(None, term).console, console, "{term:?}");
        }
    }

    #[test]
    fn a_colour_maps_to_its_nearest_of_the_256() {
        assert_eq!(nearest(0x000000), 16);
        assert_eq!(nearest(0xffffff), 231);
        // Grey 244 is exactly 0x80; the cube's nearest, 0x87, is not.
        assert_eq!(nearest(0x808080), 244);
        // c4a1ff is nearest the cube's (215, 175, 255): 16 + 36*4 + 6*3 + 5.
        // f7cf5b is nearest (255, 215, 95): 16 + 36*5 + 6*4 + 1.
        let indexed = Look {
            depth: Depth::Indexed,
            console: false,
        };
        assert_eq!(indexed.style(Role::Accent).fg, Some(Color::Indexed(183)));
        assert_eq!(indexed.style(Role::Agent).fg, Some(Color::Indexed(221)));
        assert_eq!(TRUE.style(Role::Accent).fg, rgb(0xc4a1ff));
    }

    #[test]
    fn a_role_takes_its_colour_and_a_pill_puts_it_behind_bold_dark_text() {
        for (role, colour) in [
            (Role::Dim, 0xaaa4bd),
            (Role::Line, 0x857ca3),
            (Role::Accent, 0xc4a1ff),
            (Role::Agent, 0xf7cf5b),
            (Role::Good, 0x86dba3),
            (Role::Warn, 0xff9f5a),
            (Role::Bad, 0xff9d97),
            (Role::Logo(0), 0xa97bff),
            (Role::Logo(1), 0xbd8df5),
            (Role::Logo(2), 0xd49fd8),
            (Role::Logo(3), 0xe6b1a8),
            (Role::Logo(4), 0xf2c27a),
            (Role::Logo(5), 0xfad355),
            (Role::Logo(6), 0xfad355),
        ] {
            let style = TRUE.style(role);
            assert_eq!((style.fg, style.bg), (rgb(colour), None), "{role:?}");
            assert!(style.add_modifier.is_empty(), "{role:?}");
        }
        for (role, colour) in [(Role::Text, 0x13111c), (Role::Surface, 0x231f33)] {
            let style = TRUE.style(role);
            assert_eq!((style.fg, style.bg), (rgb(0xe9e6f2), rgb(colour)));
            assert!(style.add_modifier.is_empty(), "{role:?}");
        }
        for (role, colour) in [
            (Role::AccentPill, 0xc4a1ff),
            (Role::AgentPill, 0xf7cf5b),
            (Role::WarnPill, 0xff9f5a),
        ] {
            let style = TRUE.style(role);
            assert_eq!((style.fg, style.bg), (rgb(0x13111c), rgb(colour)));
            assert_eq!(style.add_modifier, Modifier::BOLD, "{role:?}");
        }
        let strong = TRUE.style(Role::AgentStrong);
        assert_eq!((strong.fg, strong.bg), (rgb(0xf7cf5b), None));
        assert_eq!(strong.add_modifier, Modifier::BOLD);
        let console = CONSOLE.style(Role::AgentStrong);
        assert_eq!(console, CONSOLE.style(Role::Agent));
    }

    #[test]
    fn each_glyph_has_its_normal_and_console_form() {
        for (glyph, normal, console) in GLYPHS {
            assert_eq!(TRUE.glyph(glyph), normal, "{glyph:?}");
            assert_eq!(CONSOLE.glyph(glyph), console, "{glyph:?}");
        }
        for frame in SPINNER {
            let c = frame.chars().next().unwrap();
            assert_eq!(TRUE.spinner(c), frame);
            assert_eq!(CONSOLE.spinner(c), "*");
        }
    }

    #[test]
    fn the_console_look_has_no_bold_and_none_of_the_refused_glyphs() {
        for role in ROLES {
            let modifier = CONSOLE.style(role).add_modifier;
            assert!(
                !modifier.intersects(Modifier::BOLD | Modifier::ITALIC),
                "{role:?}"
            );
        }
        let refused = |c: char| "✦✧❯→".contains(c) || ('\u{2800}'..='\u{28ff}').contains(&c);
        for (glyph, ..) in GLYPHS {
            assert!(!CONSOLE.glyph(glyph).contains(refused), "{glyph:?}");
        }
        for frame in SPINNER {
            let c = frame.chars().next().unwrap();
            assert!(!CONSOLE.spinner(c).contains(refused), "{frame}");
        }
    }

    #[test]
    fn a_banner_takes_its_own_colour_and_contrasting_text_and_none_is_reversed() {
        for (color, bg, fg) in [
            (BannerColor::Black, Color::Black, Color::White),
            (BannerColor::Red, Color::Red, Color::White),
            (BannerColor::Green, Color::Green, Color::Black),
            (BannerColor::Yellow, Color::Yellow, Color::Black),
            (BannerColor::Blue, Color::Blue, Color::White),
            (BannerColor::Magenta, Color::Magenta, Color::White),
            (BannerColor::Cyan, Color::Cyan, Color::Black),
            (BannerColor::White, Color::Gray, Color::Black),
            (
                BannerColor::Rgb(255, 255, 255),
                Color::Rgb(255, 255, 255),
                Color::Black,
            ),
            (
                BannerColor::Rgb(0, 0, 128),
                Color::Rgb(0, 0, 128),
                Color::White,
            ),
        ] {
            for look in [TRUE, CONSOLE] {
                let style = look.banner(Some(color));
                assert_eq!((style.bg, style.fg), (Some(bg), Some(fg)), "{color:?}");
                assert!(style.add_modifier.is_empty(), "{color:?}");
            }
        }
        for look in [TRUE, CONSOLE] {
            let style = look.banner(None);
            assert_eq!(
                (style.bg, style.fg),
                (Some(Color::Reset), Some(Color::Reset))
            );
            assert_eq!(style.add_modifier, Modifier::REVERSED);
        }
    }
}
