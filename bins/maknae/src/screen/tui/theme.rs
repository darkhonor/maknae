//! What each role is drawn in, from the interface graph's colours (#913), and the glyph table.
use crate::screen::markdown::{Face, Marks, Tone};
use crate::tasking::text::SPINNER;
use maknae_client::ui::{Colours, Ink};
use maknae_proto::{BannerColor, BannerSpec, Contrast};
use ratatui::style::{Color, Modifier, Style};
use std::ffi::OsStr;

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
    pub ink: Ink,
}

/// What the environment says of the terminal and of colour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Env {
    depth: Depth,
    console: bool,
    pub no_colour: bool,
}

impl Env {
    pub(crate) fn read() -> Env {
        let var = |name| std::env::var_os(name);
        Env::of(
            var("COLORTERM").as_deref(),
            var("TERM").as_deref(),
            var("NO_COLOR").as_deref(),
        )
    }

    pub(crate) fn of(
        colorterm: Option<&OsStr>,
        term: Option<&OsStr>,
        no_color: Option<&OsStr>,
    ) -> Env {
        let depth = match colorterm.and_then(OsStr::to_str) {
            Some("truecolor" | "24bit") => Depth::True,
            _ => Depth::Indexed,
        };
        Env {
            depth,
            console: term.is_some_and(|t| t == "linux"),
            no_colour: no_color.is_some_and(|v| !v.is_empty()),
        }
    }

    pub(crate) fn look(self, ink: Ink) -> Look {
        Look {
            depth: self.depth,
            console: self.console,
            ink,
        }
    }
}

/// A palette's colours by name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hue {
    Background,
    Surface,
    Text,
    Dim,
    Line,
    Accent,
    Agent,
    Good,
    Warn,
    Bad,
    PillText,
    Logo(u8),
}

/// One of a console's 16 colours once Maknae has loaded them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Slot {
    Of(Hue),
    Banner,
    BannerText,
}

/// A console draws a background only from the first eight.
const SLOTS: [(Color, Slot); 16] = [
    (Color::Black, Slot::Of(Hue::Background)),
    (Color::Red, Slot::Banner),
    (Color::Green, Slot::Of(Hue::Good)),
    (Color::Yellow, Slot::Of(Hue::Agent)),
    (Color::Blue, Slot::Of(Hue::Surface)),
    (Color::Magenta, Slot::Of(Hue::Accent)),
    (Color::Cyan, Slot::Of(Hue::Warn)),
    (Color::Gray, Slot::Of(Hue::Text)),
    (Color::DarkGray, Slot::Of(Hue::Line)),
    (Color::LightRed, Slot::Of(Hue::Bad)),
    (Color::LightGreen, Slot::Of(Hue::Dim)),
    (Color::LightYellow, Slot::Of(Hue::Logo(1))),
    (Color::LightBlue, Slot::Of(Hue::Logo(2))),
    (Color::LightMagenta, Slot::Of(Hue::Logo(3))),
    (Color::LightCyan, Slot::BannerText),
    (Color::White, Slot::Of(Hue::PillText)),
];

fn slot(hue: Hue) -> Color {
    let held = match hue {
        Hue::Logo(0) => Hue::Accent,
        Hue::Logo(4..) => Hue::Agent,
        hue => hue,
    };
    drawn_in(Slot::Of(held))
}

fn drawn_in(slot: Slot) -> Color {
    let found = SLOTS.iter().find(|(_, holds)| *holds == slot);
    found.map_or(Color::Reset, |(colour, _)| *colour)
}

fn rgb(c: Colours, hue: Hue) -> u32 {
    match hue {
        Hue::Background => c.background,
        Hue::Surface => c.surface,
        Hue::Text => c.text,
        Hue::Dim => c.dim,
        Hue::Line => c.line,
        Hue::Accent => c.accent,
        Hue::Agent => c.agent,
        Hue::Good => c.good,
        Hue::Warn => c.warn,
        Hue::Bad => c.bad,
        Hue::PillText => c.pill_text,
        Hue::Logo(at) => c.logo[usize::from(at).min(c.logo.len() - 1)],
    }
}

/// What a console shows a banner colour in before anything is loaded.
fn standard(color: BannerColor) -> u32 {
    match color {
        BannerColor::Black => 0x000000,
        BannerColor::Red => 0xaa0000,
        BannerColor::Green => 0x00aa00,
        BannerColor::Yellow => 0xaa5500,
        BannerColor::Blue => 0x0000aa,
        BannerColor::Magenta => 0xaa00aa,
        BannerColor::Cyan => 0x00aaaa,
        BannerColor::White => 0xaaaaaa,
        BannerColor::Rgb(r, g, b) => u32::from_be_bytes([0, r, g, b]),
    }
}

/// The background of a 24-bit colour's hue that a console has with no palette
/// loaded: it keeps one bit a channel itself, so a dark colour turns black.
fn console_ground(color: BannerColor) -> BannerColor {
    let BannerColor::Rgb(r, g, b) = color else {
        return color;
    };
    let [r, g, b] = [r, g, b].map(i32::from);
    let most = r.max(g).max(b);
    let spread = most - r.min(g).min(b);
    if most < 0x30 {
        return BannerColor::Black;
    }
    if 4 * spread < most {
        return match most < 0x55 {
            true => BannerColor::Black,
            false => BannerColor::White,
        };
    }
    let degrees = match most {
        m if m == r => (60 * (g - b)).div_euclid(spread),
        m if m == g => 120 + (60 * (b - r)).div_euclid(spread),
        _ => 240 + (60 * (r - g)).div_euclid(spread),
    };
    match degrees.rem_euclid(360) {
        15..75 => BannerColor::Yellow,
        75..150 => BannerColor::Green,
        150..215 => BannerColor::Cyan,
        215..255 => BannerColor::Blue,
        255..330 => BannerColor::Magenta,
        _ => BannerColor::Red,
    }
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
    /// A glint on the lightstick, over the logo's last colour.
    Glint,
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
    Thumb,
    Track,
    Arrow,
    Down,
    Idle,
}

impl Look {
    /// The palette a console has to be given first, when this look is one.
    fn loaded(self) -> Option<Colours> {
        match self.ink {
            Ink::Fixed(colours) if self.console => Some(colours),
            Ink::Fixed(_) | Ink::System | Ink::Plain => None,
        }
    }

    /// What loads this look's colours into a console, the operator's banner
    /// keeping its own; `None` when it needs none.
    pub(crate) fn console_load(self, banner: Option<&BannerSpec>) -> Option<Vec<u8>> {
        let colours = self.loaded()?;
        let (ground, ink) = match banner.and_then(|spec| spec.color) {
            Some(color) => {
                let ground = standard(color);
                let [_, r, g, b] = ground.to_be_bytes();
                match BannerColor::Rgb(r, g, b).contrast() {
                    Contrast::BlackText => (ground, 0x000000),
                    Contrast::WhiteText => (ground, 0xffffff),
                }
            }
            None => (standard(BannerColor::White), 0x000000),
        };
        let mut load = String::new();
        for (at, (_, slot)) in SLOTS.into_iter().enumerate() {
            let rgb = match slot {
                Slot::Of(hue) => rgb(colours, hue),
                Slot::Banner => ground,
                Slot::BannerText => ink,
            };
            load.push_str(&format!("\x1b]P{at:x}{rgb:06x}"));
        }
        Some(load.into_bytes())
    }

    pub(crate) fn style(self, role: Role) -> Style {
        let fg = |hue| Style::new().fg(self.hue(hue));
        let on = |ground| fg(Hue::Text).bg(self.hue(ground));
        let fixed = matches!(self.ink, Ink::Fixed(_));
        let quiet = |hue| match fixed {
            true => fg(hue),
            false => fg(hue).add_modifier(Modifier::DIM),
        };
        let strong = |style: Style| match self.console {
            true => style,
            false => style.add_modifier(Modifier::BOLD),
        };
        let pill = |hue| {
            strong(match fixed {
                true => fg(Hue::PillText).bg(self.hue(hue)),
                false => fg(hue).add_modifier(Modifier::REVERSED),
            })
        };
        match role {
            Role::Text => on(Hue::Background),
            Role::Dim => quiet(Hue::Dim),
            Role::Line => quiet(Hue::Line),
            Role::Accent => fg(Hue::Accent),
            Role::AccentPill => pill(Hue::Accent),
            Role::Agent => fg(Hue::Agent),
            Role::AgentStrong => strong(fg(Hue::Agent)),
            Role::AgentPill => pill(Hue::Agent),
            Role::Good => fg(Hue::Good),
            Role::Warn => fg(Hue::Warn),
            Role::WarnPill => pill(Hue::Warn),
            Role::Bad => fg(Hue::Bad),
            Role::Surface => on(Hue::Surface),
            Role::Glint => pill(Hue::Logo(5)),
            Role::Logo(at) => fg(Hue::Logo(at)),
        }
    }

    /// What a report's formatting must leave as typed on this terminal.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the session gives the page its marks with it from #888's next change"
        )
    )]
    pub(crate) fn marks(self) -> Marks {
        Marks {
            console: self.console,
            surface: matches!(self.ink, Ink::Fixed(_)),
            plain: self.ink == Ink::Plain,
        }
    }

    /// A report's `face` over the role `base` its row is drawn in.
    pub(crate) fn face(self, face: Face, base: Role) -> Style {
        let mut style = self.style(base);
        let tone = match face.tone {
            Tone::Text => None,
            Tone::Dim => Some(Role::Dim),
            Tone::Line => Some(Role::Line),
            Tone::Code | Tone::Added => Some(Role::Good),
            Tone::Removed => Some(Role::Bad),
        };
        if let Some(role) = tone {
            let toned = self.style(role);
            style.fg = toned.fg;
            style = style.add_modifier(toned.add_modifier);
        }
        if face.code {
            style.bg = self.style(Role::Surface).bg;
        }
        for (on, modifier) in [
            (face.bold, Modifier::BOLD),
            (face.italic, Modifier::ITALIC),
            (face.underline, Modifier::UNDERLINED),
        ] {
            if on && !self.console {
                style = style.add_modifier(modifier);
            }
        }
        style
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
        if self.loaded().is_some() {
            return Style::new()
                .fg(drawn_in(Slot::BannerText))
                .bg(drawn_in(Slot::Banner));
        }
        let Some(color) = color else {
            return Style::new()
                .fg(Color::Reset)
                .bg(Color::Reset)
                .add_modifier(Modifier::REVERSED);
        };
        let color = match self.console {
            true => console_ground(color),
            false => color,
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

    fn hue(self, hue: Hue) -> Color {
        match self.ink {
            Ink::Fixed(_) if self.console => slot(hue),
            Ink::Fixed(colours) => match self.depth {
                Depth::True => Color::from_u32(rgb(colours, hue)),
                Depth::Indexed => Color::Indexed(nearest(rgb(colours, hue))),
            },
            Ink::System => match hue {
                Hue::Accent | Hue::Logo(..=2) => Color::Magenta,
                Hue::Agent | Hue::Logo(3..) => Color::Cyan,
                Hue::Good => Color::Green,
                Hue::Warn => Color::Yellow,
                Hue::Bad => Color::Red,
                Hue::Background
                | Hue::Surface
                | Hue::Text
                | Hue::Dim
                | Hue::Line
                | Hue::PillText => Color::Reset,
            },
            Ink::Plain => Color::Reset,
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
    use maknae_client::ui::{DARK, LIGHT, PALETTES};

    const TRUE: Look = Look {
        depth: Depth::True,
        console: false,
        ink: Ink::Fixed(DARK),
    };
    const CONSOLE: Look = Look {
        depth: Depth::Indexed,
        console: true,
        ink: Ink::Fixed(DARK),
    };

    const ROLES: [Role; 20] = [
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
        Role::Glint,
    ];
    /// Each glyph, as drawn and on a console.
    const GLYPHS: [(Glyph, &str, &str); 12] = [
        (Glyph::Prompt, "❯ ", "> "),
        (Glyph::Request, "┃ ", "> "),
        (Glyph::ReportBar, "│ ", "│ "),
        (Glyph::Note, "· ", "· "),
        (Glyph::Warning, "! ", "! "),
        (Glyph::LinkUp, "●", "•"),
        (Glyph::LinkDown, "▲", "▲"),
        (Glyph::Thumb, "┃", "█"),
        (Glyph::Track, "│", "│"),
        (Glyph::Arrow, "→", ">"),
        (Glyph::Down, "↓ ", ""),
        (Glyph::Idle, "·", "·"),
    ];

    fn look(colorterm: Option<&str>, term: Option<&str>) -> Look {
        Env::of(colorterm.map(OsStr::new), term.map(OsStr::new), None).look(Ink::Fixed(DARK))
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
            ..TRUE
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
            (Role::Glint, 0xfad355),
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
            for look in off_a_loaded_console().into_iter().filter(|l| !l.console) {
                let style = look.banner(Some(color));
                assert_eq!((style.bg, style.fg), (Some(bg), Some(fg)), "{color:?}");
                assert!(style.add_modifier.is_empty(), "{color:?}");
            }
        }
        for look in off_a_loaded_console() {
            let style = look.banner(None);
            assert_eq!(
                (style.bg, style.fg),
                (Some(Color::Reset), Some(Color::Reset))
            );
            assert_eq!(style.add_modifier, Modifier::REVERSED);
        }
    }

    fn luminance(rgb: [u8; 3]) -> f64 {
        let [r, g, b] = rgb.map(|c| {
            let c = f64::from(c) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    /// The 256 colours move each colour, so they are measured as drawn.
    #[test]
    fn every_palette_can_still_be_read_and_told_apart_in_256_colours() {
        for (name, ink) in PALETTES
            .into_iter()
            .filter(|(_, ink)| matches!(ink, Ink::Fixed(_)))
        {
            let look = Look {
                depth: Depth::Indexed,
                ink,
                ..TRUE
            };
            let drawn = |colour: Option<Color>| match colour {
                Some(Color::Indexed(index)) => palette(index),
                other => panic!("{other:?}"),
            };
            let ink = |role| drawn(look.style(role).fg);
            let (ground, surface) = (
                drawn(look.style(Role::Text).bg),
                drawn(look.style(Role::Surface).bg),
            );
            let words = [Role::Text, Role::Dim, Role::Accent];
            let marks = [Role::Accent, Role::Agent, Role::Good, Role::Warn, Role::Bad];
            for role in words.into_iter().chain(marks) {
                let got = contrast(ink(role), ground);
                assert!(got >= 4.5, "{name} {role:?}: {got}");
            }
            for role in words {
                let got = contrast(ink(role), surface);
                assert!(got >= 4.5, "{name} {role:?} on the bottom row: {got}");
            }
            for role in [Role::AccentPill, Role::AgentPill, Role::WarnPill] {
                let got = contrast(ink(role), drawn(look.style(role).bg));
                assert!(got >= 4.5, "{name} {role:?}: {got}");
            }
            for role in (0..6).map(Role::Logo).chain([Role::Line]) {
                let got = contrast(ink(role), ground);
                assert!(got >= 3.0, "{name} {role:?}: {got}");
            }
            for (i, a) in marks.into_iter().enumerate() {
                for b in &marks[i + 1..] {
                    assert_ne!(ink(a), ink(*b), "{name} {a:?} {b:?}");
                }
            }
        }
    }

    /// Every palette on a terminal, and those a console is not given.
    fn off_a_loaded_console() -> Vec<Look> {
        let on = |console| {
            PALETTES.map(|(_, ink)| Look {
                console,
                ink,
                ..TRUE
            })
        };
        let bare = on(true).into_iter().filter(|look| look.loaded().is_none());
        on(false).into_iter().chain(bare).collect()
    }

    #[test]
    fn no_color_counts_only_when_it_is_set_to_something() {
        for (value, no_colour) in [(None, false), (Some(""), false), (Some("1"), true)] {
            let env = Env::of(None, None, value.map(OsStr::new));
            assert_eq!(env.no_colour, no_colour, "{value:?}");
        }
    }

    #[test]
    fn mono_sets_no_colour_and_system_only_the_terminals_own() {
        let look = |ink| Look { ink, ..TRUE };
        for role in ROLES {
            let plain = look(Ink::Plain).style(role);
            for colour in [plain.fg, plain.bg].into_iter().flatten() {
                assert_eq!(colour, Color::Reset, "{role:?}");
            }
            let system = look(Ink::System).style(role);
            for colour in [system.fg, system.bg].into_iter().flatten() {
                let own = !matches!(colour, Color::Rgb(..) | Color::Indexed(_));
                assert!(own, "{role:?}: {colour:?}");
            }
        }
        let marks = [Role::Accent, Role::Agent, Role::Good, Role::Warn, Role::Bad];
        let system = marks.map(|role| look(Ink::System).style(role).fg);
        use Color::{Cyan, Green, Magenta, Red, Yellow};
        assert_eq!(system, [Magenta, Cyan, Green, Yellow, Red].map(Some));
        let logo = (0..6).map(|at| look(Ink::System).style(Role::Logo(at)).fg);
        let want = [Magenta, Magenta, Magenta, Cyan, Cyan, Cyan].map(Some);
        assert!(logo.eq(want));
        for ink in [Ink::System, Ink::Plain] {
            for role in [Role::AccentPill, Role::AgentPill, Role::WarnPill] {
                let pill = look(ink).style(role).add_modifier;
                assert_eq!(pill, Modifier::REVERSED | Modifier::BOLD, "{role:?}");
            }
            for role in [Role::Dim, Role::Line] {
                assert_eq!(look(ink).style(role).add_modifier, Modifier::DIM);
            }
            for role in [Role::Text, Role::Surface] {
                assert!(look(ink).style(role).add_modifier.is_empty());
            }
        }
    }

    /// Every palette, on a terminal and on a console.
    fn every_look() -> Vec<Look> {
        let on = |console| {
            PALETTES.map(|(_, ink)| Look {
                console,
                ink,
                ..TRUE
            })
        };
        on(false).into_iter().chain(on(true)).collect()
    }

    #[test]
    fn a_face_takes_its_tone_from_the_roles_and_its_marks_off_a_console() {
        for look in every_look() {
            for base in [Role::Text, Role::AgentStrong] {
                let under = look.style(base);
                let plain = Face::default();
                assert_eq!(look.face(plain, base), under, "{look:?} {base:?}");
                for (tone, role) in [
                    (Tone::Dim, Role::Dim),
                    (Tone::Line, Role::Line),
                    (Tone::Code, Role::Good),
                    (Tone::Added, Role::Good),
                    (Tone::Removed, Role::Bad),
                ] {
                    let toned = look.face(Face { tone, ..plain }, base);
                    let of = look.style(role);
                    assert_eq!(
                        (toned.fg, toned.bg, toned.add_modifier),
                        (of.fg, under.bg, under.add_modifier | of.add_modifier),
                        "{look:?} {base:?} {tone:?}"
                    );
                }
                let code = look.face(
                    Face {
                        code: true,
                        ..plain
                    },
                    base,
                );
                let surface = look.style(Role::Surface).bg;
                assert_eq!(
                    (code.fg, code.bg, code.add_modifier),
                    (under.fg, surface, under.add_modifier),
                    "{look:?} {base:?}"
                );
                for (face, modifier) in [
                    (
                        Face {
                            bold: true,
                            ..plain
                        },
                        Modifier::BOLD,
                    ),
                    (
                        Face {
                            italic: true,
                            ..plain
                        },
                        Modifier::ITALIC,
                    ),
                    (
                        Face {
                            underline: true,
                            ..plain
                        },
                        Modifier::UNDERLINED,
                    ),
                ] {
                    let marked = look.face(face, base);
                    let want = match look.console {
                        true => under.add_modifier,
                        false => under.add_modifier | modifier,
                    };
                    assert_eq!(marked.add_modifier, want, "{look:?} {base:?} {face:?}");
                    assert_eq!((marked.fg, marked.bg), (under.fg, under.bg));
                }
            }
        }
    }

    #[test]
    fn a_report_keeps_the_marks_its_terminal_cannot_show() {
        let mut shown = Vec::new();
        for look in every_look() {
            let marks = look.marks();
            assert_eq!(marks.console, look.console, "{look:?}");
            assert_eq!(marks.surface, matches!(look.ink, Ink::Fixed(_)), "{look:?}");
            assert_eq!(marks.plain, look.ink == Ink::Plain, "{look:?}");
            shown.push(marks);
        }
        assert!(shown.iter().any(|m| m.console && m.surface));
        assert!(shown.iter().any(|m| !m.surface && !m.plain));
    }

    /// What a console shows a colour in once `load` is written to it.
    fn shown(load: &[u8], colour: Option<Color>) -> u32 {
        let at = SLOTS.iter().position(|(slot, _)| Some(*slot) == colour);
        let at = at.unwrap_or_else(|| panic!("{colour:?} is not one of the 16"));
        let load = std::str::from_utf8(load).unwrap();
        let slots: Vec<&str> = load.split("\x1b]P").skip(1).collect();
        assert_eq!(slots.len(), 16);
        let (slot, rgb) = slots[at].split_at(1);
        assert_eq!(usize::from_str_radix(slot, 16).unwrap(), at);
        assert_eq!(rgb.len(), 6);
        u32::from_str_radix(rgb, 16).unwrap()
    }

    #[test]
    fn a_console_shows_each_fixed_palette_in_its_own_colours() {
        let mut loaded = 0;
        for (name, ink) in PALETTES {
            let on = |console| Look {
                console,
                ink,
                ..TRUE
            };
            assert_eq!(on(false).console_load(None), None, "{name}");
            let Some(load) = on(true).console_load(None) else {
                assert!(matches!(ink, Ink::System | Ink::Plain), "{name}");
                continue;
            };
            loaded += 1;
            for role in ROLES {
                let (console, exact) = (on(true).style(role), on(false).style(role));
                // The logo's ends are the accent and the agent there.
                let ends = [
                    (Role::Logo(0), Role::Accent),
                    (Role::Logo(4), Role::Agent),
                    (Role::Logo(5), Role::Agent),
                    (Role::Glint, Role::AgentPill),
                ];
                let end = ends.iter().find(|(logo, _)| *logo == role);
                let exact = end.map_or(exact, |(_, as_role)| on(false).style(*as_role));
                assert_eq!(rgb(shown(&load, console.fg)), exact.fg, "{name} {role:?}");
                let ground = console.bg.map(|bg| {
                    let first_eight = SLOTS[..8].iter().any(|(slot, _)| *slot == bg);
                    assert!(first_eight, "{name} {role:?}: {bg:?}");
                    rgb(shown(&load, Some(bg))).unwrap()
                });
                assert_eq!(ground, exact.bg, "{name} {role:?}");
            }
        }
        assert_eq!(loaded, 6);
    }

    #[test]
    fn a_console_given_a_palette_keeps_the_operators_banner_colours() {
        for (color, ground, ink) in [
            (Some(BannerColor::Black), 0x000000, 0xffffff),
            (Some(BannerColor::Red), 0xaa0000, 0xffffff),
            (Some(BannerColor::Green), 0x00aa00, 0x000000),
            (Some(BannerColor::Yellow), 0xaa5500, 0xffffff),
            (Some(BannerColor::Blue), 0x0000aa, 0xffffff),
            (Some(BannerColor::Magenta), 0xaa00aa, 0xffffff),
            (Some(BannerColor::Cyan), 0x00aaaa, 0x000000),
            (Some(BannerColor::White), 0xaaaaaa, 0x000000),
            (Some(BannerColor::Rgb(0, 0, 128)), 0x000080, 0xffffff),
            (None, 0xaaaaaa, 0x000000),
        ] {
            let spec = BannerSpec {
                text: "TEST BANNER 889".into(),
                color,
            };
            let load = CONSOLE.console_load(Some(&spec)).unwrap();
            let style = CONSOLE.banner(color);
            assert_eq!(shown(&load, style.bg), ground, "{color:?}");
            assert_eq!(shown(&load, style.fg), ink, "{color:?}");
            assert!(SLOTS[..8].iter().any(|(slot, _)| Some(*slot) == style.bg));
            assert!(style.add_modifier.is_empty(), "{color:?}");
        }
    }

    #[test]
    fn a_bare_console_shows_a_banner_in_the_colour_of_its_hue() {
        let bare: Vec<Look> = off_a_loaded_console()
            .into_iter()
            .filter(|look| look.console)
            .collect();
        assert_eq!(bare.len(), 2);
        let of = |hex| {
            let [_, r, g, b] = u32::to_be_bytes(hex);
            BannerColor::Rgb(r, g, b)
        };
        for (color, bg, fg) in [
            (BannerColor::Green, Color::Green, Color::Black),
            (BannerColor::Yellow, Color::Yellow, Color::Black),
            (of(0x007a33), Color::Green, Color::Black),
            (of(0x7f7f7f), Color::Gray, Color::Black),
            (of(0x0078d7), Color::Cyan, Color::Black),
            (of(0xc8102e), Color::Red, Color::White),
            (of(0xff4444), Color::Red, Color::White),
            (of(0xf44336), Color::Red, Color::White),
            (of(0xffaaaa), Color::Red, Color::White),
            (of(0x502b85), Color::Magenta, Color::White),
            (of(0xff8c00), Color::Yellow, Color::Black),
            (of(0xfce83a), Color::Yellow, Color::Black),
            (of(0xffff00), Color::Yellow, Color::Black),
            (of(0x00ff00), Color::Green, Color::Black),
            (of(0x00ffff), Color::Cyan, Color::Black),
            (of(0x0000ff), Color::Blue, Color::White),
            (of(0xff00ff), Color::Magenta, Color::White),
            (of(0x003a10), Color::Green, Color::Black),
            (of(0x0d1117), Color::Black, Color::White),
            (of(0x1a1a2e), Color::Black, Color::White),
            (of(0x00002f), Color::Black, Color::White),
            (of(0x000030), Color::Blue, Color::White),
            (of(0x404040), Color::Black, Color::White),
            (of(0x545454), Color::Black, Color::White),
            (of(0x555555), Color::Gray, Color::Black),
            (of(0xffe0e0), Color::Gray, Color::Black),
            (of(0x604860), Color::Magenta, Color::White),
            (of(0x604960), Color::Gray, Color::Black),
            (of(0x000000), Color::Black, Color::White),
            (of(0xff4000), Color::Yellow, Color::Black),
            (of(0xff3f00), Color::Red, Color::White),
            (of(0xbfff00), Color::Green, Color::Black),
            (of(0xc0ff00), Color::Yellow, Color::Black),
            (of(0x00ff80), Color::Cyan, Color::Black),
            (of(0x00ff7f), Color::Green, Color::Black),
            (of(0x006aff), Color::Blue, Color::White),
            (of(0x006bff), Color::Cyan, Color::Black),
            (of(0x4000ff), Color::Magenta, Color::White),
            (of(0x3f00ff), Color::Blue, Color::White),
            (of(0xff007f), Color::Red, Color::White),
            (of(0xff0080), Color::Magenta, Color::White),
        ] {
            for look in &bare {
                let style = look.banner(Some(color));
                assert_eq!((style.bg, style.fg), (Some(bg), Some(fg)), "{color:?}");
                assert!(style.add_modifier.is_empty(), "{color:?}");
            }
        }
    }

    #[test]
    fn a_palette_changes_every_role_and_never_the_banner() {
        let light = Look {
            ink: Ink::Fixed(LIGHT),
            ..TRUE
        };
        for role in ROLES {
            assert_ne!(light.style(role), TRUE.style(role), "{role:?}");
        }
        for color in [
            None,
            Some(BannerColor::Green),
            Some(BannerColor::Rgb(1, 2, 3)),
        ] {
            assert_eq!(light.banner(color), TRUE.banner(color), "{color:?}");
        }
    }
}
