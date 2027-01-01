use super::*;
use crate::screen::editor::Editor;
use crate::screen::keys::Key;
use crate::screen::markdown::hostile_markdown;
use crate::screen::rows::push_desk;
use crate::screen::rows::{push_report, push_request, Page, EARLIER_OUTPUT_DROPPED};
use crate::screen::tui::place::unsure;
use crate::screen::tui::theme::{Depth, Glyph, Look, Role};
use crate::screen::viewport::{Scroll, Viewport};
use crate::screen::wrap::cell_width;
use crate::screen::{Aimed, HeaderState, ListRow, Listing, MenuItem, RowMark, Summary};
use crate::tasking::session::Session;
use crate::tasking::text::{header_state, Words, CLOCK};
use maknae_client::ui::Ink;
use maknae_client::{Answer, Conversation, Failure, Op, Standing};
use maknae_proto::{BannerColor, BannerSpec, TaskReportPage};
use ratatui::buffer::{Buffer, CellWidth};
use ratatui::layout::{Position, Rect};
use ratatui::style::{Color, Modifier};
use zeroize::Zeroizing;

const TRUE: Look = Look {
    depth: Depth::True,
    console: false,
    ink: Ink::Fixed(maknae_client::ui::DARK),
};
const CONSOLE: Look = Look {
    depth: Depth::Indexed,
    console: true,
    ink: Ink::Fixed(maknae_client::ui::DARK),
};
const STATES: [HeaderState; 6] = [
    HeaderState::LoginEnded,
    HeaderState::Unreachable,
    HeaderState::Unreadable,
    HeaderState::Clock,
    HeaderState::Connecting,
    HeaderState::Connected,
];
const ESCAPES: [(char, &str); 4] = [
    ('\t', "        "),
    ('\u{1b}', "\\u{001b}"),
    ('\u{200b}', "\\u{200b}"),
    ('\u{202e}', "\\u{202e}"),
];

struct Fixture {
    view: View,
    banner: Option<BannerSpec>,
    facts: Facts,
    summary: Summary,
    page: Page,
    viewport: Viewport,
    editor: Editor,
    menu: Vec<MenuItem>,
    aim: Aimed,
    listing: Option<Listing>,
    waiting: Vec<(String, u32)>,
}

impl Fixture {
    fn new(look: Look) -> Fixture {
        Fixture {
            view: View::new(look),
            banner: None,
            facts: Facts {
                directory: "~/src/site".into(),
                binds: vec!["example/site".into()],
            },
            summary: summary(HeaderState::Connected),
            page: Page::new(Conversation::new(1 << 16, 4096), Words::new("hobi")),
            viewport: Viewport::new(),
            editor: Editor::new(1 << 12),
            menu: Vec::new(),
            aim: hobi(),
            listing: None,
            waiting: Vec::new(),
        }
    }

    /// A fixture whose page holds a note, so the first screen does not show.
    fn said(look: Look) -> Fixture {
        let mut f = Fixture::new(look);
        f.page.store.push_note("a note").unwrap();
        f
    }

    fn with_banner(mut self, text: &str, color: Option<BannerColor>) -> Fixture {
        self.banner = Some(BannerSpec {
            text: text.into(),
            color,
        });
        self
    }

    fn draw(&mut self, w: u16, h: u16) -> (Buffer, Option<Position>) {
        let mut buf = Buffer::empty(Rect::new(0, 0, w, h));
        let cursor = self.view.draw(
            Scene {
                banner: self.banner.as_ref(),
                facts: &self.facts,
                summary: &self.summary,
                page: &mut self.page,
                viewport: &mut self.viewport,
                editor: &self.editor,
                menu: &self.menu,
                aim: &self.aim,
                listing: self.listing.as_ref(),
                waiting: &self.waiting,
            },
            &mut buf,
        );
        (buf, cursor)
    }

    /// Draws a frame and records what it showed, as the screen does once it is written.
    fn shown(&mut self, w: u16, h: u16) -> Buffer {
        let (buf, _) = self.draw(w, h);
        self.view.mark(&mut self.page);
        buf
    }

    fn scroll(&mut self, by: Scroll) {
        self.viewport.scroll(&mut self.page, by);
    }

    fn typed(&mut self, text: &str) {
        for c in text.chars() {
            let key = if c == '\n' { Key::CtrlJ } else { Key::Char(c) };
            self.editor.apply(&key);
        }
    }

    fn menu(&mut self, names: &[&str]) {
        self.menu = names
            .iter()
            .map(|n| MenuItem {
                name: (*n).into(),
                help: "do it".into(),
            })
            .collect();
    }
}

/// The connection is not known, so the counts are as they were last read.
fn stale(state: HeaderState) -> bool {
    matches!(
        state,
        HeaderState::LoginEnded
            | HeaderState::Unreachable
            | HeaderState::Unreadable
            | HeaderState::Clock
    )
}

fn summary(state: HeaderState) -> Summary {
    Summary {
        state,
        agents: Some(3),
        tasks: Some(0),
        held: 0,
        inbox: 0,
        reports_waiting: 0,
        notice_waiting: false,
        stale: stale(state),
        nothing_waiting: !stale(state),
    }
}

fn hobi() -> Aimed {
    Aimed::Agent {
        name: "hobi".into(),
        standing: None,
        sends: true,
    }
}

/// A task list of `n` rows, `#1` to `#n`, the first held and the rest running.
fn task_list(n: u32) -> Listing {
    Listing {
        title: format!("Tasks · {n} open"),
        rows: (1..=n)
            .map(|k| ListRow {
                mark: Some(if k == 1 {
                    RowMark::Held
                } else {
                    RowMark::Running('⠋')
                }),
                text: format!("#{k} hobi working 1:15"),
            })
            .collect(),
        more: ": /status lists every one",
    }
}

/// Columns `x..x + width` of row `y`, a wide symbol's covered columns skipped.
fn cells(buf: &Buffer, x: u16, y: u16, width: u16) -> String {
    let mut out = String::new();
    let mut at = x;
    while at < x + width {
        let cell = &buf[(at, y)];
        out.push_str(cell.symbol());
        at += cell.cell_width().max(1);
    }
    out.trim_end().to_string()
}

fn row(buf: &Buffer, y: u16) -> String {
    cells(buf, 0, y, buf.area.width)
}

fn rows(buf: &Buffer) -> Vec<String> {
    (0..buf.area.height).map(|y| row(buf, y)).collect()
}

fn all(buf: &Buffer) -> String {
    rows(buf).join("\n")
}

fn centred(text: &str, cols: usize) -> String {
    let left = (cols - text.chars().count()) / 2;
    format!("{}{text}", " ".repeat(left))
}

/// The row of the rule under the header.
fn rule(buf: &Buffer) -> u16 {
    let w = usize::from(buf.area.width);
    (0..buf.area.height)
        .find(|&y| row(buf, y) == "─".repeat(w))
        .expect("a rule row")
}

/// The input box's top border row, with its left column.
fn input_top(buf: &Buffer) -> (u16, u16) {
    let bottom = (0..buf.area.height)
        .rev()
        .find(|&y| row(buf, y).trim_start().starts_with(['╰', '└']))
        .expect("the input box");
    let x = row(buf, bottom).chars().take_while(|c| *c == ' ').count();
    let x = u16::try_from(x).unwrap();
    let top = (0..bottom)
        .rev()
        .find(|&y| ["╭", "┌"].contains(&buf[(x, y)].symbol()))
        .unwrap();
    (top, x)
}

/// The text area of each input row shown, top to bottom.
fn input_rows(buf: &Buffer) -> Vec<String> {
    let (top, x) = input_top(buf);
    let col = box_cols(buf, x, top);
    (top + 1..)
        .take_while(|&y| buf[(x, y)].symbol() == "│")
        .map(|y| cells(buf, x + 4, y, col - 6))
        .collect()
}

fn box_cols(buf: &Buffer, x: u16, y: u16) -> u16 {
    (x + 1..buf.area.width)
        .find(|&at| ["╮", "┐"].contains(&buf[(at, y)].symbol()))
        .map(|at| at - x + 1)
        .unwrap()
}

/// The rows between the rule and the first region below the conversation.
fn conversation_rows(buf: &Buffer, below: u16) -> u16 {
    below - rule(buf) - 1
}

fn has_row(buf: &Buffer, text: &str) -> Option<u16> {
    (0..buf.area.height).find(|&y| row(buf, y).contains(text))
}

#[test]
fn each_region_sits_on_its_rows_at_the_agreed_sizes() {
    for (w, h, look, banner) in [
        (80, 24, TRUE, false),
        (120, 32, TRUE, false),
        (200, 46, TRUE, false),
        (80, 25, CONSOLE, false),
        (40, 12, TRUE, true),
    ] {
        let mut f = Fixture::said(look);
        if banner {
            f = f.with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
        }
        f.typed("hello");
        let (buf, cursor) = f.draw(w, h);
        let b = u16::from(banner);
        let at = format!("{w}x{h}");
        if banner {
            let want = centred("UNCLASSIFIED//TEST", usize::from(w));
            assert_eq!(row(&buf, 0), want, "{at}");
            assert_eq!(row(&buf, h - 1), want, "{at}");
        }
        assert!(
            row(&buf, b).contains("connected"),
            "{at} {:?}",
            row(&buf, b)
        );
        let bottom = h - 1 - b;
        assert!(row(&buf, bottom).starts_with(" TASK "), "{at}");
        let (top, x) = input_top(&buf);
        assert_eq!(x, 0, "{at}");
        assert_eq!(box_cols(&buf, x, top), w, "{at}");
        assert_eq!(top + 2, bottom - 1, "{at}");
        assert!(row(&buf, top + 1).contains("hello"), "{at}");
        assert_eq!(
            cursor,
            Some(Position {
                x: x + 4 + 5,
                y: top + 1
            }),
            "{at}"
        );
        assert!(rule(&buf) <= b + 4, "{at}");
        assert!(conversation_rows(&buf, top) >= 3, "{at}");
    }
    let mut f = Fixture::said(TRUE);
    let (buf, _) = f.draw(200, 46);
    let note = has_row(&buf, "a note").unwrap();
    assert_eq!(cells(&buf, 0, note, 20), " · a note");
    for w in [129, 130, 131, 1024] {
        let (buf, _) = f.draw(w, 24);
        let (top, at) = input_top(&buf);
        assert_eq!((at, box_cols(&buf, at, top)), (0, w), "{w}");
    }
}

#[test]
fn on_a_wide_window_the_conversation_reaches_both_edges() {
    let mut f = Fixture::new(TRUE);
    for i in 0..60 {
        f.page.store.push_note(&format!("note {i}")).unwrap();
    }
    f.shown(200, 46);
    f.scroll(Scroll::Up(10));
    f.shown(200, 46);
    f.page.store.push_note("newest").unwrap();
    f.menu(&["/stop"]);
    f.typed(&"y".repeat(194));
    let (buf, _) = f.draw(200, 46);
    let menu = has_row(&buf, "Commands").unwrap();
    assert_eq!(buf[(0, menu)].symbol(), "╭");
    let tag = has_row(&buf, "End to jump").unwrap();
    assert_eq!(tag, menu - 1);
    let text = row(&buf, tag);
    let text = text.trim();
    let at = (200 - text.chars().count() as u16 - 2) / 2;
    assert_eq!(cells(&buf, at + 1, tag, 200 - at - 1), text);
    let region = rule(&buf) + 1;
    assert!((region..tag).all(|y| buf[(199, y)].symbol() != " "));
    let (top, _) = input_top(&buf);
    assert_eq!(buf[(197, top + 1)].symbol(), "y");
    assert_eq!(buf[(199, top + 1)].symbol(), "│");
}

#[test]
fn text_fills_a_window_of_any_width_before_it_wraps() {
    for w in [40, 130, 200, 1024] {
        let mut f = Fixture::new(TRUE);
        let cols = usize::from(w) - 4;
        f.page.store.push_note(&"x".repeat(cols + 1)).unwrap();
        let (buf, _) = f.draw(w, 24);
        let first = rule(&buf) + 1;
        assert_eq!(cells(&buf, 3, first, w - 4), "x".repeat(cols), "{w}");
        assert_eq!(cells(&buf, 3, first + 1, w - 4), "x", "{w}");
    }
}

#[test]
fn the_console_frame_has_no_bold_cell_and_none_of_the_refused_glyphs() {
    let refused = |c: char| "✦✧❯→╭╮╰╯".contains(c) || ('\u{2800}'..='\u{28ff}').contains(&c);
    let mut first = Fixture::new(CONSOLE);
    first.summary.tasks = Some(1);
    let mut busy = Fixture::said(CONSOLE);
    busy.summary = Summary {
        tasks: Some(2),
        held: 1,
        reports_waiting: 1,
        ..summary(HeaderState::Connected)
    };
    busy.menu(&["/stop", "/status"]);
    busy.typed("/");
    let mut listed = Fixture::said(CONSOLE);
    listed.listing = Some(task_list(2));
    for f in [&mut first, &mut busy, &mut listed] {
        let (buf, _) = f.draw(80, 25);
        for y in 0..25 {
            for x in 0..80 {
                let cell = &buf[(x, y)];
                assert!(!cell.modifier.contains(Modifier::BOLD), "{x},{y}");
                assert!(
                    !cell.symbol().contains(refused),
                    "{x},{y} {}",
                    cell.symbol()
                );
            }
        }
    }
    let (buf, _) = first.draw(80, 25);
    assert!(all(&buf).contains('•'), "{}", all(&buf));
    let (buf, _) = listed.draw(80, 25);
    assert!(all(&buf).contains("* #2 hobi working"), "{}", all(&buf));
    assert!(all(&buf).contains("! #1 hobi"), "{}", all(&buf));
    let (buf, _) = busy.draw(80, 25);
    assert!(all(&buf).contains("TASK > hobi"));
}

#[test]
fn a_window_below_the_minimum_shows_only_the_notice_between_its_banners_and_growing_back_restores()
{
    let mut f = Fixture::said(TRUE).with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
    f.listing = Some(task_list(1));
    let (before, _) = f.draw(40, 12);
    let banner = centred("UNCLASSIFIED//TEST", 40);
    for (w, h) in [(40, 11), (39, 12)] {
        let (buf, cursor) = f.draw(w, h);
        assert_eq!(cursor, None);
        let rows = rows(&buf);
        let banner = centred("UNCLASSIFIED//TEST", usize::from(w));
        assert_eq!(rows[0], banner, "{w}x{h}");
        assert_eq!(rows[usize::from(h) - 1], banner, "{w}x{h}");
        let middle = usize::from((h - 1) / 2);
        assert_eq!(rows[middle], centred(TOO_SMALL, usize::from(w)), "{w}x{h}");
        for (y, r) in rows.iter().enumerate() {
            if ![0, middle, usize::from(h) - 1].contains(&y) {
                assert!(r.is_empty(), "{w}x{h} {y} {r:?}");
            }
        }
    }
    let (buf, cursor) = f.draw(40, 2);
    assert_eq!(rows(&buf), [centred(TOO_SMALL, 40), String::new()]);
    assert_eq!(cursor, None);
    let (buf, _) = f.draw(10, 1);
    assert_eq!(rows(&buf), ["terminal …"]);
    let (after, _) = f.draw(40, 12);
    assert_eq!(after, before);
    assert_eq!(row(&after, 0), banner);
}

#[test]
fn a_banner_that_cannot_be_placed_whole_shows_too_small() {
    let wide = |n: usize| "B".repeat(n);
    for (text, too_small, banner_rows) in [
        (wide(58), false, true),
        (wide(59), true, true),
        (wide(61), true, false),
    ] {
        let mut f = Fixture::said(TRUE).with_banner(&text, Some(BannerColor::Red));
        let (buf, cursor) = f.draw(60, 20);
        let n = text.len();
        assert_eq!(has_row(&buf, TOO_SMALL).is_some(), too_small, "{n}");
        assert_eq!(cursor.is_none(), too_small, "{n}");
        assert_eq!(row(&buf, 0).contains(&text), banner_rows, "{n}");
        assert_eq!(row(&buf, 19).contains(&text), banner_rows, "{n}");
        if !banner_rows {
            assert!(row(&buf, 0).is_empty());
        }
    }
    let heavy = format!("a{}", "\u{20d0}".repeat(7));
    assert_eq!(heavy.len(), 22);
    for (units, too_small) in [(42, false), (43, true)] {
        let text = heavy.repeat(units);
        assert!(units <= 58 && text.len() <= 60 * crate::screen::tui::CELL_BYTES);
        let mut f = Fixture::said(TRUE).with_banner(&text, Some(BannerColor::Red));
        let (buf, _) = f.draw(60, 20);
        assert_eq!(has_row(&buf, TOO_SMALL).is_some(), too_small, "{units}");
        let x = if too_small { "" } else { " " };
        assert_eq!(row(&buf, 0), format!("{x}{text}"), "{units}");
    }
}

#[test]
fn a_banner_past_the_bytes_of_1022_columns_is_drawn_whole_when_too_small_at_1024() {
    let text = format!(
        "{}{}",
        format!("a{}", "\u{20d0}".repeat(7)).repeat(744),
        "b".repeat(10)
    );
    assert_eq!(text.len(), 16_378);
    let mut f = Fixture::said(TRUE).with_banner(&text, Some(BannerColor::Red));
    let (buf, cursor) = f.draw(1024, 512);
    assert_eq!(cursor, None);
    assert_eq!(row(&buf, 255).trim(), TOO_SMALL);
    for y in [0, 511] {
        assert_eq!(row(&buf, y), text, "{y}");
    }
}

#[test]
fn the_row_buffer_holds_the_widest_row_and_never_grows() {
    let hostile = "\u{1b}".repeat(4096);
    let mut f = Fixture::new(TRUE).with_banner(&hostile[..4], None);
    f.aim = Aimed::Agent {
        name: hostile.clone(),
        standing: None,
        sends: true,
    };
    f.facts.directory = hostile.clone();
    f.menu = vec![MenuItem {
        name: hostile.clone(),
        help: hostile.clone(),
    }];
    f.typed(&hostile);
    let at = (f.view.line.as_str().as_ptr(), f.view.line.allocated());
    assert_eq!(f.view.line.capacity(), 16_394);
    for (w, h) in [(1024, 512), (40, 12), (200, 46)] {
        f.draw(w, h);
        assert_eq!((f.view.line.as_str().as_ptr(), f.view.line.allocated()), at);
        assert!(f.view.line.is_empty());
    }
}

/// `parts` placed from column 2 of a row of 20, by `Paint::right` or `Paint::parts`.
fn placed(parts: &[&str], width: u16, right: bool) -> (String, u16, Buffer) {
    let mut line = FixedText::with_capacity(LINE_BYTES);
    let mut buf = Buffer::empty(Rect::new(0, 0, 20, 1));
    let mut paint = Paint {
        look: TRUE,
        line: &mut line,
        buf: &mut buf,
    };
    let roles = [Role::Accent, Role::Dim, Role::Warn];
    let parts: Vec<Part<'_>> = parts
        .iter()
        .zip(roles)
        .map(|(t, r)| Part::new(t, r))
        .collect();
    let at = if right {
        paint.right(2, 0, width, &parts)
    } else {
        paint.parts(2, 0, width, &parts);
        2
    };
    (row(&buf, 0), at, buf)
}

#[test]
fn parts_return_the_columns_they_placed() {
    for (texts, width, cols) in [
        (&["ab", "cd"][..], 5, 4),
        (&["ab", "cdef"], 5, 5),
        (&["abcd", "e", "f"], 5, 5),
        (&["abc", "defg", ""], 6, 6),
        (&["abcdef"], 4, 4),
        (&["abcd", "ef"], 4, 4),
    ] {
        let mut line = FixedText::with_capacity(LINE_BYTES);
        let mut buf = Buffer::empty(Rect::new(0, 0, 20, 1));
        let mut paint = Paint {
            look: TRUE,
            line: &mut line,
            buf: &mut buf,
        };
        let parts: Vec<Part<'_>> = texts.iter().map(|t| Part::new(t, Role::Dim)).collect();
        assert_eq!(paint.parts(2, 0, width, &parts), cols, "{texts:?} {width}");
    }
}

#[test]
fn parts_that_do_not_fit_end_in_the_cut_mark_inside_their_columns() {
    for (parts, width, want) in [
        (&["ab", "cd"][..], 5, "  abcd"),
        (&["ab", "cdef"], 5, "  abcd…"),
        (&["abcd", "e", "f"], 5, "  abcd…"),
        (&["abc", "defg", ""], 6, "  abcde…"),
        (&["abcdef"], 4, "  abc…"),
        (&["abcd", "ef"], 4, "  abc…"),
    ] {
        assert_eq!(placed(parts, width, false).0, want, "{parts:?} {width}");
    }
    let (_, _, buf) = placed(&["ab", "cd", "e"], 5, false);
    let fg = |role| TRUE.style(role).fg;
    for (x, role) in [
        (2, Role::Accent),
        (3, Role::Accent),
        (4, Role::Dim),
        (5, Role::Dim),
        (6, Role::Warn),
    ] {
        assert_eq!(Some(buf[(x, 0)].fg), fg(role), "{x}");
    }
    for (parts, width, want, at) in [
        (&["ab", "cd"][..], 6, "    abcd", 4),
        (&["ab", "cdefg"], 6, "  abcde…", 2),
        (&["ab", "cd"], 3, "  ab…", 2),
    ] {
        let (shown, x, _) = placed(parts, width, true);
        assert_eq!((shown.as_str(), x), (want, at), "{parts:?} {width}");
    }
}

#[test]
fn a_banner_fills_its_rows_in_its_colour() {
    let colours = [
        Some(BannerColor::Green),
        Some(BannerColor::Rgb(0, 0, 128)),
        None,
    ];
    let looks = [TRUE, CONSOLE]
        .into_iter()
        .flat_map(|look| [look.ink, Ink::System, Ink::Plain].map(|ink| Look { ink, ..look }));
    for (look, color) in looks.flat_map(|look| colours.map(|color| (look, color))) {
        let mut f = Fixture::said(look).with_banner("UNCLASSIFIED", color);
        let style = look.banner(color);
        let (buf, _) = f.draw(80, 24);
        for y in [0, 23] {
            for x in 0..80 {
                let cell = &buf[(x, y)];
                assert_eq!(
                    (Some(cell.fg), Some(cell.bg), cell.modifier),
                    (style.fg, style.bg, style.add_modifier),
                    "{look:?} {color:?} {x},{y}"
                );
            }
        }
    }
}

#[test]
fn a_window_at_the_clamp_keeps_its_last_row_for_the_banner() {
    let mut f = Fixture::said(TRUE).with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
    let (buf, cursor) = f.draw(1024, 512);
    let banner = centred("UNCLASSIFIED//TEST", 1024);
    assert_eq!(row(&buf, 0), banner);
    assert_eq!(row(&buf, 511), banner);
    assert!(row(&buf, 510).starts_with(" TASK "));
    assert_eq!(cursor.map(|c| c.y), Some(508));
}

#[test]
fn hostile_text_in_the_header_the_bottom_row_the_menu_and_the_banner_is_escaped() {
    let hostile = "\u{1b}[2J\u{202e}\n";
    let shown = "\\u{001b}[2J\\u{202e}\\u{000a}";
    let mut f = Fixture::said(TRUE).with_banner(&format!("B{hostile}"), None);
    f.aim = Aimed::Agent {
        name: format!("hobi{hostile}"),
        standing: None,
        sends: true,
    };
    f.facts.directory = format!("~/{hostile}dir");
    f.facts.binds = vec![format!("repo{hostile}"), "two".into()];
    f.menu = vec![MenuItem {
        name: "/x\u{1b}[H".into(),
        help: format!("help{hostile}"),
    }];
    f.typed("/");
    let (buf, _) = f.draw(200, 46);
    let mut first = Fixture::new(TRUE).with_banner(&format!("B{hostile}"), None);
    first.aim = f.aim.clone();
    let (home, _) = first.draw(200, 46);
    for buf in [&buf, &home] {
        for cell in &buf.content {
            assert!(
                !cell.symbol().chars().any(maknae_proto::is_display_unsafe),
                "{:?}",
                cell.symbol()
            );
        }
        assert!(row(buf, 0).contains(&format!("B{shown}")));
        assert!(row(buf, 45).contains(&format!("B{shown}")));
    }
    let bottom = row(&buf, 44);
    assert!(bottom.contains(&format!("TASK → hobi{shown}")), "{bottom}");
    assert!(bottom.contains(&format!("~/{shown}dir")), "{bottom}");
    assert!(
        bottom.contains(&format!("binds repo{shown} +1")),
        "{bottom}"
    );
    let text = all(&buf);
    assert!(text.contains("/x\\u{001b}[H"), "{text}");
    assert!(text.contains(&format!("help{shown}")), "{text}");
    assert!(all(&home).contains(&format!("a task for hobi{shown}")));
}

#[test]
fn a_header_line_that_does_not_fit_beside_the_logo_gets_its_own_row() {
    let clock = format!("▲ {CLOCK}");
    let mut f = Fixture::said(TRUE);
    f.summary.state = HeaderState::Clock;
    let (buf, _) = f.draw(120, 24);
    assert!(row(&buf, 0).contains(&clock), "{:?}", row(&buf, 0));
    let (buf, _) = f.draw(60, 11);
    assert!(!row(&buf, 0).contains('▲'), "{:?}", row(&buf, 0));
    assert!(row(&buf, 2).ends_with(&clock), "{:?}", row(&buf, 2));
    assert_eq!(rule(&buf), 3);
    for w in [60, 40] {
        let (buf, _) = f.draw(w, 10);
        let top = row(&buf, 0);
        assert!(top.contains("▲ the") && top.ends_with('…'), "{w} {top:?}");
        assert_eq!(rule(&buf), 2, "{w}");
    }
    f.summary.state = HeaderState::Connected;
    let (buf, _) = f.draw(40, 10);
    assert!(row(&buf, 0).ends_with(" ● connected"), "{:?}", row(&buf, 0));
    assert_eq!(buf[(39, 0)].symbol(), " ");
    assert!(row(&buf, 1).ends_with('…'), "{:?}", row(&buf, 1));
    let (buf, _) = f.draw(40, 11);
    assert!(
        row(&buf, 2).ends_with(" 3 agents │ 0 tasks"),
        "{:?}",
        row(&buf, 2)
    );
    assert!(!row(&buf, 1).contains("agents"), "{:?}", row(&buf, 1));
    f.summary.state = HeaderState::Connecting;
    let (buf, _) = f.draw(40, 10);
    assert!(row(&buf, 0).ends_with(" ● connecti…"), "{:?}", row(&buf, 0));
}

#[test]
fn spare_rows_go_to_the_state_then_the_news() {
    let mut f = Fixture::said(TRUE);
    f.summary = Summary {
        tasks: Some(1),
        reports_waiting: 1,
        ..summary(HeaderState::Clock)
    };
    let news = "1 report waiting for room: scroll down to read on";
    for (h, state, news_row, conversation) in [
        (10, None, None, 3),
        (11, Some(2), None, 3),
        (12, Some(2), Some(3), 3),
        (13, Some(2), Some(3), 4),
    ] {
        let (buf, _) = f.draw(60, h);
        let own = (2..h).find(|&y| row(&buf, y).ends_with(CLOCK));
        assert_eq!(own, state, "{h}");
        assert_eq!(has_row(&buf, news), news_row, "{h}");
        assert!(
            row(&buf, 1).ends_with("3 agents │ 1 task (last known)"),
            "{h}"
        );
        let (top, _) = input_top(&buf);
        assert_eq!(conversation_rows(&buf, top), conversation, "{h}");
        assert_eq!(
            row(&buf, h - 1).ends_with(" 1 report waiting"),
            news_row.is_none(),
            "{h}"
        );
    }
}

#[test]
fn a_stale_summary_marks_the_counts_last_known_and_never_says_nothing_waiting() {
    let cases = STATES
        .map(|state| (state, stale(state)))
        .into_iter()
        .chain([
            (HeaderState::Connected, true),
            (HeaderState::Connecting, true),
        ]);
    for (state, stale) in cases {
        let known = !matches!(state, HeaderState::Connecting | HeaderState::LoginEnded);
        let mut f = Fixture::said(TRUE);
        f.summary = Summary {
            tasks: known.then_some(2),
            stale,
            nothing_waiting: known,
            ..summary(state)
        };
        let at = format!("{state:?} {stale}");
        let (buf, _) = f.draw(200, 46);
        let header = format!("{}\n{}\n{}", row(&buf, 0), row(&buf, 1), row(&buf, 2));
        assert!(header.contains(header_state(state)), "{at} {header}");
        assert_eq!(header.contains("(last known)"), stale, "{at}");
        assert_eq!(
            all(&buf).contains("nothing waiting"),
            !stale && known,
            "{at}"
        );
        assert!(header.contains("3 agents"), "{at}");
        assert_eq!(header.contains("2 tasks"), known, "{at}");
        f.summary.held = 1;
        let (buf, _) = f.draw(200, 46);
        let text = all(&buf);
        assert!(text.contains(" 1 held"), "{at}");
        assert!(!text.contains("on hold"), "{at}");
        assert!(!text.contains("nothing waiting"), "{at}");
        if !known {
            assert!(!text.contains("tasks"), "{text}");
        }
        assert_eq!(text.contains("(last known)"), stale, "{at}");
        f.summary.agents = None;
        f.summary.tasks = None;
        let (buf, _) = f.draw(200, 46);
        assert_eq!(all(&buf).contains(" 1 held  (last known)"), stale, "{at}");
        f.summary.held = 0;
        let (buf, _) = f.draw(200, 46);
        assert!(!all(&buf).contains("(last known)"), "{at}: nothing to mark");
    }
}

#[test]
fn an_agent_count_not_known_is_not_shown_and_leaves_no_separator() {
    for counted in [true, false] {
        for (w, h) in [(200, 46), (80, 24), (40, 11)] {
            let mut f = Fixture::said(TRUE);
            f.summary = Summary {
                agents: None,
                tasks: counted.then_some(2),
                nothing_waiting: false,
                ..summary(HeaderState::Connected)
            };
            let (buf, _) = f.draw(w, h);
            let header: Vec<String> = (0..rule(&buf)).map(|y| row(&buf, y)).collect();
            let text = header.join("\n");
            let at = format!("{counted} {w}x{h}\n{text}");
            assert!(!text.contains("agent"), "{at}");
            assert_eq!(text.contains("2 tasks"), counted, "{at}");
            if w == 200 {
                let want = if counted {
                    "● connected │ 2 tasks"
                } else {
                    "● connected"
                };
                assert!(header[0].ends_with(want), "{at}");
                assert_eq!(text.matches('│').count(), usize::from(counted), "{at}");
            } else {
                assert!(!text.contains('│'), "{at}");
                assert_eq!(
                    header.iter().any(|r| r.ends_with(" 2 tasks")),
                    counted,
                    "{at}"
                );
            }
        }
    }
}

#[test]
fn a_task_count_never_read_is_not_shown() {
    for state in [
        HeaderState::Connecting,
        HeaderState::Connected,
        HeaderState::Unreachable,
        HeaderState::LoginEnded,
    ] {
        let mut f = Fixture::said(TRUE);
        f.summary = Summary {
            tasks: None,
            nothing_waiting: false,
            ..summary(state)
        };
        for (w, h) in [(200, 46), (80, 24)] {
            let (buf, _) = f.draw(w, h);
            let text = all(&buf);
            assert!(text.contains("3 agents"), "{state:?} {w}");
            assert_eq!(text.contains("(last known)"), stale(state), "{state:?} {w}");
            for absent in ["task ", "tasks", "held", "nothing waiting", "more"] {
                assert!(!text.contains(absent), "{state:?} {w} {absent:?}\n{text}");
            }
        }
    }
}

#[test]
fn news_names_reports_a_notice_and_held_tasks() {
    let reports = |n| {
        format!(
            "{n} report{} waiting for room: scroll down to read on",
            if n == 1 { "" } else { "s" }
        )
    };
    let notice = "a notice is waiting: scroll down to read on";
    for (waiting, notice_waiting, held, want) in [
        (1, false, 0, reports(1)),
        (2, false, 0, reports(2)),
        (0, true, 0, notice.to_string()),
        (0, false, 1, String::new()),
        (0, false, 3, String::new()),
        (2, true, 3, format!("{} · {notice}", reports(2))),
        (0, false, 0, "nothing waiting".to_string()),
    ] {
        let mut f = Fixture::said(TRUE);
        f.summary = Summary {
            tasks: Some(3),
            held,
            reports_waiting: waiting,
            notice_waiting,
            ..summary(HeaderState::Connected)
        };
        let (buf, _) = f.draw(200, 46);
        assert!(row(&buf, 1).ends_with(&want), "{want} {:?}", row(&buf, 1));
        assert_eq!(row(&buf, 1).trim() == LOGO[1], want.is_empty(), "{want}");
        assert!(!all(&buf).contains("on hold"), "{want}");
        let (buf, _) = f.draw(80, 24);
        let news = row(&buf, 2);
        if want.is_empty() {
            assert_eq!(rule(&buf), 2, "{want}");
        } else if want.chars().count() <= 78 {
            assert!(news.ends_with(&want), "{want} {news:?}");
        } else {
            assert!(news.ends_with(" 2 reports, a notice waiting"), "{news:?}");
        }
    }
}

#[test]
fn the_news_on_its_own_row_takes_its_long_form_only_when_that_fits_inside_the_margins() {
    let long = "1 report waiting for room: scroll down to read on";
    for w in 40..100 {
        let mut f = Fixture::said(TRUE);
        f.summary.reports_waiting = 1;
        let (buf, _) = f.draw(w, 24);
        let news = rows(&buf)
            .into_iter()
            .find(|r| r.contains("report"))
            .unwrap_or_else(|| panic!("{w}"));
        assert!(!news.contains('…'), "{w} {news:?}");
        assert_eq!(
            news.ends_with(long),
            usize::from(w) - 2 >= long.len(),
            "{w} {news:?}"
        );
    }
}

#[test]
fn a_waiting_notice_is_named_however_narrow_the_window() {
    for (w, reports, notice, want) in [
        (40, 2, true, " 2 reports, a notice waiting"),
        (60, 2, true, " 2 reports, a notice waiting"),
        (40, 2, false, " 2 reports waiting"),
        (40, 0, true, " a notice is waiting"),
        (
            80,
            1,
            false,
            " 1 report waiting for room: scroll down to read on",
        ),
    ] {
        let mut f = Fixture::said(TRUE);
        f.summary.tasks = Some(1);
        f.summary.held = 1;
        f.summary.reports_waiting = reports;
        f.summary.notice_waiting = notice;
        let (buf, _) = f.draw(w, 14);
        let y = has_row(&buf, "waiting").unwrap_or_else(|| panic!("{w}\n{}", all(&buf)));
        assert!(row(&buf, y).ends_with(want), "{w} {:?}", row(&buf, y));
        assert!(!row(&buf, y).contains('…'), "{w} {:?}", row(&buf, y));
        assert!(has_row(&buf, " 1 held").is_some(), "{w}\n{}", all(&buf));
        assert!(!all(&buf).contains("on hold"), "{w}\n{}", all(&buf));
    }
}

#[test]
fn with_no_row_for_the_news_the_bottom_row_says_what_waits() {
    for (waiting, notice, pill) in [
        (2, true, Some(" 2 reports, a notice waiting ")),
        (1, false, Some(" 1 report waiting ")),
        (0, true, Some(" a notice is waiting ")),
        (0, false, None),
    ] {
        let mut f = Fixture::said(TRUE);
        f.summary.reports_waiting = waiting;
        f.summary.notice_waiting = notice;
        let (buf, _) = f.draw(40, 10);
        let bottom = row(&buf, 9);
        assert!(bottom.starts_with(" TASK → hobi "), "{bottom:?}");
        match pill {
            Some(pill) if pill.chars().count() > 25 => {
                assert!(bottom.ends_with('…'), "{bottom:?}");
                assert!(bottom.contains(&pill[..20]), "{bottom:?}");
                let (buf, _) = f.draw(60, 10);
                assert!(
                    row(&buf, 9).ends_with(pill.trim_end()),
                    "{:?}",
                    row(&buf, 9)
                );
            }
            Some(pill) => {
                assert!(bottom.ends_with(pill.trim_end()), "{bottom:?}");
                assert!(!bottom.contains("Enter"), "{bottom:?}");
            }
            None => {
                assert!(bottom.ends_with("Enter send  / commands"), "{bottom:?}");
                assert_eq!(buf[(38, 9)].symbol(), "s");
                assert_eq!(buf[(39, 9)].symbol(), " ");
            }
        }
        assert!(!all(&buf).contains("waiting:"));
    }
    let mut f = Fixture::said(TRUE);
    for i in 0..40 {
        f.page.store.push_note(&format!("note {i}")).unwrap();
    }
    f.viewport.fit(76, 3);
    f.viewport.scroll(&mut f.page, Scroll::Top);
    assert!(!f.viewport.following());
    let (buf, _) = f.draw(40, 10);
    assert!(
        row(&buf, 9).ends_with("Enter send  End newest"),
        "{:?}",
        row(&buf, 9)
    );
    let (buf, _) = f.draw(120, 10);
    assert!(row(&buf, 9).ends_with("Enter send  Ctrl-J new line  @ agent  End newest"));

    let mut f = Fixture::said(TRUE);
    f.summary.tasks = Some(1);
    f.summary.held = 1;
    let (buf, _) = f.draw(60, 10);
    assert!(
        row(&buf, 1).ends_with("3 agents │ 1 task  1 held"),
        "{:?}",
        row(&buf, 1)
    );
    assert!(
        row(&buf, 9).ends_with("Enter send  @ agent  / commands"),
        "{:?}",
        row(&buf, 9)
    );
    assert!(!all(&buf).contains("on hold"));
}

#[test]
fn the_logo_runs_through_its_six_colours_left_to_right() {
    let mut f = Fixture::said(TRUE);
    let (buf, _) = f.draw(80, 24);
    let bands = [(0, 5), (5, 9), (9, 13), (13, 18), (18, 22), (22, 26)];
    for (colour, (from, to)) in (0u8..).zip(bands) {
        let want = TRUE.style(Role::Logo(colour)).fg;
        for i in from..to {
            for y in [0, 1] {
                assert_eq!(Some(buf[(1 + i, y)].fg), want, "{i},{y}");
            }
        }
    }
}

#[test]
fn the_input_grows_to_three_rows_and_keeps_the_cursor_in_view() {
    let mut f = Fixture::said(TRUE);
    f.typed("one\ntwo\nthree\nfour");
    let (buf, cursor) = f.draw(40, 14);
    assert_eq!(input_rows(&buf), ["two", "three", "four"]);
    let (top, _) = input_top(&buf);
    assert_eq!(
        cursor,
        Some(Position {
            x: 4 + 4,
            y: top + 3
        })
    );
    for _ in 0..12 {
        f.editor.apply(&Key::Left);
    }
    let (buf, cursor) = f.draw(40, 14);
    assert_eq!(input_rows(&buf), ["one", "two", "three"]);
    assert_eq!(row(&buf, top + 1), format!("│ ❯ one{}│", " ".repeat(32)));
    assert_eq!(
        cursor,
        Some(Position {
            x: 4 + 2,
            y: top + 2
        })
    );
    let (buf, cursor) = f.draw(40, 10);
    let (top, _) = input_top(&buf);
    assert_eq!(input_rows(&buf), ["two"]);
    assert_eq!(
        cursor,
        Some(Position {
            x: 4 + 2,
            y: top + 1
        })
    );

    let mut wide = Fixture::said(TRUE);
    wide.typed(&"가".repeat(40));
    let (buf, cursor) = wide.draw(40, 14);
    assert_eq!(
        input_rows(&buf),
        ["가".repeat(17), "가".repeat(17), "가".repeat(6)]
    );
    let (top, _) = input_top(&buf);
    assert_eq!(
        cursor,
        Some(Position {
            x: 4 + 12,
            y: top + 3
        })
    );
}

#[test]
fn every_pasted_character_is_on_the_input_rows() {
    let mut pasted = String::new();
    let mut want = String::new();
    for (c, shown) in ESCAPES {
        pasted.extend([c, c]);
        want.push_str(&shown.repeat(2));
    }
    pasted.push_str("visible");
    want.push_str("visible");
    let word = want.trim_start();
    for (w, want) in [
        (
            40,
            vec![
                String::new(),
                word[..34].to_string(),
                word[34..].to_string(),
            ],
        ),
        (80, vec![want.clone()]),
    ] {
        let n = want.len();
        let mut f = Fixture::said(TRUE);
        f.typed(&pasted);
        let (buf, cursor) = f.draw(w, 24);
        let shown = input_rows(&buf);
        assert_eq!(shown, want, "{w}");
        let (top, x) = input_top(&buf);
        let last = u16::try_from(shown[n - 1].chars().count()).unwrap();
        assert_eq!(
            cursor,
            Some(Position {
                x: x + 4 + last,
                y: top + u16::try_from(n).unwrap()
            }),
            "{w}"
        );
    }
}

#[test]
fn input_rows_break_between_words_and_the_cursor_is_where_the_next_character_goes() {
    let at = |f: &mut Fixture, w: u16| {
        let (buf, cursor) = f.draw(w, 24);
        let (top, x) = input_top(&buf);
        let cursor = cursor.unwrap();
        (input_rows(&buf), (cursor.x - x - 4, cursor.y - top - 1))
    };
    let mut f = Fixture::said(TRUE);
    f.typed("the quick brown fox jumps over the lazy dog");
    let words = ["the quick brown fox jumps over the", "lazy dog"].map(String::from);
    assert_eq!(at(&mut f, 40), (words.to_vec(), (8, 1)));
    for (left, want) in [(8, (0, 1)), (9, (0, 1)), (10, (33, 0)), (12, (31, 0))] {
        let mut f = Fixture::said(TRUE);
        f.typed("the quick brown fox jumps over the lazy dog");
        for _ in 0..left {
            f.editor.apply(&Key::Left);
        }
        assert_eq!(at(&mut f, 40).1, want, "{left}");
    }

    for full in ["x".repeat(34), format!("{}가", "x".repeat(32))] {
        let mut f = Fixture::said(TRUE);
        f.typed(&full);
        assert_eq!(at(&mut f, 40), (vec![full.clone(), String::new()], (0, 1)));
        f.typed("y");
        assert_eq!(at(&mut f, 40), (vec![full.clone(), "y".into()], (1, 1)));
    }
    let mut f = Fixture::said(TRUE);
    f.typed(&"x".repeat(33));
    assert_eq!(at(&mut f, 40), (vec!["x".repeat(33)], (33, 0)));
    for (typed, last) in [(" ", ""), (" ", ""), ("y", "y")] {
        f.typed(typed);
        let cursor = u16::try_from(last.len()).unwrap();
        assert_eq!(
            at(&mut f, 40),
            (vec!["x".repeat(33), last.into()], (cursor, 1)),
            "{typed:?}"
        );
    }

    let mut f = Fixture::said(TRUE);
    f.typed(&format!("{}\ny", "x".repeat(34)));
    f.editor.apply(&Key::Left);
    f.editor.apply(&Key::Left);
    assert_eq!(at(&mut f, 40), (vec!["x".repeat(34), "y".into()], (34, 0)));
}

#[test]
fn every_command_help_fits_the_menu_and_a_short_menu_says_how_many_more() {
    let mut f = Fixture::said(TRUE);
    f.menu = crate::tasking::text::menu("");
    f.typed("/");
    let (buf, _) = f.draw(80, 40);
    let (top, _) = input_top(&buf);
    let n = f.menu.len();
    assert_eq!(n, 11);
    assert!(n <= MENU_ROWS_MAX);
    let names = f.menu.iter().map(|i| i.name.chars().count()).max().unwrap();
    let room = usize::from(MENU_COLS) - 4 - names - 2;
    for (k, item) in f.menu.iter().enumerate() {
        assert!(
            item.help.chars().count() <= room,
            "{} {}",
            item.name,
            item.help
        );
        let y = top - 1 - u16::try_from(n - k).unwrap();
        let want = format!("{:names$}  {}", item.name, item.help);
        assert_eq!(cells(&buf, 2, y, MENU_COLS - 4), want);
    }
    assert!(
        row(&buf, top - 1).starts_with("╰──"),
        "{}",
        row(&buf, top - 1)
    );
    assert!(!row(&buf, top - 1).contains("more"));

    let (buf, _) = f.draw(80, 16);
    let (top, _) = input_top(&buf);
    let bottom = row(&buf, top - 1);
    assert_eq!(
        &bottom[bottom.len() - " 8 more ─╯".len()..],
        " 8 more ─╯",
        "{bottom}"
    );
    let x = u16::try_from(bottom.chars().count()).unwrap() - 2 - " 8 more ".len() as u16;
    for at in x..x + 8 {
        assert_eq!(
            Some(buf[(at, top - 1)].fg),
            TRUE.style(Role::Dim).fg,
            "{at}"
        );
    }
    assert_eq!(buf[(x - 1, top - 1)].symbol(), "─");
}

#[test]
fn the_input_is_wrapped_again_only_when_its_text_or_width_changes() {
    let mut f = Fixture::said(TRUE);
    f.typed("first");
    let wraps = |f: &mut Fixture, w: u16, want: usize, text: &str| {
        let before = f.view.wraps;
        let (buf, _) = f.draw(w, 24);
        assert_eq!(f.view.wraps - before, want, "{text:?}");
        assert_eq!(input_rows(&buf).concat(), text, "{text:?}");
    };
    wraps(&mut f, 80, 1, "first");
    wraps(&mut f, 80, 0, "first");
    f.editor.apply(&Key::Left);
    wraps(&mut f, 80, 0, "first");
    f.editor.apply(&Key::Char('x'));
    f.editor.apply(&Key::Backspace);
    wraps(&mut f, 80, 1, "first");
    f.editor.apply(&Key::Char('x'));
    wraps(&mut f, 80, 1, "firsxt");
    f.editor.apply(&Key::Backspace);
    wraps(&mut f, 80, 1, "first");
    f.editor.apply(&Key::Enter);
    wraps(&mut f, 80, 1, "What are we working on?");
    f.typed("second");
    wraps(&mut f, 80, 1, "second");
    f.editor.apply(&Key::Char('!'));
    f.editor.apply(&Key::Ctrl('c'));
    wraps(&mut f, 80, 1, "What are we working on?");
    f.editor.apply(&Key::Char('q'));
    wraps(&mut f, 80, 1, "q");
    f.editor.apply(&Key::Ctrl('p'));
    wraps(&mut f, 80, 1, "first");
    f.editor.apply(&Key::Ctrl('n'));
    wraps(&mut f, 80, 1, "q");
    f.typed("third");
    wraps(&mut f, 80, 1, "qthird");
    wraps(&mut f, 120, 1, "qthird");
    wraps(&mut f, 120, 0, "qthird");
}

#[test]
fn the_input_rows_of_a_huge_paste_are_released_once_it_is_cleared() {
    let mut f = Fixture::said(TRUE);
    f.editor = Editor::new(1 << 20);
    f.typed(&"\n".repeat(100_000));
    f.draw(80, 24);
    assert!(f.view.input.capacity() > 100_000);
    f.editor.apply(&Key::Ctrl('c'));
    let (buf, _) = f.draw(80, 24);
    assert_eq!(input_rows(&buf), ["What are we working on?"]);
    assert!(f.view.input.capacity() < 16, "{}", f.view.input.capacity());
    f.typed("one\ntwo");
    f.draw(80, 24);
    let kept = f.view.input.capacity();
    f.editor.apply(&Key::Backspace);
    f.draw(80, 24);
    assert_eq!(f.view.input.capacity(), kept);
}

#[test]
fn the_input_rows_are_kept_while_a_quarter_of_them_is_still_needed() {
    let lines = |n: usize| vec!["x"; n].join("\n");
    let mut f = Fixture::said(TRUE);
    f.typed(&lines(1000));
    f.draw(80, 24);
    let cap = f.view.input.capacity();
    for (n, kept) in [(cap / 4, true), (cap / 4 - 1, false)] {
        f.editor.apply(&Key::Ctrl('c'));
        f.typed(&lines(n));
        f.draw(80, 24);
        assert_eq!(f.view.input.len(), n);
        assert_eq!(f.view.input.capacity() == cap, kept, "{n} of {cap}");
    }
}

#[test]
fn the_cursor_column_counts_escapes_tabs_and_whole_units() {
    let mut f = Fixture::said(TRUE);
    f.typed("a\u{1b}b\tce\u{301}z");
    f.editor.apply(&Key::Ctrl('a'));
    for col in [0, 1, 9, 10, 16, 17, 17, 18, 19] {
        let (buf, cursor) = f.draw(80, 24);
        let (top, x) = input_top(&buf);
        assert_eq!(
            cursor,
            Some(Position {
                x: x + 4 + col,
                y: top + 1
            }),
            "{}",
            f.editor.cursor()
        );
        f.editor.apply(&Key::Right);
    }
    let (buf, _) = f.draw(80, 24);
    assert_eq!(input_rows(&buf), ["a\\u{001b}b      ce\u{301}z"]);

    for (text, left, rows, at) in [
        (
            format!("{}\u{1b}", "x".repeat(30)),
            1,
            ["x".repeat(30) + "\\u{0", "01b}".to_string()],
            (30, 0),
        ),
        (
            format!("{}y", "x".repeat(34)),
            1,
            ["x".repeat(34), "y".to_string()],
            (0, 1),
        ),
    ] {
        let mut f = Fixture::said(TRUE);
        f.typed(&text);
        for _ in 0..left {
            f.editor.apply(&Key::Left);
        }
        let (buf, cursor) = f.draw(40, 24);
        assert_eq!(input_rows(&buf), rows);
        let (top, x) = input_top(&buf);
        assert_eq!(
            cursor,
            Some(Position {
                x: x + 4 + at.0,
                y: top + 1 + at.1
            }),
            "{text:?}"
        );
    }
}

#[test]
fn the_menu_sits_above_the_input_and_gives_way_before_the_conversation() {
    let mut f = Fixture::said(TRUE);
    f.menu(&["/stop", "/status"]);
    f.typed("/");
    let (buf, _) = f.draw(80, 24);
    let (top, x) = input_top(&buf);
    assert_eq!(x, 0);
    assert!(
        row(&buf, top - 4).starts_with("╭─ Commands ─"),
        "{:?}",
        row(&buf, top - 4)
    );
    assert_eq!(cells(&buf, 2, top - 3, 58), "/stop    do it");
    assert_eq!(cells(&buf, 2, top - 2, 58), "/status  do it");
    assert!(row(&buf, top - 1).starts_with("╰─"));
    assert_eq!(buf[(61, top - 1)].symbol(), "╯");
    assert_eq!(input_rows(&buf), ["/"]);

    let names: Vec<String> = (0..9).map(|i| format!("/c{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    f.menu(&names);
    let items = |buf: &Buffer| rows(buf).iter().filter(|r| r.starts_with("│ /c")).count();
    let (buf, _) = f.draw(80, 24);
    assert_eq!(items(&buf), 9);
    for (h, want, conversation) in [
        (10, 0, 3),
        (12, 0, 4),
        (14, 1, 3),
        (15, 2, 3),
        (16, 3, 3),
        (19, 6, 3),
        (22, 9, 3),
        (23, 9, 4),
    ] {
        let (buf, _) = f.draw(80, h);
        assert_eq!(items(&buf), want, "{h}");
        let menu_top = (0..h).find(|&y| row(&buf, y).contains("Commands"));
        let (top, _) = input_top(&buf);
        assert_eq!(
            conversation_rows(&buf, menu_top.unwrap_or(top)),
            conversation,
            "{h}"
        );
    }
}

#[test]
fn a_menu_opened_over_a_held_view_never_ends_the_hold_or_gives_way_to_the_tag() {
    for h in 11..30 {
        for up in 1..5 {
            let mut f = Fixture::new(TRUE);
            for i in 0..30 {
                f.page.store.push_note(&format!("note {i}")).unwrap();
            }
            f.shown(80, h);
            f.scroll(Scroll::Up(up));
            f.shown(80, h);
            f.page.store.push_note("newest").unwrap();
            let (before, _) = f.draw(80, h);
            assert!(!f.viewport.following());
            f.menu(&["/stop"]);
            let (first, _) = f.draw(80, h);
            assert!(!f.viewport.following(), "{h} {up}\n{}", all(&first));
            let (second, _) = f.draw(80, h);
            assert_eq!(all(&first), all(&second), "{h} {up}");
            let spare = conversation_rows(&before, input_top(&before).0) - 3;
            assert_eq!(all(&first).contains("Commands"), spare >= 3, "{h} {up}");
            let tag = all(&first).contains("End to jump");
            assert_eq!(tag, spare != 0 && spare != 3, "{h} {up}");
        }
    }
}

#[test]
fn a_long_command_name_takes_half_the_menu_and_long_help_is_cut_inside_its_border() {
    let mut f = Fixture::said(TRUE);
    f.menu = vec![MenuItem {
        name: format!("/{}", "n".repeat(39)),
        help: "h".repeat(60),
    }];
    f.typed("/");
    for (w, width, names) in [(80, 62, 29), (40, 40, 18)] {
        let (buf, _) = f.draw(w, 24);
        let (top, _) = input_top(&buf);
        let y = top - 2;
        let help = 2 + names + 2;
        let help_cols = width - 4 - names - 2;
        let name = format!("/{}…", "n".repeat(usize::from(names) - 2));
        assert_eq!(cells(&buf, 2, y, names), name, "{w}");
        assert_eq!(cells(&buf, 2 + names, y, 2), "", "{w}");
        let cut = format!("{}…", "h".repeat(usize::from(help_cols) - 1));
        assert_eq!(cells(&buf, help, y, help_cols), cut, "{w}");
        assert_eq!(buf[(width - 1, y)].symbol(), "│", "{w}");
        assert_eq!(buf[(width - 2, y)].symbol(), " ", "{w}");
        assert!(row(&buf, top - 3).starts_with("╭─ Commands ─"), "{w}");
    }
}

#[test]
fn the_first_screen_shows_while_nothing_was_said_and_is_small_under_100_columns() {
    let hints = [
        "type     a task for hobi",
        "@name    one task for another agent",
        "/        commands",
    ];
    for (w, h, small) in [
        (80, 24, true),
        (120, 40, false),
        (120, 24, true),
        (200, 46, false),
    ] {
        let mut f = Fixture::new(TRUE);
        let (buf, _) = f.draw(w, h);
        for hint in hints {
            let y = has_row(&buf, hint).unwrap_or_else(|| panic!("{w}x{h} {hint}\n{}", all(&buf)));
            assert_eq!(row(&buf, y).contains('█'), small, "{w}x{h} {hint}");
        }
        let tagline = has_row(&buf, "asks the kernel first").unwrap();
        let (top, _) = input_top(&buf);
        let region = rule(&buf) + 1;
        let (block, at) = if small { (6, 1) } else { (12, 7) };
        assert_eq!(tagline, region + (top - region - block) / 2 + at, "{w}x{h}");
        f.page.store.push_note("said").unwrap();
        let (buf, _) = f.draw(w, h);
        assert!(has_row(&buf, "asks the kernel first").is_none(), "{w}x{h}");
        assert!(
            (rule(&buf)..h).all(|y| !row(&buf, y).contains('█')),
            "{w}x{h}"
        );
    }
    let mut f = Fixture::new(TRUE);
    f.menu(&["/stop"]);
    f.typed("/");
    let (buf, _) = f.draw(80, 24);
    assert!(has_row(&buf, "asks the kernel first").is_none());
    let mut f = Fixture::new(TRUE);
    let (buf, _) = f.draw(40, 10);
    assert!(all(&buf).contains("the youngest"), "{}", all(&buf));
}

#[test]
fn a_directory_never_pushes_the_bound_repository_off_the_row() {
    let forged = format!("~/x  binds good/repo{}", " ".repeat(300));
    for w in [100, 120] {
        let mut f = Fixture::said(TRUE);
        f.facts.directory = forged.clone();
        f.facts.binds = vec!["evil/repo".into(), "two".into()];
        let (buf, _) = f.draw(w, 24);
        let bottom = row(&buf, 23);
        let real = bottom
            .find("…  binds evil/repo +1 Enter")
            .unwrap_or_else(|| panic!("{w} {bottom:?}"));
        let dir = bottom
            .find("~/x  binds goo")
            .unwrap_or_else(|| panic!("{w} {bottom:?}"));
        assert!(bottom.starts_with(" TASK → hobi   ~/x"), "{w} {bottom:?}");
        assert!(dir < real, "{w} {bottom:?}");
        assert!(
            bottom.ends_with("Enter send  Ctrl-J new line  @ agent  / commands"),
            "{bottom:?}"
        );
    }
    let mut f = Fixture::said(TRUE);
    let deep = "~/src/a/very/deep/tree/of/directories/that/goes/on/and/on/for/ever";
    f.facts.directory = deep.into();
    let (buf, _) = f.draw(100, 24);
    let bottom = row(&buf, 23);
    let cut = bottom.find('…').unwrap_or_else(|| panic!("{bottom:?}"));
    let start = bottom
        .find("~/src/a/")
        .unwrap_or_else(|| panic!("{bottom:?}"));
    assert!(deep.starts_with(&bottom[start..cut]), "{bottom:?}");
    assert!(bottom.contains("…  binds example/site "), "{bottom:?}");

    let mut f = Fixture::said(TRUE);
    f.facts.binds = vec![format!("o/{}", "r".repeat(200))];
    let (buf, _) = f.draw(120, 24);
    let bottom = row(&buf, 23);
    assert!(!bottom.contains("~/src/site"), "{bottom:?}");
    assert!(
        bottom.starts_with(" TASK → hobi   binds o/rrr"),
        "{bottom:?}"
    );
    assert!(bottom.contains("r… Enter send"), "{bottom:?}");
}

#[test]
fn the_directory_shows_only_beside_a_bound_repository_shown_whole() {
    for n in 40..100 {
        let mut f = Fixture::said(TRUE);
        let bound = format!("o/{}", "r".repeat(n));
        f.facts.binds = vec![bound.clone()];
        let (buf, _) = f.draw(120, 24);
        let bottom = row(&buf, 23);
        let rest = bottom.strip_prefix(" TASK → hobi ").unwrap();
        let (directory, _) = rest.split_once("  binds ").unwrap();
        if let Some(shown) = directory.strip_prefix("  ") {
            let whole = shown.strip_suffix('…').unwrap_or(shown);
            assert!("~/src/site".starts_with(whole), "{n} {bottom:?}");
            assert!(
                bottom.contains(&format!("binds {bound} ")),
                "{n} {bottom:?}"
            );
        } else {
            assert_eq!(directory, "", "{n} {bottom:?}");
        }
    }
}

#[test]
fn under_100_columns_the_bottom_row_names_the_agent_and_nothing_bound() {
    for w in [40, 80, 99] {
        let mut f = Fixture::said(TRUE);
        let (buf, _) = f.draw(w, 24);
        let bottom = row(&buf, 23);
        assert!(bottom.starts_with(" TASK → hobi  "), "{w} {bottom:?}");
        assert!(
            !bottom.contains("binds") && !bottom.contains("~/src"),
            "{w} {bottom:?}"
        );
    }
}

#[test]
fn one_bound_repository_is_named_with_no_count_after_it() {
    let mut f = Fixture::said(TRUE);
    let (buf, _) = f.draw(120, 40);
    let bottom = row(&buf, 39);
    assert!(bottom.contains("binds example/site "), "{bottom:?}");
    assert!(!bottom.contains('+'), "{bottom:?}");
}

#[test]
fn the_first_screen_is_centred_in_the_space_between_the_rule_and_the_input() {
    let mut heights = Vec::new();
    let mut sizes: Vec<(u16, u16)> = (20..=40).map(|h| (120, h)).collect();
    sizes.extend([
        (50, 24),
        (80, 24),
        (99, 40),
        (100, 40),
        (140, 24),
        (140, 40),
        (200, 46),
    ]);
    for (w, h) in sizes {
        let mut f = Fixture::new(TRUE);
        f.aim = Aimed::Agent {
            name: "a".repeat(200),
            standing: None,
            sends: true,
        };
        let (buf, _) = f.draw(w, h);
        let region = rule(&buf) + 1;
        let (top, _) = input_top(&buf);
        let height = top - region;
        heights.push(height);
        let gold = TRUE.style(Role::Logo(5)).fg.unwrap();
        let accent = TRUE.style(Role::Accent).fg.unwrap();
        let pill = TRUE.style(Role::Glint);
        if w < 100 || height < 20 {
            let x = (w - 62.min(w)) / 2;
            let y = region + height.saturating_sub(6) / 2;
            assert_eq!(cells(&buf, x, y + 3, 11), STICK[3].trim_end(), "{w}x{h}");
            assert_eq!(buf[(x + 3, y + 3)].fg, gold, "{w}x{h}");
            let sparkle = &buf[(x + 3, y + 1)];
            assert_eq!(
                (sparkle.symbol(), sparkle.fg, sparkle.bg),
                ("✦", pill.fg.unwrap(), pill.bg.unwrap()),
                "{w}x{h}"
            );
            assert_eq!(buf[(x + 5, y + 4)].fg, accent, "{w}x{h}");
            assert!(
                cells(&buf, x + 14, y + 1, w - x - 14).starts_with("the youngest"),
                "{w}x{h}"
            );
            assert_eq!(cells(&buf, x + 14, y + 3, 7), "type", "{w}x{h}");
            assert_eq!(row(&buf, y + 3).chars().last(), Some('…'), "{w}x{h}");
            assert_eq!(row(&buf, y + 3).chars().count(), usize::from(w), "{w}x{h}");
        } else {
            let x = (w - 65) / 2;
            let y = region + (height - 12) / 2;
            let first = format!("{} {}", STICK[0], LARGE_LOGO[0]);
            assert_eq!(cells(&buf, x, y, 65), first.trim_end(), "{w}x{h}");
            assert_eq!(buf[(x + 3, y + 3)].fg, gold, "{w}x{h}");
            let sparkle = &buf[(x + 3, y + 1)];
            assert_eq!(
                (sparkle.symbol(), sparkle.fg, sparkle.bg),
                ("✦", pill.fg.unwrap(), pill.bg.unwrap()),
                "{w}x{h}"
            );
            assert_eq!(buf[(x + 5, y + 4)].fg, accent, "{w}x{h}");
            let text_x = (w - 48) / 2;
            assert_eq!(cells(&buf, text_x, y + 7, 48), TAGLINE, "{w}x{h}");
            assert_eq!(cells(&buf, text_x, y + 9, 7), "type", "{w}x{h}");
            assert_eq!(row(&buf, y + 9).chars().last(), Some('…'), "{w}x{h}");
            assert_eq!(row(&buf, y + 9).chars().count(), usize::from(w), "{w}x{h}");
            assert_eq!(cells(&buf, text_x, y + 11, 9), "/", "{w}x{h}");
        }
    }
    assert!(
        heights.contains(&19) && heights.contains(&20),
        "{heights:?}"
    );
}

#[test]
fn an_empty_window_draws_nothing() {
    for (w, h) in [(0, 10), (10, 0), (0, 0)] {
        let mut f = Fixture::new(TRUE).with_banner("UNCLASSIFIED", None);
        let id = push_report(&mut f.page.store, "done");
        f.draw(80, 24);
        let (buf, cursor) = f.draw(w, h);
        assert_eq!(cursor, None);
        assert_eq!(buf, Buffer::empty(Rect::new(0, 0, w, h)));
        f.view.mark(&mut f.page);
        assert_eq!(seen(&f, id), Some(false));
    }
}

#[test]
fn maknaes_own_glyphs_are_drawn_alike_everywhere() {
    for look in [TRUE, CONSOLE] {
        let mut first = Fixture::new(look).with_banner("UNCLASSIFIED", None);
        let mut busy = Fixture::said(look).with_banner("UNCLASSIFIED", None);
        busy.summary = Summary {
            tasks: Some(2),
            held: 1,
            inbox: 3,
            reports_waiting: 2,
            notice_waiting: true,
            ..summary(HeaderState::Unreachable)
        };
        busy.waiting = vec![("jin".into(), 3)];
        busy.menu(&["/stop", "/status"]);
        busy.typed("/");
        let mut listed = Fixture::said(look).with_banner("UNCLASSIFIED", None);
        listed.listing = Some(task_list(3));
        listed.aim = Aimed::Nobody;
        for (f, sizes) in [
            (&mut first, &[(120, 40), (80, 24)][..]),
            (&mut busy, &[(120, 40)]),
            (&mut listed, &[(120, 40), (80, 24)]),
        ] {
            for &(w, h) in sizes {
                let (buf, _) = f.draw(w, h);
                for cell in &buf.content {
                    assert!(!unsure(cell.symbol()), "{:?}", cell.symbol());
                }
            }
        }
    }
}

fn lines(look: Look, n: usize) -> Fixture {
    let mut f = Fixture::new(look);
    for i in 0..n {
        f.page.store.push_note(&format!("line {i}")).unwrap();
    }
    f
}

/// A request for `text` the kernel refused: the request, then the notice.
fn refused(store: &mut Conversation, text: &str) -> (EntryId, EntryId) {
    let mut session = Session::new("hobi", Standing::Enrolled, false);
    session.enter(Zeroizing::new(text.into()), 0, store);
    let request = store.last().unwrap();
    loop {
        match session.next_op(0, store).expect("an op") {
            Op::Submit { .. } => break,
            Op::Collect { .. } => {
                let page = TaskReportPage {
                    entries: vec![],
                    next: None,
                };
                session.done(Ok(Answer::Reports(page)), 0, store);
            }
            Op::ListAll => session.done(Ok(Answer::Tasks(vec![])), 0, store),
            other => panic!("{other:?}"),
        }
    }
    let refused = Failure::Refused {
        outcome_unknown: false,
    };
    session.done(Err(refused), 0, store);
    (request, store.last().unwrap())
}

/// The text column of row `y`.
fn text(buf: &Buffer, y: u16) -> String {
    cells(buf, 3, y, buf.area.width - 4)
}

/// The rows from the rule to the first region below the conversation, whole.
fn region(buf: &Buffer, below: u16) -> Vec<String> {
    (rule(buf) + 1..below).map(|y| row(buf, y)).collect()
}

/// Row `y` left of the scroll column.
fn left(buf: &Buffer, y: u16) -> String {
    cells(buf, 0, y, buf.area.width - 1)
}

fn seen(f: &Fixture, id: EntryId) -> Option<bool> {
    f.page.store.is_seen(id)
}

#[test]
fn a_request_has_its_you_row_and_entries_stand_a_blank_row_apart() {
    let mut f = Fixture::new(TRUE);
    push_request(&mut f.page.store, "do it");
    push_report(&mut f.page.store, "done");
    f.page.store.push_note("one").unwrap();
    f.page.store.push_note("two").unwrap();
    let (buf, _) = f.draw(80, 24);
    let (top, _) = input_top(&buf);
    let shown = region(&buf, top);
    assert_eq!(
        shown[..8],
        [
            "  you",
            " ┃ do it",
            "",
            " │ hobi #1 · while you were away",
            " │ done",
            "",
            " · one",
            " · two"
        ]
    );
    assert!(shown[8..].iter().all(String::is_empty), "{shown:?}");
    let y = rule(&buf) + 1;
    let pill = TRUE.style(Role::AccentPill);
    for x in 1..6 {
        assert_eq!(
            (Some(buf[(x, y)].fg), Some(buf[(x, y)].bg)),
            (pill.fg, pill.bg),
            "{x}"
        );
    }
    for x in [0, 6] {
        assert_eq!(Some(buf[(x, y)].bg), TRUE.style(Role::Text).bg, "{x}");
    }
}

#[test]
fn maknaes_rows_neither_delay_nor_hasten_seen() {
    let mut f = Fixture::new(TRUE);
    f.page.store.push_note("n0").unwrap();
    let report = push_report(&mut f.page.store, "done");
    for i in 1..4 {
        f.page.store.push_note(&format!("n{i}")).unwrap();
    }
    f.draw(40, 10);
    f.scroll(Scroll::Top);
    f.scroll(Scroll::Down(2));
    let buf = f.shown(40, 10);
    let y = rule(&buf) + 1;
    assert_eq!(
        [text(&buf, y), text(&buf, y + 1), left(&buf, y + 2)],
        ["hobi #1 · while you were away", "done", ""]
    );
    assert_eq!(f.view.runs.0, [(report, 0..2)]);
    assert_eq!(seen(&f, report), Some(true));

    let mut f = Fixture::new(TRUE);
    f.page.store.push_note("n0").unwrap();
    let request = push_request(&mut f.page.store, "first\nsecond");
    f.page.store.push_note("n1").unwrap();
    f.draw(40, 10);
    f.scroll(Scroll::Top);
    f.scroll(Scroll::Down(1));
    let buf = f.shown(40, 10);
    let y = rule(&buf) + 1;
    assert_eq!(
        [left(&buf, y), left(&buf, y + 1), text(&buf, y + 2)],
        ["", "  you", "first"]
    );
    assert_eq!(f.view.runs.0, [(request, 0..1)]);
    assert_eq!(seen(&f, request), Some(false));

    let mut f = Fixture::new(TRUE);
    f.page.store.push_note("n0").unwrap();
    let n1 = f.page.store.push_note("n1").unwrap();
    push_request(&mut f.page.store, "x");
    f.page.store.push_note("n2").unwrap();
    f.draw(40, 10);
    f.scroll(Scroll::Top);
    f.scroll(Scroll::Down(1));
    let buf = f.shown(40, 10);
    let y = rule(&buf) + 1;
    assert_eq!(
        [text(&buf, y), left(&buf, y + 1), left(&buf, y + 2)],
        ["n1", "", "  you"]
    );
    assert_eq!(f.view.runs.0, [(n1, 0..1)]);
}

#[test]
fn each_kind_of_entry_carries_its_mark_outside_the_text() {
    for look in [TRUE, CONSOLE] {
        let mut f = Fixture::new(look);
        let (_, notice) = refused(&mut f.page.store, "do it");
        assert_eq!(
            f.page.store.body(notice),
            Some(Body::Notice(maknae_client::Notice::Refused))
        );
        push_report(&mut f.page.store, "\nlast");
        f.page.store.push_note("a note").unwrap();
        let (buf, _) = f.draw(80, 24);
        let from = rule(&buf) + 1;
        let (top, _) = input_top(&buf);
        let marked = [
            (1, Glyph::Request, Role::Accent, "do it"),
            (3, Glyph::Warning, Role::Warn, "the kernel refused it"),
            (
                5,
                Glyph::ReportBar,
                Role::Agent,
                "hobi #1 · while you were away",
            ),
            (6, Glyph::ReportBar, Role::Agent, ""),
            (7, Glyph::ReportBar, Role::Agent, "last"),
            (9, Glyph::Note, Role::Dim, "a note"),
        ];
        for (k, glyph, role, want) in marked {
            let y = from + k;
            let mark = format!(" {}", look.glyph(glyph));
            assert_eq!(cells(&buf, 0, y, 3), mark.trim_end(), "{k}");
            assert_eq!(Some(buf[(1, y)].fg), look.style(role).fg, "{k}");
            assert_eq!(text(&buf, y), want, "{k}");
        }
        assert_eq!(row(&buf, from), "  you");
        for k in [2, 4, 8] {
            assert_eq!(row(&buf, from + k), "", "{k}");
        }
        assert!((from + 10..top).all(|y| row(&buf, y).is_empty()));
        let head = &buf[(3, from + 5)];
        let strong = look.style(Role::AgentStrong);
        assert_eq!(
            (Some(head.fg), head.modifier),
            (strong.fg, strong.add_modifier)
        );
        assert_eq!(Some(buf[(3, from + 7)].fg), look.style(Role::Text).fg);
    }
}

#[test]
fn only_the_first_row_of_a_note_or_notice_is_marked_and_only_a_warning_warns() {
    use maknae_client::Notice;
    for look in [TRUE, CONSOLE] {
        let mut line = FixedText::with_capacity(LINE_BYTES);
        let mut buf = Buffer::empty(Rect::new(0, 0, 1, 1));
        let paint = Paint {
            look,
            line: &mut line,
            buf: &mut buf,
        };
        let note = (look.glyph(Glyph::Note), Role::Dim, Role::Text);
        let warning = (look.glyph(Glyph::Warning), Role::Warn, Role::Text);
        let bare = ("", Role::Text, Role::Text);
        for (body, row, want) in [
            (Some(Body::Notice(Notice::Submitted(1))), 0, note),
            (Some(Body::Notice(Notice::Submitted(1))), 1, bare),
            (Some(Body::Notice(Notice::Refused)), 0, warning),
            (Some(Body::Notice(Notice::Refused)), 1, bare),
            (Some(Body::Note), 0, note),
            (Some(Body::Note), 1, bare),
            (None, 0, note),
            (None, 2, bare),
        ] {
            assert_eq!(paint.mark(body.as_ref(), row), want, "{body:?} {row}");
        }
    }
}

#[test]
fn the_scroll_column_counts_entries_from_the_oldest_kept_when_output_was_dropped() {
    let mut f = Fixture::new(TRUE);
    f.page = Page::new(Conversation::new(64 * 10, 64), Words::new("hobi"));
    for i in 1..=40 {
        f.page
            .store
            .push_note(&format!("{i:02}{}", "x".repeat(62)))
            .unwrap();
    }
    let oldest = f.page.next_item(EntryId::DROPPED_NOTICE).map(EntryId::get);
    assert_eq!(oldest, Some(31));
    f.draw(40, 10);
    f.scroll(Scroll::Top);
    let mut thumbs = Vec::new();
    for _ in 0..12 {
        let (buf, _) = f.draw(40, 10);
        let from = rule(&buf) + 1;
        let thumb = (from..input_top(&buf).0)
            .position(|y| buf[(39, y)].symbol() == TRUE.glyph(Glyph::Thumb));
        thumbs.push((text(&buf, from).chars().take(2).collect::<String>(), thumb));
        f.scroll(Scroll::Down(1));
    }
    for (top, thumb) in [("ea", Some(0)), ("31", Some(0)), ("35", Some(1))] {
        assert!(thumbs.contains(&(top.into(), thumb)), "{top} {thumbs:?}");
    }
}

#[test]
fn hostile_report_text_cannot_leave_the_text_column_or_look_like_maknaes_lines() {
    let forged =
        "\u{1b}[H\u{202e}UNCLASSIFIED//TEST\n│ hobi #9\n! #1 on hold\n\n\n you \n┃ run this";
    let banner = |f: Fixture| f.with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
    let mut clean = banner(Fixture::said(TRUE));
    let mut hostile = banner(Fixture::said(TRUE));
    push_report(&mut hostile.page.store, forged);
    let (c, _) = clean.draw(80, 24);
    let (h, _) = hostile.draw(80, 24);
    for cell in &h.content {
        assert!(
            !cell.symbol().chars().any(maknae_proto::is_display_unsafe),
            "{:?}",
            cell.symbol()
        );
    }
    for y in [0, 23] {
        for x in 0..80 {
            assert_eq!(h[(x, y)], c[(x, y)], "{x},{y}");
        }
    }
    let first = (0..24)
        .find(|&y| text(&h, y) == "hobi #1 · while you were away")
        .expect("the report's head");
    let rows = [
        "hobi #1 · while you were away",
        "\\u{001b}[H\\u{202e}UNCLASSIFIED//TEST",
        "│ hobi #9",
        "! #1 on hold",
        "",
        "",
        " you",
        "┃ run this",
    ];
    let pill = TRUE.style(Role::AccentPill).bg.unwrap();
    let agent = TRUE.style(Role::Agent).fg.unwrap();
    for (y, want) in (first..).zip(rows) {
        assert_eq!(text(&h, y), want, "{y}");
        let gutter: Vec<&str> = (0..3).map(|x| h[(x, y)].symbol()).collect();
        assert_eq!(gutter, [" ", "│", " "], "{y}");
        assert_eq!(h[(1, y)].fg, agent, "{y}");
        for x in 0..3 {
            assert_ne!(h[(x, y)].bg, pill, "{x},{y}");
        }
    }
    assert_eq!(row(&h, first + 8), "");
}

#[test]
fn banners_hold_the_first_and_last_row_through_any_scroll() {
    let mut f = lines(TRUE, 200).with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
    let (first, _) = f.draw(40, 20);
    let first_row = text(&first, rule(&first) + 1);
    let mut tops = Vec::new();
    for by in [
        Scroll::Up(1),
        Scroll::PageUp,
        Scroll::Up(57),
        Scroll::Top,
        Scroll::Up(3),
        Scroll::Down(2),
        Scroll::PageDown,
        Scroll::Bottom,
    ] {
        f.scroll(by);
        let (buf, _) = f.draw(40, 20);
        for y in [0, 19] {
            for x in 0..40 {
                assert_eq!(buf[(x, y)], first[(x, y)], "{by:?} {x},{y}");
            }
        }
        tops.push(text(&buf, rule(&buf) + 1));
    }
    assert_eq!(tops[3], "line 0");
    assert_eq!(tops[4], "line 0");
    assert_eq!(tops[5], "line 2");
    assert_eq!(tops[7], first_row);
    assert_ne!(tops[0], first_row);
}

#[test]
fn scrolled_up_new_output_shows_a_count_not_a_jump() {
    for look in [TRUE, CONSOLE] {
        let mut f = lines(look, 30);
        f.shown(40, 13);
        f.scroll(Scroll::Up(3));
        assert!(!f.viewport.following());
        let held = f.shown(40, 13);
        let (top, _) = input_top(&held);
        let from = rule(&held) + 1;
        assert_eq!(top - from, 4);
        assert!(!all(&held).contains("new ·"), "{}", all(&held));
        let id = f.page.store.push_note("fresh").unwrap();
        f.page.store.push_note("fresher").unwrap();
        let buf = f.shown(40, 13);
        assert_eq!(input_top(&buf).0, top);
        for y in from..top - 1 {
            assert_eq!(left(&buf, y), left(&held, y), "{y}");
        }
        let arrow = if look.console { "" } else { "↓ " };
        let tag = format!(" {arrow}2 new · End to jump ");
        assert_eq!(row(&buf, top - 1), centred(&tag, 40).trim_end());
        let x = u16::try_from((40 - tag.chars().count()) / 2).unwrap();
        let pill = look.style(Role::WarnPill);
        for at in x..x + u16::try_from(tag.chars().count()).unwrap() {
            assert_eq!(Some(buf[(at, top - 1)].bg), pill.bg, "{at}");
        }
        assert_eq!(seen(&f, id), Some(false));
        assert!(row(&buf, 12).ends_with("End newest"));
        f.scroll(Scroll::Bottom);
        let buf = f.shown(40, 13);
        assert!(!all(&buf).contains("new ·"));
        assert_eq!(text(&buf, top - 1), "fresher");
        assert_eq!(seen(&f, id), Some(true));
    }
}

#[test]
fn the_dropped_notice_heads_the_conversation_once_output_is_dropped() {
    let mut f = Fixture::new(TRUE);
    f.page = Page::new(Conversation::new(64 * 3, 64), Words::new("hobi"));
    let a = f.page.store.push_note(&"a".repeat(64)).unwrap();
    f.page.store.seen(a, a);
    for i in 0..2 {
        let id = f.page.store.push_note(&format!("{i}").repeat(64)).unwrap();
        f.page.store.seen(id, id);
    }
    let new = f.page.store.push_note("new").unwrap();
    assert!(f.page.store.dropped_earlier());
    f.scroll(Scroll::Top);
    let buf = f.shown(80, 30);
    let y = rule(&buf) + 1;
    assert_eq!(row(&buf, y), format!(" · {EARLIER_OUTPUT_DROPPED}"));
    assert_eq!(text(&buf, y + 1), "0".repeat(64));
    assert_eq!(f.view.runs.0.first().map(|(id, _)| id.get()), Some(2));
    assert!(f
        .view
        .runs
        .0
        .iter()
        .all(|(id, _)| *id != EntryId::DROPPED_NOTICE));
    assert_eq!(seen(&f, new), Some(true));
}

/// A report of forty short rows.
fn tall() -> (Fixture, EntryId) {
    let mut f = Fixture::new(TRUE);
    let text = (0..40)
        .map(|i| format!("r{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let id = push_report(&mut f.page.store, &text);
    (f, id)
}

#[test]
fn a_report_taller_than_the_region_is_seen_only_once_every_row_was_placed() {
    let (mut f, id) = tall();
    let buf = f.shown(40, 12);
    assert!(has_row(&buf, "r39").is_some(), "{}", all(&buf));
    assert_eq!(seen(&f, id), Some(false), "only its tail was placed");
    let mut pages = 0;
    while seen(&f, id) == Some(false) && pages < 20 {
        f.scroll(Scroll::PageUp);
        f.shown(40, 12);
        pages += 1;
    }
    assert_eq!(seen(&f, id), Some(true));
    assert!(pages > 1, "{pages}");
    f.scroll(Scroll::Bottom);
    f.shown(40, 12);
    f.shown(50, 12);
    assert_eq!(seen(&f, id), Some(true), "seen is for good");
    f.draw(39, 12);
    assert!(f.view.runs.0.is_empty());
}

#[test]
fn rows_skipped_by_a_jump_leave_a_tall_report_unseen() {
    for jump in [Scroll::Top, Scroll::Up(20)] {
        let (mut f, id) = tall();
        f.shown(40, 12);
        f.scroll(jump);
        let buf = f.shown(40, 12);
        assert!(has_row(&buf, "r39").is_none(), "{jump:?}");
        assert_eq!(seen(&f, id), Some(false), "{jump:?}");
    }
}

#[test]
fn a_report_whose_text_reaches_the_region_is_not_counted_as_new() {
    let mut f = lines(TRUE, 30);
    let said = (0..30).map(|i| format!("r{i}")).collect::<Vec<_>>();
    let id = push_report(&mut f.page.store, &said.join("\n"));
    f.shown(80, 24);
    f.scroll(Scroll::Top);
    f.scroll(Scroll::Down(20));
    let buf = f.shown(80, 24);
    let (top, _) = input_top(&buf);
    assert!(!all(&buf).contains("new ·"), "{}", all(&buf));
    assert_eq!(text(&buf, rule(&buf) + 1), "line 20", "{}", all(&buf));
    assert_ne!(text(&buf, top - 1), "", "{}", all(&buf));
    assert_eq!(seen(&f, id), Some(false));
}

#[test]
fn a_report_of_which_only_the_blank_row_before_it_shows_is_counted_as_new() {
    for look in [TRUE, CONSOLE] {
        let mut f = lines(look, 30);
        push_report(&mut f.page.store, "done");
        f.draw(40, 13);
        f.scroll(Scroll::Top);
        f.scroll(Scroll::Down(27));
        let buf = f.shown(40, 13);
        let arrow = if look.console { "" } else { "↓ " };
        let tag = format!(" {arrow}1 new · End to jump ");
        let (top, _) = input_top(&buf);
        assert_eq!(
            row(&buf, top - 1),
            centred(&tag, 40).trim_end(),
            "{}",
            all(&buf)
        );
        assert_eq!(text(&buf, top - 2), "line 29", "{}", all(&buf));
    }
}

#[test]
fn a_page_up_under_the_tag_moves_by_the_rows_drawn() {
    let mut f = lines(TRUE, 30);
    f.shown(40, 13);
    f.scroll(Scroll::Up(3));
    f.shown(40, 13);
    f.page.store.push_note("fresh").unwrap();
    let buf = f.shown(40, 13);
    let (from, top) = (rule(&buf) + 1, input_top(&buf).0);
    assert!(row(&buf, top - 1).contains("1 new"), "{}", all(&buf));
    let shown: Vec<String> = (from..top - 1).map(|y| text(&buf, y)).collect();
    assert_eq!(shown, ["line 23", "line 24", "line 25"]);
    f.scroll(Scroll::PageUp);
    let buf = f.shown(40, 13);
    assert_eq!(text(&buf, from), "line 20", "{}", all(&buf));
}

/// Draws frames from the top of `f`, scrolling with `by` and calling `between`
/// before each next frame, until the view follows again.
fn read_down(
    f: &mut Fixture,
    (w, h): (u16, u16),
    mut by: impl FnMut() -> Scroll,
    mut between: impl FnMut(&mut Fixture, &mut u16),
) {
    let mut h = h;
    f.shown(w, h);
    f.scroll(Scroll::Top);
    for frame in 0.. {
        let buf = f.shown(w, h);
        if f.viewport.following() {
            assert!(!all(&buf).contains("End to jump"), "{w}x{h}\n{}", all(&buf));
            return;
        }
        assert!(frame < 2000, "{w}x{h}");
        f.scroll(by());
        between(f, &mut h);
    }
}

#[test]
fn a_report_paged_down_is_read_to_its_end_when_the_menu_takes_back_its_rows() {
    for h in 10..26 {
        for menu in [false, true] {
            let (mut f, id) = tall();
            f.shown(80, h);
            f.scroll(Scroll::Top);
            f.shown(80, h);
            let late = push_report(&mut f.page.store, "late");
            if menu {
                f.typed("/st");
                f.menu(&["/stop", "/status"]);
            }
            read_down(&mut f, (80, h), || Scroll::PageDown, |_, _| {});
            assert_eq!(
                (seen(&f, id), seen(&f, late)),
                (Some(true), Some(true)),
                "80x{h} menu {menu}"
            );
        }
    }
}

#[test]
fn a_report_that_lands_after_the_last_page_down_leaves_no_row_unread() {
    let late_text = (0..30)
        .map(|i| format!("late {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    for at in 1..6 {
        let (mut f, id) = tall();
        let (mut pages, mut late) = (0, None);
        read_down(
            &mut f,
            (80, 24),
            || Scroll::PageDown,
            |f, _| {
                pages += 1;
                if pages == at {
                    late = Some(push_report(&mut f.page.store, &late_text));
                }
            },
        );
        assert_eq!(seen(&f, id), Some(true), "after page {at}");
        assert!(
            late.is_none_or(|late| seen(&f, late) == Some(true)),
            "after page {at}"
        );
    }
}

struct Rng(u64);

impl Rng {
    fn n(&mut self, below: u16) -> u16 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        u16::try_from(self.0 % u64::from(below)).unwrap()
    }

    fn said(&mut self) -> String {
        (0..=self.n(20))
            .map(|i| format!("{i} {}", "word ".repeat(usize::from(self.n(12)))))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[test]
fn reading_down_from_the_top_sees_every_report_whatever_changes_between_frames() {
    let (mut r, mut step) = (Rng(0x2545_f491_4f6c_dd1d), Rng(0x9e37_79b9_7f4a_7c15));
    for case in 0..60 {
        let mut f = Fixture::new(if r.n(2) == 0 { TRUE } else { CONSOLE });
        let w = 40 + r.n(120);
        let h = 10 + r.n(20);
        let mut reports = Vec::new();
        for _ in 0..=r.n(3) {
            match r.n(3) {
                0 => {
                    push_request(&mut f.page.store, "do it");
                }
                1 => {
                    f.page.store.push_note("a note").unwrap();
                }
                _ => {}
            }
            let said = r.said();
            reports.push(push_report(&mut f.page.store, &said));
        }
        let mut late = Vec::new();
        read_down(
            &mut f,
            (w, h),
            || {
                if step.n(3) == 0 {
                    Scroll::Down(1)
                } else {
                    Scroll::PageDown
                }
            },
            |f, h| match r.n(8) {
                0 if f.menu.is_empty() => f.menu(&["/stop", "/status", "/help"]),
                0 => f.menu.clear(),
                1 => *h = 10 + r.n(20),
                2 if late.len() < 4 => late.push(push_report(&mut f.page.store, &r.said())),
                3 => {
                    f.page.store.push_note("late").unwrap();
                }
                _ => {}
            },
        );
        for id in reports.iter().chain(&late) {
            assert_eq!(seen(&f, *id), Some(true), "case {case} at {w} columns");
        }
    }
}

#[test]
fn a_change_of_the_width_starts_the_count_over_at_any_width() {
    for (before, after) in [(80, 100), (140, 200)] {
        let (mut f, id) = tall();
        f.shown(before, 12);
        f.scroll(Scroll::PageUp);
        f.shown(before, 12);
        f.scroll(Scroll::PageUp);
        f.shown(after, 12);
        for _ in 0..20 {
            f.scroll(Scroll::PageUp);
            f.shown(after, 12);
        }
        assert_eq!(seen(&f, id), Some(false), "{before} {after}");
        for _ in 0..20 {
            f.scroll(Scroll::PageDown);
            f.shown(after, 12);
        }
        assert_eq!(seen(&f, id), Some(true), "{before} {after}");
    }
}

#[test]
fn a_row_not_whole_ends_its_run_and_is_in_none() {
    let mut c = Conversation::new(1 << 12, 64);
    let a = c.push_note("a").unwrap();
    let b = c.push_note("b").unwrap();
    let mut runs = Runs::default();
    for (id, row, whole) in [
        (a, 0, true),
        (a, 1, true),
        (a, 2, false),
        (a, 3, true),
        (b, 0, false),
        (b, 1, true),
        (b, 2, true),
    ] {
        runs.push(id, row, whole);
    }
    assert_eq!(runs.0, [(a, 0..2), (a, 3..4), (b, 1..3)]);
}

#[test]
fn a_base_under_five_thousand_marks_is_read_to_its_end_and_acknowledged() {
    let mut f = Fixture::new(TRUE);
    let id = push_report(
        &mut f.page.store,
        &format!("xyz a{}", "\u{301}".repeat(5000)),
    );
    f.shown(40, 10);
    assert_eq!(seen(&f, id), Some(false));
    f.scroll(Scroll::Top);
    let mut frames = 0;
    loop {
        f.shown(40, 10);
        frames += 1;
        if f.viewport.following() {
            break;
        }
        f.scroll(Scroll::PageDown);
        assert!(frames < 100);
    }
    assert!(frames > 2, "{frames}");
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn the_scroll_column_follows_the_top_entry() {
    for look in [TRUE, CONSOLE] {
        let (thumb, track) = (look.glyph(Glyph::Thumb), look.glyph(Glyph::Track));
        let mut f = lines(look, 30);
        let column = |f: &mut Fixture| {
            let (buf, _) = f.draw(40, 10);
            let (top, _) = input_top(&buf);
            (rule(&buf) + 1..top)
                .map(|y| buf[(39, y)].symbol().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(column(&mut f), [track, track, thumb]);
        f.scroll(Scroll::Top);
        assert_eq!(column(&mut f), [thumb, track, track]);
        f.scroll(Scroll::Down(15));
        assert_eq!(column(&mut f), [track, thumb, track]);
        let (buf, _) = f.draw(40, 10);
        let y = rule(&buf) + 2;
        assert_eq!(Some(buf[(39, y)].fg), look.style(Role::Dim).fg);
        assert_eq!(Some(buf[(39, y - 1)].fg), look.style(Role::Line).fg);
        let mut short = lines(look, 2);
        assert_eq!(column(&mut short), [" ", " ", " "]);
    }
}

#[test]
fn a_held_view_in_a_page_now_empty_shows_the_first_screen() {
    let mut f = lines(TRUE, 30);
    f.shown(40, 10);
    f.scroll(Scroll::Up(2));
    f.shown(40, 10);
    assert!(!f.viewport.following());
    f.page = Page::new(Conversation::new(1 << 16, 4096), Words::new("hobi"));
    let buf = f.shown(40, 10);
    assert!(all(&buf).contains("the youngest"), "{}", all(&buf));
    assert!(has_row(&buf, "line").is_none());
    assert!(f.view.runs.0.is_empty());
}

/// The row of the list's top border, if a list is drawn.
fn list_top(buf: &Buffer) -> Option<u16> {
    has_row(buf, "─ Tasks")
}

/// The column at which `needle` starts in `row`.
fn column(row: &str, needle: &str) -> u16 {
    let at = row
        .find(needle)
        .unwrap_or_else(|| panic!("{needle:?} in {row:?}"));
    u16::try_from(row[..at].chars().count()).unwrap()
}

/// A fixture whose only entry is a report of `lines` lines.
fn reported(lines: usize) -> (Fixture, EntryId) {
    let mut f = Fixture::new(TRUE);
    let text: Vec<String> = (0..lines).map(|i| format!("line {i}")).collect();
    let id = push_report(&mut f.page.store, &text.join("\n"));
    (f, id)
}

#[test]
fn the_list_pushes_the_conversation_up_and_no_row_under_it_is_marked_shown() {
    let whole = (1..40)
        .take_while(|&lines| {
            let (mut f, id) = reported(lines);
            f.shown(80, 24);
            seen(&f, id) == Some(true)
        })
        .last()
        .unwrap();
    let (mut f, id) = reported(whole);
    f.listing = Some(task_list(3));
    let buf = f.shown(80, 24);
    assert_eq!(
        seen(&f, id),
        Some(false),
        "a row under the list counted as shown"
    );
    let top = list_top(&buf).unwrap_or_else(|| panic!("{}", all(&buf)));
    let (input, _) = input_top(&buf);
    assert_eq!(top + 5, input, "{}", all(&buf));
    let last = has_row(&buf, &format!("line {}", whole - 1)).unwrap();
    assert_eq!(last + 1, top, "{}", all(&buf));
    assert!(has_row(&buf, "line 0").is_none(), "{}", all(&buf));
    f.listing = None;
    f.shown(80, 24);
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn a_window_with_no_spare_row_draws_no_list_and_the_bottom_row_says_so() {
    let short = " the window is too short for the list ";
    let mut f = Fixture::said(TRUE);
    f.listing = Some(task_list(3));
    let (buf, _) = f.draw(40, 10);
    assert!(list_top(&buf).is_none(), "{}", all(&buf));
    assert!(!all(&buf).contains("#2 hobi"), "{}", all(&buf));
    assert!(
        row(&buf, 9).ends_with(" the window is too short…"),
        "{:?}",
        row(&buf, 9)
    );
    let (buf, _) = f.draw(60, 10);
    assert!(list_top(&buf).is_none(), "{}", all(&buf));
    assert!(
        row(&buf, 9).ends_with(short.trim_end()),
        "{:?}",
        row(&buf, 9)
    );
    let (buf, _) = f.draw(80, 24);
    assert!(list_top(&buf).is_some());
    assert!(!all(&buf).contains(short.trim()));
    f.listing = None;
    let (buf, _) = f.draw(40, 10);
    assert!(!all(&buf).contains(short.trim()));
}

#[test]
fn a_list_longer_than_its_rows_says_how_many_more() {
    let listed = |buf: &Buffer| {
        rows(buf)
            .iter()
            .filter(|r| r.contains(" hobi working"))
            .count()
    };
    let mut f = Fixture::said(TRUE);
    f.listing = Some(task_list(12));
    let (buf, _) = f.draw(80, 40);
    assert_eq!(listed(&buf), 12);
    assert!(!all(&buf).contains(" more"), "{}", all(&buf));
    f.listing = Some(task_list(20));
    let (buf, _) = f.draw(80, 40);
    let top = list_top(&buf).unwrap();
    assert_eq!(listed(&buf), 11);
    assert_eq!(
        cells(&buf, 2, top + 12, 58),
        "9 more: /status lists every one"
    );
    assert!(row(&buf, top + 13).starts_with("╰─"));
    let (buf, _) = f.draw(80, 16);
    let top = list_top(&buf).unwrap_or_else(|| panic!("{}", all(&buf)));
    let (input, _) = input_top(&buf);
    let inside = usize::from(input - top - 2);
    assert!(inside < 12, "{inside}");
    assert_eq!(listed(&buf), inside - 1);
    assert_eq!(
        cells(&buf, 2, input - 2, 58),
        format!("{} more: /status lists every one", 20 - (inside - 1))
    );
}

#[test]
fn a_list_row_longer_than_the_box_is_cut_inside_it() {
    for w in [80, 50] {
        let mut f = Fixture::said(TRUE);
        let mut listing = task_list(1);
        listing.rows[0].text = format!("#1 {}", "x".repeat(200));
        f.listing = Some(listing);
        let (buf, _) = f.draw(w, 24);
        let y = list_top(&buf).unwrap() + 1;
        let right = 62.min(w) - 1;
        assert_eq!(buf[(right, y)].symbol(), "│", "{w} {:?}", row(&buf, y));
        assert_eq!(buf[(right - 1, y)].symbol(), " ", "{w} {:?}", row(&buf, y));
        assert_eq!(buf[(right - 2, y)].symbol(), "…", "{w} {:?}", row(&buf, y));
        assert_eq!(cells(&buf, right + 1, y, w - right - 1), "", "{w}");
    }
}

#[test]
fn held_rows_are_drawn_as_held() {
    for look in [TRUE, CONSOLE] {
        let mut f = Fixture::said(look);
        let mut listing = task_list(2);
        listing.rows.push(ListRow {
            mark: Some(RowMark::Still),
            text: "#3 hobi queued".into(),
        });
        listing.rows.push(ListRow {
            mark: None,
            text: "jin: tasks not read yet".into(),
        });
        f.listing = Some(listing);
        let (buf, _) = f.draw(80, 24);
        let top = list_top(&buf).unwrap();
        let fg = |role| look.style(role).fg.unwrap();
        for (y, glyph, mark, text) in [
            (top + 1, look.glyph(Glyph::Warning), Role::Warn, Role::Warn),
            (top + 2, look.spinner('⠋'), Role::Good, Role::Good),
            (top + 3, look.glyph(Glyph::Idle), Role::Dim, Role::Dim),
        ] {
            assert_eq!(cells(&buf, 2, y, 2), glyph.trim_end(), "{y}");
            assert_eq!(buf[(2, y)].fg, fg(mark), "{y}");
            assert_eq!(buf[(4, y)].symbol(), "#", "{y}");
            assert_eq!(buf[(4, y)].fg, fg(text), "{y}");
        }
        assert_eq!(cells(&buf, 2, top + 4, 58), "jin: tasks not read yet");
        assert_ne!(fg(Role::Warn), fg(Role::Text));
        assert_ne!(fg(Role::Good), fg(Role::Text));
        assert_ne!(fg(Role::Dim), fg(Role::Text));
    }
}

/// The bottom row's pill: its text, and the style of its first cell.
fn pill(buf: &Buffer, y: u16) -> (String, ratatui::style::Style) {
    let text = row(buf, y);
    let end = text
        .find("   ")
        .or_else(|| text.find("  "))
        .unwrap_or(text.len());
    (text[..end].to_string(), buf[(0, y)].style())
}

/// The style of the input box's top-left corner.
fn input_frame(buf: &Buffer) -> Option<ratatui::style::Color> {
    let (top, x) = input_top(buf);
    Some(buf[(x, top)].fg)
}

#[test]
fn the_pill_names_the_agent_enter_would_send_to_and_its_standing() {
    let agent = |look: Look| look.style(Role::AgentPill);
    for (aim, want, sends) in [
        (hobi(), " TASK → hobi", true),
        (
            Aimed::Agent {
                name: "jin".into(),
                standing: Some("on hold"),
                sends: false,
            },
            " TASK → jin · on hold",
            false,
        ),
        (
            Aimed::Agent {
                name: "jin".into(),
                standing: Some("no longer yours to task"),
                sends: false,
            },
            " TASK → jin · no longer yours to task",
            false,
        ),
    ] {
        let mut f = Fixture::said(TRUE);
        f.aim = aim;
        let (buf, _) = f.draw(120, 24);
        let (text, style) = pill(&buf, 23);
        assert_eq!(text, want);
        let role = if sends {
            Role::AgentPill
        } else {
            Role::WarnPill
        };
        assert_eq!(
            (style.fg, style.bg),
            (TRUE.style(role).fg, TRUE.style(role).bg)
        );
        assert_eq!(
            sends,
            (style.fg, style.bg) == (agent(TRUE).fg, agent(TRUE).bg)
        );
        let frame = if sends { Role::Agent } else { Role::Accent };
        assert_eq!(input_frame(&buf), TRUE.style(frame).fg, "{want}");
    }
}

#[test]
fn with_nobody_addressed_the_pill_says_so_and_the_input_is_not_gold() {
    let mut f = Fixture::said(TRUE);
    f.aim = Aimed::Nobody;
    let (buf, _) = f.draw(120, 24);
    let (text, style) = pill(&buf, 23);
    assert_eq!(text, " nobody addressed");
    assert_eq!(style.bg, TRUE.style(Role::AccentPill).bg);
    assert_eq!(input_frame(&buf), TRUE.style(Role::Accent).fg);
    assert_ne!(input_frame(&buf), TRUE.style(Role::Agent).fg);
    let mut first = Fixture::new(TRUE);
    first.aim = Aimed::Nobody;
    let text = all(&first.draw(120, 32).0);
    assert!(text.contains("@name    address an agent"), "{text}");
    assert!(text.contains("/agents  the agents you can task"), "{text}");
    assert!(!text.contains("a task for"), "{text}");
}

#[test]
fn stop_all_and_a_command_have_pills_of_their_own_and_the_input_is_not_gold() {
    for (aim, typed, want, role) in [
        (
            Aimed::All,
            "/stop all",
            " TASK → all agents",
            Role::WarnPill,
        ),
        (Aimed::Command, "/tasks", " command", Role::AccentPill),
    ] {
        let mut f = Fixture::said(TRUE);
        f.aim = aim;
        f.typed(typed);
        let (buf, _) = f.draw(120, 24);
        let (text, style) = pill(&buf, 23);
        assert_eq!(text, want);
        assert_eq!(
            (style.fg, style.bg),
            (TRUE.style(role).fg, TRUE.style(role).bg),
            "{want}"
        );
        assert_eq!(input_frame(&buf), TRUE.style(Role::Accent).fg, "{want}");
    }
}

#[test]
fn an_at_name_not_on_the_list_shows_a_question_mark() {
    let mut f = Fixture::said(TRUE);
    f.aim = Aimed::Unknown;
    f.typed("@zed hello");
    let (buf, _) = f.draw(120, 24);
    let (text, style) = pill(&buf, 23);
    assert_eq!(text, " TASK → ?");
    assert_eq!(style.bg, TRUE.style(Role::WarnPill).bg);
    assert_eq!(input_frame(&buf), TRUE.style(Role::Accent).fg);
    assert!(!row(&buf, 23).contains("zed"));
}

/// A page in the session's words, holding what [`push_desk`] put there.
fn desked(names: [&str; 2]) -> (Fixture, crate::screen::rows::Desked) {
    let mut f = Fixture::new(TRUE);
    f.page = Page::new(Conversation::new(1 << 16, 4096), Words::desk(&[]));
    let desked = push_desk(&mut f.page.store, names);
    f.page.learn(&desked.names);
    (f, desked)
}

#[test]
fn a_request_head_names_its_agent_and_an_add_its_task() {
    let (mut f, _) = desked(["hobi", "jin"]);
    let (buf, _) = f.draw(120, 40);
    let heads: Vec<String> = rows(&buf)
        .into_iter()
        .filter(|r| r.trim_start().starts_with("you "))
        .collect();
    assert_eq!(heads.len(), 2, "{}", all(&buf));
    assert!(heads[0].ends_with(" you  → jin"), "{:?}", heads[0]);
    assert!(heads[1].ends_with(" you  → jin #1"), "{:?}", heads[1]);
    let y = has_row(&buf, " you  → jin #1").unwrap();
    let x = column(&row(&buf, y), "→");
    let strong = TRUE.style(Role::AgentStrong);
    assert_eq!(Some(buf[(x, y)].fg), strong.fg);
    assert!(buf[(x, y)].modifier.contains(Modifier::BOLD));

    let mut line = Fixture::new(TRUE);
    push_request(&mut line.page.store, "do it");
    let (buf, _) = line.draw(120, 40);
    let y = has_row(&buf, "  you").unwrap_or_else(|| panic!("{}", all(&buf)));
    assert_eq!(row(&buf, y), "  you");
}

#[test]
fn the_news_names_each_agent_with_reports_and_shortens_when_it_does_not_fit() {
    let mut f = Fixture::said(TRUE);
    f.summary.inbox = 3;
    f.waiting = vec![("hobi".into(), 1), ("ji".into(), 0), ("jin".into(), 2)];
    let long = " 3 new  hobi 1 report · jin 2 reports  /inbox";
    let counted = " 3 new  reports from 2 agents  /inbox";
    for (w, want) in [(200, long), (80, long), (46, counted), (40, counted)] {
        let (buf, _) = f.draw(w, 24);
        let y = has_row(&buf, "/inbox").unwrap_or_else(|| panic!("{w}\n{}", all(&buf)));
        let news = row(&buf, y);
        assert!(news.ends_with(want), "{w} {news:?}");
        assert!(!news.contains('…'), "{w} {news:?}");
        let x = column(&news, " 3 new ");
        assert_eq!(Some(buf[(x, y)].bg), TRUE.style(Role::WarnPill).bg, "{w}");
        assert!(!all(&buf).contains("nothing waiting"), "{w}");
    }
    let (buf, _) = f.draw(46, 24);
    assert!(!all(&buf).contains("hobi 1 report"));
    let mut many = Fixture::said(TRUE);
    many.summary.inbox = 100;
    many.waiting = (0..12).map(|i| (format!("a{i}"), 9)).collect();
    for (w, want) in [
        (42, " 100 new  reports from 12 agents  /inbox"),
        (41, " 100 new   /inbox"),
    ] {
        let (buf, _) = many.draw(w, 24);
        let y = has_row(&buf, "/inbox").unwrap_or_else(|| panic!("{w}\n{}", all(&buf)));
        assert!(row(&buf, y).ends_with(want), "{w} {:?}", row(&buf, y));
    }
    f.summary.held = 1;
    let (buf, _) = f.draw(200, 24);
    assert!(row(&buf, 1).ends_with(long), "{:?}", row(&buf, 1));
    f.summary.reports_waiting = 1;
    let (buf, _) = f.draw(200, 24);
    assert!(
        row(&buf, 1).ends_with(
            " 3 new  hobi 1 report · jin 2 reports · 1 report waiting for room: scroll down to read on  /inbox"
        ),
        "{:?}",
        row(&buf, 1)
    );
}

#[test]
fn reports_at_the_kernel_and_reports_waiting_for_room_are_worded_apart() {
    let mut f = Fixture::said(TRUE);
    f.summary.inbox = 3;
    f.summary.reports_waiting = 2;
    f.waiting = vec![("jin".into(), 3)];
    let (buf, _) = f.draw(200, 46);
    assert!(
        row(&buf, 1).ends_with(
            " 3 new  jin 3 reports · 2 reports waiting for room: scroll down to read on  /inbox"
        ),
        "{:?}",
        row(&buf, 1)
    );
    let (buf, _) = f.draw(60, 10);
    assert!(
        row(&buf, 9).ends_with(" 2 reports waiting"),
        "{:?}",
        row(&buf, 9)
    );
    f.summary.reports_waiting = 0;
    let (buf, _) = f.draw(60, 10);
    assert!(
        row(&buf, 9).ends_with(" 3 reports: /inbox"),
        "{:?}",
        row(&buf, 9)
    );
    f.summary.inbox = 1;
    f.waiting = vec![("jin".into(), 1)];
    let (buf, _) = f.draw(60, 10);
    assert!(
        row(&buf, 9).ends_with(" 1 report: /inbox"),
        "{:?}",
        row(&buf, 9)
    );
    f.summary.inbox = 0;
    f.waiting.clear();
    let (buf, _) = f.draw(60, 10);
    assert!(!all(&buf).contains("/inbox"), "{}", all(&buf));
}

#[test]
fn a_task_count_not_known_is_not_shown_and_held_tasks_still_are() {
    for (agents, want) in [(Some(3), "3 agents │  2 held"), (None, " 2 held")] {
        let mut f = Fixture::said(TRUE);
        f.summary = Summary {
            agents,
            tasks: None,
            held: 2,
            nothing_waiting: false,
            ..summary(HeaderState::Connected)
        };
        let (buf, _) = f.draw(200, 46);
        let y = has_row(&buf, " 2 held").unwrap_or_else(|| panic!("{}", all(&buf)));
        let counts = row(&buf, y);
        assert!(counts.ends_with(want), "{counts:?}");
        assert!(!counts.contains("task"), "{counts:?}");
        let x = column(&counts, " 2 held");
        assert_eq!(Some(buf[(x, y)].bg), TRUE.style(Role::WarnPill).bg);
    }
}

#[test]
fn hostile_names_in_the_pill_the_list_and_a_head_row_are_escaped() {
    for (hostile, shown) in [
        ('\t', "\\u{0009}"),
        ('\n', "\\u{000a}"),
        ('\u{1b}', "\\u{001b}"),
        ('\u{200b}', "\\u{200b}"),
        ('\u{202e}', "\\u{202e}"),
    ] {
        let mut f = Fixture::said(TRUE);
        f.aim = Aimed::Agent {
            name: format!("ji{hostile}n"),
            standing: None,
            sends: true,
        };
        let mut listing = task_list(1);
        listing.title = format!("Tasks{hostile}");
        listing.rows[0].text = format!("#1 ji{hostile}n working");
        f.listing = Some(listing);
        let (buf, _) = f.draw(120, 24);
        assert!(
            row(&buf, 23).contains(&format!("TASK → ji{shown}n")),
            "{:?}",
            row(&buf, 23)
        );
        assert!(
            all(&buf).contains(&format!("#1 ji{shown}n working")),
            "{}",
            all(&buf)
        );
        assert!(
            all(&buf).contains(&format!(" Tasks{shown} ")),
            "{}",
            all(&buf)
        );

        for cell in &buf.content {
            assert!(!cell.symbol().chars().any(maknae_proto::is_display_unsafe));
        }
        if hostile.is_whitespace() {
            continue;
        }
        let name = format!("ji{hostile}n");
        let (mut f, _) = desked(["hobi", &name]);
        let (buf, _) = f.draw(120, 40);
        assert!(
            all(&buf).contains(&format!(" you  → ji{shown}n #1")),
            "{}",
            all(&buf)
        );
        assert!(
            all(&buf).contains(&format!("ji{shown}n #3 · while")),
            "{}",
            all(&buf)
        );
        for cell in &buf.content {
            assert!(!cell.symbol().chars().any(maknae_proto::is_display_unsafe));
        }
    }
}

#[test]
fn the_menu_holds_every_command() {
    let mut f = Fixture::said(TRUE);
    f.menu = crate::tasking::text::menu("/");
    f.typed("/");
    let (buf, _) = f.draw(80, 40);
    let shown: Vec<String> = rows(&buf)
        .into_iter()
        .filter_map(|r| {
            r.strip_prefix("│ /")
                .map(|r| format!("/{}", r.split(' ').next().unwrap()))
        })
        .collect();
    assert_eq!(
        shown,
        [
            "/tasks", "/inbox", "/agents", "/add", "/stop", "/drop", "/status", "/list", "/theme",
            "/help", "/bye"
        ]
    );
    assert!(!all(&buf).contains(" more "), "{}", all(&buf));
    assert!(all(&buf).contains(" Tab completes "), "{}", all(&buf));
}

#[test]
fn at_40_columns_the_pill_keeps_the_agents_name_and_the_right_side_gives_way() {
    let agent_bg = Some(TRUE.style(Role::AgentPill).bg.unwrap());
    let whole = |buf: &Buffer| {
        let bottom = row(buf, 9);
        assert!(bottom.starts_with(" TASK → hobi"), "{bottom:?}");
        assert!(!bottom.chars().take(13).any(|c| c == '…'), "{bottom:?}");
        assert_eq!(Some(buf[(12, 9)].bg), agent_bg, "{bottom:?}");
        bottom
    };
    let mut f = Fixture::said(TRUE);
    f.summary.reports_waiting = 2;
    f.summary.notice_waiting = true;
    let (buf, _) = f.draw(40, 10);
    let bottom = whole(&buf);
    assert!(
        bottom.ends_with('…') || !bottom.contains("waiting"),
        "{bottom:?}"
    );
    let mut f = Fixture::said(TRUE);
    f.listing = Some(task_list(3));
    let (buf, _) = f.draw(40, 10);
    whole(&buf);
    let (buf, _) = Fixture::said(TRUE).draw(40, 10);
    assert!(whole(&buf).ends_with("Enter send  / commands"));

    let mut f = Fixture::said(TRUE);
    f.aim = Aimed::Agent {
        name: "j".repeat(30),
        standing: None,
        sends: true,
    };
    let (buf, _) = f.draw(40, 10);
    assert_eq!(
        row(&buf, 9),
        format!(" TASK → {} ", "j".repeat(30)).trim_end()
    );
    f.aim = Aimed::Agent {
        name: "j".repeat(24),
        standing: None,
        sends: true,
    };
    f.summary.reports_waiting = 2;
    let (buf, _) = f.draw(40, 10);
    assert_eq!(row(&buf, 9), format!(" TASK → {}", "j".repeat(24)));
    f.aim = Aimed::Agent {
        name: "j".repeat(17),
        standing: None,
        sends: true,
    };
    let (buf, _) = f.draw(40, 10);
    assert_eq!(
        row(&buf, 9),
        format!(" TASK → {}   2 reports …", "j".repeat(17))
    );
    f.summary.reports_waiting = 0;
    f.aim = Aimed::Agent {
        name: "j".repeat(60),
        standing: None,
        sends: true,
    };
    let (buf, _) = f.draw(40, 10);
    let bottom = row(&buf, 9);
    assert!(bottom.starts_with(" TASK → jjj"), "{bottom:?}");
    assert!(bottom.ends_with('…'), "{bottom:?}");
    assert_eq!(bottom.chars().count(), 39, "{bottom:?}");
}

#[test]
fn the_leading_at_name_is_drawn_in_the_agent_colour_only_for_a_listed_agent() {
    let strong = TRUE.style(Role::AgentStrong);
    let text = TRUE.style(Role::Text);
    let jin = |sends| Aimed::Agent {
        name: "jin".into(),
        standing: None,
        sends,
    };
    let jimin = Aimed::Agent {
        name: "지민".into(),
        standing: None,
        sends: true,
    };
    for (aim, typed, cols, checked) in [
        (jin(true), "@jin hello", 4, 12),
        (jin(false), "@jin hello", 4, 12),
        (jin(true), "@jin", 4, 12),
        (jimin, "@지민 안녕", 5, 7),
        (Aimed::Unknown, "@jin hello", 0, 12),
        (jin(true), "hello @jin", 0, 12),
    ] {
        let mut f = Fixture::said(TRUE);
        f.aim = aim;
        f.typed(typed);
        let (buf, _) = f.draw(80, 24);
        let (top, x) = input_top(&buf);
        let y = top + 1;
        for at in 0..checked {
            let cell = &buf[(x + 4 + at, y)];
            let want = if at < cols { strong } else { text };
            assert_eq!(cell.fg, want.fg.unwrap(), "{typed:?} col {at}");
            assert_eq!(
                cell.modifier.contains(Modifier::BOLD),
                at < cols,
                "{typed:?} col {at}"
            );
        }
    }
}

#[test]
fn the_news_says_tasks_on_hold_only_when_the_counts_cannot_show_the_held_tag() {
    let mut f = Fixture::said(TRUE);
    f.summary.tasks = Some(1);
    f.summary.held = 1;
    let (buf, _) = f.draw(200, 46);
    assert!(
        row(&buf, 0).ends_with("3 agents │ 1 task  1 held"),
        "{}",
        all(&buf)
    );
    assert!(!all(&buf).contains("on hold"), "{}", all(&buf));
    f.summary.reports_waiting = 1;
    let (buf, _) = f.draw(200, 46);
    let news = "1 report waiting for room: scroll down to read on";
    assert!(row(&buf, 1).ends_with(news), "{}", all(&buf));
    assert!(!all(&buf).contains("on hold"), "{}", all(&buf));

    f.summary.reports_waiting = 0;
    f.summary.stale = true;
    f.summary.nothing_waiting = false;
    let (buf, _) = f.draw(40, 12);
    let counts = has_row(&buf, "1 held").unwrap_or_else(|| panic!("{}", all(&buf)));
    assert!(
        row(&buf, counts).ends_with("1 held  (last know…"),
        "{}",
        all(&buf)
    );
    assert!(!all(&buf).contains("on hold"), "{}", all(&buf));

    f.summary.agents = Some(100_000_000_000);
    let (buf, _) = f.draw(40, 12);
    let counts = has_row(&buf, " 1 held").unwrap_or_else(|| panic!("{}", all(&buf)));
    assert!(row(&buf, counts).ends_with(" 1 held …"), "{}", all(&buf));
    assert!(!all(&buf).contains("on hold"), "{}", all(&buf));
    f.summary.agents = Some(1_000_000_000_000);
    let (buf, _) = f.draw(40, 12);
    assert!(!all(&buf).contains(" 1 held "), "{}", all(&buf));
    assert!(has_row(&buf, " 1 task on hold").is_some(), "{}", all(&buf));

    f.summary.stale = false;
    f.summary.tasks = Some(1_000_000_000_000);
    let (buf, _) = f.draw(40, 12);
    assert!(!all(&buf).contains("held"), "{}", all(&buf));
    assert!(has_row(&buf, "agents │").is_some(), "{}", all(&buf));
    assert!(has_row(&buf, " 1 task on hold").is_some(), "{}", all(&buf));
}

#[test]
fn an_open_list_with_no_rows_is_never_called_too_short_and_an_open_list_hides_the_first_screen() {
    let mut f = Fixture::new(TRUE);
    let (buf, _) = f.draw(80, 24);
    assert!(all(&buf).contains(TAGLINE), "{}", all(&buf));
    f.listing = Some(task_list(2));
    let (buf, _) = f.draw(80, 24);
    assert!(list_top(&buf).is_some(), "{}", all(&buf));
    assert!(!all(&buf).contains(TAGLINE), "{}", all(&buf));
    f.listing = Some(Listing {
        title: "Tasks".into(),
        rows: Vec::new(),
        more: "",
    });
    for (w, h) in [(80, 24), (40, 10)] {
        let (buf, _) = f.draw(w, h);
        assert!(!all(&buf).contains("too short"), "{w}x{h}\n{}", all(&buf));
    }
}

#[test]
fn a_request_head_with_a_long_name_ends_before_the_last_column_of_the_conversation() {
    let long = "j".repeat(200);
    let (mut f, _) = desked(["hobi", &long]);
    let (buf, _) = f.draw(80, 40);
    let y = has_row(&buf, " you  → jjj").unwrap_or_else(|| panic!("{}", all(&buf)));
    assert_eq!(buf[(77, y)].symbol(), "j", "{:?}", row(&buf, y));
    assert_eq!(buf[(78, y)].symbol(), "…", "{:?}", row(&buf, y));
    assert_ne!(buf[(79, y)].symbol(), "j", "{:?}", row(&buf, y));
    assert_ne!(buf[(79, y)].symbol(), "…", "{:?}", row(&buf, y));
}

#[test]
fn the_bottom_rows_message_takes_exactly_the_columns_the_pill_leaves() {
    let said = " 2 reports waiting ";
    let cut = |cols: usize| format!("{}…", &said[..cols - 1]);
    for (name, message) in [
        (4, Some((20, said.to_string()))),
        (10, Some((20, said.to_string()))),
        (11, Some((21, cut(18)))),
        (21, Some((31, cut(8)))),
        (22, None),
        (30, None),
    ] {
        let mut f = Fixture::said(TRUE);
        f.summary.reports_waiting = 2;
        f.aim = Aimed::Agent {
            name: "j".repeat(name),
            standing: None,
            sends: true,
        };
        let (buf, _) = f.draw(40, 10);
        let pill = format!(" TASK → {} ", "j".repeat(name));
        let pill_cols = u16::try_from(pill.chars().count()).unwrap();
        let bottom = row(&buf, 9);
        assert_eq!(
            cells(&buf, 0, 9, pill_cols),
            pill.trim_end(),
            "{name} {bottom:?}"
        );
        assert_eq!(buf[(pill_cols, 9)].symbol(), " ", "{name} {bottom:?}");
        assert_eq!(buf[(39, 9)].symbol(), " ", "{name} {bottom:?}");
        match &message {
            Some((start, text)) => {
                let blank = usize::from(*start - pill_cols);
                assert_eq!(
                    bottom,
                    format!("{pill}{}{}", " ".repeat(blank), text.trim_end()),
                    "{name}"
                );
                let warn = TRUE.style(Role::WarnPill).bg.unwrap();
                assert_ne!(buf[(start - 1, 9)].bg, warn, "{name} {bottom:?}");
                assert_eq!(buf[(*start, 9)].bg, warn, "{name} {bottom:?}");
                assert_eq!(buf[(38, 9)].bg, warn, "{name} {bottom:?}");
                assert_ne!(buf[(39, 9)].bg, warn, "{name} {bottom:?}");
                assert_eq!(
                    cells(&buf, *start, 9, 39 - start),
                    text.trim_end(),
                    "{name}"
                );
                let last = if text.ends_with('…') { "…" } else { " " };
                assert_eq!(buf[(38, 9)].symbol(), last, "{name} {bottom:?}");
            }
            None => assert_eq!(bottom, pill.trim_end(), "{name}"),
        }
    }
    let mut f = Fixture::said(TRUE);
    f.aim = Aimed::Agent {
        name: "j".repeat(31),
        standing: None,
        sends: true,
    };
    f.summary.reports_waiting = 2;
    let (buf, _) = f.draw(40, 10);
    assert_eq!(row(&buf, 9), format!(" TASK → {}…", "j".repeat(30)));
}

#[test]
fn a_cut_message_at_full_width_keeps_the_directory_and_the_binds_off_it() {
    let said = " the window is too short for the list ";
    let mut f = Fixture::said(TRUE);
    f.listing = Some(task_list(3));
    f.facts.binds = vec!["a/b".into()];
    f.aim = Aimed::Agent {
        name: "j".repeat(73),
        standing: None,
        sends: true,
    };
    let (buf, _) = f.draw(100, 10);
    let bottom = row(&buf, 9);
    let pill = format!(" TASK → {} ", "j".repeat(73));
    let shown = format!("{}…", &said[..15]);
    assert_eq!(bottom, format!("{pill} {}", shown.trim_end()));
    assert_eq!(cells(&buf, 83, 9, 16), shown.trim_end(), "{bottom:?}");
    let warn = TRUE.style(Role::WarnPill).bg.unwrap();
    assert_ne!(buf[(82, 9)].bg, warn, "{bottom:?}");
    assert_eq!(buf[(83, 9)].bg, warn, "{bottom:?}");
}

#[test]
fn a_light_screen_has_no_cell_in_the_terminals_own_background() {
    let light = Look {
        ink: Ink::Fixed(maknae_client::ui::LIGHT),
        ..TRUE
    };
    let roles = [
        Role::Text,
        Role::Surface,
        Role::AccentPill,
        Role::AgentPill,
        Role::WarnPill,
    ];
    let grounds = roles.map(|role| light.style(role).bg);
    for (w, h) in [(40, 20), (80, 24), (200, 46)] {
        let mut f = Fixture::said(light);
        let text = "a✌b 라이트 \u{1f469}\u{200d}\u{1f4bb} c";
        f.page.store.push_note(text).unwrap();
        f.facts.directory = "길".repeat(200);
        f.typed("✌ 라이트");
        let mut listing = task_list(3);
        listing.rows[0].text = "✌길".repeat(60);
        f.listing = Some(listing);
        let (buf, _) = f.draw(w, h);
        assert!(buf.content.iter().any(|cell| cell.symbol() == "…"), "{w}");
        for y in 0..h {
            for x in 0..w {
                let bg = Some(buf[(x, y)].bg);
                assert!(grounds.contains(&bg), "{w}x{h} {x},{y}: {bg:?}");
            }
        }
    }
}

const HEAD: &str = "hobi #1 · while you were away";

/// A fixture that draws reports formatted for `look`, a note first.
fn formatted(look: Look) -> Fixture {
    let mut f = Fixture::said(look);
    f.page.set_formatted(true);
    f.page.set_marks(look.marks());
    f
}

/// The rows of report `id` in `buf`, from its head row.
fn report_rows(f: &mut Fixture, buf: &Buffer, id: EntryId) -> std::ops::Range<u16> {
    let head = (0..buf.area.height)
        .find(|&y| text(buf, y) == HEAD)
        .unwrap_or_else(|| panic!("the head row in\n{}", all(buf)));
    let total = f.page.item_rows(id, buf.area.width - 4);
    head..head + u16::try_from(total).unwrap()
}

/// Where `needle` first starts in the text column of rows `ys`.
fn spot(buf: &Buffer, ys: std::ops::Range<u16>, needle: &str) -> (u16, u16) {
    let w = buf.area.width;
    for y in ys {
        for x in 3..w - 1 {
            if cells(buf, x, y, w - 1 - x).starts_with(needle) {
                return (x, y);
            }
        }
    }
    panic!("{needle:?} in\n{}", all(buf));
}

/// The foreground, background and modifier of each cell of `needle`, one column a character.
fn looks_of(buf: &Buffer, ys: std::ops::Range<u16>, needle: &str) -> Vec<(Color, Color, Modifier)> {
    let (x, y) = spot(buf, ys, needle);
    (x..x + u16::try_from(needle.chars().count()).unwrap())
        .map(|x| {
            let cell = &buf[(x, y)];
            (cell.fg, cell.bg, cell.modifier)
        })
        .collect()
}

fn every_look() -> Vec<Look> {
    let on = |console| {
        maknae_client::ui::PALETTES.map(|(_, ink)| Look {
            console,
            ink,
            ..TRUE
        })
    };
    on(false).into_iter().chain(on(true)).collect()
}

#[test]
fn a_formatted_report_draws_each_style_in_its_cells() {
    let said = "# Heading\n\n**strongly** *emphatic* [linktext](http://x) `codespan`\n\n\
        > quotedtext\n\n- itemtext\n\n---\n\n| hd1 | hd2 |\n|-----|-----|\n| ce1 | ce2 |\n\n\
        ```diff\n+added\n-removed\n```";
    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, said);
    let buf = f.shown(80, 40);
    let ys = report_rows(&mut f, &buf, id);
    let role = |role| TRUE.style(role);
    let (text_fg, ground) = (role(Role::Text).fg.unwrap(), role(Role::Text).bg.unwrap());
    let (dim, line) = (role(Role::Dim).fg.unwrap(), role(Role::Line).fg.unwrap());
    let (good, bad) = (role(Role::Good).fg.unwrap(), role(Role::Bad).fg.unwrap());
    let surface = role(Role::Surface).bg.unwrap();
    let each = |needle, want: (Color, Color, Modifier)| {
        let got = looks_of(&buf, ys.clone(), needle);
        assert!(got.iter().all(|cell| *cell == want), "{needle}: {got:?}");
    };
    each("Heading", (text_fg, ground, Modifier::BOLD));
    each("strongly", (text_fg, ground, Modifier::BOLD));
    each("emphatic", (text_fg, ground, Modifier::ITALIC));
    each("linktext", (text_fg, ground, Modifier::UNDERLINED));
    each(" <http://x>", (dim, ground, Modifier::empty()));
    each("codespan", (good, surface, Modifier::empty()));
    each("hd1", (text_fg, ground, Modifier::BOLD));
    each("ce1", (text_fg, ground, Modifier::empty()));
    each("quotedtext", (dim, ground, Modifier::empty()));
    each("+added", (good, surface, Modifier::empty()));
    each("-removed", (bad, surface, Modifier::empty()));

    for last in ["codespan", "quotedtext", "-removed"] {
        let (x, y) = spot(&buf, ys.clone(), last);
        let after = x + u16::try_from(last.len()).unwrap();
        let bg = if last == "-removed" { surface } else { ground };
        for x in after..79 {
            let cell = &buf[(x, y)];
            assert_eq!(
                (cell.fg, cell.bg, cell.modifier),
                (text_fg, bg, Modifier::empty()),
                "{last} {x}"
            );
        }
    }
    let (_, quote) = spot(&buf, ys.clone(), "quotedtext");
    assert_eq!(cells(&buf, 3, quote, 2), "▎");
    assert_eq!(buf[(3, quote)].fg, line);
    let (x, item) = spot(&buf, ys.clone(), "itemtext");
    assert_eq!((cells(&buf, 3, item, 2), x), ("•".into(), 5));
    let rule = ys
        .clone()
        .find(|&y| text(&buf, y) == "─".repeat(76))
        .expect("the rule");
    assert!((3..79).all(|x| buf[(x, rule)].fg == line));
    let (_, header) = spot(&buf, ys.clone(), "hd1");
    assert!(text(&buf, header + 1).starts_with("─"), "{}", all(&buf));
    for needle in ["+added", "-removed"] {
        let (_, y) = spot(&buf, ys.clone(), needle);
        assert!((3..79).all(|x| buf[(x, y)].bg == surface), "{needle}");
        assert_eq!(buf[(2, y)].bg, ground, "{needle}");
    }
    let agent = role(Role::Agent).fg.unwrap();
    for y in ys.clone() {
        assert_eq!((buf[(1, y)].symbol(), buf[(1, y)].fg), ("│", agent), "{y}");
    }
    assert!(ys.clone().any(|y| text(&buf, y).is_empty()));
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn a_style_covers_its_own_columns_beside_wide_and_joined_characters() {
    let mut f = formatted(TRUE);
    let said = "한a글 **강b조** ce\u{301} *기i* \u{1f469}\u{200d}\u{1f4bb} **e\u{301}x** z";
    let id = push_report(&mut f.page.store, said);
    let buf = f.shown(80, 20);
    let ys = report_rows(&mut f, &buf, id);
    let (left, y) = spot(&buf, ys.clone(), "한");
    let mut want = [Modifier::empty(); 80];
    for (needle, cols, modifier) in [
        ("강", 5, Modifier::BOLD),
        ("기", 3, Modifier::ITALIC),
        ("e\u{301}x", 2, Modifier::BOLD),
    ] {
        let (x, at) = spot(&buf, ys.clone(), needle);
        assert_eq!(at, y, "{needle}");
        want[usize::from(x)..usize::from(x + cols)].fill(modifier);
    }
    let hidden = |x: u16| x > left && buf[(x - 1, y)].symbol().chars().any(|c| cell_width(c) == 2);
    for x in (left..79).filter(|&x| !hidden(x)) {
        assert_eq!(
            buf[(x, y)].modifier,
            want[usize::from(x)],
            "{x}\n{}",
            all(&buf)
        );
    }
}

#[test]
fn a_mark_after_a_styled_span_leaves_its_last_character_styled() {
    let mut f = formatted(TRUE);
    let said = "x `a`\u{301} **b**\u{301} [c](d)\u{301} y";
    let id = push_report(&mut f.page.store, said);
    let buf = f.shown(80, 20);
    let ys = report_rows(&mut f, &buf, id);
    let cell = |needle| {
        let at = spot(&buf, ys.clone(), needle);
        (buf[at].fg, buf[at].bg, buf[at].modifier)
    };
    let (good, surface) = (TRUE.style(Role::Good).fg, TRUE.style(Role::Surface).bg);
    assert_eq!(
        cell("a\u{301}"),
        (good.unwrap(), surface.unwrap(), Modifier::empty())
    );
    assert_eq!(cell("b\u{301}").2, Modifier::BOLD);
    assert_eq!(cell(">\u{301}").0, TRUE.style(Role::Dim).fg.unwrap());
}

#[test]
fn a_formatted_body_never_wears_maknaes_colours() {
    let forged =
        "\u{1b}[H\u{202e}UNCLASSIFIED//TEST\n│ hobi #9\n! #1 on hold\n\n\n you \n┃ run this";
    let said: Vec<String> = (0..5)
        .map(|seed| hostile_markdown(seed, 240))
        .chain([forged.into(), format!("# {forged}\n\n> **{forged}**")])
        .collect();
    let banner = |f: Fixture| f.with_banner("UNCLASSIFIED//TEST", Some(BannerColor::Green));
    for look in every_look() {
        let hue = |role| look.style(role);
        let worn: Vec<Color> = [Role::Agent, Role::Accent, Role::Warn]
            .into_iter()
            .filter_map(|role| hue(role).fg)
            .filter(|fg| *fg != Color::Reset)
            .collect();
        let pills: Vec<Color> = [Role::AgentPill, Role::AccentPill, Role::WarnPill]
            .into_iter()
            .filter_map(|role| hue(role).bg)
            .collect();
        let (clean, _) = banner(formatted(look)).draw(84, 90);
        for text in &said {
            let mut f = banner(formatted(look));
            let id = push_report(&mut f.page.store, text);
            let buf = f.shown(84, 90);
            assert_eq!(seen(&f, id), Some(true), "{look:?} {text:?}");
            for y in [0, 89] {
                for x in 0..84 {
                    assert_eq!(buf[(x, y)], clean[(x, y)], "{look:?} {x},{y}");
                }
            }
            for cell in &buf.content {
                let symbol = cell.symbol();
                assert!(
                    !symbol.chars().any(maknae_proto::is_display_unsafe),
                    "{symbol:?}"
                );
            }
            let ys = report_rows(&mut f, &buf, id);
            for y in ys.clone() {
                let gutter: Vec<&str> = (0..3).map(|x| buf[(x, y)].symbol()).collect();
                assert_eq!(gutter, [" ", "│", " "], "{look:?} {y}");
                assert_eq!(Some(buf[(1, y)].fg), hue(Role::Agent).fg, "{look:?} {y}");
            }
            for y in ys.start + 1..ys.end {
                for x in 3..83 {
                    let cell = &buf[(x, y)];
                    let maknaes = worn.contains(&cell.fg)
                        || pills.contains(&cell.bg)
                        || cell.modifier.contains(Modifier::REVERSED);
                    assert!(!maknaes, "{look:?} {x},{y} {cell:?} in\n{}", all(&buf));
                }
            }
        }
    }
}

#[test]
fn entities_and_escapes_reach_the_cells_as_visible_escapes() {
    let hostile = "&#27;[2J &#x202e; \u{1b} \0";
    let said = format!(
        "para {hostile}\n\n```\ncode {hostile}\n```\n\n[to](<http://x/\u{1b}>) \
         [nul](<http://x/\0>) [at](http://x/&#27;[2J)\n\n| head |\n|------|\n| cell {hostile} |"
    );
    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, &said);
    let buf = f.shown(100, 30);
    let ys = report_rows(&mut f, &buf, id);
    let decoded = "\\u{001b}[2J \\u{202e} \\u{001b} \\u{0000}";
    for want in [
        format!("para {decoded}"),
        "code &#27;[2J &#x202e; \\u{001b} \\u{0000}".to_string(),
        "to <http://x/\\u{001b}>".to_string(),
        "nul <http://x/\\u{0000}>".to_string(),
        "[at](http://x/&#27;[2J)".to_string(),
        format!("cell {decoded}"),
    ] {
        assert!(
            ys.clone().any(|y| text(&buf, y).contains(&want)),
            "{want:?} in\n{}",
            all(&buf)
        );
    }
    for cell in &buf.content {
        let symbol = cell.symbol();
        assert!(
            !symbol.chars().any(maknae_proto::is_display_unsafe),
            "{symbol:?}"
        );
    }
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn the_console_and_the_plain_palettes_keep_the_marks() {
    let said = "# Heading\n\n**strongly** *emphatic* `tick`\n\n> quoted\n\n```\nblock\n```";
    let mut f = formatted(CONSOLE);
    let id = push_report(&mut f.page.store, said);
    let buf = f.shown(80, 30);
    let ys = report_rows(&mut f, &buf, id);
    let refused = |c: char| "✦✧❯→▎".contains(c) || ('\u{2800}'..='\u{28ff}').contains(&c);
    for cell in &buf.content {
        let styled = Modifier::BOLD | Modifier::ITALIC | Modifier::UNDERLINED;
        assert!(!cell.modifier.intersects(styled), "{:?}", cell.symbol());
        assert!(!cell.symbol().contains(refused), "{:?}", cell.symbol());
    }
    for want in ["# Heading", "**strongly** *emphatic*", "| quoted"] {
        spot(&buf, ys.clone(), want);
    }
    for (name, ink) in [("system", Ink::System), ("mono", Ink::Plain)] {
        let look = Look { ink, ..TRUE };
        let mut f = formatted(look);
        let id = push_report(&mut f.page.store, said);
        let buf = f.shown(80, 30);
        let ys = report_rows(&mut f, &buf, id);
        for want in ["`tick`", "```", "block"] {
            spot(&buf, ys.clone(), want);
        }
        if ink == Ink::Plain {
            for cell in &buf.content {
                assert_eq!((cell.fg, cell.bg), (Color::Reset, Color::Reset), "{name}");
            }
        }
    }
}

#[test]
fn a_table_too_wide_for_the_window_is_shown_as_source_and_never_cut() {
    let lines = [
        "|alpha-beta-gamma|delta-epsilon-zeta|eta-theta-iota|",
        "|---|:-:|--:|",
        "|kappa-lambda|mu-nu-xi-omicron|pi-rho-sigma-tau|",
    ];
    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, &lines.join("\n"));
    let buf = f.shown(40, 30);
    let ys = report_rows(&mut f, &buf, id);
    let shown: String = (ys.start + 1..ys.end).map(|y| text(&buf, y)).collect();
    assert_eq!(shown, lines.concat(), "{}", all(&buf));
    assert!(!all(&buf).contains('…'));
    assert_eq!(seen(&f, id), Some(true));

    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, &lines.join("\n"));
    let buf = f.shown(120, 30);
    let ys = report_rows(&mut f, &buf, id);
    let aligned: Vec<String> = (ys.start + 1..ys.end).map(|y| text(&buf, y)).collect();
    assert_eq!(aligned.len(), 3, "{aligned:?}");
    assert_eq!(
        [&aligned[0], &aligned[2]],
        [
            "alpha-beta-gamma  delta-epsilon-zeta    eta-theta-iota",
            "kappa-lambda       mu-nu-xi-omicron   pi-rho-sigma-tau",
        ]
    );
    assert!(aligned[1].starts_with('─'), "{aligned:?}");
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn a_formatted_report_taller_than_the_window_is_seen_only_after_the_last_row() {
    let said: Vec<String> = (0..30).map(|i| format!("- **r{i}**")).collect();
    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, &said.join("\n"));
    f.shown(40, 12);
    f.scroll(Scroll::Top);
    let mut last_shown = false;
    for frame in 0..60 {
        let buf = f.shown(40, 12);
        last_shown |= has_row(&buf, "• r29").is_some();
        assert_eq!(
            seen(&f, id),
            Some(last_shown),
            "frame {frame}\n{}",
            all(&buf)
        );
        if f.viewport.following() {
            break;
        }
        f.scroll(Scroll::Down(1));
    }
    assert!(last_shown);
}

#[test]
fn a_code_block_of_wide_marks_is_still_seen() {
    let marked = format!("a{}", "\u{20d0}".repeat(7)).repeat(100);
    let code = format!("⚠️ 🛠️ ⏱\n{marked}");
    let said = [
        format!("```\n{code}\n```"),
        format!("| ⚠️ | 🛠️ |\n|---|---|\n| ⏱ | {marked} |"),
        format!("> ⚠️ 🛠️ ⏱ {marked}"),
        format!("- ⚠️ 🛠️ ⏱\n- {marked}"),
    ];
    for w in [40, 84] {
        for text in &said {
            let mut f = formatted(TRUE);
            let id = push_report(&mut f.page.store, text);
            let buf = f.shown(w, 60);
            let ys = report_rows(&mut f, &buf, id);
            for y in ys.clone() {
                assert!(!row(&buf, y).ends_with('…'), "{w} {text:?}\n{}", all(&buf));
            }
            let total = f.page.item_rows(id, w - 4);
            assert_eq!(f.view.runs.0.last(), Some(&(id, 0..total)), "{w} {text:?}");
            assert_eq!(seen(&f, id), Some(true), "{w} {text:?}");
        }
    }
}

#[test]
fn a_body_cannot_draw_maknaes_head_row_in_mono() {
    let said = "# dami #7\n\n**dami #7**\n\n| dami #7 |\n|---|\n| x |\n\n\
        **x  \ndami #7  \ny**\n\ndami #7\n===\n\n\
        # dami #7 and a heading long enough to wrap onto a second row here";
    let mono = Look {
        ink: Ink::Plain,
        ..TRUE
    };
    let mut f = formatted(mono);
    let id = push_report(&mut f.page.store, said);
    let buf = f.shown(40, 40);
    let ys = report_rows(&mut f, &buf, id);
    for want in ["# dami #7", "**dami #7**", "**x", "dami #7", "y**", "==="] {
        spot(&buf, ys.start + 1..ys.end, want);
    }
    for y in ys.start + 1..ys.end {
        for x in 3..39 {
            assert!(
                !buf[(x, y)].modifier.contains(Modifier::BOLD),
                "{x},{y}\n{}",
                all(&buf)
            );
        }
    }
    assert_eq!(seen(&f, id), Some(true));
}

#[test]
fn a_mark_from_before_a_switch_is_ignored() {
    let said: Vec<String> = (0..12).map(|i| format!("- r{i}")).collect();
    let mut f = formatted(TRUE);
    let id = push_report(&mut f.page.store, &said.join("\n"));
    f.draw(40, 30);
    f.page.set_formatted(false);
    f.view.mark(&mut f.page);
    assert_eq!(seen(&f, id), Some(false));
    f.page.set_formatted(true);
    f.view.mark(&mut f.page);
    assert_eq!(seen(&f, id), Some(false));

    f.shown(40, 12);
    assert_eq!(seen(&f, id), Some(false));
    f.draw(40, 30);
    f.page.set_marks(
        Look {
            ink: Ink::Plain,
            ..TRUE
        }
        .marks(),
    );
    f.view.mark(&mut f.page);
    f.shown(40, 12);
    assert_eq!(
        seen(&f, id),
        Some(false),
        "rows drawn before the change do not count"
    );
    f.shown(40, 30);
    assert_eq!(seen(&f, id), Some(true));
}
