//! What the session screen shows of a [`Desk`]: the header's counts, whom the
//! pill names, who has reports at the kernel, and the `/tasks` and `/agents`
//! lists.
use super::text::{self, agent_words, elapsed, safe};
use crate::screen::tui::measure::first_unit;
use crate::screen::{Aimed, HeaderState, ListRow, Listing, RowMark, Summary};
use maknae_client::ui::PALETTES;
use maknae_client::{AgentRow, Aim, Desk, Link, Standing};
use maknae_config::AgentId;
use maknae_proto::{AgentEntry, AgentStanding, TaskState};

/// The widest a name stands in a list; the longest agent name has 32 bytes.
const NAME_COLS_MAX: usize = 18;

/// The agent list as the core takes it: a name `AgentId::parse` refuses is
/// left out and counted undecided.
pub(crate) fn roster(mut entries: Vec<AgentEntry>, undecided: u32) -> (Vec<AgentEntry>, u32) {
    let listed = entries.len();
    entries.retain(|e| AgentId::parse(&e.agent).is_ok());
    let refused = u32::try_from(listed - entries.len()).unwrap_or(u32::MAX);
    (entries, undecided.saturating_add(refused))
}

pub(crate) fn summary(desk: &Desk) -> Summary {
    let counts = desk.counts();
    let state = match (desk.stopped(), desk.link()) {
        (true, _) => HeaderState::LoginEnded,
        (_, Link::Unreachable) => HeaderState::Unreachable,
        (_, Link::Unreadable) => HeaderState::Unreadable,
        (_, Link::Clock) => HeaderState::Clock,
        (_, Link::Connecting) => HeaderState::Connecting,
        (_, Link::Connected) => HeaderState::Connected,
    };
    Summary {
        state,
        agents: counts.agents.map(size),
        tasks: counts.open.map(size),
        held: size(counts.held),
        inbox: size(counts.inbox),
        reports_waiting: size(counts.room),
        notice_waiting: counts.notices,
        stale: counts.stale,
        nothing_waiting: counts.nothing_waiting,
    }
}

/// The agents with reports behind `/inbox`, in list order.
pub(crate) fn waiting(desk: &Desk) -> Vec<(String, u32)> {
    desk.agents()
        .into_iter()
        .filter(|row| row.waiting > 0)
        .map(|row| (name(desk, &row).to_owned(), row.waiting))
        .collect()
}

/// Whom Enter would give `line` to, as the pill names them.
pub(crate) fn aimed(desk: &Desk, line: &str) -> Aimed {
    let who = match desk.aim(line) {
        Aim::Nobody => return Aimed::Nobody,
        Aim::Unknown => return Aimed::Unknown,
        Aim::All => return Aimed::All,
        Aim::Command => return Aimed::Command,
        Aim::To(who) => who,
    };
    let Some(row) = desk.agents().into_iter().find(|row| row.who == who) else {
        return Aimed::Unknown;
    };
    Aimed::Agent {
        name: name(desk, &row).to_owned(),
        standing: match row.standing {
            Some(standing) => text::standing_word(standing),
            None => Some(text::NOT_CHECKED),
        },
        sends: row.standing == Some(Standing::Enrolled) && !desk.stopped(),
    }
}

/// `/tasks`: every open task, held first, then the newest, in columns; then
/// each listed agent whose tasks were not read. `at_ms` turns the indicator.
pub(crate) fn task_listing(desk: &Desk, at_ms: u64) -> Listing {
    let title = match desk.counts().open {
        Some(n) => format!("Tasks · {n} open"),
        None => "Tasks".into(),
    };
    let tasks = desk.tasks();
    let cells: Vec<[String; 4]> = tasks
        .iter()
        .map(|task| {
            [
                format!("#{}", task.line.number),
                cut(&safe(&desk.names()[usize::from(task.who.0)])),
                task.line.state.map_or("", text::state_word).to_owned(),
                elapsed(task.line.elapsed_secs),
            ]
        })
        .collect();
    let widths: [usize; 4] =
        core::array::from_fn(|at| cells.iter().map(|c| cols(&c[at])).max().unwrap_or(0));
    let mut rows: Vec<ListRow> = tasks
        .iter()
        .zip(&cells)
        .map(|(task, [number, name, state, age])| ListRow {
            mark: Some(match task.line.state {
                Some(TaskState::Held) => RowMark::Held,
                Some(TaskState::Working) => RowMark::Running(text::spin(at_ms)),
                _ => RowMark::Still,
            }),
            text: format!(
                "{} {} {} {}{age}",
                pad(number, widths[0]),
                pad(name, widths[1]),
                pad(state, widths[2]),
                " ".repeat(widths[3] - cols(age)),
            ),
        })
        .collect();
    rows.extend(
        desk.agents()
            .iter()
            .filter(|row| row.listed && row.open.is_none())
            .map(|row| ListRow {
                mark: None,
                text: format!("{}: {}", safe(name(desk, row)), text::NOT_READ),
            }),
    );
    if rows.is_empty() {
        rows.push(ListRow {
            mark: None,
            text: text::NO_OPEN_TASKS.into(),
        });
    }
    Listing {
        title,
        rows,
        more: text::MORE_TASKS,
    }
}

/// `/agents`: every listed agent in list order, in `maknae agent list`'s
/// words with its open tasks after the name, then its incomplete or empty line.
pub(crate) fn agent_listing(desk: &Desk) -> Listing {
    let agents = desk.agents();
    let listed: Vec<(&AgentRow, String)> = agents
        .iter()
        .filter(|row| row.listed)
        .map(|row| (row, cut(&safe(name(desk, row)))))
        .collect();
    let width = listed.iter().map(|(_, name)| cols(name)).max().unwrap_or(0);
    let mut rows: Vec<ListRow> = listed
        .iter()
        .map(|(row, name)| {
            let mut text = pad(name, width);
            if let Some(open @ 1..) = row.open {
                text.push_str(&format!("  {open} open"));
            }
            text.push_str(&agent_words(standing(row.standing), row.board, row.waiting));
            ListRow {
                mark: None,
                text: text.trim_end().to_owned(),
            }
        })
        .collect();
    let counted = desk.counts().agents;
    let last = match counted {
        None => Some(text::LIST_INCOMPLETE),
        Some(_) if rows.is_empty() => Some(text::NO_AGENTS),
        Some(_) => None,
    };
    rows.extend(last.map(|line| ListRow {
        mark: None,
        text: line.into(),
    }));
    Listing {
        title: match counted {
            Some(n) => format!("Agents · {n}"),
            None => "Agents".into(),
        },
        rows,
        more: "",
    }
}

/// `/theme`: every palette, the one worn named so.
pub(crate) fn theme_listing(worn: &str) -> Listing {
    let width = PALETTES.iter().map(|(name, _)| cols(name)).max();
    let rows = PALETTES.iter().map(|(name, _)| {
        let using = if *name == worn { " · in use" } else { "" };
        let name = pad(name, width.unwrap_or(0));
        ListRow {
            mark: None,
            text: format!("{name}  {}{using}", text::palette_words(name.trim_end())),
        }
    });
    Listing {
        title: "Palettes · /theme <name>".into(),
        rows: rows.collect(),
        more: "",
    }
}

fn name<'d>(desk: &'d Desk, row: &AgentRow) -> &'d str {
    &desk.names()[usize::from(row.who.0)]
}

fn standing(standing: Option<Standing>) -> AgentStanding {
    match standing {
        Some(Standing::Enrolled) => AgentStanding::Enrolled,
        Some(Standing::Contained) => AgentStanding::Contained,
        Some(Standing::Withdrawn) => AgentStanding::Withdrawn,
        Some(Standing::Removed) => AgentStanding::Removed,
        None => AgentStanding::Undecided,
    }
}

fn size(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The columns `text` takes on screen, by the screen's own measure.
fn cols(text: &str) -> usize {
    let mut rest = text;
    let mut cols = 0;
    while let Some(unit) = first_unit(rest) {
        cols += usize::from(unit.cols);
        rest = &rest[unit.text.len()..];
    }
    cols
}

/// `text` and spaces to `width` columns.
fn pad(text: &str, width: usize) -> String {
    format!("{text}{}", " ".repeat(width.saturating_sub(cols(text))))
}

/// `name` in at most [`NAME_COLS_MAX`] columns, ending in `…` when cut.
fn cut(name: &str) -> String {
    if cols(name) <= NAME_COLS_MAX {
        return name.to_owned();
    }
    let mut kept = String::new();
    let mut used = 0;
    let mut rest = name;
    while let Some(unit) = first_unit(rest) {
        used += usize::from(unit.cols);
        if used >= NAME_COLS_MAX {
            break;
        }
        kept.push_str(unit.text);
        rest = &rest[unit.text.len()..];
    }
    kept.push('…');
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasking::text::agent_list_lines;
    use maknae_client::{Answer, Call, Conversation, Failure, Op};
    use maknae_proto::{AgentStanding, TaskCursor, TaskId, TaskPage, TaskRef, TaskState, TaskView};
    use zeroize::Zeroizing;

    fn entry(name: &str, standing: AgentStanding, waiting: u32) -> AgentEntry {
        AgentEntry {
            agent: name.into(),
            standing,
            waiting,
            board: false,
        }
    }

    #[test]
    fn the_palette_list_says_what_each_one_is_and_which_is_worn() {
        for (worn, _) in PALETTES {
            let listing = theme_listing(worn);
            assert_eq!(listing.rows.len(), PALETTES.len());
            for (row, (name, _)) in listing.rows.iter().zip(PALETTES) {
                let words = row.text.strip_prefix(name).unwrap().trim_start();
                let (words, using) = match words.strip_suffix(" · in use") {
                    Some(words) => (words, true),
                    None => (words, false),
                };
                assert!(!words.is_empty(), "{name} has no words");
                assert_eq!(using, name == worn, "{name}");
            }
        }
        assert_eq!(
            theme_listing("dark").rows[0].text,
            "dark         Maknae's purple and gold · in use"
        );
    }

    fn enrolled(name: &str) -> AgentEntry {
        entry(name, AgentStanding::Enrolled, 0)
    }

    fn view(agent: &str, n: u8, state: TaskState, elapsed_secs: u64) -> TaskView {
        TaskView {
            task: TaskRef::from_id(&TaskId([n; 16])),
            agent: agent.into(),
            state,
            close: None,
            submitted_secs: 0,
            elapsed_secs,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(u64::from(n)),
            bindings: vec![],
            reach: vec![],
        }
    }

    /// A desk over `entries`, each agent's tasks read as `tasks` gives them; an
    /// agent `tasks` leaves out is refused its read.
    fn desk(
        entries: &[AgentEntry],
        undecided: u32,
        tasks: &[(&str, Vec<TaskView>)],
    ) -> (Desk, Conversation) {
        let mut desk = Desk::new(entries, undecided, None);
        let mut conv = Conversation::new(1 << 20, 4096);
        while let Some(call) = desk.next_op(0, &conv) {
            let views = |who: maknae_client::Who| {
                let name = &desk.names()[usize::from(who.0)];
                tasks
                    .iter()
                    .find(|(agent, _)| agent == name)
                    .map(|(_, v)| v.clone())
            };
            let answer = match call {
                Call::Agent(who, Op::ListAll) => {
                    views(who).map(Answer::Tasks).ok_or(Failure::Refused {
                        outcome_unknown: false,
                    })
                }
                Call::Agent(who, Op::Poll { after }) => {
                    let after = after.map_or(0, |c| c.seq());
                    let mut entries = views(who).unwrap_or_default();
                    entries.retain(|v| v.cursor.seq() > after);
                    Ok(Answer::Page(TaskPage {
                        entries,
                        next: None,
                    }))
                }
                Call::Agents => Ok(Answer::Agents {
                    entries: entries.to_vec(),
                    undecided,
                }),
                other => panic!("{other:?}"),
            };
            desk.done(answer, 0, &mut conv);
        }
        (desk, conv)
    }

    fn texts(listing: &Listing) -> Vec<&str> {
        listing.rows.iter().map(|row| row.text.as_str()).collect()
    }

    #[test]
    fn a_name_the_client_cannot_parse_is_left_out_and_counted_undecided() {
        let (kept, undecided) = roster(
            vec![
                enrolled("hobi"),
                enrolled("Bad Name"),
                enrolled("jin"),
                enrolled("x\u{1b}[2J"),
                enrolled("list"),
            ],
            2,
        );
        let names: Vec<_> = kept.iter().map(|e| e.agent.as_str()).collect();
        assert_eq!(names, ["hobi", "jin"]);
        assert_eq!(undecided, 5);
        let (kept, undecided) = roster(vec![enrolled("hobi")], 0);
        assert_eq!((kept.len(), undecided), (1, 0));
    }

    #[test]
    fn the_header_shows_no_task_number_until_every_agent_was_read() {
        let entries = [enrolled("hobi"), enrolled("jin")];
        let hobi = vec![
            view("hobi", 1, TaskState::Working, 3),
            view("hobi", 2, TaskState::Held, 9),
        ];
        let (one, _) = desk(&entries, 0, &[("hobi", hobi.clone())]);
        let header = summary(&one);
        assert_eq!(header.tasks, None, "jin's tasks were never read");
        assert_eq!(header.held, 1, "a held task is named all the same");
        let (both, _) = desk(&entries, 0, &[("hobi", hobi), ("jin", vec![])]);
        let header = summary(&both);
        assert_eq!(header.tasks, Some(2));
        assert_eq!(header.held, 1);
        assert_eq!(header.state, HeaderState::Connected);
    }

    #[test]
    fn the_agent_count_is_the_enrolled_agents_of_a_complete_list() {
        let entries = [
            enrolled("hobi"),
            entry("jin", AgentStanding::Contained, 0),
            enrolled("suga"),
        ];
        let (full, _) = desk(&entries, 0, &[]);
        assert_eq!(summary(&full).agents, Some(2));
        let (short, _) = desk(&entries, 1, &[]);
        assert_eq!(summary(&short).agents, None, "an entry was left out");
        let mut undecided = entries.to_vec();
        undecided.push(entry("v", AgentStanding::Undecided, 0));
        let (unsure, _) = desk(&undecided, 0, &[]);
        assert_eq!(summary(&unsure).agents, None, "v was not decided");
    }

    #[test]
    fn a_desk_opened_from_the_list_just_read_is_connected_before_any_call() {
        for entries in [vec![], vec![enrolled("hobi")]] {
            let header = summary(&Desk::new(&entries, 0, None));
            assert_eq!(header.state, HeaderState::Connected, "{}", entries.len());
            assert!(!header.stale, "{}", entries.len());
        }
    }

    #[test]
    fn the_header_takes_the_desks_counts_and_names_the_connection_and_the_login() {
        let entries = [
            entry("hobi", AgentStanding::Enrolled, 1),
            entry("jin", AgentStanding::Enrolled, 2),
        ];
        let (quiet, _) = desk(&[enrolled("hobi")], 0, &[("hobi", vec![])]);
        assert!(summary(&quiet).nothing_waiting);
        let (mut d, mut conv) = desk(&entries, 0, &[("hobi", vec![]), ("jin", vec![])]);
        let header = summary(&d);
        assert_eq!(header.inbox, 3);
        assert!(!header.nothing_waiting && !header.stale && !header.notice_waiting);
        assert_eq!(header.reports_waiting, 0);
        for (failure, state) in [
            (
                Failure::Unreachable { maybe_sent: false },
                HeaderState::Unreachable,
            ),
            (Failure::Unreadable, HeaderState::Unreadable),
            (Failure::Clock, HeaderState::Clock),
        ] {
            d.enter(Zeroizing::new("/agents".into()), 0, &mut conv);
            assert!(matches!(d.next_op(0, &conv), Some(Call::Agents)));
            d.done(Err(failure), 0, &mut conv);
            let header = summary(&d);
            assert_eq!(header.state, state);
            assert!(header.stale, "{state:?}");
            d.enter(Zeroizing::new("/agents".into()), 0, &mut conv);
            while let Some(call) = d.next_op(10_000, &conv) {
                assert!(matches!(call, Call::Agents), "{call:?}");
                let entries = entries.to_vec();
                d.done(
                    Ok(Answer::Agents {
                        entries,
                        undecided: 0,
                    }),
                    10_000,
                    &mut conv,
                );
            }
            assert_eq!(summary(&d).state, HeaderState::Connected);
        }
        d.signed_out(&mut conv);
        let header = summary(&d);
        assert_eq!(header.state, HeaderState::LoginEnded);
        assert_eq!(header.tasks, None);
        assert_eq!(header.agents, Some(2));
    }

    #[test]
    fn waiting_names_each_agent_with_reports_at_the_kernel_in_list_order() {
        let entries = [
            entry("hobi", AgentStanding::Enrolled, 1),
            entry("suga", AgentStanding::Enrolled, 0),
            entry("jin", AgentStanding::Enrolled, 2),
        ];
        let (desk, _) = desk(&entries, 0, &[]);
        assert_eq!(
            waiting(&desk),
            [("hobi".to_string(), 1), ("jin".to_string(), 2)]
        );
    }

    #[test]
    fn the_task_list_puts_held_first_and_names_agents_not_read() {
        let entries = [enrolled("hobi"), enrolled("jin"), enrolled("suga")];
        let tasks = [
            (
                "hobi",
                vec![
                    view("hobi", 1, TaskState::Working, 192),
                    view("hobi", 2, TaskState::Queued, 40),
                ],
            ),
            ("jin", vec![view("jin", 3, TaskState::Held, 760)]),
        ];
        let (some, _) = desk(&entries, 0, &tasks);
        let listing = task_listing(&some, 250);
        assert_eq!(listing.title, "Tasks", "suga was not read: no count");
        assert_eq!(
            texts(&listing),
            [
                "#3 jin  held    12:40",
                "#2 hobi queued   0:40",
                "#1 hobi working  3:12",
                "suga: tasks not read yet",
            ]
        );
        let marks: Vec<_> = listing.rows.iter().map(|row| row.mark).collect();
        assert_eq!(
            marks,
            [
                Some(RowMark::Held),
                Some(RowMark::Still),
                Some(RowMark::Running(text::spin(250))),
                None,
            ]
        );
        assert_eq!(listing.more, ": /status lists every one");
        let mut all = tasks.to_vec();
        all.push(("suga", vec![]));
        let (read, _) = desk(&entries, 0, &all);
        let listing = task_listing(&read, 0);
        assert_eq!(listing.title, "Tasks · 3 open");
        assert_eq!(listing.rows.len(), 3);
        let (none, _) = desk(
            &entries,
            0,
            &[("hobi", vec![]), ("jin", vec![]), ("suga", vec![])],
        );
        assert_eq!(texts(&task_listing(&none, 0)), ["no open tasks"]);
        assert_eq!(task_listing(&none, 0).title, "Tasks · 0 open");
    }

    /// The column the state word starts in and the column the row ends in, of each row.
    fn columns(listing: &Listing, states: &[&str]) -> Vec<(usize, usize)> {
        listing
            .rows
            .iter()
            .zip(states)
            .map(|(row, state)| {
                let at = row.text.find(state).expect(state);
                (cols(&row.text[..at]), cols(&row.text))
            })
            .collect()
    }

    #[test]
    fn task_rows_line_up_in_columns_measured_on_screen() {
        let entries = [enrolled("hobi"), enrolled("jiminie")];
        let tasks = [
            ("hobi", vec![view("hobi", 1, TaskState::Working, 5)]),
            ("jiminie", vec![view("jiminie", 2, TaskState::Queued, 4300)]),
        ];
        let (desk, _) = desk(&entries, 0, &tasks);
        let listing = task_listing(&desk, 0);
        assert_eq!(
            texts(&listing),
            ["#2 jiminie queued  1:11:40", "#1 hobi    working    0:05"]
        );
        let at = columns(&listing, &["queued", "working"]);
        assert_eq!(at[0], at[1], "{:?}", texts(&listing));
    }

    #[test]
    fn a_wide_name_lines_up_by_its_columns_and_a_hostile_one_is_escaped() {
        let entries = [enrolled("지민"), enrolled("hobi"), enrolled("x\u{1b}[2J")];
        let tasks = [
            ("지민", vec![view("지민", 1, TaskState::Working, 61)]),
            ("hobi", vec![view("hobi", 2, TaskState::Working, 62)]),
            (
                "x\u{1b}[2J",
                vec![view("x\u{1b}[2J", 3, TaskState::Working, 63)],
            ),
        ];
        let (desk, _) = desk(&entries, 0, &tasks);
        let listing = task_listing(&desk, 0);
        let at = columns(&listing, &["working"; 3]);
        assert!(
            at.iter().all(|c| *c == at[0]),
            "{:?} {at:?}",
            texts(&listing)
        );
        let hostile = &listing.rows[0].text;
        assert!(hostile.starts_with("#3 x\\u{001b}[2J "), "{hostile}");
        assert!(listing.rows.iter().all(|row| !row.text.contains('\u{1b}')));
        let agents = agent_listing(&desk);
        let after: Vec<_> = agents
            .rows
            .iter()
            .map(|row| cols(&row.text[..row.text.find("1 open").unwrap()]))
            .collect();
        assert!(after.iter().all(|c| *c == after[0]), "{:?}", texts(&agents));
        assert!(agents.rows.iter().all(|row| !row.text.contains('\u{1b}')));
    }

    #[test]
    fn a_long_name_is_cut_before_the_state_and_the_age_are_lost() {
        let long = "a".repeat(32);
        let entries = [enrolled(&long), enrolled("jin")];
        let tasks = [
            (
                long.as_str(),
                vec![view(&long, 1, TaskState::Working, 9_000)],
            ),
            ("jin", vec![view("jin", 2, TaskState::Working, 1)]),
        ];
        let (desk, _) = desk(&entries, 0, &tasks);
        let listing = task_listing(&desk, 0);
        let at = columns(&listing, &["working"; 2]);
        assert_eq!(at[0], at[1], "{:?}", texts(&listing));
        let row = &listing.rows[1].text;
        assert!(row.contains("…"), "{row}");
        assert!(!row.contains(&long), "{row}");
        assert!(row.ends_with("2:30:00"), "{row}");
        assert!(at.iter().all(|(_, end)| *end <= 56), "{at:?}");
        let agents = agent_listing(&desk);
        let first = &agents.rows[0].text;
        assert!(first.contains("…") && first.contains("1 open"), "{first}");
    }

    #[test]
    fn a_name_is_cut_to_the_most_whole_characters_that_fit_with_the_ellipsis() {
        let a = |n: usize| "a".repeat(n);
        assert_eq!(cut(&a(NAME_COLS_MAX)), a(NAME_COLS_MAX));
        assert_eq!(
            cut(&a(NAME_COLS_MAX + 1)),
            format!("{}…", a(NAME_COLS_MAX - 1))
        );
        let wide = "지".repeat(10);
        assert_eq!(cut(&wide), format!("{}…", "지".repeat(8)));
    }

    #[test]
    fn beside_a_long_name_every_word_of_a_busy_agent_fits_the_list() {
        let long = "a".repeat(32);
        let mut jin = entry("jin", AgentStanding::Enrolled, 12);
        jin.board = true;
        let entries = [enrolled(&long), jin];
        let open = (1..=12)
            .map(|n| view("jin", n, TaskState::Working, 1))
            .collect();
        let (desk, _) = desk(&entries, 0, &[(long.as_str(), vec![]), ("jin", open)]);
        let agents = agent_listing(&desk);
        let rows = texts(&agents);
        assert!(rows[0].ends_with('…'), "{rows:?}");
        assert!(
            rows[1].ends_with("12 open  board on  12 reports waiting"),
            "{rows:?}"
        );
        assert!(rows.iter().all(|row| cols(row) <= 58), "{rows:?}");
    }

    #[test]
    fn the_agent_list_uses_the_words_of_maknae_agent_list() {
        let mut jin = entry("jin", AgentStanding::Contained, 2);
        jin.board = true;
        let entries = [
            entry("hobi", AgentStanding::Enrolled, 1),
            jin,
            enrolled("suga"),
        ];
        let tasks = [
            (
                "hobi",
                vec![
                    view("hobi", 1, TaskState::Working, 1),
                    view("hobi", 2, TaskState::Queued, 1),
                ],
            ),
            ("jin", vec![]),
        ];
        let (some, _) = desk(&entries, 0, &tasks);
        let listing = agent_listing(&some);
        assert_eq!(listing.title, "Agents · 2");
        assert_eq!(
            texts(&listing),
            [
                "hobi  2 open  1 report waiting",
                "jin   board on  (on hold: contained)  2 reports waiting",
                "suga",
            ]
        );
        let words = agent_list_lines(&entries, 0);
        assert_eq!(
            words[1],
            "jin  board on  (on hold: contained)  2 reports waiting"
        );
        assert!(listing.rows.iter().all(|row| row.mark.is_none()));
        let mut unsure = entries.to_vec();
        unsure.push(entry("v", AgentStanding::Undecided, 0));
        let (incomplete, _) = desk(&unsure, 0, &[]);
        let listing = agent_listing(&incomplete);
        assert_eq!(listing.title, "Agents");
        let rows = texts(&listing);
        assert_eq!(rows[3], "v     (could not be checked right now)");
        assert_eq!(rows.last(), Some(&text::LIST_INCOMPLETE));
        let (empty, _) = desk(&[], 0, &[]);
        assert_eq!(texts(&agent_listing(&empty)), [text::NO_AGENTS]);
        assert_eq!(agent_listing(&empty).title, "Agents · 0");
    }

    #[test]
    fn the_pill_says_on_hold_for_a_contained_agent() {
        let entries = [
            enrolled("hobi"),
            entry("suga", AgentStanding::Contained, 0),
            entry("v", AgentStanding::Undecided, 0),
        ];
        let (mut desk, mut conv) = desk(&entries, 0, &[]);
        assert_eq!(aimed(&desk, "tidy"), Aimed::Nobody);
        assert_eq!(aimed(&desk, "@zed tidy"), Aimed::Unknown);
        let agent = |name: &str, standing, sends| Aimed::Agent {
            name: name.into(),
            standing,
            sends,
        };
        assert_eq!(
            aimed(&desk, "@suga tidy"),
            agent("suga", Some("on hold"), false)
        );
        assert_eq!(aimed(&desk, "@v"), agent("v", Some("not checked"), false));
        assert_eq!(aimed(&desk, "@hobi tidy"), agent("hobi", None, true));
        desk.enter(Zeroizing::new("@suga".into()), 0, &mut conv);
        assert_eq!(aimed(&desk, ""), agent("suga", Some("on hold"), false));
        assert_eq!(aimed(&desk, "/stop"), agent("suga", Some("on hold"), false));
        assert_eq!(aimed(&desk, "/sta"), Aimed::Command);
        assert_eq!(aimed(&desk, "/stop all"), Aimed::All);
        desk.enter(Zeroizing::new("@hobi".into()), 0, &mut conv);
        assert_eq!(aimed(&desk, "tidy"), agent("hobi", None, true));
        assert_eq!(aimed(&desk, "/list"), agent("hobi", None, true));
        assert_eq!(aimed(&desk, "/tasks"), Aimed::Command);
        desk.signed_out(&mut conv);
        assert_eq!(aimed(&desk, "tidy"), agent("hobi", None, false));
    }
}
