use super::notice::Command;
use core::ops::Range;

/// One entered line, read. An add's text is where it sits in the line, never a copy.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Parsed {
    /// Nothing but white space.
    Empty,
    /// Plain text: the whole line is the request.
    Request,
    Add {
        number: Option<u32>,
        text: Range<usize>,
    },
    Stop(Option<u32>),
    StopAll,
    Drop(Option<u32>),
    Status(Option<u32>),
    List,
    Bye,
    Help,
    /// A `/word` the session does not know.
    Unknown,
    /// A known command written wrongly.
    Usage(Command),
}

pub fn parse(line: &str) -> Parsed {
    if line.trim().is_empty() {
        return Parsed::Empty;
    }
    let Some(rest) = line.strip_prefix('/') else {
        return Parsed::Request;
    };
    let (word, args, from) = word_and_args(rest);
    match word {
        "add" => add(args, from),
        "stop" if args == "all" => Parsed::StopAll,
        "stop" => number_only(args, Parsed::Stop, Command::Stop),
        "drop" => number_only(args, Parsed::Drop, Command::Drop),
        "status" => number_only(args, Parsed::Status, Command::Status),
        "list" => bare(args, Parsed::List, Command::List),
        "bye" => bare(args, Parsed::Bye, Command::Bye),
        "help" => bare(args, Parsed::Help, Command::Help),
        _ => Parsed::Unknown,
    }
}

/// A line entered in the session over several agents.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Typed {
    /// `@name`, and after it the request for that agent. Byte ranges of the line.
    At {
        name: Range<usize>,
        text: Option<Range<usize>>,
    },
    Tasks,
    Inbox,
    Agents,
    Themes,
    /// The palette's name, as a byte range of the line.
    Theme(Range<usize>),
    Usage(Command),
    /// Every other line, as [`parse`] reads it.
    Line(Parsed),
}

pub fn parse_desk(line: &str) -> Typed {
    if let Some(rest) = line.strip_prefix('@') {
        let (name, text, from) = word_and_args(rest);
        if name.is_empty() {
            return Typed::Usage(Command::At);
        }
        return Typed::At {
            name: 1..1 + name.len(),
            text: (!text.is_empty()).then(|| from..from + text.len()),
        };
    }
    if let Some(rest) = line.strip_prefix('/') {
        let (word, args, from) = word_and_args(rest);
        if word == "theme" {
            return match args.contains(char::is_whitespace) {
                true => Typed::Usage(Command::Theme),
                false if args.is_empty() => Typed::Themes,
                false => Typed::Theme(from..from + args.len()),
            };
        }
        let found = match word {
            "tasks" => Some((Typed::Tasks, Command::Tasks)),
            "inbox" => Some((Typed::Inbox, Command::Inbox)),
            "agents" => Some((Typed::Agents, Command::Agents)),
            _ => None,
        };
        if let Some((typed, usage)) = found {
            return if args.is_empty() {
                typed
            } else {
                Typed::Usage(usage)
            };
        }
    }
    Typed::Line(parse(line))
}

/// Splits what follows a line's one-byte prefix: the first word, the rest
/// without the white space around it, and the byte of the line the rest starts at.
fn word_and_args(rest: &str) -> (&str, &str, usize) {
    let at = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let (word, after) = rest.split_at(at);
    let from = 1 + at + after.len() - after.trim_start().len();
    (word, after.trim(), from)
}

/// `args` starts at byte `from` of the line.
fn add(args: &str, from: usize) -> Parsed {
    let (first, rest, rest_from) = match args.find(char::is_whitespace) {
        Some(at) => {
            let after = &args[at..];
            let rest = after.trim_start();
            (&args[..at], rest, from + args.len() - rest.len())
        }
        None => (args, "", from),
    };
    match number(first) {
        Some(n) if !rest.is_empty() => Parsed::Add {
            number: Some(n),
            text: rest_from..rest_from + rest.len(),
        },
        Some(_) => Parsed::Usage(Command::Add),
        None if args.is_empty() => Parsed::Usage(Command::Add),
        None => Parsed::Add {
            number: None,
            text: from..from + args.len(),
        },
    }
}

fn number_only(args: &str, make: fn(Option<u32>) -> Parsed, usage: Command) -> Parsed {
    if args.is_empty() {
        return make(None);
    }
    match number(args) {
        Some(n) => make(Some(n)),
        None => Parsed::Usage(usage),
    }
}

fn bare(args: &str, parsed: Parsed, usage: Command) -> Parsed {
    if args.is_empty() {
        parsed
    } else {
        Parsed::Usage(usage)
    }
}

/// A task number as typed: `2` or `#2`, never zero.
fn number(word: &str) -> Option<u32> {
    let digits = word.strip_prefix('#').unwrap_or(word);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|n| *n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The add's number and its text, read back out of the line.
    fn add_of(line: &str) -> Option<(Option<u32>, &str)> {
        match parse(line) {
            Parsed::Add { number, text } => Some((number, &line[text])),
            _ => None,
        }
    }

    #[test]
    fn an_unknown_slash_word_is_never_sent_as_a_task() {
        for line in ["/frobnicate the files", "/etc/hosts please", "/", "/Stop"] {
            assert_eq!(parse(line), Parsed::Unknown, "{line}");
        }
        assert_eq!(parse("summarise /etc/hosts"), Parsed::Request);
        assert_eq!(parse(" /stop"), Parsed::Request);
    }

    #[test]
    fn every_command_parses_with_and_without_a_number() {
        assert_eq!(parse("/stop"), Parsed::Stop(None));
        assert_eq!(parse("/stop 2"), Parsed::Stop(Some(2)));
        assert_eq!(parse("/stop #2"), Parsed::Stop(Some(2)));
        assert_eq!(parse("/stop all"), Parsed::StopAll);
        assert_eq!(parse("/stop  all "), Parsed::StopAll);
        assert_eq!(parse("/drop  3 "), Parsed::Drop(Some(3)));
        assert_eq!(parse("/drop"), Parsed::Drop(None));
        assert_eq!(parse("/status"), Parsed::Status(None));
        assert_eq!(parse("/status 1"), Parsed::Status(Some(1)));
        assert_eq!(parse("/list"), Parsed::List);
        assert_eq!(parse("/bye"), Parsed::Bye);
        assert_eq!(parse("/help"), Parsed::Help);
        assert_eq!(
            add_of("/add 1 also the logs"),
            Some((Some(1), "also the logs"))
        );
        assert_eq!(add_of("/add also the logs"), Some((None, "also the logs")));
        assert_eq!(add_of("/add\tx"), Some((None, "x")));
    }

    #[test]
    fn a_malformed_command_says_how_to_write_it_and_sends_nothing() {
        assert_eq!(parse("/stop two"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop 0"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop 2 3"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop 99999999999"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop +2"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop all now"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/stop ALL"), Parsed::Usage(Command::Stop));
        assert_eq!(parse("/drop -1"), Parsed::Usage(Command::Drop));
        assert_eq!(parse("/status x"), Parsed::Usage(Command::Status));
        assert_eq!(parse("/add"), Parsed::Usage(Command::Add));
        assert_eq!(parse("/add   "), Parsed::Usage(Command::Add));
        assert_eq!(parse("/add 2"), Parsed::Usage(Command::Add));
        assert_eq!(parse("/list all"), Parsed::Usage(Command::List));
        assert_eq!(parse("/bye now"), Parsed::Usage(Command::Bye));
        assert_eq!(parse("/help me"), Parsed::Usage(Command::Help));
    }

    #[test]
    fn blank_lines_are_empty_and_text_is_a_request() {
        assert_eq!(parse(""), Parsed::Empty);
        assert_eq!(parse("  \t"), Parsed::Empty);
        assert_eq!(parse("tidy my downloads"), Parsed::Request);
    }

    /// The addressed name and the text, read back out of the line.
    fn at_of(line: &str) -> Option<(&str, Option<&str>)> {
        match parse_desk(line) {
            Typed::At { name, text } => Some((&line[name], text.map(|t| &line[t]))),
            _ => None,
        }
    }

    #[test]
    fn at_name_alone_and_at_name_with_text_are_told_apart() {
        for line in ["@jin", "@jin ", "@jin \n\t"] {
            assert_eq!(at_of(line), Some(("jin", None)), "{line:?}");
        }
        assert_eq!(at_of("@jin hi"), Some(("jin", Some("hi"))));
        assert_eq!(
            at_of("@jin   tidy my downloads  "),
            Some(("jin", Some("tidy my downloads")))
        );
        assert_eq!(at_of("@가 나 다"), Some(("가", Some("나 다"))));
        assert_eq!(at_of("@jin /stop"), Some(("jin", Some("/stop"))));
    }

    #[test]
    fn only_a_first_character_at_addresses() {
        for line in [" @jin hi", "\n@jin hi", "hi @jin", "a@b"] {
            assert_eq!(parse_desk(line), Typed::Line(Parsed::Request), "{line:?}");
        }
    }

    #[test]
    fn a_lone_at_is_a_usage_line() {
        for line in ["@", "@ ", "@ hi", "@\njin"] {
            assert_eq!(parse_desk(line), Typed::Usage(Command::At), "{line:?}");
        }
    }

    #[test]
    fn the_name_ends_at_the_first_white_space_a_line_break_included() {
        assert_eq!(
            at_of("@jin\nfirst\nsecond\n"),
            Some(("jin", Some("first\nsecond")))
        );
        for line in ["@jin\thi", "@jin\r\nhi", "@jin\u{3000}hi"] {
            assert_eq!(at_of(line), Some(("jin", Some("hi"))), "{line:?}");
        }
        assert_eq!(at_of("@jin, hi"), Some(("jin,", Some("hi"))));
    }

    #[test]
    fn tasks_inbox_and_agents_take_no_argument() {
        for (word, typed, command) in [
            ("/tasks", Typed::Tasks, Command::Tasks),
            ("/inbox", Typed::Inbox, Command::Inbox),
            ("/agents", Typed::Agents, Command::Agents),
        ] {
            assert_eq!(parse_desk(word), typed);
            assert_eq!(parse_desk(&format!("{word}  ")), typed);
            assert_eq!(parse_desk(&format!("{word} all")), Typed::Usage(command));
        }
    }

    #[test]
    fn theme_takes_one_name_or_none() {
        for line in ["/theme", "/theme  ", "/theme\t"] {
            assert_eq!(parse_desk(line), Typed::Themes, "{line:?}");
        }
        for (line, name) in [
            ("/theme light", "light"),
            ("/theme  seoul-night ", "seoul-night"),
            ("/theme 서울", "서울"),
        ] {
            let Typed::Theme(at) = parse_desk(line) else {
                panic!("{line:?}");
            };
            assert_eq!(&line[at], name);
        }
        let two = parse_desk("/theme light now");
        assert_eq!(two, Typed::Usage(Command::Theme));
    }

    #[test]
    fn every_other_line_parses_as_parse_does() {
        for line in [
            "",
            "  \t",
            "tidy my downloads",
            "summarise /etc/hosts",
            " /stop",
            "/frobnicate the files",
            "/etc/hosts please",
            "/",
            "/Stop",
            "/stop",
            "/stop 2",
            "/stop #2",
            "/stop all",
            "/stop  all ",
            "/drop  3 ",
            "/drop",
            "/status",
            "/status 1",
            "/list",
            "/bye",
            "/help",
            "/add 1 also the logs",
            "/add also the logs",
            "/add\tx",
            "/stop two",
            "/stop 0",
            "/stop 2 3",
            "/stop 99999999999",
            "/stop +2",
            "/stop all now",
            "/stop ALL",
            "/drop -1",
            "/status x",
            "/add",
            "/add   ",
            "/add 2",
            "/list all",
            "/bye now",
            "/help me",
            "/add  2   more  ",
            "/add #12\tx y ",
            "/add \t 가 나 ",
            "/add 2x",
            "/Tasks",
            "/tasksx",
            "/themes",
            " /inbox",
        ] {
            assert_eq!(parse_desk(line), Typed::Line(parse(line)), "{line:?}");
        }
    }

    #[test]
    fn parse_still_reads_an_at_line_as_a_request() {
        for line in ["@jin hi", "@jin", "@"] {
            assert_eq!(parse(line), Parsed::Request, "{line}");
        }
        for line in ["/tasks", "/inbox", "/agents", "/theme", "/theme light"] {
            assert_eq!(parse(line), Parsed::Unknown, "{line}");
        }
    }

    #[test]
    fn an_adds_text_is_found_where_it_sits_in_the_line() {
        assert_eq!(add_of("/add  2   more  "), Some((Some(2), "more")));
        assert_eq!(add_of("/add #12\tx y "), Some((Some(12), "x y")));
        assert_eq!(add_of("/add \t 가 나 "), Some((None, "가 나")));
        assert_eq!(add_of("/add 2x"), Some((None, "2x")));
        assert_eq!(add_of("/stop 2"), None);
    }
}
