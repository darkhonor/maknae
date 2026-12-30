use super::notice::Command;
use std::ops::Range;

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
    let (word, args, from) = match rest.find(char::is_whitespace) {
        Some(at) => {
            let after = &rest[at..];
            let from = 1 + at + after.len() - after.trim_start().len();
            (&rest[..at], after.trim(), from)
        }
        None => (rest, "", line.len()),
    };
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

/// `args` starts at byte `from` of the line.
fn add(args: &str, from: usize) -> Parsed {
    let (first, rest, rest_from) = match args.find(char::is_whitespace) {
        Some(at) => {
            let after = &args[at..];
            let rest = after.trim_start();
            (&args[..at], rest, from + args.len() - rest.len())
        }
        None => (args, "", from + args.len()),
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

    #[test]
    fn an_adds_text_is_found_where_it_sits_in_the_line() {
        assert_eq!(add_of("/add  2   more  "), Some((Some(2), "more")));
        assert_eq!(add_of("/add #12\tx y "), Some((Some(12), "x y")));
        assert_eq!(add_of("/add \t 가 나 "), Some((None, "가 나")));
        assert_eq!(add_of("/add 2x"), Some((None, "2x")));
        assert_eq!(add_of("/stop 2"), None);
    }
}
