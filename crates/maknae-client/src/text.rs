use alloc::string::String;
use zeroize::Zeroizing;

/// Text Maknae did not write. Only an [`Escaper`] the caller names reads it.
#[derive(Clone, PartialEq, Eq)]
pub struct Untrusted(Zeroizing<String>);

impl Untrusted {
    pub fn new(text: Zeroizing<String>) -> Untrusted {
        Untrusted(text)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn read(&self, to: &mut dyn Escaper) {
        to.raw(&self.0);
    }
}

impl From<&str> for Untrusted {
    fn from(text: &str) -> Untrusted {
        Untrusted(Zeroizing::new(String::from(text)))
    }
}

impl core::fmt::Debug for Untrusted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Untrusted({} bytes)", self.len())
    }
}

pub trait Escaper {
    /// `piece` is whole characters of the text, unescaped, and is valid only for this call.
    fn raw(&mut self, piece: &str) -> Flow;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flow {
    More,
    Stop,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn untrusted(text: &str) -> Untrusted {
        Untrusted::new(Zeroizing::new(String::from(text)))
    }

    struct Collect {
        text: String,
        calls: u32,
        answer: Flow,
    }

    impl Escaper for Collect {
        fn raw(&mut self, piece: &str) -> Flow {
            self.text.push_str(piece);
            self.calls += 1;
            self.answer
        }
    }

    fn collect(answer: Flow) -> Collect {
        Collect {
            text: String::new(),
            calls: 0,
            answer,
        }
    }

    #[test]
    fn untrusted_debug_prints_only_its_length() {
        assert_eq!(
            format!("{:?}", untrusted("secret\u{1b}")),
            "Untrusted(7 bytes)"
        );
    }

    #[test]
    fn untrusted_from_a_str_holds_the_same_bytes() {
        assert_eq!(Untrusted::from("a\u{1b}한"), untrusted("a\u{1b}한"));
        assert_ne!(Untrusted::from("a"), untrusted("b"));
    }

    #[test]
    fn untrusted_is_read_whole_in_order_and_stops_when_told() {
        let hostile = "a\u{1b}[2J\u{202e}\t\r\n한";
        let text = untrusted(hostile);
        assert_eq!(text.len(), hostile.len());
        assert!(!text.is_empty());
        assert!(untrusted("").is_empty());
        let mut all = collect(Flow::More);
        text.read(&mut all);
        assert_eq!(all.text, hostile);
        let mut stopped = collect(Flow::Stop);
        text.read(&mut stopped);
        assert_eq!(stopped.calls, 1);
    }
}
