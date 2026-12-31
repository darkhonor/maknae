use maknae_client::{Escaper, FixedText, Flow, Full};
use zeroize::Zeroizing;

/// The longest piece one character can become on screen: `\u{` and `}`
/// around at most six hex digits.
pub const DISPLAY_PIECE_MAX: usize = 10;

/// The most bytes [`display_safe`] writes per input byte: a one-byte control
/// character becomes the eight bytes of `\u{001b}`.
#[cfg(test)]
pub const DISPLAY_EXPANSION: usize = 8;

/// What `c` is on screen: itself, or for a character
/// [`maknae_proto::is_display_unsafe`] refuses (a line break excepted) its
/// visible `\u{XXXX}`. Writes into `buf`; allocates nothing.
pub fn display_piece(c: char, buf: &mut [u8; DISPLAY_PIECE_MAX]) -> &str {
    if c == '\n' || !maknae_proto::is_display_unsafe(c) {
        return c.encode_utf8(buf);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let code = u32::from(c);
    let digits = ((32 - code.leading_zeros()).div_ceil(4) as usize).max(4);
    buf[..3].copy_from_slice(b"\\u{");
    for i in 0..digits {
        buf[3 + i] = HEX[((code >> (4 * (digits - 1 - i))) & 0xf) as usize];
    }
    buf[3 + digits] = b'}';
    std::str::from_utf8(&buf[..4 + digits]).unwrap_or("?")
}

/// The bytes [`display_safe`] would write for `s`.
pub fn display_safe_len(s: &str) -> usize {
    let mut buf = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
    s.chars().map(|c| display_piece(c, &mut buf).len()).sum()
}

/// `s` for a terminal: every control character but the line break, U+2028,
/// U+2029 and every format character as visible `\u{XXXX}`, everything else
/// verbatim. A line break stays, because the screen ends a row at it and never
/// writes it. A tab is escaped here; a conversation row expands it to
/// spaces instead. Writes all of `s` or, when it does not fit, nothing.
pub fn display_safe(s: &str, out: &mut FixedText) -> Result<(), Full> {
    if display_safe_len(s) > out.room() {
        return Err(Full);
    }
    let mut buf = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
    for c in s.chars() {
        out.push_str(display_piece(c, &mut buf))?;
    }
    Ok(())
}

/// Hands each character of a read on as [`display_piece`] writes it, and keeps none.
pub(crate) struct Safe<'a>(pub &'a mut dyn FnMut(&str));

impl Escaper for Safe<'_> {
    fn raw(&mut self, piece: &str) -> Flow {
        let mut buf = Zeroizing::new([0; DISPLAY_PIECE_MAX]);
        for c in piece.chars() {
            (self.0)(display_piece(c, &mut buf));
        }
        Flow::More
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasking::testing::untrusted;

    #[test]
    fn the_safe_escaper_writes_what_safe_wrote() {
        let mut out = String::new();
        let mut push = |piece: &str| out.push_str(piece);
        let mut safe = Safe(&mut push);
        untrusted("안녕 \x1b[2J\r\t\u{7f}\u{202e}\u{200b}").read(&mut safe);
        assert_eq!(safe.raw("\u{9b}\u{e0041}é\nend"), Flow::More);
        assert_eq!(
            out,
            "안녕 \\u{001b}[2J\\u{000d}\\u{0009}\\u{007f}\\u{202e}\\u{200b}\\u{009b}\\u{e0041}é\nend"
        );
    }

    #[test]
    fn display_safe_escapes_controls_and_bidi_and_keeps_korean() {
        let input =
            "안녕 \x1b[2J\r\t\u{7f}\u{85}\u{2028}\u{2029}\u{202e}\u{200b}\u{feff}\u{e0041}\u{9b}\u{9d}é\nend";
        let mut out = FixedText::with_capacity(display_safe_len(input));
        display_safe(input, &mut out).unwrap();
        assert_eq!(
            out.as_str(),
            "안녕 \\u{001b}[2J\\u{000d}\\u{0009}\\u{007f}\\u{0085}\\u{2028}\\u{2029}\\u{202e}\\u{200b}\\u{feff}\\u{e0041}\\u{009b}\\u{009d}é\nend"
        );
        assert_eq!(out.len(), out.capacity());
        assert!(!out
            .as_str()
            .chars()
            .any(|c| c != '\n' && maknae_proto::is_display_unsafe(c)));
    }

    #[test]
    fn display_safe_writes_all_or_nothing() {
        let mut out = FixedText::with_capacity(12);
        out.push_str("ab").unwrap();
        assert_eq!(display_safe("x\x1bzz", &mut out), Err(Full));
        assert_eq!(out.as_str(), "ab");
        display_safe("x\x1b", &mut out).unwrap();
        assert_eq!(out.as_str(), "abx\\u{001b}");
    }

    #[test]
    fn the_widest_piece_and_the_worst_expansion_are_the_stated_bounds() {
        let mut buf = [0u8; DISPLAY_PIECE_MAX];
        assert_eq!(display_piece('\u{e0001}', &mut buf), "\\u{e0001}");
        assert_eq!(display_piece('한', &mut buf), "한");
        assert_eq!(display_piece('\n', &mut buf), "\n");
        for c in (0..=0x10ffffu32).filter_map(char::from_u32) {
            let piece = display_piece(c, &mut buf).len();
            assert!(piece <= DISPLAY_EXPANSION * c.len_utf8(), "{c:?}");
            assert!(piece <= DISPLAY_PIECE_MAX);
        }
        assert_eq!(display_safe_len("\x00\x01"), 2 * DISPLAY_EXPANSION);
    }

    #[test]
    fn the_decoder_and_escaper_never_grow_a_buffer() {
        use crate::screen::editor::{EditOutcome, Editor};
        use crate::screen::keys::Decoder;
        const MIB: usize = 1 << 20;
        let mut paste = Vec::with_capacity(MIB + 12);
        paste.extend_from_slice(b"\x1b[200~");
        paste.extend((0..MIB).map(|i| {
            if i % 64 == 63 {
                b'\r'
            } else {
                b'a' + (i % 26) as u8
            }
        }));
        paste.extend_from_slice(b"\x1b[201~");
        let mut editor = Editor::new(MIB);
        let ptr = editor.text().as_ptr();
        let mut decoder = Decoder::new();
        let mut at = 0;
        while at < paste.len() {
            let (key, used) = decoder.next(&paste[at..]);
            assert!(used > 0);
            at += used;
            assert!(
                decoder.in_paste() || at == paste.len(),
                "left the paste at {at}"
            );
            if let Some(key) = key {
                assert!(!matches!(editor.apply(&key), EditOutcome::Full));
            }
        }
        assert_eq!(editor.text().len(), MIB);
        assert_eq!(editor.text().as_ptr(), ptr);
        assert_eq!(editor.capacity(), MIB);

        let hostile = "\x1b".repeat(MIB / 8) + &"가".repeat(MIB / 3);
        let mut out = FixedText::with_capacity(display_safe_len(&hostile));
        let (ptr, cap) = (out.as_str().as_ptr(), out.allocated());
        display_safe(&hostile, &mut out).unwrap();
        assert_eq!(out.len(), MIB + 3 * (MIB / 3));
        assert_eq!(out.as_str().as_ptr(), ptr);
        assert_eq!(out.allocated(), cap);
    }
}
