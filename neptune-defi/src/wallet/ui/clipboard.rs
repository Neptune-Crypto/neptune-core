//! Putting text on the clipboard, in two ways, since neither works everywhere.
//!
//! The desktop's clipboard works on the machine that runs the program, and not
//! over SSH. OSC 52, an escape sequence that asks the terminal to set its
//! clipboard, works over SSH in most terminals, but not in GNOME Terminal and the
//! others built on VTE, and in tmux only with `set-clipboard on`.

use std::io::Write;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// The most bytes that GNU screen passes on in one device control string.
const SCREEN_CHUNK: usize = 768;

/// The desktop's clipboard, if there is one.
///
/// ponytail: on Linux the copied text is served by this process, so it is gone
/// when the program ends, unless a clipboard manager took it; `arboard`'s
/// `SetExtLinux::wait` on a thread of its own would keep it after quitting.
pub struct Clipboard(Option<arboard::Clipboard>);

impl Clipboard {
    pub fn new() -> Self {
        Self(arboard::Clipboard::new().ok())
    }

    /// Put `text` on the clipboard both ways, OSC 52 by writing to `terminal`, and
    /// say what was done.
    pub fn copy(&mut self, text: &str, terminal: &mut impl Write) -> String {
        let on_desktop = self
            .0
            .as_mut()
            .is_some_and(|clipboard| clipboard.set_text(text).is_ok());
        let in_screen = std::env::var_os("STY").is_some();
        let osc52 = osc52(text, in_screen);
        let sent = terminal
            .write_all(osc52.as_bytes())
            .and_then(|()| terminal.flush());
        let count = text.chars().count();
        match (on_desktop, sent.is_ok()) {
            (true, _) => format!("Copied {count} characters."),
            (false, true) => format!(
                "Asked the terminal to copy {count} characters (OSC 52); in tmux this \
                 takes set-clipboard on."
            ),
            (false, false) => "Could not reach a clipboard.".to_owned(),
        }
    }
}

impl std::fmt::Debug for Clipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Clipboard").field(&self.0.is_some()).finish()
    }
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::new()
    }
}

/// The OSC 52 sequence that asks the terminal to put `text` on its clipboard,
/// wrapped for GNU screen if `in_screen`. Screen passes on what is inside a
/// device control string, at most 768 bytes of it at a time, so the
/// sequence is cut into pieces, each wrapped.
pub fn osc52(text: &str, in_screen: bool) -> String {
    let sequence = format!("\x1b]52;c;{}\x07", STANDARD.encode(text));
    if !in_screen {
        return sequence;
    }
    sequence
        .as_bytes()
        .chunks(SCREEN_CHUNK)
        .map(|chunk| format!("\x1bP{}\x1b\\", String::from_utf8_lossy(chunk)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sequence equals a fixed vector, and for screen it is the same
    /// sequence cut into wrapped pieces.
    #[test]
    fn osc52_is_wrapped_for_screen_in_pieces() {
        assert_eq!("\x1b]52;c;bm9sZ2FtMQ==\x07", osc52("nolgam1", false));
        assert_eq!(
            "\x1bP\x1b]52;c;bm9sZ2FtMQ==\x07\x1b\\",
            osc52("nolgam1", true)
        );

        let address = "a".repeat(3482);
        let plain = osc52(&address, false);
        let wrapped = osc52(&address, true);
        let pieces: Vec<&str> = wrapped
            .strip_prefix("\x1bP")
            .unwrap()
            .strip_suffix("\x1b\\")
            .unwrap()
            .split("\x1b\\\x1bP")
            .collect();
        assert_eq!(plain.len().div_ceil(SCREEN_CHUNK), pieces.len());
        assert!(pieces.iter().all(|piece| piece.len() <= SCREEN_CHUNK));
        assert_eq!(plain, pieces.concat());
    }
}
