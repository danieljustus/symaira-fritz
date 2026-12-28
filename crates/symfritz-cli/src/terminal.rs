//! Text output of the command handlers.
//!
//! Host names, caller names, and error texts come from the router or from
//! devices that pick their own name. The macros below shadow the standard ones
//! on purpose: every text line loses its control characters and foreign line
//! breaks here, and no call site can forget it. JSON and YAML escape them.

use std::{
    borrow::Cow,
    io::{self, Write},
};

macro_rules! print {
    ($($arg:tt)*) => { $crate::terminal::stdout(&format!($($arg)*)) };
}

macro_rules! println {
    () => { $crate::terminal::stdout("\n") };
    ($($arg:tt)*) => { $crate::terminal::stdout(&$crate::terminal::line(&format!($($arg)*))) };
}

macro_rules! eprint {
    ($($arg:tt)*) => { $crate::terminal::stderr(&format!($($arg)*)) };
}

macro_rules! eprintln {
    () => { $crate::terminal::stderr("\n") };
    ($($arg:tt)*) => { $crate::terminal::stderr(&$crate::terminal::line(&format!($($arg)*))) };
}

/// Exit status of a program that SIGPIPE ended (128 + 13), like the Go CLI.
const EXIT_BROKEN_PIPE: i32 = 141;

pub fn stdout(text: &str) {
    if let Err(error) = io::stdout().write_all(printable(text).as_bytes()) {
        // `symfritz log | head` closes the pipe early; that is no crash.
        if error.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(EXIT_BROKEN_PIPE);
        }
        stderr(&format!("Error: cannot write output: {error}\n"));
        std::process::exit(1);
    }
}

pub fn stderr(text: &str) {
    let _ = io::stderr().write_all(printable(text).as_bytes());
}

/// Makes one line of output, whatever the text contains. A line break in it
/// comes from the data, for example from a device whose name fakes another line.
pub fn line(text: &str) -> String {
    text.replace(['\n', '\t'], " ") + "\n"
}

/// Replaces control characters that a terminal would execute. Line breaks and
/// tabs stay, because the command renderers use them.
fn printable(text: &str) -> Cow<'_, str> {
    let executable = |c: char| c.is_control() && !matches!(c, '\n' | '\t');
    if text.contains(executable) {
        text.replace(executable, "\u{fffd}").into()
    } else {
        text.into()
    }
}

#[cfg(test)]
mod tests {
    use super::{line, printable};
    use std::borrow::Cow;

    #[test]
    fn data_cannot_add_a_line_to_the_output() {
        let forged = "● tv\n  ✓ session login\tok";
        assert_eq!(line(forged), "● tv   ✓ session login ok\n");
    }

    #[test]
    fn control_sequences_are_replaced_and_ordinary_text_is_kept() {
        assert_eq!(
            printable("tv\u{1b}]0;x\u{7}\u{9b}2J\r"),
            "tv\u{fffd}]0;x\u{fffd}\u{fffd}2J\u{fffd}"
        );
        let text = "Büro-Mac 🖥\tup\n";
        assert!(matches!(printable(text), Cow::Borrowed(same) if same == text));
    }
}
