//! Bounded account input. Never echo a credential or accept a truncated line.
use std::fs::OpenOptions;
use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::Account;
use zeroize::{Zeroize, Zeroizing};

use crate::with_cleanup;

// Allow separators and surrounding whitespace in both input modes.
const MAX_ACCOUNT_BYTES: usize = 128;
const TOO_LONG: &str = "Account input too long. Provide a single 16-digit account number.";
const NO_TERMINAL: &str = "Hidden input unavailable. Use a terminal or --account-stdin.";

#[derive(Clone, Copy)]
pub(super) enum Feedback {
    Hidden,
    #[cfg(feature = "foreground")]
    Masked,
}

/// Read one account from a pipe or a hidden terminal prompt.
///
/// # Errors
/// Rejects invalid or oversized input and an interactive --account-stdin.
pub fn account_id(from_stdin: bool) -> Result<Account> {
    if from_stdin {
        piped_account()
    } else {
        prompt_account(Feedback::Hidden)
    }
}

pub(super) fn piped_account() -> Result<Account> {
    ensure!(
        !io::stdin().is_terminal(),
        "Omit --account-stdin to use the hidden prompt."
    );
    read_pipe(io::stdin().lock())
}

fn read_pipe(mut input: impl BufRead) -> Result<Account> {
    use std::io::Read;
    // Stop at the first excess byte, even if a pipe writer stays open.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_ACCOUNT_BYTES + 1));
    input
        .by_ref()
        .take(u64::try_from(MAX_ACCOUNT_BYTES + 1)?)
        .read_until(b'\n', &mut line)?;
    if line.len() > MAX_ACCOUNT_BYTES && line.ends_with(b"\r") {
        ensure!(input.fill_buf()?.first() == Some(&b'\n'), TOO_LONG);
        input.consume(1);
        line.pop();
    }
    parse(line.strip_suffix(b"\n").unwrap_or(&line))
}

fn parse(bytes: &[u8]) -> Result<Account> {
    ensure!(bytes.len() <= MAX_ACCOUNT_BYTES, TOO_LONG);
    Account::parse(std::str::from_utf8(bytes).context("Invalid account input.")?)
}

pub(super) fn prompt_account(feedback: Feedback) -> Result<Account> {
    let mut output = OpenOptions::new()
        .write(true)
        .open(terminal::OUTPUT)
        .context(NO_TERMINAL)?;
    let mut terminal = terminal::Input::open().context(NO_TERMINAL)?;
    let result = (|| {
        output.write_all(b"DexGram account number (16 digits): ")?;
        output.flush()?;
        let mut hidden = io::sink();
        let mask: &mut dyn Write = match feedback {
            Feedback::Hidden => &mut hidden,
            #[cfg(feature = "foreground")]
            Feedback::Masked => &mut output,
        };
        read_prompt(|byte| terminal.read_byte(byte), mask)
    })();
    let newline = output
        .write_all(b"\n")
        .context("Cannot finish the account prompt.");
    with_cleanup(with_cleanup(result, newline), terminal.restore())
}

fn read_prompt(
    mut read: impl FnMut(&mut [u8; 1]) -> Result<()>,
    mask: &mut dyn Write,
) -> Result<Account> {
    let mut line = Zeroizing::new(Vec::<u8>::with_capacity(MAX_ACCOUNT_BYTES));
    let mut key = Zeroizing::new([0u8]);
    loop {
        read(&mut key)?;
        let keep = match key[0] {
            b'\n' | b'\r' => return parse(&line),
            3 | 4 => bail!("Account input cancelled."), // Ctrl+C, Ctrl+D
            8 | 127 => line.len().saturating_sub(1),    // Backspace, Delete
            21 => 0,                                    // Ctrl+U
            23 => {
                // Ctrl+W
                let trimmed = line.trim_ascii_end();
                trimmed
                    .iter()
                    .rposition(u8::is_ascii_whitespace)
                    .map_or(0, |i| i + 1)
            }
            byte => {
                ensure!(line.len() < MAX_ACCOUNT_BYTES, TOO_LONG);
                line.push(byte);
                mask.write_all(b"*")?;
                mask.flush()?;
                continue;
            }
        };
        let removed = line.len() - keep;
        line[keep..].zeroize();
        line.truncate(keep);
        for _ in 0..removed {
            mask.write_all(b"\x08 \x08")?;
        }
        mask.flush()?;
    }
}

impl Drop for terminal::Input {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            crate::diagnostic(format_args!("Cannot restore the terminal. {error:#}"));
        }
    }
}

#[cfg(unix)]
mod terminal {
    use std::fs::File;
    use std::io::Read;

    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
    };

    use super::{Context, Result};

    pub(super) const OUTPUT: &str = "/dev/tty";

    pub(super) struct Input {
        tty: File,
        saved: Option<Termios>,
    }

    impl Input {
        pub(super) fn open() -> Result<Self> {
            let tty = File::open("/dev/tty")?;
            let saved = tcgetattr(&tty)?;
            let mut hidden = saved.clone();
            hidden.local_modes.remove(
                LocalModes::ECHO | LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG,
            );
            hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
            hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
            tcsetattr(&tty, OptionalActions::Now, &hidden)?;
            Ok(Self {
                tty,
                saved: Some(saved),
            })
        }

        pub(super) fn read_byte(&mut self, byte: &mut [u8; 1]) -> Result<()> {
            self.tty
                .read_exact(byte)
                .context("Cannot read the account prompt.")
        }

        pub(super) fn restore(&mut self) -> Result<()> {
            if let Some(saved) = &self.saved {
                // Discard any tail of an oversized paste before re-enabling echo.
                tcsetattr(&self.tty, OptionalActions::Flush, saved)
                    .context("Cannot restore the terminal. Run 'stty sane'.")?;
                self.saved = None;
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
mod terminal {
    use winsafe::{HSTD, co};

    use super::{Context, Result, ensure, with_cleanup};

    pub(super) const OUTPUT: &str = "CONOUT$";

    pub(super) struct Input {
        console: HSTD,
        saved: Option<co::CONSOLE>,
    }

    impl Input {
        pub(super) fn open() -> Result<Self> {
            // GetStdHandle borrows the process's existing stdin. Disarm the
            // wrapper's CloseHandle guard so it never closes that borrowed handle.
            let console = HSTD::GetStdHandle(co::STD_HANDLE::INPUT)?.leak();
            let saved = console.GetConsoleMode()?;
            console.SetConsoleMode(
                saved
                    & !(co::CONSOLE::ENABLE_LINE_INPUT
                        | co::CONSOLE::ENABLE_ECHO_INPUT
                        | co::CONSOLE::ENABLE_PROCESSED_INPUT),
            )?;
            Ok(Self {
                console,
                saved: Some(saved),
            })
        }

        pub(super) fn read_byte(&mut self, byte: &mut [u8; 1]) -> Result<()> {
            // The console can report a cancelled read as EOF instead of a key.
            ensure!(
                self.console.ReadFile(byte)? == 1,
                "Account input cancelled."
            );
            Ok(())
        }

        pub(super) fn restore(&mut self) -> Result<()> {
            let Some(saved) = self.saved else {
                return Ok(());
            };
            let flush = self
                .console
                .FlushConsoleInputBuffer()
                .context("Cannot clear pending console input.");
            let mode = self
                .console
                .SetConsoleMode(saved)
                .context("Cannot restore console input.");
            if mode.is_ok() {
                self.saved = None;
            }
            with_cleanup(flush, mode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    const NUMBER: &str = "0123456789012345";

    fn prompt(mut data: &[u8], mask: &mut Vec<u8>) -> Result<Account> {
        read_prompt(|byte| Ok(data.read_exact(byte)?), mask)
    }

    #[test]
    fn both_inputs_accept_the_maximum_and_reject_a_valid_prefix_of_an_oversized_line() -> Result<()>
    {
        let line = format!("{NUMBER: <MAX_ACCOUNT_BYTES$}");
        for ending in ["\n", "\r\n"] {
            let at_limit = format!("{line}{ending}");
            let mut mask = Vec::new();
            assert!(prompt(at_limit.as_bytes(), &mut mask)?.expose_number() == NUMBER);
            assert!(read_pipe(at_limit.as_bytes())?.expose_number() == NUMBER);
            assert_eq!(mask, [b'*'; MAX_ACCOUNT_BYTES]);
            for extra in [" ", "0", "é"] {
                let over = format!("{line}{extra}{ending}");
                for result in [
                    prompt(over.as_bytes(), &mut Vec::new()),
                    read_pipe(over.as_bytes()),
                ] {
                    assert_eq!(result.err().unwrap().to_string(), TOO_LONG);
                }
            }
        }
        assert!(read_pipe(line.as_bytes())?.expose_number() == NUMBER);
        Ok(())
    }

    #[test]
    fn terminal_corrections_never_echo_the_account_and_cancel_never_accepts_a_prefix() -> Result<()>
    {
        let mut mask = Vec::new();
        let data = b"junk\x150123 45\x174567-8901-2346\x7f5\n";
        let account = prompt(data, &mut mask)?;
        assert!(account.expose_number() == NUMBER);
        assert!(mask.iter().all(|byte| matches!(byte, b'*' | b' ' | 8)));
        for suffix in ["", "\x03", "\x04", "invalid\n"] {
            let value = format!("{NUMBER}{suffix}");
            let error = prompt(value.as_bytes(), &mut Vec::new()).err().unwrap();
            assert!(!format!("{error:#}").contains(NUMBER));
        }
        Ok(())
    }

    #[test]
    fn oversized_input_stops_reading_at_the_first_excess_byte() {
        let data = vec![b' '; MAX_ACCOUNT_BYTES * 8];
        let mut pipe = io::Cursor::new(&data);
        assert_eq!(read_pipe(&mut pipe).err().unwrap().to_string(), TOO_LONG);
        assert_eq!(pipe.position(), (MAX_ACCOUNT_BYTES + 1) as u64);
        let mut terminal = io::Cursor::new(&data);
        let result = read_prompt(|byte| Ok(terminal.read_exact(byte)?), &mut io::sink());
        assert_eq!(result.err().unwrap().to_string(), TOO_LONG);
        assert_eq!(terminal.position(), (MAX_ACCOUNT_BYTES + 1) as u64);
    }
}
