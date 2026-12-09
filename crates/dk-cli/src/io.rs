//! Injectable CLI I/O streams (`CliIo`, `BufferedCliIo`) and controlling-TTY approval seam (`CLI-02`).

#[cfg(unix)]
use std::io::BufReader;
use std::io::{BufRead, Cursor, Write};

use dk_core::{AuthorId, Entropy, HumanApproval, KernelError};

const CHALLENGE_WORDS: &[&str] = &[
    "amber", "anchor", "basalt", "birch", "cedar", "cipher", "cobalt", "coral", "delta", "ember",
    "falcon", "flint", "garnet", "glacier", "granite", "harbor", "hazel", "indigo", "jasper",
    "kestrel", "lantern", "linden", "marble", "meadow", "nebula", "obsidian", "onyx", "osprey",
    "pebble", "quartz", "raven", "saffron",
];

/// Borrowed CLI standard I/O streams injected into command, hook, and MCP handlers.
pub struct CliIo<'a> {
    /// Standard input stream.
    pub stdin: &'a mut dyn BufRead,
    /// Standard output stream.
    pub stdout: &'a mut dyn Write,
    /// Standard error stream.
    pub stderr: &'a mut dyn Write,
}

/// Owned in-memory `CliIo` backing buffer for deterministic tests.
#[derive(Clone, Debug, Default)]
pub struct BufferedCliIo {
    /// Buffered stdin cursor.
    pub stdin: Cursor<Vec<u8>>,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
}

impl BufferedCliIo {
    /// Create an empty `BufferedCliIo`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a `BufferedCliIo` pre-populated with UTF-8 `stdin` content.
    pub fn with_stdin(input: &str) -> Self {
        Self {
            stdin: Cursor::new(input.as_bytes().to_vec()),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    /// Borrow this buffer as a mutable [`CliIo`].
    pub fn as_io(&mut self) -> CliIo<'_> {
        CliIo {
            stdin: &mut self.stdin,
            stdout: &mut self.stdout,
            stderr: &mut self.stderr,
        }
    }

    /// Return captured stdout as UTF-8 text.
    pub fn stdout_str(&self) -> &str {
        std::str::from_utf8(&self.stdout).unwrap_or_default()
    }

    /// Return captured stderr as UTF-8 text.
    pub fn stderr_str(&self) -> &str {
        std::str::from_utf8(&self.stderr).unwrap_or_default()
    }
}

/// Controlling-TTY human approval seam (`CLI-02`, ADR-0008).
pub trait TtyApproval {
    /// Return `true` iff this process is attached to an interactive controlling terminal.
    fn has_controlling_tty(&self) -> bool;

    /// Execute the 4-word challenge protocol over the controlling TTY and construct [`HumanApproval`].
    fn require_human_approval(
        &mut self,
        entropy: &dyn Entropy,
        approver: AuthorId,
        reason: &str,
        summary: &str,
    ) -> Result<HumanApproval, KernelError>;
}

/// Deterministically generate a 4-word human-approval challenge from `entropy`.
pub fn generate_challenge(entropy: &dyn Entropy) -> String {
    let mut bytes = [0u8; 4];
    entropy.fill(&mut bytes);
    let challenge: Vec<&str> = bytes
        .iter()
        .map(|b| CHALLENGE_WORDS[usize::from(*b) % CHALLENGE_WORDS.len()])
        .collect();
    challenge.join(" ")
}

/// Run the interactive 4-word challenge protocol over an explicit TTY `writer` and `reader`.
pub fn run_challenge_protocol<W: Write, R: BufRead>(
    writer: &mut W,
    reader: &mut R,
    entropy: &dyn Entropy,
    approver: AuthorId,
    reason: &str,
    summary: &str,
) -> Result<HumanApproval, KernelError> {
    let expected = generate_challenge(entropy);

    writeln!(writer, "\n[HUMAN APPROVAL REQUIRED]")
        .and_then(|()| writeln!(writer, "{summary}"))
        .and_then(|()| writeln!(writer, "Type these 4 words to confirm: {expected}"))
        .and_then(|()| write!(writer, "> "))
        .and_then(|()| writer.flush())
        .map_err(|e| KernelError::Storage(format!("failed writing /dev/tty: {e}")))?;

    let mut response = String::new();
    reader
        .read_line(&mut response)
        .map_err(|e| KernelError::Storage(format!("failed reading /dev/tty: {e}")))?;

    if response.trim() != expected {
        return Err(KernelError::PrivilegeViolation(
            "human approval challenge did not match".to_owned(),
        ));
    }

    HumanApproval::from_explicit_human(approver, reason)
}

/// Production controlling-TTY adapter opening `/dev/tty` directly on Unix (`CLI-02`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsTtyApproval;

impl OsTtyApproval {
    /// Construct a new `OsTtyApproval`.
    pub const fn new() -> Self {
        Self
    }
}

impl TtyApproval for OsTtyApproval {
    #[allow(clippy::disallowed_methods)]
    fn has_controlling_tty(&self) -> bool {
        #[cfg(unix)]
        {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    #[allow(clippy::disallowed_methods)]
    fn require_human_approval(
        &mut self,
        entropy: &dyn Entropy,
        approver: AuthorId,
        reason: &str,
        summary: &str,
    ) -> Result<HumanApproval, KernelError> {
        #[cfg(unix)]
        {
            let tty = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .map_err(|_| {
                    KernelError::PrivilegeViolation(
                        "privileged command requires an interactive controlling terminal (/dev/tty) (CLI-02)"
                            .to_owned(),
                    )
                })?;
            let mut tty_write = &tty;
            let mut reader = BufReader::new(&tty);
            run_challenge_protocol(
                &mut tty_write,
                &mut reader,
                entropy,
                approver,
                reason,
                summary,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (entropy, approver, reason, summary);
            Err(KernelError::PrivilegeViolation(
                "privileged command requires a controlling terminal".to_owned(),
            ))
        }
    }
}

/// Deterministic scripted TTY adapter for in-process CLI tests.
#[derive(Clone, Debug)]
pub enum ScriptedTtyApproval {
    /// Simulate an unattended environment with no controlling terminal.
    Unattended,
    /// Simulate an interactive controlling terminal replying with `response` and logging prompts.
    Interactive {
        /// Line returned to the challenge prompt.
        response: String,
        /// Raw bytes written to the simulated `/dev/tty` prompt.
        prompt_log: Vec<u8>,
    },
}

impl ScriptedTtyApproval {
    /// Construct an interactive scripted TTY adapter with an empty `prompt_log`.
    pub fn interactive(response: impl Into<String>) -> Self {
        Self::Interactive {
            response: response.into(),
            prompt_log: Vec::new(),
        }
    }

    /// Return the captured TTY prompt log as UTF-8 text.
    pub fn prompt_log_str(&self) -> &str {
        match self {
            Self::Unattended => "",
            Self::Interactive { prompt_log, .. } => {
                std::str::from_utf8(prompt_log).unwrap_or_default()
            }
        }
    }
}

impl TtyApproval for ScriptedTtyApproval {
    fn has_controlling_tty(&self) -> bool {
        matches!(self, Self::Interactive { .. })
    }

    fn require_human_approval(
        &mut self,
        entropy: &dyn Entropy,
        approver: AuthorId,
        reason: &str,
        summary: &str,
    ) -> Result<HumanApproval, KernelError> {
        match self {
            Self::Unattended => Err(KernelError::PrivilegeViolation(
                "privileged command requires an interactive controlling terminal (/dev/tty) (CLI-02)"
                    .to_owned(),
            )),
            Self::Interactive {
                response,
                prompt_log,
            } => {
                let mut line = response.clone();
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                let mut reader = Cursor::new(line.into_bytes());
                run_challenge_protocol(prompt_log, &mut reader, entropy, approver, reason, summary)
            }
        }
    }
}
