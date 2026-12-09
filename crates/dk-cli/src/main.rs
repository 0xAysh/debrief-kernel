//! `mem` CLI binary shell (`dk-cli`, `CON-11`).

use std::io;
use std::process::ExitCode;

use clap::Parser;

use dk_cli::{Cli, CliIo, OsTtyApproval, execute_process_cli};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    let mut cli_io = CliIo {
        stdin: &mut stdin_lock,
        stdout: &mut stdout_lock,
        stderr: &mut stderr_lock,
    };
    let mut tty = OsTtyApproval::new();
    ExitCode::from(execute_process_cli(cli, &mut cli_io, &mut tty))
}
