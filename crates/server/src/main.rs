//! The nanobom binary: parses the command line, sets up logging and hands over to
//! [`nanobom::run`]. Everything else lives in the library, so integration tests can drive it.

use std::{io::Write, process::ExitCode};

use nanobom::command_line::CommandLine;

#[tokio::main]
async fn main() -> ExitCode {
    let command_line = match CommandLine::from_args_os() {
        Ok(command_line) => command_line,
        Err(error) if error.is_help() || error.is_version() => {
            // The reader can close the pipe early, as in `nanobom --help | head`.
            let _ = writeln!(std::io::stdout(), "{error}");
            return ExitCode::SUCCESS;
        }
        // A wrong command line or setting exits with 2, as command-line tools do.
        Err(error) => {
            eprintln!("error: {error}\n\nFor more information, try '--help'.");
            return ExitCode::from(2);
        }
    };
    nanobom::logging::initialize(&command_line.logging);
    match nanobom::run(command_line).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "nanobom stopped");
            ExitCode::FAILURE
        }
    }
}
