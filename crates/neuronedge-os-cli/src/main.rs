//! NeuronEdge OS CLI entrypoint.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let output = neuronedge_os_cli::run(std::env::args_os());
    let written = std::io::stdout()
        .write_all(output.stdout.as_bytes())
        .and_then(|()| std::io::stdout().flush())
        .and_then(|()| std::io::stderr().write_all(output.stderr.as_bytes()));
    match written {
        Ok(()) => ExitCode::from(output.exit_code),
        // A truncated report must never look like success.
        Err(_) => ExitCode::from(output.exit_code.max(neuronedge_os_cli::EXIT_FAILURE)),
    }
}
