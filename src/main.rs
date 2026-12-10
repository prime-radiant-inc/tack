use std::process::ExitCode;

use clap::Parser;
use tack::cli::{Cli, run_cli};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("tack: error: {err}");
            ExitCode::FAILURE
        }
    }
}
