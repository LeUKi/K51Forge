mod cli;
mod derive;
mod export;
mod matcher;
mod stats;
mod workers;

use std::sync::Arc;
use std::time::Duration;

use clap::Parser;

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = cli::Cli::parse();
    let config = cli.validate()?;

    let state = Arc::new(workers::SharedState::new(config.stop_after));

    let signal_state = Arc::clone(&state);
    ctrlc::set_handler(move || {
        signal_state.request_stop();
    })
    .map_err(|e| format!("failed to install Ctrl+C handler: {e}"))?;

    let stats_handle = stats::spawn(Arc::clone(&state), Duration::from_secs(2));

    let run_result = workers::run(&config, Arc::clone(&state));
    stats_handle.stop();

    if let Some(err) = state.take_fatal_error() {
        return Err(err);
    }

    let summary = run_result?;
    println!(
        "finished: attempts={} found={} interrupted={}",
        summary.attempts_total, summary.found_total, summary.interrupted
    );

    Ok(())
}
