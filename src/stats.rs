use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::workers::SharedState;

pub struct StatsHandle {
    stop_tx: Sender<()>,
    join_handle: JoinHandle<()>,
}

impl StatsHandle {
    pub fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = self.join_handle.join();
    }
}

pub fn spawn(state: Arc<SharedState>, interval: Duration) -> StatsHandle {
    let (stop_tx, stop_rx) = mpsc::channel::<()>();

    let join_handle = thread::spawn(move || {
        let start = Instant::now();
        let mut last_print = start;
        let mut prev_attempts = 0u64;

        loop {
            match stop_rx.recv_timeout(interval) {
                Ok(()) => {
                    let snapshot = state.snapshot();
                    let now = Instant::now();
                    print_line(
                        now.duration_since(start),
                        snapshot.attempts_total,
                        snapshot.found_total,
                        &mut prev_attempts,
                        now.duration_since(last_print),
                    );
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let snapshot = state.snapshot();
                    let now = Instant::now();
                    print_line(
                        now.duration_since(start),
                        snapshot.attempts_total,
                        snapshot.found_total,
                        &mut prev_attempts,
                        now.duration_since(last_print),
                    );
                    last_print = now;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let snapshot = state.snapshot();
                    let now = Instant::now();
                    print_line(
                        now.duration_since(start),
                        snapshot.attempts_total,
                        snapshot.found_total,
                        &mut prev_attempts,
                        now.duration_since(last_print),
                    );
                    break;
                }
            }
        }
    });

    StatsHandle {
        stop_tx,
        join_handle,
    }
}

fn print_line(
    elapsed: Duration,
    attempts_total: u64,
    found_total: u64,
    prev_attempts: &mut u64,
    window_duration: Duration,
) {
    let elapsed_secs = elapsed.as_secs_f64().max(f64::EPSILON);
    let delta = attempts_total.saturating_sub(*prev_attempts);
    *prev_attempts = attempts_total;

    let total_rate = attempts_total as f64 / elapsed_secs;
    let window_rate = delta as f64 / window_duration.as_secs_f64().max(f64::EPSILON);

    println!(
        "[{elapsed_secs:.1}s] total={attempts_total}  rate={total_rate:.0}/s  window={window_rate:.0}/s  found={found_total}"
    );
}
