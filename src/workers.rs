use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ed25519_dalek::SigningKey;
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use rayon::ThreadPoolBuilder;
use zeroize::Zeroize;

use crate::cli::Config;
use crate::derive;
use crate::export::{self, ExportOptions};
use crate::matcher::PatternMatcher;

const ATTEMPT_BATCH_SIZE: u64 = 4096;

#[derive(Debug)]
pub struct Snapshot {
    pub attempts_total: u64,
    pub found_total: u64,
    pub stop_requested: bool,
}

#[derive(Debug)]
pub struct RunSummary {
    pub attempts_total: u64,
    pub found_total: u64,
    pub interrupted: bool,
}

#[derive(Debug)]
pub struct SharedState {
    attempts_total: AtomicU64,
    found_total: AtomicU64,
    stop_flag: AtomicBool,
    stop_after: u64,
    fatal_error: Mutex<Option<String>>,
}

impl SharedState {
    pub fn new(stop_after: u64) -> Self {
        Self {
            attempts_total: AtomicU64::new(0),
            found_total: AtomicU64::new(0),
            stop_flag: AtomicBool::new(false),
            stop_after,
            fatal_error: Mutex::new(None),
        }
    }

    pub fn add_attempts(&self, delta: u64) {
        self.attempts_total.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn try_record_found(&self) -> Option<u64> {
        loop {
            let current = self.found_total.load(Ordering::Acquire);
            if current >= self.stop_after {
                return None;
            }

            match self.found_total.compare_exchange(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(current + 1),
                Err(_) => continue,
            }
        }
    }

    pub fn should_stop(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
            || self.found_total.load(Ordering::Acquire) >= self.stop_after
    }

    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            attempts_total: self.attempts_total.load(Ordering::Relaxed),
            found_total: self.found_total.load(Ordering::Relaxed),
            stop_requested: self.stop_flag.load(Ordering::Relaxed),
        }
    }

    pub fn record_fatal(&self, message: String) {
        if let Ok(mut slot) = self.fatal_error.lock() {
            if slot.is_none() {
                *slot = Some(message);
            }
        }
        self.request_stop();
    }

    pub fn take_fatal_error(&self) -> Option<String> {
        self.fatal_error.lock().ok().and_then(|slot| slot.clone())
    }
}

pub fn run(config: &Config, state: Arc<SharedState>) -> Result<RunSummary, String> {
    ensure_output_dir(&config.out_dir)?;

    let matcher = PatternMatcher::new(config.pattern_match.clone());
    let export_options = ExportOptions {
        out_dir: config.out_dir.clone(),
        save_peerid: config.save_peerid,
        save_raw64: config.save_raw64,
        save_json: config.save_json,
        pattern_input: config.pattern_input.clone(),
        case_sensitive: config.case_sensitive,
    };

    let stop_after = config.stop_after;
    let pool = ThreadPoolBuilder::new()
        .num_threads(config.threads)
        .build()
        .map_err(|e| format!("failed to build rayon thread pool: {e}"))?;

    pool.scope(|scope| {
        for _ in 0..config.threads {
            let state = Arc::clone(&state);
            let matcher = matcher.clone();
            let export_options = export_options.clone();

            scope.spawn(move |_| {
                if let Err(err) = worker_loop(&state, &matcher, &export_options, stop_after) {
                    state.record_fatal(err);
                }
            });
        }
    });

    let snapshot = state.snapshot();
    Ok(RunSummary {
        attempts_total: snapshot.attempts_total,
        found_total: snapshot.found_total,
        interrupted: snapshot.stop_requested && snapshot.found_total < stop_after,
    })
}

fn worker_loop(
    state: &SharedState,
    matcher: &PatternMatcher,
    export_options: &ExportOptions,
    stop_after: u64,
) -> Result<(), String> {
    let mut rng = init_thread_rng();
    let mut local_attempts = 0u64;

    while !state.should_stop() {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();

        let pubkey = signing.verifying_key().to_bytes();
        let k51 = derive::k51_for_public_key(&pubkey)?;

        if matcher.is_match(&k51) {
            let peer_id_b58 = if export_options.save_peerid {
                Some(derive::peer_id_for_public_key(&pubkey)?)
            } else {
                None
            };

            let wrote =
                export::export_match(&signing, &k51, peer_id_b58.as_deref(), export_options)?;
            if wrote {
                let maybe_total = state.try_record_found();
                match maybe_total {
                    Some(found_total) if found_total >= stop_after => state.request_stop(),
                    Some(_) => {}
                    None => state.request_stop(),
                };
            }
        }

        local_attempts += 1;
        if local_attempts >= ATTEMPT_BATCH_SIZE {
            state.add_attempts(local_attempts);
            local_attempts = 0;
        }
    }

    if local_attempts > 0 {
        state.add_attempts(local_attempts);
    }

    Ok(())
}

fn init_thread_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS RNG must be available");
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

fn ensure_output_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("failed to create output directory {path:?}: {e}"))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::{RunSummary, SharedState, run};
    use crate::cli::Config;

    fn base_config(out_dir: std::path::PathBuf) -> Config {
        Config {
            pattern_input: "k51".to_string(),
            pattern_match: "k51".to_string(),
            case_sensitive: true,
            stop_after: 2,
            threads: 2,
            out_dir,
            save_peerid: false,
            save_raw64: false,
            save_json: false,
        }
    }

    #[test]
    fn run_stops_after_target() {
        let dir = tempdir().expect("must create temp dir");
        let cfg = base_config(dir.path().to_path_buf());
        let state = std::sync::Arc::new(SharedState::new(cfg.stop_after));

        let summary: RunSummary =
            run(&cfg, std::sync::Arc::clone(&state)).expect("run must succeed");
        assert_eq!(summary.found_total, cfg.stop_after);
        assert!(summary.attempts_total >= summary.found_total);
        assert!(!summary.interrupted);
    }

    #[test]
    fn stop_flag_can_interrupt_run() {
        let dir = tempdir().expect("must create temp dir");
        let cfg = base_config(dir.path().to_path_buf());
        let state = std::sync::Arc::new(SharedState::new(cfg.stop_after));
        state.request_stop();

        let summary = run(&cfg, std::sync::Arc::clone(&state)).expect("run must succeed");
        assert_eq!(summary.found_total, 0);
        assert_eq!(summary.attempts_total, 0);
        assert!(summary.interrupted);
    }
}
