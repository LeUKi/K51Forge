use std::path::PathBuf;

use clap::Parser;

fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[derive(Debug, Clone, Parser)]
#[command(name = "k51-vanity", version, about = "Find vanity k51 IPNS key names")]
pub struct Cli {
    #[arg(long)]
    pub pattern: String,

    #[arg(long, default_value_t = false)]
    pub case_sensitive: bool,

    #[arg(long, default_value_t = 10)]
    pub stop_after: u64,

    #[arg(long, default_value_t = default_threads())]
    pub threads: usize,

    #[arg(long, default_value = "./matches")]
    pub out_dir: PathBuf,

    #[arg(long, default_value_t = false)]
    pub save_peerid: bool,

    #[arg(long, default_value_t = false)]
    pub save_raw64: bool,

    #[arg(long, default_value_t = false)]
    pub save_json: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub pattern_input: String,
    pub pattern_match: String,
    pub case_sensitive: bool,
    pub stop_after: u64,
    pub threads: usize,
    pub out_dir: PathBuf,
    pub save_peerid: bool,
    pub save_raw64: bool,
    pub save_json: bool,
}

impl Cli {
    pub fn validate(self) -> Result<Config, String> {
        if self.pattern.is_empty() {
            return Err("--pattern cannot be empty".to_string());
        }
        if self.stop_after == 0 {
            return Err("--stop-after must be greater than 0".to_string());
        }
        if self.threads == 0 {
            return Err("--threads must be greater than 0".to_string());
        }

        let pattern_match = if self.case_sensitive {
            if self.pattern.chars().any(|c| c.is_ascii_uppercase()) {
                return Err(
                    "--case-sensitive requires lowercase pattern because k51 output is canonical base36lower"
                        .to_string(),
                );
            }
            self.pattern.clone()
        } else {
            self.pattern.to_ascii_lowercase()
        };

        if !pattern_match
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(
                "--pattern must only contain [0-9a-z] for canonical base36lower k51 output"
                    .to_string(),
            );
        }

        Ok(Config {
            pattern_input: self.pattern,
            pattern_match,
            case_sensitive: self.case_sensitive,
            stop_after: self.stop_after,
            threads: self.threads,
            out_dir: self.out_dir,
            save_peerid: self.save_peerid,
            save_raw64: self.save_raw64,
            save_json: self.save_json,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Cli;

    fn base_cli(pattern: &str) -> Cli {
        Cli {
            pattern: pattern.to_string(),
            case_sensitive: false,
            stop_after: 10,
            threads: 1,
            out_dir: "./matches".into(),
            save_peerid: false,
            save_raw64: false,
            save_json: false,
        }
    }

    #[test]
    fn rejects_empty_pattern() {
        let cli = base_cli("");
        let err = cli.validate().expect_err("must reject empty pattern");
        assert!(err.contains("cannot be empty"));
    }

    #[test]
    fn rejects_invalid_chars() {
        let cli = base_cli("abc-");
        let err = cli.validate().expect_err("must reject '-' ");
        assert!(err.contains("[0-9a-z]"));
    }

    #[test]
    fn lowercases_for_case_insensitive() {
        let cli = base_cli("AbC123");
        let cfg = cli.validate().expect("must validate");
        assert_eq!(cfg.pattern_match, "abc123");
    }

    #[test]
    fn rejects_uppercase_in_case_sensitive_mode() {
        let mut cli = base_cli("Abc");
        cli.case_sensitive = true;
        let err = cli
            .validate()
            .expect_err("must reject uppercase in case-sensitive mode");
        assert!(err.contains("requires lowercase"));
    }

    #[test]
    fn rejects_zero_stop_after() {
        let mut cli = base_cli("abc");
        cli.stop_after = 0;
        let err = cli.validate().expect_err("must reject stop-after zero");
        assert!(err.contains("--stop-after"));
    }
}
