use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use serde::Serialize;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub out_dir: PathBuf,
    pub save_peerid: bool,
    pub save_raw64: bool,
    pub save_json: bool,
    pub pattern_input: String,
    pub case_sensitive: bool,
}

#[derive(Debug, Serialize)]
struct MatchMetadata<'a> {
    k51: &'a str,
    pattern: &'a str,
    case_sensitive: bool,
    matched_at_unix: u64,
    peer_id_b58: Option<&'a str>,
    encoding: &'static str,
    private_key_format: &'static str,
}

pub fn export_match(
    signing_key: &SigningKey,
    k51: &str,
    peer_id_b58: Option<&str>,
    options: &ExportOptions,
) -> Result<bool, String> {
    fs::create_dir_all(&options.out_dir).map_err(|e| {
        format!(
            "failed to create output directory {:?}: {e}",
            options.out_dir
        )
    })?;

    let pem = signing_key
        .to_pkcs8_pem(Default::default())
        .map_err(|e| format!("failed to encode PKCS#8 PEM: {e}"))?;

    let pem_path = options.out_dir.join(format!("{k51}.pem"));
    let wrote_pem = write_atomic_if_absent(&pem_path, pem.as_bytes(), Some(0o600))?;
    if !wrote_pem {
        return Ok(false);
    }

    if options.save_peerid {
        let peer_id = peer_id_b58.ok_or_else(|| {
            "peer ID was requested for export but not provided by caller".to_string()
        })?;
        let peerid_path = options.out_dir.join(format!("{k51}.peerid"));
        let mut peerid_bytes = peer_id.as_bytes().to_vec();
        peerid_bytes.push(b'\n');
        let _ = write_atomic_if_absent(&peerid_path, &peerid_bytes, Some(0o600))?;
    }

    if options.save_json {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock before UNIX_EPOCH: {e}"))?
            .as_secs();

        let metadata = MatchMetadata {
            k51,
            pattern: &options.pattern_input,
            case_sensitive: options.case_sensitive,
            matched_at_unix: now,
            peer_id_b58: if options.save_peerid {
                peer_id_b58
            } else {
                None
            },
            encoding: "base36lower",
            private_key_format: "pkcs8-pem",
        };

        let json_bytes = serde_json::to_vec_pretty(&metadata)
            .map_err(|e| format!("failed to serialize metadata JSON: {e}"))?;
        let json_path = options.out_dir.join(format!("{k51}.json"));
        let _ = write_atomic_if_absent(&json_path, &json_bytes, Some(0o600))?;
    }

    if options.save_raw64 {
        let mut secret = signing_key.to_bytes();
        let public = signing_key.verifying_key().to_bytes();
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&secret);
        raw[32..].copy_from_slice(&public);

        let raw_path = options.out_dir.join(format!("{k51}.bin"));
        let _ = write_atomic_if_absent(&raw_path, &raw, Some(0o600))?;

        secret.zeroize();
        raw.zeroize();
    }

    Ok(true)
}

fn write_atomic_if_absent(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<bool, String> {
    if path.exists() {
        return Ok(false);
    }

    let parent = path
        .parent()
        .ok_or_else(|| format!("path has no parent: {path:?}"))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("path has invalid UTF-8 filename: {path:?}"))?;

    let tmp_suffix = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{tmp_suffix}",
        std::process::id()
    ));

    {
        let mut tmp_file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file {tmp_path:?}: {e}"))?;

        tmp_file
            .write_all(bytes)
            .map_err(|e| format!("failed to write temp file {tmp_path:?}: {e}"))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("failed to sync temp file {tmp_path:?}: {e}"))?;

        if let Some(mode_bits) = mode {
            #[cfg(unix)]
            {
                let perm = fs::Permissions::from_mode(mode_bits);
                tmp_file
                    .set_permissions(perm)
                    .map_err(|e| format!("failed to set permissions on {tmp_path:?}: {e}"))?;
            }
            #[cfg(not(unix))]
            {
                let _ = mode_bits;
            }
        }
    }

    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Ok(false)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(format!(
                "failed to atomically link temp file {tmp_path:?} to {path:?}: {e}"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::DecodePrivateKey;

    use super::{ExportOptions, export_match};

    #[test]
    fn exports_pem_and_optional_files() {
        let dir = tempfile::tempdir().expect("must create temp dir");
        let mut seed = [0u8; 32];
        seed[0] = 1;
        let signing = SigningKey::from_bytes(&seed);

        let opts = ExportOptions {
            out_dir: dir.path().to_path_buf(),
            save_peerid: true,
            save_raw64: true,
            save_json: true,
            pattern_input: "abc".to_string(),
            case_sensitive: false,
        };

        let wrote = export_match(&signing, "k51testvalue", Some("12D3Peer"), &opts)
            .expect("must export first time");
        assert!(wrote);

        let pem_path = dir.path().join("k51testvalue.pem");
        let pem = fs::read_to_string(&pem_path).expect("must read pem");
        let parsed = SigningKey::from_pkcs8_pem(&pem).expect("pem must decode");
        assert_eq!(parsed.to_bytes(), signing.to_bytes());

        let json_path = dir.path().join("k51testvalue.json");
        assert!(json_path.exists());

        let peerid_path = dir.path().join("k51testvalue.peerid");
        let peerid = fs::read_to_string(peerid_path).expect("must read peerid");
        assert_eq!(peerid.trim(), "12D3Peer");

        let raw_path = dir.path().join("k51testvalue.bin");
        let raw = fs::read(raw_path).expect("must read raw64");
        assert_eq!(raw.len(), 64);

        let second = export_match(&signing, "k51testvalue", Some("12D3Peer"), &opts)
            .expect("second export must not error");
        assert!(!second);
    }

    #[test]
    fn exports_peerid_without_json() {
        let dir = tempfile::tempdir().expect("must create temp dir");
        let signing = SigningKey::from_bytes(&[2u8; 32]);

        let opts = ExportOptions {
            out_dir: dir.path().to_path_buf(),
            save_peerid: true,
            save_raw64: false,
            save_json: false,
            pattern_input: "k51".to_string(),
            case_sensitive: true,
        };

        let wrote = export_match(&signing, "k51peeronly", Some("12D3Only"), &opts)
            .expect("export must succeed");
        assert!(wrote);
        assert!(dir.path().join("k51peeronly.peerid").exists());
        assert!(!dir.path().join("k51peeronly.json").exists());
    }
}
