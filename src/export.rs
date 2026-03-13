use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const PRIVATE_KEY_PROTO_PREFIX: [u8; 4] = [0x08, 0x01, 0x12, 0x40];

#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub out_dir: PathBuf,
    pub pattern_input: String,
    pub case_sensitive: bool,
}

#[derive(Debug, Serialize)]
struct MatchMetadata<'a> {
    k51: &'a str,
    pattern: &'a str,
    case_sensitive: bool,
    matched_at_unix: u64,
    peer_id_b58: &'a str,
    encoding: &'static str,
    private_key_format: &'static str,
    kubo_privkey_format: &'static str,
    privkey_raw64_b64: String,
    privkey_kubo_b64: String,
    identity: KuboIdentity<'a>,
}

#[derive(Debug, Serialize)]
struct KuboIdentity<'a> {
    #[serde(rename = "PeerID")]
    peer_id: &'a str,
    #[serde(rename = "PrivKey")]
    priv_key: String,
}

pub fn raw64_to_kubo_privkey_b64(raw64: &[u8]) -> Result<String, String> {
    if raw64.len() != 64 {
        return Err(format!(
            "expected 64-byte ed25519 raw key, got {} bytes",
            raw64.len()
        ));
    }

    let mut protobuf = Vec::with_capacity(PRIVATE_KEY_PROTO_PREFIX.len() + raw64.len());
    protobuf.extend_from_slice(&PRIVATE_KEY_PROTO_PREFIX);
    protobuf.extend_from_slice(raw64);

    let encoded = BASE64.encode(&protobuf);
    protobuf.zeroize();

    Ok(encoded)
}

pub fn export_match(
    signing_key: &SigningKey,
    k51: &str,
    peer_id_b58: &str,
    options: &ExportOptions,
) -> Result<bool, String> {
    fs::create_dir_all(&options.out_dir).map_err(|e| {
        format!(
            "failed to create output directory {:?}: {e}",
            options.out_dir
        )
    })?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock before UNIX_EPOCH: {e}"))?
        .as_secs();

    let mut secret = signing_key.to_bytes();
    let public = signing_key.verifying_key().to_bytes();
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&secret);
    raw[32..].copy_from_slice(&public);

    let privkey_raw64_b64 = BASE64.encode(raw);
    let privkey_kubo_b64 = raw64_to_kubo_privkey_b64(&raw)?;

    secret.zeroize();
    raw.zeroize();

    let metadata = MatchMetadata {
        k51,
        pattern: &options.pattern_input,
        case_sensitive: options.case_sensitive,
        matched_at_unix: now,
        peer_id_b58,
        encoding: "base36lower",
        private_key_format: "ed25519-raw64-base64",
        kubo_privkey_format: "libp2p-privatekey-protobuf-base64",
        privkey_raw64_b64,
        privkey_kubo_b64: privkey_kubo_b64.clone(),
        identity: KuboIdentity {
            peer_id: peer_id_b58,
            priv_key: privkey_kubo_b64,
        },
    };

    let json_bytes = serde_json::to_vec_pretty(&metadata)
        .map_err(|e| format!("failed to serialize metadata JSON: {e}"))?;
    let json_path = options.out_dir.join(format!("{k51}.json"));
    write_atomic_if_absent(&json_path, &json_bytes, Some(0o600))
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

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use ed25519_dalek::SigningKey;
    use serde_json::Value;

    use super::{ExportOptions, PRIVATE_KEY_PROTO_PREFIX, export_match, raw64_to_kubo_privkey_b64};

    #[test]
    fn exports_json_only_with_raw64_privkey() {
        let dir = tempfile::tempdir().expect("must create temp dir");
        let signing = SigningKey::from_bytes(&[1u8; 32]);
        let k51 = "k51testvalue";

        let opts = ExportOptions {
            out_dir: dir.path().to_path_buf(),
            pattern_input: "abc".to_string(),
            case_sensitive: false,
        };

        let wrote = export_match(&signing, k51, "12D3Peer", &opts).expect("must export json");
        assert!(wrote);

        let json_path = dir.path().join(format!("{k51}.json"));
        assert!(json_path.exists());
        assert!(!dir.path().join(format!("{k51}.pem")).exists());
        assert!(!dir.path().join(format!("{k51}.peerid")).exists());
        assert!(!dir.path().join(format!("{k51}.bin")).exists());

        let json = fs::read_to_string(&json_path).expect("must read json");
        let value: Value = serde_json::from_str(&json).expect("json must parse");

        let peer_id = value
            .get("peer_id_b58")
            .and_then(Value::as_str)
            .expect("peer_id_b58 must exist");
        assert_eq!(peer_id, "12D3Peer");

        let privkey_b64 = value
            .get("privkey_raw64_b64")
            .and_then(Value::as_str)
            .expect("privkey_raw64_b64 must exist");
        let raw = BASE64.decode(privkey_b64).expect("base64 must decode");
        assert_eq!(raw.len(), 64);
        assert_eq!(&raw[..32], &signing.to_bytes());
        assert_eq!(&raw[32..], &signing.verifying_key().to_bytes());

        let format = value
            .get("private_key_format")
            .and_then(Value::as_str)
            .expect("private_key_format must exist");
        assert_eq!(format, "ed25519-raw64-base64");

        let kubo_format = value
            .get("kubo_privkey_format")
            .and_then(Value::as_str)
            .expect("kubo_privkey_format must exist");
        assert_eq!(kubo_format, "libp2p-privatekey-protobuf-base64");

        let kubo_priv_b64 = value
            .get("privkey_kubo_b64")
            .and_then(Value::as_str)
            .expect("privkey_kubo_b64 must exist");
        let kubo_raw = BASE64
            .decode(kubo_priv_b64)
            .expect("kubo privkey must decode");
        assert_eq!(kubo_raw.len(), 68);
        assert_eq!(&kubo_raw[..4], &PRIVATE_KEY_PROTO_PREFIX);
        assert_eq!(&kubo_raw[4..], &raw);

        let identity_peer = value
            .get("identity")
            .and_then(|v| v.get("PeerID"))
            .and_then(Value::as_str)
            .expect("identity.PeerID must exist");
        assert_eq!(identity_peer, peer_id);

        let identity_priv = value
            .get("identity")
            .and_then(|v| v.get("PrivKey"))
            .and_then(Value::as_str)
            .expect("identity.PrivKey must exist");
        assert_eq!(identity_priv, kubo_priv_b64);
    }

    #[test]
    fn skips_existing_json_without_overwrite() {
        let dir = tempfile::tempdir().expect("must create temp dir");
        let k51 = "k51existing";

        let opts = ExportOptions {
            out_dir: dir.path().to_path_buf(),
            pattern_input: "abc".to_string(),
            case_sensitive: false,
        };

        let first = SigningKey::from_bytes(&[2u8; 32]);
        let wrote_first =
            export_match(&first, k51, "12D3First", &opts).expect("first export must succeed");
        assert!(wrote_first);

        let json_path = dir.path().join(format!("{k51}.json"));
        let before = fs::read_to_string(&json_path).expect("must read first json");

        let second = SigningKey::from_bytes(&[3u8; 32]);
        let wrote_second =
            export_match(&second, k51, "12D3Second", &opts).expect("second export must succeed");
        assert!(!wrote_second);

        let after = fs::read_to_string(&json_path).expect("must read json after second export");
        assert_eq!(before, after);
    }

    #[test]
    fn converts_known_raw64_vector_to_expected_kubo_privkey() {
        let raw64_b64 = "MdsJdEcLOMkNl7CzP9cqcZp70DlHdP0DyWMLhhCBVgVcYOjaBprS/IGGwNiaOfqUaLV03tf8TXwoLFzB75iDcQ==";
        let expected = "CAESQDHbCXRHCzjJDZewsz/XKnGae9A5R3T9A8ljC4YQgVYFXGDo2gaa0vyBhsDYmjn6lGi1dN7X/E18KCxcwe+Yg3E=";
        let raw = BASE64
            .decode(raw64_b64)
            .expect("raw64 test input must decode");

        let actual = raw64_to_kubo_privkey_b64(&raw).expect("conversion must succeed");
        assert_eq!(actual, expected);
    }
}
