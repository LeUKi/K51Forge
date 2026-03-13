# k51-vanity

High-throughput Rust CLI for generating Ed25519 keys and searching vanity `k51...` IPNS names (CIDv1 `libp2p-key` + base36lower).

## What It Outputs Now

On each match, the tool writes exactly one file:

- `<k51>.json`

No `.pem`, `.bin`, or `.peerid` files are generated anymore.

Each JSON includes:

- `k51`
- `pattern`
- `case_sensitive`
- `matched_at_unix`
- `peer_id_b58`
- `encoding`
- `private_key_format` (`ed25519-raw64-base64`)
- `kubo_privkey_format` (`libp2p-privatekey-protobuf-base64`)
- `privkey_raw64_b64` (Base64 of `[private32|public32]`)
- `privkey_kubo_b64` (Base64 of libp2p `PrivateKey` protobuf, Kubo-compatible)
- `identity` object:
  - `identity.PeerID`
  - `identity.PrivKey`

## Key Derivation Path

For each candidate key:

1. Ed25519 public key (32 bytes)
2. libp2p `PublicKey` protobuf bytes: `08011220 || pubkey32` (36 bytes)
3. Identity multihash of that protobuf payload
4. CIDv1 with codec `0x72` (`libp2p-key`)
5. Base36 lower string (`k51...`)

Then `contains` matching is applied against `--pattern`.

## Features

- Multi-threaded search via `rayon`
- Thread-local CSPRNG (`ChaCha20Rng`) seeded once from OS RNG
- Stats output every 2 seconds
- Ctrl+C graceful stop
- Atomic JSON creation (skip if same `<k51>.json` already exists)

## Build

```bash
cargo build --release
```

## Usage

```bash
k51-vanity --pattern <STRING> [OPTIONS]
```

Options:

- `--pattern <STRING>` required, `contains` matching
- `--case-sensitive` default `false`
- `--stop-after <N>` default `10`, must be `> 0`
- `--threads <N>` default `available_parallelism()`, must be `> 0`
- `--out-dir <DIR>` default `./matches`

Check full help:

```bash
cargo run -- --help
```

## Pattern Rules

- Allowed alphabet is `[0-9a-z]` (canonical base36lower output)
- `--pattern` cannot be empty
- With `--case-sensitive`, uppercase is rejected
- Without `--case-sensitive`, pattern is normalized to lowercase before matching

## Example

```bash
cargo run --release -- \
  --pattern aaa \
  --stop-after 3 \
  --threads 8 \
  --out-dir ./matches
```

Sample stats line:

```text
[2.0s] total=3154944  rate=1577472/s  window=1582311/s  found=0
```

Final summary line:

```text
finished: attempts=... found=... interrupted=...
```

## Kubo Integration

Use either `identity.PrivKey` or `privkey_kubo_b64` as `Identity.PrivKey` in `~/.ipfs/config`.

```bash
jq '.Identity.PeerID="12D3..." | .Identity.PrivKey="CAES..."' ~/.ipfs/config > /tmp/ipfs-config && mv /tmp/ipfs-config ~/.ipfs/config
```

## Security Notes

- `privkey_raw64_b64` and `privkey_kubo_b64` are plaintext private key material
- Keep `matches/` protected and out of version control
- Rotate keys if leakage is suspected

## Development

```bash
cargo test
```
