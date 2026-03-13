# k51-vanity

High-throughput Rust CLI for generating Ed25519 keys and searching vanity `k51...` IPNS names (CIDv1 `libp2p-key` + base36lower).

## What It Does

For each candidate key, the tool derives:

1. Ed25519 public key (32 bytes)
2. libp2p `PublicKey` protobuf bytes: `08011220 || pubkey32` (36 bytes)
3. Identity multihash of that protobuf payload
4. CIDv1 with codec `0x72` (`libp2p-key`)
5. Base36 lower string (`k51...`)

Then it applies a `contains` match against your `--pattern`.

## Features

- Multi-threaded search via `rayon`
- Thread-local CSPRNG (`ChaCha20Rng`) seeded once from OS RNG
- Stats output every 2 seconds
- Ctrl+C graceful stop
- Atomic output file creation (skip if already exists)
- Optional exports: peer ID, JSON metadata, raw 64-byte key

## Requirements

- Rust toolchain (tested with recent nightly)
- macOS/Linux/Windows supported by Rust ecosystem dependencies

## Build

```bash
cargo build --release
```

Binary path:

```bash
./target/release/k51-vanity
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
- `--save-peerid` additionally write `<k51>.peerid`
- `--save-raw64` additionally write `<k51>.bin`
- `--save-json` additionally write `<k51>.json`

Check full CLI help:

```bash
cargo run -- --help
```

## Pattern Rules

- Effective alphabet is only `[0-9a-z]` because canonical output is base36lower
- `--pattern` cannot be empty
- With `--case-sensitive`, uppercase letters are rejected
- Without `--case-sensitive`, pattern is normalized to lowercase before matching

## Output Files

For a match named `<k51>` in `--out-dir`:

- `<k51>.pem` always written (PKCS#8 PEM private key)
- `<k51>.peerid` written when `--save-peerid`
- `<k51>.json` written when `--save-json`
- `<k51>.bin` written when `--save-raw64` (`[private32][public32]`)

On Unix, files are written with mode `0600`.

## Example

Find one match containing `abc` using 8 threads:

```bash
cargo run --release -- \
  --pattern abc \
  --stop-after 1 \
  --threads 8 \
  --out-dir ./matches \
  --save-peerid \
  --save-json
```

Sample stats line:

```text
[2.0s] total=3154944  rate=1577472/s  window=1582311/s  found=0
```

Final summary line:

```text
finished: attempts=... found=... interrupted=...
```

## Import Into Kubo (Manual)

For an exported PEM file:

```bash
ipfs key import myvanity -f pem-pkcs8-cleartext ./matches/<k51>.pem
ipfs key ls -l --ipns-base=base36
```

## Security Notes

- Generated private keys are sensitive secrets
- Store outputs in a protected directory
- Do not commit `matches/` to git
- Move or encrypt keys before sharing machines/backups

## Development

Run tests:

```bash
cargo test
```
