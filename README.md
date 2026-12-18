# Maze Device Client & Owner Console

A lightweight, standard-library Python client for the Maze firewall device contract. It provides a Windows 10-compatible hardware fingerprint, an encrypted local key vault, post-quantum key operations through `crypto_core.py`, owner-only device approval and access-key minting, and a small command-line console.

Requires Python 3.11 or newer. There are no third-party runtime dependencies.

## Features

- Privacy-safe hardware fingerprint hashed locally from OS and machine identifiers; raw identifiers never leave the device.
- Local ML-DSA-65 and ML-KEM-768 keypairs stored in an authenticated, encrypted vault (PBKDF2-HMAC-SHA256 + HMAC-SHA256 encrypt-then-MAC).
- Fail-closed vault and crypto handling: no passphrase, no `crypto_core`, tampered files, symlinks, overly open permissions, and group/world-writable vault directories are rejected. New vault directories are created `0700`, but pre-existing directories keep their permissions.
- HTTPS-only protocol client (plaintext HTTP is accepted only on loopback for local testing), with redirects blocked, response size limits, strict duplicate-key-free JSON parsing, and strict URL/response validation.
- Owner-only signed `POST /device/approve` and `POST /device/mint-key` requests, plus `POST /device/register`.
- CLI for registration and owner operations, with JSON output.

## Installation

From a checkout:

```bash
python -m pip install .
maze-client --help
```

Or run directly without installing:

```bash
python maze_client.py --help
```

### Crypto backend

Production key generation and signing require a compatible `crypto_core.py` module on `PYTHONPATH` (for example, from the Maze firewall server repository). The adapter resolves these helpers:

- ML-DSA-65 keygen: `generate_ml_dsa_65_keypair`, `ml_dsa_65_keypair`, `ml_dsa_65_generate_keypair`, `generate_ml_dsa_keypair`, or `generate_dilithium_keypair`
- ML-DSA-65 signing: `sign_ml_dsa_65`, `ml_dsa_65_sign`, `ml_dsa_65_sign_message`, `sign_ml_dsa`, `dilithium_sign`, or `sign_message`
- ML-KEM-768 keygen: `generate_ml_kem_768_keypair`, `ml_kem_768_keypair`, `ml_kem_768_generate_keypair`, `generate_ml_kem_keypair`, or `generate_kyber_keypair`

If the module or a helper is missing, key operations fail with a clear error. There is no insecure fallback. Tests use an explicitly injected test-only backend.

## Quick start

Set a strong vault passphrase in the environment. It is never written to disk or included in requests.

```bash
export MAZE_CLIENT_PASSPHRASE="use-a-long-unique-passphrase"
```

On PowerShell:

```powershell
$env:MAZE_CLIENT_PASSPHRASE = "use-a-long-unique-passphrase"
```

Create a local device identity (use `--role owner` for the owner console):

```bash
maze-client init --role owner --scopes device:connect keys:mint
maze-client show
maze-client register --url https://maze.example.com
```

Approve a pending device and mint an access key (owner identity only):

```bash
maze-client approve --url https://maze.example.com \
  --challenge "<server challenge nonce>" \
  --target-fingerprint "<64-char hex fingerprint>" \
  --role delegated \
  --scopes telemetry:read config:read \
  --ttl 3600

maze-client mint-key --url https://maze.example.com \
  --scopes tools:invoke \
  --ttl 900
```

Pass `--vault /path/to/vault.json` before the subcommand to override the vault location. The `mint-key` command prints the returned access key to standard output; avoid capturing it in logs.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `MAZE_CLIENT_PASSPHRASE` | Required passphrase that unlocks the encrypted vault. |
| `MAZE_CLIENT_VAULT` | Optional vault path; defaults to `~/.maze_client/vault.json`. |

## Wire contract

All requests are `POST` with `Content-Type: application/json`. Signed bodies use canonical compact JSON (`sort_keys=True`, no spaces, UTF-8). Signatures are base64-encoded ML-DSA-65 signatures over the canonical signed object shown below.

### `POST /device/register`

```json
{
  "device_id": "dev_<24 hex>",
  "hardware_fingerprint": "<64 hex>",
  "public_key": "<base64 ML-DSA-65 public key>"
}
```

The server must respond with `{"status": "pending", ...}`. Registration refuses to run if the device's hardware fingerprint no longer matches the vault.

### `POST /device/approve` (owner only)

Signed object:

```json
{
  "type": "maze-device-approval-v1",
  "owner_device_id": "dev_...",
  "challenge": "<server nonce>",
  "target_fingerprint": "<64 hex>",
  "role": "delegated",
  "scopes": ["config:read", "telemetry:read"],
  "ttl_seconds": 3600
}
```

Request body: the signed object without `type`, plus `"signature"`. Expected response status is `approved` or `ok`.

### `POST /device/mint-key` (owner only)

Signed object:

```json
{
  "type": "maze-key-mint-v1",
  "owner_device_id": "dev_...",
  "nonce": "<fresh 256-bit URL-safe nonce>",
  "scopes": ["tools:invoke"],
  "ttl_seconds": 900,
  "target_fingerprint": "<optional 64 hex>"
}
```

Request body: the signed object without `type`, plus `"signature"`. A fresh nonce is generated for every request. The response must contain a valid `access_key` string.

TTL values must be between 60 and 2,592,000 seconds. Scopes are deduplicated, sorted, and limited to 32 entries matching `[A-Za-z0-9_.:/-]{1,64}`.

## Security notes

- The vault uses PBKDF2-HMAC-SHA256 (600,000 iterations by default) and authenticated encryption built from HMAC-SHA256 in counter mode. Vault files are written atomically with mode `0600` on POSIX systems; mode `0700` on the vault directory.
- Vault files with group/other permissions on POSIX systems are rejected. The vault path and its parent directory must not be symlinks.
- Passphrases and private keys are never sent over the network. The client rejects plaintext HTTP except for loopback hosts and refuses HTTP redirects.
- The server must verify signatures against the registered owner public key and enforce nonce replay protection, approval scopes, and TTL limits. The client does not verify server response signatures because none are defined in this contract.
- `owner` and `delegated` roles in the local vault gate CLI operations locally; the server remains the authority for granting access.

## Development and tests

The test suite uses only the standard library and an embedded local HTTP test server:

```bash
python -m unittest discover -s tests -v
```

To type-check or lint locally, use your preferred tools; CI runs the test suite and bytecode compilation on supported Python versions.

## License

MIT. See [LICENSE](LICENSE).
