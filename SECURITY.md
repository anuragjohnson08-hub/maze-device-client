# Security Policy

## Supported versions

Security fixes are applied to the latest release on the default branch.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use the repository's **Security** tab and select **Report a vulnerability** to submit a private GitHub Security Advisory. Include:

- affected version or commit,
- reproduction steps or a proof of concept,
- impact and any known mitigations.

Do not include real vault passphrases, private keys, access keys, or production device identifiers in reports. Maintainers will acknowledge the report and coordinate a fix and disclosure through the private advisory.

## Security model

- Hardware fingerprints are local SHA-256 hashes; raw machine identifiers are not transmitted.
- Private keys are stored only inside the passphrase-encrypted, authenticated local vault.
- Vault passphrases are read from `MAZE_CLIENT_PASSPHRASE` and are never written to disk, logged, or included in network requests.
- Missing crypto backends, missing passphrases, tampered vault files, symlinked vault paths, and overly open POSIX permissions fail closed.
- Requests require HTTPS except for loopback addresses used in local testing, and HTTP redirects are rejected.
- Server-side signature verification, nonce replay protection, scope enforcement, and TTL enforcement are required for the protocol to be secure end to end.
