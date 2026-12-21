# 0014. Message backup keys behind a `message-backup` feature

- Status: proposed
- Date: 2026-12-21

## Context

A linked device can import the phone's message history at link time ("link and sync"). The
phone sends an ephemeral 32-byte backup key in the provisioning message and uploads an archive
encrypted under keys derived from it. The backup crypto
belongs here, where it can be checked against libsignal. v3-only callers have no use for it.

## Decision

- A `message-backup` cargo feature, off by default, with no extra runtime dependency (HKDF and
  SHA-256 are already used). Its code lives in `src/message_backup/`.
- This first step is the key derivation (`key.rs`):
  - `BackupKey`, 32 bytes, zeroized on drop, with a redacted `Debug`;
  - `BackupId`, 16 bytes: HKDF-SHA256 without salt over the backup key, info
    `"20241024_SIGNAL_BACKUP_ID:"` followed by the 16 raw bytes of the ACI;
  - `MessageBackupKey`: HKDF-SHA256 without salt over the backup key, info
    `"20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:"` followed by the backup id, 64 bytes split
    into the HMAC key (first 32) and the AES key (last 32). Both are zeroized on drop and only
    readable inside the crate, by the archive cipher that comes next.
- Only the unsalted derivation exists. The `"20250708_…"` one, salted with a forward-secrecy
  token, serves remote backups; link and sync never carries a token.
- Known-answer tests use made-up inputs, with outputs computed by an independent RFC 5869 HKDF
  (Python's `hmac` and `hashlib`).
- Oracle: `libsignal-account-keys` and `libsignal-message-backup` at tag `v0.109.3` (ADR 0003's
  tag) as dev-dependencies; the latter with `test-util` for the archive tests that follow.
  `src/interop/message_backup.rs` compares random keys and ACIs with
  `BackupKey::derive_backup_id` and `MessageBackupKey::derive` (no token), and is excluded from
  the package (ADR 0013).
- libsignal is AGPL: its `canonical-backup.binproto`, its other test archives and its test cases
  (vectors included) are never copied into this repository. Our vectors and archives are built
  from the specification and checked against libsignal's code at test time only.

## Consequences

- Builds without the feature see no change.
- Adding the two dev-dependencies changed `Cargo.lock`:
  - `serde_json` 1.0.116 -> 1.0.157, which drops `ryu` 1.0.17. `serde_json` is in the normal
    tree, but only at compile time, inside a proc-macro: `libcrux-ml-kem` -> `libcrux-intrinsics`
    -> `core-models` -> `hax-lib` -> `hax-lib-macros` (proc-macro) -> `hax-lib-macros-types` -> `serde_json`. It is
    a patch bump, and dependent crates resolve it in their own lockfiles anyway.
  - `unicode-segmentation` 1.11.0 -> 1.14.0, dev tree only.
  - In the dev tree, `data-encoding-macro-internal` now resolves `syn` 3.0.10 instead of 1.0.109.
- Remote backups (the salted derivation, media keys, the backup id key pair) would extend this
  module if ever needed.
