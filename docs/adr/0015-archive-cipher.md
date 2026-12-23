# 0015. The backup archive cipher streams over `std::io` with its own error type

- Status: proposed
- Date: 2026-12-21

## Context

ADR 0014 put the backup keys behind the `message-backup` feature; the archive
cipher belongs here too. An archive is `IV (16) || AES-256-CBC-PKCS7(plaintext) ||
HMAC-SHA256(hmac_key, IV || ciphertext) (32)`. It can reach 2 GiB, so it cannot be held in memory.
An importer must tell a MAC or format failure (the same bytes would fail again) from an I/O
failure (worth retrying), and must authenticate the whole file before parsing any of it.

## Decision

- `src/message_backup/cipher.rs`, synchronous, with no I/O beyond `std::io`:
  - `authenticate(&MessageBackupKey, R: Read + Seek) -> Result<Authenticated<R>, ArchiveError>`
    seeks to the end for the length, reads the whole file once, compares the MAC with `subtle`,
    then rewinds. It always reads from offset 0, whatever the reader's position.
  - `Decryptor::new(Authenticated<R>)` is a `Read` of the plaintext. Only `authenticate` builds
    the token, which owns the reader, so decryption reads the handle that was authenticated. It
    reads 64 KiB of ciphertext at a time, computes the MAC again and compares it with the first
    pass's at the end of the stream. The last chunk, with the PKCS7 padding, is only released
    after that check. Earlier chunks are released before it: a file changed between the passes
    fails at the end of the stream, so a consumer must treat a late error as fatal for the whole
    import (a link and sync import has to).
  - `Decryptor::finish(self)` drains what is left and returns the end-of-stream result, as
    libsignal's `verify_hmac` does, so a consumer that stops reading early (an importer stops at
    the end of the gzip stream) still gets the second MAC check.
  - `seal(&MessageBackupKey, &[u8; 16], R: Read, W: Write)` is the inverse, also streaming.
- Checks, in order: the `SBACKUP\x01` magic (`UnsupportedFormat`, whatever the length), then the
  length (`InvalidLength` below IV plus one block plus MAC, or when the ciphertext is not whole
  blocks), then the MAC (`BadMac`). Neither check before the MAC parses anything. A file starting
  with anything else, `SBACKUP\x02` included, is a legacy archive and fails the MAC as libsignal's
  reader would.
- `ArchiveError` (`InvalidLength`, `UnsupportedFormat`, `BadMac`, `BadPadding`, `Io`) is its own
  type, not a variant of the crate's `Error`: it carries `io::Error`, and `Decryptor` must report
  through `io::Error`. It wraps the crypto failures in an `InvalidData` `io::Error`;
  `ArchiveError::from(io::Error)` gets the original back, so `GzDecoder` and an importer's frame
  reader can pass it through unchanged. A failed `Decryptor` keeps failing and never looks like
  the end of the stream.
- Secrets: the HMAC and AES keys are copied into `Zeroizing` arrays that `Authenticated` holds;
  the `Decryptor` keeps no key, only the keyed AES and HMAC states. The plaintext buffer is
  `Zeroizing` and wiped on failure. The `message-backup` feature turns on the `zeroize`
  features of `aes` (key schedule), `cbc` (chaining block), `hmac` and `sha2` (the HMAC's keyed
  inner and outer SHA-256 states, which only `sha2`'s feature wipes), so all of them are wiped on
  drop. A compile-time assertion in `cipher.rs` requires their `ZeroizeOnDrop` bounds, so every
  build with the feature fails without the `aes`, `cbc` or `sha2` flag; `hmac`'s only forwards to
  `digest`'s, which `sha2`'s also turns on. A test could not guard this: libsignal's
  dev-dependencies turn some of the flags on in test builds anyway. `Debug` prints neither keys
  nor data.
  - Known residual: moving an `Aes256` or `HmacSha256` value (into the CBC decryptor, out of the
    `Option` at the end) may leave stack copies that are not wiped, and `hmac`'s own block buffer
    is not wiped either. Wiping them would need heap-pinned states; it is not done.
- Out of scope here, left to the importer: gzip, the zero padding after the gzip stream, the
  size caps and the frames.
- Oracle tests (`src/interop/message_backup.rs`, already excluded from the package): libsignal's
  `BackupReader::new_encrypted_compressed(…, Purpose::DeviceTransfer).validate_all()` accepts
  archives we seal over frames built with libsignal's generated proto types; our decryptor opens
  archives built with libsignal's `export` helpers to the same gzip stream; `seal` writes the same
  bytes as those helpers. `flate2` and `protobuf` (the version libsignal's generated code uses)
  are added as dev-dependencies for that.

## Consequences

- `Cargo.lock`: `digest` gains `zeroize` (through `hmac/zeroize` and `sha2/zeroize`; `aes` already
  listed it); `flate2` and `protobuf` were already in the dev tree. Builds without the feature see
  no change.
- The 64 MiB streaming test takes about 20 s in a debug build.
- Remote backups (the forward-secrecy header) would extend `authenticate` where it now answers
  `UnsupportedFormat`.
