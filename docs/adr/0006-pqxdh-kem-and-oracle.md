# 0006. PQXDH uses round 3 Kyber-1024 through libcrux, checked against SPQR-less libsignal

- Status: proposed
- Date: 2026-12-16

## Context

PQXDH and Signal message v4 belong in this crate. Current libsignal
(v0.109.3) generates and accepts **Kyber1024**, the NIST round 3 KEM (key type byte `0x08`);
FIPS 203 ML-KEM-1024 (`0x0A`) exists only behind a non-default libsignal feature. The two share key
and ciphertext encodings but derive different shared secrets. RustCrypto `ml-kem` implements FIPS
203 only and does not expose the inner K-PKE to rebuild round 3 on top of it. Since v0.92 libsignal
also requires SPQR on every session it creates, and v0.91 (the last tag that falls back to plain
PQXDH) cannot share a dependency graph with the v0.109.3 oracle of ADR 0003 (both pin `hax-lib`
0.3.x patch versions exactly).

## Decision

- `kem` supports `Kyber1024` (`0x08`, what Signal clients use) and `MlKem1024` (`0x0A`), through
  `libcrux-ml-kem` (Apache-2.0, on crates.io, formally verified, the implementation libsignal itself
  uses) with features `kyber` and `mlkem1024`. Keys and ciphertexts are serialized with the type
  byte, public keys are checked for reduced coefficients before encapsulation, as libsignal does.
- PQXDH follows the Signal specification and libsignal: `0xFF * 32 || DH1..DH4 || KEM secret`,
  HKDF-SHA256 with info `WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024`, root then chain key
  (libsignal expands 32 more bytes for SPQR; HKDF output is a prefix stream, so ours match). The
  responder refuses non-canonical or mixed-order base keys, like libsignal (and, since ADR 0018,
  for v3 messages too).
- Kyber pre key records are stored as libsignal stores them (a `SignedPreKeyRecordStructure` with
  type-prefixed KEM keys) and signed by the identity key over the type-prefixed public key.
- Interop is proven against the ADR 0003 oracle (v0.109.3, feature `mlkem1024` enabled for the
  ML-KEM test) instead of adding a third libsignal. Because it insists on SPQR, the test harness
  makes it a peer that negotiated SPQR down to none: it drops `pq_ratchet_state` from the session
  records libsignal creates (libsignal reads an empty state as no post-quantum ratchet) and, as
  responder, builds the session with libsignal's public PQXDH initializer before decrypting with
  `message_decrypt_signal`. Wire parsing, PQXDH, the ratchet and the MAC are libsignal's code.

## Consequences

- PQXDH interop with Signal's own key agreement and message format is verified in both directions,
  but **production Signal clients will refuse our sessions until SPQR is implemented**: they create
  sessions with SPQR as a minimum. SPQR is a separate follow-up and no caller can talk to current
  clients without it.
- Signal v4 messages may carry `pq_ratchet` (field 5) and `addresses` (field 6). Both are ignored
  but covered by the MAC; neither is sent. Binding and checking addresses needs the local address
  in the encrypt and decrypt calls and is left for the SPQR work.
- libcrux is a new runtime dependency (with `hax-lib` and friends), which v3-only callers also
  compile even though they never use PQXDH.
- Rejected: RustCrypto `ml-kem` (FIPS 203 only, incompatible with Signal today); `pqc_kyber` and
  similar unmaintained crates; a libsignal v0.91 oracle (dependency conflict with ADR 0003).
