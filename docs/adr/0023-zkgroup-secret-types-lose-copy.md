# 0023. zkgroup secret types lose `Copy` and their derived `Debug`

- Status: proposed
- Date: 2026-12-29

## Context

ADR 0008 states that zkgroup secret material is zeroized on drop and not `Copy`. A review found
public types that broke that promise:

- `profile_key_encryption::ProfileKeyStruct` holds the raw profile key and was `Copy` with a
  derived `Debug` that printed it.
- `profile_key_commitment::CommitmentWithSecretNonce` was `Copy` and printed `j3`, which with the
  public commitment yields the profile key minus three bits.
- The credential MACs `zkcredential::credentials::Credential` and
  `legacy_credentials::LegacyCredential` (the latter `Copy`) were printed by `Debug`, also through
  `AuthCredentialWithPni` and the issuance responses, and never wiped. Whoever holds one can
  present as the account until it expires.
- `poksho::ScalarArgs` carried every witness without wiping it, and the HMAC state of the nonce
  derivation was wiped only when another feature (`message-backup`) enabled `hmac/zeroize`.

None of this is reachable remotely; it leaks through logs, core dumps and freed memory.

## Decision

- `ProfileKeyStruct`, `CommitmentWithSecretNonce`, `Credential`, `LegacyCredential` and
  `ScalarArgs` implement `Zeroize`, a `Drop` that calls it, and `ZeroizeOnDrop`.
  `CommitmentWithSecretNonce` wipes only `j3`: the commitment is public.
- Their `Debug` prints no secret: `ProfileKeyStruct { .. }`, `Credential { .. }`,
  `LegacyCredential { .. }`, the commitment alone for `CommitmentWithSecretNonce`, the witness
  names alone for `ScalarArgs` (which had no `Debug`). `AuthCredentialWithPni` prints its
  redemption time only, like `ExpiringProfileKeyCredential` prints its ACI and expiration.
- `ProfileKeyStruct`, `CommitmentWithSecretNonce` and `LegacyCredential` are no longer `Copy`;
  `CommitmentWithSecretNonce::new` borrows the `ProfileKeyStruct` instead of taking a copy.
  `ProfileKeyStruct` compares in constant time.
- `ShoSha256` and `ShoHmacSha256` wipe their chaining value on drop, and the `zkgroup` feature
  enables `hmac/zeroize` and `sha2/zeroize`: poksho's nonce SHO absorbs the witnesses, and its
  state yields the nonces, hence the witnesses once a proof is public. The wide nonce bytes are
  held in `Zeroizing`.
- `compile_fail` doctests in `src/zkgroup/mod.rs` keep these types from becoming `Copy` again;
  unit tests check each `Debug` output, that `zeroize` clears every secret field and that the
  type is `ZeroizeOnDrop`. Reading memory after a drop would need unsafe code, so the drop
  itself is guaranteed by construction (`Drop` calls `zeroize`), not observed. ADR 0008 lists
  what the wipe does not cover.
- Wire formats and every libsignal oracle result are unchanged.

## Semver

Removing `Copy` from a public type and changing the parameter of a public function break the
public API under Cargo's rules; since Cargo treats 0.1.0 to 0.1.y as compatible, `cargo update`
could break a dependent that copied one of these values or passed a `ProfileKeyStruct` by
value. The redacted `Debug` output, the new `Drop`, `Zeroize`, `ZeroizeOnDrop` and `Debug`
implementations and the extra dependency features are not breaking in practice (the fields
involved are `Copy`, so destructuring still compiles). The owner picks at release time between:

- taking it in 0.1.x by exception: hardening of low-level building blocks that the high-level
  API (`ProfileKey`, `ServerPublicParams`, the credential types) never hands out by value, with
  no known caller;
- shipping it in 0.2.0. ADR 0022 already makes the next release breaking under strict semver,
  so this adds no extra major bump.

If 0.2.0 is chosen, `ProfileKeyStruct` and `CommitmentWithSecretNonce` could also become
crate-private, as the review suggested. Not done here: `ProfileKeyStruct` is the `Plaintext` of
the public `ProfileKeyEncryptionDomain`, so hiding it means hiding or reshaping that domain too,
a larger break than this hardening needs.

## Consequences

- A caller that copied one of these values implicitly now calls `clone()`, and each clone is
  wiped on its own drop.
- Logs and panic messages no longer show profile keys, commitment nonces, credential MACs or
  witnesses; debugging a mismatch means comparing `serialize()` output instead.
