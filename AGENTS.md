# AGENTS.md

rusty-ratchet (formerly signal-crypto, ADR 0016): standalone Signal protocol crate in pure Rust,
checked against libsignal used only as a test oracle. One API serves v3-only callers (OMEMO 0.3,
the plain `message_encrypt`/`message_decrypt`) and callers that talk to current Signal clients
(PQXDH, Signal v4 and SPQR, sealed sender, sender keys, zkgroup, message backups), chosen per call
by a `ProtocolPolicy` (ADR 0007).

Read `README.md` and `docs/adr/` (especially 0001, 0002 and 0013) before working. Decisions go in
`docs/adr/`. `docs/omemo-crypto.md` explains the existing implementation and how it was verified;
`docs/zkgroup.md` describes the zkgroup layers.

## Layout
- `src/lib.rs` — public API (re-exports only).
- `src/{curve,identity,address,message,proto,ratchet,session,state,store,cipher,error,fingerprint}.rs` — protocol code.
- `src/kem.rs` (Kyber-1024 / ML-KEM-1024) and `src/policy.rs` (`ProtocolPolicy`) — PQXDH (ADR 0006, 0007).
- `src/spqr/` — SPQR, the post-quantum ratchet of v4 sessions (ADR 0011); `src/spqr/tests.rs`
  checks it byte for byte against Signal's `spqr` crate.
- `src/sealed_sender/` — feature `sealed-sender`: certificates, v1 and v2 envelopes (ADR 0004).
- `src/sender_keys/` — group messaging, feature `sender-keys` (ADR 0005).
- `src/message_backup/` — feature `message-backup`: backup keys and the streaming archive cipher
  for link and sync (ADR 0014, 0015).
- `src/decryption_error.rs` — retry requests: `DecryptionErrorMessage`, `PlaintextContent` (ADR 0012).
- `src/service_id.rs` — `Aci`/`Pni`/`ServiceId` with libsignal's binary encodings.
- `src/zkgroup/` — `zkgroup` feature; layers and how to add credential kinds in `docs/zkgroup.md` (ADR 0008).
  Auth and expiring profile key credentials and `ServerSecretParams`: ADR 0010.
  `src/zkgroup/oracle.rs` compares against libsignal v0.109.3 (`zkgroup`, `zkcredential`, `poksho`).
- `src/interop/` — `#[cfg(test)]` oracle tests against libsignal v0.20 (cross conversations,
  golden fixtures in `src/fixtures/`, wire layout, hostile inputs, limits) and against a recent
  libsignal (`libsignal_protocol_recent`, ADR 0003) for newer primitives such as safety numbers,
  sealed sender, PQXDH, SPQR and retry requests (`pq.rs`, `pq_hostile.rs`, `kem.rs`, `retry.rs`;
  ADR 0006, 0011, 0012), and backup keys and archives against `libsignal-account-keys`
  and `libsignal-message-backup` (`message_backup.rs`, `message_backup_fixtures.rs`; ADR 0014, 0015).
  Feature-gated code is tested with `cargo test --all-features`.
- `tests/parsers/` — a no-panic fuzz target per public parser, run by `cargo test` for a small
  budget (`RR_FUZZ_SCALE`, `RR_FUZZ_SECONDS`); `fuzz/` runs the same targets under cargo-fuzz
  (ADR 0025). Any new public function that turns bytes or text into a value (`deserialize`,
  `TryFrom<&[u8]>`, `decode`, `parse*`, `from_*`) gets a target, in five places:
  1. a `targets!` entry in `harness.rs`, with its default inputs (from its measured time per
     input) and, if gated, its `#[cfg(feature = "...")]`;
  2. its seeds in `harness.rs` (`seeds`);
  3. a `fuzz_tests!` line in `main.rs`;
  4. a `[[bin]]` in `fuzz/Cargo.toml`, with `required-features` for a gated target;
  5. `fuzz/fuzz_targets/<name>.rs`.
  `fuzz/Cargo.lock` is its own lockfile: keep its versions in step with `Cargo.lock` (copy
  `Cargo.lock` over it, then `cargo fetch --manifest-path fuzz/Cargo.toml`) and audit both.
- `src/fixtures/message_backup/` — archive fixtures checked against libsignal: change their bytes
  only on purpose, by regenerating them (`RR_REGENERATE_FIXTURES=1`).

## Rules
- TDD: write the failing test first. Every new primitive must pass a libsignal oracle test before merge.
- libsignal is a **dev-dependency oracle only**, never a runtime dependency. Never copy libsignal
  (AGPL) or other GPL Signal code; write from the public specifications.
- The crate is published on crates.io without its oracle tests (ADR 0013): a new test-only file
  using an oracle goes in `Cargo.toml`'s `exclude`; check with `cargo package --list`.
- v3-only callers build the default feature set, construct `PreKeyBundle` with a struct literal
  and implement `CryptoStore`: a new required field or trait method breaks them (ADR 0007).
- Store implementations report failures with `Error::store` (ADR 0002); never add anyhow back.
- Comments: default to none; only *why*, never *what*. No banners, no TODO without an owner.
- Gates, lighter per commit, full once per branch:
  - While iterating: focused tests only (`cargo test --all-features <filter>`).
  - Every commit must still build: `git rebase --exec 'cargo fmt --check && cargo clippy --all-targets --all-features -q -- -D warnings' main`
    (cheap, incremental). Run the tests on an intermediate commit only if later commits rely on behaviour it changes.
  - Once before reporting, on the tip: `pre-commit run --from-ref "$(git merge-base main HEAD)" --to-ref HEAD`
    (rustfmt, check and clippy -D warnings, `cargo test` with default features and with `--all-features`).
    Don't run `pre-commit run --all-files` per commit.
- Conventional Commits; allowed types: feat, fix, build, chore, config, doc, test, refactor. First
  line says what, body says why (concise).
- Commit with `git commit --no-gpg-sign`, ending with the trailer
  `Co-authored-by: Claude Code claude-opus-5-5 <noreply@anthropic.com>` (use your exact model id).
- Atomic commits that build and pass tests, `Cargo.lock` included.
- Never push. Never rewrite `main`. Work in a git worktree on a `feat/<feature>` branch.
- Non-trivial decision not covered by the ADRs: write `docs/adr/NNNN-slug.md` with status
  `proposed` and report it.
