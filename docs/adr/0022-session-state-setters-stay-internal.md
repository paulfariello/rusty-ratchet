# 0022. Session state setters stay inside the crate

- Status: proposed
- Date: 2026-12-29

## Context

`SessionState` is not exported, but `SessionRecord::session_state_mut` returns
`Option<&mut SessionState>`, `session_state` returns `Option<&SessionState>` and
`previous_session_states` yields owned clones of it. Its setters were `pub`, so a caller could
reach them (`record.session_state_mut().unwrap().set_root_key(..)`) and break invariants the
ratchet relies on: set the root key or a chain key from another session, rewind a sender chain,
store skipped keys for an arbitrary range, drop the unacknowledged pre key message, replace the
SPQR state. Nothing outside the crate needs them: `process_prekey_bundle` and the message
functions build and advance sessions.

`SessionRecord::promote_old_session` panicked on an index out of range. Silently ignoring such an
index would be worse: the caller loses `updated`, the archived copy keeps the message key that
was just consumed, and once the record is saved the same message decrypts again.

## Decision

- The setters of `SessionState` become `pub(crate)`. The getters stay `pub`. `compile_fail`
  doctests in `src/state.rs` keep the setters out of reach from outside the crate.
- `promote_old_session` returns `Result<()>` and refuses an index out of range with
  `Error::InvalidArgument`, leaving the record unchanged.
- `session_state_mut` stays `pub`: with the setters internal it only lets a caller swap whole
  states, as `promote_state` already does.
- Both changes break the public API under Cargo's semver rules. A method callable on a value a
  public function returns is public API even when its type cannot be named, and changing a
  return type breaks callers too. Since Cargo treats 0.1.0 to 0.1.y as compatible, `cargo update`
  could break a dependent. The owner picks at release time between:
  - taking it in 0.1.x by exception: it is hardening, the setters live on a type that cannot be
    named and that rustdoc never showed, and no caller of either is known;
  - shipping it in 0.2.0.
- Rejected: deprecating the setters in 0.1.x and removing them later. Deprecated setters still
  let a caller corrupt the state, which is what this change prevents, and the removal is the same
  break, only later. A deprecated `promote_old_session` would have to keep a behaviour for bad
  indexes in the meantime, and both panicking and ignoring them are what this change removes.

## Message backup archives (same review)

- `seal` keeps taking the IV and documents that it must be fresh and random per archive, rather
  than drawing it from an RNG parameter: tests and fixtures need reproducible archives, and a new
  function plus a deprecation is not worth it for a requirement one sentence states.
- Dropping a `Decryptor` before the end of the stream gets a warning in its documentation, not a
  log line: drops after an error or a deliberate abort are normal and would log spuriously.

## Consequences

- A caller that called a `SessionState` setter no longer compiles; one that ignored the result of
  `promote_old_session` gets an unused `Result` warning, and one that used its `()` value breaks.
- The crate's own caller takes the index from `previous_session_states().enumerate()` and
  propagates the error, which cannot happen there.
