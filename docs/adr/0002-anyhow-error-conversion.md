# 0002. Store failures carry a boxed `std::error::Error`, not anyhow

- Status: proposed
- Date: 2026-12-16

## Context

`Error` had `impl From<anyhow::Error> for Error`, so a store built on anyhow could turn its errors
into store failures with `?` and recover crate errors it wrapped in anyhow; a caller cannot write
that impl itself (orphan rule), so the crate depended on `anyhow`. That put `anyhow` in the public
API of a crate meant for crates.io: every user had to depend on it, at a
compatible version, just to report a store failure.

## Decision

- `Error` and `Result` are exported, with `BoxError` (`Box<dyn std::error::Error + Send + Sync>`).
- `Error::Store` holds a `BoxError` instead of a `String`; `Error::source` returns it, so the
  storage layer's error chain survives. Store implementations build it with `Error::store(err)`,
  which takes anything convertible into a `BoxError` (any `std::error::Error + Send + Sync`, a
  `String` or a `&str`), and `From<BoxError>` lets `?` convert a boxed error.
- `Error::store` hands back a crate `Error` found in the box as itself, so `CryptoStore`'s
  defaults still recognise an undecodable record (`InvalidState`) raised under a store.
- The store traits keep returning `signal_crypto::Result`: a generic or associated error type
  would spread through every public function for no gain, since the crate only logs and forwards
  store failures.
- `anyhow` is no longer a dependency. Callers using anyhow downcast to `signal_crypto::Error`
  first (anyhow's conversion into a box hides the original type), then pass the rest to
  `Error::store`.

## Consequences

- Breaking change for every `CryptoStore` and `SenderKeyStore` implementation.
- `Display` of a store failure shows only the outermost error (`store failure: <error>`); the
  rest of the chain is reachable through `source()`, no longer flattened into the message.
- Callers can match on `signal_crypto::Error` instead of classifying messages by prefix.
