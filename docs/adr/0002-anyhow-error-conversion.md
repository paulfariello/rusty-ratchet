# 0002. Keep the anyhow conversion on Error for now

- Status: proposed
- Date: 2026-12-16

## Context

`Error` has `impl From<anyhow::Error> for Error`, so a store built on anyhow can turn its errors
into store failures with `?` and recover crate errors it wrapped in anyhow. A caller cannot write
that impl itself (orphan rule), and `Error` is not exported.

## Decision

Keep the impl and depend on `anyhow` for now.

## Consequences

- `anyhow` is part of the public API, which is unusual for a published library.
- Before publishing, replace it: export `Error`, give `Store` a boxed `std::error::Error` source,
  and let callers convert. This touches every store implementation.
