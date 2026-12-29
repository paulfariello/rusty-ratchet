# 0025. Fuzz targets for every public parser, run on stable as tests

- Status: proposed
- Date: 2026-12-29

## Context

The oracle suites prove agreement with libsignal on valid inputs and on mutations of them that
someone thought of, but not that arbitrary bytes never panic. A review's one-off probe fed a few
thousand random inputs to the public parsers and found no panic. The zkgroup `deserialize`
functions had no fuzzing at all. The review asked for a fuzz target per public parser, run on
every test run for a fixed budget.

cargo-fuzz needs a nightly toolchain for coverage instrumentation. The crate builds and tests on
stable, and its tests are not run by a CI job.

## Decision

- `tests/parsers/harness.rs` holds one target per public parser, each a `fn(&[u8])` that must
  never panic. That covers messages and pre key messages (`CiphertextMessage::parse`), retry
  requests and plaintext content, session and pre key records, keys and identity key pairs,
  KEM key pairs, service ids, scannable fingerprints. Behind their features it covers sealed
  sender certificates, contents (also sealed to Bob and received in full), v1 and v2 envelopes
  and v2 sent messages and service ids, sender key messages, distributions and records, backup
  keys and archives, every zkgroup `deserialize`, group blobs and `ProfileKeyVersion::from_hex`.
- A target also checks a round trip where it is cheap: what parses serializes to bytes that
  parse to the same serialization. zkgroup's encoding is canonical, so a value that parses must
  serialize back to the very input. When the parsed value feeds a protocol step, the target then
  runs that step against a fixed, deterministically generated world: decryption for messages and
  records, sending at a fixed time from records (seeds include unacknowledged records older and
  younger than the 30-day expiry, with and without a one-time pre key and naming other signed
  and Kyber pre keys, and a test checks both expiry outcomes), certificate validation,
  presentation and token verification, credential receipt.
  Hostile values do their damage there, not in the parser.
- The test binary `tests/parsers` runs each target on stable as an ordinary test. It runs the
  target's seeds (valid inputs built through the public API), then mutations of them (bit flips,
  interesting bytes, truncations, deletions, insertions, duplications, splices) and random
  inputs. For inputs that parse as protobuf (whole, after a version byte, or between a version
  byte and a MAC), a structure-aware mutation changes a field's value, number or presence at any
  depth and re-encodes every enclosing length. It uses the crate's own `rand`, so it adds no
  dependency. Each target has its own default number of inputs, set from its measured time per
  input: 200 to 5,000 for most targets (1,000 for `pre_key_message`), and 10,000 for
  `session_record` and `ratchet_message`, whose protocol steps matter most. `RR_FUZZ_SCALE`
  multiplies them; `RR_FUZZ_SECONDS` runs each target for that long instead. `RR_FUZZ_SEED`
  varies the inputs, which are fixed by default so that a run is reproducible. A panic reports the
  target, the seed and the input in hex.
- The review's probe stays as the test `random_inputs_do_not_panic`: 3,000 random inputs of 0
  to 300 bytes, half of them with a protocol marker as first byte, through every target.
- `fuzz/` is a cargo-fuzz project, its own workspace with its own lockfile. It has one target per
  harness function and includes the harness file, so both drivers run the same code. A test
  checks that every harness target has a test, seeds and a fuzz target that requires its
  feature. `RR_FUZZ_CORPUS=<dir>`
  writes the seeds as a starting corpus.
- `tests/` and `fuzz/` are left out of the published package.

## Consequences

- Every `cargo test --all-features` fuzzes every parser for a few seconds. A longer campaign
  needs only an environment variable (`--release` makes it much faster), and a guided one
  needs `cargo +nightly fuzz run <target>`.
- A new public parser needs a harness function, a line in each target list, seeds and a
  `fuzz_targets/` file; the consistency test fails until all exist.
- Without coverage feedback the stable driver finds shallow bugs and bugs near the seeds. It
  does not replace a guided libFuzzer campaign. Length-changing mutations inside nested fields
  are out of its reach except for protobuf: zkgroup's length prefixes, sealed sender v2's
  recipient lists and protobuf `bytes` fields that hold another format (keys, ciphertexts,
  serialized SPQR messages) change length only by chance.
- The backup archive target cannot forge a valid MAC, so past `authenticate` it reaches only
  archives sealed from fuzzed plaintexts. Padding checks after a valid MAC stay covered by the
  unit tests of `message_backup::cipher`.
