# 0026. Three libsignal behaviours are kept and documented, not changed

- Status: proposed
- Date: 2026-12-29

## Context

A review listed three behaviours this crate shares with libsignal that a caller could mistake for
guarantees. The oracle tests cannot flag them, as libsignal behaves the same way.

- The registration id of a PreKeyMessage is an outer field, not covered by the MAC. It is stored
  as the session's remote registration id, so a server can choose it.
- A v3 PreKeyMessage that used no one time pre key is recognised as a replay only by its base key
  matching a session in the record. Once that session is deleted, or pushed out of the 3 archived
  ones (ADR 0011 addendum), the replay starts a new session and its content is decrypted again.
- A message whose ratchet key a session knows and whose counter that chain has passed with no
  stored key is `DuplicateMessage`, decided before any MAC, and ends the search of the archived
  sessions.

## Decision

- Keep all three, and list them in the README's "Security" section.
- Registration id: authenticating it needs a wire change no client makes. Its only consumer is
  the server, which checks it against its own records on sealed sender v2 sends, so a server
  lying about it can only make those sends fail, which it can do anyway.
- v3 replay: refusing it needs the responder to remember every base key it accepted, beyond the
  session record and with no bound, which libsignal does not do either. v4 already refuses it:
  a one time Kyber pre key is deleted, and the store must refuse a repeated last resort triple
  (`mark_kyber_pre_key_used`, ADR 0007).
- Duplicate: its message key was deleted when it was first used, so its MAC cannot be checked at
  all. Going on to the archived sessions would only add unauthenticated work; a genuine late
  message carries a ratchet key of its own session's chains and never stops there.

## Consequences

- No code, wire or API change.
- A caller must not take a registration id as authentic, must deduplicate v3 content itself if
  replays matter to it, and must not treat `DuplicateMessage` as evidence that the peer sent
  anything.
