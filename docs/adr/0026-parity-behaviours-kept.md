# 0026. Three libsignal behaviours are kept and documented, not changed

- Status: proposed
- Date: 2026-12-29

## Context

A review listed three behaviours this crate shares with libsignal that a caller could mistake for
guarantees. The oracle tests cannot flag them, as libsignal behaves the same way.

- The registration id of a PreKeyMessage (`PreKeyMessage::registration_id()`) is an outer field,
  not covered by the MAC. It is stored as the session's remote registration id, so a server can
  choose it.
- A v3 PreKeyMessage that used no one time pre key is recognised as a replay only by its base key
  matching a session in the record. Once that session is deleted, or pushed out of the 3 archived
  ones (ADR 0011 addendum), the replay starts a new session and its content is decrypted again.
  That session becomes current and archives the real one: a server holding 4 or more old v3
  pre key messages without a one time pre key can push the real session out of the record, and
  our replies then go on a session the peer may have deleted. Availability only: a retry request
  or a session reset recovers. The server hands out bundles, so it can itself omit the one time
  pre key and replay the resulting message later; it needs only the signed pre key that message
  names to still be in our store (`get_signed_pre_key`).
- A message whose ratchet key a session knows and whose counter that chain has passed with no
  stored key is `DuplicateMessage`, decided before any MAC, and ends the search of the archived
  sessions.

## Decision

- Keep all three, and list them in the README's "Security" section.
- Registration id: authenticating it needs a wire change no client makes. In Signal, its only
  consumer is the server, which checks it against its own records on sealed sender v2 sends, so
  a server lying about it can only make those sends fail, which it can do anyway.
- v3 replay: refusing it needs the responder to remember every base key it accepted, beyond the
  session record and with no bound, which libsignal does not do either. v4 refuses it as long
  as the store's `mark_kyber_pre_key_used` deletes a one time Kyber pre key and refuses a
  repeated last resort triple, as its contract requires (ADR 0007).
- Duplicate: its message key was deleted when it was first used, so its MAC cannot be checked at
  all. Going on to the archived sessions would only add unauthenticated work; a genuine late
  message carries a ratchet key of its own session's chains and never stops there.

## Consequences

- No code, wire or API change.
- A caller must not take a registration id as authentic, must deduplicate v3 content itself if
  replays matter to it, should keep its one time pre keys stocked (which helps against
  an honest server only) and delete retired signed pre keys (which bounds the window of a
  server's replay), and must not treat `DuplicateMessage` as evidence that the peer sent anything.
