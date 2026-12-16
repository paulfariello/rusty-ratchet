//! Failures a receiver answers with a retry request must be told apart by type, not by text.

use super::hostile::forged;
use super::*;

fn decrypt_typed(bob: &mut Native, from: &Address, msg: &Msg) -> Result<Vec<u8>> {
    let message = native::CiphertextMessage::parse(msg.prekey, &msg.bytes)?;
    native::message_decrypt(&message, &native_addr(from), &mut bob.store, &mut rng())
        .map(|(plaintext, _)| plaintext)
}

#[test]
fn a_message_without_any_session_is_a_missing_session() {
    let (mut alice, bob) = established::<Native, Native>();
    let msg = alice.encrypt(&bob.address(), b"to a stranger");
    let mut stranger = Native::generate("bob@example.org", 222);

    let err = decrypt_typed(&mut stranger, &alice.address(), &msg).unwrap_err();

    assert!(matches!(err, native::Error::SessionNotFound(_)), "{err}");
    assert!(err.is_missing_session());
}

#[test]
fn a_message_no_session_state_can_authenticate_is_a_missing_session() {
    let (alice, mut bob) = established::<Native, Native>();
    let unknown_ratchet = native::KeyPair::generate(&mut rng()).public_key;

    let err = decrypt_typed(&mut bob, &alice.address(), &forged(unknown_ratchet, 0)).unwrap_err();

    assert!(matches!(err, native::Error::NoMatchingSession(_)), "{err}");
    assert!(err.is_missing_session());
}

#[test]
fn a_replayed_message_is_not_a_missing_session() {
    let (mut alice, mut bob) = established::<Native, Native>();
    let msg = alice.encrypt(&bob.address(), b"once");
    decrypt_typed(&mut bob, &alice.address(), &msg).unwrap();

    let err = decrypt_typed(&mut bob, &alice.address(), &msg).unwrap_err();

    assert!(
        matches!(err, native::Error::DuplicateMessage { .. }),
        "{err}"
    );
    assert!(!err.is_missing_session());
}

#[test]
fn a_malformed_message_is_not_a_missing_session() {
    let err = native::CiphertextMessage::parse(false, &[0x33, 0x0a]).unwrap_err();

    assert!(!err.is_missing_session());
}
