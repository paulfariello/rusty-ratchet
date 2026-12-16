//! A missing sender key must be recognisable by type, with the distribution it is missing for.

use super::*;

fn decrypt_typed(bob: &mut Native, sender: &Address, skm: &[u8]) -> Result<Vec<u8>> {
    let message = native::SenderKeyMessage::try_from(skm)?;
    native::group_decrypt(&message, &native_addr(sender), &mut bob.store)
}

#[test]
fn a_message_for_an_unknown_distribution_is_a_missing_sender_key() {
    let mut alice = Native::new("alice@example.org", 1);
    let mut bob = Native::new("bob@example.org", 2);
    alice.distribute(GROUP);
    let skm = alice.encrypt(GROUP, b"never distributed to bob");

    let err = decrypt_typed(&mut bob, &alice.address(), &skm).unwrap_err();

    assert_eq!(err.missing_sender_key(), Some(GROUP.into()), "{err}");
    assert!(!err.is_missing_session());
}

#[test]
fn a_message_on_an_unknown_chain_is_a_missing_sender_key() {
    let mut alice = Native::new("alice@example.org", 1);
    let mut bob = Native::new("bob@example.org", 2);
    let old = alice.distribute(GROUP);
    bob.accept(&alice.address(), &old).unwrap();
    alice.store.records.clear();
    alice.distribute(GROUP);
    let skm = alice.encrypt(GROUP, b"on a new chain");

    let err = decrypt_typed(&mut bob, &alice.address(), &skm).unwrap_err();

    assert!(
        matches!(err, native::Error::NoSenderKeyState { distribution_id, .. } if distribution_id == GROUP.into()),
        "{err}"
    );
}

#[test]
fn a_forged_signature_is_not_a_missing_sender_key() {
    let mut alice = Native::new("alice@example.org", 1);
    let mut bob = Native::new("bob@example.org", 2);
    let skdm = alice.distribute(GROUP);
    bob.accept(&alice.address(), &skdm).unwrap();
    let mut skm = alice.encrypt(GROUP, b"tampered");
    *skm.last_mut().unwrap() ^= 1;

    let err = decrypt_typed(&mut bob, &alice.address(), &skm).unwrap_err();

    assert_eq!(err.missing_sender_key(), None, "{err}");
}
