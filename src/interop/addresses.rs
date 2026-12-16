//! The Signal v4 `addresses` field against libsignal v0.109.3: both ends of a pre key message,
//! bound into its MAC, emitted and checked when the caller passes its own address (ADR 0011).

use libsignal_core::ServiceId as OracleServiceId;

use super::pq::{PqNative, PqOracle, PqParty, ALICE_ACI, BOB_ACI};
use super::*;

const CAROL_ACI: &str = "0c1d2e3f-4a5b-4c6d-8e7f-a0b1c2d3e4f5";
const ALICE_PNI: &str = "PNI:5b6c7d8e-9fa0-41b2-83c4-d5e6f7a8b9c0";

/// What libsignal binds for a message from `sender` to `recipient`, built from its own
/// service id encoding.
fn oracle_addresses(sender: &Address, recipient: &Address) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (name, device) in [sender, recipient] {
        let service_id = OracleServiceId::parse_from_service_id_string(name).unwrap();
        bytes.extend_from_slice(&service_id.service_id_fixed_width_binary());
        bytes.push(u8::try_from(*device).unwrap());
    }
    bytes
}

fn addresses_of(msg: &Msg) -> Option<Vec<u8>> {
    let message = native::CiphertextMessage::parse(msg.prekey, &msg.bytes).unwrap();
    let ratchet = match &message {
        native::CiphertextMessage::PreKeyMessage(message) => message.message(),
        native::CiphertextMessage::RatchetMessage(message) => message,
    };
    ratchet.addresses().map(<[u8]>::to_vec)
}

fn connected<A: PqParty, B: PqParty>(alice: (&str, u8), bob: (&str, u8)) -> (A, B) {
    let mut alice = A::generate(alice.0, alice.1);
    let bob = B::generate(bob.0, bob.1);
    alice
        .start_session(&bob.address(), &bob.bundle(Some(1), 1))
        .expect("session from bundle");
    (alice, bob)
}

fn named(name: &str, device: u32) -> Address {
    (name.to_string(), device)
}

#[test]
fn native_binds_the_addresses_libsignal_binds() {
    for alice_name in [ALICE_ACI, ALICE_PNI] {
        let (mut alice, mut bob) = connected::<PqNative, PqOracle>((alice_name, 1), (BOB_ACI, 2));
        let first = alice.encrypt(&bob.address(), b"hello");
        assert!(first.prekey);
        let expected = oracle_addresses(&alice.address(), &bob.address());
        assert_eq!(expected.len(), 36);
        assert_eq!(addresses_of(&first), Some(expected.clone()));
        assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");

        let second = alice.encrypt(&bob.address(), b"again");
        assert!(second.prekey);
        assert_eq!(addresses_of(&second), Some(expected));
        assert_eq!(bob.decrypt(&alice.address(), &second).unwrap(), b"again");

        let reply = bob.encrypt(&alice.address(), b"hi");
        assert!(!reply.prekey);
        assert_eq!(
            addresses_of(&reply),
            None,
            "only pre key messages bind them"
        );
        assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"hi");

        let next = alice.encrypt(&bob.address(), b"after ack");
        assert!(!next.prekey);
        assert_eq!(addresses_of(&next), None);
        assert_eq!(bob.decrypt(&alice.address(), &next).unwrap(), b"after ack");
    }
}

#[test]
fn libsignal_refuses_native_messages_bound_to_other_addresses() {
    let (mut alice, mut bob) = connected::<PqNative, PqOracle>((ALICE_ACI, 1), (BOB_ACI, 2));
    let wrong_device = named(ALICE_ACI, 3);
    let msg = alice.encrypt_as(Some(&wrong_device), &bob.address(), b"forged sender");
    assert!(bob.decrypt(&alice.address(), &msg).is_err());

    let (mut alice, mut bob) = connected::<PqNative, PqOracle>((ALICE_ACI, 1), (BOB_ACI, 2));
    let carol = named(CAROL_ACI, 2);
    let record = alice.session_record(&bob.address());
    let mut misdirected = PqNative::adopt(ALICE_ACI, 1, &alice.identity_pair(), &carol, &record);
    let msg = misdirected.encrypt(&carol, b"meant for carol");
    assert_eq!(
        addresses_of(&msg),
        Some(oracle_addresses(&alice.address(), &carol))
    );
    assert!(bob.decrypt(&alice.address(), &msg).is_err());
    assert_eq!(
        bob.decrypt(&alice.address(), &alice.encrypt(&bob.address(), b"genuine"))
            .unwrap(),
        b"genuine"
    );
}

#[test]
fn native_refuses_libsignal_messages_bound_to_other_addresses() {
    let (mut alice, mut bob) = connected::<PqOracle, PqNative>((ALICE_ACI, 1), (BOB_ACI, 2));
    let first = alice.encrypt(&bob.address(), b"hello");
    let second = alice.encrypt(&bob.address(), b"second");
    assert_eq!(
        addresses_of(&first),
        Some(oracle_addresses(&alice.address(), &bob.address()))
    );
    for wrong_local in [
        named(BOB_ACI, 5),
        named(CAROL_ACI, 2),
        named("PNI:a1b2c3d4-e5f6-4789-8abc-def012345678", 2),
        named("bob@example.org", 2),
    ] {
        assert!(
            bob.decrypt_as(Some(&wrong_local), &alice.address(), &first)
                .is_err(),
            "{wrong_local:?}"
        );
    }
    assert_eq!(bob.decrypt(&alice.address(), &first).unwrap(), b"hello");

    assert!(bob
        .decrypt_as(Some(&named(BOB_ACI, 6)), &alice.address(), &second)
        .is_err());
    assert_eq!(
        bob.decrypt_as(None, &alice.address(), &second)
            .unwrap()
            .plaintext,
        b"second",
        "a caller that does not know its address cannot check them"
    );
    assert_eq!(sent(&mut bob, &mut alice, b"hi"), b"hi");
}

#[test]
fn native_refuses_native_messages_from_a_forged_sender_device() {
    let (mut alice, mut bob) = connected::<PqNative, PqNative>((ALICE_ACI, 1), (BOB_ACI, 2));
    let msg = alice.encrypt_as(Some(&named(ALICE_ACI, 4)), &bob.address(), b"forged");
    assert!(bob.decrypt(&alice.address(), &msg).is_err());
    assert_eq!(
        bob.decrypt(&alice.address(), &alice.encrypt(&bob.address(), b"genuine"))
            .unwrap(),
        b"genuine"
    );
}

#[test]
fn messages_without_addresses_are_accepted_as_from_older_clients() {
    let (mut alice, mut bob) = connected::<PqNative, PqOracle>((ALICE_ACI, 1), (BOB_ACI, 2));
    let unbound = alice.encrypt_as(None, &bob.address(), b"legacy");
    assert_eq!(addresses_of(&unbound), None);
    assert_eq!(bob.decrypt(&alice.address(), &unbound).unwrap(), b"legacy");

    let (mut alice, mut bob) = connected::<PqNative, PqNative>((ALICE_ACI, 1), (BOB_ACI, 2));
    let unbound = alice.encrypt_as(None, &bob.address(), b"legacy");
    assert_eq!(bob.decrypt(&alice.address(), &unbound).unwrap(), b"legacy");
}

#[test]
fn addresses_are_only_bound_between_signal_accounts() {
    for (alice_name, bob_name) in [
        ("alice@example.org", BOB_ACI),
        (ALICE_ACI, "bob@example.org"),
    ] {
        let (mut alice, mut bob) = connected::<PqNative, PqOracle>((alice_name, 1), (bob_name, 2));
        let msg = alice.encrypt(&bob.address(), b"hello");
        assert_eq!(addresses_of(&msg), None);
        assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), b"hello");
    }
}

#[test]
fn v3_sessions_carry_no_addresses() {
    let mut alice = Native::generate(ALICE_ACI, 1);
    let mut bob = Native::generate(BOB_ACI, 2);
    alice
        .start_session(&bob.address(), &bob.bundle())
        .expect("session from bundle");
    let message = native::message_encrypt_with_local_address(
        b"omemo",
        &native_addr(&bob.address()),
        Some(&native_addr(&alice.address())),
        &mut alice.store,
        native::ProtocolPolicy::V3Only,
        &mut rng(),
    )
    .unwrap();
    let msg = Msg {
        prekey: message.is_prekey(),
        bytes: message.serialized().to_vec(),
    };
    assert_eq!(addresses_of(&msg), None);
    assert_eq!(bob.decrypt(&alice.address(), &msg).unwrap(), b"omemo");
}

fn sent<S: Peer, R: Peer>(from: &mut S, to: &mut R, text: &[u8]) -> Vec<u8> {
    let msg = from.encrypt(&to.address(), text);
    to.decrypt(&from.address(), &msg).expect("decrypt")
}
