//! Retry requests checked against a recent libsignal: for the same failed message both
//! implementations must extract the same ratchet key and write the same bytes, and each must
//! read what the other wrote.

use libsignal_protocol_recent as recent;

use super::pq::{pq_connected, PqNative, PqOracle, PqParty};
use super::*;

const TIMESTAMPS: [u64; 4] = [0, 1, 1_700_000_000_123, u64::MAX];
const DEVICES: [u32; 4] = [0, 1, 127, u32::MAX];

fn native_type(prekey: bool) -> native::CiphertextMessageType {
    if prekey {
        native::CiphertextMessageType::PreKey
    } else {
        native::CiphertextMessageType::Whisper
    }
}

fn recent_type(prekey: bool) -> recent::CiphertextMessageType {
    if prekey {
        recent::CiphertextMessageType::PreKey
    } else {
        recent::CiphertextMessageType::Whisper
    }
}

fn assert_same(native: &native::DecryptionErrorMessage, recent: &recent::DecryptionErrorMessage) {
    assert_eq!(native.serialized(), recent.serialized());
    assert_eq!(
        native.ratchet_key().map(|key| key.serialize().to_vec()),
        recent.ratchet_key().map(|key| key.serialize().to_vec())
    );
    assert_eq!(native.timestamp(), recent.timestamp().epoch_millis());
    assert_eq!(u32::from(native.device_id()), recent.device_id());
}

fn recent_ratchet_key(msg: &Msg) -> Vec<u8> {
    let key = if msg.prekey {
        *recent::PreKeySignalMessage::try_from(msg.bytes.as_slice())
            .unwrap()
            .message()
            .sender_ratchet_key()
    } else {
        *recent::SignalMessage::try_from(msg.bytes.as_slice())
            .unwrap()
            .sender_ratchet_key()
    };
    key.serialize().to_vec()
}

/// Builds the retry request for `msg` both ways and checks every reading of it.
fn check_retry_request(msg: &Msg) {
    for (timestamp, device) in TIMESTAMPS.into_iter().zip(DEVICES) {
        let ours = native::DecryptionErrorMessage::for_original(
            &msg.bytes,
            native_type(msg.prekey),
            timestamp,
            device.into(),
        )
        .unwrap();
        let theirs = recent::DecryptionErrorMessage::for_original(
            &msg.bytes,
            recent_type(msg.prekey),
            recent::Timestamp::from_epoch_millis(timestamp),
            device,
        )
        .unwrap();
        assert_same(&ours, &theirs);
        assert_eq!(
            ours.ratchet_key().unwrap().serialize().to_vec(),
            recent_ratchet_key(msg)
        );

        assert_same(
            &native::DecryptionErrorMessage::try_from(theirs.serialized()).unwrap(),
            &recent::DecryptionErrorMessage::try_from(ours.serialized()).unwrap(),
        );

        let our_content = native::PlaintextContent::from(ours.clone());
        let their_content = recent::PlaintextContent::from(theirs.clone());
        assert_eq!(our_content.serialized(), their_content.serialized());
        assert_eq!(our_content.body(), their_content.body());
        assert_same(
            &native::PlaintextContent::try_from(their_content.serialized())
                .unwrap()
                .decryption_error_message()
                .unwrap(),
            &recent::extract_decryption_error_message_from_serialized_content(
                recent::PlaintextContent::try_from(our_content.serialized())
                    .unwrap()
                    .body(),
            )
            .unwrap(),
        );
    }
}

fn v3_conversation<A: Party, B: Party>() -> Vec<Msg> {
    let (mut alice, mut bob) = connected::<A, B>();
    let mut sent = Vec::new();
    for (from_alice, text) in [
        (true, "hello"),
        (true, "again"),
        (false, "reply"),
        (true, "ack"),
    ] {
        let msg = if from_alice {
            let msg = alice.encrypt(&bob.address(), text.as_bytes());
            bob.decrypt(&alice.address(), &msg).unwrap();
            msg
        } else {
            let msg = bob.encrypt(&alice.address(), text.as_bytes());
            alice.decrypt(&bob.address(), &msg).unwrap();
            msg
        };
        sent.push(msg);
    }
    assert!(sent[0].prekey && !sent[3].prekey);
    sent
}

fn v4_conversation<A: PqParty, B: PqParty>() -> Vec<Msg> {
    let (mut alice, mut bob) = pq_connected::<A, B>(Some(1), 1);
    let mut sent = Vec::new();
    for (from_alice, text) in [
        (true, "hello"),
        (false, "reply"),
        (true, "ack"),
        (false, "more"),
    ] {
        let msg = if from_alice {
            let msg = alice.encrypt(&bob.address(), text.as_bytes());
            bob.decrypt(&alice.address(), &msg).unwrap();
            msg
        } else {
            let msg = bob.encrypt(&alice.address(), text.as_bytes());
            alice.decrypt(&bob.address(), &msg).unwrap();
            msg
        };
        sent.push(msg);
    }
    assert!(sent[0].prekey && !sent[2].prekey);
    assert!(sent.iter().all(|msg| msg.bytes[0] == 0x44));
    sent
}

#[test]
fn v3_messages_from_either_implementation_give_identical_retry_requests() {
    for msg in v3_conversation::<Native, Oracle>()
        .iter()
        .chain(&v3_conversation::<Oracle, Native>())
        .chain(&v3_conversation::<Native, Native>())
    {
        check_retry_request(msg);
    }
}

#[test]
fn v4_messages_from_either_implementation_give_identical_retry_requests() {
    for msg in v4_conversation::<PqNative, PqOracle>()
        .iter()
        .chain(&v4_conversation::<PqOracle, PqNative>())
    {
        check_retry_request(msg);
    }
}

#[test]
fn a_message_binding_service_id_addresses_gives_the_same_ratchet_key() {
    let mut csprng = rand09::rng();
    let identity = *recent::IdentityKeyPair::generate(&mut csprng).identity_key();
    let device = recent::DeviceId::try_from(1u32).unwrap();
    let sender =
        recent::ProtocolAddress::new("3f2a5c1e-7b4d-4e8a-9c6f-0d1b2e3a4f50".to_string(), device);
    let recipient =
        recent::ProtocolAddress::new("a1b2c3d4-e5f6-4789-8abc-def012345678".to_string(), device);
    let message = recent::SignalMessage::new(
        4,
        &[3; 32],
        Some((&sender, &recipient)),
        recent::KeyPair::generate(&mut csprng).public_key,
        7,
        6,
        &[9; 32],
        &identity,
        &identity,
        &[],
    )
    .unwrap();

    check_retry_request(&Msg {
        prekey: false,
        bytes: message.serialized().to_vec(),
    });
}

#[cfg(feature = "sender-keys")]
#[test]
fn group_messages_give_identical_retry_requests_without_a_ratchet_key() {
    for original in [&b"not even a sender key message"[..], &[]] {
        for (timestamp, device) in TIMESTAMPS.into_iter().zip(DEVICES) {
            let ours = native::DecryptionErrorMessage::for_original(
                original,
                native::CiphertextMessageType::SenderKey,
                timestamp,
                device.into(),
            )
            .unwrap();
            let theirs = recent::DecryptionErrorMessage::for_original(
                original,
                recent::CiphertextMessageType::SenderKey,
                recent::Timestamp::from_epoch_millis(timestamp),
                device,
            )
            .unwrap();
            assert_same(&ours, &theirs);
            assert_eq!(
                native::PlaintextContent::from(ours).serialized(),
                recent::PlaintextContent::from(theirs).serialized()
            );
        }
    }
}

#[test]
fn both_refuse_a_retry_request_for_plaintext_content() {
    let content = recent::PlaintextContent::from(
        recent::DecryptionErrorMessage::try_from(&[0x10, 0x01][..]).unwrap(),
    );
    assert!(native::DecryptionErrorMessage::for_original(
        content.serialized(),
        native::CiphertextMessageType::Plaintext,
        1,
        1.into(),
    )
    .is_err());
    assert!(recent::DecryptionErrorMessage::for_original(
        content.serialized(),
        recent::CiphertextMessageType::Plaintext,
        recent::Timestamp::from_epoch_millis(1),
        1,
    )
    .is_err());
}

fn sample_retry_request() -> Vec<u8> {
    let msg = &v3_conversation::<Native, Native>()[3];
    native::DecryptionErrorMessage::for_original(
        &msg.bytes,
        native::CiphertextMessageType::Whisper,
        1_700_000_000_123,
        42.into(),
    )
    .unwrap()
    .serialized()
    .to_vec()
}

#[test]
fn both_accept_and_refuse_the_same_truncations() {
    let bytes = sample_retry_request();
    for end in 0..=bytes.len() {
        let truncated = &bytes[..end];
        match (
            native::DecryptionErrorMessage::try_from(truncated),
            recent::DecryptionErrorMessage::try_from(truncated),
        ) {
            (Ok(ours), Ok(theirs)) => assert_same(&ours, &theirs),
            (Err(_), Err(_)) => {}
            (ours, theirs) => panic!("prefix {end}: ours {ours:?}, theirs {theirs:?}"),
        }
    }
}

/// libsignal tolerates trailing bytes after a public key; this crate refuses them.
#[test]
fn whatever_we_accept_after_a_bit_flip_libsignal_reads_the_same() {
    let bytes = sample_retry_request();
    for index in 0..bytes.len() {
        for bit in 0..8 {
            let mut flipped = bytes.clone();
            flipped[index] ^= 1 << bit;
            let theirs = recent::DecryptionErrorMessage::try_from(flipped.as_slice());
            match native::DecryptionErrorMessage::try_from(flipped.as_slice()) {
                Ok(ours) => assert_same(&ours, &theirs.unwrap()),
                Err(Error::InvalidKey(_)) => {}
                Err(err) => assert!(theirs.is_err(), "byte {index} bit {bit}: {err}"),
            }
        }
    }
}
