//! Sealed sender against two oracles: a recent libsignal for the envelope formats
//! as Signal uses them today (certificates, v1, v2 multi-recipient), and libsignal
//! v0.20 for the full flow over Signal v3 sessions, which recent libsignal dropped.

use libsignal_protocol_recent as recent;
use rand::{rng, Rng as _};
use rand09::rng as recent_rng;

use super::*;
use crate::sealed_sender::{
    sealed_sender_decrypt, sealed_sender_decrypt_to_usmc, sealed_sender_encrypt,
    sealed_sender_encrypt_from_usmc, sealed_sender_multi_recipient_encrypt, ContentHint,
    ContentType, LocalAddress, MultiRecipient, SealedSenderV2SentMessage, SenderCertificate,
    ServerCertificate, ServiceId, TrustRoots, UnidentifiedSenderMessageContent,
};

const SENDER_UUID: &str = "1f2e3d4c-5b6a-4978-8695-a4b3c2d1e0f9";
const RECIPIENT_UUID: &str = "0a1b2c3d-4e5f-4061-8273-94a5b6c7d8e9";
const EXPIRATION: u64 = 1_900_000_000_000;
const NOW: u64 = 1_800_000_000_000;

fn aci(uuid: &str) -> crate::Aci {
    match crate::ServiceId::parse_service_id_string(uuid) {
        Some(crate::ServiceId::Aci(aci)) => aci,
        _ => panic!("not an ACI: {uuid}"),
    }
}

fn recent_public(key: &native::PublicKey) -> recent::PublicKey {
    recent::PublicKey::deserialize(&key.serialize()).unwrap()
}

fn recent_private(key: &native::PrivateKey) -> recent::PrivateKey {
    recent::PrivateKey::deserialize(&key.serialize()).unwrap()
}

fn recent_identity_pair(pair: &native::IdentityKeyPair) -> recent::IdentityKeyPair {
    recent::IdentityKeyPair::try_from(&pair.serialize()[..]).unwrap()
}

fn recent_device(id: u32) -> recent::DeviceId {
    recent::DeviceId::new(u8::try_from(id).unwrap()).unwrap()
}

fn recent_address(name: &str, device: u32) -> recent::ProtocolAddress {
    recent::ProtocolAddress::new(name.to_string(), recent_device(device))
}

fn recent_identity_store(
    ours: &native::IdentityKeyPair,
    known: &[(&str, u32, &native::IdentityKey)],
) -> recent::InMemIdentityKeyStore {
    use recent::IdentityKeyStore as _;
    let mut store = recent::InMemIdentityKeyStore::new(recent_identity_pair(ours), 1);
    for (name, device, identity) in known {
        block_on(store.save_identity(
            &recent_address(name, *device),
            &recent::IdentityKey::decode(&identity.serialize()).unwrap(),
        ))
        .unwrap();
    }
    store
}

struct Authority {
    root: native::KeyPair,
    server: native::KeyPair,
    server_certificate: ServerCertificate,
}

impl Authority {
    fn new() -> Self {
        let root = native::KeyPair::generate(&mut rng());
        let server = native::KeyPair::generate(&mut rng());
        let server_certificate =
            ServerCertificate::new(42, server.public_key, &root.private_key, &mut rng());
        Self {
            root,
            server,
            server_certificate,
        }
    }

    fn trust_roots(&self) -> TrustRoots {
        TrustRoots::new(vec![self.root.public_key])
    }

    fn issue(&self, uuid: &str, key: native::PublicKey, device: u32) -> SenderCertificate {
        SenderCertificate::issue(
            aci(uuid),
            None,
            key,
            device.into(),
            EXPIRATION,
            self.server_certificate.clone(),
            &self.server.private_key,
            &mut rng(),
        )
        .unwrap()
    }

    fn issue_in_oracle(&self, key: native::PublicKey, device: u32) -> recent::SenderCertificate {
        let server = recent::ServerCertificate::new(
            42,
            recent_public(&self.server.public_key),
            &recent_private(&self.root.private_key),
            &mut recent_rng(),
        )
        .unwrap();
        recent::SenderCertificate::new(
            SENDER_UUID.to_string(),
            Some("+15550000002".to_string()),
            recent_public(&key),
            recent_device(device),
            recent::Timestamp::from_epoch_millis(EXPIRATION),
            server,
            &recent_private(&self.server.private_key),
            &mut recent_rng(),
        )
        .unwrap()
    }
}

/// Recent libsignal reads registration ids from session records; ours have the same layout.
fn session_with_registration_id(registration_id: u16) -> recent::SessionRecord {
    use crate::proto;
    use prost::Message as _;
    let record = proto::RecordStructure {
        current_session: Some(proto::SessionStructure {
            session_version: 4,
            remote_registration_id: registration_id.into(),
            ..Default::default()
        }),
        previous_sessions: vec![],
    };
    recent::SessionRecord::deserialize(&record.encode_to_vec()).unwrap()
}

fn recent_content_type(content_type: ContentType) -> recent::CiphertextMessageType {
    match content_type {
        ContentType::PreKeyMessage => recent::CiphertextMessageType::PreKey,
        ContentType::Message => recent::CiphertextMessageType::Whisper,
        ContentType::SenderKeyMessage => recent::CiphertextMessageType::SenderKey,
        ContentType::PlaintextContent => recent::CiphertextMessageType::Plaintext,
    }
}

const ALL_TYPES: [ContentType; 4] = [
    ContentType::PreKeyMessage,
    ContentType::Message,
    ContentType::SenderKeyMessage,
    ContentType::PlaintextContent,
];

const HINTS: [ContentHint; 4] = [
    ContentHint::Default,
    ContentHint::Resendable,
    ContentHint::Implicit,
    ContentHint::Unknown(9),
];

fn recent_hint(hint: ContentHint) -> recent::ContentHint {
    recent::ContentHint::from(u32::from(hint))
}

fn group_for(index: usize) -> Option<Vec<u8>> {
    (index % 2 == 1).then(|| vec![index as u8; 32])
}

fn assert_same_content(
    native: &UnidentifiedSenderMessageContent,
    oracle: &recent::UnidentifiedSenderMessageContent,
) {
    assert_eq!(
        recent_content_type(native.content_type()),
        oracle.msg_type().unwrap()
    );
    assert_eq!(native.contents(), oracle.contents().unwrap());
    assert_eq!(
        u32::from(native.content_hint()),
        u32::from(oracle.content_hint().unwrap())
    );
    assert_eq!(native.group_id(), oracle.group_id().unwrap());
    assert_eq!(
        native.sender().serialized(),
        oracle.sender().unwrap().serialized().unwrap()
    );
}

mod certificates {
    use super::*;

    #[test]
    fn oracle_certificates_validate_natively() {
        let authority = Authority::new();
        let key = native::KeyPair::generate(&mut rng()).public_key;
        let issued = authority.issue_in_oracle(key, 7);
        let parsed = SenderCertificate::deserialize(issued.serialized().unwrap()).unwrap();
        assert_eq!(parsed.expiration(), EXPIRATION);
        let sender = parsed
            .validated(&authority.trust_roots(), EXPIRATION)
            .unwrap();
        assert_eq!(sender.sender_uuid(), SENDER_UUID);
        assert_eq!(sender.sender_e164(), Some("+15550000002"));
        assert_eq!(u32::from(sender.sender_device_id()), 7);
        assert_eq!(sender.key(), &key);
        assert!(parsed
            .validated(&authority.trust_roots(), EXPIRATION + 1)
            .is_err());
        assert!(parsed
            .validated(&Authority::new().trust_roots(), NOW)
            .is_err());
    }

    #[test]
    fn native_certificates_validate_in_the_oracle() {
        let authority = Authority::new();
        let key = native::KeyPair::generate(&mut rng()).public_key;
        let issued = authority.issue(SENDER_UUID, key, 3);
        let parsed = recent::SenderCertificate::deserialize(issued.serialized()).unwrap();
        let root = recent_public(&authority.root.public_key);
        let at = recent::Timestamp::from_epoch_millis;
        assert!(parsed.validate(&root, at(EXPIRATION)).unwrap());
        assert!(!parsed.validate(&root, at(EXPIRATION + 1)).unwrap());
        let other = recent_public(&Authority::new().root.public_key);
        assert!(!parsed.validate(&other, at(NOW)).unwrap());
        assert_eq!(parsed.sender_uuid().unwrap(), SENDER_UUID);
        assert_eq!(u32::from(parsed.sender_device_id().unwrap()), 3);
    }

    /// The oracle knows one test server certificate by id, issued for the all 0xFF server
    /// key by the all zero trust root; certificates may reference it instead of embedding it.
    #[test]
    fn referenced_server_certificate_and_uuid_bytes_agree_with_the_oracle() {
        use crate::sealed_sender::tests_support::sign_sender_certificate;
        const TEST_SERVER_CERTIFICATE_ID: u32 = 0x7357_C357;
        let root = native::PrivateKey::deserialize(&[0u8; 32]).unwrap();
        let server = native::PrivateKey::deserialize(&[0xffu8; 32]).unwrap();
        let key = native::KeyPair::generate(&mut rng()).public_key;
        let uuid = [0x5au8; 16];
        let serialized = sign_sender_certificate(
            &server,
            Some(uuid.to_vec()),
            None,
            key,
            1,
            EXPIRATION,
            TEST_SERVER_CERTIFICATE_ID,
        );

        let oracle = recent::SenderCertificate::deserialize(&serialized).unwrap();
        assert!(oracle
            .validate(
                &recent_public(&root.public_key()),
                recent::Timestamp::from_epoch_millis(NOW)
            )
            .unwrap());

        let parsed = SenderCertificate::deserialize(&serialized).unwrap();
        let known = ServerCertificate::new(
            TEST_SERVER_CERTIFICATE_ID,
            server.public_key(),
            &root,
            &mut rng(),
        );
        let roots = TrustRoots::new(vec![root.public_key()]);
        assert!(parsed.validated(&roots, NOW).is_err());
        let sender = parsed
            .validated(&roots.with_known_server_certificate(known), NOW)
            .unwrap();
        assert_eq!(sender.sender_uuid(), oracle.sender_uuid().unwrap());
    }

    mod beyond_the_oracle {
        use super::*;
        use crate::sealed_sender::tests_support::{
            certificate_data, encoded_sender_uuid, encoded_signer_id,
            sign_encoded_sender_certificate, sign_sender_certificate,
        };
        use crate::Aci;

        const TEST_SERVER_CERTIFICATE_ID: u32 = 0x7357_C357;
        const OTHER_BYTES: [u8; 16] = [0x5a; 16];
        const OTHER_UUID: &str = "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a";

        /// The oracle's built in test server certificate: the all 0xFF server key, signed
        /// by the all zero trust root.
        fn test_server() -> (native::PrivateKey, native::PrivateKey) {
            (
                native::PrivateKey::deserialize(&[0u8; 32]).unwrap(),
                native::PrivateKey::deserialize(&[0xffu8; 32]).unwrap(),
            )
        }

        fn oracle_sender(serialized: &[u8]) -> String {
            let (root, _) = test_server();
            let oracle = recent::SenderCertificate::deserialize(serialized).unwrap();
            assert!(oracle
                .validate(
                    &recent_public(&root.public_key()),
                    recent::Timestamp::from_epoch_millis(NOW)
                )
                .unwrap());
            oracle.sender_uuid().unwrap().to_string()
        }

        fn referencing_data(uuid: Option<&str>, bytes: Option<[u8; 16]>) -> Vec<u8> {
            let key = native::KeyPair::generate(&mut rng()).public_key;
            let (_, server) = test_server();
            let mut data = certificate_data(&sign_sender_certificate(
                &server,
                None,
                None,
                key,
                1,
                EXPIRATION,
                TEST_SERVER_CERTIFICATE_ID,
            ));
            data.extend(encoded_sender_uuid(uuid, bytes));
            data
        }

        fn signed(data: Vec<u8>) -> Vec<u8> {
            sign_encoded_sender_certificate(&test_server().1, data)
        }

        #[test]
        fn the_oracle_takes_the_last_of_two_senders_where_we_refuse_both() {
            let mut data = referencing_data(Some(SENDER_UUID), None);
            data.extend(encoded_sender_uuid(None, Some(OTHER_BYTES)));
            let serialized = signed(data);
            assert_eq!(oracle_sender(&serialized), OTHER_UUID);
            assert!(matches!(
                SenderCertificate::deserialize(&serialized),
                Err(native::Error::InvalidCertificate(
                    "more than one sender uuid"
                ))
            ));
        }

        #[test]
        fn the_oracle_takes_the_last_of_two_signers_where_we_refuse_both() {
            let authority = Authority::new();
            let embedded = authority.issue(SENDER_UUID, authority.server.public_key, 1);
            let mut data = certificate_data(embedded.serialized());
            data.extend(encoded_signer_id(TEST_SERVER_CERTIFICATE_ID));
            let serialized = signed(data);
            assert_eq!(oracle_sender(&serialized), SENDER_UUID);
            assert!(matches!(
                SenderCertificate::deserialize(&serialized),
                Err(native::Error::InvalidCertificate("more than one signer"))
            ));
        }

        #[test]
        fn the_oracle_accepts_any_sender_string_where_we_want_an_aci() {
            for text in ["not a uuid", "PNI:1f2e3d4c-5b6a-4978-8695-a4b3c2d1e0f9"] {
                let serialized = signed(referencing_data(Some(text), None));
                assert_eq!(oracle_sender(&serialized), text);
                assert!(matches!(
                    SenderCertificate::deserialize(&serialized),
                    Err(native::Error::InvalidCertificate("bad sender uuid"))
                ));
            }
        }

        /// The oracle keeps the string as sent, so one account could have two session
        /// addresses; we name it by its lowercase form whatever the wire form.
        #[test]
        fn an_upper_case_sender_is_one_account_here_and_another_in_the_oracle() {
            let (root, server) = test_server();
            let known = ServerCertificate::new(
                TEST_SERVER_CERTIFICATE_ID,
                server.public_key(),
                &root,
                &mut rng(),
            );
            let roots =
                TrustRoots::new(vec![root.public_key()]).with_known_server_certificate(known);
            let upper = signed(referencing_data(Some(&SENDER_UUID.to_uppercase()), None));
            let bytes = signed(referencing_data(
                None,
                Some(
                    crate::ServiceId::parse_service_id_string(SENDER_UUID)
                        .unwrap()
                        .uuid_bytes(),
                ),
            ));
            assert_eq!(oracle_sender(&upper), SENDER_UUID.to_uppercase());
            assert_eq!(oracle_sender(&bytes), SENDER_UUID);
            for serialized in [upper, bytes] {
                let sender = SenderCertificate::deserialize(&serialized)
                    .unwrap()
                    .validated(&roots, NOW)
                    .unwrap();
                assert_eq!(sender.sender_uuid(), SENDER_UUID);
                assert_eq!(
                    crate::ServiceId::from(sender.sender_aci()).service_id_string(),
                    SENDER_UUID
                );
            }
        }

        #[test]
        fn a_certificate_issued_for_an_aci_names_it_in_the_oracle() {
            let authority = Authority::new();
            let aci = Aci::from_uuid_bytes(OTHER_BYTES);
            let issued = SenderCertificate::issue(
                aci,
                None,
                authority.server.public_key,
                4.into(),
                EXPIRATION,
                authority.server_certificate.clone(),
                &authority.server.private_key,
                &mut rng(),
            )
            .unwrap();
            let oracle = recent::SenderCertificate::deserialize(issued.serialized()).unwrap();
            assert!(oracle
                .validate(
                    &recent_public(&authority.root.public_key),
                    recent::Timestamp::from_epoch_millis(NOW)
                )
                .unwrap());
            assert_eq!(oracle.sender_uuid().unwrap(), OTHER_UUID);
        }
    }

    #[test]
    fn service_ids_encode_like_the_oracle() {
        for _ in 0..16 {
            let mut uuid = [0u8; 16];
            rng().fill_bytes(&mut uuid);
            for id in [ServiceId::aci(uuid), ServiceId::pni(uuid)] {
                let oracle = recent::ServiceId::parse_from_service_id_string(&id.to_string())
                    .expect("oracle parses our string form");
                assert_eq!(oracle.service_id_string(), id.to_string());
                assert_eq!(
                    oracle.service_id_fixed_width_binary(),
                    id.fixed_width_binary()
                );
            }
        }
    }
}

mod v1 {
    use super::*;

    fn identities() -> (native::IdentityKeyPair, native::IdentityKeyPair) {
        (
            native::IdentityKeyPair::generate(&mut rng()),
            native::IdentityKeyPair::generate(&mut rng()),
        )
    }

    #[test]
    fn oracle_envelopes_open_natively() {
        let authority = Authority::new();
        let (sender, recipient) = identities();
        let certificate = authority.issue_in_oracle(*sender.public_key(), 2);
        let store =
            recent_identity_store(&sender, &[(RECIPIENT_UUID, 1, recipient.identity_key())]);
        for (index, content_type) in ALL_TYPES.iter().enumerate() {
            let content = recent::UnidentifiedSenderMessageContent::new(
                recent_content_type(*content_type),
                certificate.clone(),
                format!("payload {index}").into_bytes(),
                recent_hint(HINTS[index]),
                group_for(index),
            )
            .unwrap();
            let sealed = block_on(recent::sealed_sender_encrypt_from_usmc(
                &recent_address(RECIPIENT_UUID, 1),
                &content,
                &store,
                &mut recent_rng(),
            ))
            .unwrap();
            assert_eq!(sealed[0], 0x11);
            let opened = sealed_sender_decrypt_to_usmc(&sealed, &recipient).unwrap();
            assert_same_content(&opened, &content);
            opened
                .sender()
                .validated(&authority.trust_roots(), NOW)
                .unwrap();
        }
    }

    #[test]
    fn native_envelopes_open_in_the_oracle() {
        let authority = Authority::new();
        let (sender, recipient) = identities();
        let certificate = authority.issue(SENDER_UUID, *sender.public_key(), 2);
        let store = recent_identity_store(&recipient, &[]);
        for (index, content_type) in ALL_TYPES.iter().enumerate() {
            let content = UnidentifiedSenderMessageContent::new(
                *content_type,
                certificate.clone(),
                format!("payload {index}").into_bytes(),
                HINTS[index],
                group_for(index),
            );
            let sealed = sealed_sender_encrypt_from_usmc(
                recipient.identity_key(),
                &content,
                &sender,
                &mut rng(),
            )
            .unwrap();
            assert_eq!(sealed[0], 0x11);
            let opened = block_on(recent::sealed_sender_decrypt_to_usmc(&sealed, &store)).unwrap();
            assert_same_content(&content, &opened);
        }
    }

    #[test]
    fn oracle_rejects_a_native_envelope_for_someone_else() {
        let authority = Authority::new();
        let (sender, recipient) = identities();
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            authority.issue(SENDER_UUID, *sender.public_key(), 2),
            vec![1, 2, 3],
            ContentHint::Default,
            None,
        );
        let sealed = sealed_sender_encrypt_from_usmc(
            recipient.identity_key(),
            &content,
            &sender,
            &mut rng(),
        )
        .unwrap();
        let bystander = recent_identity_store(&identities().0, &[]);
        assert!(block_on(recent::sealed_sender_decrypt_to_usmc(&sealed, &bystander)).is_err());
    }
}

mod v2 {
    use super::*;

    struct Recipient {
        service_id: ServiceId,
        identity: native::IdentityKeyPair,
        devices: Vec<(u32, u16)>,
    }

    fn recipients() -> Vec<Recipient> {
        let service_id = |byte: u8, pni: bool| {
            let uuid = [byte; 16];
            if pni {
                ServiceId::pni(uuid)
            } else {
                ServiceId::aci(uuid)
            }
        };
        vec![
            Recipient {
                service_id: service_id(0x11, false),
                identity: native::IdentityKeyPair::generate(&mut rng()),
                devices: vec![(1, 0x1234), (2, 0x3fff), (127, 1)],
            },
            Recipient {
                service_id: service_id(0x22, true),
                identity: native::IdentityKeyPair::generate(&mut rng()),
                devices: vec![(5, 77)],
            },
            Recipient {
                service_id: service_id(0x33, false),
                identity: native::IdentityKeyPair::generate(&mut rng()),
                devices: vec![(1, 0)],
            },
        ]
    }

    fn excluded() -> Vec<ServiceId> {
        vec![ServiceId::aci([0x44; 16]), ServiceId::pni([0x55; 16])]
    }

    fn oracle_encrypt(
        sender: &native::IdentityKeyPair,
        recipients: &[Recipient],
        excluded: &[ServiceId],
        content: &recent::UnidentifiedSenderMessageContent,
    ) -> Vec<u8> {
        let mut known = vec![];
        let mut addresses = vec![];
        let mut sessions = vec![];
        for recipient in recipients {
            let name = recipient.service_id.to_string();
            for &(device, registration_id) in &recipient.devices {
                known.push((name.clone(), device, *recipient.identity.identity_key()));
                addresses.push(recent_address(&name, device));
                sessions.push(session_with_registration_id(registration_id));
            }
        }
        let known: Vec<_> = known
            .iter()
            .map(|(name, device, identity)| (name.as_str(), *device, identity))
            .collect();
        let store = recent_identity_store(sender, &known);
        let excluded = excluded
            .iter()
            .map(|id| recent::ServiceId::parse_from_service_id_string(&id.to_string()).unwrap());
        block_on(recent::sealed_sender_multi_recipient_encrypt(
            &addresses.iter().collect::<Vec<_>>(),
            &sessions.iter().collect::<Vec<_>>(),
            excluded.collect::<Vec<_>>(),
            content,
            &store,
            &mut recent_rng(),
        ))
        .unwrap()
    }

    fn native_recipients(recipients: &[Recipient]) -> Vec<MultiRecipient> {
        recipients
            .iter()
            .map(|recipient| MultiRecipient {
                service_id: recipient.service_id,
                identity_key: *recipient.identity.identity_key(),
                devices: recipient
                    .devices
                    .iter()
                    .map(|&(device, registration_id)| (device.into(), registration_id))
                    .collect(),
            })
            .collect()
    }

    /// Both parsers must agree on recipients, devices and what each recipient receives.
    fn assert_same_fan_out(sent: &[u8]) -> Vec<(ServiceId, Option<Vec<u8>>)> {
        let ours = SealedSenderV2SentMessage::parse(sent).unwrap();
        let theirs = recent::SealedSenderV2SentMessage::parse(sent).unwrap();
        assert_eq!(ours.version, theirs.version);
        assert_eq!(ours.recipients().count(), theirs.recipients.len());
        let mut out = vec![];
        for ((id, recipient), (their_id, their_recipient)) in
            ours.recipients().zip(theirs.recipients.iter())
        {
            assert_eq!(
                id.fixed_width_binary(),
                their_id.service_id_fixed_width_binary()
            );
            let devices: Vec<(u32, u16)> = recipient
                .devices
                .iter()
                .map(|&(device, registration_id)| (u32::from(device), registration_id))
                .collect();
            let their_devices: Vec<(u32, u16)> = their_recipient
                .devices
                .iter()
                .map(|&(device, registration_id)| (u32::from(device), registration_id))
                .collect();
            assert_eq!(devices, their_devices);
            let received = ours.received_message(recipient);
            if their_recipient.devices.is_empty() {
                assert_eq!(received, None);
            } else {
                let their_received = theirs
                    .received_message_parts_for_recipient(their_recipient)
                    .as_ref()
                    .concat();
                assert_eq!(received.as_deref(), Some(their_received.as_slice()));
            }
            out.push((*id, received));
        }
        out
    }

    #[test]
    fn oracle_multi_recipient_messages_fan_out_and_open_natively() {
        let authority = Authority::new();
        let sender = native::IdentityKeyPair::generate(&mut rng());
        let recipients = recipients();
        let content = recent::UnidentifiedSenderMessageContent::new(
            recent::CiphertextMessageType::SenderKey,
            authority.issue_in_oracle(*sender.public_key(), 4),
            b"group payload".to_vec(),
            recent::ContentHint::Resendable,
            Some(vec![7; 32]),
        )
        .unwrap();
        let sent = oracle_encrypt(&sender, &recipients, &excluded(), &content);
        assert_eq!(sent[0], 0x23);

        let fan_out = assert_same_fan_out(&sent);
        assert_eq!(fan_out.len(), recipients.len() + excluded().len());
        for recipient in &recipients {
            let (_, received) = fan_out
                .iter()
                .find(|(id, _)| *id == recipient.service_id)
                .unwrap();
            let received = received.as_ref().unwrap();
            assert_eq!(received[0], 0x22);
            let opened = sealed_sender_decrypt_to_usmc(received, &recipient.identity).unwrap();
            assert_same_content(&opened, &content);
        }
        for excluded in excluded() {
            assert!(fan_out
                .iter()
                .any(|(id, received)| *id == excluded && received.is_none()));
        }
    }

    #[test]
    fn native_multi_recipient_messages_fan_out_and_open_in_the_oracle() {
        let authority = Authority::new();
        let sender = native::IdentityKeyPair::generate(&mut rng());
        let recipients = recipients();
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            authority.issue(SENDER_UUID, *sender.public_key(), 4),
            b"one to many".to_vec(),
            ContentHint::Implicit,
            None,
        );
        let sent = sealed_sender_multi_recipient_encrypt(
            &native_recipients(&recipients),
            &excluded(),
            &content,
            &sender,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(sent[0], 0x23);

        let fan_out = assert_same_fan_out(&sent);
        for (recipient, (_, received)) in recipients.iter().zip(&fan_out) {
            let store = recent_identity_store(&recipient.identity, &[]);
            let opened = block_on(recent::sealed_sender_decrypt_to_usmc(
                received.as_ref().unwrap(),
                &store,
            ))
            .unwrap();
            assert_same_content(&content, &opened);
        }
    }

    #[test]
    fn oracle_refuses_a_native_message_whose_sender_key_does_not_match_the_certificate() {
        let authority = Authority::new();
        let sender = native::IdentityKeyPair::generate(&mut rng());
        let impostor = native::IdentityKeyPair::generate(&mut rng());
        let recipients = recipients();
        let content = UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            authority.issue(SENDER_UUID, *sender.public_key(), 4),
            b"forged".to_vec(),
            ContentHint::Default,
            None,
        );
        let sent = sealed_sender_multi_recipient_encrypt(
            &native_recipients(&recipients[..1]),
            &[],
            &content,
            &impostor,
            &mut rng(),
        )
        .unwrap();
        let fan_out = assert_same_fan_out(&sent);
        let store = recent_identity_store(&recipients[0].identity, &[]);
        assert!(block_on(recent::sealed_sender_decrypt_to_usmc(
            fan_out[0].1.as_ref().unwrap(),
            &store
        ))
        .is_err());
    }
}

/// Full flow over v3 sessions: libsignal v0.20 seals and opens with its own session code.
mod full_flow {
    use super::*;

    fn trust(authority: &Authority) -> oracle::PublicKey {
        oracle::PublicKey::deserialize(&authority.root.public_key.serialize()).unwrap()
    }

    fn oracle_certificate(authority: &Authority, party: &Oracle) -> oracle::SenderCertificate {
        let server = oracle::ServerCertificate::new(
            42,
            oracle::PublicKey::deserialize(&authority.server.public_key.serialize()).unwrap(),
            &oracle::PrivateKey::deserialize(&authority.root.private_key.serialize()).unwrap(),
            &mut oracle_rng(),
        )
        .unwrap();
        oracle::SenderCertificate::new(
            party.name.clone(),
            None,
            *party.identity.public_key(),
            party.device.into(),
            EXPIRATION,
            server,
            &oracle::PrivateKey::deserialize(&authority.server.private_key.serialize()).unwrap(),
            &mut oracle_rng(),
        )
        .unwrap()
    }

    fn local(party: &Native) -> LocalAddress {
        LocalAddress::new(aci(&party.name), None, party.device.into())
    }

    fn native_certificate(authority: &Authority, party: &Native) -> SenderCertificate {
        let identity = party.store.get_identity_key_pair().unwrap();
        authority.issue(&party.name, *identity.public_key(), party.device)
    }

    #[test]
    fn native_sends_sealed_to_the_oracle_and_reads_the_sealed_reply() {
        let authority = Authority::new();
        let mut alice = Native::generate(SENDER_UUID, 1);
        let mut bob = Oracle::generate(RECIPIENT_UUID, 2);
        alice.start_session(&bob.address(), &bob.bundle()).unwrap();

        for (round, text) in [&b"first, as a pre key message"[..], b"second"]
            .iter()
            .enumerate()
        {
            let sealed = sealed_sender_encrypt(
                &native_addr(&bob.address()),
                &native_certificate(&authority, &alice),
                text,
                ContentHint::Resendable,
                None,
                &mut alice.store,
                &mut rng(),
            )
            .unwrap();
            let opened = block_on(oracle::sealed_sender_decrypt(
                &sealed,
                &trust(&authority),
                NOW,
                None,
                bob.name.clone(),
                bob.device.into(),
                &mut bob.store.identity_store,
                &mut bob.store.session_store,
                &mut bob.store.pre_key_store,
                &mut bob.store.signed_pre_key_store,
                None,
            ))
            .unwrap_or_else(|err| panic!("round {round}: {err}"));
            assert_eq!(opened.message, *text);
            assert_eq!(opened.sender_uuid, SENDER_UUID);
            assert_eq!(u32::from(opened.device_id), 1);
        }

        let reply = block_on(oracle::sealed_sender_encrypt(
            &oracle_addr(&alice.address()),
            &oracle_certificate(&authority, &bob),
            b"reply",
            &mut bob.store.session_store,
            &mut bob.store.identity_store,
            None,
            &mut oracle_rng(),
        ))
        .unwrap();
        let opened = sealed_sender_decrypt(
            &reply,
            &authority.trust_roots(),
            NOW,
            &local(&alice),
            &mut alice.store,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"reply");
        assert_eq!(opened.sender_uuid, RECIPIENT_UUID);
        assert_eq!(u32::from(opened.sender_device_id), 2);
        assert_eq!(opened.used_pre_key, None);
    }

    #[test]
    fn oracle_opens_a_session_with_a_sealed_pre_key_message() {
        let authority = Authority::new();
        let mut alice = Oracle::generate(SENDER_UUID, 1);
        let mut bob = Native::generate(RECIPIENT_UUID, 2);
        alice.start_session(&bob.address(), &bob.bundle()).unwrap();

        let sealed = block_on(oracle::sealed_sender_encrypt(
            &oracle_addr(&bob.address()),
            &oracle_certificate(&authority, &alice),
            b"hello, sealed",
            &mut alice.store.session_store,
            &mut alice.store.identity_store,
            None,
            &mut oracle_rng(),
        ))
        .unwrap();
        let opened = sealed_sender_decrypt(
            &sealed,
            &authority.trust_roots(),
            NOW,
            &local(&bob),
            &mut bob.store,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"hello, sealed");
        assert_eq!(opened.used_pre_key, Some(1.into()));
        assert!(!bob.has_pre_key(1));

        let reply = bob.encrypt(&alice.address(), b"unsealed reply");
        assert_eq!(
            alice.decrypt(&bob.address(), &reply).unwrap(),
            b"unsealed reply"
        );
    }
}

/// Full flow over v4 sessions against recent libsignal, in v1 and v2 envelopes: the policy
/// variants carry PQXDH and SPQR messages and bind both addresses as libsignal does.
mod pq_full_flow {
    use std::time::SystemTime;

    use super::*;
    use crate::error::Error;
    use crate::interop::pq::{PqNative, PqOracle, PqParty};
    use crate::sealed_sender::{
        sealed_sender_decrypt_with_policy, sealed_sender_encrypt_with_policy,
    };
    use native::ProtocolPolicy::{PqRequired, V3Only};

    fn local(party: &impl Peer) -> LocalAddress {
        let (uuid, device) = party.address();
        LocalAddress::new(aci(&uuid), None, device.into())
    }

    fn native_certificate(authority: &Authority, party: &PqNative) -> SenderCertificate {
        let identity = party.store.get_identity_key_pair().unwrap();
        let (uuid, device) = party.address();
        authority.issue(&uuid, *identity.public_key(), device)
    }

    fn oracle_certificate(authority: &Authority, party: &PqOracle) -> recent::SenderCertificate {
        use recent::IdentityKeyStore as _;
        let identity = block_on(party.store.get_identity_key_pair()).unwrap();
        let key = native::PublicKey::deserialize(&identity.public_key().serialize()).unwrap();
        let (uuid, device) = party.address();
        let server = recent::ServerCertificate::new(
            42,
            recent_public(&authority.server.public_key),
            &recent_private(&authority.root.private_key),
            &mut recent_rng(),
        )
        .unwrap();
        recent::SenderCertificate::new(
            uuid,
            None,
            recent_public(&key),
            recent_device(device),
            recent::Timestamp::from_epoch_millis(EXPIRATION),
            server,
            &recent_private(&authority.server.private_key),
            &mut recent_rng(),
        )
        .unwrap()
    }

    fn oracle_open(
        authority: &Authority,
        party: &mut PqOracle,
        sealed: &[u8],
    ) -> recent::SealedSenderDecryptionResult {
        let device = party.address().1;
        oracle_open_as(authority, party, sealed, device).unwrap()
    }

    /// Opens as if the oracle were `device` of its account.
    fn oracle_open_as(
        authority: &Authority,
        party: &mut PqOracle,
        sealed: &[u8],
        device: u32,
    ) -> std::result::Result<recent::SealedSenderDecryptionResult, recent::SignalProtocolError>
    {
        let uuid = party.address().0;
        let store = &mut party.store;
        block_on(recent::sealed_sender_decrypt(
            sealed,
            &recent_public(&authority.root.public_key),
            recent::Timestamp::from_epoch_millis(NOW),
            None,
            uuid,
            recent_device(device),
            &mut store.identity_store,
            &mut store.session_store,
            &mut store.pre_key_store,
            &store.signed_pre_key_store,
            &mut store.kyber_pre_key_store,
        ))
    }

    fn oracle_seal(
        authority: &Authority,
        from: &mut PqOracle,
        to: &impl Peer,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let certificate = oracle_certificate(authority, from);
        let (uuid, device) = to.address();
        let store = &mut from.store;
        block_on(recent::sealed_sender_encrypt(
            &recent_address(&uuid, device),
            &certificate,
            plaintext,
            &mut store.session_store,
            &mut store.identity_store,
            SystemTime::now(),
            &mut recent_rng(),
        ))
        .unwrap()
    }

    fn native_to_oracle() -> (Authority, PqNative, PqOracle) {
        let mut alice = PqNative::generate(SENDER_UUID, 1);
        let bob = PqOracle::generate(RECIPIENT_UUID, 2);
        alice
            .start_session(&bob.address(), &bob.bundle(Some(1), 1))
            .unwrap();
        (Authority::new(), alice, bob)
    }

    fn oracle_to_native() -> (Authority, PqOracle, PqNative) {
        let mut alice = PqOracle::generate(SENDER_UUID, 1);
        let bob = PqNative::generate(RECIPIENT_UUID, 2);
        alice
            .start_session(&bob.address(), &bob.bundle(Some(1), 1))
            .unwrap();
        (Authority::new(), alice, bob)
    }

    #[test]
    fn native_seals_v4_messages_the_oracle_opens_and_reads_the_sealed_reply() {
        let (authority, mut alice, mut bob) = native_to_oracle();
        for text in [&b"first, as a pre key message"[..], b"second"] {
            let sealed = sealed_sender_encrypt_with_policy(
                &native_addr(&bob.address()),
                &native_certificate(&authority, &alice),
                text,
                ContentHint::Resendable,
                None,
                PqRequired,
                &mut alice.store,
                &mut rng(),
            )
            .unwrap();
            assert_eq!(sealed[0], 0x11);
            let opened = oracle_open(&authority, &mut bob, &sealed);
            assert_eq!(opened.message, text);
            assert_eq!(opened.sender_uuid, SENDER_UUID);
            assert_eq!(u32::from(opened.device_id), 1);
        }

        let reply = oracle_seal(&authority, &mut bob, &alice, b"reply");
        let before = alice.store.sessions.clone();
        assert!(matches!(
            sealed_sender_decrypt(
                &reply,
                &authority.trust_roots(),
                NOW,
                &local(&alice),
                &mut alice.store,
                &mut rng(),
            ),
            Err(Error::PolicyViolation {
                policy: V3Only,
                version: 4
            })
        ));
        assert_eq!(alice.store.sessions, before);
        let opened = sealed_sender_decrypt_with_policy(
            &reply,
            &authority.trust_roots(),
            NOW,
            &local(&alice),
            PqRequired,
            &mut alice.store,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(opened.decrypted.plaintext, b"reply");
        assert_eq!(opened.sender.sender_uuid(), RECIPIENT_UUID);
        assert_eq!(u32::from(opened.sender.sender_device_id()), 2);
        assert_eq!(opened.content_hint, ContentHint::Default);
        assert_eq!(opened.decrypted.pre_key_id, None);
        assert_eq!(opened.decrypted.kyber_pre_key_id, None);
    }

    /// The pre key message binds the certificate's address as sender and the destination as
    /// recipient, so the oracle refuses it on another device of the same account.
    #[test]
    fn natively_sealed_pre_key_messages_bind_both_addresses() {
        use crate::message::encode_addresses;
        let (authority, mut alice, mut bob) = native_to_oracle();
        let certificate = native_certificate(&authority, &alice);
        let destination = native_addr(&bob.address());
        let sealed = sealed_sender_encrypt_with_policy(
            &destination,
            &certificate,
            b"bound",
            ContentHint::Default,
            None,
            PqRequired,
            &mut alice.store,
            &mut rng(),
        )
        .unwrap();

        let bob_identity = {
            use recent::IdentityKeyStore as _;
            let pair = block_on(bob.store.get_identity_key_pair()).unwrap();
            native::IdentityKeyPair::try_from(&pair.serialize()[..]).unwrap()
        };
        let content = sealed_sender_decrypt_to_usmc(&sealed, &bob_identity).unwrap();
        let native::CiphertextMessage::PreKeyMessage(message) =
            native::CiphertextMessage::parse(true, content.contents()).unwrap()
        else {
            panic!("a first message is a pre key message");
        };
        let sender = native_addr(&alice.address());
        assert_eq!(
            message.message().addresses(),
            encode_addresses(&sender, &destination).as_deref()
        );

        assert!(oracle_open_as(&authority, &mut bob, &sealed, 3).is_err());
        assert_eq!(oracle_open(&authority, &mut bob, &sealed).message, b"bound");
    }

    #[test]
    fn oracle_opens_a_v4_session_with_a_sealed_pre_key_message() {
        let (authority, mut alice, mut bob) = oracle_to_native();
        let sealed = oracle_seal(&authority, &mut alice, &bob, b"hello, sealed");

        let redirected = LocalAddress {
            device_id: 3.into(),
            ..local(&bob)
        };
        // A mismatch fails like a bad MAC: no session state accepts the message.
        assert!(matches!(
            sealed_sender_decrypt_with_policy(
                &sealed,
                &authority.trust_roots(),
                NOW,
                &redirected,
                PqRequired,
                &mut bob.store,
                &mut rng(),
            ),
            Err(Error::NoMatchingSession(sender)) if sender == format!("{SENDER_UUID}.1")
        ));
        assert!(bob.has_kyber_pre_key(1));

        let opened = sealed_sender_decrypt_with_policy(
            &sealed,
            &authority.trust_roots(),
            NOW,
            &local(&bob),
            PqRequired,
            &mut bob.store,
            &mut rng(),
        )
        .unwrap();
        assert_eq!(opened.decrypted.plaintext, b"hello, sealed");
        assert_eq!(opened.decrypted.pre_key_id, Some(1.into()));
        assert_eq!(opened.decrypted.kyber_pre_key_id, Some(1.into()));
        assert!(!bob.has_kyber_pre_key(1));

        let reply = bob.encrypt(&alice.address(), b"unsealed reply");
        assert_eq!(
            alice.decrypt(&bob.address(), &reply).unwrap(),
            b"unsealed reply"
        );
    }

    #[test]
    fn oracle_v2_envelopes_carry_v4_messages_natively() {
        use recent::SessionStore as _;
        let (authority, mut alice, mut bob) = oracle_to_native();
        for (index, text) in [&b"pre key message"[..], b"after the reply"]
            .iter()
            .enumerate()
        {
            let message = alice.encrypt(&bob.address(), text);
            let content = recent::UnidentifiedSenderMessageContent::new(
                if message.prekey {
                    recent::CiphertextMessageType::PreKey
                } else {
                    recent::CiphertextMessageType::Whisper
                },
                oracle_certificate(&authority, &alice),
                message.bytes,
                recent::ContentHint::Resendable,
                group_for(index + 1),
            )
            .unwrap();
            let destination = recent_address(RECIPIENT_UUID, 2);
            let session = block_on(alice.store.load_session(&destination))
                .unwrap()
                .unwrap();
            let sent = block_on(recent::sealed_sender_multi_recipient_encrypt(
                &[&destination],
                &[&session],
                [],
                &content,
                &alice.store.identity_store,
                &mut recent_rng(),
            ))
            .unwrap();
            let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
            let received = parsed
                .received_message(parsed.recipients().next().unwrap().1)
                .unwrap();
            assert_eq!(received[0], 0x22);
            let opened = sealed_sender_decrypt_with_policy(
                &received,
                &authority.trust_roots(),
                NOW,
                &local(&bob),
                PqRequired,
                &mut bob.store,
                &mut rng(),
            )
            .unwrap();
            assert_eq!(opened.decrypted.plaintext, *text);
            assert_eq!(opened.sender.sender_uuid(), SENDER_UUID);
            assert_eq!(opened.content_hint, ContentHint::Resendable);
            assert_eq!(opened.group_id, group_for(index + 1));
            let reply = bob.encrypt(&alice.address(), b"ack");
            assert_eq!(alice.decrypt(&bob.address(), &reply).unwrap(), b"ack");
        }
    }

    #[test]
    fn native_v2_envelopes_carry_v4_messages_to_the_oracle() {
        let (authority, mut alice, mut bob) = native_to_oracle();
        let bob_identity = {
            use recent::IdentityKeyStore as _;
            let pair = block_on(bob.store.get_identity_key_pair()).unwrap();
            native::IdentityKey::decode(&pair.identity_key().serialize()).unwrap()
        };
        let bob_registration_id = {
            use recent::IdentityKeyStore as _;
            block_on(bob.store.get_local_registration_id()).unwrap()
        };
        let recipient = MultiRecipient {
            service_id: ServiceId::parse(RECIPIENT_UUID).unwrap(),
            identity_key: bob_identity,
            devices: vec![(2.into(), u16::try_from(bob_registration_id).unwrap())],
        };
        let sender_identity = alice.store.get_identity_key_pair().unwrap();
        for text in [&b"pre key message"[..], b"second"] {
            let message = alice.encrypt(&bob.address(), text);
            let content = UnidentifiedSenderMessageContent::new(
                if message.prekey {
                    ContentType::PreKeyMessage
                } else {
                    ContentType::Message
                },
                native_certificate(&authority, &alice),
                message.bytes,
                ContentHint::Implicit,
                None,
            );
            let sent = sealed_sender_multi_recipient_encrypt(
                std::slice::from_ref(&recipient),
                &[],
                &content,
                &sender_identity,
                &mut rng(),
            )
            .unwrap();
            let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
            let received = parsed
                .received_message(parsed.recipients().next().unwrap().1)
                .unwrap();
            let opened = oracle_open(&authority, &mut bob, &received);
            assert_eq!(opened.message, text);
            assert_eq!(opened.sender_uuid, SENDER_UUID);
        }
    }
}

/// Signal v3 messages, which recent libsignal can no longer make, inside envelopes recent
/// libsignal seals with v1 and v2: the policy variants open them under `V3Only` only.
mod v3_in_recent_envelopes {
    use super::*;
    use crate::error::Error;
    use crate::sealed_sender::sealed_sender_decrypt_with_policy;
    use native::ProtocolPolicy::{PqRequired, V3Only};

    fn bob_local() -> LocalAddress {
        LocalAddress::new(aci(RECIPIENT_UUID), None, 2.into())
    }

    #[test]
    fn oracle_envelopes_open_natively_under_v3_only() {
        let authority = Authority::new();
        let mut alice = Native::generate(SENDER_UUID, 1);
        let mut bob = Native::generate(RECIPIENT_UUID, 2);
        alice.start_session(&bob.address(), &bob.bundle()).unwrap();
        let alice_identity = alice.store.get_identity_key_pair().unwrap();
        let bob_identity = bob.store.get_identity_key_pair().unwrap();
        let certificate = authority.issue_in_oracle(*alice_identity.public_key(), 1);
        let store = recent_identity_store(
            &alice_identity,
            &[(RECIPIENT_UUID, 2, bob_identity.identity_key())],
        );

        for (index, text) in [
            &b"v1 pre key message"[..],
            b"v2 pre key message",
            b"v1 again",
        ]
        .iter()
        .enumerate()
        {
            let message = alice.encrypt(&bob.address(), text);
            let content = recent::UnidentifiedSenderMessageContent::new(
                if message.prekey {
                    recent::CiphertextMessageType::PreKey
                } else {
                    recent::CiphertextMessageType::Whisper
                },
                certificate.clone(),
                message.bytes,
                recent::ContentHint::Default,
                None,
            )
            .unwrap();
            let sealed = if index == 1 {
                let sent = block_on(recent::sealed_sender_multi_recipient_encrypt(
                    &[&recent_address(RECIPIENT_UUID, 2)],
                    &[&session_with_registration_id(2)],
                    [],
                    &content,
                    &store,
                    &mut recent_rng(),
                ))
                .unwrap();
                let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
                let (_, only) = parsed.recipients().next().unwrap();
                parsed.received_message(only).unwrap()
            } else {
                block_on(recent::sealed_sender_encrypt_from_usmc(
                    &recent_address(RECIPIENT_UUID, 2),
                    &content,
                    &store,
                    &mut recent_rng(),
                ))
                .unwrap()
            };

            let before = bob.store.sessions.clone();
            assert!(matches!(
                sealed_sender_decrypt_with_policy(
                    &sealed,
                    &authority.trust_roots(),
                    NOW,
                    &bob_local(),
                    PqRequired,
                    &mut bob.store,
                    &mut rng(),
                ),
                Err(Error::PolicyViolation {
                    policy: PqRequired,
                    version: 3
                })
            ));
            assert_eq!(bob.store.sessions, before);
            let opened = sealed_sender_decrypt_with_policy(
                &sealed,
                &authority.trust_roots(),
                NOW,
                &bob_local(),
                V3Only,
                &mut bob.store,
                &mut rng(),
            )
            .unwrap();
            assert_eq!(opened.decrypted.plaintext, *text);
            assert_eq!(opened.sender.sender_uuid(), SENDER_UUID);
            assert_eq!(opened.sender.sender_e164(), Some("+15550000002"));
            assert_eq!(opened.decrypted.kyber_pre_key_id, None);
        }
    }
}

/// Forged, expired, misdirected and corrupted envelopes are rejected, and a rejected
/// envelope never touches the session store.
mod hostile {
    use super::*;
    use crate::error::Error;

    fn content(
        authority: &Authority,
        sender: &native::IdentityKeyPair,
    ) -> UnidentifiedSenderMessageContent {
        UnidentifiedSenderMessageContent::new(
            ContentType::Message,
            authority.issue(SENDER_UUID, *sender.public_key(), 1),
            b"secret".to_vec(),
            ContentHint::Default,
            Some(vec![3; 16]),
        )
    }

    fn sealed_v2(
        authority: &Authority,
        sender: &native::IdentityKeyPair,
        recipient: &native::IdentityKeyPair,
    ) -> Vec<u8> {
        let sent = sealed_sender_multi_recipient_encrypt(
            &[MultiRecipient {
                service_id: ServiceId::aci([1; 16]),
                identity_key: *recipient.identity_key(),
                devices: vec![(1.into(), 1)],
            }],
            &[],
            &content(authority, sender),
            sender,
            &mut rng(),
        )
        .unwrap();
        let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
        let (_, only) = parsed.recipients().next().unwrap();
        parsed.received_message(only).unwrap()
    }

    fn sealed_v1(
        authority: &Authority,
        sender: &native::IdentityKeyPair,
        recipient: &native::IdentityKeyPair,
    ) -> Vec<u8> {
        sealed_sender_encrypt_from_usmc(
            recipient.identity_key(),
            &content(authority, sender),
            sender,
            &mut rng(),
        )
        .unwrap()
    }

    fn parties() -> (Authority, native::IdentityKeyPair, native::IdentityKeyPair) {
        (
            Authority::new(),
            native::IdentityKeyPair::generate(&mut rng()),
            native::IdentityKeyPair::generate(&mut rng()),
        )
    }

    #[test]
    fn every_truncation_is_rejected() {
        let (authority, sender, recipient) = parties();
        for sealed in [
            sealed_v1(&authority, &sender, &recipient),
            sealed_v2(&authority, &sender, &recipient),
        ] {
            for len in 0..sealed.len() {
                assert!(
                    sealed_sender_decrypt_to_usmc(&sealed[..len], &recipient).is_err(),
                    "version {:#x} truncated to {len}",
                    sealed[0]
                );
            }
        }
    }

    /// The version byte is left to `unknown_versions_are_rejected`: its low nibble only
    /// says what the sender supports, and major 0 is an accepted alias of v1.
    #[test]
    fn every_bit_flip_is_rejected() {
        let (authority, sender, recipient) = parties();
        for sealed in [
            sealed_v1(&authority, &sender, &recipient),
            sealed_v2(&authority, &sender, &recipient),
        ] {
            for index in 1..sealed.len() {
                for bit in 0..8 {
                    let mut flipped = sealed.clone();
                    flipped[index] ^= 1 << bit;
                    assert!(
                        sealed_sender_decrypt_to_usmc(&flipped, &recipient).is_err(),
                        "version {:#x} byte {index} bit {bit}",
                        sealed[0]
                    );
                }
            }
        }
    }

    #[test]
    fn envelopes_for_someone_else_are_rejected() {
        let (authority, sender, recipient) = parties();
        let bystander = native::IdentityKeyPair::generate(&mut rng());
        for sealed in [
            sealed_v1(&authority, &sender, &recipient),
            sealed_v2(&authority, &sender, &recipient),
        ] {
            assert!(sealed_sender_decrypt_to_usmc(&sealed, &bystander).is_err());
        }
    }

    /// A valid certificate of someone else does not let an attacker speak in their name.
    #[test]
    fn borrowed_certificates_are_rejected() {
        let (authority, victim, recipient) = parties();
        let attacker = native::IdentityKeyPair::generate(&mut rng());
        let borrowed = content(&authority, &victim);
        let v1 = sealed_sender_encrypt_from_usmc(
            recipient.identity_key(),
            &borrowed,
            &attacker,
            &mut rng(),
        )
        .unwrap();
        assert!(matches!(
            sealed_sender_decrypt_to_usmc(&v1, &recipient),
            Err(Error::InvalidSealedSender(_))
        ));
        let sent = sealed_sender_multi_recipient_encrypt(
            &[MultiRecipient {
                service_id: ServiceId::aci([1; 16]),
                identity_key: *recipient.identity_key(),
                devices: vec![(1.into(), 1)],
            }],
            &[],
            &borrowed,
            &attacker,
            &mut rng(),
        )
        .unwrap();
        let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
        let v2 = parsed
            .received_message(parsed.recipients().next().unwrap().1)
            .unwrap();
        assert!(matches!(
            sealed_sender_decrypt_to_usmc(&v2, &recipient),
            Err(Error::InvalidSealedSender(_))
        ));
    }

    #[test]
    fn unknown_versions_are_rejected() {
        let (authority, sender, recipient) = parties();
        let mut sealed = sealed_v1(&authority, &sender, &recipient);
        for version in [0x31, 0x44, 0xf1] {
            sealed[0] = version;
            assert!(matches!(
                sealed_sender_decrypt_to_usmc(&sealed, &recipient),
                Err(Error::UnknownSealedSenderVersion(_))
            ));
        }
        assert!(sealed_sender_decrypt_to_usmc(&[], &recipient).is_err());
    }

    struct Pair {
        authority: Authority,
        alice: Native,
        bob: Native,
    }

    fn pair() -> Pair {
        let mut alice = Native::generate(SENDER_UUID, 1);
        let bob = Native::generate(RECIPIENT_UUID, 2);
        alice.start_session(&bob.address(), &bob.bundle()).unwrap();
        Pair {
            authority: Authority::new(),
            alice,
            bob,
        }
    }

    fn seal(pair: &mut Pair, certificate: &SenderCertificate) -> Vec<u8> {
        sealed_sender_encrypt(
            &native_addr(&pair.bob.address()),
            certificate,
            b"hello",
            ContentHint::Default,
            None,
            &mut pair.alice.store,
            &mut rng(),
        )
        .unwrap()
    }

    fn alice_certificate(pair: &Pair) -> SenderCertificate {
        let identity = pair.alice.store.get_identity_key_pair().unwrap();
        pair.authority.issue(SENDER_UUID, *identity.public_key(), 1)
    }

    fn bob_local() -> LocalAddress {
        LocalAddress::new(aci(RECIPIENT_UUID), None, 2.into())
    }

    fn open(
        pair: &mut Pair,
        sealed: &[u8],
        roots: &TrustRoots,
        now: u64,
        local: &LocalAddress,
    ) -> crate::error::Result<Vec<u8>> {
        sealed_sender_decrypt(sealed, roots, now, local, &mut pair.bob.store, &mut rng())
            .map(|result| result.plaintext)
    }

    fn bob_state(pair: &Pair) -> (Vec<(String, Vec<u8>)>, Vec<u32>) {
        let mut sessions: Vec<_> = pair
            .bob
            .store
            .sessions
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        sessions.sort();
        let mut pre_keys: Vec<_> = pair.bob.store.pre_keys.keys().copied().collect();
        pre_keys.sort();
        (sessions, pre_keys)
    }

    #[test]
    fn invalid_certificates_leave_the_store_untouched() {
        let mut pair = pair();
        let certificate = alice_certificate(&pair);
        let sealed = seal(&mut pair, &certificate);
        let before = bob_state(&pair);

        let roots = pair.authority.trust_roots();
        let foreign = Authority::new().trust_roots();
        assert!(matches!(
            open(&mut pair, &sealed, &roots, EXPIRATION + 1, &bob_local()),
            Err(Error::InvalidCertificate("sender certificate expired"))
        ));
        assert!(matches!(
            open(&mut pair, &sealed, &foreign, NOW, &bob_local()),
            Err(Error::InvalidCertificate(_))
        ));
        assert!(matches!(
            open(
                &mut pair,
                &sealed,
                &TrustRoots::default(),
                NOW,
                &bob_local()
            ),
            Err(Error::InvalidCertificate(_))
        ));
        assert_eq!(bob_state(&pair), before);

        assert_eq!(
            open(&mut pair, &sealed, &roots, NOW, &bob_local()).unwrap(),
            b"hello"
        );
        assert_ne!(bob_state(&pair), before);
    }

    #[test]
    fn envelopes_from_this_very_device_are_refused() {
        let mut pair = pair();
        let certificate = alice_certificate(&pair);
        let sealed = seal(&mut pair, &certificate);
        let roots = pair.authority.trust_roots();
        let same_device = LocalAddress::new(aci(SENDER_UUID), None, 1.into());
        assert!(matches!(
            open(&mut pair, &sealed, &roots, NOW, &same_device),
            Err(Error::SealedSenderSelfSend)
        ));
        let sibling_device = LocalAddress {
            device_id: 2.into(),
            ..same_device
        };
        assert_eq!(
            open(&mut pair, &sealed, &roots, NOW, &sibling_device).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn envelopes_from_this_very_device_are_refused_under_any_policy() {
        use crate::sealed_sender::sealed_sender_decrypt_with_policy;
        let mut pair = pair();
        let identity = pair.alice.store.get_identity_key_pair().unwrap();
        let certificate = SenderCertificate::issue(
            aci(SENDER_UUID),
            Some("+15550000001".to_string()),
            *identity.public_key(),
            1.into(),
            EXPIRATION,
            pair.authority.server_certificate.clone(),
            &pair.authority.server.private_key,
            &mut rng(),
        )
        .unwrap();
        let sealed = seal(&mut pair, &certificate);
        let roots = pair.authority.trust_roots();
        let before = bob_state(&pair);
        let same_number = LocalAddress::new(
            aci(RECIPIENT_UUID),
            Some("+15550000001".to_string()),
            1.into(),
        );
        for policy in [
            native::ProtocolPolicy::V3Only,
            native::ProtocolPolicy::PqRequired,
        ] {
            assert!(matches!(
                sealed_sender_decrypt_with_policy(
                    &sealed,
                    &roots,
                    NOW,
                    &same_number,
                    policy,
                    &mut pair.bob.store,
                    &mut rng(),
                ),
                Err(Error::SealedSenderSelfSend)
            ));
        }
        assert_eq!(bob_state(&pair), before);
    }

    #[test]
    fn the_local_address_recognises_only_its_own_device() {
        let authority = Authority::new();
        let key = native::KeyPair::generate(&mut rng()).public_key;
        let certificate = SenderCertificate::issue(
            aci(SENDER_UUID),
            Some("+15550000001".to_string()),
            key,
            1.into(),
            EXPIRATION,
            authority.server_certificate.clone(),
            &authority.server.private_key,
            &mut rng(),
        )
        .unwrap();
        let sender = certificate
            .validated(&authority.trust_roots(), NOW)
            .unwrap();
        let local = |uuid: &str, e164: Option<&str>, device: u32| {
            LocalAddress::new(aci(uuid), e164.map(str::to_string), device.into())
        };
        assert!(local(SENDER_UUID, None, 1).is_sender(&sender));
        assert!(local(RECIPIENT_UUID, Some("+15550000001"), 1).is_sender(&sender));
        assert!(!local(SENDER_UUID, None, 2).is_sender(&sender));
        assert!(!local(SENDER_UUID, Some("+15550000001"), 2).is_sender(&sender));
        assert!(!local(RECIPIENT_UUID, None, 1).is_sender(&sender));
        assert!(!local(RECIPIENT_UUID, Some("+15550000009"), 1).is_sender(&sender));
    }

    /// Opening an envelope yields its certificate unvalidated; the sender it names is
    /// reachable only through `validated`, which a forged, expired, revoked or unknown
    /// certificate never passes.
    #[test]
    fn unvalidated_senders_are_unreachable() {
        use crate::sealed_sender::sealed_sender_decrypt_with_policy;
        let mut pair = pair();
        let identity = pair.alice.store.get_identity_key_pair().unwrap();
        let impostor = Authority::new();
        let forged = SenderCertificate::issue(
            aci(SENDER_UUID),
            None,
            *identity.public_key(),
            1.into(),
            EXPIRATION,
            pair.authority.server_certificate.clone(),
            &impostor.server.private_key,
            &mut rng(),
        )
        .unwrap();
        let sealed = seal(&mut pair, &forged);
        let bob_identity = pair.bob.store.get_identity_key_pair().unwrap();
        let content = sealed_sender_decrypt_to_usmc(&sealed, &bob_identity).unwrap();
        let roots = pair.authority.trust_roots();
        assert!(content.sender().validated(&roots, NOW).is_err());

        let genuine = alice_certificate(&pair);
        let sealed = seal(&mut pair, &genuine);
        let content = sealed_sender_decrypt_to_usmc(&sealed, &bob_identity).unwrap();
        for (roots, now) in [
            (roots.clone(), EXPIRATION + 1),
            (roots.clone().with_revoked_key_id(42), NOW),
            (impostor.trust_roots(), NOW),
        ] {
            assert!(content.sender().validated(&roots, now).is_err());
        }

        let before = bob_state(&pair);
        for (roots, now) in [
            (roots.clone(), EXPIRATION + 1),
            (roots.clone().with_revoked_key_id(42), NOW),
            (impostor.trust_roots(), NOW),
        ] {
            assert!(matches!(
                sealed_sender_decrypt_with_policy(
                    &sealed,
                    &roots,
                    now,
                    &bob_local(),
                    native::ProtocolPolicy::V3Only,
                    &mut pair.bob.store,
                    &mut rng(),
                ),
                Err(Error::InvalidCertificate(_))
            ));
        }
        assert_eq!(bob_state(&pair), before);
    }

    #[test]
    fn non_session_contents_are_left_to_the_caller() {
        let mut pair = pair();
        let certificate = alice_certificate(&pair);
        let bob_identity = pair.bob.store.get_identity_key_pair().unwrap();
        let alice_identity = pair.alice.store.get_identity_key_pair().unwrap();
        let sealed = sealed_sender_encrypt_from_usmc(
            bob_identity.identity_key(),
            &UnidentifiedSenderMessageContent::new(
                ContentType::SenderKeyMessage,
                certificate,
                vec![0x33; 40],
                ContentHint::Resendable,
                Some(vec![1; 32]),
            ),
            &alice_identity,
            &mut rng(),
        )
        .unwrap();
        let roots = pair.authority.trust_roots();
        assert!(matches!(
            open(&mut pair, &sealed, &roots, NOW, &bob_local()),
            Err(Error::InvalidMessage(_))
        ));
        let content = sealed_sender_decrypt_to_usmc(&sealed, &bob_identity).unwrap();
        assert_eq!(content.content_type(), ContentType::SenderKeyMessage);
        content.sender().validated(&roots, NOW).unwrap();
    }

    #[test]
    fn multi_recipient_encrypt_refuses_unroutable_recipients() {
        let (authority, sender, recipient) = parties();
        let content = content(&authority, &sender);
        let with_devices = |devices: Vec<(native::DeviceId, u16)>| {
            sealed_sender_multi_recipient_encrypt(
                &[MultiRecipient {
                    service_id: ServiceId::aci([1; 16]),
                    identity_key: *recipient.identity_key(),
                    devices,
                }],
                &[],
                &content,
                &sender,
                &mut rng(),
            )
        };
        for devices in [
            vec![],
            vec![(0.into(), 1)],
            vec![(128.into(), 1)],
            vec![(1.into(), 0x4000)],
        ] {
            assert!(matches!(
                with_devices(devices),
                Err(Error::InvalidArgument(_))
            ));
        }
    }

    fn sent_header(recipients: &[(u8, &[(u8, u16)])]) -> Vec<u8> {
        let mut out = vec![0x23, recipients.len() as u8];
        for (kind, devices) in recipients {
            out.push(*kind);
            out.extend_from_slice(&[0xab; 16]);
            if devices.is_empty() {
                out.push(0);
                continue;
            }
            for (index, (device, registration_id)) in devices.iter().enumerate() {
                let more = if index + 1 < devices.len() { 0x8000 } else { 0 };
                out.push(*device);
                out.extend_from_slice(&(registration_id | more).to_be_bytes());
            }
            out.extend_from_slice(&[0xcd; 48]);
        }
        out
    }

    fn with_shared(mut header: Vec<u8>) -> Vec<u8> {
        header.extend_from_slice(&[0x09; 32 + 40]);
        header
    }

    #[test]
    fn sent_message_parser_agrees_with_the_oracle_on_hostile_layouts() {
        let valid = with_shared(sent_header(&[(0, &[(1, 5), (2, 6)]), (1, &[])]));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("valid", valid.clone()),
            ("empty", vec![]),
            ("unknown version", {
                let mut bad = valid.clone();
                bad[0] = 0x24;
                bad
            }),
            (
                "unknown service id kind",
                with_shared(sent_header(&[(2, &[(1, 5)])])),
            ),
            ("device id 0 after devices", {
                let mut bad = sent_header(&[(0, &[(1, 5)])]);
                let at = 2 + 17 + 1;
                bad[at] |= 0x80;
                bad.splice(at + 2..at + 2, [0u8]);
                with_shared(bad)
            }),
            (
                "duplicate excluded",
                with_shared(sent_header(&[(0, &[]), (0, &[])])),
            ),
            (
                "excluded then included",
                with_shared(sent_header(&[(0, &[]), (0, &[(1, 5)])])),
            ),
            (
                "included twice",
                with_shared(sent_header(&[(0, &[(1, 5)]), (0, &[(2, 6)])])),
            ),
            ("no shared part", sent_header(&[(0, &[(1, 5)])])),
            ("count larger than list", {
                let mut bad = valid.clone();
                bad[1] = 200;
                bad
            }),
            (
                "overlong count",
                vec![0x23, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            ),
        ];
        for (name, data) in cases {
            let ours = SealedSenderV2SentMessage::parse(&data);
            let theirs = recent::SealedSenderV2SentMessage::parse(&data);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{name}");
            if let (Ok(ours), Ok(theirs)) = (ours, theirs) {
                assert_eq!(ours.recipients().count(), theirs.recipients.len(), "{name}");
                for ((_, recipient), (_, their_recipient)) in
                    ours.recipients().zip(theirs.recipients.iter())
                {
                    assert_eq!(
                        recipient.devices.len(),
                        their_recipient.devices.len(),
                        "{name}"
                    );
                }
            }
        }
        for len in 0..valid.len() {
            assert_eq!(
                SealedSenderV2SentMessage::parse(&valid[..len]).is_ok(),
                recent::SealedSenderV2SentMessage::parse(&valid[..len]).is_ok(),
                "truncated to {len}"
            );
        }
    }
}
