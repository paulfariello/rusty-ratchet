//! Backup key derivation and the archive cipher against libsignal v0.109.3's account-keys and
//! message-backup crates.

use std::io::{Cursor, Read, Write};

use libsignal_account_keys as oracle_keys;
use libsignal_core::Aci as OracleAci;
use libsignal_message_backup::backup::Purpose;
use libsignal_message_backup::export;
use libsignal_message_backup::frame::CursorFactory;
use libsignal_message_backup::key::MessageBackupKey as OracleMessageBackupKey;
use libsignal_message_backup::proto::backup as proto;
use libsignal_message_backup::BackupReader;
use protobuf::Message as _;
use rand::RngExt;

use crate as native;

fn assert_derivation_matches(key: [u8; 32], uuid: [u8; 16]) {
    let native_key = native::BackupKey::from_bytes(key);
    let native_id = native_key.backup_id(&native::Aci::from_uuid_bytes(uuid));
    let native_derived = native::MessageBackupKey::derive(&native_key, &native_id);

    let oracle_key = oracle_keys::BackupKey::<1>(key);
    let oracle_id = oracle_key.derive_backup_id(&OracleAci::from_uuid_bytes(uuid));
    let oracle_derived = OracleMessageBackupKey::derive(&oracle_key, &oracle_id, None);

    assert_eq!(native_id.as_bytes(), &oracle_id.0);
    assert_eq!(native_derived.hmac_key(), &oracle_derived.hmac_key);
    assert_eq!(native_derived.aes_key(), &oracle_derived.aes_key);
}

#[test]
fn random_keys_and_acis_match_libsignal() {
    let mut rng = rand::rng();
    for _ in 0..256 {
        assert_derivation_matches(rng.random(), rng.random());
    }
}

#[test]
fn edge_keys_match_libsignal() {
    assert_derivation_matches([0; 32], [0; 16]);
    assert_derivation_matches([0xff; 32], [0xff; 16]);
}

struct Keys {
    native: native::MessageBackupKey,
    oracle: OracleMessageBackupKey,
}

fn random_keys() -> Keys {
    let mut rng = rand::rng();
    let key: [u8; 32] = rng.random();
    let uuid: [u8; 16] = rng.random();
    let native_key = native::BackupKey::from_bytes(key);
    let native_id = native_key.backup_id(&native::Aci::from_uuid_bytes(uuid));
    let oracle_key = oracle_keys::BackupKey::<1>(key);
    let oracle_id = oracle_key.derive_backup_id(&OracleAci::from_uuid_bytes(uuid));
    Keys {
        native: native::MessageBackupKey::derive(&native_key, &native_id),
        oracle: OracleMessageBackupKey::derive(&oracle_key, &oracle_id, None),
    }
}

const SENT_AT: u64 = 1_766_000_000_000;

fn frame(item: impl Into<proto::frame::Item>) -> proto::Frame {
    proto::Frame {
        item: Some(item.into()),
        ..Default::default()
    }
}

fn text(body: &str) -> proto::chat_item::Item {
    proto::StandardMessage {
        text: Some(proto::Text {
            body: body.into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
    .into()
}

fn incoming(chat: u64, author: u64, sent_at: u64, read: bool, body: &str) -> proto::Frame {
    frame(proto::ChatItem {
        chatId: chat,
        authorId: author,
        dateSent: sent_at,
        directionalDetails: Some(
            proto::chat_item::IncomingMessageDetails {
                dateReceived: sent_at + 900,
                dateServerSent: Some(sent_at + 400),
                read,
                sealedSender: true,
                ..Default::default()
            }
            .into(),
        ),
        item: Some(text(body)),
        ..Default::default()
    })
}

fn outgoing(chat: u64, me: u64, to: &[u64], sent_at: u64, body: &str) -> proto::Frame {
    let send_status = to
        .iter()
        .map(|recipient| proto::SendStatus {
            recipientId: *recipient,
            timestamp: sent_at + 1_000,
            deliveryStatus: Some(proto::send_status::DeliveryStatus::Read(
                proto::send_status::Read {
                    sealedSender: true,
                    ..Default::default()
                },
            )),
            ..Default::default()
        })
        .collect();
    frame(proto::ChatItem {
        chatId: chat,
        authorId: me,
        dateSent: sent_at,
        directionalDetails: Some(
            proto::chat_item::OutgoingMessageDetails {
                sendStatus: send_status,
                dateReceived: sent_at,
                ..Default::default()
            }
            .into(),
        ),
        item: Some(text(body)),
        ..Default::default()
    })
}

/// A small made-up account: one contact, one group with them, a chat with each.
fn frames() -> Vec<proto::Frame> {
    let mut rng = rand::rng();
    let (me, contact, group, contact_chat, group_chat) = (1, 2, 3, 10, 11);
    let contact_aci: [u8; 16] = rng.random();
    let own_aci: [u8; 16] = rng.random();
    let member = |aci: [u8; 16], role: proto::group::member::Role| proto::group::Member {
        userId: aci.to_vec(),
        role: role.into(),
        joinedAtVersion: 1,
        ..Default::default()
    };
    let access = proto::group::access_control::AccessRequired::MEMBER;
    vec![
        frame(proto::AccountData {
            profileKey: rng.random::<[u8; 32]>().to_vec(),
            givenName: "Oracle".into(),
            familyName: "Account".into(),
            accountSettings: Some(proto::account_data::AccountSettings {
                readReceipts: true,
                phoneNumberSharingMode: proto::account_data::PhoneNumberSharingMode::NOBODY.into(),
                defaultSentMediaQuality: proto::account_data::SentMediaQuality::HIGH.into(),
                appTheme: proto::account_data::AppTheme::DARK.into(),
                callsUseLessDataSetting: proto::account_data::CallsUseLessDataSetting::NEVER.into(),
                unreadBadgeType:
                    proto::account_data::account_settings::UnreadBadgeType::UNREAD_CHATS.into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }),
        frame(proto::Recipient {
            id: me,
            destination: Some(proto::recipient::Destination::Self_(Default::default())),
            ..Default::default()
        }),
        frame(proto::Recipient {
            id: contact,
            destination: Some(
                proto::Contact {
                    aci: Some(contact_aci.to_vec()),
                    profileKey: Some(rng.random::<[u8; 32]>().to_vec()),
                    profileSharing: true,
                    profileGivenName: Some("Made-up".into()),
                    registration: Some(
                        proto::contact::Registration::Registered(Default::default()),
                    ),
                    ..Default::default()
                }
                .into(),
            ),
            ..Default::default()
        }),
        frame(proto::Recipient {
            id: group,
            destination: Some(
                proto::Group {
                    masterKey: rng.random::<[u8; 32]>().to_vec(),
                    whitelisted: true,
                    snapshot: Some(proto::group::GroupSnapshot {
                        title: Some(proto::group::GroupAttributeBlob {
                            content: Some(proto::group::group_attribute_blob::Content::Title(
                                "Invented group".into(),
                            )),
                            ..Default::default()
                        })
                        .into(),
                        accessControl: Some(proto::group::AccessControl {
                            attributes: access.into(),
                            members: access.into(),
                            addFromInviteLink:
                                proto::group::access_control::AccessRequired::UNSATISFIABLE.into(),
                            memberLabel: access.into(),
                            ..Default::default()
                        })
                        .into(),
                        version: 3,
                        members: vec![
                            member(own_aci, proto::group::member::Role::ADMINISTRATOR),
                            member(contact_aci, proto::group::member::Role::DEFAULT),
                        ],
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                }
                .into(),
            ),
            ..Default::default()
        }),
        frame(proto::Chat {
            id: contact_chat,
            recipientId: contact,
            expireTimerVersion: 1,
            ..Default::default()
        }),
        frame(proto::Chat {
            id: group_chat,
            recipientId: group,
            expireTimerVersion: 1,
            ..Default::default()
        }),
        incoming(contact_chat, contact, SENT_AT, true, "first made-up line"),
        outgoing(contact_chat, me, &[contact], SENT_AT + 60_000, "a reply"),
        incoming(
            group_chat,
            contact,
            SENT_AT + 120_000,
            false,
            "to the group",
        ),
        outgoing(group_chat, me, &[contact], SENT_AT + 180_000, "group reply"),
    ]
}

fn frames_bytes() -> Vec<u8> {
    frames_bytes_with(frames())
}

fn frames_bytes_with(frames: Vec<proto::Frame>) -> Vec<u8> {
    let info = proto::BackupInfo {
        version: 1,
        backupTimeMs: SENT_AT + 3_600_000,
        mediaRootBackupKey: rand::rng().random::<[u8; 32]>().to_vec(),
        ..Default::default()
    };
    let mut bytes = info.write_length_delimited_to_bytes().unwrap();
    for frame in frames {
        frame.write_length_delimited_to_vec(&mut bytes).unwrap();
    }
    bytes
}

/// Gzip, then zero padding as Android writes it: at least one byte, and at least 64 KiB in all.
fn gzip_and_pad(frames: &[u8]) -> Vec<u8> {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(frames).unwrap();
    let mut padded = gzip.finish().unwrap();
    let len = (padded.len() + rand::rng().random_range(1..4096)).max(64 << 10);
    padded.resize(len, 0);
    padded
}

fn libsignal_validates(keys: &Keys, archive: &[u8]) -> Result<(), String> {
    futures::executor::block_on(async {
        let read = BackupReader::new_encrypted_compressed(
            &keys.oracle,
            CursorFactory::new(archive),
            Purpose::DeviceTransfer,
        )
        .await
        .map_err(|err| err.to_string())?
        .validate_all()
        .await;
        assert!(read.found_unknown_fields.is_empty());
        read.result.map_err(|err| err.to_string())
    })
}

#[test]
fn libsignal_validates_sealed_archives() {
    let keys = random_keys();
    let mut archive = Vec::new();
    let iv = rand::rng().random();
    native::seal(
        &keys.native,
        &iv,
        &gzip_and_pad(&frames_bytes())[..],
        &mut archive,
    )
    .unwrap();
    libsignal_validates(&keys, &archive).unwrap();

    let last = archive.len() - 1;
    archive[last] ^= 1;
    assert!(libsignal_validates(&keys, &archive).is_err());
}

#[test]
fn libsignal_checks_the_frames_of_sealed_archives() {
    let keys = random_keys();
    let mut frames = frames();
    frames.push(incoming(99, 2, SENT_AT + 240_000, true, "to no chat"));
    let mut archive = Vec::new();
    let iv = rand::rng().random();
    let plaintext = gzip_and_pad(&frames_bytes_with(frames));
    native::seal(&keys.native, &iv, &plaintext[..], &mut archive).unwrap();
    let err = libsignal_validates(&keys, &archive).unwrap_err();
    assert!(err.contains("99"), "{err}");
}

#[test]
fn libsignal_refuses_archives_sealed_under_another_key() {
    let keys = random_keys();
    let mut archive = Vec::new();
    let iv = rand::rng().random();
    native::seal(
        &keys.native,
        &iv,
        &gzip_and_pad(&frames_bytes())[..],
        &mut archive,
    )
    .unwrap();
    assert!(libsignal_validates(&random_keys(), &archive).is_err());
}

fn libsignal_archive(keys: &Keys, iv: [u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let mut ciphertext = plaintext.to_vec();
    export::aes_cbc_encrypt(&keys.oracle.aes_key, &iv, &mut ciphertext);
    let mac = export::hmac_checksum(&keys.oracle.hmac_key, &iv, &ciphertext);
    let mut archive = iv.to_vec();
    archive.extend_from_slice(&ciphertext);
    archive.extend_from_slice(&mac);
    archive
}

fn open(keys: &Keys, archive: Vec<u8>) -> Vec<u8> {
    let authenticated = native::authenticate(&keys.native, Cursor::new(archive)).unwrap();
    let mut plaintext = Vec::new();
    native::Decryptor::new(authenticated)
        .read_to_end(&mut plaintext)
        .unwrap();
    plaintext
}

#[test]
fn libsignal_archives_open_to_their_gzip_stream() {
    let keys = random_keys();
    let mut padded = export::gzip_compress(futures::io::Cursor::new(frames_bytes()));
    export::pad_gzipped_bucketed(&mut padded);
    let archive = libsignal_archive(&keys, rand::rng().random(), &padded);
    assert_eq!(open(&keys, archive), padded);
}

#[test]
fn seal_and_libsignal_write_the_same_bytes() {
    let mut rng = rand::rng();
    for len in [0, 1, 15, 16, 17, 4096, 65_535, 65_536, 65_537, 200_003] {
        let keys = random_keys();
        let iv = rng.random();
        let mut plaintext = vec![0u8; len];
        rng.fill(&mut plaintext[..]);
        let expected = libsignal_archive(&keys, iv, &plaintext);
        let mut sealed = Vec::new();
        native::seal(&keys.native, &iv, &plaintext[..], &mut sealed).unwrap();
        assert_eq!(sealed, expected, "{len}");
        assert_eq!(open(&keys, expected), plaintext, "{len}");
    }
}
