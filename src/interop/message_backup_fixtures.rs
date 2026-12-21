//! Message backup fixtures for link and sync importers, checked against libsignal v0.109.3's
//! validator. Regenerate them only on purpose.
//!
//! - `sample.frames` holds the plaintext frames of a synthetic export: the validator accepting it
//!   shows such exports are archives Signal accepts.
//! - `oracle-archive.bin` is a rich archive built here with libsignal's own types and export
//!   helpers; `oracle-archive.json` holds the key and ACI it is encrypted for. An importer
//!   checks its own reader against it. `RR_REGENERATE_FIXTURES=1` rewrites both.
//!
//! Every value is made up.

use futures::executor::block_on;
use libsignal_account_keys as oracle_keys;
use libsignal_core::Aci as OracleAci;
use libsignal_message_backup::backup::Purpose;
use libsignal_message_backup::export;
use libsignal_message_backup::frame::CursorFactory;
use libsignal_message_backup::key::MessageBackupKey as OracleMessageBackupKey;
use libsignal_message_backup::proto::backup as proto;
use libsignal_message_backup::BackupReader;
use protobuf::Message as _;

use proto::chat_item::Item as Content;
use proto::chat_update_message::Update;
use proto::frame::Item as FrameItem;
use proto::recipient::Destination;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/fixtures/message_backup/");
const SAMPLE_FRAMES: &[u8] = include_bytes!("../fixtures/message_backup/sample.frames");

const ACCOUNT_ACI: &str = "5e1f0c2a-7b3d-4c8e-9f60-1a2b3c4d5e6f";
const BACKUP_KEY: [u8; 32] = [0x5c; 32];
const IV: [u8; 16] = [0x1d; 16];
const T0: u64 = 1_766_000_000_000;
const BACKUP_TIME: u64 = T0 + 86_400_000;
const MINUTE: u64 = 60_000;

const ME: u64 = 1;
const FULL: u64 = 2;
const BLOCKED: u64 = 3;
const PNI_ONLY: u64 = 4;
const NUMBER_ONLY: u64 = 5;
const GROUP: u64 = 6;
const LIST: u64 = 7;
const RELEASE_NOTES: u64 = 8;
const CALL_LINK: u64 = 9;
const DELETED: u64 = 10;
const INVITING_GROUP: u64 = 11;

const FULL_CHAT: u64 = 20;
const BLOCKED_CHAT: u64 = 21;
const PNI_CHAT: u64 = 22;
const GROUP_CHAT: u64 = 23;
const RELEASE_NOTES_CHAT: u64 = 24;
const NOTE_TO_SELF: u64 = 25;

const WEEK_MS: u64 = 7 * 24 * 3_600_000;
/// An importer stores older transit pointers expired, without a request.
const EXPIRED_UPLOAD: u64 = BACKUP_TIME - 61 * 24 * 3_600_000;

fn validates(read: libsignal_message_backup::ReadResult<impl Sized>) -> Result<(), String> {
    assert!(
        read.found_unknown_fields.is_empty(),
        "{:?}",
        read.found_unknown_fields
    );
    read.result.map(|_| ()).map_err(|err| err.to_string())
}

#[test]
fn libsignal_validates_the_sample_frames() {
    let read = block_on(
        BackupReader::new_unencrypted(SAMPLE_FRAMES, Purpose::DeviceTransfer).validate_all(),
    );
    validates(read).unwrap();
}

fn uuid(seed: u8) -> [u8; 16] {
    let mut bytes = [seed; 16];
    bytes[6] = 0x40 | (seed & 0x0f);
    bytes[8] = 0x80 | (seed & 0x3f);
    bytes
}

fn account_aci() -> [u8; 16] {
    let hex: String = ACCOUNT_ACI.chars().filter(|c| *c != '-').collect();
    let mut bytes = [0; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    bytes
}

fn oracle_key() -> OracleMessageBackupKey {
    let key = oracle_keys::BackupKey::<1>(BACKUP_KEY);
    let id = key.derive_backup_id(&OracleAci::from_uuid_bytes(account_aci()));
    OracleMessageBackupKey::derive(&key, &id, None)
}

fn frame(item: FrameItem) -> proto::Frame {
    proto::Frame {
        item: Some(item),
        ..Default::default()
    }
}

fn recipient(id: u64, destination: Destination) -> proto::Frame {
    frame(FrameItem::Recipient(proto::Recipient {
        id,
        destination: Some(destination),
        ..Default::default()
    }))
}

fn chat(id: u64, recipient: u64) -> proto::Chat {
    proto::Chat {
        id,
        recipientId: recipient,
        expireTimerVersion: 1,
        ..Default::default()
    }
}

fn plain(body: &str) -> proto::Text {
    proto::Text {
        body: body.into(),
        ..Default::default()
    }
}

fn standard(body: &str) -> Content {
    Content::StandardMessage(standard_message(body))
}

fn standard_message(body: &str) -> proto::StandardMessage {
    proto::StandardMessage {
        text: Some(plain(body)).into(),
        ..Default::default()
    }
}

fn incoming_details(sent_at: u64, read: bool) -> proto::chat_item::DirectionalDetails {
    proto::chat_item::IncomingMessageDetails {
        dateReceived: sent_at + 900,
        dateServerSent: Some(sent_at + 400),
        read,
        sealedSender: true,
        ..Default::default()
    }
    .into()
}

fn status(
    recipient: u64,
    sent_at: u64,
    status: proto::send_status::DeliveryStatus,
) -> proto::SendStatus {
    proto::SendStatus {
        recipientId: recipient,
        timestamp: sent_at + 1_000,
        deliveryStatus: Some(status),
        ..Default::default()
    }
}

fn outgoing_details(
    statuses: Vec<proto::SendStatus>,
    sent_at: u64,
) -> proto::chat_item::DirectionalDetails {
    proto::chat_item::OutgoingMessageDetails {
        sendStatus: statuses,
        dateReceived: sent_at + 200,
        ..Default::default()
    }
    .into()
}

fn read_by(recipient: u64, sent_at: u64) -> proto::SendStatus {
    status(
        recipient,
        sent_at,
        proto::send_status::DeliveryStatus::Read(proto::send_status::Read {
            sealedSender: true,
            ..Default::default()
        }),
    )
}

fn item(
    chat: u64,
    author: u64,
    sent_at: u64,
    details: proto::chat_item::DirectionalDetails,
    content: Content,
) -> proto::ChatItem {
    proto::ChatItem {
        chatId: chat,
        authorId: author,
        dateSent: sent_at,
        directionalDetails: Some(details),
        item: Some(content),
        ..Default::default()
    }
}

fn incoming(chat: u64, author: u64, sent_at: u64, content: Content) -> proto::ChatItem {
    item(
        chat,
        author,
        sent_at,
        incoming_details(sent_at, true),
        content,
    )
}

fn directionless(chat: u64, author: u64, sent_at: u64, update: Update) -> proto::ChatItem {
    item(
        chat,
        author,
        sent_at,
        proto::chat_item::DirectionlessMessageDetails::default().into(),
        Content::UpdateMessage(proto::ChatUpdateMessage {
            update: Some(update),
            ..Default::default()
        }),
    )
}

fn transit_pointer(seed: u8, content_type: &str, uploaded_at: u64) -> proto::FilePointer {
    proto::FilePointer {
        contentType: Some(content_type.into()),
        fileName: Some(format!("invented-{seed}.bin")),
        width: Some(640),
        height: Some(480),
        caption: Some("an invented caption".into()),
        blurHash: Some("LEHV6nWB2yk8pyo0adR*.7kCMdnj".into()),
        locatorInfo: Some(proto::file_pointer::LocatorInfo {
            key: vec![seed; 64],
            integrityCheck: Some(
                proto::file_pointer::locator_info::IntegrityCheck::EncryptedDigest(vec![
                    seed ^ 0xff;
                    32
                ]),
            ),
            size: 12_345,
            transitCdnKey: Some(format!("invented-cdn-key-{seed}")),
            transitCdnNumber: Some(3),
            transitTierUploadTimestamp: Some(uploaded_at),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

/// Only on the media tier: an importer without backup credentials cannot fetch it.
fn media_tier_pointer(seed: u8) -> proto::FilePointer {
    proto::FilePointer {
        contentType: Some("image/jpeg".into()),
        locatorInfo: Some(proto::file_pointer::LocatorInfo {
            key: vec![seed; 64],
            integrityCheck: Some(
                proto::file_pointer::locator_info::IntegrityCheck::PlaintextHash(vec![seed; 32]),
            ),
            size: 2_048,
            mediaTierCdnNumber: Some(3),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

/// Uploaded to the transit tier, with a plaintext hash instead of the encrypted digest.
fn plaintext_hash_pointer(seed: u8, uploaded_at: u64) -> proto::FilePointer {
    proto::FilePointer {
        contentType: Some("audio/aac".into()),
        locatorInfo: Some(proto::file_pointer::LocatorInfo {
            key: vec![seed; 64],
            integrityCheck: Some(
                proto::file_pointer::locator_info::IntegrityCheck::PlaintextHash(vec![seed; 32]),
            ),
            size: 4_096,
            transitCdnKey: Some(format!("invented-cdn-key-{seed}")),
            transitCdnNumber: Some(2),
            transitTierUploadTimestamp: Some(uploaded_at),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn attachment(
    pointer: proto::FilePointer,
    flag: proto::message_attachment::Flag,
) -> proto::MessageAttachment {
    proto::MessageAttachment {
        pointer: Some(pointer).into(),
        flag: flag.into(),
        wasDownloaded: true,
        ..Default::default()
    }
}

fn reaction(emoji: &str, author: u64, sent_at: u64, order: u64) -> proto::Reaction {
    proto::Reaction {
        emoji: emoji.into(),
        authorId: author,
        sentTimestamp: sent_at,
        sortOrder: order,
        ..Default::default()
    }
}

fn styled(start: u32, length: u32, style: proto::body_range::Style) -> proto::BodyRange {
    proto::BodyRange {
        start,
        length,
        associatedValue: Some(proto::body_range::AssociatedValue::Style(style.into())),
        ..Default::default()
    }
}

fn contact(aci: Option<[u8; 16]>, pni: Option<[u8; 16]>, e164: Option<u64>) -> proto::Contact {
    proto::Contact {
        aci: aci.map(|a| a.to_vec()),
        pni: pni.map(|p| p.to_vec()),
        e164,
        registration: Some(proto::contact::Registration::Registered(Default::default())),
        ..Default::default()
    }
}

fn identity_key(seed: u8) -> Vec<u8> {
    let mut key = vec![0x05];
    key.extend_from_slice(&[seed; 32]);
    key
}

fn group_member(aci: [u8; 16], role: proto::group::member::Role) -> proto::group::Member {
    proto::group::Member {
        userId: aci.to_vec(),
        role: role.into(),
        joinedAtVersion: 1,
        ..Default::default()
    }
}

fn blob(content: proto::group::group_attribute_blob::Content) -> proto::group::GroupAttributeBlob {
    proto::group::GroupAttributeBlob {
        content: Some(content),
        ..Default::default()
    }
}

fn group() -> proto::Group {
    use proto::group::group_attribute_blob::Content;
    use proto::group::member::Role;
    let access = proto::group::access_control::AccessRequired::MEMBER;
    proto::Group {
        masterKey: vec![0x33; 32],
        whitelisted: true,
        snapshot: Some(proto::group::GroupSnapshot {
            title: Some(blob(Content::Title("Group B".into()))).into(),
            description: Some(blob(Content::DescriptionText("Made up for a test".into()))).into(),
            disappearingMessagesTimer: Some(blob(Content::DisappearingMessagesDuration(86_400)))
                .into(),
            accessControl: Some(proto::group::AccessControl {
                attributes: access.into(),
                members: access.into(),
                addFromInviteLink: proto::group::access_control::AccessRequired::UNSATISFIABLE
                    .into(),
                memberLabel: access.into(),
                ..Default::default()
            })
            .into(),
            version: 7,
            members: vec![
                group_member(account_aci(), Role::ADMINISTRATOR),
                group_member(uuid(FULL as u8), Role::DEFAULT),
            ],
            membersPendingProfileKey: vec![proto::group::MemberPendingProfileKey {
                member: Some(group_member(uuid(BLOCKED as u8), Role::DEFAULT)).into(),
                addedByUserId: account_aci().to_vec(),
                timestamp: T0 - MINUTE,
                ..Default::default()
            }],
            membersPendingAdminApproval: vec![proto::group::MemberPendingAdminApproval {
                userId: uuid(0x61).to_vec(),
                timestamp: T0 - MINUTE,
                ..Default::default()
            }],
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

/// A group that invited the account, which has not accepted yet.
fn inviting_group() -> proto::Group {
    use proto::group::group_attribute_blob::Content;
    use proto::group::member::Role;
    let access = proto::group::access_control::AccessRequired::MEMBER;
    proto::Group {
        masterKey: vec![0x34; 32],
        snapshot: Some(proto::group::GroupSnapshot {
            title: Some(blob(Content::Title("Invented invitation".into()))).into(),
            accessControl: Some(proto::group::AccessControl {
                attributes: access.into(),
                members: access.into(),
                addFromInviteLink: proto::group::access_control::AccessRequired::UNSATISFIABLE
                    .into(),
                memberLabel: access.into(),
                ..Default::default()
            })
            .into(),
            version: 2,
            members: vec![group_member(uuid(FULL as u8), Role::ADMINISTRATOR)],
            membersPendingProfileKey: vec![proto::group::MemberPendingProfileKey {
                member: Some(group_member(account_aci(), Role::DEFAULT)).into(),
                addedByUserId: uuid(FULL as u8).to_vec(),
                timestamp: T0 - MINUTE,
                ..Default::default()
            }],
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn account_data() -> proto::AccountData {
    use proto::account_data as account;
    proto::AccountData {
        profileKey: vec![0x44; 32],
        username: Some("invented.42".into()),
        usernameLink: Some(account::UsernameLink {
            entropy: vec![0x45; 32],
            serverId: uuid(0x46).to_vec(),
            color: account::username_link::Color::BLUE.into(),
            ..Default::default()
        })
        .into(),
        givenName: "Sample".into(),
        familyName: "Account".into(),
        accountSettings: Some(account::AccountSettings {
            readReceipts: true,
            phoneNumberSharingMode: account::PhoneNumberSharingMode::NOBODY.into(),
            defaultSentMediaQuality: account::SentMediaQuality::STANDARD.into(),
            appTheme: account::AppTheme::SYSTEM.into(),
            callsUseLessDataSetting: account::CallsUseLessDataSetting::NEVER.into(),
            unreadBadgeType: account::account_settings::UnreadBadgeType::UNREAD_CHATS.into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn recipients() -> Vec<proto::Frame> {
    let full = proto::Contact {
        username: Some("made_up.01".into()),
        blocked: false,
        profileKey: Some(vec![0x22; 32]),
        profileSharing: true,
        profileGivenName: Some("Invented".into()),
        profileFamilyName: Some("Person".into()),
        identityKey: Some(identity_key(0x23)),
        identityState: proto::contact::IdentityState::VERIFIED.into(),
        systemGivenName: "Made".into(),
        systemFamilyName: "Up".into(),
        ..contact(
            Some(uuid(FULL as u8)),
            Some(uuid(0x52)),
            Some(15_550_100_001),
        )
    };
    let blocked = proto::Contact {
        blocked: true,
        blockedAtTimestamp: T0 - MINUTE,
        profileGivenName: Some("Blocked".into()),
        identityKey: Some(identity_key(0x33)),
        identityState: proto::contact::IdentityState::UNVERIFIED.into(),
        ..contact(Some(uuid(BLOCKED as u8)), None, None)
    };
    let pni_only = proto::Contact {
        systemNickname: "Number contact".into(),
        ..contact(None, Some(uuid(0x54)), Some(15_550_100_004))
    };
    vec![
        recipient(ME, Destination::Self_(Default::default())),
        recipient(FULL, Destination::Contact(full)),
        recipient(BLOCKED, Destination::Contact(blocked)),
        recipient(PNI_ONLY, Destination::Contact(pni_only)),
        recipient(
            NUMBER_ONLY,
            Destination::Contact(contact(None, None, Some(15_550_100_005))),
        ),
        recipient(GROUP, Destination::Group(group())),
        recipient(
            LIST,
            Destination::DistributionList(proto::DistributionListItem {
                distributionId: uuid(0x70).to_vec(),
                item: Some(proto::distribution_list_item::Item::DistributionList(
                    proto::DistributionList {
                        name: "Invented list".into(),
                        allowReplies: true,
                        privacyMode: proto::distribution_list::PrivacyMode::ONLY_WITH.into(),
                        memberRecipientIds: vec![FULL],
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
        ),
        recipient(RELEASE_NOTES, Destination::ReleaseNotes(Default::default())),
        recipient(
            CALL_LINK,
            Destination::CallLink(proto::CallLink {
                rootKey: vec![0x90; 16],
                adminKey: Some(vec![0x91; 32]),
                name: "Invented call".into(),
                restrictions: proto::call_link::Restrictions::NONE.into(),
                expirationMs: BACKUP_TIME + WEEK_MS,
                ..Default::default()
            }),
        ),
        recipient(DELETED, Destination::DeletedContact(Default::default())),
        recipient(INVITING_GROUP, Destination::Group(inviting_group())),
    ]
}

fn chats() -> Vec<proto::Frame> {
    vec![
        frame(FrameItem::Chat(proto::Chat {
            expirationTimerMs: Some(WEEK_MS),
            expireTimerVersion: 3,
            pinnedOrder: Some(1),
            archived: true,
            muteUntilMs: Some(BACKUP_TIME + WEEK_MS),
            style: Some(proto::ChatStyle {
                wallpaper: Some(proto::chat_style::Wallpaper::WallpaperPreset(
                    proto::chat_style::WallpaperPreset::SOLID_DUST.into(),
                )),
                bubbleColor: Some(proto::chat_style::BubbleColor::BubbleColorPreset(
                    proto::chat_style::BubbleColorPreset::SOLID_TEAL.into(),
                )),
                ..Default::default()
            })
            .into(),
            ..chat(FULL_CHAT, FULL)
        })),
        frame(FrameItem::Chat(chat(BLOCKED_CHAT, BLOCKED))),
        frame(FrameItem::Chat(chat(PNI_CHAT, PNI_ONLY))),
        frame(FrameItem::Chat(proto::Chat {
            expirationTimerMs: Some(86_400_000),
            ..chat(GROUP_CHAT, GROUP)
        })),
        frame(FrameItem::Chat(chat(RELEASE_NOTES_CHAT, RELEASE_NOTES))),
        frame(FrameItem::Chat(chat(NOTE_TO_SELF, ME))),
    ]
}

fn at(minute: u64) -> u64 {
    T0 + minute * MINUTE
}

/// What a link and sync import reads, one kind per item at least.
fn imported_items() -> Vec<proto::ChatItem> {
    use proto::send_status::DeliveryStatus;
    let first = proto::StandardMessage {
        text: Some(proto::Text {
            body: "Hello, this is invented".into(),
            bodyRanges: vec![
                styled(0, 5, proto::body_range::Style::BOLD),
                styled(7, 4, proto::body_range::Style::ITALIC),
                proto::BodyRange {
                    start: 12,
                    length: 2,
                    associatedValue: Some(proto::body_range::AssociatedValue::MentionAci(
                        account_aci().to_vec(),
                    )),
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
        .into(),
        attachments: vec![
            attachment(
                transit_pointer(0xa1, "image/png", at(0)),
                proto::message_attachment::Flag::NONE,
            ),
            attachment(
                media_tier_pointer(0xa2),
                proto::message_attachment::Flag::NONE,
            ),
            attachment(
                plaintext_hash_pointer(0xa3, at(0)),
                proto::message_attachment::Flag::VOICE_MESSAGE,
            ),
        ],
        reactions: vec![
            reaction("👍", ME, at(1) + 10, 1),
            reaction("🎉", FULL, at(1) + 20, 2),
        ],
        ..Default::default()
    };
    let quoting = proto::StandardMessage {
        quote: Some(proto::Quote {
            targetSentTimestamp: Some(at(0)),
            authorId: FULL,
            text: Some(plain("Hello, this is invented")).into(),
            type_: proto::quote::Type::NORMAL.into(),
            ..Default::default()
        })
        .into(),
        longText: Some(proto::FilePointer {
            contentType: Some("text/x-signal-plain".into()),
            ..transit_pointer(0xa4, "text/x-signal-plain", at(1))
        })
        .into(),
        ..standard_message("A long reply, cut short")
    };
    let own_quote = proto::StandardMessage {
        quote: Some(proto::Quote {
            targetSentTimestamp: Some(at(1)),
            authorId: ME,
            text: Some(plain("A long reply, cut short")).into(),
            type_: proto::quote::Type::NORMAL.into(),
            ..Default::default()
        })
        .into(),
        attachments: vec![attachment(
            transit_pointer(0xa5, "image/png", EXPIRED_UPLOAD),
            proto::message_attachment::Flag::NONE,
        )],
        ..standard_message("Quoting the account")
    };
    let edited = proto::ChatItem {
        revisions: vec![
            incoming(FULL_CHAT, FULL, at(3), standard("first version")),
            incoming(FULL_CHAT, FULL, at(4), standard("second version")),
        ],
        ..incoming(FULL_CHAT, FULL, at(5), standard("latest version"))
    };
    let expiring = proto::ChatItem {
        expireStartDate: Some(at(6) + 900),
        expiresInMs: Some(WEEK_MS),
        ..incoming(FULL_CHAT, FULL, at(6), standard("disappears in a week"))
    };
    let poll = proto::Poll {
        question: "Which invented option?".into(),
        allowMultiple: true,
        options: vec![
            proto::poll::PollOption {
                option: "first".into(),
                votes: vec![
                    proto::poll::poll_option::PollVote {
                        voterId: ME,
                        voteCount: 1,
                        ..Default::default()
                    },
                    proto::poll::poll_option::PollVote {
                        voterId: FULL,
                        voteCount: 2,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            proto::poll::PollOption {
                option: "second".into(),
                votes: vec![proto::poll::poll_option::PollVote {
                    voterId: FULL,
                    voteCount: 2,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        reactions: vec![reaction("❤️", ME, at(13) + 5, 1)],
        ..Default::default()
    };
    vec![
        proto::ChatItem {
            pinDetails: Some(proto::chat_item::PinDetails {
                pinnedAtTimestamp: at(39),
                pinExpiry: Some(proto::chat_item::pin_details::PinExpiry::PinNeverExpires(
                    true,
                )),
                ..Default::default()
            })
            .into(),
            ..incoming(FULL_CHAT, FULL, at(0), Content::StandardMessage(first))
        },
        item(
            FULL_CHAT,
            ME,
            at(1),
            outgoing_details(vec![read_by(FULL, at(1))], at(1)),
            Content::StandardMessage(quoting),
        ),
        item(
            FULL_CHAT,
            FULL,
            at(2),
            incoming_details(at(2), false),
            Content::StandardMessage(own_quote),
        ),
        edited,
        expiring,
        incoming(
            FULL_CHAT,
            FULL,
            at(7),
            Content::RemoteDeletedMessage(Default::default()),
        ),
        item(
            FULL_CHAT,
            ME,
            at(8),
            outgoing_details(vec![read_by(FULL, at(8))], at(8)),
            Content::RemoteDeletedMessage(Default::default()),
        ),
        directionless(
            FULL_CHAT,
            FULL,
            at(9),
            Update::SimpleUpdate(proto::SimpleChatUpdate {
                type_: proto::simple_chat_update::Type::IDENTITY_UPDATE.into(),
                ..Default::default()
            }),
        ),
        directionless(
            FULL_CHAT,
            ME,
            at(10),
            Update::ExpirationTimerChange(proto::ExpirationTimerChatUpdate {
                expiresInMs: WEEK_MS,
                ..Default::default()
            }),
        ),
        item(
            GROUP_CHAT,
            ME,
            at(11),
            outgoing_details(
                vec![
                    status(FULL, at(11), DeliveryStatus::Sent(Default::default())),
                    status(
                        BLOCKED,
                        at(11),
                        DeliveryStatus::Delivered(Default::default()),
                    ),
                    status(PNI_ONLY, at(11), DeliveryStatus::Viewed(Default::default())),
                ],
                at(11),
            ),
            standard("to the invented group"),
        ),
        item(
            GROUP_CHAT,
            ME,
            at(12),
            outgoing_details(
                vec![
                    status(FULL, at(12), DeliveryStatus::Failed(Default::default())),
                    status(BLOCKED, at(12), DeliveryStatus::Pending(Default::default())),
                    status(
                        PNI_ONLY,
                        at(12),
                        DeliveryStatus::Skipped(Default::default()),
                    ),
                ],
                at(12),
            ),
            standard("partly failed"),
        ),
        incoming(GROUP_CHAT, FULL, at(13), Content::Poll(poll)),
        directionless(
            GROUP_CHAT,
            FULL,
            at(14),
            Update::GroupChange(proto::GroupChangeChatUpdate {
                updates: vec![proto::group_change_chat_update::Update {
                    update: Some(
                        proto::group_change_chat_update::update::Update::GroupNameUpdate(
                            proto::GroupNameUpdate {
                                updaterAci: Some(uuid(FULL as u8).to_vec()),
                                newGroupName: Some("Group B".into()),
                                ..Default::default()
                            },
                        ),
                    ),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        ),
        incoming(
            PNI_CHAT,
            PNI_ONLY,
            at(15),
            standard("from a PNI-only contact"),
        ),
        incoming(
            BLOCKED_CHAT,
            BLOCKED,
            at(16),
            standard("from a blocked contact"),
        ),
        incoming(
            GROUP_CHAT,
            FULL,
            at(17),
            Content::StandardMessage(proto::StandardMessage {
                quote: Some(proto::Quote {
                    authorId: DELETED,
                    text: Some(plain("said by a deleted contact")).into(),
                    type_: proto::quote::Type::NORMAL.into(),
                    ..Default::default()
                })
                .into(),
                ..standard_message("quoting a deleted contact")
            }),
        ),
    ]
}

/// Items an import skips: their chat is not imported. A deleted contact never
/// authors an item: libsignal refuses it.
fn items_of_recipients_not_imported() -> Vec<proto::ChatItem> {
    vec![
        item(
            RELEASE_NOTES_CHAT,
            RELEASE_NOTES,
            at(21),
            incoming_details(at(21), true),
            standard("an invented release note"),
        ),
        item(
            NOTE_TO_SELF,
            ME,
            at(22),
            outgoing_details(vec![], at(22)),
            standard("a note to self"),
        ),
    ]
}

/// Kinds an import skips, one item each.
fn unsupported_items() -> Vec<proto::ChatItem> {
    let call = proto::IndividualCall {
        callId: Some(4_242),
        type_: proto::individual_call::Type::AUDIO_CALL.into(),
        direction: proto::individual_call::Direction::INCOMING.into(),
        state: proto::individual_call::State::ACCEPTED.into(),
        startedCallTimestamp: at(30),
        read: true,
        ..Default::default()
    };
    let sticker = proto::StickerMessage {
        sticker: Some(proto::Sticker {
            packId: vec![0xb1; 16],
            packKey: vec![0xb2; 32],
            stickerId: 3,
            emoji: Some("🙂".into()),
            data: Some(transit_pointer(0xb3, "image/webp", at(31))).into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let story_reply = proto::DirectStoryReplyMessage {
        reply: Some(proto::direct_story_reply_message::Reply::Emoji("🔥".into())),
        ..Default::default()
    };
    let view_once = proto::ViewOnceMessage {
        attachment: Some(attachment(
            transit_pointer(0xb4, "image/jpeg", at(33)),
            proto::message_attachment::Flag::NONE,
        ))
        .into(),
        ..Default::default()
    };
    let contact_card = proto::ContactMessage {
        contact: Some(proto::ContactAttachment {
            name: Some(proto::contact_attachment::Name {
                givenName: "Invented".into(),
                familyName: "Card".into(),
                ..Default::default()
            })
            .into(),
            number: vec![proto::contact_attachment::Phone {
                value: "+15550100009".into(),
                type_: proto::contact_attachment::phone::Type::MOBILE.into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let payment = proto::PaymentNotification {
        note: Some("an invented payment".into()),
        transactionDetails: Some(proto::payment_notification::TransactionDetails {
            payment: Some(
                proto::payment_notification::transaction_details::Payment::FailedTransaction(
                    Default::default(),
                ),
            ),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let gift_badge = proto::GiftBadge {
        state: proto::gift_badge::State::FAILED.into(),
        ..Default::default()
    };
    vec![
        directionless(FULL_CHAT, FULL, at(30), Update::IndividualCall(call)),
        incoming(FULL_CHAT, FULL, at(31), Content::StickerMessage(sticker)),
        incoming(
            FULL_CHAT,
            FULL,
            at(32),
            Content::DirectStoryReplyMessage(story_reply),
        ),
        incoming(FULL_CHAT, FULL, at(33), Content::ViewOnceMessage(view_once)),
        incoming(
            FULL_CHAT,
            FULL,
            at(34),
            Content::ContactMessage(contact_card),
        ),
        incoming(
            FULL_CHAT,
            FULL,
            at(35),
            Content::PaymentNotification(payment),
        ),
        incoming(FULL_CHAT, FULL, at(36), Content::GiftBadge(gift_badge)),
        incoming(
            GROUP_CHAT,
            FULL,
            at(37),
            Content::AdminDeletedMessage(proto::AdminDeletedMessage {
                adminId: ME,
                ..Default::default()
            }),
        ),
        directionless(
            GROUP_CHAT,
            FULL,
            at(38),
            Update::PollTerminate(proto::PollTerminateUpdate {
                targetSentTimestamp: at(13),
                question: "Which invented option?".into(),
                ..Default::default()
            }),
        ),
        directionless(
            FULL_CHAT,
            FULL,
            at(39),
            Update::PinMessage(proto::PinMessageUpdate {
                targetSentTimestamp: at(0),
                authorId: FULL,
                ..Default::default()
            }),
        ),
        directionless(
            FULL_CHAT,
            FULL,
            at(40),
            Update::ProfileChange(proto::ProfileChangeChatUpdate {
                previousName: "Invented".into(),
                newName: "Renamed".into(),
                ..Default::default()
            }),
        ),
    ]
}

/// Frames other than chat items that an import skips.
fn unsupported_frames() -> Vec<proto::Frame> {
    vec![
        frame(FrameItem::AdHocCall(proto::AdHocCall {
            callId: 4_343,
            recipientId: CALL_LINK,
            state: proto::ad_hoc_call::State::GENERIC.into(),
            callTimestamp: at(41),
            ..Default::default()
        })),
        frame(FrameItem::InstalledStickerPack(proto::StickerPack {
            packId: vec![0xc1; 16],
            packKey: vec![0xc2; 32],
            ..Default::default()
        })),
        frame(FrameItem::HiddenStickerPack(proto::StickerPack {
            packId: vec![0xc3; 16],
            packKey: vec![0xc4; 32],
            ..Default::default()
        })),
        frame(FrameItem::FavoriteStickerList(proto::FavoriteStickerList {
            favoriteSticker: vec![proto::favorite_sticker_list::FavoriteSticker {
                packId: vec![0xc1; 16],
                packKey: vec![0xc2; 32],
                stickerId: 1,
                favoritedAtTimestamp: at(42),
                ..Default::default()
            }],
            ..Default::default()
        })),
        frame(FrameItem::NotificationProfile(proto::NotificationProfile {
            name: "Invented focus".into(),
            color: 0xff00_80ff,
            createdAtMs: at(43),
            allowedMembers: vec![FULL],
            id: uuid(0xd1).to_vec(),
            ..Default::default()
        })),
        frame(FrameItem::ChatFolder(proto::ChatFolder {
            name: String::new(),
            folderType: proto::chat_folder::FolderType::ALL.into(),
            showMutedChats: true,
            includeAllIndividualChats: true,
            includeAllGroupChats: true,
            id: uuid(0xd2).to_vec(),
            ..Default::default()
        })),
        frame(FrameItem::ChatFolder(proto::ChatFolder {
            name: "Invented folder".into(),
            folderType: proto::chat_folder::FolderType::CUSTOM.into(),
            includedRecipientIds: vec![FULL, GROUP],
            id: uuid(0xd3).to_vec(),
            ..Default::default()
        })),
    ]
}

/// The archive's plaintext: the `BackupInfo`, then every frame, varint-delimited.
fn oracle_frames() -> Vec<u8> {
    let info = proto::BackupInfo {
        version: 1,
        backupTimeMs: BACKUP_TIME,
        mediaRootBackupKey: vec![0x5d; 32],
        ..Default::default()
    };
    let mut frames = vec![frame(FrameItem::Account(account_data()))];
    frames.extend(recipients());
    frames.extend(chats());
    frames.extend(
        imported_items()
            .into_iter()
            .chain(items_of_recipients_not_imported())
            .chain(unsupported_items())
            .map(|item| frame(FrameItem::ChatItem(item))),
    );
    frames.extend(unsupported_frames());
    let mut bytes = info.write_length_delimited_to_bytes().unwrap();
    for frame in frames {
        frame.write_length_delimited_to_vec(&mut bytes).unwrap();
    }
    bytes
}

/// As Android and libsignal write it: gzip, bucketed zero padding, AES-256-CBC, HMAC-SHA256.
fn oracle_archive() -> Vec<u8> {
    let key = oracle_key();
    let mut ciphertext = export::gzip_compress(futures::io::Cursor::new(oracle_frames()));
    export::pad_gzipped_bucketed(&mut ciphertext);
    export::aes_cbc_encrypt(&key.aes_key, &IV, &mut ciphertext);
    let mac = export::hmac_checksum(&key.hmac_key, &IV, &ciphertext);
    let mut archive = IV.to_vec();
    archive.extend_from_slice(&ciphertext);
    archive.extend_from_slice(&mac);
    archive
}

fn oracle_json() -> String {
    let key: String = BACKUP_KEY.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{{\n  \"aci\": \"{ACCOUNT_ACI}\",\n  \"backup_key\": \"{key}\",\n  \"backup_time_ms\": {BACKUP_TIME}\n}}\n"
    )
}

fn libsignal_validates_archive(archive: &[u8]) -> Result<(), String> {
    block_on(async {
        let reader = BackupReader::new_encrypted_compressed(
            &oracle_key(),
            CursorFactory::new(archive),
            Purpose::DeviceTransfer,
        )
        .await
        .map_err(|err| err.to_string())?;
        validates(reader.validate_all().await)
    })
}

#[test]
fn libsignal_validates_the_oracle_archive() {
    libsignal_validates_archive(&oracle_archive()).unwrap();
}

#[test]
fn the_oracle_archive_opens_with_the_native_cipher() {
    let backup_key = crate::BackupKey::from_bytes(BACKUP_KEY);
    let id = backup_key.backup_id(&crate::Aci::from_uuid_bytes(account_aci()));
    let key = crate::MessageBackupKey::derive(&backup_key, &id);
    let authenticated = crate::authenticate(&key, std::io::Cursor::new(oracle_archive())).unwrap();
    let mut padded = Vec::new();
    std::io::Read::read_to_end(&mut crate::Decryptor::new(authenticated), &mut padded).unwrap();
    let mut frames = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&padded[..]), &mut frames)
        .unwrap();
    assert_eq!(frames, oracle_frames());
}

#[test]
fn the_oracle_archive_matches_its_fixture() {
    let archive = oracle_archive();
    let json = oracle_json();
    let (bin_path, json_path) = (
        format!("{DIR}oracle-archive.bin"),
        format!("{DIR}oracle-archive.json"),
    );
    if std::env::var_os("RR_REGENERATE_FIXTURES").is_some() {
        std::fs::write(&bin_path, &archive).unwrap();
        std::fs::write(&json_path, &json).unwrap();
    }
    let regenerate = "run with RR_REGENERATE_FIXTURES=1 to write it";
    let fixture = std::fs::read(&bin_path).expect(regenerate);
    assert!(fixture == archive, "the archive changed; {regenerate}");
    assert_eq!(std::fs::read_to_string(&json_path).expect(regenerate), json);
}
