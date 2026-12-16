use super::super::golden::from_hex;
use super::*;

const FIXTURE: &str = include_str!("../../fixtures/libsignal_v0_20_sender_keys.txt");

fn fixture(key: &str) -> Vec<u8> {
    FIXTURE
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| from_hex(v.trim()))
        .unwrap()
}

fn alice() -> Address {
    ("alice@example.org".to_string(), 1)
}

#[test]
fn records_written_by_libsignal_reserialize_identically() {
    for key in ["sender_record", "receiver_record"] {
        let bytes = fixture(key);
        assert_eq!(
            native::SenderKeyRecord::deserialize(&bytes)
                .unwrap()
                .serialize(),
            bytes,
            "{key}"
        );
    }
}

#[test]
fn messages_written_by_libsignal_decrypt_with_its_receiver_record() {
    let mut bob = Native::new("bob@example.org", 2);
    bob.put_record(&alice(), GROUP, &fixture("receiver_record"));
    assert_eq!(
        bob.decrypt(&alice(), &fixture("skipped_message")).unwrap(),
        b"golden skipped"
    );
    assert_eq!(
        bob.decrypt(&alice(), &fixture("next_message")).unwrap(),
        b"golden next"
    );
}

#[test]
fn sender_record_written_by_libsignal_continues_the_chain() {
    let mut alice_native = Native::new(&alice().0, alice().1);
    alice_native.put_record(&alice(), GROUP, &fixture("sender_record"));
    let skm = alice_native.encrypt(GROUP, b"continued");

    let mut bob = Native::new("bob@example.org", 2);
    bob.put_record(&alice(), GROUP, &fixture("receiver_record"));
    assert_eq!(bob.decrypt(&alice(), &skm).unwrap(), b"continued");
}

#[test]
fn distribution_written_by_libsignal_parses() {
    let skdm = fixture("distribution");
    let parsed = native::SenderKeyDistributionMessage::try_from(skdm.as_slice()).unwrap();
    assert_eq!(parsed.distribution_id().as_bytes(), &GROUP);
    assert_eq!(parsed.iteration(), 0);
    assert_eq!(parsed.serialized(), skdm.as_slice());
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "regenerates the checked-in fixture"]
fn regenerate_fixture() {
    let (mut alice, mut bob) = group::<Oracle, Oracle>();
    let from = alice.address();
    let distribution = alice.distribute(GROUP);
    let first = alice.encrypt(GROUP, b"golden first");
    let skipped = alice.encrypt(GROUP, b"golden skipped");
    let third = alice.encrypt(GROUP, b"golden third");
    bob.decrypt(&from, &first).unwrap();
    bob.decrypt(&from, &third).unwrap();
    let receiver_record = bob.record(&from, GROUP).unwrap();
    let next = alice.encrypt(GROUP, b"golden next");
    let sender_record = alice.record(&from, GROUP).unwrap();

    let lines = [
        ("distribution", distribution),
        ("sender_record", sender_record),
        ("receiver_record", receiver_record),
        ("skipped_message", skipped),
        ("next_message", next),
    ];
    let out: String = lines
        .iter()
        .map(|(k, v)| format!("{k}={}\n", to_hex(v)))
        .collect();
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/fixtures/libsignal_v0_20_sender_keys.txt"
        ),
        out,
    )
    .unwrap();
}
