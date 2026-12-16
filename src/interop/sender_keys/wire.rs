use super::*;

const WIRE_VERSION: u8 = 0x33;
const SIGNATURE_LEN: usize = 64;

#[test]
fn distribution_message_fields_agree_with_the_oracle() {
    let mut alice = Native::new("alice@example.org", 1);
    let ours = alice.distribute(GROUP);
    assert_eq!(ours[0], WIRE_VERSION);
    let theirs = oracle::SenderKeyDistributionMessage::try_from(ours.as_slice()).unwrap();
    let parsed = native::SenderKeyDistributionMessage::try_from(ours.as_slice()).unwrap();
    assert_eq!(theirs.distribution_id().unwrap().as_bytes(), &GROUP);
    assert_eq!(parsed.distribution_id().as_bytes(), &GROUP);
    assert_eq!(theirs.chain_id().unwrap(), parsed.chain_id());
    assert!(
        parsed.chain_id() < 1 << 31,
        "Java clients use 31 bit chain ids"
    );
    assert_eq!(theirs.iteration().unwrap(), 0);
    assert_eq!(parsed.iteration(), 0);
    assert_eq!(theirs.chain_key().unwrap(), parsed.chain_key());
    assert_eq!(
        theirs.signing_key().unwrap().serialize()[..],
        parsed.signing_key().serialize()[..]
    );
    assert_eq!(parsed.serialized(), ours.as_slice());
}

#[test]
fn distribution_message_built_from_oracle_fields_is_byte_identical() {
    let mut alice = Oracle::new("alice@example.org", 1);
    alice.encrypt_after_distribution(3);
    let theirs = alice.distribute(GROUP);
    let parsed = oracle::SenderKeyDistributionMessage::try_from(theirs.as_slice()).unwrap();
    let ours = native::SenderKeyDistributionMessage::new(
        GROUP.into(),
        parsed.chain_id().unwrap(),
        parsed.iteration().unwrap(),
        parsed.chain_key().unwrap().try_into().unwrap(),
        native::PublicKey::deserialize(&parsed.signing_key().unwrap().serialize()).unwrap(),
    );
    assert_eq!(parsed.iteration().unwrap(), 3);
    assert_eq!(ours.serialized(), theirs.as_slice());
}

#[test]
fn group_message_is_version_byte_protobuf_and_signature() {
    let (mut alice, _) = group::<Native, Native>();
    let ours = alice.encrypt(GROUP, b"hello group");
    assert_eq!(ours[0], WIRE_VERSION);
    let theirs = oracle::SenderKeyMessage::try_from(ours.as_slice()).unwrap();
    let parsed = native::SenderKeyMessage::try_from(ours.as_slice()).unwrap();
    assert_eq!(theirs.distribution_id().as_bytes(), &GROUP);
    assert_eq!(parsed.distribution_id().as_bytes(), &GROUP);
    assert_eq!(theirs.chain_id(), parsed.chain_id());
    assert_eq!(theirs.iteration(), 0);
    assert_eq!(parsed.iteration(), 0);
    assert_eq!(theirs.ciphertext(), parsed.ciphertext());
    assert_eq!(parsed.ciphertext().len() % 16, 0);

    let signing_key = alice_signing_key(&mut alice);
    assert!(theirs.verify_signature(&signing_key).unwrap());
    assert_eq!(parsed.serialized(), ours.as_slice());
}

#[test]
fn group_message_body_built_from_oracle_fields_is_byte_identical() {
    let (mut alice, _) = group::<Oracle, Native>();
    let theirs = alice.encrypt(GROUP, b"hello group");
    let parsed = oracle::SenderKeyMessage::try_from(theirs.as_slice()).unwrap();
    let key = native::KeyPair::generate(&mut rng());
    let ours = native::SenderKeyMessage::new(
        GROUP.into(),
        parsed.chain_id(),
        parsed.iteration(),
        parsed.ciphertext(),
        &key.private_key,
        &mut rng(),
    );
    let body = |bytes: &[u8]| bytes[..bytes.len() - SIGNATURE_LEN].to_vec();
    assert_eq!(body(ours.serialized()), body(&theirs));

    let oracle_key = oracle::PublicKey::deserialize(&key.public_key.serialize()).unwrap();
    assert!(
        oracle::SenderKeyMessage::try_from(ours.serialized())
            .unwrap()
            .verify_signature(&oracle_key)
            .unwrap(),
        "the oracle verifies our XEdDSA signature"
    );
}

#[test]
fn receiver_records_are_byte_identical_to_the_oracle() {
    let mut alice = Native::new("alice@example.org", 1);
    let skdm = alice.distribute(GROUP);
    let mut native_bob = Native::new("bob@example.org", 2);
    let mut oracle_bob = Oracle::new("bob@example.org", 2);
    let mut recent_bob = Recent::new("bob@example.org", 2);
    native_bob.accept(&alice.address(), &skdm).unwrap();
    oracle_bob.accept(&alice.address(), &skdm).unwrap();
    recent_bob.accept(&alice.address(), &skdm).unwrap();
    let record = native_bob.record(&alice.address(), GROUP);
    assert_eq!(record, oracle_bob.record(&alice.address(), GROUP));
    assert_eq!(record, recent_bob.record(&alice.address(), GROUP));
}

#[test]
fn recent_release_verifies_our_signature_and_parses_our_messages() {
    let (mut alice, _) = group::<Native, Native>();
    let skdm = alice.distribute(GROUP);
    assert!(recent::parses_distribution(&skdm));
    let skm = alice.encrypt(GROUP, b"hello group");
    let signing_key = *native::SenderKeyDistributionMessage::try_from(skdm.as_slice())
        .unwrap()
        .signing_key();
    assert!(recent::verifies(&skm, &signing_key));
    let mut tampered = skm.clone();
    tampered[3] ^= 1;
    assert!(!recent::verifies(&tampered, &signing_key));
}

fn alice_signing_key(alice: &mut Native) -> oracle::PublicKey {
    let address = alice.address();
    let record = alice.record(&address, GROUP).unwrap();
    let record = oracle::SenderKeyRecord::deserialize(&record).unwrap();
    let mut store = oracle::InMemSenderKeyStore::new();
    block_on(store.store_sender_key(&oracle_addr(&address), uuid(GROUP), &record, None)).unwrap();
    let skdm = block_on(oracle::create_sender_key_distribution_message(
        &oracle_addr(&address),
        uuid(GROUP),
        &mut store,
        &mut oracle_rng(),
        None,
    ))
    .unwrap();
    *skdm.signing_key().unwrap()
}

impl Oracle {
    fn encrypt_after_distribution(&mut self, count: usize) {
        self.distribute(GROUP);
        for _ in 0..count {
            self.encrypt(GROUP, b"advance");
        }
    }
}
