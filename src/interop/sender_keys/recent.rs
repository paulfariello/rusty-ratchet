//! The recent libsignal release, so sender keys are also checked against what Signal clients run today.

use libsignal_protocol_recent as recent;
use recent::SenderKeyStore as _;

use super::*;

pub(super) struct Recent {
    name: String,
    device: u32,
    store: recent::InMemSenderKeyStore,
}

fn recent_addr(address: &Address) -> recent::ProtocolAddress {
    recent::ProtocolAddress::new(
        address.0.clone(),
        recent::DeviceId::try_from(address.1).expect("device ids in tests are below 128"),
    )
}

impl Member for Recent {
    fn new(name: &str, device: u32) -> Self {
        Self {
            name: name.to_string(),
            device,
            store: recent::InMemSenderKeyStore::new(),
        }
    }

    fn address(&self) -> Address {
        (self.name.clone(), self.device)
    }

    fn distribute(&mut self, dist: Dist) -> Vec<u8> {
        let sender = recent_addr(&self.address());
        block_on(recent::create_sender_key_distribution_message(
            &sender,
            uuid(dist),
            &mut self.store,
            &mut rand09::rng(),
        ))
        .expect("recent distribution")
        .serialized()
        .to_vec()
    }

    fn accept(&mut self, sender: &Address, skdm: &[u8]) -> std::result::Result<(), String> {
        let message =
            recent::SenderKeyDistributionMessage::try_from(skdm).map_err(|e| e.to_string())?;
        block_on(recent::process_sender_key_distribution_message(
            &recent_addr(sender),
            &message,
            &mut self.store,
        ))
        .map_err(|e| e.to_string())
    }

    fn encrypt(&mut self, dist: Dist, plaintext: &[u8]) -> Vec<u8> {
        let sender = recent_addr(&self.address());
        block_on(recent::group_encrypt(
            &mut self.store,
            &sender,
            uuid(dist),
            plaintext,
            &mut rand09::rng(),
        ))
        .expect("recent group encrypt")
        .serialized()
        .to_vec()
    }

    fn decrypt(&mut self, sender: &Address, skm: &[u8]) -> std::result::Result<Vec<u8>, String> {
        block_on(recent::group_decrypt(
            skm,
            &mut self.store,
            &recent_addr(sender),
        ))
        .map_err(|e| e.to_string())
    }

    fn record(&mut self, sender: &Address, dist: Dist) -> Option<Vec<u8>> {
        block_on(self.store.load_sender_key(&recent_addr(sender), uuid(dist)))
            .unwrap()
            .map(|record| record.serialize().unwrap())
    }

    fn put_record(&mut self, sender: &Address, dist: Dist, record: &[u8]) {
        block_on(self.store.store_sender_key(
            &recent_addr(sender),
            uuid(dist),
            &recent::SenderKeyRecord::deserialize(record).unwrap(),
        ))
        .unwrap()
    }
}

pub(super) fn parses_distribution(bytes: &[u8]) -> bool {
    recent::SenderKeyDistributionMessage::try_from(bytes).is_ok()
}

pub(super) fn parses_group_message(bytes: &[u8]) -> bool {
    recent::SenderKeyMessage::try_from(bytes).is_ok()
}

pub(super) fn verifies(skm: &[u8], signing_key: &native::PublicKey) -> bool {
    let key = recent::PublicKey::deserialize(&signing_key.serialize()).unwrap();
    recent::SenderKeyMessage::try_from(skm)
        .unwrap()
        .verify_signature(&key)
        .unwrap()
}
