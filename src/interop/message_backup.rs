//! Backup key derivation against libsignal v0.109.3's account-keys and message-backup crates.

use libsignal_account_keys as oracle_keys;
use libsignal_core::Aci as OracleAci;
use libsignal_message_backup::key::MessageBackupKey as OracleMessageBackupKey;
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
