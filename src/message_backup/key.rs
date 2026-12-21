use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::Aci;

const BACKUP_ID_INFO: &[u8] = b"20241024_SIGNAL_BACKUP_ID:";
// Link and sync carries no forward-secrecy token, so only the unsalted derivation exists here.
const MESSAGE_BACKUP_INFO: &[u8] = b"20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:";

fn expand(ikm: &[u8], info: &[&[u8]], okm: &mut [u8]) {
    Hkdf::<Sha256>::new(None, ikm)
        .expand_multi_info(info, okm)
        .expect("fixed output length is below the HKDF limit");
}

/// The 32-byte root secret of a backup; for link and sync, the phone's ephemeral backup key.
pub struct BackupKey(Zeroizing<[u8; BackupKey::LEN]>);

impl BackupKey {
    pub const LEN: usize = 32;

    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let mut key = Zeroizing::new([0u8; Self::LEN]);
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    pub fn backup_id(&self, aci: &Aci) -> BackupId {
        let mut id = [0u8; BackupId::LEN];
        expand(&*self.0, &[BACKUP_ID_INFO, &aci.uuid_bytes()], &mut id);
        BackupId(id)
    }
}

impl ZeroizeOnDrop for BackupKey {}

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(..)")
    }
}

/// Identifies an account's backup; derived from the backup key and the account's ACI.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BackupId([u8; BackupId::LEN]);

impl BackupId {
    pub const LEN: usize = 16;

    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

/// The MAC and AES keys of a backup archive. They never leave the crate.
pub struct MessageBackupKey {
    hmac_key: Zeroizing<[u8; MessageBackupKey::HMAC_KEY_LEN]>,
    aes_key: Zeroizing<[u8; MessageBackupKey::AES_KEY_LEN]>,
}

impl MessageBackupKey {
    const HMAC_KEY_LEN: usize = 32;
    const AES_KEY_LEN: usize = 32;

    pub fn derive(backup_key: &BackupKey, backup_id: &BackupId) -> Self {
        let mut okm = Zeroizing::new([0u8; Self::HMAC_KEY_LEN + Self::AES_KEY_LEN]);
        expand(
            &*backup_key.0,
            &[MESSAGE_BACKUP_INFO, &backup_id.0],
            &mut *okm,
        );
        let mut hmac_key = Zeroizing::new([0u8; Self::HMAC_KEY_LEN]);
        let mut aes_key = Zeroizing::new([0u8; Self::AES_KEY_LEN]);
        hmac_key.copy_from_slice(&okm[..Self::HMAC_KEY_LEN]);
        aes_key.copy_from_slice(&okm[Self::HMAC_KEY_LEN..]);
        Self { hmac_key, aes_key }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the archive cipher is the only reader")
    )]
    pub(crate) fn hmac_key(&self) -> &[u8; Self::HMAC_KEY_LEN] {
        &self.hmac_key
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the archive cipher is the only reader")
    )]
    pub(crate) fn aes_key(&self) -> &[u8; Self::AES_KEY_LEN] {
        &self.aes_key
    }
}

impl ZeroizeOnDrop for MessageBackupKey {}

impl std::fmt::Debug for MessageBackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageBackupKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    struct Vector {
        key: [u8; 32],
        aci: &'static str,
        backup_id: &'static str,
        hmac_key: &'static str,
        aes_key: &'static str,
    }

    // Made-up inputs; the outputs come from an independent RFC 5869 HKDF written over
    // Python's hmac and hashlib, not from this crate nor from libsignal.
    fn vectors() -> [Vector; 2] {
        let mut counting = [0u8; 32];
        for (i, byte) in counting.iter_mut().enumerate() {
            *byte = i as u8;
        }
        [
            Vector {
                key: counting,
                aci: "00112233445566778899aabbccddeeff",
                backup_id: "fbd5e71b73a683c8012600559b0f8e2d",
                hmac_key: "8c0c5a03b7744f5cdc630aa966d2d4308d0b675ac4bbcd0a2e1b8f7dfdbdcb3d",
                aes_key: "9fc3ae5f22a5999b09cd468afe2c39d6c33cb365e2cc01a605c64c36cc1b69c8",
            },
            Vector {
                key: [0xa5; 32],
                aci: "0f0e0d0c0b0a09080706050403020100",
                backup_id: "df8eac2a3cdc2dbbce9c0d8441b7d7fb",
                hmac_key: "8934cea07fbbeec2418bdba30cb9f19337ad3ada323e9639aeb2e87340505c44",
                aes_key: "cce289fb236e384b62050d616de898a03ac25719c0f4a3527ca69ea8aa7475e0",
            },
        ]
    }

    #[test]
    fn backup_id_matches_known_answers() {
        for vector in vectors() {
            let aci = Aci::from_uuid_bytes(hex(vector.aci));
            let id = BackupKey::from_bytes(vector.key).backup_id(&aci);
            assert_eq!(id.as_bytes(), &hex::<16>(vector.backup_id));
        }
    }

    #[test]
    fn message_backup_key_matches_known_answers() {
        for vector in vectors() {
            let key = BackupKey::from_bytes(vector.key);
            let id = BackupId::from_bytes(hex(vector.backup_id));
            let derived = MessageBackupKey::derive(&key, &id);
            assert_eq!(derived.hmac_key(), &hex::<32>(vector.hmac_key));
            assert_eq!(derived.aes_key(), &hex::<32>(vector.aes_key));
        }
    }

    #[test]
    fn from_slice_takes_exactly_32_bytes() {
        assert!(BackupKey::from_slice(&[7; 31]).is_none());
        assert!(BackupKey::from_slice(&[7; 33]).is_none());
        assert!(BackupKey::from_slice(&[]).is_none());
        let aci = Aci::from_uuid_bytes([1; 16]);
        assert_eq!(
            BackupKey::from_slice(&[7; 32]).unwrap().backup_id(&aci),
            BackupKey::from_bytes([7; 32]).backup_id(&aci)
        );
    }

    #[test]
    fn debug_does_not_print_key_material() {
        let key = BackupKey::from_bytes([0xab; 32]);
        let derived =
            MessageBackupKey::derive(&key, &key.backup_id(&Aci::from_uuid_bytes([0; 16])));
        assert_eq!(format!("{key:?}"), "BackupKey(..)");
        assert_eq!(format!("{derived:?}"), "MessageBackupKey(..)");
    }
}
