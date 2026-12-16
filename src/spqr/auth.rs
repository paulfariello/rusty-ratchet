//! The braid's authenticator: a root key folded with every epoch secret, and the
//! MAC key derived with it that binds headers and ciphertexts to their epoch.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::chain::hkdf;
use super::{proto, Epoch, Error};

const LABEL_UPDATE: &[u8] = b"Signal_PQCKA_V1_MLKEM768:Authenticator Update";
const LABEL_CIPHERTEXT: &[u8] = b"Signal_PQCKA_V1_MLKEM768:ciphertext";
const LABEL_HEADER: &[u8] = b"Signal_PQCKA_V1_MLKEM768:ekheader";
pub(super) const MAC_LEN: usize = 32;

/// Derives the epoch secret from a KEM shared secret.
pub(super) fn epoch_secret(kem_secret: &[u8], epoch: Epoch) -> Zeroizing<Vec<u8>> {
    let mut secret = Zeroizing::new(vec![0u8; 32]);
    hkdf(
        &[0; 32],
        kem_secret,
        &[b"Signal_PQCKA_V1_MLKEM768:SCKA Key", &epoch.to_be_bytes()],
        &mut secret,
    );
    secret
}

#[derive(Clone)]
pub(super) struct Authenticator {
    root_key: Zeroizing<Vec<u8>>,
    mac_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authenticator")
    }
}

impl Authenticator {
    pub fn new(auth_key: &[u8], epoch: Epoch) -> Self {
        let mut auth = Self {
            root_key: Zeroizing::new(vec![0; 32]),
            mac_key: Zeroizing::new(vec![0; 32]),
        };
        auth.update(epoch, auth_key);
        auth
    }

    pub fn update(&mut self, epoch: Epoch, key: &[u8]) {
        let mut okm = Zeroizing::new([0u8; 64]);
        hkdf(
            &[0; 32],
            &[self.root_key.as_slice(), key].concat(),
            &[LABEL_UPDATE, &epoch.to_be_bytes()],
            &mut *okm,
        );
        self.root_key = Zeroizing::new(okm[..32].to_vec());
        self.mac_key = Zeroizing::new(okm[32..].to_vec());
    }

    fn mac(&self, label: &[u8], epoch: Epoch, data: &[u8]) -> Vec<u8> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.mac_key).expect("HMAC accepts any key length");
        mac.update(label);
        mac.update(&epoch.to_be_bytes());
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    pub fn mac_header(&self, epoch: Epoch, header: &[u8]) -> Vec<u8> {
        self.mac(LABEL_HEADER, epoch, header)
    }

    pub fn mac_ciphertext(&self, epoch: Epoch, ciphertext: &[u8]) -> Vec<u8> {
        self.mac(LABEL_CIPHERTEXT, epoch, ciphertext)
    }

    pub fn verify_header(&self, epoch: Epoch, header: &[u8], mac: &[u8]) -> Result<(), Error> {
        Self::check(&self.mac_header(epoch, header), mac)
    }

    pub fn verify_ciphertext(
        &self,
        epoch: Epoch,
        ciphertext: &[u8],
        mac: &[u8],
    ) -> Result<(), Error> {
        Self::check(&self.mac_ciphertext(epoch, ciphertext), mac)
    }

    fn check(expected: &[u8], received: &[u8]) -> Result<(), Error> {
        if bool::from(expected.ct_eq(received)) {
            Ok(())
        } else {
            Err(Error::BadMac)
        }
    }

    pub fn to_proto(&self) -> proto::Authenticator {
        proto::Authenticator {
            root_key: self.root_key.to_vec(),
            mac_key: self.mac_key.to_vec(),
        }
    }

    pub fn from_proto(stored: Option<&proto::Authenticator>) -> Result<Self, Error> {
        let stored = stored.ok_or(Error::StateDecode)?;
        if stored.root_key.len() != 32 || stored.mac_key.len() != 32 {
            return Err(Error::StateDecode);
        }
        Ok(Self {
            root_key: Zeroizing::new(stored.root_key.clone()),
            mac_key: Zeroizing::new(stored.mac_key.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macs_bind_label_epoch_and_key() {
        let auth = Authenticator::new(&[7; 32], 1);
        let mac = auth.mac_header(1, b"header");
        auth.verify_header(1, b"header", &mac).unwrap();
        assert!(auth.verify_header(2, b"header", &mac).is_err());
        assert!(auth.verify_ciphertext(1, b"header", &mac).is_err());
        let mut updated = auth.clone();
        updated.update(1, b"secret");
        assert!(updated.verify_header(1, b"header", &mac).is_err());
        let restored = Authenticator::from_proto(Some(&updated.to_proto())).unwrap();
        assert_eq!(
            restored.mac_ciphertext(1, b"ct"),
            updated.mac_ciphertext(1, b"ct")
        );
    }
}
