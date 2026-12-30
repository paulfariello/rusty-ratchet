use std::convert::TryFrom;
use std::fmt;

use prost::Message;
use rand::{CryptoRng, Rng};
use subtle::Choice;

use super::proto;
use crate::address::{DeviceId, ProtocolAddress};
use crate::curve::{PrivateKey, PublicKey};
use crate::error::{Error, Result};
use crate::{Aci, ServiceId};

const MAX_DEVICE_ID: u32 = 127;

fn malformed(what: &'static str) -> Error {
    Error::InvalidCertificate(what)
}

/// Only the hyphenated form, in either case, as libsignal parses service ids.
fn parse_aci(text: &str) -> Option<Aci> {
    match ServiceId::parse_service_id_string(text)? {
        ServiceId::Aci(aci) => Some(aci),
        ServiceId::Pni(_) => None,
    }
}

fn canonical(aci: Aci) -> String {
    ServiceId::from(aci).service_id_string()
}

/// The service's intermediate key, signed by a trust root.
#[derive(Clone, Debug)]
pub struct ServerCertificate {
    key_id: u32,
    key: PublicKey,
    certificate: Vec<u8>,
    signature: Vec<u8>,
    serialized: Vec<u8>,
}

impl ServerCertificate {
    pub fn new<R: CryptoRng + Rng>(
        key_id: u32,
        key: PublicKey,
        trust_root: &PrivateKey,
        csprng: &mut R,
    ) -> Self {
        let certificate = proto::ServerCertificateData {
            id: Some(key_id),
            key: Some(key.serialize().to_vec()),
        }
        .encode_to_vec();
        let signature = trust_root
            .calculate_signature(&certificate, csprng)
            .to_vec();
        let serialized = proto::ServerCertificate {
            certificate: Some(certificate.clone()),
            signature: Some(signature.clone()),
        }
        .encode_to_vec();
        Self {
            key_id,
            key,
            certificate,
            signature,
            serialized,
        }
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let outer = proto::ServerCertificate::decode(bytes)
            .map_err(|_| malformed("bad server certificate encoding"))?;
        let certificate = outer
            .certificate
            .ok_or_else(|| malformed("missing server certificate"))?;
        let signature = outer
            .signature
            .ok_or_else(|| malformed("missing server certificate signature"))?;
        let data = proto::ServerCertificateData::decode(certificate.as_slice())
            .map_err(|_| malformed("bad server certificate encoding"))?;
        Ok(Self {
            key_id: data.id.ok_or_else(|| malformed("missing server key id"))?,
            key: PublicKey::deserialize(
                data.key
                    .as_deref()
                    .ok_or_else(|| malformed("missing server key"))?,
            )?,
            certificate,
            signature,
            serialized: bytes.to_vec(),
        })
    }

    pub fn key_id(&self) -> u32 {
        self.key_id
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }

    fn is_signed_by(&self, trust_root: &PublicKey) -> bool {
        trust_root.verify_signature(&self.certificate, &self.signature)
    }
}

/// What a client trusts to vouch for senders: configured by the caller, never built in,
/// so production, staging and test deployments differ only by configuration.
#[derive(Clone, Debug, Default)]
pub struct TrustRoots {
    roots: Vec<PublicKey>,
    known_server_certificates: Vec<ServerCertificate>,
    revoked_key_ids: Vec<u32>,
}

impl TrustRoots {
    pub fn new(roots: Vec<PublicKey>) -> Self {
        Self {
            roots,
            ..Default::default()
        }
    }

    /// Sender certificates may name their server certificate by id instead of embedding it.
    pub fn with_known_server_certificate(mut self, certificate: ServerCertificate) -> Self {
        self.known_server_certificates.push(certificate);
        self
    }

    pub fn with_revoked_key_id(mut self, key_id: u32) -> Self {
        self.revoked_key_ids.push(key_id);
        self
    }

    fn known_server_certificate(&self, key_id: u32) -> Option<&ServerCertificate> {
        self.known_server_certificates
            .iter()
            .find(|certificate| certificate.key_id == key_id)
    }

    /// Every root is tried so timing does not reveal which one signed.
    fn validate_server_certificate(&self, certificate: &ServerCertificate) -> Result<()> {
        if self.revoked_key_ids.contains(&certificate.key_id) {
            return Err(Error::InvalidCertificate("revoked server certificate"));
        }
        let mut any = Choice::from(0);
        for root in &self.roots {
            any |= Choice::from(u8::from(certificate.is_signed_by(root)));
        }
        if bool::from(any) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                "server certificate not signed by a trust root",
            ))
        }
    }
}

#[derive(Clone, Debug)]
pub enum SenderCertificateSigner {
    Embedded(ServerCertificate),
    Reference(u32),
}

/// Binds a sender's identity key to their account and device until `expiration`.
///
/// The sender is an ACI whatever its wire form (a uuid string in either case, or 16 bytes),
/// and a certificate naming two senders or two signers is refused. `Debug` prints the
/// signer, device and expiration, never the sender's account, number or key.
#[derive(Clone)]
pub struct SenderCertificate {
    signer: SenderCertificateSigner,
    key: PublicKey,
    sender: Aci,
    sender_uuid: String,
    sender_e164: Option<String>,
    sender_device_id: DeviceId,
    expiration: u64,
    certificate: Vec<u8>,
    signature: Vec<u8>,
    serialized: Vec<u8>,
}

impl fmt::Debug for SenderCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderCertificate")
            .field("signer", &self.signer)
            .field("sender_device_id", &self.sender_device_id)
            .field("expiration", &self.expiration)
            .finish_non_exhaustive()
    }
}

impl SenderCertificate {
    /// [`Self::issue`] for a sender given as text: a hyphenated uuid, in either case, which is
    /// written in lowercase. Anything else is `InvalidArgument`.
    #[deprecated(
        since = "0.2.0",
        note = "use `issue`, which takes the sender as an `Aci`"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn new<R: CryptoRng + Rng>(
        sender_uuid: String,
        sender_e164: Option<String>,
        key: PublicKey,
        sender_device_id: DeviceId,
        expiration: u64,
        signer: ServerCertificate,
        signer_key: &PrivateKey,
        csprng: &mut R,
    ) -> Result<Self> {
        let sender =
            parse_aci(&sender_uuid).ok_or(Error::InvalidArgument("sender uuid is not an ACI"))?;
        Self::issue(
            sender,
            sender_e164,
            key,
            sender_device_id,
            expiration,
            signer,
            signer_key,
            csprng,
        )
    }

    /// Issues a certificate for `sender`, written as a lowercase uuid string as Signal's
    /// server does, embedding `signer`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue<R: CryptoRng + Rng>(
        sender: Aci,
        sender_e164: Option<String>,
        key: PublicKey,
        sender_device_id: DeviceId,
        expiration: u64,
        signer: ServerCertificate,
        signer_key: &PrivateKey,
        csprng: &mut R,
    ) -> Result<Self> {
        if !(1..=MAX_DEVICE_ID).contains(&u32::from(sender_device_id)) {
            return Err(Error::InvalidArgument("device id out of range"));
        }
        let sender_uuid = canonical(sender);
        let certificate = proto::SenderCertificateData {
            sender_e164: sender_e164.clone(),
            sender_uuid: Some(proto::SenderUuid::UuidString(sender_uuid.clone())),
            sender_device: Some(sender_device_id.into()),
            expires: Some(expiration),
            identity_key: Some(key.serialize().to_vec()),
            signer: Some(proto::Signer::Certificate(signer.serialized.clone())),
        }
        .encode_to_vec();
        let signature = signer_key
            .calculate_signature(&certificate, csprng)
            .to_vec();
        let serialized = proto::SenderCertificate {
            certificate: Some(certificate.clone()),
            signature: Some(signature.clone()),
        }
        .encode_to_vec();
        Ok(Self {
            signer: SenderCertificateSigner::Embedded(signer),
            key,
            sender,
            sender_uuid,
            sender_e164,
            sender_device_id,
            expiration,
            certificate,
            signature,
            serialized,
        })
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let outer = proto::SenderCertificate::decode(bytes)
            .map_err(|_| malformed("bad sender certificate encoding"))?;
        let certificate = outer
            .certificate
            .ok_or_else(|| malformed("missing sender certificate"))?;
        let signature = outer
            .signature
            .ok_or_else(|| malformed("missing sender certificate signature"))?;
        let data = proto::SenderCertificateData::decode(certificate.as_slice())
            .map_err(|_| malformed("bad sender certificate encoding"))?;
        let oneofs = proto::SenderCertificateOneofs::decode(certificate.as_slice())
            .map_err(|_| malformed("bad sender certificate encoding"))?;
        if oneofs.uuid_strings.len() + oneofs.uuid_bytes.len() > 1 {
            return Err(malformed("more than one sender uuid"));
        }
        if oneofs.signer_certificates.len() + oneofs.signer_ids.len() > 1 {
            return Err(malformed("more than one signer"));
        }

        let sender_device_id = data
            .sender_device
            .filter(|id| (1..=MAX_DEVICE_ID).contains(id))
            .map(DeviceId::from)
            .ok_or_else(|| malformed("missing or invalid sender device"))?;
        let expiration = data
            .expires
            .ok_or_else(|| malformed("missing expiration"))?;
        let signer = match data.signer.ok_or_else(|| malformed("missing signer"))? {
            proto::Signer::Certificate(encoded) => {
                SenderCertificateSigner::Embedded(ServerCertificate::deserialize(&encoded)?)
            }
            proto::Signer::Id(id) => SenderCertificateSigner::Reference(id),
        };
        let sender = match data
            .sender_uuid
            .ok_or_else(|| malformed("missing sender uuid"))?
        {
            proto::SenderUuid::UuidString(text) => {
                parse_aci(&text).ok_or_else(|| malformed("bad sender uuid"))?
            }
            proto::SenderUuid::UuidBytes(raw) => Aci::from_uuid_bytes(
                <[u8; 16]>::try_from(raw.as_slice())
                    .map_err(|_| malformed("bad sender uuid length"))?,
            ),
        };
        let key = PublicKey::deserialize(
            data.identity_key
                .as_deref()
                .ok_or_else(|| malformed("missing sender identity key"))?,
        )?;

        Ok(Self {
            signer,
            key,
            sender,
            sender_uuid: canonical(sender),
            sender_e164: data.sender_e164,
            sender_device_id,
            expiration,
            certificate,
            signature,
            serialized: bytes.to_vec(),
        })
    }

    /// Checks the certificate at `now_millis` and only then yields the sender it vouches for.
    /// A certificate is still valid during the millisecond it expires.
    pub fn validated(
        &self,
        trust_roots: &TrustRoots,
        now_millis: u64,
    ) -> Result<ValidatedSenderCertificate> {
        self.check(trust_roots, now_millis)?;
        Ok(ValidatedSenderCertificate {
            certificate: self.clone(),
        })
    }

    /// A certificate is still valid during the millisecond it expires, as with [`Self::validated`].
    #[deprecated(
        since = "0.2.0",
        note = "use `validated`, which returns the sender fields once they are vouched for"
    )]
    pub fn validate(&self, trust_roots: &TrustRoots, now_millis: u64) -> Result<()> {
        self.check(trust_roots, now_millis)
    }

    fn check(&self, trust_roots: &TrustRoots, now_millis: u64) -> Result<()> {
        let server = self.server_certificate(trust_roots)?;
        trust_roots.validate_server_certificate(server)?;
        if !server
            .public_key()
            .verify_signature(&self.certificate, &self.signature)
        {
            return Err(Error::InvalidCertificate(
                "sender certificate not signed by the server",
            ));
        }
        if now_millis > self.expiration {
            return Err(Error::InvalidCertificate("sender certificate expired"));
        }
        Ok(())
    }

    fn server_certificate<'a>(
        &'a self,
        trust_roots: &'a TrustRoots,
    ) -> Result<&'a ServerCertificate> {
        match &self.signer {
            SenderCertificateSigner::Embedded(certificate) => Ok(certificate),
            SenderCertificateSigner::Reference(id) => trust_roots
                .known_server_certificate(*id)
                .ok_or(Error::InvalidCertificate("unknown server certificate id")),
        }
    }

    pub fn signer(&self) -> &SenderCertificateSigner {
        &self.signer
    }

    #[deprecated(
        since = "0.2.0",
        note = "unvalidated: read it from the `ValidatedSenderCertificate` that `validated` returns"
    )]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    #[deprecated(
        since = "0.2.0",
        note = "unvalidated: read it from the `ValidatedSenderCertificate` that `validated` returns"
    )]
    pub fn sender_uuid(&self) -> &str {
        &self.sender_uuid
    }

    #[deprecated(
        since = "0.2.0",
        note = "unvalidated: read it from the `ValidatedSenderCertificate` that `validated` returns"
    )]
    pub fn sender_e164(&self) -> Option<&str> {
        self.sender_e164.as_deref()
    }

    #[deprecated(
        since = "0.2.0",
        note = "unvalidated: read it from the `ValidatedSenderCertificate` that `validated` returns"
    )]
    pub fn sender_device_id(&self) -> DeviceId {
        self.sender_device_id
    }

    /// The envelope's sender key is compared with it before the certificate is validated, as
    /// libsignal does: a mismatch is refused whatever the certificate says.
    pub(super) fn unvalidated_key(&self) -> &PublicKey {
        &self.key
    }

    /// Only for a certificate the caller holds as its own, to bind its address when sending.
    pub(super) fn own_address(&self) -> ProtocolAddress {
        ProtocolAddress::new(self.sender_uuid.clone(), self.sender_device_id)
    }

    pub fn expiration(&self) -> u64 {
        self.expiration
    }

    pub fn serialized(&self) -> &[u8] {
        &self.serialized
    }
}

/// A sender certificate that passed [`SenderCertificate::validated`]: the only way to read the
/// sender it vouches for, so no caller acts on a sender nobody vouched for.
///
/// ```
/// use rusty_ratchet::sealed_sender::{SenderCertificate, TrustRoots};
///
/// fn sender(certificate: &SenderCertificate, roots: &TrustRoots, now: u64) -> rusty_ratchet::Result<String> {
///     Ok(certificate.validated(roots, now)?.sender_uuid().to_string())
/// }
/// ```
///
/// Reading the sender of an unvalidated certificate is deprecated:
///
/// ```compile_fail
/// #![deny(deprecated)]
/// use rusty_ratchet::sealed_sender::{SenderCertificate, TrustRoots};
///
/// fn sender(certificate: &SenderCertificate, _roots: &TrustRoots, _now: u64) -> rusty_ratchet::Result<String> {
///     Ok(certificate.sender_uuid().to_string())
/// }
/// ```
///
/// and a `ValidatedSenderCertificate` cannot be made without validating:
///
/// ```compile_fail,E0451
/// use rusty_ratchet::sealed_sender::{SenderCertificate, TrustRoots, ValidatedSenderCertificate};
///
/// fn sender(certificate: &SenderCertificate, _roots: &TrustRoots, _now: u64) -> rusty_ratchet::Result<String> {
///     let validated = ValidatedSenderCertificate { certificate: certificate.clone() };
///     Ok(validated.sender_uuid().to_string())
/// }
/// ```
///
/// Like the certificate's, its `Debug` names no sender.
#[derive(Clone)]
pub struct ValidatedSenderCertificate {
    certificate: SenderCertificate,
}

impl fmt::Debug for ValidatedSenderCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSenderCertificate")
            .field("certificate", &self.certificate)
            .finish()
    }
}

impl ValidatedSenderCertificate {
    pub fn sender_aci(&self) -> Aci {
        self.certificate.sender
    }

    /// The sender's ACI as a lowercase hyphenated uuid, whatever the certificate's wire form:
    /// the name of its [`ProtocolAddress`].
    pub fn sender_uuid(&self) -> &str {
        &self.certificate.sender_uuid
    }

    pub fn sender_e164(&self) -> Option<&str> {
        self.certificate.sender_e164.as_deref()
    }

    pub fn sender_device_id(&self) -> DeviceId {
        self.certificate.sender_device_id
    }

    /// The sender's identity key.
    pub fn key(&self) -> &PublicKey {
        &self.certificate.key
    }

    pub fn certificate(&self) -> &SenderCertificate {
        &self.certificate
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rand::rng;

    use super::*;
    use crate::curve::KeyPair;
    use crate::Aci;

    pub(crate) const SENDER_UUID: &str = "9d0652a3-dcc3-4d11-975f-74d61598733f";
    pub(crate) const EXPIRATION: u64 = 1_800_000_000_000;

    pub(crate) struct Authority {
        pub root: KeyPair,
        pub server: KeyPair,
        pub server_certificate: ServerCertificate,
    }

    impl Authority {
        pub(crate) fn new(key_id: u32) -> Self {
            let mut csprng = rng();
            let root = KeyPair::generate(&mut csprng);
            let server = KeyPair::generate(&mut csprng);
            let server_certificate =
                ServerCertificate::new(key_id, server.public_key, &root.private_key, &mut csprng);
            Self {
                root,
                server,
                server_certificate,
            }
        }

        pub(crate) fn trust_roots(&self) -> TrustRoots {
            TrustRoots::new(vec![self.root.public_key])
        }

        pub(crate) fn issue(&self, key: PublicKey, device: u32) -> SenderCertificate {
            SenderCertificate::issue(
                parse_aci(SENDER_UUID).unwrap(),
                Some("+15550000001".to_string()),
                key,
                device.into(),
                EXPIRATION,
                self.server_certificate.clone(),
                &self.server.private_key,
                &mut rng(),
            )
            .unwrap()
        }

        /// Signs arbitrary certificate data with the server key, to build what `new` refuses to.
        pub(crate) fn sign_raw(&self, data: proto::SenderCertificateData) -> Vec<u8> {
            self.sign_encoded(data.encode_to_vec())
        }

        /// Signs encoded certificate data, which may repeat fields prost would merge.
        pub(crate) fn sign_encoded(&self, certificate: Vec<u8>) -> Vec<u8> {
            let signature = self
                .server
                .private_key
                .calculate_signature(&certificate, &mut rng())
                .to_vec();
            proto::SenderCertificate {
                certificate: Some(certificate),
                signature: Some(signature),
            }
            .encode_to_vec()
        }

        pub(crate) fn raw_data(&self, key: PublicKey) -> proto::SenderCertificateData {
            proto::SenderCertificateData {
                sender_e164: None,
                sender_uuid: Some(proto::SenderUuid::UuidString(SENDER_UUID.to_string())),
                sender_device: Some(1),
                expires: Some(EXPIRATION),
                identity_key: Some(key.serialize().to_vec()),
                signer: Some(proto::Signer::Certificate(
                    self.server_certificate.serialized.clone(),
                )),
            }
        }
    }

    type Mutation = dyn Fn(&mut proto::SenderCertificateData);

    fn sender_key() -> PublicKey {
        KeyPair::generate(&mut rng()).public_key
    }

    #[test]
    fn issued_certificate_round_trips_and_validates() {
        let authority = Authority::new(7);
        let key = sender_key();
        let issued = authority.issue(key, 3);
        let parsed = SenderCertificate::deserialize(issued.serialized()).unwrap();
        assert_eq!(parsed.expiration(), EXPIRATION);
        let sender = parsed
            .validated(&authority.trust_roots(), EXPIRATION)
            .unwrap();
        assert_eq!(sender.sender_uuid(), SENDER_UUID);
        assert_eq!(sender.sender_e164(), Some("+15550000001"));
        assert_eq!(sender.sender_device_id(), DeviceId::from(3));
        assert_eq!(sender.key(), &key);
        assert_eq!(sender.certificate().serialized(), issued.serialized());
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_validate_agrees_with_validated() {
        let authority = Authority::new(7);
        let certificate = authority.issue(sender_key(), 1);
        for now in [0, EXPIRATION, EXPIRATION + 1] {
            assert_eq!(
                certificate.validate(&authority.trust_roots(), now).is_ok(),
                certificate.validated(&authority.trust_roots(), now).is_ok()
            );
        }
        let sender = certificate.validated(&authority.trust_roots(), 0).unwrap();
        assert_eq!(certificate.sender_uuid(), sender.sender_uuid());
        assert_eq!(certificate.key(), sender.key());
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let authority = Authority::new(7);
        let certificate = authority.issue(sender_key(), 1);
        assert!(matches!(
            certificate.validated(&authority.trust_roots(), EXPIRATION + 1),
            Err(Error::InvalidCertificate("sender certificate expired"))
        ));
    }

    #[test]
    fn foreign_trust_root_is_rejected() {
        let authority = Authority::new(7);
        let other = Authority::new(7);
        let certificate = authority.issue(sender_key(), 1);
        assert!(matches!(
            certificate.validated(&other.trust_roots(), 0),
            Err(Error::InvalidCertificate(
                "server certificate not signed by a trust root"
            ))
        ));
    }

    #[test]
    fn any_configured_root_may_sign() {
        let authority = Authority::new(7);
        let other = Authority::new(8);
        let roots = TrustRoots::new(vec![other.root.public_key, authority.root.public_key]);
        authority
            .issue(sender_key(), 1)
            .validated(&roots, 0)
            .unwrap();
    }

    #[test]
    fn revoked_server_certificate_is_rejected() {
        let authority = Authority::new(0xDEAD_C357);
        let roots = authority.trust_roots().with_revoked_key_id(0xDEAD_C357);
        assert!(matches!(
            authority.issue(sender_key(), 1).validated(&roots, 0),
            Err(Error::InvalidCertificate("revoked server certificate"))
        ));
    }

    #[test]
    fn certificate_signed_by_another_server_key_is_rejected() {
        let authority = Authority::new(7);
        let impostor = Authority::new(7);
        let forged = SenderCertificate::issue(
            sender_aci(),
            None,
            sender_key(),
            1.into(),
            EXPIRATION,
            authority.server_certificate.clone(),
            &impostor.server.private_key,
            &mut rng(),
        )
        .unwrap();
        assert!(matches!(
            forged.validated(&authority.trust_roots(), 0),
            Err(Error::InvalidCertificate(
                "sender certificate not signed by the server"
            ))
        ));
    }

    #[test]
    fn tampered_certificate_data_breaks_the_signature() {
        let authority = Authority::new(7);
        let mut outer =
            proto::SenderCertificate::decode(authority.issue(sender_key(), 1).serialized())
                .unwrap();
        let mut data =
            proto::SenderCertificateData::decode(outer.certificate.as_deref().unwrap()).unwrap();
        data.expires = Some(u64::MAX);
        outer.certificate = Some(data.encode_to_vec());
        let tampered = SenderCertificate::deserialize(&outer.encode_to_vec()).unwrap();
        assert!(tampered.validated(&authority.trust_roots(), 0).is_err());
    }

    #[test]
    fn referenced_server_certificate_needs_to_be_known() {
        let authority = Authority::new(0x7357);
        let mut data = authority.raw_data(sender_key());
        data.signer = Some(proto::Signer::Id(0x7357));
        data.sender_uuid = Some(proto::SenderUuid::UuidBytes(vec![0xab; 16]));
        let certificate = SenderCertificate::deserialize(&authority.sign_raw(data)).unwrap();
        assert!(matches!(
            certificate.validated(&authority.trust_roots(), 0),
            Err(Error::InvalidCertificate("unknown server certificate id"))
        ));
        let roots = authority
            .trust_roots()
            .with_known_server_certificate(authority.server_certificate.clone());
        assert_eq!(
            certificate.validated(&roots, 0).unwrap().sender_uuid(),
            "abababab-abab-abab-abab-abababababab"
        );
    }

    #[test]
    fn known_server_certificate_still_needs_a_trust_root() {
        let authority = Authority::new(0x7357);
        let other = Authority::new(1);
        let mut data = authority.raw_data(sender_key());
        data.signer = Some(proto::Signer::Id(0x7357));
        let certificate = SenderCertificate::deserialize(&authority.sign_raw(data)).unwrap();
        let roots = other
            .trust_roots()
            .with_known_server_certificate(authority.server_certificate.clone());
        assert!(certificate.validated(&roots, 0).is_err());
    }

    #[test]
    fn malformed_certificates_are_rejected_on_parse() {
        let authority = Authority::new(7);
        let key = sender_key();
        let cases: Vec<(&str, Box<Mutation>)> = vec![
            ("no device", Box::new(|d| d.sender_device = None)),
            ("device 0", Box::new(|d| d.sender_device = Some(0))),
            ("device 128", Box::new(|d| d.sender_device = Some(128))),
            ("no expiration", Box::new(|d| d.expires = None)),
            ("no signer", Box::new(|d| d.signer = None)),
            ("no uuid", Box::new(|d| d.sender_uuid = None)),
            (
                "short uuid",
                Box::new(|d| d.sender_uuid = Some(proto::SenderUuid::UuidBytes(vec![1; 15]))),
            ),
            ("no key", Box::new(|d| d.identity_key = None)),
            ("bad key", Box::new(|d| d.identity_key = Some(vec![5; 32]))),
            (
                "bad server certificate",
                Box::new(|d| d.signer = Some(proto::Signer::Certificate(vec![0xff; 3]))),
            ),
        ];
        for (name, mutate) in cases {
            let mut data = authority.raw_data(key);
            mutate(&mut data);
            assert!(
                SenderCertificate::deserialize(&authority.sign_raw(data)).is_err(),
                "{name}"
            );
        }
        assert!(SenderCertificate::deserialize(&[]).is_err());
        assert!(SenderCertificate::deserialize(&[0x0a, 0x05, 0x01]).is_err());
        assert!(ServerCertificate::deserialize(&[]).is_err());
    }

    #[test]
    fn truncated_certificates_never_parse_into_something_valid() {
        let authority = Authority::new(7);
        let serialized = authority.issue(sender_key(), 1).serialized().to_vec();
        for len in 0..serialized.len() {
            if let Ok(certificate) = SenderCertificate::deserialize(&serialized[..len]) {
                assert!(certificate.validated(&authority.trust_roots(), 0).is_err());
            }
        }
    }

    const SENDER_BYTES: [u8; 16] = [
        0x9d, 0x06, 0x52, 0xa3, 0xdc, 0xc3, 0x4d, 0x11, 0x97, 0x5f, 0x74, 0xd6, 0x15, 0x98, 0x73,
        0x3f,
    ];

    fn sender_aci() -> Aci {
        Aci::from_uuid_bytes(SENDER_BYTES)
    }

    fn only_uuid(uuid: proto::SenderUuid) -> Vec<u8> {
        proto::SenderCertificateData {
            sender_uuid: Some(uuid),
            ..Default::default()
        }
        .encode_to_vec()
    }

    fn only_signer(signer: proto::Signer) -> Vec<u8> {
        proto::SenderCertificateData {
            signer: Some(signer),
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn certificate_issued_for_an_aci_round_trips_in_its_string_form() {
        let authority = Authority::new(7);
        let issued = SenderCertificate::issue(
            sender_aci(),
            None,
            sender_key(),
            2.into(),
            EXPIRATION,
            authority.server_certificate.clone(),
            &authority.server.private_key,
            &mut rng(),
        )
        .unwrap();
        let outer = proto::SenderCertificate::decode(issued.serialized()).unwrap();
        let data =
            proto::SenderCertificateData::decode(outer.certificate.as_deref().unwrap()).unwrap();
        assert_eq!(
            data.sender_uuid,
            Some(proto::SenderUuid::UuidString(SENDER_UUID.to_string()))
        );
        let sender = SenderCertificate::deserialize(issued.serialized())
            .unwrap()
            .validated(&authority.trust_roots(), 0)
            .unwrap();
        assert_eq!(sender.sender_aci(), sender_aci());
        assert_eq!(sender.sender_uuid(), SENDER_UUID);
    }

    #[test]
    fn every_wire_form_of_a_uuid_names_one_canonical_sender() {
        let authority = Authority::new(7);
        let key = sender_key();
        for uuid in [
            proto::SenderUuid::UuidString(SENDER_UUID.to_string()),
            proto::SenderUuid::UuidString(SENDER_UUID.to_uppercase()),
            proto::SenderUuid::UuidBytes(SENDER_BYTES.to_vec()),
        ] {
            let mut data = authority.raw_data(key);
            data.sender_uuid = Some(uuid.clone());
            let sender = SenderCertificate::deserialize(&authority.sign_raw(data))
                .unwrap()
                .validated(&authority.trust_roots(), 0)
                .unwrap();
            assert_eq!(sender.sender_aci(), sender_aci(), "{uuid:?}");
            assert_eq!(sender.sender_uuid(), SENDER_UUID, "{uuid:?}");
        }
    }

    #[test]
    fn a_sender_that_is_not_an_aci_is_refused() {
        let authority = Authority::new(7);
        let key = sender_key();
        for text in [
            "not a uuid".to_string(),
            SENDER_UUID.replace('-', ""),
            format!("PNI:{SENDER_UUID}"),
            format!("ACI:{SENDER_UUID}"),
            format!("{{{SENDER_UUID}}}"),
        ] {
            let mut data = authority.raw_data(key);
            data.sender_uuid = Some(proto::SenderUuid::UuidString(text.clone()));
            assert!(
                matches!(
                    SenderCertificate::deserialize(&authority.sign_raw(data)),
                    Err(Error::InvalidCertificate("bad sender uuid"))
                ),
                "{text}"
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn the_string_constructor_refuses_what_is_not_an_aci_and_canonicalizes_the_rest() {
        let authority = Authority::new(7);
        let issue = |uuid: &str| {
            SenderCertificate::new(
                uuid.to_string(),
                None,
                sender_key(),
                1.into(),
                EXPIRATION,
                authority.server_certificate.clone(),
                &authority.server.private_key,
                &mut rng(),
            )
        };
        assert!(matches!(
            issue("someone"),
            Err(Error::InvalidArgument("sender uuid is not an ACI"))
        ));
        let upper = issue(&SENDER_UUID.to_uppercase()).unwrap();
        assert_eq!(upper.sender_uuid(), SENDER_UUID);
        assert_eq!(
            SenderCertificate::deserialize(upper.serialized())
                .unwrap()
                .sender_uuid(),
            SENDER_UUID
        );
    }

    #[test]
    fn a_certificate_naming_its_sender_twice_is_refused() {
        let authority = Authority::new(7);
        let key = sender_key();
        let other = "0a1b2c3d-4e5f-4061-8273-94a5b6c7d8e9";
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "string then bytes",
                only_uuid(proto::SenderUuid::UuidBytes([0x11; 16].to_vec())),
            ),
            (
                "string then string",
                only_uuid(proto::SenderUuid::UuidString(other.to_string())),
            ),
            (
                "the same string twice",
                only_uuid(proto::SenderUuid::UuidString(SENDER_UUID.to_string())),
            ),
        ];
        for (name, extra) in cases {
            let mut encoded = authority.raw_data(key).encode_to_vec();
            encoded.extend(extra);
            assert!(
                matches!(
                    SenderCertificate::deserialize(&authority.sign_encoded(encoded)),
                    Err(Error::InvalidCertificate("more than one sender uuid"))
                ),
                "{name}"
            );
        }
        let mut bytes_first = only_uuid(proto::SenderUuid::UuidBytes(SENDER_BYTES.to_vec()));
        bytes_first.extend(authority.raw_data(key).encode_to_vec());
        assert!(SenderCertificate::deserialize(&authority.sign_encoded(bytes_first)).is_err());
    }

    #[test]
    fn a_certificate_naming_its_signer_twice_is_refused() {
        let authority = Authority::new(7);
        let key = sender_key();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("certificate then id", only_signer(proto::Signer::Id(7))),
            (
                "certificate twice",
                only_signer(proto::Signer::Certificate(
                    Authority::new(7).server_certificate.serialized.clone(),
                )),
            ),
        ];
        for (name, extra) in cases {
            let mut encoded = authority.raw_data(key).encode_to_vec();
            encoded.extend(extra);
            assert!(
                matches!(
                    SenderCertificate::deserialize(&authority.sign_encoded(encoded)),
                    Err(Error::InvalidCertificate("more than one signer"))
                ),
                "{name}"
            );
        }
        let mut id_twice = authority.raw_data(key);
        id_twice.signer = Some(proto::Signer::Id(7));
        let mut encoded = id_twice.encode_to_vec();
        encoded.extend(only_signer(proto::Signer::Id(8)));
        assert!(matches!(
            SenderCertificate::deserialize(&authority.sign_encoded(encoded)),
            Err(Error::InvalidCertificate("more than one signer"))
        ));
    }

    #[test]
    fn debug_output_names_no_sender() {
        let authority = Authority::new(7);
        let key = sender_key();
        let certificate = authority.issue(key, 3);
        let validated = certificate.validated(&authority.trust_roots(), 0).unwrap();
        for printed in [format!("{certificate:?}"), format!("{validated:?}")] {
            assert!(!printed.contains(SENDER_UUID), "{printed}");
            assert!(!printed.contains("15550000001"), "{printed}");
            assert!(!printed.contains(&format!("{key:?}")), "{printed}");
            assert!(
                !printed.contains(&format!("{:?}", key.serialize())),
                "{printed}"
            );
            assert!(printed.contains("expiration"), "{printed}");
        }
    }

    #[test]
    fn device_id_out_of_range_is_refused_when_issuing() {
        let authority = Authority::new(7);
        let result = SenderCertificate::issue(
            sender_aci(),
            None,
            sender_key(),
            0.into(),
            EXPIRATION,
            authority.server_certificate.clone(),
            &authority.server.private_key,
            &mut rng(),
        );
        assert!(result.is_err());
    }
}
