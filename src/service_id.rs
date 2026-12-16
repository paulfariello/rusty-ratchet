//! Signal service identifiers: an account's ACI or its phone-number identity (PNI).

const UUID_LEN: usize = 16;
const KIND_ACI: u8 = 0x00;
const KIND_PNI: u8 = 0x01;
const UUID_STRING_LEN: usize = 36;
const HYPHENS: [usize; 4] = [8, 13, 18, 23];
const PNI_PREFIX: &str = "PNI:";

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Aci([u8; UUID_LEN]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Pni([u8; UUID_LEN]);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum ServiceId {
    Aci(Aci),
    Pni(Pni),
}

impl Aci {
    pub const fn from_uuid_bytes(bytes: [u8; UUID_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn uuid_bytes(&self) -> [u8; UUID_LEN] {
        self.0
    }
}

impl Pni {
    pub const fn from_uuid_bytes(bytes: [u8; UUID_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn uuid_bytes(&self) -> [u8; UUID_LEN] {
        self.0
    }
}

impl From<Aci> for ServiceId {
    fn from(aci: Aci) -> Self {
        Self::Aci(aci)
    }
}

impl From<Pni> for ServiceId {
    fn from(pni: Pni) -> Self {
        Self::Pni(pni)
    }
}

impl ServiceId {
    pub const fn uuid_bytes(&self) -> [u8; UUID_LEN] {
        match self {
            Self::Aci(aci) => aci.0,
            Self::Pni(pni) => pni.0,
        }
    }

    /// Kind byte then UUID, used where ACIs and PNIs share a fixed-size field.
    pub fn fixed_width_binary(&self) -> [u8; UUID_LEN + 1] {
        let mut out = [0; UUID_LEN + 1];
        out[0] = match self {
            Self::Aci(_) => KIND_ACI,
            Self::Pni(_) => KIND_PNI,
        };
        out[1..].copy_from_slice(&self.uuid_bytes());
        out
    }

    /// The bare UUID for an ACI (for compatibility with pre-PNI data), kind-prefixed otherwise.
    pub fn binary(&self) -> Vec<u8> {
        match self {
            Self::Aci(aci) => aci.0.to_vec(),
            Self::Pni(_) => self.fixed_width_binary().to_vec(),
        }
    }

    /// Inverse of [`Self::binary`]: an ACI is only accepted bare, so each ID has one encoding.
    pub fn parse_binary(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            UUID_LEN => Some(Self::Aci(Aci(bytes.try_into().ok()?))),
            _ => match Self::parse_fixed_width_binary(bytes)? {
                Self::Aci(_) => None,
                pni => Some(pni),
            },
        }
    }

    /// The bare hyphenated UUID for an ACI, `PNI:` then the UUID for a PNI, lowercase, as
    /// Signal names accounts in protocol addresses.
    pub fn service_id_string(&self) -> String {
        let uuid = self.uuid_bytes();
        let mut out = String::with_capacity(PNI_PREFIX.len() + UUID_STRING_LEN);
        if let Self::Pni(_) = self {
            out.push_str(PNI_PREFIX);
        }
        for (i, byte) in uuid.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Inverse of [`Self::service_id_string`]; hex digits may be uppercase, but only the
    /// hyphenated UUID form is accepted, as libsignal does.
    pub fn parse_service_id_string(input: &str) -> Option<Self> {
        match input.strip_prefix(PNI_PREFIX) {
            Some(uuid) => parse_hyphenated_uuid(uuid).map(|uuid| Self::Pni(Pni(uuid))),
            None => parse_hyphenated_uuid(input).map(|uuid| Self::Aci(Aci(uuid))),
        }
    }

    pub fn parse_fixed_width_binary(bytes: &[u8]) -> Option<Self> {
        let (&kind, uuid) = bytes.split_first()?;
        let uuid: [u8; UUID_LEN] = uuid.try_into().ok()?;
        match kind {
            KIND_ACI => Some(Self::Aci(Aci(uuid))),
            KIND_PNI => Some(Self::Pni(Pni(uuid))),
            _ => None,
        }
    }
}

fn parse_hyphenated_uuid(input: &str) -> Option<[u8; UUID_LEN]> {
    let bytes = input.as_bytes();
    if bytes.len() != UUID_STRING_LEN || HYPHENS.iter().any(|&at| bytes[at] != b'-') {
        return None;
    }
    let mut digits = bytes
        .iter()
        .enumerate()
        .filter(|(at, _)| !HYPHENS.contains(at))
        .map(|(_, &digit)| char::from(digit).to_digit(16));
    let mut uuid = [0; UUID_LEN];
    for byte in &mut uuid {
        let high = digits.next()??;
        let low = digits.next()??;
        *byte = u8::try_from(high << 4 | low).ok()?;
    }
    Some(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: [u8; 16] = [7; 16];

    #[test]
    fn aci_binary_is_the_bare_uuid() {
        let aci = ServiceId::from(Aci::from_uuid_bytes(UUID));
        assert_eq!(aci.binary(), UUID);
        assert_eq!(aci.fixed_width_binary()[0], 0);
        assert_eq!(ServiceId::parse_binary(&aci.binary()), Some(aci));
    }

    #[test]
    fn pni_binary_is_kind_prefixed() {
        let pni = ServiceId::from(Pni::from_uuid_bytes(UUID));
        assert_eq!(pni.binary()[0], 1);
        assert_eq!(&pni.binary()[1..], UUID);
        assert_eq!(ServiceId::parse_binary(&pni.binary()), Some(pni));
    }

    #[test]
    fn standard_binary_has_one_encoding_per_aci() {
        let aci = ServiceId::from(Aci::from_uuid_bytes(UUID));
        let prefixed = aci.fixed_width_binary();
        assert_eq!(ServiceId::parse_binary(&prefixed), None);
        assert_eq!(ServiceId::parse_fixed_width_binary(&prefixed), Some(aci));
    }

    #[test]
    fn rejects_unknown_kinds_and_lengths() {
        let mut bytes = [1u8; 17];
        bytes[0] = 2;
        assert_eq!(ServiceId::parse_fixed_width_binary(&bytes), None);
        assert_eq!(ServiceId::parse_binary(&bytes), None);
        assert_eq!(ServiceId::parse_binary(&bytes[..15]), None);
        assert_eq!(ServiceId::parse_fixed_width_binary(&bytes[..16]), None);
    }

    const UUID_STRING: &str = "07070707-0707-0707-0707-070707070707";

    #[test]
    fn service_id_strings_round_trip() {
        let aci = ServiceId::from(Aci::from_uuid_bytes(UUID));
        let pni = ServiceId::from(Pni::from_uuid_bytes(UUID));
        assert_eq!(aci.service_id_string(), UUID_STRING);
        assert_eq!(pni.service_id_string(), format!("PNI:{UUID_STRING}"));
        assert_eq!(ServiceId::parse_service_id_string(UUID_STRING), Some(aci));
        assert_eq!(
            ServiceId::parse_service_id_string(&format!("PNI:{UUID_STRING}")),
            Some(pni)
        );
    }

    #[test]
    fn service_id_strings_accept_uppercase_hex() {
        let parsed =
            ServiceId::parse_service_id_string("A1B2C3D4-E5F6-4789-8ABC-DEF012345678").unwrap();
        assert_eq!(
            parsed.service_id_string(),
            "a1b2c3d4-e5f6-4789-8abc-def012345678"
        );
    }

    #[test]
    fn service_id_strings_are_hyphenated_uuids_only() {
        for input in [
            "",
            "alice@example.org",
            "07070707070707070707070707070707",
            "{07070707-0707-0707-0707-070707070707}",
            "urn:uuid:07070707-0707-0707-0707-070707070707",
            "0707070-70707-0707-0707-070707070707",
            "07070707-0707-0707-0707-07070707070g",
            "07070707-0707-0707-0707-0707070707070",
            "ACI:07070707-0707-0707-0707-070707070707",
            "pni:07070707-0707-0707-0707-070707070707",
            "+07070707-0707-0707-0707-070707070707",
        ] {
            assert_eq!(ServiceId::parse_service_id_string(input), None, "{input}");
        }
    }
}
