//! Signal service identifiers: an account's ACI or its phone-number identity (PNI).

const UUID_LEN: usize = 16;
const KIND_ACI: u8 = 0x00;
const KIND_PNI: u8 = 0x01;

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
}
