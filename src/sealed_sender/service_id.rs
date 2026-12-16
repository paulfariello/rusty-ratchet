use std::fmt;

const UUID_LEN: usize = 16;
const PNI_PREFIX: &str = "PNI:";
const ACI_PREFIX: &str = "ACI:";

pub const FIXED_WIDTH_LEN: usize = UUID_LEN + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceIdKind {
    Aci = 0,
    Pni = 1,
}

/// An account (ACI) or phone number (PNI) identifier, as used to address recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceId {
    kind: ServiceIdKind,
    uuid: [u8; UUID_LEN],
}

impl ServiceId {
    pub fn aci(uuid: [u8; UUID_LEN]) -> Self {
        Self {
            kind: ServiceIdKind::Aci,
            uuid,
        }
    }

    pub fn pni(uuid: [u8; UUID_LEN]) -> Self {
        Self {
            kind: ServiceIdKind::Pni,
            uuid,
        }
    }

    pub fn kind(&self) -> ServiceIdKind {
        self.kind
    }

    pub fn uuid(&self) -> &[u8; UUID_LEN] {
        &self.uuid
    }

    /// Plain UUIDs are ACIs; PNIs carry a `PNI:` prefix.
    pub fn parse(text: &str) -> Option<Self> {
        if let Some(rest) = text.strip_prefix(PNI_PREFIX) {
            return parse_uuid(rest).map(Self::pni);
        }
        parse_uuid(text.strip_prefix(ACI_PREFIX).unwrap_or(text)).map(Self::aci)
    }

    pub fn fixed_width_binary(&self) -> [u8; FIXED_WIDTH_LEN] {
        let mut out = [0u8; FIXED_WIDTH_LEN];
        out[0] = self.kind as u8;
        out[1..].copy_from_slice(&self.uuid);
        out
    }

    pub fn from_fixed_width_binary(bytes: &[u8; FIXED_WIDTH_LEN]) -> Option<Self> {
        let kind = match bytes[0] {
            0 => ServiceIdKind::Aci,
            1 => ServiceIdKind::Pni,
            _ => return None,
        };
        let mut uuid = [0u8; UUID_LEN];
        uuid.copy_from_slice(&bytes[1..]);
        Some(Self { kind, uuid })
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == ServiceIdKind::Pni {
            f.write_str(PNI_PREFIX)?;
        }
        f.write_str(&format_uuid(&self.uuid))
    }
}

pub(crate) fn format_uuid(uuid: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn parse_uuid(text: &str) -> Option<[u8; UUID_LEN]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') {
        return None;
    }
    let digits: Vec<u8> = bytes.iter().copied().filter(|&b| b != b'-').collect();
    if digits.len() != 2 * UUID_LEN || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut uuid = [0u8; UUID_LEN];
    for (out, pair) in uuid.iter_mut().zip(digits.chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *out = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "aaaaaaaa-7000-11eb-b32a-33b8a8a487a6";
    const RAW: [u8; 16] = [
        0xaa, 0xaa, 0xaa, 0xaa, 0x70, 0x00, 0x11, 0xeb, 0xb3, 0x2a, 0x33, 0xb8, 0xa8, 0xa4, 0x87,
        0xa6,
    ];

    #[test]
    fn plain_uuid_is_an_aci() {
        let id = ServiceId::parse(TEXT).unwrap();
        assert_eq!(id, ServiceId::aci(RAW));
        assert_eq!(id.to_string(), TEXT);
        assert_eq!(id.fixed_width_binary()[0], 0);
    }

    #[test]
    fn pni_keeps_its_prefix() {
        let text = format!("PNI:{TEXT}");
        let id = ServiceId::parse(&text).unwrap();
        assert_eq!(id, ServiceId::pni(RAW));
        assert_eq!(id.to_string(), text);
        assert_eq!(id.fixed_width_binary()[0], 1);
    }

    #[test]
    fn upper_case_hex_is_accepted() {
        assert_eq!(
            ServiceId::parse(&TEXT.to_uppercase()),
            Some(ServiceId::aci(RAW))
        );
    }

    #[test]
    fn malformed_text_is_rejected() {
        for bad in [
            "",
            "aaaaaaaa7000-11eb-b32a-33b8a8a487a6",
            "aaaaaaaa-7000-11eb-b32a-33b8a8a487a",
            "gaaaaaaa-7000-11eb-b32a-33b8a8a487a6",
            "+aaaaaaa-7000-11eb-b32a-33b8a8a487a6",
            "XYZ:aaaaaaaa-7000-11eb-b32a-33b8a8a487a6",
        ] {
            assert_eq!(ServiceId::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn fixed_width_round_trips_and_rejects_unknown_kinds() {
        let id = ServiceId::pni(RAW);
        assert_eq!(
            ServiceId::from_fixed_width_binary(&id.fixed_width_binary()),
            Some(id)
        );
        let mut bad = id.fixed_width_binary();
        bad[0] = 2;
        assert_eq!(ServiceId::from_fixed_width_binary(&bad), None);
    }
}
