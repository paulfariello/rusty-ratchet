//! Safety numbers: the numeric fingerprint two users compare to authenticate each other's
//! identity keys, either read aloud (60 digits) or scanned as a QR code.

use std::fmt;
use std::ops::RangeInclusive;

use prost::Message;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

use super::error::{Error, Result};
use super::identity::IdentityKey;
use super::proto;

/// Version current Signal clients use: stable identifiers are ACI service ids.
pub const SAFETY_NUMBER_VERSION: u32 = 2;
/// Hash iteration count current Signal clients use.
pub const SAFETY_NUMBER_ITERATIONS: u32 = 5200;

const ITERATION_RANGE: RangeInclusive<u32> = 2..=1_000_000;
/// Hash format version, distinct from the fingerprint version and never changed so far.
const HASH_VERSION: [u8; 2] = [0, 0];
const DISPLAY_CHUNKS: usize = 6;
const DISPLAY_CHUNK_LEN: usize = 5;
const SCANNABLE_LEN: usize = 32;

fn identity_hash(iterations: u32, id: &[u8], key: &IdentityKey) -> [u8; 64] {
    let key = key.serialize();
    let mut hash: [u8; 64] = Sha512::new()
        .chain_update(HASH_VERSION)
        .chain_update(key)
        .chain_update(id)
        .chain_update(key)
        .finalize()
        .into();
    for _ in 1..iterations {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(key)
            .finalize()
            .into();
    }
    hash
}

fn display_digits(hash: &[u8; 64]) -> String {
    hash.as_chunks::<DISPLAY_CHUNK_LEN>()
        .0
        .iter()
        .take(DISPLAY_CHUNKS)
        .map(|chunk| {
            let n = chunk.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
            format!("{:05}", n % 100_000)
        })
        .collect()
}

fn scannable_part(hash: &[u8; 64]) -> [u8; SCANNABLE_LEN] {
    hash[..SCANNABLE_LEN].try_into().expect("hash is longer")
}

#[derive(Clone, Debug)]
pub struct Fingerprint {
    display: DisplayableFingerprint,
    scannable: ScannableFingerprint,
}

impl Fingerprint {
    pub fn new(
        version: u32,
        iterations: u32,
        local_id: &[u8],
        local_key: &IdentityKey,
        remote_id: &[u8],
        remote_key: &IdentityKey,
    ) -> Result<Self> {
        if !ITERATION_RANGE.contains(&iterations) {
            return Err(Error::InvalidFingerprint("iteration count out of range"));
        }
        let local = identity_hash(iterations, local_id, local_key);
        let remote = identity_hash(iterations, remote_id, remote_key);
        Ok(Self {
            display: DisplayableFingerprint {
                local: display_digits(&local),
                remote: display_digits(&remote),
            },
            scannable: ScannableFingerprint {
                version,
                local: scannable_part(&local),
                remote: scannable_part(&remote),
            },
        })
    }

    /// The safety number current Signal clients show, from both parties' ACIs (raw 16-byte UUIDs,
    /// which is also the ACI service id binary form).
    pub fn from_aci(
        local_aci: &[u8; 16],
        local_key: &IdentityKey,
        remote_aci: &[u8; 16],
        remote_key: &IdentityKey,
    ) -> Self {
        Self::new(
            SAFETY_NUMBER_VERSION,
            SAFETY_NUMBER_ITERATIONS,
            local_aci,
            local_key,
            remote_aci,
            remote_key,
        )
        .expect("the iteration count is in range")
    }

    pub fn display(&self) -> &DisplayableFingerprint {
        &self.display
    }

    pub fn scannable(&self) -> &ScannableFingerprint {
        &self.scannable
    }
}

#[derive(Clone, Debug)]
pub struct DisplayableFingerprint {
    local: String,
    remote: String,
}

impl DisplayableFingerprint {
    fn sorted(&self) -> (&str, &str) {
        if self.local < self.remote {
            (&self.local, &self.remote)
        } else {
            (&self.remote, &self.local)
        }
    }
}

/// Equal when both parties would show the same digits, whichever side computed each value.
impl PartialEq for DisplayableFingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.sorted() == other.sorted()
    }
}

impl Eq for DisplayableFingerprint {}

impl fmt::Display for DisplayableFingerprint {
    /// Sorted so both parties show the same 60 digits whatever side they are on.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (first, second) = self.sorted();
        write!(f, "{first}{second}")
    }
}

#[derive(Clone, Debug)]
pub struct ScannableFingerprint {
    version: u32,
    local: [u8; 32],
    remote: [u8; 32],
}

impl ScannableFingerprint {
    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn serialize(&self) -> Vec<u8> {
        proto::CombinedFingerprints {
            version: Some(self.version),
            local_fingerprint: Some(logical(&self.local)),
            remote_fingerprint: Some(logical(&self.remote)),
        }
        .encode_to_vec()
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self> {
        let combined = decode_combined(bytes)?;
        let part = |logical: Option<proto::LogicalFingerprint>| {
            content(logical)?
                .try_into()
                .map_err(|_| Error::InvalidFingerprint("wrong fingerprint length"))
        };
        Ok(Self {
            version: combined
                .version
                .ok_or(Error::InvalidFingerprint("missing version"))?,
            local: part(combined.local_fingerprint)?,
            remote: part(combined.remote_fingerprint)?,
        })
    }

    /// Whether the fingerprint scanned from the other party's screen matches ours. A version
    /// mismatch is an error rather than `false`: it means one side must upgrade, not that the keys
    /// differ.
    pub fn compare(&self, theirs: &[u8]) -> Result<bool> {
        let combined = decode_combined(theirs)?;
        let their_version = combined.version.unwrap_or(0);
        if their_version != self.version {
            return Err(Error::FingerprintVersionMismatch {
                theirs: their_version,
                ours: self.version,
            });
        }
        let their_local = content(combined.local_fingerprint)?;
        let their_remote = content(combined.remote_fingerprint)?;
        let same = their_local.ct_eq(&self.remote) & their_remote.ct_eq(&self.local);
        Ok(same.into())
    }
}

fn logical(content: &[u8; SCANNABLE_LEN]) -> proto::LogicalFingerprint {
    proto::LogicalFingerprint {
        content: Some(content.to_vec()),
    }
}

fn decode_combined(bytes: &[u8]) -> Result<proto::CombinedFingerprints> {
    proto::CombinedFingerprints::decode(bytes)
        .map_err(|_| Error::InvalidFingerprint("malformed protobuf"))
}

fn content(logical: Option<proto::LogicalFingerprint>) -> Result<Vec<u8>> {
    logical
        .and_then(|logical| logical.content)
        .ok_or(Error::InvalidFingerprint("missing fingerprint"))
}

#[cfg(test)]
mod tests {
    use super::super::error::Error;
    use super::super::identity::IdentityKeyPair;
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Public test vectors shared by every libsignal implementation (testVectorsVersion1/2).
    const ALICE_IDENTITY: &str =
        "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868";
    const BOB_IDENTITY: &str = "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b";
    const ALICE_E164: &str = "+14152222222";
    const BOB_E164: &str = "+14153333333";
    const DISPLAYABLE: &str = "300354477692869396892869876765458257569162576843440918079131";
    const ALICE_FPRINT: &str = "1e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df";
    const BOB_FPRINT: &str = "d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d";

    fn scannable_hex(version: u8, local: &str, remote: &str) -> String {
        format!("080{version}12220a20{local}1a220a20{remote}")
    }

    fn vector_keys() -> (IdentityKey, IdentityKey) {
        (
            IdentityKey::decode(&hex(ALICE_IDENTITY)).unwrap(),
            IdentityKey::decode(&hex(BOB_IDENTITY)).unwrap(),
        )
    }

    fn vector(version: u32, alice_side: bool) -> Fingerprint {
        let (alice, bob) = vector_keys();
        let (a, b) = (ALICE_E164.as_bytes(), BOB_E164.as_bytes());
        if alice_side {
            Fingerprint::new(version, 5200, a, &alice, b, &bob).unwrap()
        } else {
            Fingerprint::new(version, 5200, b, &bob, a, &alice).unwrap()
        }
    }

    fn random_key() -> IdentityKey {
        *IdentityKeyPair::generate(&mut rand::rng()).identity_key()
    }

    #[test]
    fn matches_the_published_vectors_for_both_versions() {
        for version in [1u32, 2] {
            let v = version as u8;
            let alice = vector(version, true);
            let bob = vector(version, false);
            assert_eq!(alice.display().to_string(), DISPLAYABLE);
            assert_eq!(bob.display().to_string(), DISPLAYABLE);
            assert_eq!(
                alice.scannable().serialize(),
                hex(&scannable_hex(v, ALICE_FPRINT, BOB_FPRINT))
            );
            assert_eq!(
                bob.scannable().serialize(),
                hex(&scannable_hex(v, BOB_FPRINT, ALICE_FPRINT))
            );
        }
    }

    #[test]
    fn matches_a_libsignal_v0_109_aci_vector() {
        let (alice, bob) = vector_keys();
        let aci_a: [u8; 16] = std::array::from_fn(|i| i as u8);
        let aci_b: [u8; 16] = std::array::from_fn(|i| 0xf0 | i as u8);
        let fprint = Fingerprint::from_aci(&aci_a, &alice, &aci_b, &bob);
        assert_eq!(
            fprint.display().to_string(),
            "794912245607320156630409052872860035669325124926268903255471"
        );
        assert_eq!(
            fprint.scannable().serialize(),
            hex(&scannable_hex(
                2,
                "a8930c8ee3f11db1fdd89a6c187b38a30cccc52f2cdb716a3a22482c54a8b41f",
                "77691b027305b16276f50d62477564dbece6e4b2dde35e6e281804f00b2fdc70"
            ))
        );
    }

    #[test]
    fn scannable_encoding_is_the_combined_fingerprints_protobuf() {
        let fprint = ScannableFingerprint {
            version: 2,
            local: [0x12; 32],
            remote: [0xba; 32],
        };
        let expected = scannable_hex(2, &"12".repeat(32), &"ba".repeat(32));
        assert_eq!(fprint.serialize(), hex(&expected));
    }

    #[test]
    fn both_sides_agree_and_scan_each_other() {
        let (a, b) = (random_key(), random_key());
        let (aci_a, aci_b) = ([1u8; 16], [2u8; 16]);
        let alice = Fingerprint::from_aci(&aci_a, &a, &aci_b, &b);
        let bob = Fingerprint::from_aci(&aci_b, &b, &aci_a, &a);

        assert_eq!(alice.display(), bob.display());
        assert_eq!(alice.display().to_string().len(), 60);
        assert!(alice
            .display()
            .to_string()
            .bytes()
            .all(|c| c.is_ascii_digit()));
        assert_eq!(alice.scannable().version(), SAFETY_NUMBER_VERSION);
        assert!(alice
            .scannable()
            .compare(&bob.scannable().serialize())
            .unwrap());
        assert!(bob
            .scannable()
            .compare(&alice.scannable().serialize())
            .unwrap());
        assert!(!alice
            .scannable()
            .compare(&alice.scannable().serialize())
            .unwrap());
    }

    #[test]
    fn a_substituted_key_changes_both_forms() {
        let (a, b, mitm) = (random_key(), random_key(), random_key());
        let (aci_a, aci_b) = ([1u8; 16], [2u8; 16]);
        let alice = Fingerprint::from_aci(&aci_a, &a, &aci_b, &mitm);
        let bob = Fingerprint::from_aci(&aci_b, &b, &aci_a, &a);

        assert_ne!(alice.display(), bob.display());
        assert!(!alice
            .scannable()
            .compare(&bob.scannable().serialize())
            .unwrap());
        assert!(!bob
            .scannable()
            .compare(&alice.scannable().serialize())
            .unwrap());
    }

    #[test]
    fn a_different_identifier_changes_both_forms() {
        let (a, b) = (random_key(), random_key());
        let alice = Fingerprint::from_aci(&[1; 16], &a, &[2; 16], &b);
        let bob = Fingerprint::from_aci(&[2; 16], &b, &[3; 16], &a);

        assert_ne!(alice.display(), bob.display());
        assert!(!bob
            .scannable()
            .compare(&alice.scannable().serialize())
            .unwrap());
    }

    #[test]
    fn version_only_changes_the_scannable_form() {
        let v1 = vector(1, true);
        let v2 = vector(2, true);
        assert_eq!(v1.display(), v2.display());
        assert_ne!(v1.scannable().serialize(), v2.scannable().serialize());
    }

    #[test]
    fn comparing_across_versions_is_an_error() {
        let ours = vector(2, true);
        let theirs = vector(1, false).scannable().serialize();
        assert!(matches!(
            ours.scannable().compare(&theirs),
            Err(Error::FingerprintVersionMismatch { theirs: 1, ours: 2 })
        ));
    }

    #[test]
    fn rejects_out_of_range_iteration_counts() {
        let (a, b) = vector_keys();
        for iterations in [0, 1, 1_000_001] {
            assert!(matches!(
                Fingerprint::new(2, iterations, b"a", &a, b"b", &b),
                Err(Error::InvalidFingerprint(_))
            ));
        }
        assert!(Fingerprint::new(2, 2, b"a", &a, b"b", &b).is_ok());
    }

    #[test]
    fn deserialize_round_trips() {
        let alice = vector(2, true);
        let bytes = alice.scannable().serialize();
        let parsed = ScannableFingerprint::deserialize(&bytes).unwrap();
        assert_eq!(parsed.version(), 2);
        assert_eq!(parsed.serialize(), bytes);
    }

    #[test]
    fn rejects_malformed_scanned_data() {
        let ours = vector(2, true);
        let full = hex(&scannable_hex(2, BOB_FPRINT, ALICE_FPRINT));
        let no_remote = hex(&format!("080212220a20{BOB_FPRINT}"));
        let no_local = hex(&format!("08021a220a20{ALICE_FPRINT}"));
        let short_local = hex(&format!("080212030a01ff1a220a20{ALICE_FPRINT}"));
        let empty_content = hex(&format!("080212020a001a220a20{ALICE_FPRINT}"));
        let cases: [&[u8]; 6] = [
            &full[..full.len() - 1],
            &no_remote,
            &no_local,
            &short_local,
            &empty_content,
            &[0xff, 0xff, 0xff],
        ];
        for bytes in cases {
            assert!(
                matches!(
                    ScannableFingerprint::deserialize(bytes),
                    Err(Error::InvalidFingerprint(_))
                ),
                "deserialize accepted {bytes:02x?}"
            );
        }
        assert!(ours.scannable().compare(&full).unwrap());
        for bytes in &cases[..3] {
            assert!(matches!(
                ours.scannable().compare(bytes),
                Err(Error::InvalidFingerprint(_))
            ));
        }
        for bytes in &cases[3..5] {
            assert!(!ours.scannable().compare(bytes).unwrap());
        }
    }

    #[test]
    fn missing_version_counts_as_version_zero() {
        let ours = vector(2, true);
        let unversioned = hex(&format!("12220a20{BOB_FPRINT}1a220a20{ALICE_FPRINT}"));
        assert!(matches!(
            ours.scannable().compare(&unversioned),
            Err(Error::FingerprintVersionMismatch { theirs: 0, ours: 2 })
        ));
        assert!(matches!(
            ScannableFingerprint::deserialize(&unversioned),
            Err(Error::InvalidFingerprint(_))
        ));
    }
}
