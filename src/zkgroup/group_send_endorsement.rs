//! Group send endorsements: the group server endorses every member's encrypted service ID for a
//! day-aligned expiration, and a member later proves to the chat server, with one token in the
//! `Group-Send-Token` header, that all recipients of a multi-recipient send are in its group.
//!
//! The endorsed point is the first point of the member's `UuidCiphertext` (`a1 * M1`), so the
//! token unblinds to an endorsement of the sum of the recipients' `M1`, which the chat server
//! recomputes from their service IDs. The expiration is the endorsement's tag info.

use std::collections::HashMap;

use curve25519_dalek::ristretto::RistrettoPoint;

use super::error::{Error, Result};
use super::group_params::{GroupSecretParams, UuidCiphertext};
use super::sho::{ShoApi, ShoHmacSha256};
use super::timestamp::{self, Timestamp};
use super::uid_encryption::UidStruct;
use super::wire::{public_bytes, wire_struct, Reserved};
use super::zkcredential::credentials::RANDOMNESS_LEN;
use super::zkcredential::endorsements::{
    ClientDecryptionKey, DerivedKeyPair, DerivedPublicKey, Endorsement, EndorsementResponse,
    RootKeyPair, RootPublicKey,
};
use crate::ServiceId;

/// The server's endorsement root key, as libsignal's `EndorsementServerRootKeyPair` lays it out.
#[derive(Clone, Debug, PartialEq)]
pub struct EndorsementRootKeyPair {
    reserved: Reserved,
    key_pair: RootKeyPair,
}

wire_struct!(EndorsementRootKeyPair { reserved, key_pair });
public_bytes!(EndorsementRootKeyPair);

/// The server's signing key for one expiration; worth caching, it rotates daily.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupSendDerivedKeyPair {
    reserved: Reserved,
    key_pair: DerivedKeyPair,
    expiration: Timestamp,
}

wire_struct!(GroupSendDerivedKeyPair {
    reserved,
    key_pair,
    expiration
});
public_bytes!(GroupSendDerivedKeyPair);

/// What the group server returns with the group state: one endorsement per member, sorted by
/// the members' ciphertexts, under one expiration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSendEndorsementsResponse {
    reserved: Reserved,
    endorsements: EndorsementResponse,
    expiration: Timestamp,
}

wire_struct!(GroupSendEndorsementsResponse {
    reserved,
    endorsements,
    expiration
});
public_bytes!(GroupSendEndorsementsResponse);

/// An endorsement of one member, or of a set of members once combined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupSendEndorsement {
    reserved: Reserved,
    endorsement: Endorsement,
}

wire_struct!(GroupSendEndorsement {
    reserved,
    endorsement
});
public_bytes!(GroupSendEndorsement);

/// A token without its expiration, cacheable per recipient set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSendToken {
    reserved: Reserved,
    raw_token: Vec<u8>,
}

wire_struct!(GroupSendToken {
    reserved,
    raw_token
});
public_bytes!(GroupSendToken);

/// The value sent, base64-encoded, in the `Group-Send-Token` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSendFullToken {
    reserved: Reserved,
    raw_token: Vec<u8>,
    expiration: Timestamp,
}

wire_struct!(GroupSendFullToken {
    reserved,
    raw_token,
    expiration
});
public_bytes!(GroupSendFullToken);

/// A member's received endorsements, keyed by service ID, for building tokens for any subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSendEndorsements {
    expiration: Timestamp,
    members: HashMap<ServiceId, GroupSendEndorsement>,
}

fn tag_info(expiration: Timestamp) -> ShoHmacSha256 {
    let mut sho = ShoHmacSha256::new(b"20240215_Signal_GroupSendEndorsement");
    sho.absorb_and_ratchet(&expiration.to_be_bytes());
    sho
}

/// Issuer and client must agree on this order, so changing it breaks compatibility.
fn sorted_order(points: &[RistrettoPoint]) -> Vec<usize> {
    let keys = RistrettoPoint::double_and_compress_batch(points);
    let mut order: Vec<usize> = (0..points.len()).collect();
    order.sort_unstable_by(|&a, &b| keys[a].as_bytes().cmp(keys[b].as_bytes()));
    order
}

fn first_point(ciphertext: &UuidCiphertext) -> RistrettoPoint {
    ciphertext.ciphertext.get()[0]
}

fn wrap(endorsement: Endorsement) -> GroupSendEndorsement {
    GroupSendEndorsement {
        reserved: Reserved::default(),
        endorsement,
    }
}

impl EndorsementRootKeyPair {
    pub fn generate(randomness: [u8; RANDOMNESS_LEN]) -> Self {
        Self::from_key_pair(RootKeyPair::generate(randomness))
    }

    pub(crate) fn from_key_pair(key_pair: RootKeyPair) -> Self {
        Self {
            reserved: Reserved::default(),
            key_pair,
        }
    }

    /// The key a server publishes in its `ServerPublicParams`.
    pub fn public_key(&self) -> RootPublicKey {
        self.key_pair.public_key()
    }
}

impl GroupSendDerivedKeyPair {
    pub fn for_expiration(expiration: Timestamp, root: &EndorsementRootKeyPair) -> Self {
        Self {
            reserved: Reserved::default(),
            key_pair: root.key_pair.derive(&mut tag_info(expiration)),
            expiration,
        }
    }

    pub fn expiration(&self) -> Timestamp {
        self.expiration
    }
}

impl GroupSendEndorsementsResponse {
    pub fn default_expiration(now: Timestamp) -> Timestamp {
        timestamp::default_expiration(now)
    }

    /// Endorses every member of a non-empty group, under `key`'s expiration.
    pub fn issue(
        member_ciphertexts: &[UuidCiphertext],
        key: &GroupSendDerivedKeyPair,
        randomness: [u8; RANDOMNESS_LEN],
    ) -> Result<Self> {
        let points: Vec<RistrettoPoint> = member_ciphertexts.iter().map(first_point).collect();
        let sorted: Vec<RistrettoPoint> = sorted_order(&points)
            .into_iter()
            .map(|i| points[i])
            .collect();
        Ok(Self {
            reserved: Reserved::default(),
            endorsements: EndorsementResponse::issue(&sorted, &key.key_pair, randomness)?,
            expiration: key.expiration,
        })
    }

    pub fn expiration(&self) -> Timestamp {
        self.expiration
    }

    /// Validates the response for the whole membership, the local user included, and returns one
    /// endorsement per member in the order of `members`.
    pub fn receive_with_service_ids(
        &self,
        members: &[ServiceId],
        now: Timestamp,
        group: &GroupSecretParams,
        root: RootPublicKey,
    ) -> Result<Vec<GroupSendEndorsement>> {
        let a1 = group.uid_enc_key_pair.secret()[0];
        let points: Vec<RistrettoPoint> = members
            .iter()
            .map(|member| a1 * UidStruct::calc_m1(*member))
            .collect();
        self.receive_points(&points, now, root)
    }

    /// Same as [`receive_with_service_ids`](Self::receive_with_service_ids), cheaper when the
    /// members' ciphertexts (from the group state) are at hand.
    pub fn receive_with_ciphertexts(
        &self,
        members: &[UuidCiphertext],
        now: Timestamp,
        root: RootPublicKey,
    ) -> Result<Vec<GroupSendEndorsement>> {
        let points: Vec<RistrettoPoint> = members.iter().map(first_point).collect();
        self.receive_points(&points, now, root)
    }

    /// [`receive_with_service_ids`](Self::receive_with_service_ids), keyed by member.
    pub fn receive(
        &self,
        members: &[ServiceId],
        now: Timestamp,
        group: &GroupSecretParams,
        root: RootPublicKey,
    ) -> Result<GroupSendEndorsements> {
        let endorsements = self.receive_with_service_ids(members, now, group, root)?;
        Ok(GroupSendEndorsements {
            expiration: self.expiration,
            members: members.iter().copied().zip(endorsements).collect(),
        })
    }

    fn receive_points(
        &self,
        points: &[RistrettoPoint],
        now: Timestamp,
        root: RootPublicKey,
    ) -> Result<Vec<GroupSendEndorsement>> {
        if !timestamp::is_acceptable_expiration(self.expiration, now) {
            return Err(Error::Verification);
        }
        let key: DerivedPublicKey = root.derive(&mut tag_info(self.expiration));
        let order = sorted_order(points);
        let sorted: Vec<RistrettoPoint> = order.iter().map(|&i| points[i]).collect();
        let received = self.endorsements.receive(&sorted, &key)?;
        let mut in_member_order = vec![wrap(Endorsement::identity()); points.len()];
        for (index, endorsement) in order.into_iter().zip(received) {
            in_member_order[index] = wrap(endorsement);
        }
        Ok(in_member_order)
    }
}

impl GroupSendEndorsement {
    /// An endorsement of all the given members together; order does not matter.
    pub fn combine(endorsements: impl IntoIterator<Item = GroupSendEndorsement>) -> Self {
        wrap(Endorsement::combine(
            endorsements.into_iter().map(|e| e.endorsement),
        ))
    }

    /// Takes members out of a combined endorsement.
    pub fn remove(&self, unwanted: &GroupSendEndorsement) -> Self {
        wrap(self.endorsement.remove(&unwanted.endorsement))
    }

    pub fn to_token(&self, group: &GroupSecretParams) -> GroupSendToken {
        let key = ClientDecryptionKey::for_first_point(&group.uid_enc_key_pair);
        GroupSendToken {
            reserved: Reserved::default(),
            raw_token: self.endorsement.to_token(&key).to_vec(),
        }
    }

    pub fn to_full_token(
        &self,
        group: &GroupSecretParams,
        expiration: Timestamp,
    ) -> GroupSendFullToken {
        self.to_token(group).into_full_token(expiration)
    }
}

impl GroupSendToken {
    /// A wrong expiration yields a token that fails verification.
    pub fn into_full_token(self, expiration: Timestamp) -> GroupSendFullToken {
        GroupSendFullToken {
            reserved: self.reserved,
            raw_token: self.raw_token,
            expiration,
        }
    }
}

const NO_RECIPIENTS: &str = "a group send token needs a recipient";

impl GroupSendFullToken {
    pub fn expiration(&self) -> Timestamp {
        self.expiration
    }

    /// Server side: is this token, at `now`, valid for exactly `recipients` (at least one)?
    pub fn verify(
        &self,
        recipients: &[ServiceId],
        now: Timestamp,
        key: &GroupSendDerivedKeyPair,
    ) -> Result<()> {
        if now > self.expiration {
            return Err(Error::Verification);
        }
        if key.expiration != self.expiration {
            return Err(Error::Usage("key pair derived for another expiration"));
        }
        // The endorsement of nobody is the identity, whose token anyone can compute.
        if recipients.is_empty() {
            return Err(Error::Usage(NO_RECIPIENTS));
        }
        let sum: RistrettoPoint = recipients.iter().map(|r| UidStruct::calc_m1(*r)).sum();
        key.key_pair.verify(&sum, &self.raw_token)
    }
}

impl GroupSendEndorsements {
    /// Rebuilds received endorsements from storage.
    pub fn new(
        expiration: Timestamp,
        members: impl IntoIterator<Item = (ServiceId, GroupSendEndorsement)>,
    ) -> Self {
        Self {
            expiration,
            members: members.into_iter().collect(),
        }
    }

    pub fn expiration(&self) -> Timestamp {
        self.expiration
    }

    /// Mirrors the chat server's check; a client refreshes before this, allowing for clock skew.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now > self.expiration
    }

    pub fn member(&self, member: &ServiceId) -> Option<&GroupSendEndorsement> {
        self.members.get(member)
    }

    pub fn members(&self) -> impl Iterator<Item = (&ServiceId, &GroupSendEndorsement)> {
        self.members.iter()
    }

    /// The combined endorsement for a send to `recipients`: at least one, each listed once, all
    /// members.
    pub fn combined_for(&self, recipients: &[ServiceId]) -> Result<GroupSendEndorsement> {
        if recipients.is_empty() {
            return Err(Error::Usage(NO_RECIPIENTS));
        }
        let mut seen = std::collections::HashSet::with_capacity(recipients.len());
        let endorsements = recipients
            .iter()
            .map(|recipient| {
                if !seen.insert(recipient) {
                    return Err(Error::Usage("recipient listed twice"));
                }
                self.members
                    .get(recipient)
                    .copied()
                    .ok_or(Error::Usage("recipient is not a group member"))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(GroupSendEndorsement::combine(endorsements))
    }

    /// The `Group-Send-Token` for a multi-recipient send to `recipients`.
    pub fn full_token_for(
        &self,
        recipients: &[ServiceId],
        group: &GroupSecretParams,
    ) -> Result<GroupSendFullToken> {
        Ok(self
            .combined_for(recipients)?
            .to_full_token(group, self.expiration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zkgroup::test_util::test_array_16;
    use crate::zkgroup::timestamp::SECONDS_PER_DAY;
    use crate::{Aci, Pni};

    const NOW: Timestamp = Timestamp::from_epoch_seconds(1_681_344_000);

    struct Setup {
        group: GroupSecretParams,
        members: Vec<ServiceId>,
        ciphertexts: Vec<UuidCiphertext>,
        root: EndorsementRootKeyPair,
        key: GroupSendDerivedKeyPair,
        response: GroupSendEndorsementsResponse,
    }

    fn expiration() -> Timestamp {
        NOW.checked_add_seconds(SECONDS_PER_DAY).unwrap()
    }

    fn setup(count: u8) -> Setup {
        let group = GroupSecretParams::generate([0x43; 32]);
        let members: Vec<ServiceId> = (0..count)
            .map(|i| match i % 2 {
                0 => Aci::from_uuid_bytes(test_array_16(16 * i)).into(),
                _ => Pni::from_uuid_bytes(test_array_16(16 * i)).into(),
            })
            .collect();
        let ciphertexts: Vec<UuidCiphertext> = members
            .iter()
            .map(|m| group.encrypt_service_id(*m))
            .collect();
        let root = EndorsementRootKeyPair::generate([0x44; 32]);
        let key = GroupSendDerivedKeyPair::for_expiration(expiration(), &root);
        let response =
            GroupSendEndorsementsResponse::issue(&ciphertexts, &key, [0x45; 32]).unwrap();
        Setup {
            group,
            members,
            ciphertexts,
            root,
            key,
            response,
        }
    }

    #[test]
    fn combined_token_verifies_for_the_other_members() {
        let s = setup(3);
        let endorsements = s
            .response
            .receive_with_service_ids(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        let others = GroupSendEndorsement::combine(endorsements.clone()).remove(&endorsements[0]);
        let token = others.to_full_token(&s.group, s.response.expiration());
        assert_eq!(token.expiration(), expiration());
        token.verify(&s.members[1..], NOW, &s.key).unwrap();
        assert!(token.verify(&s.members, NOW, &s.key).is_err());
        assert!(token.verify(&s.members[2..], NOW, &s.key).is_err());
    }

    #[test]
    fn both_receive_paths_agree_and_keep_member_order() {
        let s = setup(5);
        let by_id = s
            .response
            .receive_with_service_ids(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        let by_ciphertext = s
            .response
            .receive_with_ciphertexts(&s.ciphertexts, NOW, s.root.public_key())
            .unwrap();
        assert_eq!(by_id, by_ciphertext);
        for (member, endorsement) in s.members.iter().zip(&by_id) {
            endorsement
                .to_full_token(&s.group, expiration())
                .verify(&[*member], NOW, &s.key)
                .unwrap();
        }
    }

    #[test]
    fn receive_rejects_missing_or_extra_members_and_other_keys() {
        let s = setup(3);
        let root = s.root.public_key();
        assert!(s
            .response
            .receive_with_service_ids(&s.members[1..], NOW, &s.group, root)
            .is_err());
        let mut extra = s.members.clone();
        extra.push(Aci::from_uuid_bytes([9; 16]).into());
        assert!(s
            .response
            .receive_with_service_ids(&extra, NOW, &s.group, root)
            .is_err());
        let other_root = EndorsementRootKeyPair::generate([1; 32]).public_key();
        assert!(s
            .response
            .receive_with_service_ids(&s.members, NOW, &s.group, other_root)
            .is_err());
        let other_group = GroupSecretParams::generate([2; 32]);
        assert!(s
            .response
            .receive_with_service_ids(&s.members, NOW, &other_group, root)
            .is_err());
        assert!(s
            .response
            .receive_with_service_ids(&[], NOW, &s.group, root)
            .is_err());
    }

    #[test]
    fn receive_rejects_unacceptable_expirations() {
        let s = setup(2);
        for expiration in [
            NOW,
            NOW.checked_sub_seconds(SECONDS_PER_DAY).unwrap(),
            NOW.checked_add_seconds(1).unwrap(),
            NOW.checked_add_seconds(8 * SECONDS_PER_DAY).unwrap(),
            NOW.checked_add_seconds(1000 * SECONDS_PER_DAY).unwrap(),
        ] {
            let key = GroupSendDerivedKeyPair::for_expiration(expiration, &s.root);
            let response =
                GroupSendEndorsementsResponse::issue(&s.ciphertexts, &key, [0x45; 32]).unwrap();
            assert_eq!(
                response.receive_with_service_ids(&s.members, NOW, &s.group, s.root.public_key()),
                Err(Error::Verification),
                "{expiration:?}"
            );
        }
    }

    #[test]
    fn tokens_expire_and_need_the_matching_key() {
        let s = setup(2);
        let endorsements = s
            .response
            .receive(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        let token = endorsements
            .full_token_for(&s.members[1..], &s.group)
            .unwrap();
        token.verify(&s.members[1..], expiration(), &s.key).unwrap();
        let after = expiration().checked_add_seconds(1).unwrap();
        assert_eq!(
            token.verify(&s.members[1..], after, &s.key),
            Err(Error::Verification)
        );
        assert!(endorsements.is_expired_at(after));
        assert!(!endorsements.is_expired_at(expiration()));
        let tomorrow = GroupSendDerivedKeyPair::for_expiration(
            expiration().checked_add_seconds(SECONDS_PER_DAY).unwrap(),
            &s.root,
        );
        assert!(matches!(
            token.verify(&s.members[1..], NOW, &tomorrow),
            Err(Error::Usage(_))
        ));
        let wrong_expiration = endorsements
            .combined_for(&s.members[1..])
            .unwrap()
            .to_full_token(&s.group, tomorrow.expiration());
        assert_eq!(
            wrong_expiration.verify(&s.members[1..], NOW, &tomorrow),
            Err(Error::Verification)
        );
    }

    #[test]
    fn keyed_endorsements_build_tokens_for_any_subset() {
        let s = setup(4);
        let endorsements = s
            .response
            .receive(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        assert_eq!(endorsements.expiration(), expiration());
        let subset = [s.members[3], s.members[1]];
        endorsements
            .full_token_for(&subset, &s.group)
            .unwrap()
            .verify(&subset, NOW, &s.key)
            .unwrap();
        let stranger = ServiceId::from(Aci::from_uuid_bytes([9; 16]));
        assert!(endorsements.combined_for(&[stranger]).is_err());
        assert!(endorsements.combined_for(&[subset[0], subset[0]]).is_err());
        let stored: Vec<_> = endorsements
            .members()
            .map(|(id, e)| {
                (
                    *id,
                    GroupSendEndorsement::deserialize(&e.serialize()).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            GroupSendEndorsements::new(expiration(), stored),
            endorsements
        );
    }

    #[test]
    fn single_member_groups_work_and_empty_ones_are_refused() {
        let s = setup(1);
        s.response
            .receive_with_service_ids(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        assert!(GroupSendEndorsementsResponse::issue(&[], &s.key, [0; 32]).is_err());
    }

    #[test]
    fn tokens_for_no_recipients_are_refused() {
        let s = setup(2);
        let endorsements = s
            .response
            .receive(&s.members, NOW, &s.group, s.root.public_key())
            .unwrap();
        assert!(matches!(
            endorsements.combined_for(&[]),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            endorsements.full_token_for(&[], &s.group),
            Err(Error::Usage(_))
        ));
        let one = *endorsements.member(&s.members[0]).unwrap();
        for nobody in [
            GroupSendEndorsement::combine([]),
            GroupSendEndorsement::combine([one]).remove(&one),
        ] {
            let token = nobody.to_full_token(&s.group, expiration());
            assert!(matches!(
                token.verify(&[], NOW, &s.key),
                Err(Error::Usage(_))
            ));
        }
    }

    #[test]
    fn values_round_trip_through_their_wire_form() {
        let s = setup(3);
        let bytes = s.response.serialize();
        assert_eq!(
            GroupSendEndorsementsResponse::deserialize(&bytes),
            Ok(s.response.clone())
        );
        assert_eq!(bytes[0], 0);
        assert_eq!(
            &bytes[bytes.len() - 8..],
            &expiration().epoch_seconds().to_le_bytes()
        );
        let key = GroupSendDerivedKeyPair::deserialize(&s.key.serialize()).unwrap();
        assert_eq!(key, s.key);
        let root = EndorsementRootKeyPair::deserialize(&s.root.serialize()).unwrap();
        assert_eq!(root.public_key(), s.root.public_key());
        assert_eq!(s.root.serialize().len(), 33);
        let endorsement = s
            .response
            .receive_with_ciphertexts(&s.ciphertexts, NOW, s.root.public_key())
            .unwrap()[0];
        assert_eq!(endorsement.serialize().len(), 33);
        let token = endorsement.to_token(&s.group);
        assert_eq!(token.serialize().len(), 1 + 8 + 16);
        let full = token.clone().into_full_token(expiration());
        assert_eq!(full.serialize().len(), 1 + 8 + 16 + 8);
        assert_eq!(GroupSendFullToken::deserialize(&full.serialize()), Ok(full));
        assert_eq!(GroupSendToken::deserialize(&token.serialize()), Ok(token));
        let mut bad = s.response.serialize();
        bad[0] = 1;
        assert!(GroupSendEndorsementsResponse::deserialize(&bad).is_err());
    }
}
