//! Every public parser fed arbitrary and mutated bytes for a fixed budget, on stable Rust
//! (ADR 0025). The same targets run under libFuzzer from `fuzz/`.
//!
//! Each target runs its own default number of mutated inputs, multiplied by `RR_FUZZ_SCALE`
//! (default 1); `RR_FUZZ_SECONDS` runs each target for that long instead; `RR_FUZZ_SEED`
//! changes the inputs drawn (default fixed, so a run is reproducible).

mod driver;
mod harness;
mod protobuf;

use harness::TARGETS;

macro_rules! fuzz_tests {
    ($($(#[$meta:meta])* $name:ident,)+) => {
        const TESTED: &[&str] = &[$($(#[$meta])* stringify!($name),)+];
        $(
            $(#[$meta])*
            #[test]
            fn $name() {
                driver::fuzz(stringify!($name));
            }
        )+
    };
}

fuzz_tests! {
    public_key,
    private_key,
    identity_key,
    identity_key_pair,
    kem_public_key,
    kem_secret_key,
    kem_key_pair,
    service_id_binary,
    service_id_fixed_width,
    service_id_string,
    scannable_fingerprint,
    pre_key_message,
    ratchet_message,
    decryption_error_message,
    plaintext_content,
    session_record,
    pre_key_record,
    signed_pre_key_record,
    kyber_pre_key_record,
    #[cfg(feature = "sealed-sender")]
    server_certificate,
    #[cfg(feature = "sealed-sender")]
    sender_certificate,
    #[cfg(feature = "sealed-sender")]
    unidentified_sender_message_content,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_message,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_decrypt,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_v2_sent_message,
    #[cfg(feature = "sealed-sender")]
    sealed_sender_service_id,
    #[cfg(feature = "sender-keys")]
    sender_key_message,
    #[cfg(feature = "sender-keys")]
    sender_key_distribution_message,
    #[cfg(feature = "sender-keys")]
    sender_key_record,
    #[cfg(feature = "message-backup")]
    backup_archive,
    #[cfg(feature = "message-backup")]
    backup_plaintext,
    #[cfg(feature = "zkgroup")]
    zk_server_public_params,
    #[cfg(feature = "zkgroup")]
    zk_server_secret_params,
    #[cfg(feature = "zkgroup")]
    zk_group_secret_params,
    #[cfg(feature = "zkgroup")]
    zk_group_public_params,
    #[cfg(feature = "zkgroup")]
    zk_uuid_ciphertext,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_ciphertext,
    #[cfg(feature = "zkgroup")]
    zk_group_blob,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_version_hex,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_commitment,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential_response,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential,
    #[cfg(feature = "zkgroup")]
    zk_auth_credential_presentation,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_credential_request_context,
    #[cfg(feature = "zkgroup")]
    zk_profile_key_credential_request,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential_response,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential,
    #[cfg(feature = "zkgroup")]
    zk_expiring_profile_key_credential_presentation,
    #[cfg(feature = "zkgroup")]
    zk_endorsement_root_key_pair,
    #[cfg(feature = "zkgroup")]
    zk_group_send_derived_key_pair,
    #[cfg(feature = "zkgroup")]
    zk_group_send_endorsements_response,
    #[cfg(feature = "zkgroup")]
    zk_group_send_endorsement,
    #[cfg(feature = "zkgroup")]
    zk_group_send_token,
    #[cfg(feature = "zkgroup")]
    zk_group_send_full_token,
}

/// The review's original probe: random inputs of 0 to 300 bytes, half of them starting with a
/// protocol marker byte, through every target.
#[test]
fn random_inputs_do_not_panic() {
    driver::random_probe(3_000);
}

#[test]
fn every_target_has_a_test_and_seeds() {
    let names: Vec<&str> = TARGETS.iter().map(|target| target.name).collect();
    assert_eq!(names, TESTED);
    for name in names {
        assert!(!harness::seeds(name).is_empty(), "{name} has no seeds");
    }
}

#[test]
fn the_seeds_reach_the_protocol_steps() {
    harness::assert_seeds_reach_the_protocol_steps();
}

#[test]
fn every_target_has_a_fuzz_target() {
    let fuzz = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz");
    let manifest = std::fs::read_to_string(format!("{fuzz}/Cargo.toml")).unwrap();
    let bins: Vec<&str> = manifest.split("[[bin]]").skip(1).collect();
    for target in TARGETS {
        let name = target.name;
        let bin = bins
            .iter()
            .find(|bin| bin.contains(&format!("name = \"{name}\"\n")))
            .unwrap_or_else(|| panic!("fuzz/Cargo.toml has no [[bin]] {name}"));
        let required = target
            .feature
            .map(|feature| format!("required-features = [\"{feature}\"]"));
        assert_eq!(
            bin.lines()
                .find(|line| line.starts_with("required-features")),
            required.as_deref(),
            "[[bin]] {name} must require exactly the feature its parser needs"
        );
        let source = std::fs::read_to_string(format!("{fuzz}/fuzz_targets/{name}.rs"))
            .unwrap_or_else(|_| panic!("fuzz/fuzz_targets/{name}.rs is missing"));
        assert!(
            source.contains(&format!("harness::{name}(")),
            "fuzz/fuzz_targets/{name}.rs does not run harness::{name}"
        );
    }
}

/// `RR_FUZZ_CORPUS=<dir>` writes every target's seeds into `<dir>/<target>/`, as a starting
/// corpus for `cargo fuzz run`.
#[test]
fn write_seed_corpus() {
    let Ok(dir) = std::env::var("RR_FUZZ_CORPUS") else {
        return;
    };
    for target in TARGETS {
        let dir = std::path::Path::new(&dir).join(target.name);
        std::fs::create_dir_all(&dir).unwrap();
        for (index, seed) in harness::seeds(target.name).iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{index}")), seed).unwrap();
        }
    }
}
