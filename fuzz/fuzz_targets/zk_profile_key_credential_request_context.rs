#![no_main]

#[allow(dead_code)]
#[path = "../../tests/parsers/harness.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::zk_profile_key_credential_request_context(data));
