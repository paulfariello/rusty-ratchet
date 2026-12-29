#![no_main]

#[allow(dead_code)]
#[path = "../../tests/parsers/harness.rs"]
mod harness;

libfuzzer_sys::fuzz_target!(|data: &[u8]| harness::unidentified_sender_message_content(data));
