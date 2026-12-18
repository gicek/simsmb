#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| simsmb::fuzzing::client_session(data));
