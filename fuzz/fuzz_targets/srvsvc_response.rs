#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| simsmb::fuzzing::srvsvc_response(data));
