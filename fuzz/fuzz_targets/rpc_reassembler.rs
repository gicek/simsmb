#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| simsmb::fuzzing::rpc_reassembler(data));
