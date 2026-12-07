#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumshield_core::security::ProtocolV2Packet;

fuzz_target!(|data: &[u8]| {
    let _ = ProtocolV2Packet::from_bytes(data);
});
