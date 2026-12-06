#![no_main]

use libfuzzer_sys::fuzz_target;
use quantumshield_core::EncryptedPacket;

fuzz_target!(|data: &[u8]| {
    // The parser must reject malformed input without panicking or allocating
    // beyond its documented packet-size bound.
    let _ = EncryptedPacket::from_bytes(data);
});
