#![no_main]
//! Whatever decodes must re-encode to the same bytes, and nothing may panic.

use identity_kit::cap::CapabilityToken;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = CapabilityToken::from_cbor(data) {
        assert_eq!(t.to_cbor(), data);
        let _ = (t.chain_id(), t.block_ids());
    }
});
