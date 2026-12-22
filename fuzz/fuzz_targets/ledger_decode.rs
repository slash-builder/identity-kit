#![no_main]
//! Lists and heads: whatever decodes must re-encode to the same bytes, and nothing may panic.

use identity_kit::cap::{FloorState, LedgerHead, RevocationFloor, RevocationList, TrustAnchors};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(l) = RevocationList::from_cbor(data) {
        assert_eq!(l.to_cbor(), data);
    }
    if let Ok(h) = LedgerHead::from_cbor(data) {
        assert_eq!(h.to_cbor(), data);
    }
    let anchors = TrustAnchors::own([1; 32], [2; 32]).unwrap();
    let floor = RevocationFloor::from_state(&FloorState::from_bytes(data), &anchors);
    // A floor that could not be restored hands back exactly what it was given, and is never fresh evidence.
    if !floor.is_established() {
        assert_eq!(floor.to_state().unwrap().as_bytes(), data);
        assert_eq!(floor.seq(), 0);
    }
});
