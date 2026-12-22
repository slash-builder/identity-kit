#![no_main]
//! Certificates and their revocations: whatever parses must serialise to the same bytes.

use identity_kit::cap::{StewardCert, StewardCertRevocation};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = StewardCert::from_bytes(data) {
        assert_eq!(c.to_bytes(), data);
    }
    if let Ok(r) = StewardCertRevocation::from_bytes(data) {
        assert_eq!(r.to_bytes(), data);
    }
});
