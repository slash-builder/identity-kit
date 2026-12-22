#![no_main]
//! Whatever `Resource::parse` accepts must be canonical: its text round-trips, and nothing may panic.

use identity_kit::cap::Resource;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(r) = Resource::parse(s) {
        assert_eq!(r.as_str(), s);
        assert_eq!(Resource::parse(r.as_str()), Ok(r.clone()));
        assert!(r.covers(&r));
    }
});
