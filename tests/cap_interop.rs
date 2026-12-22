//! Interoperability with the storage track's steward certificates.
//!
//! The three byte strings below were produced by that track's own generator (a separate implementation) from its
//! own fixed seeds: realm root seed `0x11` repeated, steward seeds `0x22` and `0x23` repeated, and the realm id
//! `0x80, 0x81, ... 0x9f`. They are the certificate layout (164 bytes) and the revocation layout (104 bytes) written
//! down in `cap::anchor`. If this crate and that track ever disagree on a byte, these tests fail.

use identity_kit::cap::*;

const REALM_ROOT: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const REALM_ID: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const CERT: &str = "\
    808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f00000005a09aa5f47a675980\
    2ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f038ab664bd86f77d7e66bdd9ae0792913a94fd8b3\
    3a1260027e4b46c1f4884c67141ef985f13cc91a26b63c2bb29f4d1a5df3cd8bb6456f5adae96b339fb3d47c\
    b7d37785287ced6a395b587fa22511e1b9cae67641cec620b54d641ce7ce5604";
const CERT2: &str = "\
    808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0000000674f85cda34d1c27c\
    4621484731e91579c3d9c6cfc0d94b281aa11e9162058aa9dccf9fc001b345c77474e76e1021bde04f7ea0ed\
    8ee61f7f6f1a4e47a5af2f549ab9b7763651558224902863b7d3785a2a12b5309c441c757722085a837c3b95\
    ec3ebfee0445e9a5a324986afc1964618f1340f68aaf22dec555b3986fd6860d";
const REVOCATION: &str = "\
    808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f0000000500000006dd28cf45\
    23862eed2e91aefc5ec31f24673b0ba4459c67e5f1e17db8ce01fb3108412804ef0fd16185bd4e06192ed1ce\
    9a9256446ae2a3db475ae01560534701";

fn hexd(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hexd(s).try_into().expect("32 bytes")
}

fn anchors() -> TrustAnchors {
    TrustAnchors::own(hex32(REALM_ROOT), hex32(REALM_ID)).unwrap()
}

#[test]
fn the_storage_tracks_certificates_parse_verify_and_round_trip() {
    let a = anchors();
    for (name, hex, serial) in [("cert", CERT, 5), ("cert2", CERT2, 6)] {
        let bytes = hexd(hex);
        assert_eq!(bytes.len(), 164, "{name}");
        let cert = StewardCert::from_bytes(&bytes).unwrap();
        assert_eq!(cert.to_bytes(), bytes, "{name}");
        assert_eq!(cert.realm(), &hex32(REALM_ID), "{name}");
        assert_eq!(cert.serial(), serial, "{name}");
        a.check_cert(&cert)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let first = StewardCert::from_bytes(&hexd(CERT)).unwrap();
    assert_eq!(
        first.signing_key(),
        &hex32("a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0")
    );
}

#[test]
fn the_storage_tracks_revocation_voids_the_first_certificate_only() {
    let bytes = hexd(REVOCATION);
    assert_eq!(bytes.len(), 104);
    let r = StewardCertRevocation::from_bytes(&bytes).unwrap();
    assert_eq!(r.to_bytes(), bytes);
    assert_eq!((r.revoked_serial(), r.successor_serial()), (5, 6));
    let mut a = anchors();
    a.add_cert_revocation(&bytes).unwrap();
    let (c1, c2) = (
        StewardCert::from_bytes(&hexd(CERT)).unwrap(),
        StewardCert::from_bytes(&hexd(CERT2)).unwrap(),
    );
    assert_eq!(a.check_cert(&c1), Err(AnchorError::Revoked));
    assert_eq!(a.check_cert(&c2), Ok(()));
}

#[test]
fn a_realm_with_another_id_or_another_root_accepts_none_of_it() {
    let cert = StewardCert::from_bytes(&hexd(CERT)).unwrap();
    // The same root under a different realm id: the certificate names another realm.
    let other_id = TrustAnchors::own(hex32(REALM_ROOT), [0x55; 32]).unwrap();
    assert_eq!(other_id.check_cert(&cert), Err(AnchorError::WrongRealm));
    // The right id under another root key: the signature does not verify.
    let other_root = TrustAnchors::own([0x66; 32], hex32(REALM_ID)).unwrap();
    assert_eq!(other_root.check_cert(&cert), Err(AnchorError::BadSignature));
    // A realm id that is the root key itself is not a realm id.
    assert_eq!(
        TrustAnchors::own(hex32(REALM_ROOT), hex32(REALM_ROOT)).unwrap_err(),
        AnchorError::BadRealmId
    );
    let mut a = anchors();
    let revocation = hexd(REVOCATION);
    let mut wrong = revocation.clone();
    wrong[0] ^= 1;
    assert_eq!(a.add_cert_revocation(&wrong), Err(AnchorError::WrongRealm));
}
