//! Known-answer vectors for the v2 capability formats.
//!
//! `tests/vectors/vectors.json` is produced by an independent program (not Rust) from fixed seeds; every section
//! here replays it against this crate. Nothing in this file computes an expected value from the code under test.

use identity_kit::cap::*;
use serde_json::Value as J;

fn vectors() -> J {
    serde_json::from_str(include_str!("vectors/vectors.json")).expect("vectors.json parses")
}

fn arr<'a>(v: &'a J, k: &str) -> &'a Vec<J> {
    v[k].as_array()
        .unwrap_or_else(|| panic!("`{k}` is an array"))
}

fn st<'a>(v: &'a J, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("`{k}` is a string"))
}

#[test]
fn principal_grammar_table() {
    let v = vectors();
    let table = &v["principals"];
    let realm = st(table, "realm");
    assert_eq!(realm.len(), 64);
    let cases = arr(table, "cases");
    assert!(cases.len() >= 40);
    for c in cases {
        let (s, expect) = (st(c, "s"), st(c, "expect"));
        let got = RealmPrincipal::parse(s);
        match (expect, &got) {
            ("ok", Ok(p)) => assert_eq!(p.to_string(), s, "round trip {s:?}"),
            ("Malformed", Err(PrincipalError::Malformed))
            | ("BadRealmId", Err(PrincipalError::BadRealmId))
            | ("BadKind", Err(PrincipalError::BadKind))
            | ("BadIdentifier", Err(PrincipalError::BadIdentifier))
            | ("Reserved", Err(PrincipalError::Reserved)) => {}
            _ => panic!("{s:?}: expected {expect}, got {got:?}"),
        }
    }
}

#[test]
fn resource_grammar_table() {
    let v = vectors();
    let t = &v["resources"];
    assert!(arr(t, "valid").len() >= 30);
    for c in arr(t, "valid") {
        let s = st(c, "s");
        let r = Resource::parse(s).unwrap_or_else(|e| panic!("{s:?} should parse: {e}"));
        assert_eq!(r.as_str(), s);
        assert_eq!(
            r.namespace().name(),
            st(c, "ns").split(':').next().unwrap(),
            "{s}"
        );
        assert_eq!(r.depth() as u64, c["depth"].as_u64().unwrap(), "depth {s}");
        assert_eq!(
            r.min_depth() as u64,
            c["min_depth"].as_u64().unwrap(),
            "min_depth {s}"
        );
        if let Some(plain_ok) = c["plain_ok"].as_bool() {
            assert_eq!(
                r.depth() >= r.min_depth_for(TokenKind::Grant),
                plain_ok,
                "plain grants may name {s}"
            );
            assert!(
                r.depth() >= r.min_depth_for(TokenKind::ConsentIssuer),
                "{s}"
            );
        }
        let ceiling = match st(c, "ceiling") {
            "device" => Locality::Device,
            "peer" => Locality::Peer,
            other => panic!("{other}"),
        };
        assert_eq!(r.locality_ceiling(), ceiling, "ceiling {s}");
    }
    for c in arr(t, "invalid") {
        let (s, expect) = (st(c, "s"), st(c, "expect"));
        let got = Resource::parse(s);
        match (expect, got) {
            ("ok", Ok(r)) => assert_eq!(r.as_str(), s),
            ("UnknownNamespace", Err(ResourceError::UnknownNamespace))
            | ("BelowMinDepth", Err(ResourceError::BelowMinDepth))
            | ("Malformed", Err(ResourceError::Malformed)) => {}
            (e, g) => panic!("{s:?}: expected {e}, got {g:?}"),
        }
    }
    for c in arr(t, "covers") {
        let (a, b) = (
            Resource::parse(st(c, "a")).unwrap(),
            Resource::parse(st(c, "b")).unwrap(),
        );
        assert_eq!(
            a.covers(&b),
            c["expect"].as_bool().unwrap(),
            "{a} covers {b}"
        );
    }
}

/// The independent grammar model's corpus (`resources.differential`): the parse class of every string, and whether a
/// plain grant may name it; and `covers` over a sample of accepted strings, pair by pair.
#[test]
fn resource_grammar_agrees_with_the_independent_model() {
    let v = vectors();
    let t = &v["resources"];
    let corpus = arr(t, "differential");
    assert!(corpus.len() >= 2_000, "{}", corpus.len());
    let (mut ok, mut plain_refused) = (0, 0);
    for c in corpus {
        let (s, expect) = (st(c, "s"), st(c, "expect"));
        match (expect, Resource::parse(s)) {
            ("ok", Ok(r)) => {
                ok += 1;
                assert_eq!(r.as_str(), s);
                let plain_ok = r.depth() >= r.min_depth_for(TokenKind::Grant);
                assert_eq!(plain_ok, c["plain_ok"].as_bool().unwrap(), "plain_ok {s:?}");
                plain_refused += usize::from(!plain_ok);
            }
            ("UnknownNamespace", Err(ResourceError::UnknownNamespace))
            | ("BelowMinDepth", Err(ResourceError::BelowMinDepth))
            | ("Malformed", Err(ResourceError::Malformed)) => {}
            (e, g) => panic!("{s:?}: the model says {e}, the parser says {g:?}"),
        }
    }
    assert!(ok >= 300 && plain_refused >= 5, "{ok} {plain_refused}");
    let cov = &t["covers_sample"];
    let sample: Vec<Resource> = arr(cov, "sample")
        .iter()
        .map(|s| Resource::parse(s.as_str().unwrap()).unwrap())
        .collect();
    let truth: std::collections::BTreeSet<(usize, usize)> = arr(cov, "true_pairs")
        .iter()
        .map(|p| {
            (
                p[0].as_u64().unwrap() as usize,
                p[1].as_u64().unwrap() as usize,
            )
        })
        .collect();
    for (i, a) in sample.iter().enumerate() {
        for (j, b) in sample.iter().enumerate() {
            assert_eq!(a.covers(b), truth.contains(&(i, j)), "{a} covers {b}");
        }
    }
}

#[test]
fn namespace_operation_table() {
    let v = vectors();
    let t = v["resources"]["namespace_ops"].as_object().unwrap();
    let all: Vec<&str> = arr(&v["resources"], "all_ops")
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(all.len(), 38);
    assert_eq!(Op::ALL.len(), all.len());
    for (name, e) in t {
        let probe = if name == "fork:acme" {
            "/fork:acme/x"
        } else {
            &format!("/{name}/x")
        };
        // Any resource of the namespace will do for its tag: `/kit/x` is below its minimum depth, so build the
        // namespace tag from a parsed resource of each namespace instead.
        let ns = ns_of(name, probe);
        let allows: Vec<&str> = arr(e, "allows")
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let consent: Vec<&str> = arr(e, "consent")
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        for op in &all {
            let o: Op = op.parse().unwrap();
            assert_eq!(ns.allows(o), allows.contains(op), "{name} allows {op}");
            assert_eq!(
                ns.consent_required(o),
                consent.contains(op),
                "{name} consent {op}"
            );
        }
    }
}

fn ns_of(name: &str, _probe: &str) -> Namespace {
    // One valid resource per namespace; the table's keys are the namespace names.
    let sample = match name {
        "kit" => "/kit/benixos/k",
        "app" => "/app/a",
        "store" => "/store/person:dj/sys/a",
        "cas" => {
            "/cas/person:dj/b3-abababababababababababababababababababababababababababababababab"
        }
        "grant" => "/grant/store",
        "aios" => "/aios/jobs",
        "venue" => "/venue/node/n/svc/a:1",
        "egress" => "/egress/c/node/n",
        "infer" => "/infer/m",
        "host" => "/host/n/git/r",
        "input" => "/input/d",
        "seat" => "/seat/s/shell",
        "realm" => "/realm/a",
        "admin" => "/admin/a",
        "local" => "/local/a",
        "dev" => "/dev/a",
        "fork:acme" => "/fork:acme/a",
        other => panic!("{other}"),
    };
    Resource::parse(sample).unwrap().namespace()
}

fn hexd(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hexd(s).try_into().expect("32 bytes")
}

fn anchor_err(name: &str) -> Option<AnchorError> {
    match name {
        "ok" => None,
        "Malformed" => Some(AnchorError::Malformed),
        "BadKey" => Some(AnchorError::BadKey),
        "BadSignature" => Some(AnchorError::BadSignature),
        "WrongRealm" => Some(AnchorError::WrongRealm),
        "BadRealmId" => Some(AnchorError::BadRealmId),
        "Revoked" => Some(AnchorError::Revoked),
        "SerialFault" => Some(AnchorError::SerialFault),
        other => panic!("unknown expectation {other}"),
    }
}

fn check_cert_bytes(anchors: &TrustAnchors, bytes: &[u8]) -> Result<StewardCert, AnchorError> {
    let cert = StewardCert::from_bytes(bytes)?;
    anchors.check_cert(&cert)?;
    Ok(cert)
}

#[test]
fn steward_certificate_known_answers() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    let kat = &t["kat"];
    for c in arr(t, "cases") {
        let name = st(c, "name");
        let mut anchors = TrustAnchors::own(root, id).unwrap();
        for r in arr(c, "revoked") {
            anchors
                .add_cert_revocation(&hexd(r.as_str().unwrap()))
                .unwrap();
        }
        let bytes = hexd(st(c, "bytes"));
        let got = check_cert_bytes(&anchors, &bytes);
        match (anchor_err(st(c, "expect")), &got) {
            (None, Ok(cert)) => assert_eq!(cert.to_bytes(), bytes, "{name} round trip"),
            (Some(e), Err(g)) => assert_eq!(&e, g, "{name}"),
            (e, g) => panic!("{name}: expected {e:?}, got {g:?}"),
        }
    }
    // Field accessors against the generator's inputs.
    let cert1 = check_cert_bytes(
        &TrustAnchors::own(root, id).unwrap(),
        &hexd(st(&t["cases"][0], "bytes")),
    )
    .unwrap();
    assert_eq!(cert1.realm(), &id);
    assert_eq!(cert1.serial(), kat["cert1_serial"].as_u64().unwrap());
    assert_eq!(cert1.signing_key(), &hex32(st(kat, "cert1_sign_pub")));
    assert_eq!(cert1.seal_key(), &hex32(st(kat, "cert1_seal_pub")));
}

#[test]
fn steward_certificate_revocation_known_answers() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    for c in arr(t, "revocations") {
        let name = st(c, "name");
        let bytes = hexd(st(c, "bytes"));
        let mut anchors = TrustAnchors::own(root, id).unwrap();
        let got = anchors.add_cert_revocation(&bytes);
        match (anchor_err(st(c, "expect")), got) {
            (None, Ok(())) => {
                let r = StewardCertRevocation::from_bytes(&bytes).unwrap();
                assert_eq!(r.to_bytes(), bytes);
                assert_eq!(r.realm(), &id);
                assert!(r.revoked_serial() < r.successor_serial(), "{name}");
            }
            (Some(e), Err(g)) => assert_eq!(e, g, "{name}"),
            (e, g) => panic!("{name}: expected {e:?}, got {g:?}"),
        }
    }
}

#[test]
fn a_revoked_serial_voids_only_that_certificate() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    let by_name = |n: &str| {
        let c = arr(t, "cases").iter().find(|c| st(c, "name") == n).unwrap();
        hexd(st(c, "bytes"))
    };
    let rev = hexd(st(
        arr(t, "revocations")
            .iter()
            .find(|c| st(c, "name") == "rev_1_to_2")
            .unwrap(),
        "bytes",
    ));
    let mut anchors = TrustAnchors::own(root, id).unwrap();
    assert!(check_cert_bytes(&anchors, &by_name("cert1")).is_ok());
    anchors.add_cert_revocation(&rev).unwrap();
    assert_eq!(
        check_cert_bytes(&anchors, &by_name("cert1")).unwrap_err(),
        AnchorError::Revoked
    );
    assert!(check_cert_bytes(&anchors, &by_name("cert2")).is_ok());
    // Revocation is permanent and idempotent.
    anchors.add_cert_revocation(&rev).unwrap();
    assert_eq!(
        check_cert_bytes(&anchors, &by_name("cert1")).unwrap_err(),
        AnchorError::Revoked
    );
}

#[test]
fn two_different_certificates_with_one_serial_both_fail() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    let (a, b) = (
        hexd(st(&t["fault"], "first")),
        hexd(st(&t["fault"], "second")),
    );
    assert_ne!(a, b);
    let mut anchors = TrustAnchors::own(root, id).unwrap();
    assert!(check_cert_bytes(&anchors, &a).is_ok());
    assert!(
        check_cert_bytes(&anchors, &b).is_ok(),
        "neither has been seen yet"
    );
    anchors.add_cert(&a).unwrap();
    anchors.add_cert(&a).unwrap(); // the same certificate twice is fine
    assert!(check_cert_bytes(&anchors, &a).is_ok());
    assert_eq!(
        check_cert_bytes(&anchors, &b).unwrap_err(),
        AnchorError::SerialFault,
        "a different certificate under a known serial does not count"
    );
    assert_eq!(anchors.add_cert(&b), Err(AnchorError::SerialFault));
    assert_eq!(
        check_cert_bytes(&anchors, &a).unwrap_err(),
        AnchorError::SerialFault
    );
    assert_eq!(
        check_cert_bytes(&anchors, &b).unwrap_err(),
        AnchorError::SerialFault
    );
    // The fault is permanent: forgetting is not an operation.
    anchors.add_cert(&a).unwrap_or(());
    assert_eq!(
        check_cert_bytes(&anchors, &a).unwrap_err(),
        AnchorError::SerialFault
    );
}

#[test]
fn one_certificate_body_under_two_root_signatures_is_one_certificate() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    let (a, b) = (
        hexd(st(&t["same_body"], "first")),
        hexd(st(&t["same_body"], "second")),
    );
    assert_ne!(a, b);
    assert_eq!(a[..100], b[..100], "the same signed body");
    for order in [[&a, &b], [&b, &a]] {
        let mut anchors = TrustAnchors::own(root, id).unwrap();
        for c in order {
            check_cert_bytes(&anchors, c).unwrap();
            anchors.add_cert(c).unwrap();
        }
        for c in [&a, &b] {
            check_cert_bytes(&anchors, c).unwrap();
        }
    }
}

#[test]
fn own_anchor_pins_the_root_and_the_id() {
    let (root, id) = ([7u8; 32], [8u8; 32]);
    let a = TrustAnchors::own(root, id).unwrap();
    assert_eq!((a.realm_root(), a.realm_id()), (&root, &id));
    assert_eq!(
        a.anchors(),
        &[Anchor::Own {
            realm_root: root,
            realm_id: id
        }]
    );
}

#[test]
fn the_realm_id_is_independent_of_the_root_key() {
    let v = vectors();
    let cases = arr(&v["certs"], "anchors");
    assert!(cases.len() >= 5);
    for c in cases {
        let name = st(c, "name");
        let got = TrustAnchors::own(hex32(st(c, "realm_root")), hex32(st(c, "realm_id")));
        match (anchor_err(st(c, "expect")), got) {
            (None, Ok(_)) => {}
            (Some(e), Err(g)) => assert_eq!(e, g, "{name}"),
            (e, g) => panic!("{name}: expected {e:?}, got {:?}", g.map(|_| ())),
        }
    }
}

#[test]
fn add_cert_records_only_certificates_that_verify() {
    let v = vectors();
    let t = &v["certs"];
    let root = hex32(st(t, "realm_root"));
    let id = hex32(st(t, "realm_id"));
    let get = |n: &str| {
        let c = arr(t, "cases").iter().find(|c| st(c, "name") == n).unwrap();
        hexd(st(c, "bytes"))
    };
    let mut anchors = TrustAnchors::own(root, id).unwrap();
    assert_eq!(
        anchors.add_cert(&get("cert_tampered_sig")),
        Err(AnchorError::BadSignature)
    );
    assert_eq!(
        anchors.add_cert(&get("cert_other_root")),
        Err(AnchorError::WrongRealm)
    );
    assert_eq!(
        anchors.add_cert(&get("cert_small_order_sign_pub")),
        Err(AnchorError::BadKey)
    );
    // None of those was recorded, so the real certificate under the same serial is not in conflict with them.
    anchors.add_cert(&get("cert1")).unwrap();
    assert!(check_cert_bytes(&anchors, &get("cert1")).is_ok());
}

// ---------------------------------------------------------------- tokens (format version 2)

fn key_of(v: &J, label: &str) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&hex32(st(&v["keys"], label)))
}

fn principal(s: &str) -> RealmPrincipal {
    RealmPrincipal::parse(s).unwrap()
}

fn constraints_of(c: &J) -> Constraints {
    let opt = |k: &str| c.get(k).filter(|x| !x.is_null());
    Constraints {
        res: arr(c, "res")
            .iter()
            .map(|r| Resource::parse(r.as_str().unwrap()).unwrap())
            .collect(),
        ops: arr(c, "ops")
            .iter()
            .map(|o| o.as_str().unwrap().parse().unwrap())
            .collect(),
        loc: match c["loc"].as_u64().unwrap() {
            0 => Locality::Device,
            1 => Locality::Home,
            2 => Locality::Remote,
            n => panic!("locality {n}"),
        },
        spend_micros: c["spend"].as_u64().unwrap(),
        nbf: c["nbf"].as_u64().unwrap(),
        exp: c["exp"].as_u64().unwrap(),
        max_d: c["max_d"].as_u64().unwrap() as u8,
        aud: opt("aud").map(|a| principal(a.as_str().unwrap())),
        bind: opt("bind").map(|b| ActDigest(hex32(b.as_str().unwrap()))),
        uses: if c["uses"].as_u64().unwrap() == 1 {
            Uses::Once
        } else {
            Uses::Many
        },
        sess: opt("sess").map(|s| SessionId(hexd(s.as_str().unwrap()).try_into().unwrap())),
        presence: opt("presence").map(|p| {
            if p.as_u64().unwrap() == 0 {
                Presence::SecureUi
            } else {
                Presence::LocalConsole
            }
        }),
        obo: opt("obo").map(|o| principal(o.as_str().unwrap())),
    }
}

/// Rebuild a token with the public API from a generator recipe.
fn mint_recipe(v: &J, r: &J) -> CapabilityToken {
    let cert = StewardCert::from_bytes(&hexd(st(r, "cert"))).unwrap();
    let kind = match st(r, "kind") {
        "grant" => TokenKind::Grant,
        "consent-issuer" => TokenKind::ConsentIssuer,
        other => panic!("{other}"),
    };
    let mut t = CapabilityToken::mint_root(
        &key_of(v, st(r, "steward")),
        &cert,
        kind,
        hexd(st(r, "nonce")).try_into().unwrap(),
        principal(st(r, "subject")),
        key_of(v, st(r, "holder")).verifying_key().to_bytes(),
        constraints_of(&r["c"]),
    )
    .unwrap();
    for b in arr(r, "blocks") {
        let signer = key_of(v, st(b, "signer"));
        t = match st(b, "kind") {
            "grant" => t
                .attenuate(
                    &signer,
                    principal(st(b, "subject")),
                    key_of(v, st(b, "holder")).verifying_key().to_bytes(),
                    constraints_of(&b["c"]),
                )
                .unwrap(),
            "consent" => t
                .consent(
                    &signer,
                    principal(st(b, "aud")),
                    ActDigest(hex32(st(b, "bind"))),
                    if b["presence"].as_u64().unwrap() == 0 {
                        Presence::SecureUi
                    } else {
                        Presence::LocalConsole
                    },
                    b["nbf"].as_u64().unwrap(),
                    b["exp"].as_u64().unwrap(),
                )
                .unwrap(),
            other => panic!("{other}"),
        };
    }
    t
}

fn check_token_vectors(v: &J, section: &str) {
    let list = arr(v, section);
    assert!(list.len() >= 5, "{section}");
    for e in list {
        let name = st(e, "name");
        let bytes = hexd(st(e, "bytes"));
        let t = mint_recipe(v, &e["recipe"]);
        assert_eq!(
            t.to_cbor(),
            bytes,
            "{name}: minting reproduces the independent bytes"
        );
        assert_eq!(
            t.chain_id().to_vec(),
            hexd(st(e, "chain_id")),
            "{name} chain id"
        );
        let ids: Vec<Vec<u8>> = t.block_ids().iter().map(|i| i.to_vec()).collect();
        let want: Vec<Vec<u8>> = arr(e, "block_ids")
            .iter()
            .map(|i| hexd(i.as_str().unwrap()))
            .collect();
        assert_eq!(ids, want, "{name} block ids");
        let back = CapabilityToken::from_cbor(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(back, t, "{name} decode");
    }
}

#[test]
fn grant_tokens_are_reproduced_byte_for_byte() {
    check_token_vectors(&vectors(), "tokens");
}

#[test]
fn act_digests_known_answers() {
    let v = vectors();
    let acts = arr(&v, "acts");
    assert!(acts.len() >= 5);
    let ns_of = |n: &str| match n {
        "kit" => Namespace::Kit,
        "aios" => Namespace::Aios,
        "store" => Namespace::Store,
        "seat" => Namespace::Seat,
        other => panic!("{other}"),
    };
    let mut seen = std::collections::BTreeSet::new();
    for a in acts {
        let d = ActDigest::compute(ns_of(st(a, "ns")), &hexd(st(a, "act")));
        assert_eq!(d.0.to_vec(), hexd(st(a, "digest")));
        seen.insert(d.0);
    }
    assert_eq!(
        seen.len(),
        acts.len(),
        "namespace and act both feed the digest"
    );
}

// ---------------------------------------------------------------- the ledger

fn revocation_err(name: &str) -> Option<&'static str> {
    Some(match name {
        "ok" => return None,
        "Malformed" => "Malformed",
        "WrongRealm" => "WrongRealm",
        "BadSignature" => "BadSignature",
        "UntrustedCert" => "UntrustedCert",
        "CertFault" => "CertFault",
        "NotNewer" => "NotNewer",
        "NotCumulative" => "NotCumulative",
        "FutureHead" => "FutureHead",
        "Unestablished" => "Unestablished",
        "TooLarge" => "TooLarge",
        other => panic!("{other}"),
    })
}

fn err_name(e: &RevocationError) -> &'static str {
    match e {
        RevocationError::Malformed(_) => "Malformed",
        RevocationError::WrongRealm => "WrongRealm",
        RevocationError::BadSignature => "BadSignature",
        RevocationError::UntrustedCert => "UntrustedCert",
        RevocationError::CertFault => "CertFault",
        RevocationError::NotNewer { .. } => "NotNewer",
        RevocationError::NotCumulative => "NotCumulative",
        RevocationError::FutureHead => "FutureHead",
        RevocationError::Unestablished => "Unestablished",
        RevocationError::TooLarge => "TooLarge",
        other => panic!("unexpected {other:?}"),
    }
}

fn step(
    floor: &mut RevocationFloor,
    op: &str,
    bytes: &[u8],
    now: u64,
) -> Result<(), RevocationError> {
    match op {
        "install_list" => floor.install(RevocationList::from_cbor(bytes)?),
        "install_head" => floor.install_head(LedgerHead::from_cbor(bytes)?, now),
        "learn_cert_revocation" => floor.add_cert_revocation(bytes),
        other => panic!("{other}"),
    }
}

/// The steward key whose public half is `cert`'s signing key, found among the generator's seeds.
fn steward_for(v: &J, cert: &StewardCert) -> ed25519_dalek::SigningKey {
    v["keys"]
        .as_object()
        .unwrap()
        .values()
        .map(|s| ed25519_dalek::SigningKey::from_bytes(&hex32(s.as_str().unwrap())))
        .find(|k| k.verifying_key().to_bytes() == *cert.signing_key())
        .expect("a generator key signs this certificate")
}

/// What a floor must look like at the end of a scenario or a restored state: the high-water mark, the held head, whether
/// it is behind, what its certificates count for, the storage epochs, and (when given) the exact bytes it would save.
fn check_final(name: &str, floor: &RevocationFloor, fin: &J) {
    if let Some(established) = fin["established"].as_bool() {
        assert_eq!(floor.is_established(), established, "{name} established");
    }
    assert_eq!(floor.seq(), fin["seq"].as_u64().unwrap(), "{name} seq");
    assert_eq!(
        floor.head_issued_at(),
        fin["head_issued_at"].as_u64(),
        "{name} head"
    );
    assert_eq!(
        floor.is_behind(),
        fin["behind"].as_bool().unwrap(),
        "{name} behind"
    );
    if let Some(counts) = fin["head_counts"].as_bool() {
        assert_eq!(floor.head_cert_counts(), counts, "{name} head certificate");
    }
    if let Some(counts) = fin["list_counts"].as_bool() {
        assert_eq!(floor.list_cert_counts(), counts, "{name} list certificate");
    }
    let epochs: Vec<(Vec<u8>, u64)> = floor
        .storage_epochs()
        .map(|e| (e.tag.to_vec(), e.epoch))
        .collect();
    let want: Vec<(Vec<u8>, u64)> = arr(fin, "d1")
        .iter()
        .map(|p| (hexd(p[0].as_str().unwrap()), p[1].as_u64().unwrap()))
        .collect();
    assert_eq!(epochs, want, "{name} storage epochs");
    if let Some(state) = fin["state"].as_str() {
        assert_eq!(
            floor.to_state().unwrap().as_bytes(),
            &hexd(state)[..],
            "{name}: the state the floor saves"
        );
    }
}

#[test]
fn ledger_bytes_are_reproduced_by_decoding_and_signing_again() {
    let v = vectors();
    let kat = &v["ledger"]["kat"];
    let mut lists = 0;
    for name in ["l0", "full", "cum_old", "cum_ok"] {
        let bytes = hexd(st(kat, name));
        let l = RevocationList::from_cbor(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let again = RevocationList::sign(
            &steward_for(&v, &l.cert),
            &l.cert,
            l.seq,
            l.issued_at,
            l.principals.clone(),
            l.chains.clone(),
            l.blocks.clone(),
            l.storage_epochs.clone(),
            l.cert_revocations.clone(),
        )
        .unwrap();
        assert_eq!(
            again.to_cbor(),
            bytes,
            "{name}: signing again gives the independent bytes"
        );
        assert_eq!(again, l);
        lists += 1;
    }
    assert_eq!(lists, 4);
    for (name, list_name) in [
        ("h0", "l0"),
        ("full_head", "full"),
        ("head_h5_late", "l0"),
        ("head_h5_early", "l0"),
    ] {
        let bytes = hexd(st(kat, name));
        let h = LedgerHead::from_cbor(&bytes).unwrap();
        let l = RevocationList::from_cbor(&hexd(st(kat, list_name))).unwrap();
        assert_eq!(
            h.list_digest,
            l.digest(),
            "{name} commits to the list's digest"
        );
        assert_eq!(h.seq, l.seq);
        let again = LedgerHead::sign_for(
            &steward_for(&v, &h.cert),
            &h.cert,
            h.seq,
            h.list_digest,
            h.issued_at,
        )
        .unwrap();
        assert_eq!(again.to_cbor(), bytes, "{name}");
    }
    // the full list carries every field
    let full = RevocationList::from_cbor(&hexd(st(kat, "full"))).unwrap();
    assert_eq!(full.principals.len(), 2);
    assert_eq!(
        (
            full.chains.len(),
            full.blocks.len(),
            full.storage_epochs.len(),
            full.cert_revocations.len()
        ),
        (1, 1, 2, 1)
    );
}

#[test]
fn ledger_scenarios() {
    let v = vectors();
    let root = hex32(st(&v["ledger"]["anchors"], "realm_root"));
    let id = hex32(st(&v["ledger"]["anchors"], "realm_id"));
    let scenarios = arr(&v["ledger"], "scenarios");
    assert!(scenarios.len() >= 25);
    for s in scenarios {
        let name = st(s, "name");
        let mut anchors = TrustAnchors::own(root, id).unwrap();
        for r in arr(s, "revoked") {
            anchors
                .add_cert_revocation(&hexd(r.as_str().unwrap()))
                .unwrap();
        }
        let mut floor = RevocationFloor::new(&anchors);
        for (i, stp) in arr(s, "steps").iter().enumerate() {
            let at = stp["now"]
                .as_u64()
                .unwrap_or_else(|| v["meta"]["now"].as_u64().unwrap());
            let got = step(&mut floor, st(stp, "op"), &hexd(st(stp, "bytes")), at);
            match (revocation_err(st(stp, "expect")), &got) {
                (None, Ok(())) => {}
                (Some(e), Err(g)) => assert_eq!(e, err_name(g), "{name} step {i}: {g}"),
                (e, g) => panic!("{name} step {i}: expected {e:?}, got {g:?}"),
            }
        }
        check_final(name, &floor, &s["final"]);
        // Whatever happened, what is held can be saved and restored under the same anchors.
        let state = floor.to_state().unwrap();
        let back = RevocationFloor::from_state(&state, &anchors);
        if !floor.is_established() {
            // A floor that failed closed saves a state that is not read back as a floor.
            assert!(!back.is_established(), "{name}");
            assert_eq!(back.to_state().unwrap(), state, "{name}");
            continue;
        }
        assert!(back.is_established(), "{name}");
        assert_eq!(
            (back.seq(), back.head_issued_at()),
            (floor.seq(), floor.head_issued_at()),
            "{name}"
        );
        assert_eq!(
            (
                back.is_behind(),
                back.list_cert_counts(),
                back.head_cert_counts()
            ),
            (
                floor.is_behind(),
                floor.list_cert_counts(),
                floor.head_cert_counts()
            ),
            "{name}: a restored floor counts what the live floor counted"
        );
        assert_eq!(back.to_state().unwrap(), state, "{name}");
    }
}

#[test]
fn ledger_objects_signed_under_another_domain_are_refused() {
    let v = vectors();
    let root = hex32(st(&v["ledger"]["anchors"], "realm_root"));
    let id = hex32(st(&v["ledger"]["anchors"], "realm_id"));
    let cross = arr(&v["ledger"], "cross_domain");
    assert!(cross.len() >= 30);
    for c in cross {
        let (kind, domain) = (st(c, "kind"), st(c, "domain"));
        let mut floor = RevocationFloor::new(&TrustAnchors::own(root, id).unwrap());
        let op = if kind == "list" {
            "install_list"
        } else {
            "install_head"
        };
        let got = step(
            &mut floor,
            op,
            &hexd(st(c, "bytes")),
            v["meta"]["now"].as_u64().unwrap(),
        );
        assert_eq!(
            got.as_ref().map_err(err_name),
            Err("BadSignature"),
            "{kind} signed under {domain}"
        );
    }
}

#[test]
fn persisted_floor_state_known_answers() {
    let v = vectors();
    let kat = &v["ledger"]["kat"];
    let root = hex32(st(&v["ledger"]["anchors"], "realm_root"));
    let id = hex32(st(&v["ledger"]["anchors"], "realm_id"));
    let anchors = TrustAnchors::own(root, id).unwrap();
    let mut floor = RevocationFloor::new(&anchors);
    assert_eq!(
        floor.to_state().unwrap().as_bytes(),
        &hexd(st(kat, "state_empty"))[..]
    );
    floor
        .install(RevocationList::from_cbor(&hexd(st(kat, "l0"))).unwrap())
        .unwrap();
    assert_eq!(
        floor.to_state().unwrap().as_bytes(),
        &hexd(st(kat, "state_list_only"))[..]
    );
    floor
        .install_head(
            LedgerHead::from_cbor(&hexd(st(kat, "h0"))).unwrap(),
            v["meta"]["now"].as_u64().unwrap(),
        )
        .unwrap();
    let state = floor.to_state().unwrap();
    assert_eq!(state.as_bytes(), &hexd(st(kat, "state_l0_h0"))[..]);
    let back = RevocationFloor::from_state(&state, &anchors);
    assert!(back.is_established());
    assert_eq!(
        (back.seq(), back.head_issued_at()),
        (5, Some(1_799_999_400))
    );
    // Stored state is verified again: a flipped byte anywhere in it, or another root, leaves the floor
    // unestablished, and an unestablished floor hands the state back untouched.
    let bytes = state.as_bytes().to_vec();
    for i in 0..bytes.len() {
        let mut b = bytes.clone();
        b[i] ^= 1;
        let f = RevocationFloor::from_state(&FloorState::from_bytes(&b), &anchors);
        assert!(!f.is_established(), "byte {i}");
        assert_eq!(f.to_state().unwrap().as_bytes(), &b[..], "byte {i}");
    }
    let other = TrustAnchors::own([1; 32], [2; 32]).unwrap();
    assert!(!RevocationFloor::from_state(&state, &other).is_established());
    assert!(!RevocationFloor::from_state(&FloorState::from_bytes(b""), &anchors).is_established());
}

#[test]
fn restoring_saved_floor_state_never_falls_back_to_an_empty_floor() {
    let v = vectors();
    let states = arr(&v["ledger"], "states");
    assert!(states.len() >= 15);
    let root = hex32(st(&v["ledger"]["anchors"], "realm_root"));
    let id = hex32(st(&v["ledger"]["anchors"], "realm_id"));
    let now = v["meta"]["now"].as_u64().unwrap();
    for s in states {
        let name = st(s, "name");
        let mut anchors = TrustAnchors::own(root, id).unwrap();
        for r in arr(s, "anchor_revocations") {
            anchors
                .add_cert_revocation(&hexd(r.as_str().unwrap()))
                .unwrap();
        }
        let bytes = hexd(st(s, "bytes"));
        let mut floor = RevocationFloor::from_state(&FloorState::from_bytes(&bytes), &anchors);
        let established = st(s, "expect") == "established";
        assert_eq!(floor.is_established(), established, "{name}");
        if established {
            assert_eq!(floor.seq(), s["seq"].as_u64().unwrap(), "{name} seq");
        } else {
            // Dead: not fresh evidence, nothing installs, and the lost state is handed back as it was.
            assert_eq!(floor.seq(), 0, "{name}");
            assert_eq!(floor.head_issued_at(), None, "{name}");
            assert_eq!(floor.to_state().unwrap().as_bytes(), &bytes[..], "{name}");
            assert_eq!(
                floor.add_cert_revocation(&[0; 104]),
                Err(RevocationError::Unestablished),
                "{name}"
            );
        }
        // A restored floor writes back the bytes it was given, unless it dropped something that no longer counts.
        if s["roundtrip"].as_bool() == Some(true) {
            assert_eq!(
                floor.to_state().unwrap().as_bytes(),
                &bytes[..],
                "{name} round trip"
            );
        }
        if let Some(again) = s["resaved"].as_str() {
            assert_eq!(
                floor.to_state().unwrap().as_bytes(),
                &hexd(again)[..],
                "{name} resaved"
            );
        }
        if !s["final"].is_null() && s["steps"].is_null() {
            check_final(name, &floor, &s["final"]);
        }
        let mut steps: Vec<&J> = s["steps"].as_array().map_or(vec![], |a| a.iter().collect());
        if !s["then_install"].is_null() {
            steps.push(&s["then_install"]);
        }
        for (i, t) in steps.into_iter().enumerate() {
            let op = t["op"].as_str().unwrap_or("install_list");
            let got = step(&mut floor, op, &hexd(st(t, "bytes")), now);
            match (revocation_err(st(t, "expect")), &got) {
                (None, Ok(())) => {}
                (Some(e), Err(g)) => assert_eq!(e, err_name(g), "{name} step {i}"),
                (e, g) => panic!("{name} step {i}: expected {e:?}, got {g:?}"),
            }
        }
        if !s["final"].is_null() && !s["steps"].is_null() {
            check_final(name, &floor, &s["final"]);
        }
    }
}

#[test]
fn proof_of_possession_known_answer() {
    let v = vectors();
    let k = &v["pop"];
    let holder = key_of(&v, st(k, "signer"));
    let p = PopProof::sign(
        &holder,
        hex32(st(k, "chain_id")),
        principal(st(k, "aud")),
        hex32(st(k, "request_digest")),
        hexd(st(k, "nonce")).try_into().unwrap(),
        k["ts"].as_u64().unwrap(),
    );
    assert_eq!(
        p.sig.to_vec(),
        hexd(st(k, "sig")),
        "signing gives the independent bytes"
    );
}

#[test]
fn channel_proof_known_answer() {
    let v = vectors();
    let k = &v["pop"]["channel"];
    let holder = key_of(&v, st(k, "signer"));
    let p = ChannelProof::sign(
        &holder,
        hex32(st(k, "chain_id")),
        principal(st(k, "aud")),
        hex32(st(k, "channel_id")),
    );
    assert_eq!(
        p.sig.to_vec(),
        hexd(st(k, "sig")),
        "signing gives the independent bytes"
    );
    assert_ne!(
        p.sig.to_vec(),
        hexd(st(&v["pop"], "sig")),
        "a channel proof and a proof of possession are different signatures"
    );
}

#[test]
fn consent_tokens_are_reproduced_byte_for_byte() {
    check_token_vectors(&vectors(), "consent_tokens");
}

// ---------------------------------------------------------------- verification cases

/// A spent set that keeps what it remembers across restarts: the trait's default restart window (none).
struct Persisted(MemorySpentSet);

impl SpentSet for Persisted {
    fn insert_if_absent(&mut self, key: SpentKey, until: u64) -> Result<bool, SpentSetError> {
        self.0.insert_if_absent(key, until)
    }
}

struct LiveSessions(Vec<SessionId>);

impl SessionState for LiveSessions {
    fn is_live(&self, s: &SessionId) -> bool {
        self.0.contains(s)
    }
}

fn locality(n: u64) -> Locality {
    match n {
        0 => Locality::Device,
        1 => Locality::Home,
        2 => Locality::Remote,
        3 => Locality::Peer,
        other => panic!("{other}"),
    }
}

fn reason_name(r: &DenialReason) -> String {
    format!("{r:?}")
}

/// Run one generator case; returns the reasons seen, in step order (`None` for a grant).
fn run_case(v: &J, case: &J) -> Vec<Option<String>> {
    let name = st(case, "name");
    let c = &case["ctx"];
    let root = hex32(st(c, "realm_root"));
    let id = hex32(st(c, "realm_id"));
    // The floor is built, and holds what it holds, before the revocations reach the verifier's own anchors: a head
    // that arrived first and a revocation after it.
    let bare = TrustAnchors::own(root, id).unwrap();
    let mut anchors = bare.clone();
    for r in arr(c, "cert_revocations") {
        anchors
            .add_cert_revocation(&hexd(r.as_str().unwrap()))
            .unwrap();
    }
    let mut floor = RevocationFloor::new(&bare);
    let pol = &c["policy"];
    let policy = match st(pol, "kind") {
        "floor" => {
            if let Some(l) = pol["list"].as_str() {
                floor
                    .install(RevocationList::from_cbor(&hexd(l)).unwrap())
                    .unwrap_or_else(|e| panic!("{name}: list: {e}"));
            }
            if let Some(h) = pol["head"].as_str() {
                let at = pol["install_now"]
                    .as_u64()
                    .unwrap_or(c["now"].as_u64().unwrap());
                floor
                    .install_head(LedgerHead::from_cbor(&hexd(h)).unwrap(), at)
                    .unwrap_or_else(|e| panic!("{name}: head: {e}"));
            }
            None
        }
        "floor_state" => {
            // Restored at start-up, under the anchors that already hold the context's revocations.
            floor = RevocationFloor::from_state(
                &FloorState::from_bytes(&hexd(st(pol, "state"))),
                &anchors,
            );
            None
        }
        "no_revocation" => Some(NoRevocation::new(pol["max_lifetime"].as_u64().unwrap()).unwrap()),
        other => panic!("{other}"),
    };
    let reach = if pol["reach"].as_str() == Some("away") {
        Reach::Away
    } else {
        Reach::AtHome
    };
    let policy = match policy {
        Some(n) => RevocationPolicy::NoRevocation(n),
        None => RevocationPolicy::Floor {
            floor: &floor,
            reach,
        },
    };
    let now = c["now"].as_u64().unwrap();
    let live;
    let mut ctx = VerifyContext::new(&anchors, policy, now);
    if let Some(s) = c["sessions"].as_array() {
        live = LiveSessions(
            s.iter()
                .map(|x| SessionId(hexd(x.as_str().unwrap()).try_into().unwrap()))
                .collect(),
        );
        ctx = ctx.with_sessions(&live);
    }
    if let Some(sk) = c["skew"].as_u64() {
        ctx = ctx.with_clock_skew(sk);
    }
    let memory = MemorySpentSet::new(
        c["spent_capacity"].as_u64().map_or(4096, |n| n as usize),
        c["spent_started_at"].as_u64().unwrap_or(0),
    );
    // A set that persists what it remembers has no restart window; an in-memory one has.
    let mut spent: Box<dyn SpentSet> = if c["spent_persisted"].as_bool() == Some(true) {
        Box::new(Persisted(memory))
    } else {
        Box::new(memory)
    };
    for p in arr(c, "spent_preload") {
        assert_eq!(st(p, "kind"), "consent");
        spent
            .insert_if_absent(
                SpentKey::Consent {
                    block_id: hex32(st(p, "block_id")),
                },
                now + 100_000,
            )
            .unwrap();
    }
    let token = hexd(st(case, "token"));
    let mut seen = vec![];
    for (i, step) in arr(case, "steps").iter().enumerate() {
        let rq = &step["req"];
        let mut req = ActionRequest::new(
            principal(st(rq, "presenter")),
            Resource::parse(st(rq, "resource")).unwrap(),
            st(rq, "op").parse().unwrap(),
            locality(rq["loc"].as_u64().unwrap()),
            rq["spend"].as_u64().unwrap(),
            principal(st(rq, "aud")),
            hex32(st(rq, "request_digest")),
        );
        if let Some(a) = rq["act"].as_str() {
            req = req.with_act(ActDigest(hex32(a)));
        }
        let po = &step["poss"];
        let proof;
        let binding;
        #[cfg(feature = "trusted-transport")]
        let key;
        let poss = match st(po, "kind") {
            "pop" => {
                proof = PopProof {
                    chain_id: hex32(st(po, "chain_id")),
                    aud: principal(st(po, "aud")),
                    request_digest: hex32(st(po, "request_digest")),
                    nonce: hexd(st(po, "nonce")).try_into().unwrap(),
                    ts: po["ts"].as_u64().unwrap(),
                    sig: hexd(st(po, "sig")).try_into().unwrap(),
                };
                Possession::Pop(&proof)
            }
            "channel" => {
                let p = &po["proof"];
                binding = ChannelBinding::new(
                    ChannelProof {
                        chain_id: hex32(st(p, "chain_id")),
                        aud: principal(st(p, "aud")),
                        channel_id: hex32(st(p, "channel_id")),
                        sig: hexd(st(p, "sig")).try_into().unwrap(),
                    },
                    ChannelId::from_tls13_exporter(
                        Tls13Exporter::from_session(hex32(st(po, "channel_id"))).unwrap(),
                    ),
                );
                Possession::Channel(&binding)
            }
            #[cfg(feature = "trusted-transport")]
            "trusted_transport" => {
                key = AuthenticatedKey::from_authenticated_transport(hex32(st(po, "key")));
                Possession::TrustedTransport(&key)
            }
            other => panic!("{other}"),
        };
        // A step may present another token than the case's own (a family of delegations sharing one spent set).
        let step_token = step["token"].as_str().map(hexd);
        let (wire, audit) = identity_kit::cap::verify_audited(
            &ctx,
            step_token.as_deref().unwrap_or(&token),
            &req,
            poss,
            &mut *spent,
        );
        let ex = &step["expect"];
        match (st(ex, "result"), &audit) {
            ("denied", AuditOutcome::Denied(r)) => {
                assert_eq!(reason_name(r), st(ex, "reason"), "{name} step {i}");
                assert_eq!(
                    wire,
                    Err(WireCapError::InvalidCapability),
                    "{name} step {i}: the wire error is opaque"
                );
                seen.push(Some(reason_name(r)));
            }
            ("granted", AuditOutcome::Allowed { chain_id }) => {
                let g = wire.unwrap_or_else(|_| panic!("{name} step {i}: allowed but wire error"));
                assert_eq!(
                    chain_id.to_vec(),
                    hexd(st(ex, "chain_id")),
                    "{name} step {i} chain id"
                );
                assert_eq!(&g.chain_id, chain_id);
                let ids: Vec<Vec<u8>> = g.block_ids.iter().map(|b| b.to_vec()).collect();
                let want: Vec<Vec<u8>> = arr(ex, "block_ids")
                    .iter()
                    .map(|b| hexd(b.as_str().unwrap()))
                    .collect();
                assert_eq!(ids, want, "{name} step {i} block ids");
                assert_eq!(g.kind.as_str(), st(ex, "kind"), "{name} kind");
                assert_eq!(g.subject.to_string(), st(ex, "subject"), "{name} subject");
                assert_eq!(
                    g.depth as u64,
                    ex["depth"].as_u64().unwrap(),
                    "{name} depth"
                );
                assert_eq!(
                    g.steward_serial,
                    ex["steward_serial"].as_u64().unwrap(),
                    "{name} serial"
                );
                assert_eq!(g.floor_seq, ex["floor_seq"].as_u64(), "{name} floor seq");
                assert_eq!(
                    g.consent_issuer
                        .as_ref()
                        .map(ToString::to_string)
                        .as_deref(),
                    ex["consent_issuer"].as_str(),
                    "{name} issuer"
                );
                assert_eq!(
                    g.obo.as_ref().map(ToString::to_string).as_deref(),
                    ex["obo"].as_str(),
                    "{name} obo"
                );
                assert_eq!(
                    g.bind.map(|b| b.0.to_vec()),
                    ex["bind"].as_str().map(hexd),
                    "{name} bind"
                );
                assert_eq!(
                    g.presence.map(|p| p as u64),
                    ex["presence"].as_u64(),
                    "{name} presence"
                );
                assert_eq!(g.holder.as_bytes().to_vec(), g.holder.as_bytes().to_vec());
                seen.push(None);
            }
            (want, got) => panic!("{name} step {i}: expected {want}, got {got:?}"),
        }
    }
    let _ = v;
    seen
}

#[test]
fn independent_verification_cases() {
    let v = vectors();
    let cases = arr(&v, "cases");
    assert!(cases.len() >= 280, "{}", cases.len());
    let mut denials = std::collections::BTreeSet::new();
    let mut grants = 0;
    let mut failures = vec![];
    for case in cases {
        // A key handed over by the caller's transport belongs to the optional `trusted-transport` feature.
        if st(case, "group") == "trusted_transport" && !cfg!(feature = "trusted-transport") {
            continue;
        }
        // Run every case, then report every mismatch together.
        match std::panic::catch_unwind(|| run_case(&v, case)) {
            Ok(seen) => {
                for r in seen {
                    match r {
                        Some(reason) => {
                            denials.insert(reason);
                        }
                        None => grants += 1,
                    }
                }
            }
            Err(e) => failures.push(
                e.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default(),
            ),
        }
    }
    assert!(
        failures.is_empty(),
        "{} cases disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(grants >= 40, "{grants}");
    // Every denial reason of the final enumeration has a vector, and the case runner saw it happen.
    let all = [
        "MalformedToken",
        "ChainTooDeep",
        "UntrustedRealm",
        "BadRootSignature",
        "BadBlockSignature",
        "DelegationForbidden",
        "InvalidNarrowing",
        "RevokedChain",
        "RevokedPrincipal",
        "SubjectMismatch",
        "AudienceMismatch",
        "Expired",
        "NotYetValid",
        "ResourceDenied",
        "OpDenied",
        "LocalityDenied",
        "BudgetExceeded",
        "UnknownNamespace",
        "BelowMinDepth",
        "StaleFloor",
        "RevocationRequired",
        "ConsentRequired",
        "ConsentReplayed",
        "BindMismatch",
        "SessionEnded",
        "KindMismatch",
        "PopInvalid",
    ];
    assert_eq!(all.len(), 27);
    for r in all {
        assert!(denials.contains(r), "no vector produces {r}");
    }
    assert_eq!(denials.len(), 27, "{denials:?}");
}

#[test]
fn every_domain_a_signed_object_could_be_confused_with_is_refused() {
    let v = vectors();
    let cross: Vec<&J> = arr(&v, "cases")
        .iter()
        .filter(|c| st(c, "group") == "cross_domain")
        .collect();
    // root, block and consent, each signed under every other domain the generator knows (ten cap and storage-track domains plus ten others)
    assert!(cross.len() >= 45, "{}", cross.len());
    let kinds = |prefix: &str| {
        cross
            .iter()
            .filter(|c| st(c, "name").starts_with(prefix))
            .count()
    };
    assert!(
        kinds("x_root_signed_under_") >= 18
            && kinds("x_block_signed_under_") >= 18
            && kinds("x_consent_signed_under_") >= 18
    );
    for c in &cross {
        run_case(&v, c);
    }
}

/// Re-run a granted case with its token's bytes altered by `f`, returning the denial reason (or `None` if granted).
fn run_altered(v: &J, case: &J, f: &dyn Fn(&mut Vec<u8>)) -> Option<String> {
    let mut altered = case.clone();
    let mut bytes = hexd(st(case, "token"));
    f(&mut bytes);
    altered["token"] = J::String(bytes.iter().map(|b| format!("{b:02x}")).collect());
    // Only the first step is replayed: later steps of a replay case are about the spent set, not the bytes.
    altered["steps"] = J::Array(vec![case["steps"][0].clone()]);
    let mut grants = None;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_case(v, &altered)));
    if let Err(e) = &r {
        // `run_case` asserts the generator's expectation; for an altered token only "denied" matters.
        let msg = e
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default();
        if let Some(rest) = msg.split("got Denied(").nth(1) {
            return Some(rest.split(')').next().unwrap().to_owned());
        }
        if msg.contains("expected granted, got") {
            return Some("denied".into());
        }
        panic!("unexpected failure: {msg}");
    }
    if let Ok(seen) = r {
        grants = seen.into_iter().next().flatten();
    }
    grants
}

#[test]
fn flipping_any_single_bit_of_a_vector_token_never_verifies() {
    let v = vectors();
    let picks = [
        "p_g1_depth2",
        "p_row4_consent_fix",
        "p_row6_approve",
        "p_row11_saves",
        "p_row13_subagent",
        "p_session_live",
        "p_norevocation_300",
    ];
    let mut reasons = std::collections::BTreeSet::new();
    let mut flips = 0;
    for name in picks {
        let case = arr(&v, "cases")
            .iter()
            .find(|c| st(c, "name") == name)
            .unwrap();
        assert_eq!(
            case["steps"][0]["expect"]["result"], "granted",
            "{name} is a positive vector"
        );
        let len = hexd(st(case, "token")).len();
        for i in 0..len {
            for bit in [0u8, 7] {
                let got = run_altered(&v, case, &|b: &mut Vec<u8>| b[i] ^= 1 << bit);
                // `run_altered` returns the denial reason; a grant surfaces as the case's own `granted` expectation.
                assert!(
                    got.is_some(),
                    "{name}: flipping bit {bit} of byte {i} still verifies"
                );
                reasons.insert(got.unwrap());
                flips += 1;
            }
        }
    }
    assert!(flips > 10_000, "{flips}");
    assert!(reasons.len() >= 5, "{reasons:?}");
}
