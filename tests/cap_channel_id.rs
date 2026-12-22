//! The id of a channel: what can make one, and the TLS 1.3 exporter known answers.
//!
//! A `ChannelId` has no constructor from plain bytes; each constructor says where its value came from (that does not
//! check it: code that holds exporter output can build one from anything). The exporter constructor is checked
//! against exporter outputs computed by an independent program from fixed secrets (and, for two of them, printed by
//! OpenSSL for a live session).
#![cfg(feature = "cap")]

mod common;

use common::*;
use identity_kit::cap::*;
use serde_json::Value as J;
use sha2::{Digest, Sha256, Sha384};

fn hexd(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hexd(s).try_into().unwrap()
}

// ---- HMAC and the TLS 1.3 key schedule's exporter, written here from RFC 2104 and RFC 8446 section 7.5 (the crate
// has none of it: the adapter that owns the TLS session obtains the exporter output from its TLS library)

type Hash = fn(&[u8]) -> Vec<u8>;

fn hmac(hash: Hash, block: usize, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let pad = |b: u8| k.iter().map(|x| x ^ b).collect::<Vec<u8>>();
    let inner = hash(&[pad(0x36), msg.to_vec()].concat());
    hash(&[pad(0x5c), inner].concat())
}

fn expand(
    hash: fn(&[u8]) -> Vec<u8>,
    block: usize,
    prk: &[u8],
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let (mut out, mut t) = (Vec::new(), Vec::new());
    let mut i = 1u8;
    while out.len() < len {
        t = hmac(hash, block, prk, &[t, info.to_vec(), vec![i]].concat());
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(len);
    out
}

fn expand_label(
    hash: Hash,
    block: usize,
    secret: &[u8],
    label: &str,
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = (len as u16).to_be_bytes().to_vec();
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    expand(hash, block, secret, &info, len)
}

fn exporter(suite: &str, secret: &[u8], label: &str, context: &[u8]) -> [u8; 32] {
    let (hash, block): (Hash, usize) = match suite {
        "sha256" => (|m| Sha256::digest(m).to_vec(), 64),
        "sha384" => (|m| Sha384::digest(m).to_vec(), 128),
        other => panic!("{other}"),
    };
    let derived = expand_label(hash, block, secret, label, &hash(b""), hash(b"").len());
    expand_label(hash, block, &derived, "exporter", &hash(context), 32)
        .try_into()
        .unwrap()
}

fn vectors() -> J {
    serde_json::from_str(include_str!("vectors/vectors.json")).expect("vectors.json parses")
}

#[test]
fn the_exporter_known_answers_are_reproduced_and_make_the_channel_id() {
    let v = vectors();
    let rows = v["pop"]["channel_ids"].as_array().unwrap();
    assert!(rows.len() >= 4);
    let mut seen = std::collections::BTreeSet::new();
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let (label, hash) = (r["label"].as_str().unwrap(), r["hash"].as_str().unwrap());
        assert_eq!(label, "EXPERIMENTAL-benixos.cap.v2.channel");
        assert_eq!(
            (r["context"].as_str(), r["length"].as_u64()),
            (Some(""), Some(32))
        );
        let secret = hexd(r["exporter_master_secret"].as_str().unwrap());
        // This program's own HKDF gives the independent program's value...
        let want = hex32(r["channel_id"].as_str().unwrap());
        assert_eq!(exporter(hash, &secret, label, b""), want, "{name}");
        // ...and, for a live session, the value OpenSSL printed.
        if let Some(o) = r["openssl_output"].as_str() {
            assert_eq!(hex32(o), want, "{name}: OpenSSL's own output");
        }
        // The standard label gives another value, so the two uses of a connection never share an id.
        let standard = hex32(r["rfc9266_label_value"].as_str().unwrap());
        assert_eq!(
            exporter(hash, &secret, "EXPORTER-Channel-Binding", b""),
            standard,
            "{name}"
        );
        assert_ne!(standard, want, "{name}");
        // The constructor takes the exporter output as it is.
        let id = ChannelId::from_tls13_exporter(Tls13Exporter::from_session(want).unwrap());
        assert_eq!(id.as_bytes(), &want, "{name}");
        assert!(
            seen.insert(want),
            "{name}: distinct connections give distinct ids"
        );
        // A non-empty context is a different value.
        assert_ne!(exporter(hash, &secret, label, b"x"), want, "{name}");
    }
}

#[test]
fn a_proof_made_for_one_exporter_value_binds_only_that_channel() {
    let v = vectors();
    let rows = v["pop"]["channel_ids"].as_array().unwrap();
    let ids: Vec<ChannelId> = rows
        .iter()
        .map(|r| {
            ChannelId::from_tls13_exporter(
                Tls13Exporter::from_session(hex32(r["channel_id"].as_str().unwrap())).unwrap(),
            )
        })
        .collect();
    let holder = key(3);
    let aud = enforcer(&key(1));
    let proof = ChannelProof::sign(&holder, [4; 32], aud.clone(), *ids[0].as_bytes());
    let on_its_channel = ChannelBinding::new(proof.clone(), ids[0]);
    let elsewhere = ChannelBinding::new(proof, ids[1]);
    assert_eq!(on_its_channel.channel_id(), &ids[0]);
    assert_ne!(on_its_channel, elsewhere);
    // (`ChannelBinding::holds` is exercised through the verifier in `cap_t1.rs`: a proof presented on another
    // channel is refused.)
    assert_ne!(on_its_channel.channel_id(), elsewhere.channel_id());
}

#[test]
fn every_constructor_refuses_an_unfilled_buffer_and_takes_any_other_value() {
    assert_eq!(
        LocalOffer::from_csprng([0; 32]),
        Err(ChannelIdError::AllZero)
    );
    assert_eq!(
        Tls13Exporter::from_session([0; 32]),
        Err(ChannelIdError::AllZero)
    );
    assert_eq!(
        NoiseHandshakeHash::from_handshake([0; 32]),
        Err(ChannelIdError::AllZero)
    );
    for last in [1u8, 0x80, 0xff] {
        let mut b = [0u8; 32];
        b[31] = last;
        let local = ChannelId::from_local_offer(LocalOffer::from_csprng(b).unwrap());
        let tls = ChannelId::from_tls13_exporter(Tls13Exporter::from_session(b).unwrap());
        let noise =
            ChannelId::from_noise_handshake_hash(NoiseHandshakeHash::from_handshake(b).unwrap());
        for id in [local, tls, noise] {
            assert_eq!(id.as_bytes(), &b);
        }
    }
    let mut first = [0u8; 32];
    first[0] = 1;
    assert!(LocalOffer::from_csprng(first).is_ok());
}

#[cfg(feature = "trusted-transport")]
#[test]
fn an_adapter_can_hand_over_an_id_it_derived_itself() {
    let id = ChannelId::from_adapter([5; 32]);
    assert_eq!(id.as_bytes(), &[5; 32]);
    assert_eq!(id, channel([5; 32]));
    // The key an adapter authenticated is handed back as it was.
    let key = AuthenticatedKey::from_authenticated_transport([6; 32]);
    assert_eq!(key.as_bytes(), &[6; 32]);
    assert_ne!(key, AuthenticatedKey::from_authenticated_transport([7; 32]));
}

/// A lint on this crate's own sources and tests, not a proof: no call of `ChannelBinding::new` here spells out a
/// `channel_id` in its second argument (the id read from a proof is the presenter's own statement). It does not see a
/// value copied into a variable first, and it does not look at any other crate: an enforcer needs its own review or
/// lint for how it makes its `ChannelId`.
#[test]
fn no_call_in_this_crate_passes_a_channel_id_spelled_out_to_a_binding() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut all = Vec::new();
    files(&root.join("src"), &mut all);
    files(&root.join("tests"), &mut all);
    let me = root.join("tests").join("cap_channel_id.rs");
    let mut calls = 0;
    for f in all.into_iter().filter(|f| *f != me) {
        let text = std::fs::read_to_string(&f).unwrap();
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut rest = code.as_str();
        while let Some(i) = rest.find("ChannelBinding::new(") {
            let args = &rest[i + "ChannelBinding::new(".len()..];
            // The argument list ends at the parenthesis that closes the call.
            let (mut depth, mut end) = (1usize, 0usize);
            for (n, c) in args.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = n;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let args = &args[..end];
            // The second argument is whatever follows the last top-level comma.
            let mut depth = 0i32;
            let mut split = 0;
            for (n, c) in args.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => split = n,
                    _ => {}
                }
            }
            let second = &args[split..];
            assert!(
                !second.contains("channel_id"),
                "{}: the id comes from the connection, not from the proof: {second}",
                f.display()
            );
            calls += 1;
            rest = &rest[i + 1..];
        }
    }
    assert!(calls >= 10, "the scan saw {calls} calls");
}
