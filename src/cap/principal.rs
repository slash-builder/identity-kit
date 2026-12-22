//! Realm-scoped principals: `<realm_id>/<type>:<identifier>`.
//!
//! `realm_id` is the 64-lowercase-hex id of the realm (32 bytes chosen when the realm is created, independent of
//! its root key),
//! `type` one of `agent | app | device | service | user` (`guest` and `peer`
//! are reserved and refused), and `identifier` matches
//! `[a-z0-9][a-z0-9._-]{0,63}`: the same grammar every generic resource segment
//! uses, so a reverse-DNS app id is a legal identifier. An identifier starts with
//! a letter or digit, which also rules out `.` and `..`. Parsing is ASCII-only
//! and exact: no case folding, no whitespace, no `/` in the identifier (so no
//! path traversal), no control or invisible characters.

use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

pub const MAX_IDENTIFIER_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PrincipalError {
    #[error("principal must look like <realm_id>/<type>:<identifier>")]
    Malformed,
    #[error("realm id must be 64 lowercase hex characters")]
    BadRealmId,
    #[error("unknown principal type")]
    BadKind,
    #[error("identifier must match [a-z0-9][a-z0-9._-]{{0,63}}")]
    BadIdentifier,
    #[error("principal type is reserved and not accepted yet")]
    Reserved,
}

/// Principal type. Declared alphabetically so derived `Ord` matches the
/// ordering of the rendered string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PrincipalKind {
    Agent,
    App,
    Device,
    /// Reserved: an account-less pass holder. Not accepted by [`RealmPrincipal`] yet.
    Guest,
    /// Reserved: a principal of a foreign realm. Not accepted by [`RealmPrincipal`] yet.
    Peer,
    Service,
    User,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::App => "app",
            Self::Device => "device",
            Self::Guest => "guest",
            Self::Peer => "peer",
            Self::Service => "service",
            Self::User => "user",
        }
    }
}

impl FromStr for PrincipalKind {
    type Err = PrincipalError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "agent" => Self::Agent,
            "app" => Self::App,
            "device" => Self::Device,
            "guest" => Self::Guest,
            "peer" => Self::Peer,
            "service" => Self::Service,
            "user" => Self::User,
            _ => return Err(PrincipalError::BadKind),
        })
    }
}

/// A principal bound to a realm id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RealmPrincipal {
    realm_id: [u8; 32],
    kind: PrincipalKind,
    id: String,
}

pub(crate) fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None, // uppercase deliberately rejected
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// `[a-z0-9][a-z0-9._-]{0,63}`. The first byte is a letter or digit, so neither `.` nor `..` is an identifier.
pub(crate) fn valid_identifier(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=MAX_IDENTIFIER_LEN).contains(&b.len())
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b[1..]
            .iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

impl RealmPrincipal {
    /// Build a principal under the realm `realm_id`, validating `id`.
    pub fn new(realm_id: [u8; 32], kind: PrincipalKind, id: &str) -> Result<Self, PrincipalError> {
        if matches!(kind, PrincipalKind::Guest | PrincipalKind::Peer) {
            return Err(PrincipalError::Reserved);
        }
        if !valid_identifier(id) {
            return Err(PrincipalError::BadIdentifier);
        }
        Ok(Self {
            realm_id,
            kind,
            id: id.to_owned(),
        })
    }

    /// Parse the canonical string form.
    pub fn parse(s: &str) -> Result<Self, PrincipalError> {
        let (realm, rest) = s.split_once('/').ok_or(PrincipalError::Malformed)?;
        let realm_id = hex_decode_32(realm).ok_or(PrincipalError::BadRealmId)?;
        let (kind, id) = rest.split_once(':').ok_or(PrincipalError::Malformed)?;
        Self::new(realm_id, kind.parse()?, id)
    }

    /// The realm id this principal belongs to.
    pub fn realm_id(&self) -> [u8; 32] {
        self.realm_id
    }

    pub fn belongs_to_realm(&self, realm_id: &[u8; 32]) -> bool {
        &self.realm_id == realm_id
    }

    pub fn kind(&self) -> PrincipalKind {
        self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

impl fmt::Display for RealmPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}:{}",
            hex_encode(&self.realm_id),
            self.kind.as_str(),
            self.id
        )
    }
}

impl FromStr for RealmPrincipal {
    type Err = PrincipalError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for RealmPrincipal {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RealmPrincipal {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";

    #[test]
    fn parses_and_roundtrips() {
        let s = format!("{ROOT}/agent:sub-agent_1");
        let p = RealmPrincipal::parse(&s).unwrap();
        assert_eq!(p.to_string(), s);
        assert_eq!(p.kind(), PrincipalKind::Agent);
        assert_eq!(p.id(), "sub-agent_1");
        let j = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<RealmPrincipal>(&j).unwrap(), p);
        assert!(p.belongs_to_realm(&p.realm_id()));
        assert!(!p.belongs_to_realm(&[0; 32]));
    }

    #[test]
    fn rejects_bad_forms() {
        let bad = [
            format!("{}/user:a", ROOT.to_uppercase()),
            format!("{}/user:a", &ROOT[..62]),
            format!("{ROOT}0/user:a"),
            format!("{ROOT}/user:A"),
            format!("{ROOT}/user:"),
            format!("{ROOT}/user:a/b"),
            format!("{ROOT}/user:../x"),
            format!("{ROOT}/user:a b"),
            format!("{ROOT}/user:a\u{200b}b"),
            format!("{ROOT}/user:a\0b"),
            format!("{ROOT}/user:a\nb"),
            format!("{ROOT}/user:é"),
            format!("{ROOT}/robot:a"),
            format!("{ROOT}/User:a"),
            format!("{ROOT}/user"),
            format!("{ROOT}/user:{}", "a".repeat(65)),
            format!("{ROOT} /user:a"),
            ROOT.to_string(),
        ];
        for s in bad {
            assert!(RealmPrincipal::parse(&s).is_err(), "should reject {s:?}");
        }
        assert!(RealmPrincipal::parse(&format!("{ROOT}/user:{}", "a".repeat(64))).is_ok());
    }

    #[test]
    fn identifier_grammar_is_one_grammar() {
        for ok in [
            "a",
            "0",
            "9lives",
            "a.b",
            "org.example.notes",
            "a_b-c.d",
            &"a".repeat(64),
        ] {
            assert!(valid_identifier(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".a",
            "-a",
            "_a",
            "A",
            "a/b",
            "a:b",
            "a b",
            "\u{e9}",
            &"a".repeat(65),
        ] {
            assert!(!valid_identifier(bad), "{bad:?}");
        }
    }

    #[test]
    fn guest_and_peer_are_reserved_not_unknown() {
        for kind in ["guest", "peer"] {
            let s = format!("{ROOT}/{kind}:x1");
            assert_eq!(RealmPrincipal::parse(&s), Err(PrincipalError::Reserved));
            assert_eq!(kind.parse::<PrincipalKind>().unwrap().as_str(), kind);
        }
        assert_eq!(
            RealmPrincipal::new([0; 32], PrincipalKind::Guest, "x1"),
            Err(PrincipalError::Reserved)
        );
        // Reserved is decided before the identifier is looked at.
        assert_eq!(
            RealmPrincipal::parse(&format!("{ROOT}/peer:BAD ID")),
            Err(PrincipalError::Reserved)
        );
        assert_eq!(
            RealmPrincipal::parse(&format!("{ROOT}/robot:x1")),
            Err(PrincipalError::BadKind)
        );
    }
}
