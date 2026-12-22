//! Typed resources, namespaces and operations.
//!
//! A resource names what a grant is about: `/<namespace>/<segments...>`. It is parsed once, into a [`Resource`] whose
//! canonical text is the only spelling there is (lowercase, no empty segment, no `.` or `..`, no escapes), and every
//! later comparison is on typed segments, never on string prefixes.
//!
//! Every namespace fixes which segment shapes it accepts, a minimum depth (a grant shorter than that is refused
//! rather than read as "everything below"), and the [`Op`]s that may be granted on it, with the subset that needs a
//! consent receipt. `/realm` and `/admin` parse but allow no operation; `/local`, `/dev` and `/fork:<ns>` are opaque
//! to this crate: they parse and compare by segment and carry no meaning here.
//!
//! `/cas/<scope-id>/b3-<64 hex>` names a digest as text. This crate never computes one.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use super::principal::valid_identifier;
use super::token::{Locality, TokenKind};

/// Longest accepted resource string.
pub const MAX_RESOURCE_LEN: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ResourceError {
    /// The first segment is not a namespace this crate knows.
    #[error("unknown resource namespace")]
    UnknownNamespace,
    /// Fewer segments than the namespace requires.
    #[error("resource is shallower than the namespace's minimum depth")]
    BelowMinDepth,
    /// Anything else that is not in the canonical grammar.
    #[error("malformed resource")]
    Malformed,
}

/// First path segment of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Namespace {
    Kit,
    App,
    Store,
    Cas,
    Aios,
    Venue,
    Egress,
    Infer,
    Host,
    Input,
    Seat,
    Grant,
    Realm,
    Admin,
    Local,
    Dev,
    /// `/fork:<ns>`: the fork identifier is part of the resource, not of this tag.
    Fork,
}

/// An operation on a resource. The wire spelling is [`Op::as_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Op {
    Fix,
    Call,
    Get,
    Set,
    Shutdown,
    View,
    Interact,
    Install,
    Remove,
    Join,
    Host,
    Present,
    Read,
    List,
    Write,
    Delete,
    Fetch,
    Pin,
    Submit,
    Approve,
    Reject,
    Cancel,
    Expose,
    Discover,
    Place,
    Flow,
    Run,
    ForwardPointer,
    ForwardKeys,
    Fullscreen,
    GrabPointer,
    GrabKeys,
    GrabPad,
    Haptics,
    Admit,
    Reduced,
    Issue,
    Revoke,
}

impl Op {
    /// Every operation, in declaration order.
    pub const ALL: [Op; 38] = [
        Op::Fix,
        Op::Call,
        Op::Get,
        Op::Set,
        Op::Shutdown,
        Op::View,
        Op::Interact,
        Op::Install,
        Op::Remove,
        Op::Join,
        Op::Host,
        Op::Present,
        Op::Read,
        Op::List,
        Op::Write,
        Op::Delete,
        Op::Fetch,
        Op::Pin,
        Op::Submit,
        Op::Approve,
        Op::Reject,
        Op::Cancel,
        Op::Expose,
        Op::Discover,
        Op::Place,
        Op::Flow,
        Op::Run,
        Op::ForwardPointer,
        Op::ForwardKeys,
        Op::Fullscreen,
        Op::GrabPointer,
        Op::GrabKeys,
        Op::GrabPad,
        Op::Haptics,
        Op::Admit,
        Op::Reduced,
        Op::Issue,
        Op::Revoke,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Op::Fix => "fix",
            Op::Call => "call",
            Op::Get => "get",
            Op::Set => "set",
            Op::Shutdown => "shutdown",
            Op::View => "view",
            Op::Interact => "interact",
            Op::Install => "install",
            Op::Remove => "remove",
            Op::Join => "join",
            Op::Host => "host",
            Op::Present => "present",
            Op::Read => "read",
            Op::List => "list",
            Op::Write => "write",
            Op::Delete => "delete",
            Op::Fetch => "fetch",
            Op::Pin => "pin",
            Op::Submit => "submit",
            Op::Approve => "approve",
            Op::Reject => "reject",
            Op::Cancel => "cancel",
            Op::Expose => "expose",
            Op::Discover => "discover",
            Op::Place => "place",
            Op::Flow => "flow",
            Op::Run => "run",
            Op::ForwardPointer => "forward.pointer",
            Op::ForwardKeys => "forward.keys",
            Op::Fullscreen => "fullscreen",
            Op::GrabPointer => "grab.pointer",
            Op::GrabKeys => "grab.keys",
            Op::GrabPad => "grab.pad",
            Op::Haptics => "haptics",
            Op::Admit => "admit",
            Op::Reduced => "reduced",
            Op::Issue => "issue",
            Op::Revoke => "revoke",
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An operation name that is not in the vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("unknown operation")]
#[non_exhaustive]
pub struct UnknownOp;

impl FromStr for Op {
    type Err = UnknownOp;
    fn from_str(s: &str) -> Result<Self, UnknownOp> {
        Op::ALL
            .into_iter()
            .find(|o| o.as_str() == s)
            .ok_or(UnknownOp)
    }
}

impl Namespace {
    /// The namespace's first path segment (for [`Namespace::Fork`], the prefix `fork`).
    pub fn name(self) -> &'static str {
        match self {
            Namespace::Kit => "kit",
            Namespace::App => "app",
            Namespace::Store => "store",
            Namespace::Cas => "cas",
            Namespace::Aios => "aios",
            Namespace::Venue => "venue",
            Namespace::Egress => "egress",
            Namespace::Infer => "infer",
            Namespace::Host => "host",
            Namespace::Input => "input",
            Namespace::Seat => "seat",
            Namespace::Grant => "grant",
            Namespace::Realm => "realm",
            Namespace::Admin => "admin",
            Namespace::Local => "local",
            Namespace::Dev => "dev",
            Namespace::Fork => "fork",
        }
    }

    fn from_name(s: &str) -> Option<Self> {
        [
            Namespace::Kit,
            Namespace::App,
            Namespace::Store,
            Namespace::Cas,
            Namespace::Aios,
            Namespace::Venue,
            Namespace::Egress,
            Namespace::Infer,
            Namespace::Host,
            Namespace::Input,
            Namespace::Seat,
            Namespace::Grant,
            Namespace::Realm,
            Namespace::Admin,
            Namespace::Local,
            Namespace::Dev,
        ]
        .into_iter()
        .find(|n| n.name() == s)
    }

    /// Every operation that may be granted in this namespace.
    fn ops(self) -> &'static [Op] {
        use Op::*;
        match self {
            Namespace::Kit => &[Fix, Call, Get, Set, Shutdown],
            Namespace::App => &[View, Interact, Install, Remove, Join, Host, Present],
            Namespace::Store => &[Read, List, Write, Delete],
            Namespace::Cas => &[Fetch, Pin],
            Namespace::Grant => &[Issue, Revoke],
            Namespace::Aios => &[Submit, Read, Approve, Reject, Cancel],
            Namespace::Venue => &[Expose, Discover, Call, Place],
            Namespace::Egress => &[Flow],
            Namespace::Infer => &[Run],
            Namespace::Host => &[Read, Write, Run],
            Namespace::Input => &[ForwardPointer, ForwardKeys],
            Namespace::Seat => &[
                Present,
                Fullscreen,
                GrabPointer,
                GrabKeys,
                GrabPad,
                Haptics,
                Admit,
                Reduced,
            ],
            Namespace::Realm
            | Namespace::Admin
            | Namespace::Local
            | Namespace::Dev
            | Namespace::Fork => &[],
        }
    }

    /// Operations in this namespace that a plain grant cannot authorize: they need a consent receipt.
    fn consent_ops(self) -> &'static [Op] {
        use Op::*;
        match self {
            Namespace::Kit => &[Fix, Set, Shutdown],
            Namespace::Grant => &[Issue, Revoke],
            Namespace::Aios => &[Approve],
            Namespace::Input => &[ForwardPointer, ForwardKeys],
            Namespace::Seat => &[GrabPointer, GrabKeys, GrabPad, Haptics, Admit],
            _ => &[],
        }
    }

    /// May `op` be granted on a resource in this namespace?
    pub fn allows(self, op: Op) -> bool {
        self.ops().contains(&op)
    }

    /// Does `op` on this namespace need a consent receipt rather than a plain grant?
    pub fn consent_required(self, op: Op) -> bool {
        self.consent_ops().contains(&op)
    }
}

/// Whose data a `/store` or `/cas` resource lives in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ScopeId {
    Person(String),
    Household(String),
    Host(String),
}

impl ScopeId {
    pub fn parse(s: &str) -> Result<Self, ResourceError> {
        let (kind, id) = s.split_once(':').ok_or(ResourceError::Malformed)?;
        if !valid_identifier(id) {
            return Err(ResourceError::Malformed);
        }
        match kind {
            "person" => Ok(ScopeId::Person(id.to_owned())),
            "household" => Ok(ScopeId::Household(id.to_owned())),
            "host" => Ok(ScopeId::Host(id.to_owned())),
            _ => Err(ResourceError::Malformed),
        }
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeId::Person(i) => write!(f, "person:{i}"),
            ScopeId::Household(i) => write!(f, "household:{i}"),
            ScopeId::Host(i) => write!(f, "host:{i}"),
        }
    }
}

/// Where a Kit comes from, as in `/kit/<origin>/<kit>/...`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Origin {
    Benixos,
    Fork(String),
    Local,
    Dev,
}

impl Origin {
    pub fn parse(s: &str) -> Result<Self, ResourceError> {
        match s {
            "benixos" => Ok(Origin::Benixos),
            "local" => Ok(Origin::Local),
            "dev" => Ok(Origin::Dev),
            _ => match s.strip_prefix("fork:") {
                Some(id) if valid_identifier(id) => Ok(Origin::Fork(id.to_owned())),
                _ => Err(ResourceError::Malformed),
            },
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Benixos => f.write_str("benixos"),
            Origin::Fork(i) => write!(f, "fork:{i}"),
            Origin::Local => f.write_str("local"),
            Origin::Dev => f.write_str("dev"),
        }
    }
}

/// A parsed resource. Equality, ordering and hashing are those of the canonical text.
#[derive(Debug, Clone)]
pub struct Resource {
    ns: Namespace,
    /// Segments after the namespace (for `Fork`, the fork identifier is `fork`).
    segs: Vec<String>,
    fork: Option<String>,
    text: String,
    min_depth: usize,
}

fn seg(s: &str) -> bool {
    valid_identifier(s)
}

/// `<name>:<major>`: a Hearth service name and its decimal major version.
fn service_seg(s: &str) -> bool {
    match s.split_once(':') {
        Some((name, major)) => {
            valid_identifier(name)
                && (1..=9).contains(&major.len())
                && major.bytes().all(|c| c.is_ascii_digit())
                && (major == "0" || !major.starts_with('0'))
        }
        None => false,
    }
}

/// `b3-<64 lowercase hex>`.
fn b3_seg(s: &str) -> bool {
    s.strip_prefix("b3-")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// What a namespace's grammar makes of the segments after the namespace.
struct Checked {
    /// Every segment that is present is of the right kind for its position.
    present_ok: bool,
    /// Fewest segments any resource of this namespace may have, given what is present.
    ns_min: usize,
    /// The minimum depth of the form these segments make up, or `None` if they are not a complete form.
    form_min: Option<usize>,
}

fn check(ns: Namespace, s: &[&str]) -> Checked {
    let n = s.len();
    let all = |f: &dyn Fn(usize, &str) -> bool| s.iter().enumerate().all(|(i, x)| f(i, x));
    match ns {
        Namespace::Kit => Checked {
            present_ok: all(&|i, x| match i {
                0 => Origin::parse(x).is_ok(),
                2 => matches!(x, "doctor" | "op" | "config" | "life"),
                _ => seg(x),
            }),
            ns_min: 2,
            form_min: match n {
                2 => Some(2),
                3 if s[2] == "life" => Some(3),
                4 if matches!(s[2], "doctor" | "op" | "config") => Some(4),
                _ => None,
            },
        },
        Namespace::App => Checked {
            present_ok: all(&|_, x| seg(x)),
            ns_min: 1,
            form_min: match n {
                1 => Some(1),
                3 if s[1] == "session" => Some(3),
                _ => None,
            },
        },
        Namespace::Store => Checked {
            present_ok: all(&|i, x| match i {
                0 => ScopeId::parse(x).is_ok(),
                1 => matches!(x, "apps" | "kits" | "sys"),
                _ => seg(x),
            }),
            ns_min: if n >= 2 && s[1] != "sys" { 4 } else { 3 },
            form_min: match (n, s.get(1)) {
                (3.., Some(&"sys")) => Some(3),
                (4.., Some(&("apps" | "kits"))) => Some(4),
                _ => None,
            },
        },
        Namespace::Cas => Checked {
            present_ok: all(&|i, x| match i {
                0 => ScopeId::parse(x).is_ok(),
                1 => b3_seg(x),
                _ => false,
            }),
            ns_min: 2,
            form_min: (n == 2).then_some(2),
        },
        Namespace::Grant | Namespace::Infer | Namespace::Input => Checked {
            present_ok: all(&|i, x| i == 0 && seg(x)),
            ns_min: 1,
            form_min: (n == 1).then_some(1),
        },
        Namespace::Aios => Checked {
            present_ok: all(&|i, x| match i {
                0 => matches!(x, "jobs" | "job"),
                1 => s[0] == "job" && seg(x),
                _ => false,
            }),
            ns_min: 1,
            form_min: match (n, s.first()) {
                (1, Some(&"jobs")) => Some(1),
                (2, Some(&"job")) => Some(2),
                _ => None,
            },
        },
        Namespace::Venue => Checked {
            present_ok: all(&|i, x| match i {
                0 => x == "node",
                1 => seg(x),
                2 => x == "svc",
                3 => service_seg(x),
                _ => false,
            }),
            ns_min: 4,
            form_min: (n == 4).then_some(4),
        },
        Namespace::Egress => Checked {
            present_ok: all(&|i, x| match i {
                0 | 2 => seg(x),
                1 => x == "node",
                _ => false,
            }),
            ns_min: 3,
            form_min: (n == 3).then_some(3),
        },
        Namespace::Host => Checked {
            present_ok: all(&|i, x| match i {
                1 => matches!(x, "fs" | "git" | "exec"),
                _ => seg(x),
            }),
            ns_min: 3,
            form_min: (n >= 3 && (s[1] == "fs" || n == 3)).then_some(3),
        },
        Namespace::Seat => Checked {
            present_ok: all(&|i, x| match i {
                0 => seg(x),
                1 => matches!(x, "surface" | "input" | "shell" | "overlay"),
                _ => false,
            }),
            ns_min: 2,
            form_min: (n == 2).then_some(2),
        },
        Namespace::Realm
        | Namespace::Admin
        | Namespace::Local
        | Namespace::Dev
        | Namespace::Fork => Checked {
            present_ok: all(&|_, x| seg(x)),
            ns_min: 1,
            form_min: (n >= 1).then_some(1),
        },
    }
}

impl Resource {
    /// The only constructor. Accepts the canonical lowercase spelling and nothing else.
    pub fn parse(s: &str) -> Result<Self, ResourceError> {
        if s == "/" {
            return Err(ResourceError::UnknownNamespace);
        }
        if !s.starts_with('/') || s.len() > MAX_RESOURCE_LEN {
            return Err(ResourceError::Malformed);
        }
        let parts: Vec<&str> = s[1..].split('/').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err(ResourceError::Malformed);
        }
        let (ns, fork) = match parts[0].strip_prefix("fork:") {
            Some(id) if seg(id) => (Namespace::Fork, Some(id.to_owned())),
            Some(_) => return Err(ResourceError::Malformed),
            None if seg(parts[0]) => match Namespace::from_name(parts[0]) {
                Some(ns) => (ns, None),
                None => return Err(ResourceError::UnknownNamespace),
            },
            None => return Err(ResourceError::Malformed),
        };
        let rest = &parts[1..];
        let c = check(ns, rest);
        if !c.present_ok {
            return Err(ResourceError::Malformed);
        }
        if rest.len() < c.ns_min {
            return Err(ResourceError::BelowMinDepth);
        }
        let min_depth = c.form_min.ok_or(ResourceError::Malformed)?;
        Ok(Self {
            ns,
            segs: rest.iter().map(|x| (*x).to_owned()).collect(),
            fork,
            text: s.to_owned(),
            min_depth,
        })
    }

    pub fn namespace(&self) -> Namespace {
        self.ns
    }

    /// Number of segments after the namespace.
    pub fn depth(&self) -> usize {
        self.segs.len()
    }

    /// Fewest segments a resource of this form needs (for `/store`, 4 under `apps` and `kits`, 3 under `sys`). This is
    /// what [`Resource::parse`] accepts at all; a token kind may need more, see [`Resource::min_depth_for`].
    pub fn min_depth(&self) -> usize {
        self.min_depth
    }

    /// Fewest segments a token element of `kind` may name this resource with. The bare Kit prefix
    /// `/kit/<origin>/<kit>` (depth 2, the whole Kit) is for consent issuers: a plain `grant` has to name `life`
    /// (depth 3) or a `doctor`, `op` or `config` entry (depth 4), so a machine grant never covers a whole Kit by
    /// accident. Every other form needs the same depth whatever the kind.
    pub fn min_depth_for(&self, kind: TokenKind) -> usize {
        if self.ns == Namespace::Kit && self.segs.len() == 2 && kind == TokenKind::Grant {
            3
        } else {
            self.min_depth
        }
    }

    /// The canonical text. Parsing it gives this resource back.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The `/store` or `/cas` scope this resource lives in.
    pub fn scope(&self) -> Option<ScopeId> {
        match self.ns {
            Namespace::Store | Namespace::Cas => ScopeId::parse(&self.segs[0]).ok(),
            _ => None,
        }
    }

    /// The origin of a `/kit` resource.
    pub fn origin(&self) -> Option<Origin> {
        match self.ns {
            Namespace::Kit => Origin::parse(&self.segs[0]).ok(),
            _ => None,
        }
    }

    /// The fork identifier of a `/fork:<ns>` resource.
    pub fn fork(&self) -> Option<&str> {
        self.fork.as_deref()
    }

    /// Does a grant on `self` cover `other`? Same namespace, and `self`'s segments are a prefix of `other`'s,
    /// segment by segment (never by characters). `/aios/jobs`, the collection, also covers every `/aios/job/<id>`.
    pub fn covers(&self, other: &Resource) -> bool {
        if self.ns != other.ns || self.fork != other.fork {
            return false;
        }
        if self.ns == Namespace::Aios && self.segs[0] == "jobs" && other.segs[0] == "job" {
            return true;
        }
        other.segs.len() >= self.segs.len() && other.segs[..self.segs.len()] == self.segs[..]
    }

    /// The widest locality a grant on this resource may carry: a `/store/host:...` replica is local to its node.
    pub fn locality_ceiling(&self) -> Locality {
        if self.ns == Namespace::Store && matches!(self.scope(), Some(ScopeId::Host(_))) {
            Locality::Device
        } else {
            Locality::Peer
        }
    }
}

impl PartialEq for Resource {
    fn eq(&self, o: &Self) -> bool {
        self.text == o.text
    }
}
impl Eq for Resource {}
impl std::hash::Hash for Resource {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.text.hash(h)
    }
}
impl PartialOrd for Resource {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Resource {
    fn cmp(&self, o: &Self) -> Ordering {
        self.text.cmp(&o.text)
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for Resource {
    type Err = ResourceError;
    fn from_str(s: &str) -> Result<Self, ResourceError> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn names_display_order_and_hash_follow_the_canonical_text() {
        use std::hash::{Hash, Hasher};
        let r = |s: &str| Resource::parse(s).unwrap();
        let hash = |x: &Resource| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            x.hash(&mut h);
            h.finish()
        };
        for s in [
            "/kit/fork:acme/tool/doctor/gpu",
            "/store/person:dj/apps/a/b",
            "/aios/jobs",
        ] {
            assert_eq!(r(s).to_string(), s);
        }
        assert_eq!(Op::ForwardKeys.to_string(), "forward.keys");
        assert_eq!(ScopeId::Person("dj".into()).to_string(), "person:dj");
        assert_eq!(ScopeId::Household("h".into()).to_string(), "household:h");
        assert_eq!(ScopeId::Host("n1".into()).to_string(), "host:n1");
        assert_eq!(Origin::Benixos.to_string(), "benixos");
        assert_eq!(Origin::Fork("acme".into()).to_string(), "fork:acme");
        assert_eq!(Origin::Local.to_string(), "local");
        assert_eq!(Origin::Dev.to_string(), "dev");
        let (a, a2, b) = (r("/app/a"), r("/app/a"), r("/app/b"));
        assert_eq!(hash(&a), hash(&a2));
        assert_ne!(hash(&a), hash(&b));
        assert_eq!(a.partial_cmp(&b), Some(Ordering::Less));
        assert_eq!(b.partial_cmp(&a), Some(Ordering::Greater));
        assert_eq!(a.partial_cmp(&a2), Some(Ordering::Equal));
    }

    #[test]
    fn origin_fork_and_scope_are_reported_only_where_they_exist() {
        let r = |s: &str| Resource::parse(s).unwrap();
        assert_eq!(r("/kit/benixos/k/life").origin(), Some(Origin::Benixos));
        assert_eq!(
            r("/kit/fork:acme/k/life").origin(),
            Some(Origin::Fork("acme".into()))
        );
        assert_eq!(r("/kit/local/k/life").origin(), Some(Origin::Local));
        assert_eq!(r("/kit/dev/k/life").origin(), Some(Origin::Dev));
        assert_eq!(r("/app/a").origin(), None);
        assert_eq!(r("/fork:acme/x").fork(), Some("acme"));
        assert_eq!(r("/fork:other/x").fork(), Some("other"));
        assert_eq!(r("/app/a").fork(), None);
        assert_eq!(
            r("/store/person:dj/sys/a").scope(),
            Some(ScopeId::Person("dj".into()))
        );
        assert_eq!(
            Resource::parse(&format!("/cas/household:h/b3-{}", b3()))
                .unwrap()
                .scope(),
            Some(ScopeId::Household("h".into()))
        );
        assert_eq!(r("/app/a").scope(), None);
    }

    #[test]
    fn one_job_does_not_cover_another_and_the_collection_rule_stays_in_aios() {
        let r = |s: &str| Resource::parse(s).unwrap();
        // Sibling ids of one collection never cover each other, in either direction.
        assert!(!r("/aios/job/a").covers(&r("/aios/job/b")));
        assert!(!r("/aios/job/b").covers(&r("/aios/job/a")));
        assert!(r("/aios/job/a").covers(&r("/aios/job/a")));
        // The collection `/aios/jobs` covers every job, and a job does not cover the collection.
        assert!(r("/aios/jobs").covers(&r("/aios/job/a")));
        assert!(!r("/aios/job/a").covers(&r("/aios/jobs")));
        // The special case is for `/aios` alone: a segment that merely says `job` elsewhere is an ordinary id.
        assert!(!r("/app/x").covers(&r("/app/job")));
        assert!(!r("/app/job").covers(&r("/app/x")));
        assert!(!r("/aios/jobs").covers(&r("/app/job")));
        assert!(!r("/aios/jobs").covers(&r("/kit/benixos/job")));
        assert!(!r("/infer/x").covers(&r("/infer/job")));
    }

    #[test]
    fn a_store_resource_with_an_unknown_owner_kind_is_malformed_not_short() {
        // The second segment of a `/store` resource is one of `apps`, `kits`, `sys`; anything else is a malformed
        // resource at any depth, and says so (it is not reported as "below the minimum depth").
        for s in [
            "/store/person:dj/bogus",
            "/store/person:dj/bogus/a",
            "/store/person:dj/bogus/a/b",
            "/store/household:h/other",
            "/store/host:n1/x",
        ] {
            assert_eq!(Resource::parse(s), Err(ResourceError::Malformed), "{s}");
        }
        // A real owner kind that is merely too short is the other error.
        for s in [
            "/store/person:dj/apps",
            "/store/person:dj/apps/a",
            "/store/person:dj/sys",
        ] {
            assert_eq!(Resource::parse(s), Err(ResourceError::BelowMinDepth), "{s}");
        }
    }

    const B3: &str = "ab";
    fn b3() -> String {
        B3.repeat(32)
    }

    fn seeds() -> Vec<String> {
        vec![
            "/kit/benixos/inference".into(),
            "/kit/fork:acme/tool/doctor/gpu".into(),
            "/kit/local/k/op/ping".into(),
            "/kit/dev/k/config/a.b".into(),
            "/kit/benixos/k/life".into(),
            "/app/org.example.notes".into(),
            "/app/org.example.notes/session/s1".into(),
            "/store/person:dj/apps/org.example.notes/docs/inbox/today".into(),
            "/store/household:h/kits/inference/models/a".into(),
            "/store/host:n1/sys/log/a".into(),
            format!("/cas/person:dj/b3-{}", b3()),
            "/grant/store".into(),
            "/aios/jobs".into(),
            "/aios/job/j1".into(),
            "/venue/node/n1/svc/benixos.notes:1".into(),
            "/egress/lan/node/n1".into(),
            "/infer/llama-3".into(),
            "/host/node-a/fs/home/a/b/c".into(),
            "/host/node-a/git/repo".into(),
            "/input/6f1c0a52-aaaa-4bbb-8ccc-0123456789ab".into(),
            "/seat/seat0/surface".into(),
            "/realm/ab/x/y".into(),
            "/admin/n1/x".into(),
            "/local/a/b/c".into(),
            "/dev/a/b".into(),
            "/fork:acme/a/b/c".into(),
            "/fork:other/a/b/c".into(),
        ]
    }

    /// Every seed and every prefix of every seed that is itself a resource.
    fn universe() -> Vec<Resource> {
        let mut set = BTreeSet::new();
        for s in seeds() {
            let parts: Vec<&str> = s[1..].split('/').collect();
            for n in 1..=parts.len() {
                let p = format!("/{}", parts[..n].join("/"));
                if let Ok(r) = Resource::parse(&p) {
                    set.insert(r);
                }
            }
        }
        set.into_iter().collect()
    }

    #[test]
    fn covers_is_reflexive_transitive_antisymmetric_and_never_crosses_a_namespace() {
        let u = universe();
        assert!(u.len() > 40, "{}", u.len());
        for a in &u {
            assert!(a.covers(a), "reflexive {a}");
            for b in &u {
                if a.covers(b) {
                    assert_eq!(a.namespace(), b.namespace(), "{a} covers {b}");
                    assert!(a.depth() <= b.depth() || a.namespace() == Namespace::Aios);
                    if b.covers(a) {
                        assert_eq!(a, b, "antisymmetric");
                    }
                    for c in &u {
                        if b.covers(c) {
                            assert!(a.covers(c), "transitive {a} {b} {c}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn covers_is_by_segment_not_by_character() {
        let p = |s: &str| Resource::parse(s).unwrap();
        assert!(p("/app/a").covers(&p("/app/a/session/s")));
        assert!(!p("/app/a").covers(&p("/app/ab")));
        assert!(!p("/fork:a/x").covers(&p("/fork:ab/x")));
        assert!(!p("/fork:a/x").covers(&p("/fork:b/x")));
        assert!(p("/aios/jobs").covers(&p("/aios/job/j")));
        assert!(!p("/aios/job/j").covers(&p("/aios/jobs")));
    }

    /// A tiny deterministic generator (xorshift64*), so the property runs are reproducible.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
            xs[(self.next() % xs.len() as u64) as usize]
        }
    }

    #[test]
    fn parse_then_as_str_round_trips_and_nothing_panics() {
        let pieces = [
            "/",
            "/",
            "/",
            "store",
            "kit",
            "app",
            "cas",
            "aios",
            "job",
            "jobs",
            "venue",
            "node",
            "svc",
            "seat",
            "host",
            "fs",
            "git",
            "sys",
            "apps",
            "kits",
            "person:dj",
            "household:h",
            "host:n",
            "fork:a",
            "benixos",
            "local",
            "dev",
            "a",
            "b",
            "x1",
            "doctor",
            "op",
            "config",
            "life",
            "session",
            "surface",
            "input",
            "n:1",
            "b3-",
            "..",
            ".",
            "A",
            "",
            "%41",
            ":",
            "-",
            "_",
            "\u{ff41}",
            "é",
        ];
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let seeds = seeds();
        let mut accepted = 0;
        for i in 0..200_000 {
            // Half the runs are random concatenations; the other half edit a valid seed one step at a time.
            let mut s = String::new();
            if i % 2 == 0 {
                for _ in 0..1 + rng.next() % 8 {
                    s.push_str(rng.pick(&pieces));
                }
            } else {
                s = seeds[(rng.next() % seeds.len() as u64) as usize].clone();
                for _ in 0..1 + rng.next() % 3 {
                    let mut parts: Vec<String> = s.split('/').map(str::to_owned).collect();
                    let at = 1 + (rng.next() % (parts.len() as u64 - 1).max(1)) as usize;
                    let at = at.min(parts.len() - 1);
                    match rng.next() % 4 {
                        0 => parts[at] = rng.pick(&pieces).to_owned(),
                        1 => {
                            parts.remove(at);
                        }
                        2 => parts.insert(at, rng.pick(&pieces).to_owned()),
                        _ => parts[at].push_str(rng.pick(&pieces)),
                    }
                    s = parts.join("/");
                }
            }
            if let Ok(r) = Resource::parse(&s) {
                accepted += 1;
                assert_eq!(r.as_str(), s);
                assert_eq!(Resource::parse(r.as_str()).unwrap(), r);
                assert!(
                    r.depth() >= r.min_depth() || r.namespace() == Namespace::Kit,
                    "{s}"
                );
                assert!(s.is_ascii() && !s.contains("//") && !s.ends_with('/'));
            }
        }
        assert!(accepted > 5_000, "generator too weak: {accepted}");
    }

    #[test]
    fn length_limit_is_exact() {
        // "/local/" is 7 bytes; fill with two-byte segments ("a/") up to the limit.
        let at_limit = format!("/local/{}", "a/".repeat((MAX_RESOURCE_LEN - 7) / 2) + "a");
        assert_eq!(at_limit.len(), MAX_RESOURCE_LEN);
        assert!(Resource::parse(&at_limit).is_ok());
        let over = format!("{at_limit}a");
        assert_eq!(Resource::parse(&over), Err(ResourceError::Malformed));
    }

    #[test]
    fn op_names_round_trip_and_are_unique() {
        let names: BTreeSet<&str> = Op::ALL.iter().map(|o| o.as_str()).collect();
        assert_eq!(names.len(), Op::ALL.len());
        for o in Op::ALL {
            assert_eq!(o.as_str().parse::<Op>(), Ok(o));
        }
        assert_eq!("Read".parse::<Op>(), Err(UnknownOp));
        assert_eq!("".parse::<Op>(), Err(UnknownOp));
    }

    #[test]
    fn consent_ops_are_always_allowed_ops() {
        for ns in [
            Namespace::Kit,
            Namespace::App,
            Namespace::Store,
            Namespace::Cas,
            Namespace::Aios,
            Namespace::Venue,
            Namespace::Egress,
            Namespace::Infer,
            Namespace::Host,
            Namespace::Input,
            Namespace::Seat,
            Namespace::Grant,
            Namespace::Realm,
            Namespace::Admin,
            Namespace::Local,
            Namespace::Dev,
            Namespace::Fork,
        ] {
            for op in Op::ALL {
                if ns.consent_required(op) {
                    assert!(ns.allows(op), "{ns:?} {op}");
                }
            }
        }
    }

    #[test]
    fn host_scoped_store_has_a_device_ceiling() {
        let p = |s: &str| Resource::parse(s).unwrap();
        assert_eq!(
            p("/store/host:n1/sys/log").locality_ceiling(),
            Locality::Device
        );
        assert_eq!(
            p("/store/person:dj/sys/log").locality_ceiling(),
            Locality::Peer
        );
        assert_eq!(p("/host/node-a/git/r").locality_ceiling(), Locality::Peer);
    }
}
