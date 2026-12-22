//! Proof that the presenter holds the token's final key.
//!
//! A token is a bearer document until its holder proves possession of the key it names. The verifier never takes a
//! bare public key from its caller: it builds an [`AuthenticatedKey`] itself, from a signature made by the holder.
//!
//! * A [`PopProof`] binds one request: the holder signs the chain id, the enforcer (`aud`), the digest of the
//!   request, a nonce and a time, under its own signature domain. A used nonce is remembered, so a proof cannot be
//!   replayed.
//! * A [`ChannelBinding`] binds one transport channel: the holder signs the chain id, the enforcer (`aud`) and the
//!   channel's id once ([`ChannelProof`], under its own signature domain), and every request on that channel can
//!   then be presented with it. The channel id is a [`ChannelId`], a value the enforcer derives on its own end of
//!   the connection, different for every connection, so a proof for one channel is no use on another. A
//!   [`ChannelBinding`] pairs the holder's proof with the id the enforcer supplies, and the verifier accepts it only
//!   if the id inside the proof is that id. A [`ChannelId`] has no constructor from plain bytes: each constructor
//!   names the source its value must come from, so the requirement is visible where the id is made. That does not
//!   make a wrong id impossible for code that already holds a value it should not trust (the id in the proof, for
//!   one): where the id came from remains the enforcer's responsibility. There is no nonce: the enforcer owns replay
//!   protection within a channel. A request
//!   that reaches the enforcer through a hub or any other relay carries a [`PopProof`] instead (see
//!   [where a binding may be used](ChannelBinding#where-a-channel-binding-may-be-used)).
//!
//! An adapter that has itself authenticated the peer of a transport can hand the verifier the peer's key, but only
//! by enabling the non-default `trusted-transport` feature (see [`AuthenticatedKey`] and `Possession`). A consumer
//! that is not such an adapter should ban that feature in its `cargo-deny` configuration (see
//! [the feature](AuthenticatedKey#banning-the-feature)).

use ed25519_dalek::{Signer, SigningKey};
use thiserror::Error;

use super::cbor::{self, Value};
use super::domains::{CHANNEL_V2, POP_V2};
use super::principal::RealmPrincipal;
use super::token::{sig_ok, Pubkey, Sig};

/// A holder's signature over one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopProof {
    pub chain_id: [u8; 32],
    pub aud: RealmPrincipal,
    pub request_digest: [u8; 32],
    pub nonce: [u8; 16],
    pub ts: u64,
    pub sig: Sig,
}

impl PopProof {
    pub(crate) fn body_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("chain_id".into(), Value::Bytes(self.chain_id.to_vec())),
            ("aud".into(), Value::Text(self.aud.to_string())),
            (
                "request_digest".into(),
                Value::Bytes(self.request_digest.to_vec()),
            ),
            ("nonce".into(), Value::Bytes(self.nonce.to_vec())),
            ("ts".into(), Value::Uint(self.ts)),
        ]))
        .expect("a proof of possession is small")
    }

    /// Sign a proof with the token holder's key. `nonce` must be fresh for every proof; the crate has no random
    /// source, so the caller supplies it.
    pub fn sign(
        holder: &SigningKey,
        chain_id: [u8; 32],
        aud: RealmPrincipal,
        request_digest: [u8; 32],
        nonce: [u8; 16],
        ts: u64,
    ) -> Self {
        let mut p = Self {
            chain_id,
            aud,
            request_digest,
            nonce,
            ts,
            sig: [0; 64],
        };
        let mut msg = POP_V2.to_vec();
        msg.extend_from_slice(&p.body_bytes());
        p.sig = holder.sign(&msg).to_bytes();
        p
    }

    pub(crate) fn signed_by(&self, holder: &Pubkey) -> bool {
        sig_ok(holder, POP_V2, &self.body_bytes(), &self.sig)
    }
}

/// A holder's signature that binds one transport channel to one chain and one enforcer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelProof {
    pub chain_id: [u8; 32],
    pub aud: RealmPrincipal,
    /// The id of the channel the holder made this proof for.
    pub channel_id: [u8; 32],
    pub sig: Sig,
}

impl ChannelProof {
    pub(crate) fn body_bytes(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            ("v".into(), Value::Uint(2)),
            ("chain_id".into(), Value::Bytes(self.chain_id.to_vec())),
            ("aud".into(), Value::Text(self.aud.to_string())),
            ("channel_id".into(), Value::Bytes(self.channel_id.to_vec())),
        ]))
        .expect("a channel proof is small")
    }

    /// Sign a proof with the token holder's key, for the channel `channel_id` and the enforcer `aud`.
    pub fn sign(
        holder: &SigningKey,
        chain_id: [u8; 32],
        aud: RealmPrincipal,
        channel_id: [u8; 32],
    ) -> Self {
        let mut p = Self {
            chain_id,
            aud,
            channel_id,
            sig: [0; 64],
        };
        let mut msg = CHANNEL_V2.to_vec();
        msg.extend_from_slice(&p.body_bytes());
        p.sig = holder.sign(&msg).to_bytes();
        p
    }

    pub(crate) fn signed_by(&self, holder: &Pubkey) -> bool {
        sig_ok(holder, CHANNEL_V2, &self.body_bytes(), &self.sig)
    }
}

/// Why 32 bytes cannot be taken as a channel id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ChannelIdError {
    /// 32 zero bytes are what an unfilled buffer looks like, not the value of a connection.
    #[error("a channel id of 32 zero bytes is an unfilled buffer, not the value of a connection")]
    AllZero,
}

fn not_all_zero(b: [u8; 32]) -> Result<[u8; 32], ChannelIdError> {
    if b == [0; 32] {
        return Err(ChannelIdError::AllZero);
    }
    Ok(b)
}

/// 32 bytes the enforcer drew from its own CSPRNG for one local connection, and for no other.
///
/// The enforcer keeps them in that connection's state and sends them to the peer before it handles any request on the
/// connection; the holder signs a [`ChannelProof`] for them only after checking that the kernel reports the enforcer's
/// user as the peer of the connection they arrived on. Never a counter, a time, a process id or anything the peer
/// sent: a predictable value can be signed for before the connection exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalOffer([u8; 32]);

impl LocalOffer {
    /// `random` is 32 bytes from the operating system's CSPRNG, drawn when the connection was accepted.
    pub fn from_csprng(random: [u8; 32]) -> Result<Self, ChannelIdError> {
        not_all_zero(random).map(Self)
    }
}

/// The output of the TLS 1.3 exporter (RFC 8446, section 7.5) of the caller's own session: label
/// `EXPERIMENTAL-benixos.cap.v2.channel`, a zero-length context, 32 bytes.
///
/// **TLS 1.3 only.** On TLS 1.2 there is no channel id: the request carries a [`PopProof`]. Never take it from the
/// early exporter, and never accept a channel-bound request in 0-RTT data. It is computed after the handshake has
/// completed, on the enforcer's own end of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tls13Exporter([u8; 32]);

impl Tls13Exporter {
    /// `output` is what the caller's TLS library returned for that label and context on its own session.
    pub fn from_session(output: [u8; 32]) -> Result<Self, ChannelIdError> {
        not_all_zero(output).map(Self)
    }
}

/// The final handshake hash `h` (32 bytes, SHA-256) of a Noise handshake run with the prologue `benixos.link.v1\0`,
/// in a pattern that authenticates both sides (`XX` or `IK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoiseHandshakeHash([u8; 32]);

impl NoiseHandshakeHash {
    /// `hash` is the handshake hash of the caller's own completed handshake.
    pub fn from_handshake(hash: [u8; 32]) -> Result<Self, ChannelIdError> {
        not_all_zero(hash).map(Self)
    }
}

/// The id of one transport channel, as the enforcer sees it on its own end.
///
/// There is no constructor that takes plain bytes: each one takes a value that names where it came from.
///
/// * [`ChannelId::from_local_offer`]: the 32 random bytes the enforcer minted for one local connection;
/// * [`ChannelId::from_tls13_exporter`]: the exporter output of an in-process TLS 1.3 session;
/// * [`ChannelId::from_noise_handshake_hash`]: the final hash of a Noise handshake;
/// * with the non-default `trusted-transport` feature only, a raw constructor for an adapter that derives the value
///   itself.
///
/// A [`ChannelProof`] carries its own channel id as plain bytes: that is the presenter's statement, and no constructor
/// takes it.
///
/// ```
/// use identity_kit::cap::{ChannelId, Tls13Exporter};
/// // The output of the TLS 1.3 exporter of this enforcer's own session.
/// let id = ChannelId::from_tls13_exporter(Tls13Exporter::from_session([7; 32]).unwrap());
/// assert_eq!(id.as_bytes(), &[7; 32]);
/// ```
///
/// A bare 32-byte array is not a channel id:
///
/// ```compile_fail,E0308
/// use identity_kit::cap::{ChannelBinding, ChannelProof, RealmPrincipal, PrincipalKind};
/// # let holder = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
/// # let aud = RealmPrincipal::new([8; 32], PrincipalKind::Service, "enforcer").unwrap();
/// # let proof = ChannelProof::sign(&holder, [1; 32], aud, [2; 32]);
/// let _ = ChannelBinding::new(proof, [2u8; 32]);
/// ```
///
/// ```compile_fail,E0423
/// use identity_kit::cap::ChannelId;
/// let _ = ChannelId([0u8; 32]);
/// ```
///
/// ```compile_fail,E0277
/// use identity_kit::cap::ChannelId;
/// let _: ChannelId = [0u8; 32].into();
/// ```
///
/// ```compile_fail,E0599
/// use identity_kit::cap::ChannelId;
/// let _ = ChannelId::from_bytes([0u8; 32]);
/// ```
#[cfg_attr(
    not(feature = "trusted-transport"),
    doc = "
The raw constructor exists only with the non-default `trusted-transport` feature:

```compile_fail,E0599
use identity_kit::cap::ChannelId;
let _ = ChannelId::from_adapter([1u8; 32]);
```
"
)]
#[cfg_attr(
    feature = "trusted-transport",
    doc = "
With the `trusted-transport` feature an adapter that derives a channel id itself (and only such an adapter) can build
one from bytes. The verifier cannot check where they came from: **the feature moves that whole requirement into the
adapter.**

```
use identity_kit::cap::ChannelId;
let id = ChannelId::from_adapter([1u8; 32]);
assert_eq!(id.as_bytes(), &[1u8; 32]);
```
"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelId([u8; 32]);

impl ChannelId {
    /// The id of a local connection: the 32 random bytes the enforcer minted for it.
    pub fn from_local_offer(offer: LocalOffer) -> Self {
        Self(offer.0)
    }

    /// The id of an in-process TLS 1.3 connection: its exporter output.
    pub fn from_tls13_exporter(exporter: Tls13Exporter) -> Self {
        Self(exporter.0)
    }

    /// The id of a Noise link: the final handshake hash.
    pub fn from_noise_handshake_hash(hash: NoiseHandshakeHash) -> Self {
        Self(hash.0)
    }

    /// An id an adapter derived itself. Only with the `trusted-transport` feature.
    #[cfg(feature = "trusted-transport")]
    pub fn from_adapter(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes, for the holder: the enforcer on a local bus sends them to the peer first.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A holder's [`ChannelProof`] together with the id of the channel the enforcer received the request on.
///
/// The verifier accepts it only if the proof names this token's chain, this enforcer and **this** channel, and was
/// signed by the token's final holder. There is no constructor that takes a bare key: a binding is a signature, not a
/// claim.
///
/// # Where a channel binding may be used
///
/// A binding works only when the holder and the enforcer are the two ends of one channel.
///
/// * **Allowed:** the enforcer's local bus (`AF_UNIX`), with a [`LocalOffer`]; and an in-process TLS 1.3 link whose
///   session the enforcer holds itself, with a [`Tls13Exporter`] (or a Noise link, with a [`NoiseHandshakeHash`]).
/// * **Forbidden:** any request that arrives through a hub or any other relay. A relay that terminates the connection
///   has a channel of its own, which the enforcer cannot see, so there is no channel to bind. Those requests carry a
///   [`PopProof`] per request. The same goes for loopback HTTP between a gateway and a glue, a link terminated by a
///   sidecar, and TLS 1.2.
///
/// # The channel id
///
/// The verifier compares the id in the proof with the [`ChannelId`] the enforcer supplies; it cannot check where the
/// enforcer got that value, so the requirement is the enforcer's:
///
/// * The channel id **must come from the connection the request arrived on**, on the enforcer's own end, so that
///   the two halves of a relayed connection never share one and neither the peer nor a relay can choose or predict
///   it. [`ChannelId`] has a constructor for each source that qualifies and none that takes plain bytes; that makes the
///   source visible at the call, and does not check it.
/// * On a TLS 1.3 link it is the exporter output with the label `EXPERIMENTAL-benixos.cap.v2.channel`, a zero-length
///   context and a length of 32, taken after the handshake has completed. **TLS 1.3 only, never 0-RTT data and never
///   the early exporter.** A resumed connection has an id of its own.
/// * On a Noise link it is the final handshake hash, with the prologue `benixos.link.v1\0`.
/// * On the local bus it is 32 bytes from the enforcer's CSPRNG, drawn per connection, held in that connection's
///   state and sent to the peer first. The holder signs only an id it received on a connection whose kernel-reported
///   peer is the enforcer's user.
/// * Hold the binding in the state of the connection, never per request stream, and drop it with the connection.
/// * It must **never be chosen by a peer**: a connection counter, an id the client sends, or any value a presenter
///   can pick is not enough, and neither is the id in the proof (a proof compared with itself proves nothing about
///   the connection).
///
/// ```
/// use identity_kit::cap::{ChannelBinding, ChannelId, ChannelProof, RealmPrincipal, PrincipalKind, Tls13Exporter};
/// # let holder = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
/// # let aud = RealmPrincipal::new([8; 32], PrincipalKind::Service, "enforcer").unwrap();
/// # let proof = ChannelProof::sign(&holder, [1; 32], aud, [2; 32]);
/// // The id comes from this enforcer's own end of the connection, not from the proof.
/// let exporter_output: [u8; 32] = [2; 32]; // stands for the TLS 1.3 exporter output of this connection
/// let id = ChannelId::from_tls13_exporter(Tls13Exporter::from_session(exporter_output).unwrap());
/// let binding = ChannelBinding::new(proof.clone(), id);
/// assert_eq!(binding.channel_id(), &id);
/// assert_eq!(binding.proof(), &proof);
/// ```
///
/// ```compile_fail,E0599
/// use identity_kit::cap::ChannelBinding;
/// let _ = ChannelBinding::transport_authenticated([0u8; 32], [0u8; 32]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelBinding {
    proof: ChannelProof,
    channel_id: ChannelId,
}

impl ChannelBinding {
    /// `channel_id` is the id of the channel this request arrived on, made by the enforcer from that connection (see
    /// the type's documentation); never taken from the proof or from the peer.
    pub fn new(proof: ChannelProof, channel_id: ChannelId) -> Self {
        Self { proof, channel_id }
    }

    pub fn proof(&self) -> &ChannelProof {
        &self.proof
    }

    /// The channel the request arrived on.
    pub fn channel_id(&self) -> &ChannelId {
        &self.channel_id
    }

    pub(crate) fn holds(&self, holder: &Pubkey, chain_id: &[u8; 32], aud: &RealmPrincipal) -> bool {
        self.proof.chain_id == *chain_id
            && self.proof.aud == *aud
            && self.proof.channel_id == *self.channel_id.as_bytes()
            && self.proof.signed_by(holder)
    }
}

/// How the presenter proves it holds the token's final key.
#[cfg_attr(
    not(feature = "trusted-transport"),
    doc = "
`Possession::TrustedTransport` exists only with the non-default `trusted-transport` feature:

```compile_fail,E0599
use identity_kit::cap::{AuthenticatedKey, Possession};
fn f(k: &AuthenticatedKey) -> Possession<'_> {
    Possession::TrustedTransport(k)
}
```
"
)]
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Possession<'a> {
    Pop(&'a PopProof),
    Channel(&'a ChannelBinding),
    /// A key the caller's transport authenticated. Only with the `trusted-transport` feature.
    #[cfg(feature = "trusted-transport")]
    TrustedTransport(&'a AuthenticatedKey),
}

/// A public key the verifier has authenticated. A successful verification produces one; there is no public
/// constructor in a default build.
///
/// # Banning the feature
///
/// `trusted-transport` is for an adapter that has authenticated the peer of a transport itself. Cargo features are
/// unified across a build: when any crate in an enforcer's dependency graph enables it, the constructor is available
/// to every crate in that build. A consumer that is not such an adapter should ban the feature, so that a build
/// that enables it fails. With `cargo-deny`:
///
/// ```toml
/// [[bans.features]]
/// crate = "slashbuilder-identity-kit"
/// deny = ["trusted-transport"]
/// ```
///
/// ```compile_fail,E0423
/// use identity_kit::cap::AuthenticatedKey;
/// let _ = AuthenticatedKey([0u8; 32]);
/// ```
#[cfg_attr(
    not(feature = "trusted-transport"),
    doc = "
```compile_fail,E0599
use identity_kit::cap::AuthenticatedKey;
let _ = AuthenticatedKey::from_authenticated_transport([0u8; 32]);
```
"
)]
#[cfg_attr(
    feature = "trusted-transport",
    doc = "
With the `trusted-transport` feature an adapter that has itself authenticated the peer of a transport (and only
such an adapter) can build one. The verifier then checks nothing but that the key is the token's final holder:
**the feature moves the whole of possession into the adapter**, so a bearer copy of a token is as good as the
adapter's authentication of the peer.

```
use identity_kit::cap::AuthenticatedKey;
let k = AuthenticatedKey::from_authenticated_transport([7u8; 32]);
assert_eq!(k.as_bytes(), &[7u8; 32]);
```
"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedKey([u8; 32]);

impl AuthenticatedKey {
    pub(crate) fn new(k: Pubkey) -> Self {
        Self(k)
    }

    /// The key of a peer the caller's transport has authenticated. Only with the `trusted-transport` feature, for an
    /// adapter that has done that authentication itself; the verifier takes the caller's word for it.
    #[cfg(feature = "trusted-transport")]
    pub fn from_authenticated_transport(peer_ed25519: [u8; 32]) -> Self {
        Self(peer_ed25519)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
