//! The small part of OAuth 2.0 this crate needs: PKCE (RFC 7636), the authorization request URL, and the three
//! token-endpoint grants it uses (authorization code, refresh token, client credentials; RFC 6749).
//!
//! Everything goes through this crate's own `reqwest` client: certificate verification stays on, timeouts apply and
//! redirects are refused, as RFC 6749 requires for token requests.

use std::fmt;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::transport::http_client_builder;

const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 base64. `pad` selects the trailing `=` padding.
fn base64(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(alphabet[(n >> 18) as usize & 63] as char);
        out.push(alphabet[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(alphabet[(n >> 6) as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(alphabet[n as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

fn base64url_nopad(input: &[u8]) -> String {
    base64(input, URL_ALPHABET, false)
}

/// Fresh random bytes from the operating system's generator, through `uuid`'s version 4 (which carries 122 random
/// bits per 16 bytes; whole UUIDs are concatenated so the caller gets at least `n` bytes, rounded up to 16).
fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n.div_ceil(16) * 16);
    while v.len() < n {
        v.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    v
}

/// The PKCE code verifier: the secret half of the pair the authorization request's `code_challenge` commits to.
/// `Debug` never prints it.
pub(crate) struct PkceVerifier(String);

impl fmt::Debug for PkceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PkceVerifier(<redacted>)")
    }
}

impl PkceVerifier {
    /// 48 random bytes, base64url without padding: 64 characters from the RFC 7636 unreserved set (the limit is 43
    /// to 128).
    pub(crate) fn generate() -> Self {
        Self(base64url_nopad(&random_bytes(48)[..48]))
    }

    #[cfg(test)]
    fn from_string(s: &str) -> Self {
        Self(s.to_owned())
    }

    pub(crate) fn secret(&self) -> &str {
        &self.0
    }

    /// `S256` code challenge: `BASE64URL(SHA256(ASCII(verifier)))`.
    pub(crate) fn challenge(&self) -> String {
        base64url_nopad(&Sha256::digest(self.0.as_bytes()))
    }
}

/// A fresh per-request `state` value (32 random bytes, base64url).
pub(crate) fn new_csrf_state() -> String {
    base64url_nopad(&random_bytes(32)[..32])
}

/// The OAuth 2.0 client: its identity and the three endpoints it talks to.
pub(crate) struct OAuthClient {
    pub(crate) client_id: String,
    pub(crate) client_secret: Option<String>,
    pub(crate) auth_url: Url,
    pub(crate) token_url: Url,
    pub(crate) redirect_url: Option<Url>,
}

/// What the token endpoint sent back (RFC 6749 section 5.1). `token_type` is required by the RFC and parsed, but this
/// crate only ever presents the token as a bearer token.
#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    #[allow(dead_code)]
    pub(crate) token_type: String,
    #[serde(default)]
    pub(crate) expires_in: Option<u64>,
    #[serde(default)]
    pub(crate) refresh_token: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

impl OAuthClient {
    /// The authorization-request URL for the code flow with an `S256` challenge (RFC 6749 section 4.1.1 and RFC 7636
    /// section 4.3).
    pub(crate) fn authorize_url(&self, state: &str, challenge: &str, scopes: &[String]) -> Url {
        let mut url = self.auth_url.clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code");
            q.append_pair("client_id", &self.client_id);
            q.append_pair("state", state);
            q.append_pair("code_challenge", challenge);
            q.append_pair("code_challenge_method", "S256");
            if let Some(r) = &self.redirect_url {
                q.append_pair("redirect_uri", r.as_str());
            }
            if !scopes.is_empty() {
                q.append_pair("scope", &scopes.join(" "));
            }
        }
        url
    }

    pub(crate) async fn exchange_code(
        &self,
        code: &str,
        verifier: &PkceVerifier,
    ) -> Result<TokenResponse, String> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("code_verifier", verifier.secret().to_owned()),
        ];
        if let Some(r) = &self.redirect_url {
            form.push(("redirect_uri", r.as_str().to_owned()));
        }
        self.token_request(form).await
    }

    pub(crate) async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<TokenResponse, String> {
        self.token_request(vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh_token.to_owned()),
        ])
        .await
    }

    pub(crate) async fn exchange_client_credentials(
        &self,
        scopes: &[String],
    ) -> Result<TokenResponse, String> {
        let mut form = vec![("grant_type", "client_credentials".to_owned())];
        if !scopes.is_empty() {
            form.push(("scope", scopes.join(" ")));
        }
        self.token_request(form).await
    }

    /// RFC 6749 section 2.3.1: a client with a secret authenticates with HTTP Basic (identifier and secret
    /// form-urlencoded first); a public client sends its identifier in the body.
    async fn token_request(
        &self,
        mut form: Vec<(&'static str, String)>,
    ) -> Result<TokenResponse, String> {
        let client = http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("building HTTP client: {e}"))?;
        let mut request = client
            .post(self.token_url.clone())
            .header(reqwest::header::ACCEPT, "application/json");
        match &self.client_secret {
            Some(secret) => {
                let enc = |s: &str| {
                    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
                };
                let creds = format!("{}:{}", enc(&self.client_id), enc(secret));
                request = request.header(
                    reqwest::header::AUTHORIZATION,
                    format!("Basic {}", base64(creds.as_bytes(), STD_ALPHABET, true)),
                );
            }
            None => form.push(("client_id", self.client_id.clone())),
        }
        let response = request
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("token endpoint request failed: {e}"))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| format!("reading the token endpoint response failed: {e}"))?;
        if status.as_u16() == 200 {
            return serde_json::from_slice(&body).map_err(|e| {
                format!("token endpoint response was not a valid token response: {e}")
            });
        }
        match serde_json::from_slice::<ErrorResponse>(&body) {
            Ok(e) => Err(format!(
                "token endpoint returned {status}: {}{}",
                e.error,
                e.error_description
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            )),
            Err(_) => Err(format!("token endpoint returned {status}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_section_10() {
        for (input, padded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes(), STD_ALPHABET, true), padded);
            assert_eq!(
                base64(input.as_bytes(), URL_ALPHABET, false),
                padded.trim_end_matches('=')
            );
        }
        // The two alphabets differ exactly at indices 62 and 63.
        assert_eq!(base64(&[0xfb, 0xff], STD_ALPHABET, true), "+/8=");
        assert_eq!(base64url_nopad(&[0xfb, 0xff]), "-_8");
    }

    /// RFC 7636, appendix B.
    #[test]
    fn pkce_rfc7636_appendix_b_vector() {
        let octets = [
            116u8, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
        ];
        let verifier = base64url_nopad(&octets);
        assert_eq!(verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(
            PkceVerifier::from_string(&verifier).challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn pkce_verifier_is_long_unreserved_and_unique() {
        let a = PkceVerifier::generate();
        let b = PkceVerifier::generate();
        assert_ne!(a.secret(), b.secret());
        assert!((43..=128).contains(&a.secret().len()));
        assert!(a
            .secret()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(a.challenge(), a.secret());
        assert_eq!(a.challenge().len(), 43);
    }

    #[test]
    fn verifier_debug_is_redacted() {
        let v = PkceVerifier::generate();
        assert!(!format!("{v:?}").contains(v.secret()));
    }

    #[test]
    fn csrf_state_is_unique_and_url_safe() {
        let (a, b) = (new_csrf_state(), new_csrf_state());
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }

    fn client_against(server: &wiremock::MockServer, secret: Option<&str>) -> OAuthClient {
        OAuthClient {
            client_id: "my app".into(),
            client_secret: secret.map(str::to_owned),
            auth_url: Url::parse("https://id.example.com/auth").unwrap(),
            token_url: Url::parse(&format!("{}/token", server.uri())).unwrap(),
            redirect_url: None,
        }
    }

    #[tokio::test]
    async fn client_credentials_send_scope_and_form_urlencoded_basic_credentials() {
        use wiremock::matchers::{body_string_contains, header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        // RFC 6749 section 2.3.1: identifier and secret are form-urlencoded, then base64 of "id:secret".
        let expect = format!(
            "Basic {}",
            base64(b"my+app:s%2Fecret+%26", STD_ALPHABET, true)
        );
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(header("authorization", expect.as_str()))
            .and(header("accept", "application/json"))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains("scope=a+b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok", "token_type": "Bearer", "expires_in": 60, "extra": 1
            })))
            .expect(1)
            .mount(&server)
            .await;
        let c = client_against(&server, Some("s/ecret &"));
        let r = c
            .exchange_client_credentials(&["a".into(), "b".into()])
            .await
            .unwrap();
        assert_eq!(
            (r.access_token.as_str(), r.expires_in, r.refresh_token),
            ("tok", Some(60), None)
        );
    }

    #[tokio::test]
    async fn a_public_client_sends_its_identifier_in_the_body_and_no_authorization_header() {
        use wiremock::matchers::{body_string_contains, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("client_id=my+app"))
            .and(body_string_contains("grant_type=refresh_token"))
            .and(body_string_contains("refresh_token=r1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok", "token_type": "bearer", "refresh_token": "r2"
            })))
            .mount(&server)
            .await;
        let c = client_against(&server, None);
        let r = c.exchange_refresh_token("r1").await.unwrap();
        assert_eq!(r.refresh_token.as_deref(), Some("r2"));
        let requests = server.received_requests().await.unwrap();
        assert!(requests[0].headers.get("authorization").is_none());
    }

    #[tokio::test]
    async fn error_responses_and_malformed_success_bodies_are_errors() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for (status, body, needle) in [
            (
                400,
                serde_json::json!({"error": "invalid_grant", "error_description": "expired"}),
                "invalid_grant (expired)",
            ),
            (401, serde_json::json!({"nope": 1}), "401"),
            (
                200,
                serde_json::json!({"token_type": "bearer"}),
                "not a valid token response",
            ),
            (
                200,
                serde_json::json!({"access_token": "t"}),
                "not a valid token response",
            ),
            (
                201,
                serde_json::json!({"access_token": "t", "token_type": "bearer"}),
                "201",
            ),
            (302, serde_json::json!({}), "302"),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .mount(&server)
                .await;
            let err = client_against(&server, Some("s"))
                .exchange_refresh_token("r")
                .await
                .unwrap_err();
            assert!(err.contains(needle), "{status}: {err}");
        }
    }

    #[tokio::test]
    async fn code_exchange_sends_the_redirect_uri_and_verifier() {
        use wiremock::matchers::{body_string_contains, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=c1"))
            .and(body_string_contains("code_verifier=vvv"))
            .and(body_string_contains("redirect_uri=app%3A%2F%2Fcb"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "tok", "token_type": "bearer"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let mut c = client_against(&server, None);
        c.redirect_url = Some(Url::parse("app://cb").unwrap());
        c.exchange_code("c1", &PkceVerifier::from_string("vvv"))
            .await
            .unwrap();
    }

    #[test]
    fn authorize_url_carries_every_parameter() {
        let c = OAuthClient {
            client_id: "app".into(),
            client_secret: None,
            auth_url: Url::parse("https://id.example.com/auth?x=1").unwrap(),
            token_url: Url::parse("https://id.example.com/token").unwrap(),
            redirect_url: Some(Url::parse("app://cb").unwrap()),
        };
        let u = c.authorize_url("st", "ch", &["openid".into(), "email".into()]);
        let q: std::collections::HashMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["x"], "1");
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "app");
        assert_eq!(q["state"], "st");
        assert_eq!(q["code_challenge"], "ch");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], "app://cb");
        assert_eq!(q["scope"], "openid email");
    }
}
