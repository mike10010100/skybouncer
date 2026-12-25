//! Authenticated ATProto PDS-proxy XRPC GET helper for tenant-scoped AppView fallback.
//!
//! When unauthenticated reads against the public AppView (`public.api.bsky.app`) fail or
//! are suppressed (for example when an actor enables `!no-unauthenticated`), this module
//! executes DPoP-signed `GET /xrpc/<nsid>` requests against the **protected user's own PDS**.
//! The user's PDS proxies `app.bsky.*` methods to its configured AppView with
//! `viewer = target_did` using the tenant's existing `atproto transition:generic` OAuth grant.
//!
//! Because requests authenticate as the protected user (`target_did`) rather than any shared
//! bot account, blocking the Skybouncer bot account cannot interfere with enrichment fallback.

use std::time::Duration;

use futures_util::StreamExt;
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use skyauth::dpop::{extract_dpop_nonce, normalize_htu};
use skyauth::ssrf::SsrfFilter;
use skybase::repo::PdsRepoClient;
use url::Url;

/// Default per-request HTTP timeout for PDS-proxied AppView enrichment reads (2.5 seconds).
///
/// Tighter than `PdsRepoClient`'s 15-second write timeout so a slow third-party PDS cannot
/// stall evaluation queue workers, while giving enough headroom for PDS -> AppView proxying
/// and a single DPoP nonce challenge retry.
pub const DEFAULT_PDS_PROXY_TIMEOUT: Duration = Duration::from_millis(2_500);

/// Maximum response body size accepted from a PDS-proxied AppView read (2 MiB).
const MAX_PDS_PROXY_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum error body size read when inspecting non-2xx PDS responses (64 KiB).
const MAX_PDS_PROXY_ERROR_BYTES: usize = 64 * 1024;

/// Placeholder access tokens synthesized by `SkybouncerEngineBuilder` when running without
/// real PDS credentials (e.g. shadow dry-run or multi-tenant fallback stub).
const PLACEHOLDER_TOKENS: &[&str] = &["shadow_placeholder_token", "multi_tenant_placeholder_token"];

/// Failure classification for a PDS-proxied XRPC GET request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PdsProxyError {
    /// Access token is expired locally or rejected by the PDS as expired/invalid,
    /// signaling that a single-flight OAuth token refresh should be attempted.
    Unauthorized(String),
    /// Non-2xx HTTP status that is not an expired/invalid token error (e.g. `BlockedByActor`,
    /// `InvalidScope`, `NotFound`, `429`, `5xx`). Callers should degrade gracefully.
    Http { status: u16, message: String },
    /// Transport, DNS, or timeout failure.
    Network(String),
    /// Invalid NSID, malformed PDS URL, SSRF violation, oversized payload, or JSON decode error.
    Validation(String),
}

#[cfg(test)]
impl PdsProxyError {
    /// Returns `true` when this error indicates an expired or invalid OAuth access token
    /// eligible for single-flight refresh and retry.
    #[must_use]
    pub(crate) const fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized(_))
    }
}

impl std::fmt::Display for PdsProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized(msg) => write!(f, "PDS proxy unauthorized: {msg}"),
            Self::Http { status, message } => write!(f, "PDS proxy HTTP {status}: {message}"),
            Self::Network(msg) => write!(f, "PDS proxy network error: {msg}"),
            Self::Validation(msg) => write!(f, "PDS proxy validation error: {msg}"),
        }
    }
}

#[derive(Deserialize)]
struct RawXrpcError {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Validates that `nsid` is a syntactically safe ATProto XRPC NSID (e.g. `app.bsky.actor.getProfile`).
///
/// Rejects path traversal, slashes, query/fragment delimiters, whitespace, control characters,
/// and non-ASCII bytes before interpolating into a PDS `/xrpc/<nsid>` URL path.
#[must_use]
pub(crate) fn is_valid_xrpc_nsid(nsid: &str) -> bool {
    if nsid.is_empty() || nsid.len() > 256 || !nsid.is_ascii() {
        return false;
    }
    let segments: Vec<&str> = nsid.split('.').collect();
    if segments.len() < 3 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !seg.starts_with('-')
            && !seg.ends_with('-')
    })
}

/// Returns `true` if `pds_client` holds real (non-placeholder) credentials belonging to `target_did`.
#[must_use]
pub(crate) fn is_usable_pds_client(pds_client: &PdsRepoClient, target_did: &str) -> bool {
    if target_did.trim().is_empty() || pds_client.did() != target_did {
        return false;
    }
    let token = pds_client.session().access_token().trim();
    !token.is_empty() && !PLACEHOLDER_TOKENS.contains(&token)
}

/// Constructs a validated `/xrpc/<nsid>` target [`Url`] on `pds_client`'s PDS endpoint.
fn build_proxy_url(
    pds_client: &PdsRepoClient,
    nsid: &str,
    query: &[(&str, String)],
) -> Result<Url, PdsProxyError> {
    if !is_valid_xrpc_nsid(nsid) {
        return Err(PdsProxyError::Validation(format!(
            "Invalid XRPC NSID '{nsid}'"
        )));
    }
    let endpoint = pds_client
        .pds_endpoint()
        .map_err(|e| PdsProxyError::Validation(format!("Missing PDS endpoint: {e}")))?;
    let trimmed = endpoint.trim_end_matches('/');
    let mut url = Url::parse(trimmed)
        .map_err(|e| PdsProxyError::Validation(format!("Invalid PDS endpoint '{trimmed}': {e}")))?;

    let base_path = url.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() {
        format!("/xrpc/{nsid}")
    } else {
        format!("{base_path}/xrpc/{nsid}")
    };
    url.set_path(&full_path);

    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }

    Ok(url)
}

/// Checks whether a Resource Server response signals an explicit `use_dpop_nonce` challenge
/// via `WWW-Authenticate: DPoP error="use_dpop_nonce"` (RFC 9449 § 8.4).
fn is_dpop_nonce_challenge_header(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|challenge| {
            let challenge = challenge.trim();
            let Some(space) = challenge.find(' ') else {
                return false;
            };
            let (scheme, rest) = challenge.split_at(space);
            if !scheme.eq_ignore_ascii_case("DPoP") {
                return false;
            }
            rest.trim_start().split(',').any(|param| {
                let Some((key, value)) = param.trim().split_once('=') else {
                    return false;
                };
                key.trim().eq_ignore_ascii_case("error")
                    && value
                        .trim()
                        .trim_matches('"')
                        .eq_ignore_ascii_case("use_dpop_nonce")
            })
        })
}

/// Checks whether `WWW-Authenticate` carries a scope-insufficiency error (which refresh will not fix).
fn is_scope_error_header(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|challenge| {
            let lower = challenge.to_ascii_lowercase();
            lower.contains("insufficient_scope") || lower.contains("invalid_scope")
        })
}

fn is_scope_error_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("InvalidScope")
        || code.eq_ignore_ascii_case("invalid_scope")
        || code.eq_ignore_ascii_case("insufficient_scope")
}

fn is_expired_or_invalid_token_code(code: &str) -> bool {
    code.eq_ignore_ascii_case("ExpiredToken")
        || code.eq_ignore_ascii_case("InvalidToken")
        || code.eq_ignore_ascii_case("invalid_token")
}

async fn read_bounded_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, PdsProxyError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(PdsProxyError::Validation(format!(
                "Response Content-Length {len} exceeds {max_bytes} byte limit"
            )));
        }
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| PdsProxyError::Network(e.to_string()))?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(PdsProxyError::Validation(format!(
                "Response body exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_error_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            let remaining = max_bytes.saturating_sub(buf.len());
            buf.extend_from_slice(&chunk[..remaining]);
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    buf
}

fn format_error_body(status: StatusCode, bytes: &[u8]) -> (Option<String>, String) {
    if let Ok(parsed) = serde_json::from_slice::<RawXrpcError>(bytes) {
        let code = parsed.error.clone();
        let code_str = parsed.error.unwrap_or_else(|| status.to_string());
        let msg = parsed
            .message
            .unwrap_or_else(|| "Unknown error".to_string());
        (code, format!("{code_str}: {msg}"))
    } else {
        let text = String::from_utf8_lossy(bytes).trim().to_string();
        if text.is_empty() {
            (None, status.to_string())
        } else {
            (None, text)
        }
    }
}

/// Executes an authenticated DPoP-signed `GET /xrpc/<nsid>` request against `pds_client`'s PDS
/// with SSRF validation, bounded response reads, and RFC 9449 single-retry nonce challenge recovery.
pub(crate) async fn get_xrpc<T: DeserializeOwned>(
    pds_client: &PdsRepoClient,
    ssrf_filter: &SsrfFilter,
    nsid: &str,
    query: &[(&str, String)],
) -> Result<T, PdsProxyError> {
    get_xrpc_with_timeout(
        pds_client,
        ssrf_filter,
        nsid,
        query,
        DEFAULT_PDS_PROXY_TIMEOUT,
    )
    .await
}

/// Executes an authenticated DPoP-signed `GET /xrpc/<nsid>` request with an explicit timeout.
pub(crate) async fn get_xrpc_with_timeout<T: DeserializeOwned>(
    pds_client: &PdsRepoClient,
    ssrf_filter: &SsrfFilter,
    nsid: &str,
    query: &[(&str, String)],
    timeout: Duration,
) -> Result<T, PdsProxyError> {
    let session = pds_client.session();
    if session.is_expired() {
        return Err(PdsProxyError::Unauthorized(
            "OAuth session access token is expired".to_string(),
        ));
    }

    let parsed_url = build_proxy_url(pds_client, nsid, query)?;
    ssrf_filter
        .validate_url(&parsed_url)
        .map_err(|e| PdsProxyError::Validation(format!("SSRF blocked PDS URL: {e}")))?;

    let server_origin = parsed_url.origin().ascii_serialization();
    let htu = normalize_htu(parsed_url.as_str())
        .map_err(|e| PdsProxyError::Validation(format!("Invalid DPoP htu: {e}")))?;

    let mut attempts: u32 = 0;

    loop {
        attempts = attempts.saturating_add(1);

        let current_nonce = pds_client.nonce_cache().get_nonce(&server_origin);
        let dpop_proof = session
            .create_dpop_proof("GET", &htu, current_nonce.as_deref())
            .map_err(|e| PdsProxyError::Validation(format!("DPoP signing failed: {e}")))?;

        let resp = pds_client
            .http_client()
            .request(Method::GET, parsed_url.clone())
            .timeout(timeout)
            .header("Authorization", session.dpop_auth_header())
            .header("DPoP", dpop_proof)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| PdsProxyError::Network(e.to_string()))?;

        let new_nonce = resp
            .headers()
            .get("DPoP-Nonce")
            .or_else(|| resp.headers().get("dpop-nonce"))
            .and_then(|h| h.to_str().ok())
            .and_then(|val| extract_dpop_nonce(Some(val)));

        if let Some(ref nonce_val) = new_nonce {
            pds_client
                .nonce_cache()
                .set_nonce(&server_origin, nonce_val.clone());
        }

        let status = resp.status();
        if status.is_success() {
            let body_bytes = read_bounded_body(resp, MAX_PDS_PROXY_BODY_BYTES).await?;
            return serde_json::from_slice::<T>(&body_bytes)
                .map_err(|e| PdsProxyError::Validation(format!("JSON decode error: {e}")));
        }

        if status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST {
            let headers = resp.headers().clone();
            let is_challenge_header = is_dpop_nonce_challenge_header(&headers);

            let (is_challenge, err_bytes) = if is_challenge_header {
                (true, Vec::new())
            } else {
                let err_bytes = read_bounded_error_bytes(resp, MAX_PDS_PROXY_ERROR_BYTES).await;
                let parsed_err = serde_json::from_slice::<RawXrpcError>(&err_bytes).ok();
                let is_nonce_err = parsed_err
                    .as_ref()
                    .and_then(|e| e.error.as_deref())
                    .is_some_and(|code| code.eq_ignore_ascii_case("use_dpop_nonce"));
                (is_nonce_err, err_bytes)
            };

            if is_challenge {
                if attempts >= 2 {
                    return Err(PdsProxyError::Http {
                        status: status.as_u16(),
                        message: "DPoP nonce challenge retry limit exceeded".to_string(),
                    });
                }
                if new_nonce.is_none() {
                    return Err(PdsProxyError::Http {
                        status: status.as_u16(),
                        message: "PDS issued use_dpop_nonce challenge without DPoP-Nonce header"
                            .to_string(),
                    });
                }
                tracing::debug!(
                    origin = %server_origin,
                    nsid = %nsid,
                    "PDS proxy received DPoP nonce challenge; retrying with fresh nonce"
                );
                continue;
            }

            let (err_code, err_msg) = format_error_body(status, &err_bytes);
            if status == StatusCode::UNAUTHORIZED {
                if is_scope_error_header(&headers)
                    || err_code.as_deref().is_some_and(is_scope_error_code)
                {
                    return Err(PdsProxyError::Http {
                        status: status.as_u16(),
                        message: err_msg,
                    });
                }
                return Err(PdsProxyError::Unauthorized(err_msg));
            }
            if err_code
                .as_deref()
                .is_some_and(is_expired_or_invalid_token_code)
            {
                return Err(PdsProxyError::Unauthorized(err_msg));
            }
            return Err(PdsProxyError::Http {
                status: status.as_u16(),
                message: err_msg,
            });
        }

        let err_bytes = read_bounded_error_bytes(resp, MAX_PDS_PROXY_ERROR_BYTES).await;
        let (_, err_msg) = format_error_body(status, &err_bytes);
        return Err(PdsProxyError::Http {
            status: status.as_u16(),
            message: err_msg,
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]
mod tests {
    use super::*;
    use serde_json::json;
    use skyauth::dpop::{compute_access_token_hash, DPoPKey, DPoPVerifier};
    use skyauth::session::OAuthSession;
    use std::sync::Arc;
    use wiremock::matchers::{header_exists, method, path, query_param};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn test_pds_client(endpoint: &str, did: &str, token: &str) -> PdsRepoClient {
        PdsRepoClient::from_credentials(endpoint, did, token)
            .unwrap()
            .with_ssrf_filter(SsrfFilter::new(true))
    }

    #[test]
    fn nsid_validation_accepts_valid_and_rejects_traversal() {
        assert!(is_valid_xrpc_nsid("app.bsky.actor.getProfile"));
        assert!(is_valid_xrpc_nsid("app.bsky.feed.getAuthorFeed"));
        assert!(is_valid_xrpc_nsid("app.bsky.graph.getRelationships"));
        assert!(is_valid_xrpc_nsid("com.atproto.repo.getRecord"));
        assert!(is_valid_xrpc_nsid("org.example-net.v2.getItems"));

        assert!(!is_valid_xrpc_nsid(""));
        assert!(!is_valid_xrpc_nsid("app.bsky"));
        assert!(!is_valid_xrpc_nsid("app.bsky..getProfile"));
        assert!(!is_valid_xrpc_nsid("app.bsky.actor/getProfile"));
        assert!(!is_valid_xrpc_nsid("app.bsky.actor.getProfile?foo=1"));
        assert!(!is_valid_xrpc_nsid("app.bsky.actor.getProfile#frag"));
        assert!(!is_valid_xrpc_nsid("app.-bsky.actor.getProfile"));
        assert!(!is_valid_xrpc_nsid("app.bsky-.actor.getProfile"));
        assert!(!is_valid_xrpc_nsid("app.bsky.actor.getProfile "));
        assert!(!is_valid_xrpc_nsid(&"a.".repeat(130)));
    }

    #[test]
    fn usable_pds_client_filters_mismatched_and_placeholders() {
        let valid = test_pds_client("https://pds.example", "did:plc:alice", "real-oauth-token");
        assert!(is_usable_pds_client(&valid, "did:plc:alice"));
        assert!(!is_usable_pds_client(&valid, "did:plc:bob"));
        assert!(!is_usable_pds_client(&valid, ""));

        let shadow = test_pds_client(
            "https://bsky.social",
            "did:plc:alice",
            "shadow_placeholder_token",
        );
        assert!(!is_usable_pds_client(&shadow, "did:plc:alice"));

        let multi = test_pds_client(
            "https://bsky.social",
            "did:plc:alice",
            "multi_tenant_placeholder_token",
        );
        assert!(!is_usable_pds_client(&multi, "did:plc:alice"));

        let empty = test_pds_client("https://bsky.social", "did:plc:alice", "   ");
        assert!(!is_usable_pds_client(&empty, "did:plc:alice"));
    }

    #[tokio::test]
    async fn get_xrpc_signs_valid_dpop_proof_and_decodes_json() {
        let server = MockServer::start().await;
        let token = "oauth_access_token_123";
        let expected_htu = format!("{}/xrpc/app.bsky.actor.getProfile", server.uri());
        let expected_ath = compute_access_token_hash(token);

        struct VerifyDpopResponder {
            expected_htu: String,
            expected_ath: String,
        }
        impl Respond for VerifyDpopResponder {
            fn respond(&self, req: &Request) -> ResponseTemplate {
                let auth = req
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(auth, "DPoP oauth_access_token_123");
                let proof = req
                    .headers
                    .get("dpop")
                    .and_then(|v| v.to_str().ok())
                    .expect("DPoP header present");
                let verifier = DPoPVerifier::new().with_replay_prevention(false);
                verifier
                    .verify_proof(
                        proof,
                        "GET",
                        &self.expected_htu,
                        None,
                        Some(&self.expected_ath),
                        None,
                    )
                    .expect("valid DPoP proof");
                ResponseTemplate::new(200)
                    .insert_header("DPoP-Nonce", "fresh-nonce-1")
                    .set_body_json(json!({"did": "did:plc:bob", "handle": "bob.bsky.social"}))
            }
        }

        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .and(query_param("actor", "did:plc:bob"))
            .and(header_exists("dpop"))
            .respond_with(VerifyDpopResponder {
                expected_htu,
                expected_ath,
            })
            .mount(&server)
            .await;

        let pds_client = test_pds_client(&server.uri(), "did:plc:alice", token);
        let resp: serde_json::Value = get_xrpc(
            &pds_client,
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap();

        assert_eq!(resp["handle"], "bob.bsky.social");
        let origin = Url::parse(&server.uri())
            .unwrap()
            .origin()
            .ascii_serialization();
        assert_eq!(
            pds_client.nonce_cache().get_nonce(&origin).as_deref(),
            Some("fresh-nonce-1")
        );
    }

    #[tokio::test]
    async fn get_xrpc_retries_once_on_dpop_nonce_challenge_header_and_json() {
        for use_header_challenge in [true, false] {
            let server = MockServer::start().await;
            let expected_htu = format!("{}/xrpc/app.bsky.feed.getPosts", server.uri());
            let token = "tok_nonce_retry";
            let expected_ath = compute_access_token_hash(token);

            struct NonceResponder {
                use_header_challenge: bool,
                expected_htu: String,
                expected_ath: String,
            }
            impl Respond for NonceResponder {
                fn respond(&self, req: &Request) -> ResponseTemplate {
                    let proof = req
                        .headers
                        .get("dpop")
                        .and_then(|v| v.to_str().ok())
                        .unwrap();
                    let verifier = DPoPVerifier::new().with_replay_prevention(false);
                    if verifier
                        .verify_proof(
                            proof,
                            "GET",
                            &self.expected_htu,
                            Some("nonce-xyz"),
                            Some(&self.expected_ath),
                            None,
                        )
                        .is_ok()
                    {
                        ResponseTemplate::new(200).set_body_json(json!({"posts": []}))
                    } else if self.use_header_challenge {
                        ResponseTemplate::new(401)
                            .insert_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
                            .insert_header("DPoP-Nonce", "nonce-xyz")
                    } else {
                        ResponseTemplate::new(400)
                            .insert_header("DPoP-Nonce", "nonce-xyz")
                            .set_body_json(json!({"error": "use_dpop_nonce", "message": "retry"}))
                    }
                }
            }

            Mock::given(method("GET"))
                .and(path("/xrpc/app.bsky.feed.getPosts"))
                .respond_with(NonceResponder {
                    use_header_challenge,
                    expected_htu,
                    expected_ath,
                })
                .expect(2)
                .mount(&server)
                .await;

            let client = test_pds_client(&server.uri(), "did:plc:alice", token);
            let resp: serde_json::Value = get_xrpc(
                &client,
                &SsrfFilter::new(true),
                "app.bsky.feed.getPosts",
                &[("uris", "at://did:plc:bob/app.bsky.feed.post/1".to_string())],
            )
            .await
            .unwrap();
            assert_eq!(resp["posts"], json!([]));
        }
    }

    #[tokio::test]
    async fn get_xrpc_classifies_auth_scope_blocked_and_ssrf_errors() {
        // 1. Default strict SSRF filter blocks http://127.0.0.1
        let server = MockServer::start().await;
        let client = test_pds_client(&server.uri(), "did:plc:alice", "tok");
        let ssrf_err = get_xrpc::<serde_json::Value>(
            &client,
            &SsrfFilter::new(false),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(ssrf_err, PdsProxyError::Validation(_)));
        assert!(!ssrf_err.is_unauthorized());

        // 2. Locally expired session returns Unauthorized without network calls
        let expired_session = OAuthSession::new(
            "did:plc:alice",
            "expired_tok",
            Some("refresh_tok".to_string()),
            "DPoP",
            Some("atproto transition:generic".to_string()),
            Some(0),
            DPoPKey::generate(),
            Some(server.uri()),
            None,
            None,
        )
        .unwrap();
        let expired_client = PdsRepoClient::from_session(Arc::new(expired_session))
            .unwrap()
            .with_ssrf_filter(SsrfFilter::new(true));
        let exp_err = get_xrpc::<serde_json::Value>(
            &expired_client,
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(exp_err.is_unauthorized());

        // 3. HTTP 401 InvalidToken -> Unauthorized
        let s401 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(json!({"error": "InvalidToken", "message": "expired"})),
            )
            .mount(&s401)
            .await;
        let err401 = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s401.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(err401.is_unauthorized());

        // 4. HTTP 400 ExpiredToken -> Unauthorized
        let s400_exp = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "ExpiredToken", "message": "Token expired"})),
            )
            .mount(&s400_exp)
            .await;
        let err400_exp = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s400_exp.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(err400_exp.is_unauthorized());

        // 5. HTTP 400 BlockedByActor -> Http (NOT Unauthorized, no refresh)
        let s400_blk = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "BlockedByActor", "message": "blocked"})),
            )
            .mount(&s400_blk)
            .await;
        let err_blk = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s400_blk.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.feed.getAuthorFeed",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(err_blk, PdsProxyError::Http { status: 400, .. }));
        assert!(!err_blk.is_unauthorized());

        // 6. HTTP 401 insufficient_scope -> Http (NOT Unauthorized, no pointless refresh)
        let s401_scope = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", "DPoP error=\"insufficient_scope\"")
                    .set_body_json(json!({"error": "InvalidScope", "message": "missing scope"})),
            )
            .mount(&s401_scope)
            .await;
        let err_scope = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s401_scope.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(err_scope, PdsProxyError::Http { status: 401, .. }));
        assert!(!err_scope.is_unauthorized());

        // 7. Nonce challenge missing DPoP-Nonce header fails cleanly
        let s_missing_nonce = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\""),
            )
            .mount(&s_missing_nonce)
            .await;
        let err_mn = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s_missing_nonce.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(err_mn, PdsProxyError::Http { status: 401, .. }));

        // 8. Repeated nonce challenge caps at 1 retry (2 total attempts)
        let s_loop_nonce = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")
                    .insert_header("DPoP-Nonce", "n1"),
            )
            .expect(2)
            .mount(&s_loop_nonce)
            .await;
        let err_loop = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s_loop_nonce.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(err_loop, PdsProxyError::Http { status: 401, .. }));

        // 9. HTTP 500 plain-text error -> Http
        let s500 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
            .mount(&s500)
            .await;
        let err500 = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s500.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[("actor", "did:plc:bob".to_string())],
        )
        .await
        .unwrap_err();
        assert!(matches!(err500, PdsProxyError::Http { status: 500, .. }));
        assert!(err500.to_string().contains("upstream error"));
    }

    #[tokio::test]
    async fn get_xrpc_handles_validation_base_path_oversized_and_display_variants() {
        // 1. Invalid NSID rejected before any network call
        let server = MockServer::start().await;
        let client = test_pds_client(&server.uri(), "did:plc:alice", "tok");
        let bad_nsid =
            get_xrpc::<serde_json::Value>(&client, &SsrfFilter::new(true), "app.bsky/../evil", &[])
                .await
                .unwrap_err();
        assert!(matches!(bad_nsid, PdsProxyError::Validation(_)));
        assert!(bad_nsid.to_string().contains("validation error"));

        // 2. PDS endpoint with sub-path preserves base path cleanly
        let sub_client = test_pds_client(
            &format!("{}/custom-pds/", server.uri()),
            "did:plc:alice",
            "tok",
        );
        Mock::given(method("GET"))
            .and(path("/custom-pds/xrpc/app.bsky.actor.getProfile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true})))
            .expect(1)
            .mount(&server)
            .await;
        let ok_sub: serde_json::Value = get_xrpc(
            &sub_client,
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(ok_sub["ok"], json!(true));

        // 3. Invalid JSON on 200 -> Validation error
        let s_bad_json = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&s_bad_json)
            .await;
        let bad_json = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s_bad_json.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[],
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_json, PdsProxyError::Validation(_)));

        // 4. Oversized response body (> MAX_PDS_PROXY_BODY_BYTES) -> Validation error
        let s_big = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![
                b'a';
                MAX_PDS_PROXY_BODY_BYTES
                    + 16
            ]))
            .mount(&s_big)
            .await;
        let big_err = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s_big.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[],
        )
        .await
        .unwrap_err();
        assert!(matches!(big_err, PdsProxyError::Validation(_)));

        // 5. Empty error body falls back to HTTP status string, and Display covers all variants
        let s_empty = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/app.bsky.actor.getProfile"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&s_empty)
            .await;
        let err502 = get_xrpc::<serde_json::Value>(
            &test_pds_client(&s_empty.uri(), "did:plc:alice", "tok"),
            &SsrfFilter::new(true),
            "app.bsky.actor.getProfile",
            &[],
        )
        .await
        .unwrap_err();
        assert!(err502.to_string().contains("502"));
        assert!(PdsProxyError::Unauthorized("exp".into())
            .to_string()
            .contains("unauthorized"));
        assert!(PdsProxyError::Network("timeout".into())
            .to_string()
            .contains("network error"));

        // 6. Non-DPoP WWW-Authenticate header is not treated as a nonce challenge
        let mut hdrs = reqwest::header::HeaderMap::new();
        hdrs.insert(
            reqwest::header::WWW_AUTHENTICATE,
            reqwest::header::HeaderValue::from_static("Bearer error=\"use_dpop_nonce\""),
        );
        assert!(!is_dpop_nonce_challenge_header(&hdrs));
    }
}
