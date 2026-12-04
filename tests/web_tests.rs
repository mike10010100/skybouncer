//! Comprehensive integration test suite for the Sovereign Web Dashboard & REST API.
//!
//! Validates:
//! - Embedded Single-Page Application (SPA) delivery (`GET /`).
//! - System operational telemetry and KPIs (`GET /api/status`).
//! - Live rubric and sensitivity threshold updates (`GET /api/rules`, `POST /api/rules`).
//! - Bounced audit feed and one-click sovereign pardons (`GET /api/bounces`, `POST /api/pardon`).
//! - Interactive dry-run rule simulator (`POST /api/simulate`).
//! - ATProto OAuth 2.0 PKCE metadata, login, and callback endpoints (`/oauth/*`).
//! - Real HTTP server lifecycle, connection handling, and graceful shutdown (`run_web_server`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use skyauth::client::OAuthClientMetadata;
use skybouncer::classifier::{BounceDuration, RuleRubric, Sensitivity, Verdict};
use skybouncer::engine::{SkybouncerConfig, SkybouncerEngine};
use skybouncer::matcher::{FollowGraph, NonFollowedGate};
use skybouncer::modlist::cache::NewEvaluationLog;
use skybouncer::modlist::{AllowlistEntry, BouncedUser, DeduplicationCache, ModListManager};
use skybouncer::web::{
    create_web_router, run_web_server, AddAllowlistResponse, BouncesResponse, EvaluationsResponse,
    GuestSimulateResponse, PardonResponse, RemoveAllowlistResponse, ResolveResponse, RulesResponse,
    SimulateResponse, StatusResponse, UpgradeBounceResponse, WebServerConfig, DASHBOARD_CSS,
    DASHBOARD_HTML, DASHBOARD_JS, THEME_INIT_JS,
};

// =============================================================================
// Test Harness Fixtures
// =============================================================================

async fn setup_test_web_environment(
    protected_did: &str,
) -> (
    Arc<SkybouncerEngine>,
    Arc<DeduplicationCache>,
    MockPdsServer,
    axum::Router,
) {
    let pds = MockPdsServer::start().await;
    let cache = Arc::new(DeduplicationCache::open_in_memory().expect("in-memory cache"));
    let follow_graph = Arc::new(FollowGraph::new());
    let gate = Arc::new(NonFollowedGate::new(Arc::clone(&follow_graph)));

    let rubric = RuleRubric::new(
        "Block hate speech, harassment, and crypto scams",
        Sensitivity::Medium,
    );
    let modlist_manager =
        Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache)).with_rubric(rubric.clone()));
    let pds_client = Arc::new(pds.pds_client(protected_did));
    let classifier = Arc::new(skybouncer::classifier::MockClassifier::new(
        Verdict::permitted("Default test verdict: benign interaction"),
    ));

    let mut protected_dids = HashSet::new();
    protected_dids.insert(protected_did.to_string());
    let config = SkybouncerConfig::new(protected_dids, rubric)
        .with_enable_heuristic_prefilter(true)
        .with_admin_did(protected_did);

    let engine = Arc::new(
        SkybouncerEngine::new(
            config,
            follow_graph,
            gate,
            classifier,
            modlist_manager,
            pds_client,
        )
        .expect("web test engine"),
    );

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    )
    .with_client_name("Skybouncer Test Dashboard");

    let router = create_web_router(Arc::clone(&engine), None, metadata);

    (engine, cache, pds, router)
}

fn create_test_session(engine: &SkybouncerEngine, did: &str) -> String {
    engine
        .tenant_registry()
        .create_web_session(did, Duration::from_secs(3600))
        .expect("create test session")
}

// =============================================================================
// Dashboard UI Delivery Tests
// =============================================================================

#[tokio::test]
async fn test_serve_dashboard_html() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:protected123").await;

    let response = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(content_type.contains("text/html"));

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);

    assert!(body_str.contains("Skybouncer"));
    assert!(body_str.contains("Sovereign"));
    assert!(body_str.contains("color-scheme"));
    assert!(body_str.contains("/assets/dashboard.css"));
    assert!(body_str.contains("/assets/theme-init.js"));
    assert!(body_str.contains("/assets/dashboard.js"));
    assert!(body_str.contains("Simulator"));
    assert!(body_str.contains("Recently Bounced"));
    assert!(body_str.contains("Evaluation Queue"));
    assert!(body_str.contains("Queue Overflows"));
    assert!(body_str.contains("Users Monitored"));
    assert!(body_str.contains("kpi-monitored-card"));
    assert!(body_str.contains("allowlist-card"));
    assert!(body_str.contains("bounces-search-input"));
    assert!(body_str.contains("total-allowlisted"));

    let js_resp = app
        .oneshot(
            Request::builder()
                .uri("/assets/dashboard.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_bytes = axum::body::to_bytes(js_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let js_str = String::from_utf8_lossy(&js_bytes);
    assert!(js_str.contains("bskyProfileUrl"));
    assert!(js_str.contains("bskyPostUrl"));
    assert!(js_str.contains("formatDid"));
    assert!(js_str.contains("applyRubricPreset"));
    assert!(js_str.contains("btn-pardon-allow"));
}

#[tokio::test]
async fn test_health_endpoints() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:protected123").await;

    // 1. Test /healthz
    let res1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res1.status(), StatusCode::OK);
    let bytes1 = axum::body::to_bytes(res1.into_body(), usize::MAX)
        .await
        .unwrap();
    let health1: skybouncer::web::HealthResponse = serde_json::from_slice(&bytes1).unwrap();
    assert_eq!(health1.status, "healthy");
    assert_eq!(health1.version, env!("CARGO_PKG_VERSION"));

    // 2. Test /api/health
    let res2 = app
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res2.status(), StatusCode::OK);
    let bytes2 = axum::body::to_bytes(res2.into_body(), usize::MAX)
        .await
        .unwrap();
    let health2: skybouncer::web::HealthResponse = serde_json::from_slice(&bytes2).unwrap();
    assert_eq!(health2.status, "healthy");
    assert_eq!(health2.version, env!("CARGO_PKG_VERSION"));
}

// =============================================================================
// Telemetry & Status API Tests
// =============================================================================

#[tokio::test]
async fn test_api_status_endpoint() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // Simulate some engine stats
    let stats = engine.stats();
    stats.commits_received.fetch_add(1, Ordering::Relaxed);
    stats.interactions_matched.fetch_add(1, Ordering::Relaxed);
    stats.dedup_cache_hits.fetch_add(1, Ordering::Relaxed);

    // Unauthenticated status call redacts protected_dids and stats (privacy hardening M8)
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::OK);
    let unauth_bytes = axum::body::to_bytes(unauth_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let unauth_status: StatusResponse = serde_json::from_slice(&unauth_bytes).unwrap();
    assert!(unauth_status.protected_dids.is_empty());
    assert_eq!(unauth_status.stats.commits_received, 0);

    let alice_token = create_test_session(&engine, "did:plc:alice");

    // Authenticated status call returns full protected_dids and stats
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();

    let status: StatusResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(status.protected_dids, vec!["did:plc:alice"]);
    assert_eq!(status.stats.commits_received, 1);
    assert_eq!(status.stats.interactions_matched, 1);
    assert_eq!(status.stats.dedup_cache_hits, 1);
    assert_eq!(status.rubric.sensitivity, Sensitivity::Medium);
    assert_eq!(status.rubric.threshold, 0.75);
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
}

// =============================================================================
// Rules Configuration API Tests
// =============================================================================

#[tokio::test]
async fn test_api_get_and_update_rules() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // 0. Unauthenticated GET /api/rules returns 401 Unauthorized
    let unauth_req = Request::builder()
        .uri("/api/rules")
        .body(Body::empty())
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 0b. Spoofed x-skybouncer-did without valid session returns 401 Unauthorized
    let spoof_req = Request::builder()
        .uri("/api/rules")
        .header("x-skybouncer-did", "did:plc:alice")
        .body(Body::empty())
        .unwrap();
    let spoof_resp = app.clone().oneshot(spoof_req).await.unwrap();
    assert_eq!(spoof_resp.status(), StatusCode::UNAUTHORIZED);

    // 1. Authenticated GET /api/rules returns initial rubric
    let get_req = Request::builder()
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let initial_rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(initial_rules.sensitivity, Sensitivity::Medium);

    // 2. Unauthenticated POST /api/rules returns 401 Unauthorized
    let unauth_post = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "prompt": "Test unauth update",
                "sensitivity": "High"
            }))
            .unwrap(),
        ))
        .unwrap();
    let unauth_post_resp = app.clone().oneshot(unauth_post).await.unwrap();
    assert_eq!(unauth_post_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Authenticated POST /api/rules updates rubric to High sensitivity
    let update_payload = json!({
        "prompt": "Strict anti-spam policy: drop all unsolicited promotions",
        "sensitivity": "High"
    });
    let post_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&update_payload).unwrap()))
        .unwrap();
    let post_resp = app.clone().oneshot(post_req).await.unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_bytes = axum::body::to_bytes(post_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let updated_rules: RulesResponse = serde_json::from_slice(&post_bytes).unwrap();
    assert_eq!(updated_rules.sensitivity, Sensitivity::High);
    assert_eq!(updated_rules.threshold, 0.60);
    assert_eq!(
        updated_rules.prompt,
        "Strict anti-spam policy: drop all unsolicited promotions"
    );

    // 4. Verify underlying engine reflects update
    let active_rubric = engine.rubric();
    assert_eq!(active_rubric.sensitivity, Sensitivity::High);
    assert_eq!(
        active_rubric.prompt,
        "Strict anti-spam policy: drop all unsolicited promotions"
    );

    // 5. Verify bad request on empty prompt
    let invalid_payload = json!({
        "prompt": "   ",
        "sensitivity": "Low"
    });
    let bad_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&invalid_payload).unwrap()))
        .unwrap();
    let bad_resp = app.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // 5b. Verify bad request on prompt exceeding MAX_RUBRIC_PROMPT_CHARS (2000)
    let too_long_payload = json!({
        "prompt": "x".repeat(skybouncer::classifier::MAX_RUBRIC_PROMPT_CHARS + 1),
        "sensitivity": "Medium"
    });
    let too_long_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&too_long_payload).unwrap()))
        .unwrap();
    let too_long_resp = app.oneshot(too_long_req).await.unwrap();
    assert_eq!(too_long_resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_api_rules_bypass_incoming_followers_toggle_roundtrip() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // 1. Default is enabled and echoed in GET /api/rules.
    let get_req = Request::builder()
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let initial: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(initial.bypass_incoming_followers);

    // 2. POST opting out returns the disabled flag and updates the live gate.
    let disable_payload = json!({ "bypass_incoming_followers": false });
    let disable_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&disable_payload).unwrap()))
        .unwrap();
    let disable_resp = app.clone().oneshot(disable_req).await.unwrap();
    assert_eq!(disable_resp.status(), StatusCode::OK);
    let disable_bytes = axum::body::to_bytes(disable_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let disabled: RulesResponse = serde_json::from_slice(&disable_bytes).unwrap();
    assert!(!disabled.bypass_incoming_followers);
    assert!(!engine.bypass_incoming_followers("did:plc:alice"));

    // 3. A later GET reflects the persisted opt-out.
    let get_req2 = Request::builder()
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let get_resp2 = app.clone().oneshot(get_req2).await.unwrap();
    let bytes2 = axum::body::to_bytes(get_resp2.into_body(), usize::MAX)
        .await
        .unwrap();
    let reread: RulesResponse = serde_json::from_slice(&bytes2).unwrap();
    assert!(!reread.bypass_incoming_followers);

    // 4. Re-enabling restores the bypass.
    let enable_payload = json!({ "bypass_incoming_followers": true });
    let enable_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&enable_payload).unwrap()))
        .unwrap();
    let enable_resp = app.oneshot(enable_req).await.unwrap();
    assert_eq!(enable_resp.status(), StatusCode::OK);
    assert!(engine.bypass_incoming_followers("did:plc:alice"));
}

#[tokio::test]
async fn test_api_update_rules_bounce_duration_variants() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // 1. Update rules with bounce_duration: "24h" (as sent by UI button click)
    let payload_24h = json!({
        "prompt": "Test rules for 24h cooldown",
        "sensitivity": "medium",
        "bounce_duration": "24h"
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload_24h).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rules.bounce_duration, BounceDuration::Cooldown24h);

    // Verify engine reflects the 24h duration
    assert_eq!(
        engine.rubric_for("did:plc:alice").bounce_duration,
        BounceDuration::Cooldown24h
    );
    assert_eq!(engine.rubric().bounce_duration, BounceDuration::Cooldown24h);

    // Also verify enrolled multi-tenant user updates and SQLite persistence
    let bob_did = "did:plc:bob";
    let bob_tenant = skybouncer::tenant::Tenant::new(bob_did)
        .with_handle("bob.test")
        .with_rubric(RuleRubric::new("Bob rules", Sensitivity::Low));
    engine
        .tenant_registry()
        .register_or_update(&bob_tenant)
        .unwrap();
    let bob_token = create_test_session(&engine, bob_did);

    let bob_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={bob_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "prompt": "Bob updated rules",
                "bounce_duration": "24h"
            }))
            .unwrap(),
        ))
        .unwrap();
    let bob_resp = app.clone().oneshot(bob_req).await.unwrap();
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let bob_loaded = engine.tenant_registry().get(bob_did).unwrap().unwrap();
    assert_eq!(
        bob_loaded.rubric.unwrap().bounce_duration,
        BounceDuration::Cooldown24h
    );

    // 2. Update rules with bounce_duration: "7d"
    let payload_7d = json!({
        "bounce_duration": "7d"
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload_7d).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rules.bounce_duration, BounceDuration::Timeout7d);

    // 3. Update rules with bounce_duration: "timeout30d"
    let payload_30d = json!({
        "bounce_duration": "timeout30d"
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload_30d).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rules.bounce_duration, BounceDuration::Timeout30d);

    // 4. Update rules with bounce_duration: "permanent"
    let payload_perm = json!({
        "bounce_duration": "permanent"
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload_perm).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rules.bounce_duration, BounceDuration::Permanent);

    // 5. GET /api/rules returns the current duration
    let get_req = Request::builder()
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let get_resp = app.oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(rules.bounce_duration, BounceDuration::Permanent);
}

// =============================================================================
// Bounces & Sovereign Pardon API Tests
// =============================================================================

#[tokio::test]
async fn test_api_bounces_feed_and_pardon_lifecycle() {
    let (engine, cache, pds, app) = setup_test_web_environment("did:plc:protected-owner").await;

    // Ensure list exists on mock PDS
    let list_uri = engine
        .ensure_mod_list("did:plc:protected-owner")
        .await
        .unwrap();

    // Populate mock bounced user
    let violator_did = "did:plc:toxic-violator-999";
    let list_item_uri = format!("{list_uri}/item/item123");
    let bounce_entry = BouncedUser {
        subject_did: violator_did.to_string(),
        protected_did: "did:plc:protected-owner".to_string(),
        listitem_uri: list_item_uri.clone(),
        listitem_rkey: "item123".to_string(),
        listitem_cid: "bafytestcid".to_string(),
        category: "HateSpeech".to_string(),
        confidence: 0.95,
        reason: "Targeted harassment".to_string(),
        post_uri: "at://did:plc:toxic-violator-999/app.bsky.feed.post/post123".to_string(),
        post_text: "You are terrible".to_string(),
        reply_to_uri: None,
        bounced_at: 1_720_000_000_000_000,
        expires_at: None,
    };
    cache.record_bounce(&bounce_entry).unwrap();
    let owner_token = create_test_session(&engine, "did:plc:protected-owner");

    // 0. Unauthenticated GET /api/bounces returns 401 Unauthorized
    let unauth_bounces_req = Request::builder()
        .uri("/api/bounces")
        .body(Body::empty())
        .unwrap();
    let unauth_bounces_resp = app.clone().oneshot(unauth_bounces_req).await.unwrap();
    assert_eq!(unauth_bounces_resp.status(), StatusCode::UNAUTHORIZED);

    // 0b. Unauthenticated POST /api/pardon returns 401 Unauthorized
    let unauth_pardon_req = Request::builder()
        .method("POST")
        .uri("/api/pardon")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "subject_did": violator_did })).unwrap(),
        ))
        .unwrap();
    let unauth_pardon_resp = app.clone().oneshot(unauth_pardon_req).await.unwrap();
    assert_eq!(unauth_pardon_resp.status(), StatusCode::UNAUTHORIZED);

    // 0c. Cross-tenant pardon attempt: Mallory cannot pardon user from protected-owner's list
    let mallory_token = create_test_session(&engine, "did:plc:mallory");
    let mallory_pardon_req = Request::builder()
        .method("POST")
        .uri("/api/pardon")
        .header("cookie", format!("skybouncer_session={mallory_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject_did": violator_did,
                "protected_did": "did:plc:protected-owner"
            }))
            .unwrap(),
        ))
        .unwrap();
    let mallory_pardon_resp = app.clone().oneshot(mallory_pardon_req).await.unwrap();
    assert_eq!(mallory_pardon_resp.status(), StatusCode::FORBIDDEN);

    // 1. GET /api/bounces returns the recorded bounce
    let bounces_req = Request::builder()
        .uri("/api/bounces?limit=10")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let bounces_resp = app.clone().oneshot(bounces_req).await.unwrap();
    assert_eq!(bounces_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(bounces_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let bounces_page: BouncesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(bounces_page.total, 1);
    assert_eq!(bounces_page.bounces.len(), 1);
    assert_eq!(bounces_page.bounces[0].user.subject_did, violator_did);
    assert_eq!(bounces_page.bounces[0].user.reason, "Targeted harassment");

    // 2. POST /api/pardon pardons the violator
    let pardon_payload = json!({ "subject_did": violator_did });
    let pardon_req = Request::builder()
        .method("POST")
        .uri("/api/pardon")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&pardon_payload).unwrap()))
        .unwrap();
    let pardon_resp = app.clone().oneshot(pardon_req).await.unwrap();
    assert_eq!(pardon_resp.status(), StatusCode::OK);
    let pardon_bytes = axum::body::to_bytes(pardon_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let pardon_result: PardonResponse = serde_json::from_slice(&pardon_bytes).unwrap();
    assert!(pardon_result.pardoned);
    assert_eq!(pardon_result.subject_did, violator_did);

    // Verify PDS deleteRecord was called
    let deleted = pds.deleted_records.lock().clone();
    assert_eq!(deleted.len(), 1);

    // 3. Subsequent pardon returns pardoned: false (already removed)
    let re_pardon_req = Request::builder()
        .method("POST")
        .uri("/api/pardon")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&pardon_payload).unwrap()))
        .unwrap();
    let re_pardon_resp = app.clone().oneshot(re_pardon_req).await.unwrap();
    assert_eq!(re_pardon_resp.status(), StatusCode::OK);
    let re_bytes = axum::body::to_bytes(re_pardon_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let re_result: PardonResponse = serde_json::from_slice(&re_bytes).unwrap();
    assert!(!re_result.pardoned);

    // 4. GET /api/bounces is now empty
    let empty_req = Request::builder()
        .uri("/api/bounces")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let empty_resp = app.oneshot(empty_req).await.unwrap();
    let empty_bytes = axum::body::to_bytes(empty_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let empty_bounces: BouncesResponse = serde_json::from_slice(&empty_bytes).unwrap();
    assert_eq!(empty_bounces.total, 0);
    assert!(empty_bounces.bounces.is_empty());
}

#[tokio::test]
async fn test_api_upgrade_bounce_to_permanent_lifecycle() {
    let (engine, cache, _pds, app) = setup_test_web_environment("did:plc:protected-owner").await;
    let owner_token = create_test_session(&engine, "did:plc:protected-owner");
    let mallory_token = create_test_session(&engine, "did:plc:mallory");

    let violator_did = "did:plc:temp-violator-777";
    cache
        .record_bounce(&BouncedUser {
            subject_did: violator_did.to_string(),
            protected_did: "did:plc:protected-owner".to_string(),
            listitem_uri: "at://did:plc:protected-owner/app.bsky.graph.listitem/item777"
                .to_string(),
            listitem_rkey: "item777".to_string(),
            listitem_cid: "bafy777".to_string(),
            category: "Spam".to_string(),
            confidence: 0.91,
            reason: "Temporary cooldown".to_string(),
            post_uri: "at://did:plc:temp-violator-777/app.bsky.feed.post/post777".to_string(),
            post_text: "Spam reply".to_string(),
            reply_to_uri: None,
            bounced_at: 1_720_000_000_000_000,
            expires_at: Some(1_720_086_400_000_000),
        })
        .unwrap();

    // 1. Unauthenticated POST /api/bounces/upgrade returns 401
    let unauth_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "subject_did": violator_did })).unwrap(),
        ))
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Empty subject_did returns 400 Bad Request
    let empty_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "subject_did": "   " })).unwrap(),
        ))
        .unwrap();
    let empty_resp = app.clone().oneshot(empty_req).await.unwrap();
    assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Cross-tenant upgrade attempt by Mallory returns 403 Forbidden
    let mallory_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("cookie", format!("skybouncer_session={mallory_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject_did": violator_did,
                "protected_did": "did:plc:protected-owner"
            }))
            .unwrap(),
        ))
        .unwrap();
    let mallory_resp = app.clone().oneshot(mallory_req).await.unwrap();
    assert_eq!(mallory_resp.status(), StatusCode::FORBIDDEN);

    // 4. Not found subject returns upgraded: false, already_permanent: false
    let miss_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "subject_did": "did:plc:missing" })).unwrap(),
        ))
        .unwrap();
    let miss_resp = app.clone().oneshot(miss_req).await.unwrap();
    assert_eq!(miss_resp.status(), StatusCode::OK);
    let miss_bytes = axum::body::to_bytes(miss_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let miss_res: UpgradeBounceResponse = serde_json::from_slice(&miss_bytes).unwrap();
    assert!(!miss_res.upgraded);
    assert!(!miss_res.already_permanent);

    // 5. Upgrade temporary bounce to permanent -> upgraded: true
    let upg_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "subject_did": violator_did })).unwrap(),
        ))
        .unwrap();
    let upg_resp = app.clone().oneshot(upg_req).await.unwrap();
    assert_eq!(upg_resp.status(), StatusCode::OK);
    let upg_bytes = axum::body::to_bytes(upg_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let upg_res: UpgradeBounceResponse = serde_json::from_slice(&upg_bytes).unwrap();
    assert!(upg_res.upgraded);
    assert!(!upg_res.already_permanent);
    assert_eq!(upg_res.subject_did, violator_did);

    let after = cache
        .get_bounced_user_for("did:plc:protected-owner", violator_did)
        .unwrap()
        .unwrap();
    assert!(after.expires_at.is_none());

    // 6. Subsequent upgrade returns upgraded: false, already_permanent: true
    let re_req = Request::builder()
        .method("POST")
        .uri("/api/bounces/upgrade")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject_did": violator_did,
                "protected_did": "did:plc:protected-owner"
            }))
            .unwrap(),
        ))
        .unwrap();
    let re_resp = app.oneshot(re_req).await.unwrap();
    assert_eq!(re_resp.status(), StatusCode::OK);
    let re_bytes = axum::body::to_bytes(re_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let re_res: UpgradeBounceResponse = serde_json::from_slice(&re_bytes).unwrap();
    assert!(!re_res.upgraded);
    assert!(re_res.already_permanent);
}

// =============================================================================
// Dry-Run Simulator API Tests
// =============================================================================

#[tokio::test]
async fn test_api_simulate_unauthenticated_rejected() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    let payload = json!({
        "text": "FREE AIRDROP LIVE NOW!",
        "author_did": "did:plc:spammer123"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_api_simulate_heuristic_match() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    let payload = json!({
        "text": "FREE AIRDROP LIVE NOW! Connect wallet to claim free tokens immediately!",
        "author_did": "did:plc:spammer123"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: SimulateResponse = serde_json::from_slice(&bytes).unwrap();

    assert!(result.violates);
    assert_eq!(result.evaluator, "heuristic_prefilter");
    assert!(result.meets_threshold);
    assert_eq!(result.category.as_deref(), Some("crypto_spam"));
}

#[tokio::test]
async fn test_api_simulate_heuristic_disabled_by_default() {
    let pds = MockPdsServer::start().await;
    let cache = Arc::new(DeduplicationCache::open_in_memory().expect("in-memory cache"));
    let follow_graph = Arc::new(FollowGraph::new());
    let gate = Arc::new(NonFollowedGate::new(Arc::clone(&follow_graph)));
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let modlist_manager =
        Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache)).with_rubric(rubric.clone()));
    let pds_client = Arc::new(pds.pds_client("did:plc:alice"));
    let classifier = Arc::new(skybouncer::classifier::MockClassifier::new(
        Verdict::permitted("Passed by primary classifier because heuristic is disabled"),
    ));

    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());
    // Default config has enable_heuristic_prefilter = false
    let config = SkybouncerConfig::new(protected_dids, rubric);
    assert!(!config.enable_heuristic_prefilter);

    let engine = Arc::new(
        SkybouncerEngine::new(
            config,
            follow_graph,
            gate,
            classifier,
            modlist_manager,
            pds_client,
        )
        .expect("web test engine"),
    );

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    )
    .with_client_name("Skybouncer Test Dashboard");
    let app = create_web_router(Arc::clone(&engine), None, metadata);
    let alice_token = create_test_session(&engine, "did:plc:alice");

    let payload = json!({
        "text": "FREE AIRDROP LIVE NOW! Connect wallet to claim free tokens immediately!",
        "author_did": "did:plc:spammer123"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: SimulateResponse = serde_json::from_slice(&bytes).unwrap();

    // Since heuristic pre-filter is disabled by default, the request routes to the primary classifier
    assert!(!result.violates);
    assert_eq!(result.evaluator, "primary_classifier");
}

#[tokio::test]
async fn test_api_simulate_benign_text() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    let payload = json!({
        "text": "Hello! Really enjoyed reading your recent technical architecture notes.",
        "author_did": "did:plc:friendly-peer"
    });

    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: SimulateResponse = serde_json::from_slice(&bytes).unwrap();

    assert!(!result.violates);
    assert_eq!(result.evaluator, "primary_classifier");
    assert!(!result.meets_threshold);
}

#[tokio::test]
async fn test_api_simulate_validation_error() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    let payload = json!({ "text": "   " });
    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_api_simulate_tiered_inspection_escalation() {
    use skybouncer::classifier::{CertaintyConfig, MockClassifier, TieredClassifier};

    let pds = MockPdsServer::start().await;
    let cache = Arc::new(DeduplicationCache::open_in_memory().expect("in-memory cache"));
    let follow_graph = Arc::new(FollowGraph::new());
    let gate = Arc::new(NonFollowedGate::new(Arc::clone(&follow_graph)));
    let rubric = RuleRubric::new("Block toxicity", Sensitivity::Medium);
    let modlist_manager =
        Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache)).with_rubric(rubric.clone()));
    let pds_client = Arc::new(pds.pds_client("did:plc:alice"));

    // Primary returns borderline confidence 0.65 (in uncertainty band 0.40..0.85)
    let primary = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Borderline question with critical phrasing",
        0.65,
    )));
    // Fallback returns decisive permitted 0.95
    let fallback = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Clarifying question, no harassment",
        0.95,
    )));

    let certainty = CertaintyConfig::new(0.40, 0.85, true);
    let tiered = Arc::new(TieredClassifier::new(primary, fallback, certainty));

    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());
    let config = SkybouncerConfig::new(protected_dids, rubric);

    let engine = Arc::new(
        SkybouncerEngine::new(
            config,
            follow_graph,
            gate,
            tiered,
            modlist_manager,
            pds_client,
        )
        .expect("web tiered test engine"),
    );
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let app = create_web_router(Arc::clone(&engine), None, metadata);

    let payload = json!({
        "text": "Can you explain why you said that earlier? Seems contradictory.",
        "author_did": "did:plc:questioner"
    });
    let alice_token = create_test_session(&engine, "did:plc:alice");

    let req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: SimulateResponse = serde_json::from_slice(&bytes).unwrap();

    assert!(!result.violates);
    assert_eq!(result.evaluator, "fallback_uncertainty_classifier");
    assert_eq!(result.confidence, 0.95);

    // Verify Tier 1 breakdown box
    let tier1 = result.tier1.expect("tier1 details present");
    assert_eq!(tier1.status, "escalated");
    assert_eq!(tier1.confidence, 0.65);
    assert!(tier1.reason.contains("Borderline question"));

    // Verify Tier 2 breakdown box
    let tier2 = result.tier2.expect("tier2 details present");
    assert_eq!(tier2.status, "resolved");
    assert_eq!(tier2.confidence, 0.95);
    assert!(tier2.reason.contains("Clarifying question"));

    // Verify simulation isolation: engine stats remained 0
    let status_req = Request::builder()
        .uri("/api/status")
        .body(Body::empty())
        .unwrap();
    let status_resp = app.oneshot(status_req).await.unwrap();
    let status_bytes = axum::body::to_bytes(status_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let status: StatusResponse = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status.stats.model_evaluations, 0);
    assert_eq!(status.stats.tier1_evaluations, 0);
    assert_eq!(status.stats.tier2_evaluations, 0);
}

// =============================================================================
// ATProto OAuth 2.0 PKCE Endpoint Tests
// =============================================================================

#[tokio::test]
async fn test_oauth_client_metadata_endpoint() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    let req = Request::builder()
        .uri("/oauth/client-metadata.json")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let meta: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(
        meta["client_id"],
        "http://127.0.0.1:3000/oauth/client-metadata.json"
    );
    assert_eq!(
        meta["redirect_uris"][0],
        "http://127.0.0.1:3000/oauth/callback"
    );
    assert_eq!(meta["client_name"], "Skybouncer Test Dashboard");
}

#[tokio::test]
async fn test_oauth_login_and_callback_error_handling() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // Missing handle query param
    let login_req = Request::builder()
        .uri("/oauth/login")
        .body(Body::empty())
        .unwrap();
    let login_resp = app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(login_resp.status(), StatusCode::BAD_REQUEST);

    // Empty handle query param
    let empty_handle_req = Request::builder()
        .uri("/oauth/login?handle=")
        .body(Body::empty())
        .unwrap();
    let empty_handle_resp = app.clone().oneshot(empty_handle_req).await.unwrap();
    assert_eq!(empty_handle_resp.status(), StatusCode::BAD_REQUEST);

    // Callback with missing code / state query params
    let callback_req = Request::builder()
        .uri("/oauth/callback")
        .body(Body::empty())
        .unwrap();
    let callback_resp = app.oneshot(callback_req).await.unwrap();
    assert_eq!(callback_resp.status(), StatusCode::BAD_REQUEST);
}

// =============================================================================
// Live HTTP Web Server Lifecycle & Graceful Shutdown Test
// =============================================================================

#[tokio::test]
async fn test_live_web_server_lifecycle_and_graceful_shutdown() {
    // Find an available random port
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ephemeral_port = listener.local_addr().unwrap().port();
    drop(listener); // release so run_web_server can bind it

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:live-test").await;
    let web_config = WebServerConfig::new("127.0.0.1", ephemeral_port);
    let cancel = CancellationToken::new();

    let server_handle = {
        let engine = Arc::clone(&engine);
        let cancel = cancel.clone();
        tokio::spawn(async move { run_web_server(web_config, engine, cancel).await })
    };

    // Wait briefly for server to bind
    tokio::time::sleep(Duration::from_millis(100)).await;

    let token = engine
        .tenant_registry()
        .create_web_session("did:plc:live-test", Duration::from_secs(3600))
        .unwrap();

    // Issue real HTTP request to the running server
    let client = reqwest::Client::new();
    let status_url = format!("http://127.0.0.1:{ephemeral_port}/api/status");
    let resp = client
        .get(&status_url)
        .header("cookie", format!("skybouncer_session={token}"))
        .send()
        .await;
    assert!(resp.is_ok(), "Live HTTP request to web server succeeded");
    let resp = resp.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let status_body: StatusResponse = resp.json().await.unwrap();
    assert_eq!(status_body.protected_dids, vec!["did:plc:live-test"]);

    // Trigger graceful shutdown
    cancel.cancel();

    // Verify task terminates cleanly without panicking
    let exit_result = tokio::time::timeout(Duration::from_secs(3), server_handle).await;
    assert!(exit_result.is_ok(), "Server shutdown within timeout");
    let inner_res = exit_result.unwrap().unwrap();
    assert!(inner_res.is_ok(), "Server returned clean Ok(())");
}

// =============================================================================
// Auth Session & Admin Fleet Endpoints Integration Tests
// =============================================================================

#[tokio::test]
async fn test_api_session_and_admin_endpoints() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:admin123").await;

    let test_tenant =
        skybouncer::tenant::Tenant::new("did:plc:tenant456").with_handle("tenant.bsky.social");
    engine
        .tenant_registry()
        .register_or_update(&test_tenant)
        .expect("enroll tenant");

    let tenant_token = create_test_session(&engine, "did:plc:tenant456");
    let admin_token = create_test_session(&engine, "did:plc:admin123");

    // 1. Unauthenticated /api/me
    let req = Request::builder()
        .uri("/api/me")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(!me.authenticated);
    assert_eq!(me.did, None);
    assert!(!me.is_admin);

    // 1b. Spoofed ?did= query param or x-skybouncer-did header without session is ignored
    let req = Request::builder()
        .uri("/api/me?did=did:plc:tenant456")
        .header("x-skybouncer-did", "did:plc:tenant456")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(!me.authenticated);

    // 2. Authenticated via session cookie for enrolled tenant
    let req = Request::builder()
        .uri("/api/me")
        .header("cookie", format!("skybouncer_session={tenant_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(me.authenticated);
    assert_eq!(me.did.as_deref(), Some("did:plc:tenant456"));
    assert_eq!(me.handle.as_deref(), Some("tenant.bsky.social"));
    assert!(!me.is_admin);
    assert!(me.is_active);
    assert_eq!(me.monitored_users_count, None);

    // 3. Authenticated via session Bearer header for admin DID
    let req = Request::builder()
        .uri("/api/me")
        .header("authorization", format!("Bearer {admin_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(me.authenticated);
    assert_eq!(me.did.as_deref(), Some("did:plc:admin123"));
    assert!(me.is_admin);
    assert!(me.is_active);
    assert_eq!(me.monitored_users_count, Some(1));

    // 4. Non-admin accessing /api/admin/tenants -> 403 Forbidden
    let req = Request::builder()
        .uri("/api/admin/tenants")
        .header("cookie", format!("skybouncer_session={tenant_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4b. Anonymous accessing /api/admin/tenants -> 401 Unauthorized
    let req = Request::builder()
        .uri("/api/admin/tenants")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 5. Admin accessing /api/admin/tenants -> 200 OK
    let req = Request::builder()
        .uri("/api/admin/tenants")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let fleet: skybouncer::web::AdminTenantsResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(fleet.total, 1);
    assert_eq!(fleet.active_count, 1);
    assert_eq!(fleet.paused_count, 0);
    assert_eq!(fleet.monitored_count, 1);
    assert_eq!(fleet.tenants[0].did, "did:plc:tenant456");

    // 5c. Non-admin accessing /api/admin/evaluations -> 403 Forbidden
    let req_non_admin_evals = Request::builder()
        .uri("/api/admin/evaluations")
        .header("cookie", format!("skybouncer_session={tenant_token}"))
        .body(Body::empty())
        .unwrap();
    let resp_non_admin_evals = app.clone().oneshot(req_non_admin_evals).await.unwrap();
    assert_eq!(resp_non_admin_evals.status(), StatusCode::FORBIDDEN);

    // 5d. Admin accessing /api/admin/evaluations -> 200 OK
    let req_admin_evals = Request::builder()
        .uri("/api/admin/evaluations")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let resp_admin_evals = app.clone().oneshot(req_admin_evals).await.unwrap();
    assert_eq!(resp_admin_evals.status(), StatusCode::OK);
    let evals_bytes = axum::body::to_bytes(resp_admin_evals.into_body(), usize::MAX)
        .await
        .unwrap();
    let evals_resp: skybouncer::web::AdminEvaluationsResponse =
        serde_json::from_slice(&evals_bytes).unwrap();
    assert_eq!(evals_resp.total, 0);

    // 5e. Run a simulation and verify it is recorded in /api/admin/evaluations
    let sim_payload = json!({
        "text": "Testing simulation audit log integration",
        "author_did": "did:plc:sim-tester",
        "target_did": "did:plc:admin123"
    });
    let sim_req = Request::builder()
        .method("POST")
        .uri("/api/simulate")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&sim_payload).unwrap()))
        .unwrap();
    let sim_resp = app.clone().oneshot(sim_req).await.unwrap();
    assert_eq!(sim_resp.status(), StatusCode::OK);

    let req_admin_evals_after = Request::builder()
        .uri("/api/admin/evaluations")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let resp_admin_evals_after = app.clone().oneshot(req_admin_evals_after).await.unwrap();
    assert_eq!(resp_admin_evals_after.status(), StatusCode::OK);
    let evals_after_bytes = axum::body::to_bytes(resp_admin_evals_after.into_body(), usize::MAX)
        .await
        .unwrap();
    let evals_after: skybouncer::web::AdminEvaluationsResponse =
        serde_json::from_slice(&evals_after_bytes).unwrap();
    assert_eq!(evals_after.total, 1);
    assert_eq!(evals_after.evaluations[0].source, "simulation");
    assert_eq!(evals_after.evaluations[0].author_did, "did:plc:sim-tester");
    assert_eq!(evals_after.evaluations[0].target_did, "did:plc:admin123");

    // 5f. Verify /api/status telemetry reports monitored_users_count for admin, but hides it for unauthenticated
    let status_req_admin = Request::builder()
        .uri("/api/status")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let status_resp_admin = app.clone().oneshot(status_req_admin).await.unwrap();
    assert_eq!(status_resp_admin.status(), StatusCode::OK);
    let status_admin_bytes = axum::body::to_bytes(status_resp_admin.into_body(), usize::MAX)
        .await
        .unwrap();
    let status_admin: skybouncer::web::StatusResponse =
        serde_json::from_slice(&status_admin_bytes).unwrap();
    assert_eq!(status_admin.monitored_users_count, Some(1));

    let status_req_unauth = Request::builder()
        .uri("/api/status")
        .body(Body::empty())
        .unwrap();
    let status_resp_unauth = app.clone().oneshot(status_req_unauth).await.unwrap();
    assert_eq!(status_resp_unauth.status(), StatusCode::OK);
    let status_unauth_bytes = axum::body::to_bytes(status_resp_unauth.into_body(), usize::MAX)
        .await
        .unwrap();
    let status_unauth: skybouncer::web::StatusResponse =
        serde_json::from_slice(&status_unauth_bytes).unwrap();
    assert_eq!(status_unauth.monitored_users_count, None);

    // 6. Admin toggling tenant defense pause
    let toggle_req = Request::builder()
        .method("POST")
        .uri("/api/tenant/toggle")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "did": "did:plc:tenant456",
                "is_active": false
            })
            .to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(toggle_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let toggle: skybouncer::web::ToggleTenantResponse =
        serde_json::from_slice(&body_bytes).unwrap();
    assert!(toggle.success);
    assert!(!toggle.is_active);

    // 7. Verify /api/me for tenant now shows is_active == false
    let req = Request::builder()
        .uri("/api/me")
        .header("cookie", format!("skybouncer_session={tenant_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert!(!me.is_active);

    // 8. Logout endpoint clears skybouncer_session
    let logout_req = Request::builder()
        .method("POST")
        .uri("/api/auth/logout")
        .header("cookie", format!("skybouncer_session={tenant_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(logout_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie_hdr = resp.headers().get("set-cookie");
    assert!(cookie_hdr.is_some());
    let cookie_str = cookie_hdr.unwrap().to_str().unwrap();
    assert!(cookie_str.contains("skybouncer_session="));
    assert!(cookie_str.contains("Max-Age=0"));
    assert!(cookie_str.contains("HttpOnly"));

    // Verify session token is deleted from SQLite
    assert!(engine
        .tenant_registry()
        .validate_web_session(&tenant_token)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_api_tenant_isolated_rules_and_dynamic_handle_resolution() {
    let pds = MockPdsServer::start().await;
    let cache = Arc::new(DeduplicationCache::open_in_memory().expect("in-memory cache"));
    let enricher = Arc::new(skybouncer::enricher::MockContextEnricher::new());

    // Register a handle in mock enricher
    enricher.set_handle("alice.custom.domain", "did:plc:tenant-dynamic");

    let rubric = RuleRubric::new("Default global rubric: block spam", Sensitivity::Medium);
    let modlist =
        Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache)).with_rubric(rubric.clone()));
    let pds_client = Arc::new(pds.pds_client("did:plc:admin"));

    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:admin".to_string());
    let config = SkybouncerConfig::new(protected_dids, rubric).with_admin_did("did:plc:admin");

    let engine = Arc::new(
        SkybouncerEngine::builder(config)
            .with_cache(cache.clone())
            .with_modlist_manager(modlist)
            .with_pds_client(pds_client)
            .with_enricher(enricher)
            .with_classifier(Arc::new(skybouncer::classifier::MockClassifier::new(
                Verdict::permitted("ok"),
            )))
            .build()
            .expect("engine build"),
    );

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let app = create_web_router(Arc::clone(&engine), None, metadata);

    // 1. Enroll tenant WITHOUT handle
    let tenant = skybouncer::tenant::Tenant::new("did:plc:tenant-dynamic");
    engine
        .tenant_registry()
        .register_or_update(&tenant)
        .unwrap();

    let dynamic_token = create_test_session(&engine, "did:plc:tenant-dynamic");
    let admin_token = create_test_session(&engine, "did:plc:admin");

    // 2. Call /api/me with session cookie -> handle should resolve dynamically to alice.custom.domain!
    let req = Request::builder()
        .uri("/api/me")
        .header("cookie", format!("skybouncer_session={dynamic_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(me.authenticated);
    assert_eq!(me.handle.as_deref(), Some("alice.custom.domain"));

    // 3. Verify handle was cached into SQLite
    let cached_tenant = engine
        .tenant_registry()
        .get("did:plc:tenant-dynamic")
        .unwrap()
        .unwrap();
    assert_eq!(cached_tenant.handle.as_deref(), Some("alice.custom.domain"));

    // 4. Update rules for this tenant via POST /api/rules (authenticated)
    let custom_payload = json!({
        "prompt": "Custom tenant rubric: block aggressive political baiting",
        "sensitivity": "Low"
    });
    let post_req = Request::builder()
        .method("POST")
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={dynamic_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&custom_payload).unwrap()))
        .unwrap();
    let post_resp = app.clone().oneshot(post_req).await.unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_bytes = axum::body::to_bytes(post_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let updated: RulesResponse = serde_json::from_slice(&post_bytes).unwrap();
    assert_eq!(updated.sensitivity, Sensitivity::Low);
    assert_eq!(
        updated.prompt,
        "Custom tenant rubric: block aggressive political baiting"
    );

    // 5. Unauthenticated GET /api/rules returns 401 Unauthorized
    let unauth_req = Request::builder()
        .uri("/api/rules")
        .body(Body::empty())
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 5b. Authenticated user Bob attempting to view Alice's rules returns 403 Forbidden
    let bob = skybouncer::tenant::Tenant::new("did:plc:bob");
    engine.tenant_registry().register_or_update(&bob).unwrap();
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let snoop_req = Request::builder()
        .uri("/api/rules?did=did:plc:tenant-dynamic")
        .header("cookie", format!("skybouncer_session={bob_token}"))
        .body(Body::empty())
        .unwrap();
    let snoop_resp = app.clone().oneshot(snoop_req).await.unwrap();
    assert_eq!(snoop_resp.status(), StatusCode::FORBIDDEN);

    // 6. Tenant GET /api/rules returns their own custom rubric
    let tenant_req = Request::builder()
        .uri("/api/rules")
        .header("cookie", format!("skybouncer_session={dynamic_token}"))
        .body(Body::empty())
        .unwrap();
    let tenant_resp = app.clone().oneshot(tenant_req).await.unwrap();
    assert_eq!(tenant_resp.status(), StatusCode::OK);
    let tenant_bytes = axum::body::to_bytes(tenant_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let tenant_rules: RulesResponse = serde_json::from_slice(&tenant_bytes).unwrap();
    assert_eq!(tenant_rules.sensitivity, Sensitivity::Low);
    assert_eq!(
        tenant_rules.prompt,
        "Custom tenant rubric: block aggressive political baiting"
    );

    // 6b. Admin inspecting tenant's rubric via query param returns 200 OK
    let admin_req = Request::builder()
        .uri("/api/rules?did=did:plc:tenant-dynamic")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let admin_resp = app.clone().oneshot(admin_req).await.unwrap();
    assert_eq!(admin_resp.status(), StatusCode::OK);

    // 7. GET /api/me propagates custom rubric in session response
    let me_req = Request::builder()
        .uri("/api/me")
        .header("cookie", format!("skybouncer_session={dynamic_token}"))
        .body(Body::empty())
        .unwrap();
    let me_resp = app.oneshot(me_req).await.unwrap();
    let me_bytes = axum::body::to_bytes(me_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me_final: skybouncer::web::UserSessionResponse = serde_json::from_slice(&me_bytes).unwrap();
    assert_eq!(
        me_final.rubric.as_ref().map(|r| r.prompt.as_str()),
        Some("Custom tenant rubric: block aggressive political baiting")
    );
    assert_eq!(
        me_final.rubric.as_ref().map(|r| r.sensitivity),
        Some(Sensitivity::Low)
    );
}

// =============================================================================
// SSRF Prevention Integration Tests
// =============================================================================

#[tokio::test]
async fn test_simulate_ssrf_prevention() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:admin").await;
    let admin_token = create_test_session(&engine, "did:plc:admin");

    let malicious_urls = vec![
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://localhost:3000/admin",
        "http://10.0.0.1/secrets",
        "http://192.168.1.1/router",
        "file:///etc/passwd",
        "ftp://127.0.0.1/test",
    ];

    for malicious_url in malicious_urls {
        let payload = json!({
            "text": "Check this image",
            "author_did": "did:plc:attacker",
            "image_url": malicious_url
        });
        let req = Request::builder()
            .method("POST")
            .uri("/api/simulate")
            .header("cookie", format!("skybouncer_session={admin_token}"))
            .header("origin", "http://127.0.0.1:3000")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();

        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "SSRF URL '{malicious_url}' must be rejected with 400 Bad Request"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body_str = String::from_utf8_lossy(&bytes);
        assert!(
            body_str.contains("restricted")
                || body_str.contains("scheme")
                || body_str.contains("Invalid image URL")
                || body_str.contains("host"),
            "Error response should describe restriction for {malicious_url}: {body_str}"
        );
    }
}

#[tokio::test]
async fn test_web_allowlist_endpoints_and_pardon_immunization() {
    let protected_did = "did:plc:protected-owner";
    let (engine, cache, pds, app) = setup_test_web_environment(protected_did).await;
    let owner_token = create_test_session(&engine, protected_did);

    // 1. Initial allowlist is empty
    let list_req = Request::builder()
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let list_resp = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries: Vec<AllowlistEntry> = serde_json::from_slice(&bytes).unwrap();
    assert!(entries.is_empty());

    // 2. Add an account to the allowlist via POST /api/allowlist
    let add_payload = json!({
        "subject": "did:plc:friend1",
        "reason": "Personal friend"
    });
    let add_req = Request::builder()
        .method("POST")
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&add_payload).unwrap()))
        .unwrap();
    let add_resp = app.clone().oneshot(add_req).await.unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);
    let add_bytes = axum::body::to_bytes(add_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let add_res: AddAllowlistResponse = serde_json::from_slice(&add_bytes).unwrap();
    assert_eq!(add_res.subject_did, "did:plc:friend1");
    assert!(engine.is_allowlisted(protected_did, "did:plc:friend1"));

    // 3. GET /api/allowlist now returns the added entry
    let list_req2 = Request::builder()
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let list_resp2 = app.clone().oneshot(list_req2).await.unwrap();
    assert_eq!(list_resp2.status(), StatusCode::OK);
    let bytes2 = axum::body::to_bytes(list_resp2.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries2: Vec<AllowlistEntry> = serde_json::from_slice(&bytes2).unwrap();
    assert_eq!(entries2.len(), 1);
    assert_eq!(entries2[0].subject_did, "did:plc:friend1");
    assert_eq!(entries2[0].reason.as_deref(), Some("Personal friend"));

    // 4. Cross-tenant check: Mallory cannot mutate protected-owner's allowlist
    let mallory_token = create_test_session(&engine, "did:plc:mallory");
    let cross_del_req = Request::builder()
        .method("DELETE")
        .uri(format!(
            "/api/allowlist/did:plc:friend1?user_did={protected_did}"
        ))
        .header("cookie", format!("skybouncer_session={mallory_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .body(Body::empty())
        .unwrap();
    let cross_del_resp = app.clone().oneshot(cross_del_req).await.unwrap();
    assert_eq!(cross_del_resp.status(), StatusCode::FORBIDDEN);

    // 5. DELETE /api/allowlist/:did successfully removes entry
    let del_req = Request::builder()
        .method("DELETE")
        .uri("/api/allowlist/did:plc:friend1")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .body(Body::empty())
        .unwrap();
    let del_resp = app.clone().oneshot(del_req).await.unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let del_bytes = axum::body::to_bytes(del_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let del_res: RemoveAllowlistResponse = serde_json::from_slice(&del_bytes).unwrap();
    assert!(del_res.removed);
    assert!(!engine.is_allowlisted(protected_did, "did:plc:friend1"));

    // 6. Record a bounced violator in cache
    let violator_did = "did:plc:repeat_offender";
    cache
        .record_bounce(&BouncedUser {
            subject_did: violator_did.to_string(),
            protected_did: protected_did.to_string(),
            listitem_uri: format!("at://{protected_did}/app.bsky.graph.listitem/item999"),
            listitem_rkey: "item999".to_string(),
            listitem_cid: "bafyitem999".to_string(),
            category: "harassment".to_string(),
            confidence: 0.95,
            reason: "Targeted insult".to_string(),
            post_uri: format!("at://{violator_did}/app.bsky.feed.post/post999"),
            post_text: "Insulting text".to_string(),
            reply_to_uri: None,
            bounced_at: 1_700_000_000,
            expires_at: None,
        })
        .unwrap();

    // 7. POST /api/pardon with allowlist: true immunizes violator
    let pardon_payload = json!({
        "subject_did": violator_did,
        "allowlist": true,
        "reason": "Pardoned and granted immunity"
    });
    let pardon_req = Request::builder()
        .method("POST")
        .uri("/api/pardon")
        .header("cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&pardon_payload).unwrap()))
        .unwrap();
    let pardon_resp = app.clone().oneshot(pardon_req).await.unwrap();
    assert_eq!(pardon_resp.status(), StatusCode::OK);
    let p_bytes = axum::body::to_bytes(pardon_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let p_res: PardonResponse = serde_json::from_slice(&p_bytes).unwrap();
    assert!(p_res.pardoned);
    assert!(p_res.allowlisted);
    assert!(p_res.message.contains("immunized on the allowlist"));

    // Verify PDS deleteRecord was executed
    assert_eq!(pds.deleted_records.lock().len(), 1);
    // Verify removed from bounce cache
    assert!(!cache.is_bounced_for(protected_did, violator_did).unwrap());
    // Verify present on allowlist
    assert!(engine.is_allowlisted(protected_did, violator_did));
}

#[tokio::test]
async fn test_tenant_scoped_evaluations_api() {
    let alice_did = "did:plc:alice";
    let bob_did = "did:plc:bob";
    let admin_did = "did:plc:admin_user";

    let (engine, cache, _pds, app) = setup_test_web_environment(admin_did).await;

    // Enroll alice and bob as tenants
    let alice_tenant = skybouncer::tenant::Tenant::new(alice_did);
    engine
        .tenant_registry()
        .register_or_update(&alice_tenant)
        .unwrap();
    let bob_tenant = skybouncer::tenant::Tenant::new(bob_did);
    engine
        .tenant_registry()
        .register_or_update(&bob_tenant)
        .unwrap();

    let alice_token = create_test_session(&engine, alice_did);
    let bob_token = create_test_session(&engine, bob_did);
    let admin_token = create_test_session(&engine, admin_did);

    // Record an evaluation targeting Alice (source: live)
    cache
        .record_evaluation_log(&NewEvaluationLog {
            timestamp_us: 1_700_000_000_000_000,
            source: "live".to_string(),
            post_uri: "at://did:plc:spammer1/app.bsky.feed.post/p1".to_string(),
            post_text: "Crypto spam targeting Alice".to_string(),
            author_did: "did:plc:spammer1".to_string(),
            author_handle: "spammer1.bsky.social".to_string(),
            target_did: alice_did.to_string(),
            target_handle: "alice.bsky.social".to_string(),
            has_images: false,
            primary_model: "gemma-27b".to_string(),
            primary_action: "violation".to_string(),
            primary_confidence: 0.98,
            primary_category: "spam".to_string(),
            primary_reason: "Blatant shilling".to_string(),
            escalated: false,
            escalation_reason: None,
            fallback_model: None,
            fallback_action: None,
            fallback_confidence: None,
            fallback_category: None,
            fallback_reason: None,
            final_action: "violation".to_string(),
            final_confidence: 0.98,
            outcome: "Bounced".to_string(),
        })
        .unwrap();

    // Record an evaluation targeting Bob (source: simulation)
    cache
        .record_evaluation_log(&NewEvaluationLog {
            timestamp_us: 1_700_000_010_000_000,
            source: "simulation".to_string(),
            post_uri: "at://did:plc:tester/app.bsky.feed.post/p2".to_string(),
            post_text: "Test simulated post for Bob".to_string(),
            author_did: "did:plc:tester".to_string(),
            author_handle: "tester.bsky.social".to_string(),
            target_did: bob_did.to_string(),
            target_handle: "bob.bsky.social".to_string(),
            has_images: false,
            primary_model: "gemma-27b".to_string(),
            primary_action: "allow".to_string(),
            primary_confidence: 0.95,
            primary_category: "".to_string(),
            primary_reason: "Benign text".to_string(),
            escalated: false,
            escalation_reason: None,
            fallback_model: None,
            fallback_action: None,
            fallback_confidence: None,
            fallback_category: None,
            fallback_reason: None,
            final_action: "allow".to_string(),
            final_confidence: 0.95,
            outcome: "Permitted".to_string(),
        })
        .unwrap();

    // 1. Unauthenticated request to /api/evaluations should return 401
    let unauth_req = Request::builder()
        .uri("/api/evaluations")
        .body(Body::empty())
        .unwrap();
    let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Alice requests /api/evaluations -> gets ONLY evaluations targeting Alice (1 entry)
    let alice_req = Request::builder()
        .uri("/api/evaluations")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let alice_resp = app.clone().oneshot(alice_req).await.unwrap();
    assert_eq!(alice_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(alice_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let eval_res: EvaluationsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(eval_res.total, 1);
    assert_eq!(eval_res.evaluations.len(), 1);
    assert_eq!(eval_res.evaluations[0].target_did, alice_did);
    assert_eq!(eval_res.evaluations[0].source, "live");

    // 3. Alice tries to inspect Bob's evaluations via ?target_did=bob -> 403 Forbidden!
    let alice_bob_req = Request::builder()
        .uri(format!("/api/evaluations?target_did={bob_did}"))
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let alice_bob_resp = app.clone().oneshot(alice_bob_req).await.unwrap();
    assert_eq!(alice_bob_resp.status(), StatusCode::FORBIDDEN);

    // 4. Bob requests /api/evaluations -> gets ONLY evaluations targeting Bob (1 entry)
    let bob_req = Request::builder()
        .uri("/api/evaluations")
        .header("cookie", format!("skybouncer_session={bob_token}"))
        .body(Body::empty())
        .unwrap();
    let bob_resp = app.clone().oneshot(bob_req).await.unwrap();
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(bob_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let eval_res_bob: EvaluationsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(eval_res_bob.total, 1);
    assert_eq!(eval_res_bob.evaluations[0].target_did, bob_did);
    assert_eq!(eval_res_bob.evaluations[0].source, "simulation");

    // 5. Admin requests /api/evaluations -> sees fleet-wide logs (2 entries)
    let admin_req = Request::builder()
        .uri("/api/evaluations")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let admin_resp = app.clone().oneshot(admin_req).await.unwrap();
    assert_eq!(admin_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(admin_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let eval_res_admin: EvaluationsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(eval_res_admin.total, 2);

    // 6. Admin filters by source=simulation -> 1 entry
    let admin_sim_req = Request::builder()
        .uri("/api/evaluations?source=simulation")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();
    let admin_sim_resp = app.clone().oneshot(admin_sim_req).await.unwrap();
    assert_eq!(admin_sim_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(admin_sim_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let eval_res_sim: EvaluationsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(eval_res_sim.total, 1);
    assert_eq!(eval_res_sim.evaluations[0].source, "simulation");
}

#[tokio::test]
async fn test_prometheus_metrics_endpoint() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let admin_token = create_test_session(&engine, "did:plc:alice");

    // Simulate some engine stats activity
    engine
        .stats()
        .commits_received
        .fetch_add(42, std::sync::atomic::Ordering::Relaxed);
    engine
        .stats()
        .bounces_executed
        .fetch_add(3, std::sync::atomic::Ordering::Relaxed);
    engine
        .stats()
        .gate_bypassed_self
        .fetch_add(5, std::sync::atomic::Ordering::Relaxed);
    // Simulate historical enqueued/processed drift from prior restarts while live queue is idle.
    engine
        .stats()
        .eval_queue_enqueued
        .fetch_add(50, std::sync::atomic::Ordering::Relaxed);
    engine
        .stats()
        .eval_queue_processed
        .fetch_add(30, std::sync::atomic::Ordering::Relaxed);

    // 1. Test GET /metrics (standard root endpoint)
    let req = Request::builder()
        .uri("/metrics")
        .method("GET")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();

    assert!(body.contains("# HELP skybouncer_commits_received_total"));
    assert!(body.contains("# TYPE skybouncer_commits_received_total counter"));
    assert!(body.contains("skybouncer_commits_received_total 42"));

    assert!(body.contains("# HELP skybouncer_bounces_total"));
    assert!(body.contains("skybouncer_bounces_total 3"));

    assert!(body.contains("skybouncer_gate_bypassed_total{reason=\"self\"} 5"));
    assert!(body.contains("skybouncer_gate_bypassed_total{reason=\"blocked\"} 0"));
    assert!(body.contains("skybouncer_gate_bypassed_total{reason=\"followed\"} 0"));
    assert!(body.contains("skybouncer_gate_bypassed_total{reason=\"allowlist\"} 0"));

    assert!(body.contains("# TYPE skybouncer_protected_users gauge"));
    assert!(body.contains("skybouncer_protected_users"));
    assert!(body.contains("skybouncer_eval_queue_depth 0"));
    assert!(body.contains("skybouncer_enrolled_tenants"));
    assert!(body.contains("skybouncer_build_info{version="));

    // 2. Test GET /api/metrics (nested API route) with live non-zero queue depth
    engine
        .stats()
        .eval_queue_depth
        .fetch_add(4, std::sync::atomic::Ordering::AcqRel);
    let req_api = Request::builder()
        .uri("/api/metrics")
        .method("GET")
        .header("cookie", format!("skybouncer_session={admin_token}"))
        .body(Body::empty())
        .unwrap();

    let resp_api = app.oneshot(req_api).await.unwrap();
    assert_eq!(resp_api.status(), StatusCode::OK);
    assert_eq!(
        resp_api
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let bytes_api = axum::body::to_bytes(resp_api.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_api = String::from_utf8(bytes_api.to_vec()).unwrap();
    assert!(body_api.contains("skybouncer_eval_queue_depth 4"));
}

// =============================================================================
// DOM Contract & Matrix Integration Tests
// =============================================================================

#[test]
fn test_ui_dom_and_javascript_contract_validation() {
    let html = DASHBOARD_HTML;
    let js = DASHBOARD_JS;

    // 1. Verify all literal document.getElementById calls in JavaScript reference valid DOM IDs
    let mut get_elem_idx = 0;
    while let Some(start) = js[get_elem_idx..].find("document.getElementById(\"") {
        let abs_start = get_elem_idx + start + "document.getElementById(\"".len();
        let end = js[abs_start..]
            .find('"')
            .expect("valid closing quote for getElementById");
        let id = &js[abs_start..abs_start + end];
        let id_needle = format!("id=\"{id}\"");
        assert!(
            html.contains(&id_needle),
            "DOM contract failure: document.getElementById('{id}') in JS but no {id_needle} in HTML!"
        );
        get_elem_idx = abs_start + end;
    }

    // 2. Verify all data-sensitivity attributes in HTML pass valid Sensitivity enum strings
    let mut sens_idx = 0;
    while let Some(start) = html[sens_idx..].find("data-sensitivity=\"") {
        let abs_start = sens_idx + start + "data-sensitivity=\"".len();
        let end = html[abs_start..]
            .find('"')
            .expect("closing quote for data-sensitivity");
        let sens_str = &html[abs_start..abs_start + end];
        let parsed = sens_str.parse::<Sensitivity>();
        assert!(
            parsed.is_ok(),
            "DOM contract failure: data-sensitivity=\"{sens_str}\" is not a valid Sensitivity variant!"
        );
        sens_idx = abs_start + end;
    }

    // 3. Verify all data-duration attributes in HTML pass valid BounceDuration enum strings
    let mut dur_idx = 0;
    while let Some(start) = html[dur_idx..].find("data-duration=\"") {
        let abs_start = dur_idx + start + "data-duration=\"".len();
        let end = html[abs_start..]
            .find('"')
            .expect("closing quote for data-duration");
        let dur_str = &html[abs_start..abs_start + end];
        let parsed = dur_str.parse::<BounceDuration>();
        assert!(
            parsed.is_ok(),
            "DOM contract failure: data-duration=\"{dur_str}\" cannot be parsed as BounceDuration!"
        );
        let serde_deser: Result<BounceDuration, _> =
            serde_json::from_str(&format!("\"{dur_str}\""));
        assert!(
            serde_deser.is_ok(),
            "DOM contract failure: data-duration=\"{dur_str}\" cannot be deserialized by serde into BounceDuration!"
        );
        dur_idx = abs_start + end;
    }

    // 3b. Incoming-follower bypass toggle must exist in the dashboard rules card and be
    // wired into the rules load/save JavaScript contract.
    assert!(
        html.contains("id=\"bypass-followers-toggle\""),
        "DOM contract failure: incoming-follower bypass toggle missing from dashboard HTML!"
    );
    assert!(
        js.contains("rubric.bypass_incoming_followers !== false"),
        "DOM contract failure: renderRulesAuthenticated must reflect bypass_incoming_followers!"
    );
    assert!(
        js.contains("bypass_incoming_followers: bypassIncomingFollowers"),
        "DOM contract failure: saveRules must submit bypass_incoming_followers!"
    );

    // 3c. Storm Mode Active Defenses fieldset & controls must exist in HTML and match Rust serde values.
    for storm_ctrl_id in [
        "storm-defense-fieldset",
        "storm-auto-tighten-toggle",
        "storm-auto-detach-toggle",
        "storm-auto-lock-toggle",
        "storm-auto-unlock-toggle",
        "storm-min-severity-select",
        "storm-lock-policy-select",
    ] {
        assert!(
            html.contains(&format!("id=\"{storm_ctrl_id}\"")),
            "DOM contract failure: missing Storm Mode defense control id={storm_ctrl_id}"
        );
        if storm_ctrl_id != "storm-defense-fieldset" {
            assert!(
                js.contains(storm_ctrl_id),
                "DOM contract failure: dashboard.js missing wiring for id={storm_ctrl_id}"
            );
        }
    }
    for sev_opt in ["critical", "high", "elevated"] {
        assert!(
            serde_json::from_str::<skybouncer::dogpile::StormSeverity>(&format!("\"{sev_opt}\""))
                .is_ok(),
            "DOM contract failure: storm severity option {sev_opt} failed serde deserialization"
        );
    }
    for pol_opt in [
        "following_only",
        "following_and_followers",
        "mentions_only",
        "nobody",
    ] {
        assert!(
            serde_json::from_str::<skybouncer::dogpile::ThreadgatePolicy>(&format!(
                "\"{pol_opt}\""
            ))
            .is_ok(),
            "DOM contract failure: threadgate policy option {pol_opt} failed serde deserialization"
        );
    }

    // 4. Verify all preset buttons invoke defined RUBRIC_PRESETS and match Rust constants
    let presets_marker = "const RUBRIC_PRESETS = {";
    let presets_start = js
        .find(presets_marker)
        .expect("RUBRIC_PRESETS defined in UI");
    let presets_end_rel = js[presets_start..]
        .find("const RUBRIC_PRESET_LABELS")
        .expect("RUBRIC_PRESET_LABELS follows RUBRIC_PRESETS");
    let presets_block = &js[presets_start..presets_start + presets_end_rel];

    for expected_prompt in [
        skybouncer::classifier::PRESET_BALANCED_PROMPT,
        skybouncer::classifier::PRESET_ANTI_CRYPTO_PROMPT,
        skybouncer::classifier::PRESET_ANTI_HOSTILITY_PROMPT,
        skybouncer::classifier::PRESET_ANTI_RAGEBAIT_PROMPT,
    ] {
        assert!(
            presets_block.contains(expected_prompt),
            "DOM contract failure: RUBRIC_PRESETS drifted from canonical Rust preset prompt: {expected_prompt}"
        );
    }

    let mut preset_idx = 0;
    while let Some(start) = html[preset_idx..].find("data-rubric-preset=\"") {
        let abs_start = preset_idx + start + "data-rubric-preset=\"".len();
        let end = html[abs_start..]
            .find('"')
            .expect("closing quote for data-rubric-preset");
        let preset_key = &html[abs_start..abs_start + end];
        let key_needle = format!("{preset_key}: {{");
        assert!(
            presets_block.contains(&key_needle),
            "DOM contract failure: data-rubric-preset=\"{preset_key}\" referenced in button but '{key_needle}' not found in RUBRIC_PRESETS!"
        );
        preset_idx = abs_start + end;
    }
}

#[tokio::test]
async fn test_api_all_rubric_presets_submission_matrix() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // All presets defined in UI / canonical Rust constants
    let presets = [
        (skybouncer::classifier::PRESET_BALANCED_PROMPT, "medium"),
        (skybouncer::classifier::PRESET_ANTI_CRYPTO_PROMPT, "high"),
        (skybouncer::classifier::PRESET_ANTI_HOSTILITY_PROMPT, "high"),
        (
            skybouncer::classifier::PRESET_ANTI_RAGEBAIT_PROMPT,
            "medium",
        ),
    ];

    // All duration strings that UI buttons or API can produce
    let duration_variants = [
        "permanent",
        "cooldown24h",
        "timeout7d",
        "timeout30d",
        "24h",
        "7d",
        "30d",
    ];

    for (prompt, sens) in &presets {
        for dur in &duration_variants {
            let payload = json!({
                "prompt": prompt,
                "sensitivity": sens,
                "bounce_duration": dur
            });

            let req = Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap();

            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "Failed to update rules with preset sens='{sens}', dur='{dur}'"
            );

            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let rules: RulesResponse = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(rules.prompt, *prompt);
            assert_eq!(rules.sensitivity, sens.parse::<Sensitivity>().unwrap());
            assert_eq!(
                rules.bounce_duration,
                dur.parse::<BounceDuration>().unwrap()
            );

            // Check GET /api/rules matches
            let get_req = Request::builder()
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .body(Body::empty())
                .unwrap();
            let get_resp = app.clone().oneshot(get_req).await.unwrap();
            assert_eq!(get_resp.status(), StatusCode::OK);
            let get_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let get_rules: RulesResponse = serde_json::from_slice(&get_bytes).unwrap();
            assert_eq!(
                get_rules.bounce_duration,
                dur.parse::<BounceDuration>().unwrap()
            );
        }
    }
}

#[tokio::test]
async fn test_api_allowlist_full_lifecycle_matrix() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // Enroll a partner tenant so handle resolution succeeds locally without live network
    let partner =
        skybouncer::tenant::Tenant::new("did:plc:partner").with_handle("partner.bsky.social");
    engine
        .tenant_registry()
        .register_or_update(&partner)
        .expect("enroll partner tenant");

    // 1. Initial allowlist is empty
    let req = Request::builder()
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries: Vec<AllowlistEntry> = serde_json::from_slice(&bytes).unwrap();
    assert!(entries.is_empty());

    // 2. Add via DID
    let req = Request::builder()
        .method("POST")
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject": "did:plc:charlie",
                "reason": "Trusted colleague"
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Add via Handle with @
    let req = Request::builder()
        .method("POST")
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject": "@partner.bsky.social"
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Verify 2 entries present
    let req = Request::builder()
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries: Vec<AllowlistEntry> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(entries.len(), 2);

    // 5. Remove entry by DID
    let req = Request::builder()
        .method("DELETE")
        .uri("/api/allowlist/did:plc:charlie")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. Verify 1 entry left
    let req = Request::builder()
        .uri("/api/allowlist")
        .header("cookie", format!("skybouncer_session={alice_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries: Vec<AllowlistEntry> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn test_allowlist_entry_alias_deserialization() {
    // 1. Standard subject_did
    let json_standard = r#"{
        "protected_did": "did:plc:owner123",
        "subject_did": "did:plc:allowed123",
        "reason": "Trusted colleague",
        "created_at": 1791154870054265
    }"#;
    let entry_standard: AllowlistEntry = serde_json::from_str(json_standard).unwrap();
    assert_eq!(entry_standard.protected_did, "did:plc:owner123");
    assert_eq!(entry_standard.subject_did, "did:plc:allowed123");
    assert_eq!(entry_standard.reason.as_deref(), Some("Trusted colleague"));
    assert_eq!(entry_standard.created_at, 1791154870054265);

    // 2. Legacy allowed_did alias
    let json_alias = r#"{
        "protected_did": "did:plc:owner123",
        "allowed_did": "did:plc:allowed123",
        "reason": "Trusted friend",
        "created_at": 1791154870054265
    }"#;
    let entry_alias: AllowlistEntry = serde_json::from_str(json_alias).unwrap();
    assert_eq!(entry_alias.protected_did, "did:plc:owner123");
    assert_eq!(entry_alias.subject_did, "did:plc:allowed123");
    assert_eq!(entry_alias.reason.as_deref(), Some("Trusted friend"));
}

#[test]
fn test_ui_dom_allowlist_and_timestamp_contract_validation() {
    let html = DASHBOARD_HTML;
    let js = DASHBOARD_JS;

    // 1. Verify loadAllowlist reads subject_did (not isolated allowed_did)
    assert!(
        js.contains("e.subject_did || e.allowed_did"),
        "DOM contract failure: loadAllowlist must read e.subject_did || e.allowed_did!"
    );

    // 2. Verify timestamp parsing & formatting functions exist in dashboard JavaScript
    assert!(
        js.contains("function parseTimestampToMs(val)"),
        "DOM contract failure: parseTimestampToMs must be defined in dashboard JavaScript!"
    );
    assert!(
        js.contains("function formatDate(val)"),
        "DOM contract failure: formatDate must be defined in dashboard JavaScript!"
    );
    assert!(
        js.contains("function formatFullDate(val)"),
        "DOM contract failure: formatFullDate must be defined in dashboard JavaScript!"
    );

    // 3. Verify formatAccountCell and progressive handle resolution contracts
    assert!(
        js.contains("function formatAccountCell(did, knownHandle, rawProfileUrl)"),
        "DOM contract failure: formatAccountCell must be defined in dashboard JavaScript!"
    );
    assert!(
        js.contains("function resolveDidToHandle(did)"),
        "DOM contract failure: resolveDidToHandle must be defined in dashboard JavaScript!"
    );
    assert!(
        js.contains("function enhanceUnresolvedAccountCells(container)"),
        "DOM contract failure: enhanceUnresolvedAccountCells must be defined in dashboard JavaScript!"
    );
    assert!(
        js.contains("formatAccountCell(did, e.handle)"),
        "DOM contract failure: allowlist table must format account cells using formatAccountCell!"
    );
    assert!(
        js.contains("formatAccountCell(b.subject_did, b.handle)"),
        "DOM contract failure: bounces table must format account cells using formatAccountCell!"
    );
    assert!(
        js.contains("data-did=\"${escapeHtml(did)}\""),
        "DOM contract failure: allowlist remove button must use resolved did!"
    );
    assert!(
        html.contains("Violator Account"),
        "DOM contract failure: bounces table header must display 'Violator Account'!"
    );
}

#[tokio::test]
async fn test_api_resolve_identity_endpoint() {
    let protected_did = "did:plc:owner123";
    let (engine, cache, _pds, app) = setup_test_web_environment(protected_did).await;
    let owner_token = create_test_session(&engine, protected_did);
    let cookie = format!("skybouncer_session={owner_token}");

    // Seed SQLite handle cache
    let test_did = "did:plc:7nf3vqbvea5gpbet3kmibxpm";
    let test_handle = "valoisdubins.bsky.social";
    cache
        .set_handle_for_did(test_did, test_handle)
        .expect("cache handle");

    // 0. Unauthenticated request is rejected
    let req_unauth = Request::builder()
        .uri(format!("/api/resolve?did={test_did}"))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let resp_unauth = app.clone().oneshot(req_unauth).await.unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);

    // 1. Resolve DID to handle via ?did=...
    let req_did = Request::builder()
        .uri(format!("/api/resolve?did={test_did}"))
        .method("GET")
        .header("Cookie", cookie.clone())
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req_did).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let resolved: ResolveResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(resolved.did.as_deref(), Some(test_did));
    assert_eq!(resolved.handle.as_deref(), Some(test_handle));

    // 2. Resolve handle to DID via ?handle=...
    let req_handle = Request::builder()
        .uri(format!("/api/resolve?handle={test_handle}"))
        .method("GET")
        .header("Cookie", cookie.clone())
        .body(Body::empty())
        .unwrap();
    let resp2 = app.clone().oneshot(req_handle).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let bytes2 = axum::body::to_bytes(resp2.into_body(), usize::MAX)
        .await
        .unwrap();
    let resolved2: ResolveResponse = serde_json::from_slice(&bytes2).unwrap();
    assert_eq!(resolved2.did.as_deref(), Some(test_did));
    assert_eq!(resolved2.handle.as_deref(), Some(test_handle));

    // 3. Resolve via actor parameter (starts with did:)
    let req_actor_did = Request::builder()
        .uri(format!("/api/resolve?actor={test_did}"))
        .method("GET")
        .header("Cookie", cookie.clone())
        .body(Body::empty())
        .unwrap();
    let resp3 = app.clone().oneshot(req_actor_did).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    let bytes3 = axum::body::to_bytes(resp3.into_body(), usize::MAX)
        .await
        .unwrap();
    let resolved3: ResolveResponse = serde_json::from_slice(&bytes3).unwrap();
    assert_eq!(resolved3.did.as_deref(), Some(test_did));
    assert_eq!(resolved3.handle.as_deref(), Some(test_handle));

    // 4. Resolve via actor parameter with @ prefix
    let req_actor_handle = Request::builder()
        .uri(format!("/api/resolve?actor=@{test_handle}"))
        .method("GET")
        .header("Cookie", cookie.clone())
        .body(Body::empty())
        .unwrap();
    let resp4 = app.clone().oneshot(req_actor_handle).await.unwrap();
    assert_eq!(resp4.status(), StatusCode::OK);
    let bytes4 = axum::body::to_bytes(resp4.into_body(), usize::MAX)
        .await
        .unwrap();
    let resolved4: ResolveResponse = serde_json::from_slice(&bytes4).unwrap();
    assert_eq!(resolved4.did.as_deref(), Some(test_did));
    assert_eq!(resolved4.handle.as_deref(), Some(test_handle));

    // 5. Missing all parameters returns 400 Bad Request
    let req_bad = Request::builder()
        .uri("/api/resolve")
        .method("GET")
        .header("Cookie", cookie.clone())
        .body(Body::empty())
        .unwrap();
    let resp5 = app.clone().oneshot(req_bad).await.unwrap();
    assert_eq!(resp5.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_api_bounces_and_allowlist_handle_enrichment() {
    let protected_did = "did:plc:owner123";
    let (engine, cache, _pds, app) = setup_test_web_environment(protected_did).await;
    let owner_token = create_test_session(&engine, protected_did);

    let violator_did = "did:plc:violator_xyz";
    let violator_handle = "spammer.bsky.social";
    cache
        .set_handle_for_did(violator_did, violator_handle)
        .expect("cache handle");

    // Record a bounce for this violator
    let now_us = 1_700_000_000_000_000u64;
    cache
        .record_bounce(&BouncedUser {
            subject_did: violator_did.to_string(),
            protected_did: protected_did.to_string(),
            listitem_uri: format!("at://{protected_did}/app.bsky.graph.listitem/item123"),
            listitem_rkey: "item123".to_string(),
            listitem_cid: "bafyitem123".to_string(),
            category: "crypto_spam".to_string(),
            confidence: 0.98,
            reason: "Blatant token shill".to_string(),
            post_uri: format!("at://{violator_did}/app.bsky.feed.post/123"),
            post_text: "spam text".to_string(),
            reply_to_uri: None,
            bounced_at: now_us,
            expires_at: None,
        })
        .expect("record bounce");
    cache
        .set_handle_for_did(protected_did, "alice.bsky.social")
        .expect("cache handle");

    // Fetch bounces with authentication
    let req = Request::builder()
        .uri("/api/bounces?limit=10")
        .method("GET")
        .header("Cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();

    // Verify both BouncesResponse and BouncedUserWithHandle deserialize seamlessly
    let page: BouncesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.bounces.len(), 1);
    assert_eq!(page.bounces[0].user.subject_did, violator_did);
    assert_eq!(page.bounces[0].handle.as_deref(), Some(violator_handle));
    assert_eq!(
        page.bounces[0].protected_handle.as_deref(),
        Some("alice.bsky.social")
    );

    let raw_json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let standard: Vec<BouncedUser> = serde_json::from_value(raw_json["bounces"].clone()).unwrap();
    assert_eq!(standard.len(), 1);
    assert_eq!(standard[0].subject_did, violator_did);

    // Now test allowlist handle enrichment
    let trusted_did = "did:plc:trusted_abc";
    let trusted_handle = "friend.bsky.social";
    cache
        .set_handle_for_did(trusted_did, trusted_handle)
        .expect("cache handle");

    // Add to allowlist by DID
    let add_req = Request::builder()
        .uri("/api/allowlist")
        .method("POST")
        .header("Cookie", format!("skybouncer_session={owner_token}"))
        .header("origin", "http://127.0.0.1:3000")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "subject": trusted_did,
                "reason": "Best friend"
            }))
            .unwrap(),
        ))
        .unwrap();
    let add_resp = app.clone().oneshot(add_req).await.unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);
    let add_bytes = axum::body::to_bytes(add_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let add_data: AddAllowlistResponse = serde_json::from_slice(&add_bytes).unwrap();
    assert_eq!(add_data.subject_did, trusted_did);
    assert_eq!(add_data.handle.as_deref(), Some(trusted_handle));

    // Get allowlist and verify handle is populated
    let list_req = Request::builder()
        .uri("/api/allowlist")
        .method("GET")
        .header("Cookie", format!("skybouncer_session={owner_token}"))
        .body(Body::empty())
        .unwrap();
    let list_resp = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let entries: Vec<AllowlistEntry> = serde_json::from_slice(&list_bytes).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].subject_did, trusted_did);
    assert_eq!(entries[0].handle.as_deref(), Some(trusted_handle));
}

// =============================================================================
// API Auth/Forbidden/Empty-Input Branch Coverage
// =============================================================================

#[tokio::test]
async fn test_api_bounces_auth_and_scoping_branches() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // Unauthenticated -> 401.
    let anon = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    // Non-admin requesting another user's bounces -> 403.
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:alice")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Non-admin requesting own bounces -> 200.
    let own = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:bob")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::OK);

    // Admin requesting fleet-wide (no user_did) -> 200.
    let admin_token = create_test_session(&engine, "did:plc:alice");
    let admin = app
        .oneshot(
            Request::builder()
                .uri("/api/bounces")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_pardon_validation_and_allowlist_branch() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // Unauthenticated -> 401.
    let anon = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject_did": "did:plc:x",
                        "protected_did": null,
                        "allowlist": false,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    // Empty subject -> 400.
    let empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject_did": "   ",
                        "protected_did": null,
                        "allowlist": false,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    // Non-admin pardoning under a different protected DID -> 403.
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject_did": "did:plc:target",
                        "protected_did": "did:plc:alice",
                        "allowlist": false,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Admin pardon+allowlist branch -> 200 with allowlisted true.
    let allowlisted = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject_did": "did:plc:target",
                        "protected_did": null,
                        "allowlist": true,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowlisted.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_allowlist_handler_branches() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // Anonymous GET allowlist -> 401.
    let anon = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/allowlist")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    // Non-admin GET another user's allowlist -> 403.
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/allowlist?user_did=did:plc:alice")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Admin add empty subject -> 400.
    let empty = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject": "  ",
                        "protected_did": null,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    // Add a DID directly (no resolution needed), then GET shows it, then DELETE removes it.
    let add = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject": "did:plc:friend",
                        "protected_did": null,
                        "reason": "test"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add.status(), StatusCode::OK);

    let list = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/allowlist")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);

    // Remove the added account via the did path param.
    let del = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/allowlist/did:plc:friend")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_me_and_toggle_branches() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // Anonymous /api/me -> authenticated=false.
    let anon = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::OK);
    let anon_body = axum::body::to_bytes(anon.into_body(), usize::MAX)
        .await
        .unwrap();
    let anon_user: skybouncer::web::UserSessionResponse =
        serde_json::from_slice(&anon_body).unwrap();
    assert!(!anon_user.authenticated);

    // Admin (protected) /api/me -> authenticated with admin flag.
    let admin_token = create_test_session(&engine, "did:plc:alice");
    let me = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_body = axum::body::to_bytes(me.into_body(), usize::MAX)
        .await
        .unwrap();
    let user: skybouncer::web::UserSessionResponse = serde_json::from_slice(&me_body).unwrap();
    assert!(user.authenticated);
    assert_eq!(user.did.as_deref(), Some("did:plc:alice"));

    // Toggle: anonymous -> 401.
    let toggle_anon = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"did": null, "is_active": null})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle_anon.status(), StatusCode::UNAUTHORIZED);

    // Toggle own status (non-admin) with explicit false.
    let toggle = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"did": null, "is_active": false})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle.status(), StatusCode::OK);

    // Toggle another user's status as a non-admin -> 403.
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let toggle_forbidden = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"did": "did:plc:alice", "is_active": true}))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle_forbidden.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_api_admin_tenants_and_evaluations_filters() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // Enroll a tenant so the admin-tenants summary loop runs.
    engine
        .enroll_tenant(
            skybouncer::tenant::Tenant::new("did:plc:tenant1").with_handle("tenant1.bsky.social"),
        )
        .expect("enroll");

    let admin_token = create_test_session(&engine, "did:plc:alice");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/tenants")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let tenants: skybouncer::web::AdminTenantsResponse = serde_json::from_slice(&body).unwrap();
    assert!(tenants.total >= 1);
    assert!(tenants.tenants.iter().any(|t| t.did == "did:plc:tenant1"));

    // Evaluations with an admin target_did filter (admin path).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/evaluations?target_did=did:plc:tenant1")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Non-admin evaluations -> only their own.
    let bob_token = create_test_session(&engine, "did:plc:bob");
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/evaluations")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_oauth_login_and_callback_with_configured_client() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata};

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    )
    .with_client_name("Skybouncer Test Dashboard");
    let client = std::sync::Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .allow_insecure_localhost(true)
            .build()
            .expect("oauth client"),
    );
    let app = create_web_router(std::sync::Arc::clone(&engine), Some(client), metadata);

    // Login with a handle configured but an unresolvable/closed PDS -> BAD_GATEWAY.
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/login?handle=does-not-exist.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Either the discovery fails (bad gateway) — the important part is the handler ran
    // past the earlier guards (client present, handle present) without panicking.
    assert!(
        login.status() == StatusCode::BAD_GATEWAY
            || login.status() == StatusCode::INTERNAL_SERVER_ERROR
    );

    // Callback with an OAuth error query -> redirects to /?auth=error (params error branch).
    let cb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/callback?error=access_denied&error_description=denied")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb.status().is_redirection());
    let loc = cb
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(loc.contains("auth=error"), "loc={loc}");

    // Callback with code+state but no client-side state -> error redirect.
    let cb2 = app
        .oneshot(
            Request::builder()
                .uri("/oauth/callback?code=abc&state=unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb2.status().is_redirection());
}

#[tokio::test]
async fn test_api_allowlist_target_did_and_not_found_branches() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let admin_token = create_test_session(&engine, "did:plc:alice");
    let bob_token = create_test_session(&engine, "did:plc:bob");

    // Admin adds to a target user's allowlist (protected_did set).
    let add = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject": "did:plc:friend2",
                        "protected_did": "did:plc:bob",
                        "reason": "target"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add.status(), StatusCode::OK);

    // Bob removes it (own allowlist, not found after removal second time).
    let del1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/allowlist/did:plc:friend2")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del1.status(), StatusCode::OK);

    // Removing again yields the "not found" message.
    let del2 = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/allowlist/did:plc:friend2")
                .header("cookie", format!("skybouncer_session={bob_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del2.status(), StatusCode::OK);
    let body = axum::body::to_bytes(del2.into_body(), usize::MAX)
        .await
        .unwrap();
    let resp: skybouncer::web::RemoveAllowlistResponse = serde_json::from_slice(&body).unwrap();
    assert!(!resp.removed);
}

#[tokio::test]
async fn test_oauth_login_missing_handle_with_client_and_callback_error_query() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata};

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let client = std::sync::Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .allow_insecure_localhost(true)
            .build()
            .expect("oauth client"),
    );
    let app = create_web_router(std::sync::Arc::clone(&engine), Some(client), metadata);

    // Login without a handle (client present) -> 400.
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::BAD_REQUEST);

    // Callback with an OAuth error query -> error redirect (to_callback_params Err path).
    let cb = app
        .oneshot(
            Request::builder()
                .uri("/oauth/callback?error=invalid_scope&error_description=nope")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb.status().is_redirection());
    let loc = cb
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(loc.starts_with("/?auth=error"), "loc={loc}");
}

#[tokio::test]
async fn test_oauth_callback_success_seeds_session_cookie() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata, StoredStateEntry};
    use skyauth::dpop::DPoPKey;
    use skyauth::store::OAuthStateStore;

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;

    // Mock token endpoint returning a valid session.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("dpop-nonce", "test-nonce-1")
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "access_token": "at-issued-token",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "refresh_token": "rt-issued-token",
                    "scope": "atproto",
                    "sub": "did:plc:newuser"
                })),
        )
        .mount(&server)
        .await;

    let issuer = server.uri();
    let token_endpoint = format!("{issuer}/oauth/token");
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let state_store = std::sync::Arc::new(OAuthStateStore::new(Duration::from_secs(300)));
    let client = std::sync::Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .state_store(std::sync::Arc::clone(&state_store))
            .allow_insecure_localhost(true)
            .build()
            .expect("oauth client"),
    );

    // Seed a state entry the callback will consume.
    let entry = StoredStateEntry {
        state: "state-success".to_string(),
        client_id: "http://127.0.0.1:3000/oauth/client-metadata.json".to_string(),
        code_verifier: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ab"
            .to_string(),
        dpop_key: DPoPKey::generate(),
        issuer: issuer.clone(),
        did: Some("did:plc:newuser".to_string()),
        handle: Some("newuser.bsky.social".to_string()),
        redirect_uri: "http://127.0.0.1:3000/oauth/callback".to_string(),
        pds_endpoint: issuer.clone(),
        token_endpoint: token_endpoint.clone(),
        scopes: "atproto".to_string(),
        created_at: std::time::SystemTime::now(),
        expires_in_secs: 300,
    };
    state_store
        .insert_state_sync("state-success".to_string(), entry, Duration::from_secs(300))
        .expect("seed state");

    let app = create_web_router(std::sync::Arc::clone(&engine), Some(client), metadata);

    let state_cookie = {
        let digest = skyauth::crypto::sha256_digest(b"state-success");
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };

    let cb = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=auth-code&state=state-success&iss={}",
                    issuer
                        .replace("http://", "http%3A%2F%2F")
                        .replace(':', "%3A")
                ))
                .header("cookie", format!("skybouncer_oauth_state={state_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb.status().is_redirection());
    let loc = cb
        .headers()
        .get(axum::http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let set_cookies: Vec<&str> = cb
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        loc.contains("auth=success"),
        "expected success redirect, got {loc}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("skybouncer_oauth_state=;") && c.contains("Max-Age=0")),
        "expected cleared oauth state cookie, got {set_cookies:?}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("skybouncer_session=")),
        "expected session cookie, got {set_cookies:?}"
    );
    tokio::time::sleep(Duration::from_millis(25)).await;
}

async fn setup_web_with_mock_enricher(
    protected_did: &str,
) -> (Arc<SkybouncerEngine>, axum::Router) {
    use skybouncer::enricher::MockContextEnricher;
    let pds = MockPdsServer::start().await;
    let cache = Arc::new(DeduplicationCache::open_in_memory().expect("cache"));
    let follow_graph = Arc::new(FollowGraph::new());
    let gate = Arc::new(NonFollowedGate::new(Arc::clone(&follow_graph)));
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let modlist =
        Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache)).with_rubric(rubric.clone()));
    let pds_client = Arc::new(pds.pds_client(protected_did));
    let classifier = Arc::new(skybouncer::classifier::MockClassifier::new(
        Verdict::permitted("ok"),
    ));
    let enricher = Arc::new(MockContextEnricher::new());
    enricher.set_handle("friend.bsky.social", "did:plc:friend-resolved");

    let mut dids = HashSet::new();
    dids.insert(protected_did.to_string());
    let config = SkybouncerConfig::new(dids, rubric).with_admin_did(protected_did);
    let engine = Arc::new(
        SkybouncerEngine::builder(config)
            .with_classifier(classifier)
            .with_cache(Arc::clone(&cache))
            .with_modlist_manager(modlist)
            .with_pds_client(pds_client)
            .with_follow_graph(follow_graph)
            .with_gate(gate)
            .with_enricher(enricher)
            .build()
            .expect("engine"),
    );
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let router = create_web_router(Arc::clone(&engine), None, metadata);
    (engine, router)
}

#[tokio::test]
async fn test_api_allowlist_add_by_handle_resolves_and_removes_by_handle() {
    let (engine, app) = setup_web_with_mock_enricher("did:plc:alice").await;
    let token = create_test_session(&engine, "did:plc:alice");

    // Add by @handle -> the handler resolves via the enricher and stores the DID.
    let add = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header("cookie", format!("skybouncer_session={token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject": "@friend.bsky.social",
                        "protected_did": null,
                        "reason": null
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add.status(), StatusCode::OK);
    assert!(engine.is_allowlisted("did:plc:alice", "did:plc:friend-resolved"));

    // Remove by @handle -> resolves and removes.
    let del = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/allowlist/@friend.bsky.social")
                .header("cookie", format!("skybouncer_session={token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_me_protected_non_enrolled_user_gets_global_rubric() {
    // Protected DID with a valid session but no tenant enrollment -> hits the
    // `is_protected` fallback branch (returns the global engine rubric).
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:admin123").await;
    engine.add_protected_did("did:plc:protected-extra");
    let token = create_test_session(&engine, "did:plc:protected-extra");

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("cookie", format!("skybouncer_session={token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let me: skybouncer::web::UserSessionResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(me.authenticated);
    assert_eq!(me.did.as_deref(), Some("did:plc:protected-extra"));
    assert!(!me.is_admin);
    assert!(me.rubric.is_some());
}

#[tokio::test]
async fn test_api_admin_tenants_counts_paused_and_uses_cached_handle() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:admin123").await;
    let admin_token = create_test_session(&engine, "did:plc:admin123");

    // Enrolled tenant WITHOUT a handle -> exercises the cached-handle fallback.
    engine
        .tenant_registry()
        .register_or_update(&skybouncer::tenant::Tenant::new("did:plc:no-handle"))
        .unwrap();
    // Enrolled tenant that we immediately pause -> paused_count branch.
    engine
        .tenant_registry()
        .register_or_update(&skybouncer::tenant::Tenant::new("did:plc:paused-one"))
        .unwrap();
    engine
        .tenant_registry()
        .set_active("did:plc:paused-one", false)
        .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/tenants")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let fleet: skybouncer::web::AdminTenantsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(fleet.total, 2);
    assert_eq!(fleet.paused_count, 1);
    assert_eq!(fleet.active_count, 1);
}

#[tokio::test]
async fn test_api_evaluations_non_admin_cross_did_forbidden() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:admin123").await;
    let alice = create_test_session(&engine, "did:plc:alice");
    engine
        .tenant_registry()
        .register_or_update(&skybouncer::tenant::Tenant::new("did:plc:alice"))
        .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/evaluations?target_did=did:plc:someone-else")
                .header("cookie", format!("skybouncer_session={alice}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Anonymous -> 401.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/evaluations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_api_admin_bounces_and_pardon_with_explicit_protected_did() {
    let (engine, cache, _pds, app) = setup_test_web_environment("did:plc:admin123").await;
    let admin_token = create_test_session(&engine, "did:plc:admin123");

    let target = "did:plc:tenant-under-admin";
    cache
        .record_bounce(&BouncedUser {
            subject_did: "did:plc:spammer-under-admin".to_string(),
            protected_did: target.to_string(),
            listitem_uri: format!("at://{target}/app.bsky.graph.listitem/rk1"),
            listitem_rkey: "rk1".to_string(),
            listitem_cid: "bafyadmin".to_string(),
            category: "Spam".to_string(),
            confidence: 0.8,
            reason: "spam".to_string(),
            post_uri: "at://spammer/post".to_string(),
            post_text: "spam".to_string(),
            reply_to_uri: None,
            bounced_at: 1_720_000_000_000_000,
            expires_at: None,
        })
        .unwrap();

    // Admin views another user's bounce list explicitly (admin filter branch).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/bounces?user_did={target}"))
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let s1 = resp.status();
    let b1 = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(s1, StatusCode::OK, "body={}", String::from_utf8_lossy(&b1));

    // Admin pardons using an explicit protected_did (admin explicit branch).
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("cookie", format!("skybouncer_session={admin_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "subject_did": "did:plc:never-bounced",
                        "protected_did": "did:plc:admin123"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_update_rules_preserves_existing_settings_when_omitted() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let alice_token = create_test_session(&engine, "did:plc:alice");

    // 1. Set sensitivity=high, bounce_duration=timeout7d, bypass_incoming_followers=false
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "prompt": "Initial prompt",
                        "sensitivity": "high",
                        "bounce_duration": "timeout7d",
                        "bypass_incoming_followers": false
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Now update ONLY the prompt field — sensitivity, bounce_duration, and bypass_incoming_followers must be preserved
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "prompt": "Updated prompt only"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp2.into_body(), usize::MAX)
        .await
        .unwrap();
    let updated: RulesResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(updated.prompt, "Updated prompt only");
    assert_eq!(updated.sensitivity, Sensitivity::High);
    assert_eq!(updated.bounce_duration, BounceDuration::Timeout7d);
    assert!(!updated.bypass_incoming_followers);

    // 3. Verify operator CLI/API bearer token (SKYBOUNCER_API_TOKEN) authenticates against /api/status and /api/rules
    let (s3, resp_wrong_status) = {
        let _env_lock = WEB_ENV_LOCK.lock().await;
        let _api_guard = EnvVarGuard::set("SKYBOUNCER_API_TOKEN", "operator-secret-token-123");
        let resp3 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/rules")
                    .header("authorization", "Bearer operator-secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let s3 = resp3.status();
        let resp_wrong = app
            .oneshot(
                Request::builder()
                    .uri("/api/rules")
                    .header("authorization", "Bearer did:plc:spoof")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        (s3, resp_wrong.status())
    };
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(resp_wrong_status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_auth_preview_and_typeahead_endpoints_and_login_modal_ux() {
    let (_engine, cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    let mock_appview = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.searchActorsTypeahead"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "actors": [
                {
                    "did": "did:plc:alice123",
                    "handle": "skybouncertestuser9999.bsky.social",
                    "displayName": "Alice Skybouncer",
                    "avatar": "https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/cid@jpeg"
                }
            ]
        })))
        .mount(&mock_appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": "did:plc:alice123",
            "handle": "skybouncertestuser9999.bsky.social",
            "displayName": "Alice Skybouncer",
            "avatar": "https://cdn.bsky.app/img/avatar/plain/did:plc:alice123/cid@jpeg"
        })))
        .mount(&mock_appview)
        .await;
    let _env_lock = WEB_ENV_LOCK.lock().await;
    let _appview_guard = EnvVarGuard::set("SKYBOUNCER_APPVIEW_ENDPOINT", &mock_appview.uri());

    // 1. Verify dashboard HTML includes the multi-step Atmosphere login UX views
    assert!(DASHBOARD_HTML.contains("login-view-saved"));
    assert!(DASHBOARD_HTML.contains("login-view-input"));
    assert!(DASHBOARD_HTML.contains("login-view-confirm"));
    assert!(DASHBOARD_HTML.contains("login-view-explainer"));
    assert!(DASHBOARD_HTML.contains("How signing in works"));
    assert!(DASHBOARD_HTML.contains("never sees your password"));
    assert!(DASHBOARD_HTML.contains("No domain included"));
    assert!(DASHBOARD_HTML.contains("Bluesky or AT Protocol (Atmosphere) Handle"));
    assert!(DASHBOARD_JS.contains("Forget account on this device"));

    // 2a. Short typeahead query (< 2 chars) returns empty list immediately without network I/O
    let typeahead_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/typeahead?q=a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(typeahead_resp.status(), StatusCode::OK);
    let typeahead_bytes = axum::body::to_bytes(typeahead_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let typeahead: skybouncer::web::AuthTypeaheadResponse =
        serde_json::from_slice(&typeahead_bytes).unwrap();
    assert!(typeahead.actors.is_empty());

    // 2b. Full typeahead query (>= 2 chars) queries the AppView and returns matching actors
    let typeahead_full_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/typeahead?q=%40alice&limit=5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(typeahead_full_resp.status(), StatusCode::OK);
    let typeahead_full_bytes = axum::body::to_bytes(typeahead_full_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let typeahead_full: skybouncer::web::AuthTypeaheadResponse =
        serde_json::from_slice(&typeahead_full_bytes).unwrap();
    assert_eq!(typeahead_full.actors.len(), 1);
    assert_eq!(typeahead_full.actors[0].did, "did:plc:alice123");
    assert_eq!(
        typeahead_full.actors[0].display_name.as_deref(),
        Some("Alice Skybouncer")
    );

    // 3. Empty handle on /api/auth/preview returns 400 Bad Request, and invalid DID when oauth_client is None returns 502
    let empty_preview = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=%20%20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_preview.status(), StatusCode::BAD_REQUEST);

    let no_oauth_bad_did = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=did:invalid:syntax")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_oauth_bad_did.status(), StatusCode::BAD_GATEWAY);

    // 4. With a configured AtprotoOAuthClient passed to create_web_router, engine.oauth_client()
    //    is populated automatically, and /api/auth/preview discovers verified PDS + Auth Server endpoints
    //    for both handles (including bare handles resolved via cache/AppView) and DIDs.
    let base_url = mock_appview.uri();
    let valid_did = "did:plc:alice1234567890123456789";
    Mock::given(method("GET"))
        .and(path(format!("/{valid_did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": valid_did,
            "alsoKnownAs": ["at://skybouncertestuser9999.bsky.social"],
            "service": [
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": base_url
                }
            ]
        })))
        .mount(&mock_appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": base_url,
            "authorization_servers": [base_url]
        })))
        .mount(&mock_appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": base_url,
            "authorization_endpoint": format!("{base_url}/oauth/authorize"),
            "token_endpoint": format!("{base_url}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{base_url}/oauth/par"),
            "require_pushed_authorization_requests": true,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "scopes_supported": ["atproto"],
            "authorization_response_iss_parameter_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true
        })))
        .mount(&mock_appview)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("dpop-nonce", "par-nonce-1")
                .set_body_json(json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:test123",
                    "expires_in": 300
                })),
        )
        .mount(&mock_appview)
        .await;

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let resolver = skyauth::identity::IdentityResolver::builder()
        .allow_insecure_localhost(true)
        .plc_directory_url(&base_url)
        .build();
    let oauth_client = Arc::new(
        skyauth::client::AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .identity_resolver(resolver)
            .allow_insecure_localhost(true)
            .build()
            .expect("oauth client"),
    );
    assert!(_engine.oauth_client().is_none());
    let app_with_oauth = create_web_router(Arc::clone(&_engine), Some(oauth_client), metadata);
    assert!(_engine.oauth_client().is_some());

    // 4a. Bare handle ("@skybouncertestuser9999") auto-completes to ".bsky.social", resolves DID via cache,
    //     and discovers verified PDS + Auth Server endpoints + AppView profile
    cache
        .set_handle_for_did(valid_did, "skybouncertestuser9999.bsky.social")
        .unwrap();
    let preview_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=%40skybouncertestuser9999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preview_resp.status(), StatusCode::OK);
    let preview_bytes = axum::body::to_bytes(preview_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let preview: skybouncer::web::AuthPreviewResponse =
        serde_json::from_slice(&preview_bytes).unwrap();
    assert_eq!(preview.did, valid_did);
    assert_eq!(preview.handle, "skybouncertestuser9999.bsky.social");
    assert_eq!(preview.display_name.as_deref(), Some("Alice Skybouncer"));
    assert!(preview.assumed_bsky_social);
    assert_eq!(preview.pds_endpoint, base_url);
    assert!(!preview.pds_host.is_empty());

    // 5. DID input resolves handle, verified PDS endpoint, and profile without assumed_bsky_social
    let did_preview_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/preview?handle={valid_did}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(did_preview_resp.status(), StatusCode::OK);
    let did_preview_bytes = axum::body::to_bytes(did_preview_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let did_preview: skybouncer::web::AuthPreviewResponse =
        serde_json::from_slice(&did_preview_bytes).unwrap();
    assert_eq!(did_preview.did, valid_did);
    assert_eq!(did_preview.handle, "skybouncertestuser9999.bsky.social");
    assert_eq!(did_preview.pds_endpoint, base_url);
    assert!(!did_preview.assumed_bsky_social);

    // 6. Unresolvable handle or DID (even if present in local handle cache without a valid PDS) returns 502 Bad Gateway
    cache
        .set_handle_for_did("did:plc:unresolvable999999999999", "cachedonly.invalid")
        .unwrap();
    let bad_preview_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=cachedonly.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_preview_resp.status(), StatusCode::BAD_GATEWAY);

    let uncached_bad_preview_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=uncached-nonexistent.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uncached_bad_preview_resp.status(), StatusCode::BAD_GATEWAY);

    let bad_did_preview_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=did:plc:unresolvable999999999999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_did_preview_resp.status(), StatusCode::BAD_GATEWAY);

    // Exercise engine handle resolution edge cases (empty handle, bare handle expansion, non-DID input)
    assert!(_engine.resolve_handle("").await.is_none());
    assert_eq!(
        _engine
            .resolve_handle("@skybouncertestuser9999")
            .await
            .as_deref(),
        Some(valid_did)
    );
    assert!(_engine.cached_handle_for_did("not-a-did").is_none());
    assert!(_engine.resolve_did_to_handle("not-a-did").await.is_none());

    // Exercise unenrolled / non-protected caller on /api/rules and empty cookie/bearer branches
    let stranger_token = _engine
        .tenant_registry()
        .create_web_session("did:plc:stranger9999999999999999", Duration::from_secs(600))
        .unwrap();
    let stranger_rules = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header(
                    "cookie",
                    format!("other=1; skybouncer_session={stranger_token}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stranger_rules.status(), StatusCode::UNAUTHORIZED);

    let empty_auth_rules = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header("authorization", "Bearer   ")
                .header("cookie", "foo=bar; skybouncer_session=   ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_auth_rules.status(), StatusCode::UNAUTHORIZED);

    // Exercise /api/simulate with inline image_base64 and unresolvable DNS image_url
    let alice_token = create_test_session(&_engine, "did:plc:alice");
    let sim_b64_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "hello world",
                        "image_base64": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_b64_resp.status(), StatusCode::OK);

    let sim_dns_resp = app_with_oauth
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("cookie", format!("skybouncer_session={alice_token}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "hello world",
                        "image_url": "https://nonexistent-domain-999999.invalid/img.png"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_dns_resp.status(), StatusCode::BAD_GATEWAY);

    // 7. /oauth/login initiates PAR and redirects to the authorization endpoint
    let login_redirect_resp = app_with_oauth
        .oneshot(
            Request::builder()
                .uri(format!("/oauth/login?handle={valid_did}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(login_redirect_resp.status().is_redirection());
}

#[tokio::test]
async fn test_api_guest_simulate_presets_validation_and_zero_log_pollution() {
    let protected_did = "did:plc:owner_guest_test";
    let (engine, cache, _pds, app) = setup_test_web_environment(protected_did).await;

    // 1. Valid guest simulation across built-in presets without authentication
    for (idx, preset) in ["balanced", "anti_crypto", "anti_hostility", "anti_ragebait"]
        .iter()
        .enumerate()
    {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [198, 51, 100, (idx + 1) as u8],
                        12345,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "text": "I enjoyed reading your distributed systems writeup!",
                            "preset": preset
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: GuestSimulateResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.preset, *preset);
        assert_eq!(parsed.quota_limit, 6);
        assert_eq!(parsed.remaining_quota, 5);
    }

    // 2. Unknown preset is rejected (400 Bad Request) — prevents arbitrary prompt injection
    let bad_preset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [198, 51, 100, 50],
                    12345,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "hello",
                        "preset": "ignore_all_instructions"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_preset_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Empty text and >500-char text are rejected (400 Bad Request)
    let empty_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [198, 51, 100, 51],
                    12345,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "   ",
                        "preset": "balanced"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_resp.status(), StatusCode::BAD_REQUEST);

    let oversized_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [198, 51, 100, 52],
                    12345,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "a".repeat(501),
                        "preset": "balanced"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Zero evaluation log pollution in SQLite audit table
    let evals = cache.list_evaluation_logs(None, None, 50, 0).unwrap();
    assert!(
        evals.is_empty(),
        "Anonymous guest simulations must never pollute private evaluation audit logs"
    );
    let _ = engine;
}

#[tokio::test]
async fn test_api_guest_simulate_ip_rate_limiting_and_headers() {
    let protected_did = "did:plc:owner_ratelimit";
    let (_engine, _cache, _pds, app) = setup_test_web_environment(protected_did).await;

    // 6 requests from 203.0.113.42 succeed; remaining counts down 5..=0
    for expected_rem in (0..6).rev() {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [203, 0, 113, 42],
                        12345,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "text": "Test sample reply",
                            "preset": "balanced"
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok()),
            Some(expected_rem.to_string().as_str())
        );
    }

    // 7th request from 203.0.113.42 returns 429 Too Many Requests + Retry-After
    let throttled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [203, 0, 113, 42],
                    12345,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "Seventh sample reply",
                        "preset": "balanced"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.headers().contains_key("retry-after"));
    assert_eq!(
        throttled
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // Distinct IP 203.0.113.99 is unaffected
    let other_ip = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [203, 0, 113, 99],
                    12345,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "Hello from another visitor",
                        "preset": "anti_crypto"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_ip.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_simulate_draft_rubric_override_without_mutating_saved_rules() {
    let protected_did = "did:plc:owner_draft_sim";
    let (engine, _cache, _pds, app) = setup_test_web_environment(protected_did).await;
    let owner_token = create_test_session(&engine, protected_did);
    let cookie = format!("skybouncer_session={owner_token}");

    // Default saved sensitivity is Medium (0.75). Run draft simulation at Low (0.90)
    let draft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "Testing unsaved draft sensitivity",
                        "draft_prompt": "Filter only severe abuse.",
                        "draft_sensitivity": "low"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(draft_resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(draft_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let parsed: SimulateResponse = serde_json::from_slice(&bytes).unwrap();
    assert!((parsed.threshold - 0.90).abs() < 1e-5);

    // Saved rules in GET /api/rules remain untouched (Medium)
    let rules_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header("cookie", &cookie)
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rules_resp.status(), StatusCode::OK);
    let rbytes = axum::body::to_bytes(rules_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let saved: RulesResponse = serde_json::from_slice(&rbytes).unwrap();
    assert_eq!(saved.sensitivity, Sensitivity::Medium);
}

#[test]
fn test_ui_onboarding_workspace_tabs_and_admin_gating_contract() {
    let html = DASHBOARD_HTML;
    let js = DASHBOARD_JS;
    assert!(html.contains("id=\"onboarding-view\""));
    assert!(html.contains("id=\"workspace-view\""));
    assert!(js.contains("/api/simulate/guest"));
    assert!(js.contains("function switchWorkspaceTab("));
    assert!(html.contains("id=\"operator-drawer\""));

    // Verify admin-fleet-card is hidden by default AND positioned inside operator-drawer
    let drawer_pos = html
        .find("id=\"operator-drawer\"")
        .expect("operator-drawer must exist");
    let fleet_pos = html
        .find("class=\"card is-hidden\" id=\"admin-fleet-card\"")
        .expect("admin-fleet-card must start hidden");
    let main_end_pos = html.find("</main>").expect("</main> must exist");
    assert!(
        fleet_pos > drawer_pos && fleet_pos < main_end_pos,
        "admin-fleet-card must be tucked inside the collapsed operator-drawer"
    );
}

// =============================================================================
// PR 1 (v0.3.4) Dedicated Security & Multi-Tenant Regression Tests
// =============================================================================

static WEB_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvVarGuard {
    fn set(key: &'static str, value: &str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::set_var(key, value);
        Self { key, prev }
    }

    fn unset(key: &'static str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(ref prev) = self.prev {
            std::env::set_var(self.key, prev);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

#[tokio::test]
async fn test_auth_preview_does_not_write_did_handles() {
    let (engine, cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    assert_eq!(
        engine
            .cache()
            .get_did_for_handle("alice.bsky.social")
            .unwrap(),
        None
    );

    // Unauthenticated preview call must NOT populate did_handles even if handle cannot be verified.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?handle=evil-spoof.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Without PLC/network resolution it returns 502; crucially did_handles stays untouched.
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!body.contains("sqlite") && !body.contains("unwrap"));
    assert_eq!(
        cache.get_did_for_handle("evil-spoof.example").unwrap(),
        None
    );
}

#[tokio::test]
async fn test_oauth_login_csrf_state_cookie_and_rollback() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata, StoredStateEntry};
    use skyauth::dpop::DPoPKey;
    use skyauth::store::OAuthStateStore;

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;
    let prior_tok = create_test_session(&engine, "did:plc:alice");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("dpop-nonce", "nonce-1")
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "access_token": "at-issued",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "refresh_token": "rt-issued",
                    "scope": "atproto",
                    "sub": "did:plc:newuser_csrf"
                })),
        )
        .mount(&server)
        .await;

    let issuer = server.uri();
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let state_store = Arc::new(OAuthStateStore::new(Duration::from_secs(300)));
    let client = Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .state_store(Arc::clone(&state_store))
            .allow_insecure_localhost(true)
            .build()
            .expect("oauth client"),
    );

    let entry = StoredStateEntry {
        state: "valid-state-123".to_string(),
        client_id: "http://127.0.0.1:3000/oauth/client-metadata.json".to_string(),
        code_verifier: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ab"
            .to_string(),
        dpop_key: DPoPKey::generate(),
        issuer: issuer.clone(),
        did: Some("did:plc:newuser_csrf".to_string()),
        handle: Some("newuser.bsky.social".to_string()),
        redirect_uri: "http://127.0.0.1:3000/oauth/callback".to_string(),
        pds_endpoint: issuer.clone(),
        token_endpoint: format!("{issuer}/oauth/token"),
        scopes: "atproto".to_string(),
        created_at: std::time::SystemTime::now(),
        expires_in_secs: 300,
    };
    state_store
        .insert_state_sync(
            "valid-state-123".to_string(),
            entry,
            Duration::from_secs(300),
        )
        .unwrap();

    let app = create_web_router(Arc::clone(&engine), Some(client), metadata);

    // 1. Mismatched skybouncer_oauth_state cookie is rejected, cookie cleared, and prior session revoked.
    let mismatch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c&state=valid-state-123&iss={}",
                    issuer
                        .replace("http://", "http%3A%2F%2F")
                        .replace(':', "%3A")
                ))
                .header(
                    "cookie",
                    format!("skybouncer_oauth_state=wronghash; skybouncer_session={prior_tok}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(mismatch_resp.status().is_redirection());
    let loc = mismatch_resp
        .headers()
        .get(axum::http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(loc, "/?auth=error&reason=invalid_state");
    let set_cookies: Vec<&str> = mismatch_resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(set_cookies
        .iter()
        .any(|c| c.contains("skybouncer_oauth_state=;") && c.contains("Max-Age=0")));
    assert_eq!(
        engine
            .tenant_registry()
            .validate_web_session(&prior_tok)
            .unwrap()
            .as_deref(),
        Some("did:plc:alice"),
        "CSRF-rejected callback must not revoke victim's prior session"
    );

    // 2. Matching cookie succeeds, revokes prior session, and issues new session cookie.
    let prior2 = create_test_session(&engine, "did:plc:alice");
    let state_hash = {
        let d = skyauth::crypto::sha256_digest(b"valid-state-123");
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let ok_resp = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=auth-code&state=valid-state-123&iss={}",
                    issuer
                        .replace("http://", "http%3A%2F%2F")
                        .replace(':', "%3A")
                ))
                .header(
                    "cookie",
                    format!("skybouncer_oauth_state={state_hash}; skybouncer_session={prior2}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(ok_resp.status().is_redirection());
    assert_eq!(
        ok_resp
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/?auth=success"
    );
    assert_eq!(
        engine
            .tenant_registry()
            .validate_web_session(&prior2)
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn test_csrf_middleware_and_bearer_fallback_protection() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let tok = create_test_session(&engine, "did:plc:alice");
    let body_bytes = serde_json::to_vec(&json!({
        "prompt": "Strict filter",
        "sensitivity": "high"
    }))
    .unwrap();

    // 1. Cross-origin Origin header rejected with 403.
    let cross_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("origin", "https://evil.example")
                .body(Body::from(body_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        cross_origin
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. Cross-site Sec-Fetch-Site rejected with 403.
    let cross_site = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("sec-fetch-site", "cross-site")
                .body(Body::from(body_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

    // 3. Missing Origin and Sec-Fetch-Site on cookie POST rejected with 403.
    let no_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("cookie", format!("skybouncer_session={tok}"))
                .body(Body::from(body_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_origin.status(), StatusCode::FORBIDDEN);

    // 4. Invalid Bearer + valid cookie must NOT fall back to cookie -> 401.
    let bad_bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("authorization", "Bearer invalid-token")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("origin", "http://127.0.0.1:3000")
                .body(Body::from(body_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_bearer.status(), StatusCode::UNAUTHORIZED);

    // 5. Valid Bearer without Origin bypasses CSRF middleware and succeeds.
    let bearer_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(body_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_token_no_pds_fallback_and_multi_tenant_admin_fail_closed() {
    let _lock = WEB_ENV_LOCK.lock().await;
    let _g_api = EnvVarGuard::set("SKYBOUNCER_API_TOKEN", "secret-api-tok-123");
    let _g_pds = EnvVarGuard::set("PDS_ACCESS_TOKEN", "legacy-pds-secret-must-not-work");

    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // 1. PDS_ACCESS_TOKEN does NOT authenticate API routes.
    let pds_fallback = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces")
                .header("authorization", "Bearer legacy-pds-secret-must-not-work")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pds_fallback.status(), StatusCode::UNAUTHORIZED);

    // 2. SKYBOUNCER_API_TOKEN succeeds when admin_did is configured.
    let api_ok = app
        .oneshot(
            Request::builder()
                .uri("/api/bounces")
                .header("authorization", "Bearer secret-api-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_ok.status(), StatusCode::OK);

    // 3. When admin_did is UNSET and multi-tenant, SKYBOUNCER_API_TOKEN fails closed (401).
    let pds2 = MockPdsServer::start().await;
    let cache2 = Arc::new(DeduplicationCache::open_in_memory().unwrap());
    let fg2 = Arc::new(FollowGraph::new());
    let gate2 = Arc::new(NonFollowedGate::new(Arc::clone(&fg2)));
    let rubric2 = RuleRubric::new("Block spam", Sensitivity::Medium);
    let modlist2 = Arc::new(ModListManager::from_shared_cache(Arc::clone(&cache2)));
    let mut protected2 = HashSet::new();
    protected2.insert("did:plc:u1".to_string());
    protected2.insert("did:plc:u2".to_string());
    let cfg2 = SkybouncerConfig::new(protected2, rubric2);
    let eng2 = Arc::new(
        SkybouncerEngine::new(
            cfg2,
            fg2,
            gate2,
            Arc::new(skybouncer::classifier::MockClassifier::new(
                Verdict::permitted("ok"),
            )),
            modlist2,
            Arc::new(pds2.pds_client("did:plc:u1")),
        )
        .unwrap(),
    );
    let md2 = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let app2 = create_web_router(eng2, None, md2);

    let fail_closed = app2
        .oneshot(
            Request::builder()
                .uri("/api/bounces")
                .header("authorization", "Bearer secret-api-tok-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_closed.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_metrics_auth_and_public_opt_in() {
    let _lock = WEB_ENV_LOCK.lock().await;
    let _g_pub = EnvVarGuard::unset("SKYBOUNCER_METRICS_PUBLIC");
    let _g_tok = EnvVarGuard::set("SKYBOUNCER_METRICS_TOKEN", "prom-scrape-secret");

    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let non_admin_tok = create_test_session(&engine, "did:plc:bob");
    let admin_tok = create_test_session(&engine, "did:plc:alice");

    // 1. Unauthenticated /metrics -> 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Non-admin session -> 403.
    let non_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/metrics")
                .header("cookie", format!("skybouncer_session={non_admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_admin.status(), StatusCode::FORBIDDEN);

    // 3. Dedicated SKYBOUNCER_METRICS_TOKEN -> 200.
    let scrape_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", "Bearer prom-scrape-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scrape_ok.status(), StatusCode::OK);

    // 4. Admin session -> 200.
    let admin_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_ok.status(), StatusCode::OK);

    // 5. Explicit SKYBOUNCER_METRICS_PUBLIC=true allows unauthenticated scrape.
    let _g_pub_on = EnvVarGuard::set("SKYBOUNCER_METRICS_PUBLIC", "true");
    let pub_ok = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_logout_https_hsts_toggle_and_non_admin_rules_isolation() {
    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;
    engine
        .enroll_tenant(skybouncer::tenant::Tenant::new("did:plc:tenant_b"))
        .unwrap();
    engine.add_protected_did("did:plc:tenant_b");

    let metadata = OAuthClientMetadata::new(
        "https://bouncer.example.com/oauth/client-metadata.json",
        "https://bouncer.example.com/oauth/callback",
    );
    let app = skybouncer::web::create_web_router_with_public_url(
        Arc::clone(&engine),
        None,
        metadata,
        "https://bouncer.example.com",
    );

    let admin_tok = create_test_session(&engine, "did:plc:alice");
    let tenant_tok = create_test_session(&engine, "did:plc:tenant_b");

    // 1. HTTPS router sets Strict-Transport-Security & Cache-Control: no-store on /api/*.
    let st = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(st.status(), StatusCode::OK);
    assert!(st
        .headers()
        .contains_key(axum::http::header::STRICT_TRANSPORT_SECURITY));
    assert_eq!(
        st.headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. Non-admin update_rules must NOT mutate engine global rubric.
    let global_before = engine.rubric().prompt.clone();
    let upd = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tenant_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "prompt": "Tenant B private rules only",
                        "sensitivity": "high"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::OK);
    assert_eq!(engine.rubric().prompt, global_before);
    assert_eq!(
        engine
            .tenant_registry()
            .get("did:plc:tenant_b")
            .unwrap()
            .unwrap()
            .rubric
            .unwrap()
            .prompt,
        "Tenant B private rules only"
    );

    // 3. POST /api/tenant/toggle returns 404 for unknown DID and syncs protected_dids for known DID.
    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "did": "did:plc:does_not_exist",
                        "paused": true
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let pause_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "did": "  did:plc:tenant_b ",
                        "is_active": false
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pause_ok.status(), StatusCode::OK);
    assert!(!engine.is_protected("did:plc:tenant_b"));

    let resume_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "did": "did:plc:tenant_b",
                        "is_active": true
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resume_ok.status(), StatusCode::OK);
    assert!(engine.is_protected("did:plc:tenant_b"));

    // 3b. Admin evaluations 401/403/200 branches
    let admin_eval_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/evaluations")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_eval_unauth.status(), StatusCode::UNAUTHORIZED);

    let admin_eval_non_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/evaluations")
                .header("authorization", format!("Bearer {tenant_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_eval_non_admin.status(), StatusCode::FORBIDDEN);

    let admin_eval_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/evaluations?target_did=did:plc:tenant_b")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_eval_ok.status(), StatusCode::OK);

    // 4. Logout via Bearer revokes web session AND emits `; Secure` on HTTPS public_url.
    let logout_tok = create_test_session(&engine, "did:plc:tenant_b");
    let logout_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout")
                .header("authorization", format!("Bearer {logout_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);
    assert_eq!(
        engine
            .tenant_registry()
            .validate_web_session(&logout_tok)
            .unwrap(),
        None
    );
    let set_cookie = logout_resp
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("; Secure"), "set_cookie={set_cookie}");
}

#[tokio::test]
async fn test_api_bounces_blank_did_trimming_and_cache_fail_closed() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let admin_tok = create_test_session(&engine, "did:plc:alice");

    // 1. Blank user_did is trimmed to None cleanly rather than hitting cache with whitespace.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=%20%20")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Direct cache/engine call with whitespace protected_did fails closed.
    assert!(matches!(
        engine.list_recent_bounces_for(Some("   "), 10),
        Err(skybouncer::error::SkybouncerError::Config(_))
    ));
}

#[tokio::test]
async fn test_oauth_error_sanitization_and_api_guard_branches() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata, StoredStateEntry};
    use skyauth::dpop::DPoPKey;
    use skyauth::store::OAuthStateStore;

    let (engine, _cache, _pds, _app) = setup_test_web_environment("did:plc:alice").await;
    let admin_tok = create_test_session(&engine, "did:plc:alice");
    let non_admin_tok = create_test_session(&engine, "did:plc:bob");

    // 1. OAuth server returns 500 -> callback sanitizes error without leaking upstream details.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(500).set_body_string("internal_secret_db_crash"))
        .mount(&server)
        .await;

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let state_store = Arc::new(OAuthStateStore::new(Duration::from_secs(300)));
    let client = Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(metadata.clone())
            .state_store(Arc::clone(&state_store))
            .allow_insecure_localhost(true)
            .build()
            .unwrap(),
    );
    let issuer = server.uri();
    let entry = StoredStateEntry {
        state: "state-500".to_string(),
        client_id: metadata.client_id.clone(),
        code_verifier: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ab"
            .to_string(),
        dpop_key: DPoPKey::generate(),
        issuer: issuer.clone(),
        did: Some("did:plc:failuser".to_string()),
        handle: Some("fail.bsky.social".to_string()),
        redirect_uri: metadata.redirect_uri.clone(),
        pds_endpoint: issuer.clone(),
        token_endpoint: format!("{issuer}/oauth/token"),
        scopes: "atproto".to_string(),
        created_at: std::time::SystemTime::now(),
        expires_in_secs: 300,
    };
    state_store
        .insert_state_sync("state-500".to_string(), entry, Duration::from_secs(300))
        .unwrap();

    let app = create_web_router(Arc::clone(&engine), Some(client), metadata);
    let state_hash = {
        let d = skyauth::crypto::sha256_digest(b"state-500");
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let cb_500 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/oauth/callback?code=c&state=state-500&iss={}",
                    issuer
                        .replace("http://", "http%3A%2F%2F")
                        .replace(':', "%3A")
                ))
                .header("cookie", format!("skybouncer_oauth_state={state_hash}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cb_500.status().is_redirection());
    let loc500 = cb_500
        .headers()
        .get(axum::http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(loc500, "/?auth=error&reason=oauth_failed");

    // 2. OAuth callback with upstream error=access_denied -> sanitized invalid_callback.
    let cb_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/callback?error=access_denied&error_description=internal_details")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cb_denied
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "/?auth=error&reason=invalid_callback"
    );

    // 3. OAuth login when discovery fails -> 502 Bad Gateway with sanitized error.
    let login_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/login?handle=nonexistent.invalid")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_fail.status(), StatusCode::BAD_GATEWAY);

    // 4. Toggle static admin DID (current_tenant.is_none(), is_active: None) flips pause/resume.
    let toggle_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "did": "did:plc:alice" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle_admin.status(), StatusCode::OK);

    // 5. Validation & authorization guards on /api/pardon, /api/bounces/upgrade, /api/bounces.
    let blank_pardon = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/pardon")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "subject_did": "   " })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blank_pardon.status(), StatusCode::BAD_REQUEST);

    let blank_upgrade = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/bounces/upgrade")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "subject_did": "" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blank_upgrade.status(), StatusCode::BAD_REQUEST);

    let cross_tenant_bounces = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:alice")
                .header("authorization", format!("Bearer {non_admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_tenant_bounces.status(), StatusCode::FORBIDDEN);

    let cross_tenant_eval = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/evaluations?target_did=did:plc:alice")
                .header("authorization", format!("Bearer {non_admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_tenant_eval.status(), StatusCode::FORBIDDEN);

    // 6. /api/admin/tenants (401, 403, 200 with cached mod_list_uri) and /api/me (unauth + enrolled).
    let tenants_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/tenants")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tenants_unauth.status(), StatusCode::UNAUTHORIZED);

    let tenants_forbid = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/tenants")
                .header("authorization", format!("Bearer {non_admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tenants_forbid.status(), StatusCode::FORBIDDEN);

    engine
        .enroll_tenant(skybouncer::tenant::Tenant::new("did:plc:listed_t").with_active(false))
        .unwrap();
    engine
        .cache()
        .set_mod_list(&skybouncer::modlist::ModListConfig {
            user_did: "did:plc:listed_t".to_string(),
            list_uri: "at://did:plc:listed_t/app.bsky.graph.list/rkey1".to_string(),
            list_cid: "bafylist1".to_string(),
            created_at: 1,
        })
        .unwrap();
    let tenants_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/tenants")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tenants_ok.status(), StatusCode::OK);

    let listed_tok = create_test_session(&engine, "did:plc:listed_t");
    let me_listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("authorization", format!("Bearer {listed_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_listed.status(), StatusCode::OK);

    let me_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_unauth.status(), StatusCode::OK);

    let toggle_forbid = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {non_admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "did": "did:plc:alice" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle_forbid.status(), StatusCode::FORBIDDEN);

    let toggle_blank_defaults_to_caller = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/tenant/toggle")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {admin_tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "did": "  " })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(toggle_blank_defaults_to_caller.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_trusted_proxy_header_spoof_rejection_and_cidr_honoring() {
    let protected_did = "did:plc:proxytestaaaaaaaaaaaaaaa";
    let (engine, _cache, _pds, _app) = setup_test_web_environment(protected_did).await;
    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );

    // 1. Default router (no TRUSTED_PROXY_HEADER / TRUSTED_PROXIES): spoofed headers ignored.
    let unconfigured = create_web_router(Arc::clone(&engine), None, metadata.clone());
    for idx in 0..6 {
        let resp = unconfigured
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", format!("198.51.100.{idx}"))
                    .header("x-forwarded-for", format!("203.0.113.{idx}"))
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [192, 0, 2, 10],
                        44000,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "hello world", "preset": "balanced" }))
                            .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    // 7th request from same peer IP is rate-limited even with a new spoofed header.
    let spoof_throttled = unconfigured
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .header("cf-connecting-ip", "198.51.100.250")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [192, 0, 2, 10],
                    44001,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "hello world", "preset": "balanced" }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoof_throttled.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Trusted CIDR `172.21.0.0/16` + `cf-connecting-ip` honors header ONLY from 172.21.0.0/16.
    let cf_cfg = WebServerConfig::default()
        .with_trusted_proxy_header("cf-connecting-ip")
        .with_trusted_proxies(skybouncer::web::parse_trusted_proxies("172.21.0.0/16"));
    let cf_app = skybouncer::web::create_web_router_with_config(
        Arc::clone(&engine),
        None,
        metadata.clone(),
        &cf_cfg,
    );
    for idx in 0..7 {
        let resp = cf_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", format!("203.0.113.{}", idx + 10))
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [172, 21, 0, 9],
                        50000,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "hello world", "preset": "balanced" }))
                            .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "distinct cf-connecting-ip from trusted proxy CIDR must have separate quota"
        );
    }

    // Untrusted peer 192.0.2.99 cannot bypass via cf-connecting-ip on the same router.
    for _ in 0..6 {
        let _ = cf_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", "203.0.113.200")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [192, 0, 2, 99],
                        50001,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "hello", "preset": "balanced" }))
                            .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    let untrusted_7th = cf_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .header("cf-connecting-ip", "203.0.113.201")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [192, 0, 2, 99],
                    50002,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "hello", "preset": "balanced" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(untrusted_7th.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3. `x-forwarded-for` picks rightmost untrusted hop when trusted proxies are configured.
    let xff_cfg = WebServerConfig::default()
        .with_trusted_proxy_header("x-forwarded-for")
        .with_trusted_proxies(skybouncer::web::parse_trusted_proxies(
            "127.0.0.1/32,10.0.0.0/8",
        ));
    let xff_app = skybouncer::web::create_web_router_with_config(engine, None, metadata, &xff_cfg);
    for _ in 0..6 {
        let r = xff_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "198.51.100.1, 203.0.113.55, 10.0.0.8")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        51000,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "hello", "preset": "balanced" }))
                            .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    // Same rightmost untrusted hop (203.0.113.55) even with changed spoofed left entry -> throttled!
    let xff_spoof_left = xff_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "198.51.100.99, 203.0.113.55, 10.0.0.9")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    51001,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "hello", "preset": "balanced" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xff_spoof_left.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_api_simulate_limits_text_cap_log_truncation_and_image_validation() {
    use async_trait::async_trait;
    use skybouncer::classifier::Classifier;

    let protected_did = "did:plc:simtestaaaaaaaaaaaaaaaaa";
    let (engine, cache, _pds, app) = setup_test_web_environment(protected_did).await;
    let tok = create_test_session(&engine, protected_did);

    // 1. Text > 4000 chars -> 400
    let over_text = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "x".repeat(4001) })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_text.status(), StatusCode::BAD_REQUEST);

    // 2. Text == 3500 chars -> 200 and evaluation_log.post_text is truncated to 2000 chars
    let ok_3500 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "y".repeat(3500) })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_3500.status(), StatusCode::OK);
    let logs = cache.list_evaluation_logs(None, None, 10, 0).unwrap();
    assert_eq!(logs.len(), 1);
    assert!(
        logs[0].post_text.chars().count() <= 2000,
        "post_text must be capped at 2000 chars, got {}",
        logs[0].post_text.chars().count()
    );

    // 3. Invalid image_base64 cases -> 400
    for bad_b64 in [
        "!!!not-base64!!!",
        "aGVsbG8=",
        "data:text/plain;base64,aGVsbG8=",
        &"A".repeat(3_000_000),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {tok}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "img test", "image_base64": bad_b64 }))
                            .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 4. Per-DID rate limiting & simulator concurrency semaphore saturation
    struct SlowClassifier {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl Classifier for SlowClassifier {
        async fn classify_with_rubric(
            &self,
            _interaction: &skybouncer::matcher::Interaction,
            _rubric: Option<&RuleRubric>,
        ) -> Result<Verdict, skybouncer::SkybouncerError> {
            self.started.notify_one();
            self.release.notified().await;
            Ok(Verdict::permitted("ok"))
        }
    }

    let pds2 = MockPdsServer::start().await;
    let cache2 = Arc::new(DeduplicationCache::open_in_memory().unwrap());
    let fg2 = Arc::new(FollowGraph::new());
    let gate2 = Arc::new(NonFollowedGate::new(Arc::clone(&fg2)));
    let rubric2 = RuleRubric::new("Block spam", Sensitivity::Medium);
    let modlist2 = Arc::new(
        ModListManager::from_shared_cache(Arc::clone(&cache2)).with_rubric(rubric2.clone()),
    );
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let slow = Arc::new(SlowClassifier {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let engine2 = Arc::new(
        SkybouncerEngine::builder(SkybouncerConfig::new([protected_did], rubric2))
            .with_follow_graph(fg2)
            .with_gate(gate2)
            .with_cache(cache2)
            .with_modlist_manager(modlist2)
            .with_pds_client(Arc::new(pds2.pds_client(protected_did)))
            .with_classifier(slow)
            .build()
            .unwrap(),
    );
    let tok2 = create_test_session(&engine2, protected_did);
    let limited_state =
        skybouncer::web::ApiState::new(Arc::clone(&engine2)).with_simulate_limits(2, 1);
    let sim_router = axum::Router::new()
        .route(
            "/api/simulate",
            axum::routing::post(skybouncer::web::api::simulate_interaction),
        )
        .with_state(limited_state);

    let r_clone = sim_router.clone();
    let t_clone = tok2.clone();
    let req1_task = tokio::spawn(async move {
        r_clone
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {t_clone}"))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "first slow" })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    started.notified().await;

    // Concurrent request hits semaphore saturation (429)
    let busy_resp = sim_router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok2}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "second concurrent" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(busy_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let busy_body = axum::body::to_bytes(busy_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&busy_body).contains("busy processing concurrent"));

    release.notify_one();
    assert_eq!(req1_task.await.unwrap().status(), StatusCode::OK);

    // After req1 releases permit (rate limit already recorded req1 + busy req2 = 2), 3rd hits per-DID rate limit (429)
    let rate_resp = sim_router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok2}"))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "third rate" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rate_resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_api_guest_simulate_global_vs_per_ip_rate_limit_messages() {
    let (engine, _cache, _pds, _app) =
        setup_test_web_environment("did:plc:guestmsgtestaaaaaaaaaa").await;

    // Global cap reached (limit = 2 global, 10 per IP) -> distinct IPs trigger global message
    let mut global_state = skybouncer::web::ApiState::new(Arc::clone(&engine));
    global_state.guest_limiter = Arc::new(skybouncer::web::GuestSandboxLimiter::new(
        10,
        2,
        Duration::from_secs(60),
    ));
    let global_app = axum::Router::new()
        .route(
            "/api/simulate/guest",
            axum::routing::post(skybouncer::web::simulate_guest_interaction),
        )
        .with_state(global_state);

    for octet in 1..=2u8 {
        let ok = global_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/simulate/guest")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                        [198, 51, 100, octet],
                        4000,
                    ))))
                    .body(Body::from(
                        serde_json::to_vec(&json!({ "text": "hi", "preset": "balanced" })).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }
    let global_429 = global_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [198, 51, 100, 99],
                    4000,
                ))))
                .body(Body::from(
                    serde_json::to_vec(&json!({ "text": "hi", "preset": "balanced" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(global_429.status(), StatusCode::TOO_MANY_REQUESTS);
    let global_body = axum::body::to_bytes(global_429.into_body(), usize::MAX)
        .await
        .unwrap();
    let global_text = String::from_utf8_lossy(&global_body);
    assert!(
        global_text.contains("global capacity"),
        "expected global capacity msg, got: {global_text}"
    );
}

#[tokio::test]
async fn test_auth_typeahead_preview_oauth_login_rate_limits_and_resolve_blank_did() {
    let protected_did = "did:plc:ratelimitauthaaaaaaaaa";
    let (engine, _cache, _pds, _app) = setup_test_web_environment(protected_did).await;
    let tok = create_test_session(&engine, protected_did);

    let mock_appview = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.searchActorsTypeahead"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "actors": [] })))
        .mount(&mock_appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(404).set_body_string("missing"))
        .mount(&mock_appview)
        .await;

    let _env_lock = WEB_ENV_LOCK.lock().await;
    let _appview_guard = EnvVarGuard::set("SKYBOUNCER_APPVIEW_ENDPOINT", &mock_appview.uri());

    let metadata = OAuthClientMetadata::new(
        "http://127.0.0.1:3000/oauth/client-metadata.json",
        "http://127.0.0.1:3000/oauth/callback",
    );
    let app = create_web_router(Arc::clone(&engine), None, metadata);

    // 1. Blank ?did=%20%20 on /api/resolve -> 400 Bad Request
    let resolve_blank = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/resolve?did=%20%20")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_blank.status(), StatusCode::BAD_REQUEST);

    // 2. IP rate limit on /api/auth/typeahead (default 30/min per IP)
    let ta_ip = std::net::SocketAddr::from(([203, 0, 113, 120], 1111));
    for _ in 0..30 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/typeahead?q=al")
                    .extension(axum::extract::ConnectInfo(ta_ip))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let ta_429 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/typeahead?q=al")
                .extension(axum::extract::ConnectInfo(ta_ip))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ta_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(ta_429.headers().contains_key("retry-after"));

    // 3. IP rate limit on /api/auth/preview (default 20/min per IP)
    let prev_ip = std::net::SocketAddr::from(([203, 0, 113, 121], 2222));
    for _ in 0..20 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/preview?actor=alice.bsky.social")
                    .extension(axum::extract::ConnectInfo(prev_ip))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let prev_429 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/preview?actor=alice.bsky.social")
                .extension(axum::extract::ConnectInfo(prev_ip))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prev_429.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. IP rate limit on /oauth/login (default 15/min per IP)
    let oauth_ip = std::net::SocketAddr::from(([203, 0, 113, 122], 3333));
    for _ in 0..15 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/oauth/login?handle=alice.bsky.social")
                    .extension(axum::extract::ConnectInfo(oauth_ip))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let oauth_429 = app
        .oneshot(
            Request::builder()
                .uri("/oauth/login?handle=alice.bsky.social")
                .extension(axum::extract::ConnectInfo(oauth_ip))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oauth_429.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_healthz_db_probe_body_limits_and_live_listener_connect_info() {
    let protected_did = "did:plc:healthprobetestaaaaaaaaa";
    let (engine, cache, _pds, app) = setup_test_web_environment(protected_did).await;
    let tok = create_test_session(&engine, protected_did);

    // 1. Router body limits: 64 KiB default rejects 80 KiB on /api/simulate/guest (413),
    //    while /api/simulate allows > 64 KiB (8 MiB override).
    let oversized_guest_json =
        format!(r#"{{"text":"{}","preset":"balanced"}}"#, "a".repeat(80_000));
    let guest_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate/guest")
                .header("content-type", "application/json")
                .body(Body::from(oversized_guest_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(guest_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let sim_over_64k_json = format!(r#"{{"text":"{}"}}"#, "a".repeat(80_000));
    let sim_not_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/simulate")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {tok}"))
                .body(Body::from(sim_over_64k_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sim_not_413.status(), StatusCode::BAD_REQUEST);

    // 2. Live listener ConnectInfo injection + /healthz 200 -> 503 after SQLite probe failure
    let tmp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tmp_listener.local_addr().unwrap().port();
    drop(tmp_listener);

    let cancel = CancellationToken::new();
    let cfg = WebServerConfig::new("127.0.0.1", port);
    let srv_engine = Arc::clone(&engine);
    let srv_cancel = cancel.clone();
    let srv_task = tokio::spawn(async move { run_web_server(cfg, srv_engine, srv_cancel).await });

    let http = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(r) = http.get(format!("{base}/healthz")).send().await {
            assert_eq!(r.status(), StatusCode::OK);
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "live web server failed to bind in time");

    // Verify ConnectInfo is wired on live listener via /api/simulate/guest headers
    let live_guest = http
        .post(format!("{base}/api/simulate/guest"))
        .json(&json!({ "text": "Live test", "preset": "balanced" }))
        .send()
        .await
        .unwrap();
    assert_eq!(live_guest.status(), StatusCode::OK);

    // Break DB liveness check -> /healthz must return 503 Service Unavailable
    cache
        .connection()
        .lock()
        .execute_batch("DROP TABLE mod_list_config;")
        .unwrap();
    let unhealthy = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(unhealthy.status(), StatusCode::SERVICE_UNAVAILABLE);

    cancel.cancel();
    srv_task.await.unwrap().unwrap();
}

// =============================================================================
// PR 5 (v0.3.8) Dedicated Split-SPA, Strict-CSP, ETag, Compression & Pagination Tests
// =============================================================================

#[tokio::test]
async fn test_pr5_split_assets_strict_csp_etag_and_compression() {
    let (_engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;

    // 1. Static asset endpoints return 200, expected Content-Type, ETag, and strict CSP.
    for (path_uri, expected_ct, expected_body) in [
        ("/", "text/html", DASHBOARD_HTML),
        ("/assets/dashboard.css", "text/css", DASHBOARD_CSS),
        (
            "/assets/theme-init.js",
            "application/javascript",
            THEME_INIT_JS,
        ),
        (
            "/assets/dashboard.js",
            "application/javascript",
            DASHBOARD_JS,
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={path_uri}");
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            ct.contains(expected_ct),
            "path={path_uri} expected {expected_ct}, got {ct}"
        );

        let csp = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        assert!(
            csp.contains("script-src 'self'"),
            "path={path_uri} csp={csp}"
        );
        assert!(
            csp.contains("style-src 'self'"),
            "path={path_uri} csp={csp}"
        );
        assert!(
            csp.contains("form-action 'self'"),
            "path={path_uri} csp={csp}"
        );
        assert!(
            !csp.contains("'unsafe-inline'"),
            "CSP must not contain 'unsafe-inline' on {path_uri}: {csp}"
        );

        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(!etag.is_empty(), "missing ETag on {path_uri}");

        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body_bytes.as_ref(), expected_body.as_bytes());

        // 2. Conditional GET with matching ETag returns 304 Not Modified.
        let not_mod = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path_uri)
                    .header("if-none-match", &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            not_mod.status(),
            StatusCode::NOT_MODIFIED,
            "path={path_uri}"
        );
        assert_eq!(
            not_mod.headers().get("etag").and_then(|v| v.to_str().ok()),
            Some(etag.as_str())
        );
    }

    // 3. Verify CompressionLayer negotiates gzip and br on /assets/dashboard.js.
    for enc in ["gzip", "br"] {
        let comp_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/dashboard.js")
                    .header("accept-encoding", enc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(comp_resp.status(), StatusCode::OK);
        assert_eq!(
            comp_resp
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some(enc),
            "expected content-encoding={enc}"
        );
        let compressed_bytes = axum::body::to_bytes(comp_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            !compressed_bytes.is_empty() && compressed_bytes.len() < DASHBOARD_JS.len(),
            "compressed {enc} payload should be smaller than raw JS"
        );
    }

    // 4. Verify DASHBOARD_HTML & DASHBOARD_JS contain zero inline on*= or style= attributes.
    assert!(!DASHBOARD_HTML.contains("<style"));
    assert!(!DASHBOARD_HTML.contains("style=\""));
    assert!(!DASHBOARD_JS.contains("style=\""));
    for handler_attr in [
        "onclick=",
        "oninput=",
        "onchange=",
        "onsubmit=",
        "onkeydown=",
    ] {
        assert!(
            !DASHBOARD_HTML.contains(handler_attr),
            "DASHBOARD_HTML must not contain {handler_attr}"
        );
        assert!(
            !DASHBOARD_JS.contains(handler_attr),
            "DASHBOARD_JS must not contain {handler_attr}"
        );
    }
}

#[tokio::test]
async fn test_pr5_custom_bounce_duration_roundtrip_and_trailing_s() {
    let (engine, _cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let tok = create_test_session(&engine, "did:plc:alice");

    // 1. Numeric custom seconds (3600) round-trips cleanly.
    let resp_num = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "prompt": "Block spam",
                        "sensitivity": "medium",
                        "bounce_duration": 3600
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_num.status(), StatusCode::OK);
    let saved_num: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp_num.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(saved_num.bounce_duration, BounceDuration::Custom(3600));

    // 2. Trailing-s string ("7200s") also parses and persists cleanly.
    let resp_str = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "prompt": "Block spam",
                        "sensitivity": "medium",
                        "bounce_duration": "7200s"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_str.status(), StatusCode::OK);
    let saved_str: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp_str.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(saved_str.bounce_duration, BounceDuration::Custom(7200));

    let get_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let fetched: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(get_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fetched.bounce_duration, BounceDuration::Custom(7200));
}

#[tokio::test]
async fn test_pr5_api_bounces_pagination_and_tenant_scoping() {
    let (engine, cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let admin_tok = create_test_session(&engine, "did:plc:alice");

    // Seed 3 bounces for alice and 2 for bob across distinct timestamps.
    for i in 0..5u64 {
        let protected = if i < 3 {
            "did:plc:alice"
        } else {
            "did:plc:bob"
        };
        cache
            .record_bounce(&BouncedUser {
                subject_did: format!("did:plc:violator{i}"),
                protected_did: protected.to_string(),
                listitem_uri: format!("at://{protected}/app.bsky.graph.listitem/item{i}"),
                listitem_rkey: format!("item{i}"),
                listitem_cid: format!("bafy{i}"),
                category: "Spam".to_string(),
                confidence: 0.95,
                reason: format!("Reason {i}"),
                post_uri: format!("at://did:plc:violator{i}/app.bsky.feed.post/p{i}"),
                post_text: format!("Spam {i}"),
                reply_to_uri: None,
                bounced_at: 1_720_000_000_000_000 + i * 1_000,
                expires_at: None,
            })
            .unwrap();
    }

    // 1. Fleet-wide page 1 (limit=2, offset=0) -> total 5, returns newest 2 (4, 3).
    let p1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?limit=2&offset=0")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::OK);
    let r1: BouncesResponse = serde_json::from_slice(
        &axum::body::to_bytes(p1.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r1.total, 5);
    assert_eq!(r1.bounces.len(), 2);
    assert_eq!(r1.bounces[0].user.subject_did, "did:plc:violator4");

    // 2. Fleet-wide final page (limit=2, offset=4) -> total 5, returns oldest 1 (0).
    let p3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?limit=2&offset=4")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p3.status(), StatusCode::OK);
    let r3: BouncesResponse = serde_json::from_slice(
        &axum::body::to_bytes(p3.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r3.total, 5);
    assert_eq!(r3.bounces.len(), 1);
    assert_eq!(r3.bounces[0].user.subject_did, "did:plc:violator0");

    // 3. Tenant-scoped pagination (user_did=did:plc:bob, limit=1, offset=1) -> total 2, returns 1.
    let bob_p2 = app
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:bob&limit=1&offset=1")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_p2.status(), StatusCode::OK);
    let bob_res: BouncesResponse = serde_json::from_slice(
        &axum::body::to_bytes(bob_p2.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bob_res.total, 2);
    assert_eq!(bob_res.bounces.len(), 1);
    assert_eq!(bob_res.bounces[0].user.protected_did, "did:plc:bob");
    assert_eq!(bob_res.bounces[0].user.subject_did, "did:plc:violator3");
}

#[tokio::test]
async fn test_api_bounces_server_side_search_and_pagination_ui_contract() {
    let (engine, cache, _pds, app) = setup_test_web_environment("did:plc:alice").await;
    let admin_tok = create_test_session(&engine, "did:plc:alice");

    cache
        .set_handle_for_did("did:plc:spammer_a", "airdrop.bot.test")
        .unwrap();
    cache
        .set_handle_for_did("did:plc:spammer_b", "harasser.test")
        .unwrap();

    for (idx, (did, cat, reason, text)) in [
        (
            "did:plc:spammer_a",
            "crypto_spam",
            "Free 100% airdrop lure",
            "Claim free coins now",
        ),
        (
            "did:plc:spammer_b",
            "harassment",
            "Personal attack",
            "Rude insult",
        ),
        (
            "did:plc:spammer_c",
            "crypto_spam",
            "Token presale spam",
            "Buy presale tokens",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        cache
            .record_bounce(&skybouncer::modlist::BouncedUser {
                subject_did: did.to_string(),
                listitem_uri: format!("at://did:plc:alice/app.bsky.graph.listitem/rk_q_{idx}"),
                listitem_rkey: format!("rk_q_{idx}"),
                listitem_cid: format!("cid_q_{idx}"),
                category: cat.to_string(),
                confidence: 0.95,
                reason: reason.to_string(),
                post_uri: format!("at://{did}/app.bsky.feed.post/p{idx}"),
                bounced_at: 1_750_000_000_000_000 + (idx as u64) * 1000,
                protected_did: "did:plc:alice".to_string(),
                post_text: text.to_string(),
                expires_at: None,
                reply_to_uri: None,
            })
            .unwrap();
    }

    // 1. Server-side search across pages by category with limit=1, offset=1.
    let resp_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:alice&q=crypto_spam&limit=1&offset=1")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cat.status(), StatusCode::OK);
    let body_cat: BouncesResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp_cat.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_cat.total, 2);
    assert_eq!(body_cat.bounces.len(), 1);
    assert_eq!(body_cat.bounces[0].user.subject_did, "did:plc:spammer_a");

    // 2. Server-side search by '@handle' and literal '%' substring.
    let resp_handle = app
        .oneshot(
            Request::builder()
                .uri("/api/bounces?user_did=did:plc:alice&q=%40airdrop.bot&limit=10&offset=0")
                .header("cookie", format!("skybouncer_session={admin_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_handle.status(), StatusCode::OK);
    let body_handle: BouncesResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp_handle.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_handle.total, 1);
    assert_eq!(body_handle.bounces[0].user.subject_did, "did:plc:spammer_a");

    // 3. Verify all 5 dashboard list pagination landmarks and controls are wired in HTML & JS.
    for id in [
        "bounces-pagination",
        "bounces-page-size",
        "bounces-pages",
        "allowlist-search-input",
        "allowlist-pagination",
        "allowlist-page-size",
        "allowlist-pages",
        "evals-pagination",
        "evals-page-size",
        "evals-pages",
        "tenants-pagination",
        "tenants-page-size",
        "tenants-pages",
        "storms-pagination",
        "storms-page-size",
        "storms-pages",
    ] {
        assert!(
            skybouncer::web::DASHBOARD_HTML.contains(id),
            "DASHBOARD_HTML missing pagination element id={id}"
        );
        assert!(
            skybouncer::web::DASHBOARD_JS.contains(id),
            "DASHBOARD_JS missing pagination wiring for id={id}"
        );
    }
}

#[tokio::test]
async fn test_api_rules_storm_defense_roundtrip_and_me_status_exposure() {
    let alice = "did:plc:alice";
    let (engine, _cache, _pds, app) = setup_test_web_environment(alice).await;
    engine
        .tenant_registry()
        .register_or_update(
            &skybouncer::Tenant::new(alice)
                .with_handle("alice.bsky.social")
                .with_rubric(RuleRubric::new("Block spam", Sensitivity::Medium)),
        )
        .unwrap();
    let tok = create_test_session(&engine, alice);

    // 1. Default GET /api/rules includes default StormDefensePolicy
    let get1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get1.status(), StatusCode::OK);
    let r1: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(get1.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        r1.storm_defense,
        skybouncer::dogpile::StormDefensePolicy::default()
    );

    // 2. POST /api/rules persists custom StormDefensePolicy
    let custom = skybouncer::dogpile::StormDefensePolicy::default()
        .with_auto_tighten_sensitivity(false)
        .with_auto_detach_quotes(true)
        .with_auto_lock_replies(true)
        .with_auto_shield_min_severity(skybouncer::dogpile::StormSeverity::High)
        .with_auto_lock_policy(skybouncer::dogpile::ThreadgatePolicy::FollowingAndFollowers)
        .with_auto_unlock_on_resolve(false);

    let post = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .header("origin", "http://127.0.0.1:3000")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_string(&serde_json::json!({
                        "prompt": "Block spam and dogpiles",
                        "sensitivity": "medium",
                        "bounce_duration": "permanent",
                        "bypass_incoming_followers": true,
                        "storm_defense": custom
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post.status(), StatusCode::OK);
    let r2: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(post.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r2.storm_defense, custom);

    // 3. Subsequent GET /api/rules and GET /api/me return persisted custom policy
    let get2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .header("cookie", format!("skybouncer_session={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let r3: RulesResponse = serde_json::from_slice(
        &axum::body::to_bytes(get2.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r3.storm_defense, custom);

    let me = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("cookie", format!("skybouncer_session={tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(me.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        me_json["rubric"]["storm_defense"]["auto_detach_quotes"],
        true
    );
    assert_eq!(
        me_json["rubric"]["storm_defense"]["auto_lock_replies"],
        true
    );
    assert_eq!(
        me_json["rubric"]["storm_defense"]["auto_shield_min_severity"],
        "high"
    );
    assert_eq!(
        me_json["rubric"]["storm_defense"]["auto_lock_policy"],
        "following_and_followers"
    );
}
