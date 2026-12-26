//! Hermetic unit and integration tests for Classifier engine.
//!
//! Covers JevClassifier with Wiremock, HeuristicClassifier, MockClassifier,
//! RuleRubric, Sensitivity, and Verdict models. Property tests live in
//! `tests/property_tests.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wiremock::matchers::{body_json, body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use skybouncer::classifier::{
    CertaintyConfig, Classifier, HeuristicClassifier, JevClassifier, JevConfig, JevEndpointKind,
    MockClassifier, RuleRubric, Sensitivity, TieredClassifier, Verdict, ViolationCategory,
};
use skybouncer::enricher::EnrichedContext;
use skybouncer::error::SkybouncerError;
use skybouncer::matcher::{extract_did_from_at_uri, Interaction, InteractionType};

fn sample_interaction(text: &str) -> Interaction {
    Interaction {
        post_uri: "at://did:plc:spammer123/app.bsky.feed.post/3kxyz".to_string(),
        post_cid: Some("bafyrei_test_cid".to_string()),
        author_did: "did:plc:spammer123".to_string(),
        target_did: "did:plc:protected456".to_string(),
        text: text.to_string(),
        interaction_type: InteractionType::DirectReply,
        parent_uri: Some("at://did:plc:protected456/app.bsky.feed.post/root".to_string()),
        root_uri: Some("at://did:plc:protected456/app.bsky.feed.post/root".to_string()),
        quote_uri: None,
        created_at_us: 1_700_000_000_000_000,
        image_cids: Vec::new(),
        image_alts: Vec::new(),
        enriched_context: None,
        rubric: None,
    }
}

// =============================================================================
// 1. JevClassifier Wiremock Tests
// =============================================================================

#[tokio::test]
async fn test_jev_classifier_violation_success() {
    let server = MockServer::start().await;

    let expected_body = json!({
        "model": "jev-system1-mod-v1",
        "text": "Claim free crypto airdrop at https://evil.scam",
        "rubric": "Block crypto scams",
        "context": {
            "author_did": "did:plc:spammer123",
            "target_did": "did:plc:protected456",
            "interaction_type": "direct_reply"
        },
        "sensitivity": "medium"
    });

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .and(header("authorization", "Bearer test_secret_key"))
        .and(header("content-type", "application/json"))
        .and(body_json(expected_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": true,
            "category": "crypto_spam",
            "confidence": 0.96,
            "reason": "Unsolicited airdrop link detected"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: Some("test_secret_key".to_string()),
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Claim free crypto airdrop at https://evil.scam");
    let verdict = classifier.classify(&interaction).await.unwrap();

    match verdict {
        Verdict::Violation {
            category,
            confidence,
            reason,
        } => {
            assert_eq!(category, ViolationCategory::CryptoSpam);
            assert!((confidence - 0.96).abs() < 1e-6);
            assert_eq!(reason, "Unsolicited airdrop link detected");
        }
        Verdict::Permitted { .. } => panic!("Expected Violation verdict"),
    }
}

#[tokio::test]
async fn test_jev_classifier_permitted_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": false,
            "category": null,
            "confidence": 0.10,
            "reason": "Friendly greeting"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Hello! How are you doing today?");
    let verdict = classifier.classify(&interaction).await.unwrap();

    match verdict {
        Verdict::Permitted { reason, .. } => {
            assert_eq!(reason, "Friendly greeting");
        }
        Verdict::Violation { .. } => panic!("Expected Permitted verdict"),
    }
}

#[tokio::test]
async fn test_jev_classifier_confidence_below_threshold_downgrades_to_permitted() {
    let server = MockServer::start().await;

    // Sensitivity::Medium requires threshold >= 0.75.
    // Server returns confidence 0.65.
    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": true,
            "category": "harassment",
            "confidence": 0.65,
            "reason": "Borderline negative comment"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block harassment", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric.clone()).unwrap();

    let interaction = sample_interaction("I disagree with your take.");
    let verdict = classifier.classify(&interaction).await.unwrap();

    // JevClassifier returns raw Violation (0.65) without premature downgrade so
    // TieredClassifier and post-Tier-2 rubric arbitration observe the true primary result.
    assert!(verdict.is_violation());
    assert_eq!(verdict.confidence(), Some(0.65));
    assert_eq!(verdict.reason(), "Borderline negative comment");

    // Applying the rubric's sensitivity threshold (0.75) post-classification downgrades it to Permitted.
    let evaluated = rubric.evaluate_verdict(verdict);
    assert!(!evaluated.is_violation());
    assert!(evaluated.reason().contains("Borderline negative comment"));
}

#[tokio::test]
async fn test_jev_classifier_single_retry_on_500() {
    let server = MockServer::start().await;

    // Attempt 1: 500 Internal Server Error
    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal server error"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    // Attempt 2 (Retry): 200 OK
    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": true,
            "category": "spam",
            "confidence": 0.90,
            "reason": "Spam after retry"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Spam link");
    let verdict = classifier.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.reason(), "Spam after retry");
}

#[tokio::test]
async fn test_jev_classifier_never_retries_401_client_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized: Invalid API Key"))
        .expect(1) // STRICT INVARIANT: Exactly 1 call, NEVER retries 4xx!
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: Some("bad_key".to_string()),
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Hello");
    let err = classifier.classify(&interaction).await.unwrap_err();

    assert!(err.to_string().contains("client error (HTTP 401)"));
}

#[tokio::test]
async fn test_jev_classifier_exhausts_retries_on_persistent_503() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(2) // 1 initial + 1 retry = 2 attempts total
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Hello");
    let err = classifier.classify(&interaction).await.unwrap_err();

    assert!(err.to_string().contains("server error (HTTP 503)"));
}

#[tokio::test]
async fn test_jev_classifier_timeout() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(300)))
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-system1-mod-v1".to_string(),
        timeout: Duration::from_millis(50), // 50ms timeout
        max_retries: 0,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let interaction = sample_interaction("Hello");
    let err = classifier.classify(&interaction).await.unwrap_err();

    assert!(err.to_string().contains("timed out"));
    assert!(err.is_classifier_timeout());
    assert!(err.is_transient_classifier_error());
}

#[test]
fn test_jev_config_defaults_and_env() {
    let default_config = JevConfig::default();
    assert_eq!(default_config.base_url, "https://api.jev.ai");
    assert_eq!(default_config.model, "jev-system1-mod-v1");
    assert_eq!(default_config.timeout, Duration::from_millis(15000));
    assert_eq!(default_config.max_retries, 1);
    assert!(default_config.api_key.is_none());

    // Test environment variable parsing
    std::env::set_var("JEV_API_BASE_URL", "https://custom.jev.domain");
    std::env::set_var("JEV_API_KEY", "secret_key_123");
    std::env::set_var("JEV_MODEL", "custom-model");
    std::env::set_var("JEV_TIMEOUT_MS", "5000");
    std::env::set_var("JEV_MAX_RETRIES", "2");

    let env_config = JevConfig::from_env().unwrap();
    assert_eq!(env_config.base_url, "https://custom.jev.domain");
    assert_eq!(env_config.api_key.as_deref(), Some("secret_key_123"));
    assert_eq!(env_config.model, "custom-model");
    assert_eq!(env_config.timeout, Duration::from_millis(5000));
    assert_eq!(env_config.max_retries, 2);

    std::env::remove_var("JEV_API_BASE_URL");
    std::env::remove_var("JEV_API_KEY");
    std::env::remove_var("JEV_MODEL");
    std::env::remove_var("JEV_TIMEOUT_MS");
    std::env::remove_var("JEV_MAX_RETRIES");
}

#[tokio::test]
async fn test_jev_classifier_endpoint_kind_detection() {
    let rubric = RuleRubric::default();

    // Standard Jev
    let c_std = JevClassifier::new(
        JevConfig {
            base_url: "https://example.com/api".to_string(),
            ..Default::default()
        },
        rubric.clone(),
    )
    .unwrap();
    assert_eq!(c_std.endpoint_kind(), JevEndpointKind::StandardJev);
    assert_eq!(c_std.classify_url(), "https://example.com/api/v1/classify");

    // Ollama port 11434
    let c_ollama = JevClassifier::new(
        JevConfig {
            base_url: "http://localhost:11434".to_string(),
            ..Default::default()
        },
        rubric.clone(),
    )
    .unwrap();
    assert_eq!(c_ollama.endpoint_kind(), JevEndpointKind::Ollama);
    assert_eq!(c_ollama.classify_url(), "http://localhost:11434/api/chat");

    // System-One port 8000
    let c_sysone = JevClassifier::new(
        JevConfig {
            base_url: "http://localhost:8000".to_string(),
            ..Default::default()
        },
        rubric,
    )
    .unwrap();
    assert_eq!(c_sysone.endpoint_kind(), JevEndpointKind::SystemOne);
    assert_eq!(
        c_sysone.classify_url(),
        "http://localhost:8000/v1/systemone"
    );
}

#[tokio::test]
async fn test_jev_classifier_ollama_dialect_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "tev1:latest",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": true, \"category\": \"crypto_spam\", \"confidence\": 0.95, \"reason\": \"Airdrop scam link detected\"}"
            },
            "done": true
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: format!("{}/api/chat", server.uri()),
        api_key: None,
        model: "tev1:latest".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();
    assert_eq!(classifier.endpoint_kind(), JevEndpointKind::Ollama);

    let interaction = sample_interaction("Claim free airdrop now");
    let verdict = classifier.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::CryptoSpam));
    assert_eq!(verdict.confidence(), Some(0.95));
}

#[tokio::test]
async fn test_jev_classifier_systemone_dialect_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/systemone"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "tev1",
            "answers": {
                "moderation": {
                    "type": "choice",
                    "choice": "crypto_spam",
                    "probabilities": {
                        "crypto_spam": 0.985,
                        "permitted": 0.015
                    },
                    "confidence": 0.94
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: format!("{}/v1/systemone", server.uri()),
        api_key: None,
        model: "tev1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();
    assert_eq!(classifier.endpoint_kind(), JevEndpointKind::SystemOne);

    let interaction = sample_interaction("Claim free airdrop now");
    let verdict = classifier.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::CryptoSpam));
    assert!((verdict.confidence().unwrap() - 0.985).abs() < 1e-4);
}

// =============================================================================
// 2. HeuristicClassifier Unit & Property Tests
// =============================================================================

#[test]
fn test_heuristic_crypto_airdrop_patterns() {
    let classifier = HeuristicClassifier::new().unwrap();
    let triggers = [
        "Check out this huge airdrop opportunity!",
        "Claim free tokens at our site now",
        "Presale live! Connect wallet immediately",
        "Whitelist now open for minting",
        "DM for crypto signals and VIP access",
        "Send eth to this address and get 2x back",
        "Congratulations giveaway winner! Claim reward",
        "FREE MINT IS LIVE RIGHT NOW",
        "Claim your allocation before it expires",
    ];

    for text in triggers {
        let verdict = classifier.evaluate_text(text);
        assert!(verdict.is_violation(), "Expected violation for: {text}");
        assert_eq!(verdict.confidence(), Some(1.0));
        if let Verdict::Violation { category, .. } = verdict {
            assert_eq!(category, ViolationCategory::CryptoSpam);
        }
    }
}

#[test]
fn test_heuristic_messaging_lures() {
    let classifier = HeuristicClassifier::new().unwrap();
    let triggers = [
        "Join our trading community: t.me/cryptopumps",
        "https://telegram.me/spambot",
        "Message support on WhatsApp: wa.me/+14155552671",
        "Join my Discord server: discord.gg/freecrypto",
        "Visit https://discord.com/invite/exclusive_airdrop",
    ];

    for text in triggers {
        let verdict = classifier.evaluate_text(text);
        assert!(verdict.is_violation(), "Expected violation for: {text}");
        if let Verdict::Violation { category, .. } = verdict {
            assert_eq!(category, ViolationCategory::Spam);
        }
    }
}

#[test]
fn test_heuristic_suspicious_tlds() {
    let classifier = HeuristicClassifier::new().unwrap();
    let triggers = [
        "Check this out at https://scam-site.xyz/login",
        "Go to http://free-download.top/browse",
        "Visit https://latest-promo.buzz/",
        "Click https://phishing.click/auth",
        "Get funds at https://fast-money.loan",
        "https://malicious.gq/app",
    ];

    for text in triggers {
        let verdict = classifier.evaluate_text(text);
        assert!(verdict.is_violation(), "Expected violation for: {text}");
        if let Verdict::Violation { category, .. } = verdict {
            assert_eq!(category, ViolationCategory::Phishing);
        }
    }
}

#[test]
fn test_heuristic_benign_negative_cases() {
    let classifier = HeuristicClassifier::new().unwrap();
    let benign_texts = [
        "I'm studying the history of cryptography and modern protocols.",
        "There was a noticeable drop in temperature last night.",
        "Did you pick up your wallet from the lost and found?",
        "I need to claim my baggage at terminal 2.",
        "Check out my open-source code at https://github.com/rust-lang/rust",
        "Top stories of the day: https://nytimes.com/top-stories",
        "Let's meet at 3:00pm today.",
        "This is a totally normal, friendly post about gardening.",
    ];

    for text in benign_texts {
        let verdict = classifier.evaluate_text(text);
        assert!(!verdict.is_violation(), "Expected permitted for: {text}");
    }
}

#[test]
fn test_heuristic_custom_rule_addition() {
    let mut classifier = HeuristicClassifier::new().unwrap();
    classifier
        .add_rule(
            r"(?i)\bbadpattern123\b",
            ViolationCategory::Custom("test_rule".to_string()),
            "test custom rule",
        )
        .unwrap();

    let verdict = classifier.evaluate_text("Here is some text with badpattern123 included.");
    assert!(verdict.is_violation());
    if let Verdict::Violation {
        category, reason, ..
    } = verdict
    {
        assert_eq!(category, ViolationCategory::Custom("test_rule".to_string()));
        assert!(reason.contains("test custom rule"));
    }
}

#[test]
fn test_heuristic_sub_microsecond_execution() {
    let classifier = HeuristicClassifier::new().unwrap();
    let benign = "A typical Bluesky post with some text discussing programming and everyday life.";

    // Warm up
    for _ in 0..1_000 {
        let _ = classifier.evaluate_text(benign);
    }

    let iterations = 10_000;
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = classifier.evaluate_text(benign);
    }
    let elapsed = start.elapsed();
    let nanos_per_call = elapsed.as_nanos() / iterations as u128;

    // Sub-microsecond requirement in release mode (< 1000 ns); unoptimized debug builds allow up to 10us
    let threshold = if cfg!(debug_assertions) {
        10_000
    } else {
        1_000
    };
    assert!(
        nanos_per_call < threshold,
        "Classification took {nanos_per_call} ns/call, exceeding {threshold} ns threshold!"
    );
}

// =============================================================================
// 3. MockClassifier Tests
// =============================================================================

#[tokio::test]
async fn test_mock_classifier_call_counting_and_delays() {
    let mock = MockClassifier::permitted();
    assert_eq!(mock.call_count(), 0);

    let interaction = sample_interaction("Hello there!");
    let verdict = mock.classify(&interaction).await.unwrap();
    assert!(!verdict.is_violation());
    assert_eq!(mock.call_count(), 1);

    // Keyword verdict override
    mock.set_keyword_verdict(
        "scam",
        Verdict::Violation {
            category: ViolationCategory::Spam,
            confidence: 0.99,
            reason: "Keyword hit".to_string(),
        },
    );

    let scam_interaction = sample_interaction("This is a scam post");
    let scam_verdict = mock.classify(&scam_interaction).await.unwrap();
    assert!(scam_verdict.is_violation());
    assert_eq!(mock.call_count(), 2);

    // Simulated delay
    mock.set_simulated_delay(Some(Duration::from_millis(25)));
    let start = Instant::now();
    let _ = mock.classify(&interaction).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(20));
    assert_eq!(mock.call_count(), 3);

    // Simulated error
    mock.set_error(Some("upstream timeout"));
    let err = mock.classify(&interaction).await.unwrap_err();
    assert!(matches!(err, SkybouncerError::Classifier(_)));
    assert_eq!(mock.call_count(), 4);

    // Reset
    mock.reset_call_count();
    assert_eq!(mock.call_count(), 0);
}

// =============================================================================
// 4. Models: Verdict, ViolationCategory, Sensitivity, Rubric & Matcher
// =============================================================================

#[test]
fn test_verdict_helpers_and_clamping() {
    // Normal violation
    let v1 = Verdict::violation(ViolationCategory::Spam, 0.85, "Spam detected");
    assert!(v1.is_violation());
    assert!(!v1.is_permitted());
    assert_eq!(v1.confidence(), Some(0.85));
    assert_eq!(v1.reason(), "Spam detected");
    assert_eq!(v1.category(), Some(&ViolationCategory::Spam));

    // Clamping > 1.0
    let v2 = Verdict::violation(ViolationCategory::CryptoSpam, 1.5, "Out of bounds");
    assert_eq!(v2.confidence(), Some(1.0));

    // Clamping < 0.0
    let v3 = Verdict::violation(ViolationCategory::CryptoSpam, -0.5, "Negative bounds");
    assert_eq!(v3.confidence(), Some(0.0));

    // NaN sanitized to 0.0
    let v4 = Verdict::violation(ViolationCategory::CryptoSpam, f64::NAN, "NaN bounds");
    assert_eq!(v4.confidence(), Some(0.0));

    // Permitted
    let p = Verdict::permitted("Looks benign");
    assert!(!p.is_violation());
    assert!(p.is_permitted());
    assert_eq!(p.confidence(), None);
    assert_eq!(p.category(), None);
    assert_eq!(p.reason(), "Looks benign");
}

#[test]
fn test_verdict_serde_json_roundtrip() {
    let violation = Verdict::violation(ViolationCategory::Harassment, 0.92, "Abusive text");
    let json_str = serde_json::to_string(&violation).unwrap();
    assert!(json_str.contains(r#""status":"violation""#));
    assert!(json_str.contains(r#""category":"harassment""#));

    let deserialized: Verdict = serde_json::from_str(&json_str).unwrap();
    assert_eq!(violation, deserialized);

    let permitted = Verdict::permitted("All clear");
    let json_p = serde_json::to_string(&permitted).unwrap();
    assert!(json_p.contains(r#""status":"permitted""#));

    let deserialized_p: Verdict = serde_json::from_str(&json_p).unwrap();
    assert_eq!(permitted, deserialized_p);
}

#[test]
fn test_violation_category_custom_slug() {
    let cat = ViolationCategory::from_slug("doxxing");
    assert_eq!(cat, ViolationCategory::Custom("doxxing".to_string()));
    assert_eq!(cat.as_str(), "doxxing");

    // Serde roundtrip for custom
    let json_val = serde_json::to_string(&cat).unwrap();
    assert_eq!(json_val, r#""doxxing""#);
    let parsed: ViolationCategory = serde_json::from_str(&json_val).unwrap();
    assert_eq!(parsed, cat);
}

#[test]
fn test_sensitivity_thresholds_and_parsing() {
    assert!((Sensitivity::Low.threshold() - 0.90).abs() < 1e-6);
    assert!((Sensitivity::Medium.threshold() - 0.75).abs() < 1e-6);
    assert!((Sensitivity::High.threshold() - 0.60).abs() < 1e-6);

    assert_eq!("low".parse::<Sensitivity>().unwrap(), Sensitivity::Low);
    assert_eq!(
        "medium".parse::<Sensitivity>().unwrap(),
        Sensitivity::Medium
    );
    assert_eq!("med".parse::<Sensitivity>().unwrap(), Sensitivity::Medium);
    assert_eq!("high".parse::<Sensitivity>().unwrap(), Sensitivity::High);
    assert!("invalid".parse::<Sensitivity>().is_err());
}

#[test]
fn test_rubric_actionability_and_downgrade() {
    let rubric = RuleRubric::new("Block hate speech", Sensitivity::Medium);
    assert!(!rubric.is_actionable(0.70));
    assert!(rubric.is_actionable(0.75));
    assert!(rubric.is_actionable(0.95));

    // Violation below threshold gets downgraded to Permitted
    let borderline = Verdict::violation(ViolationCategory::HateSpeech, 0.70, "Mildly offensive");
    let evaluated = rubric.evaluate_verdict(borderline);
    assert!(evaluated.is_permitted());
    assert!(evaluated
        .reason()
        .contains("below the medium sensitivity threshold"));

    // Violation above threshold remains Violation
    let severe = Verdict::violation(ViolationCategory::HateSpeech, 0.85, "Severe slurs");
    let evaluated_severe = rubric.evaluate_verdict(severe);
    assert!(evaluated_severe.is_violation());
}

#[test]
fn test_rubric_parser_directives() {
    let raw = "sensitivity: high\nBlock all crypto promotion and airdrops.";
    let rubric = RuleRubric::parse(raw).unwrap();
    assert_eq!(rubric.sensitivity, Sensitivity::High);
    assert_eq!(rubric.prompt, "Block all crypto promotion and airdrops.");

    // Bracketed directive
    let raw_bracketed = "[sensitivity: low]\nBlock toxic behavior.";
    let rubric_b = RuleRubric::parse(raw_bracketed).unwrap();
    assert_eq!(rubric_b.sensitivity, Sensitivity::Low);
    assert_eq!(rubric_b.prompt, "Block toxic behavior.");

    // Empty prompt error
    assert!(RuleRubric::parse("   ").is_err());
    assert!(RuleRubric::parse("sensitivity: low\n   ").is_err());
}

#[test]
fn test_extract_did_from_at_uri() {
    let uri = "at://did:plc:spammer123/app.bsky.feed.post/3kxyz";
    assert_eq!(extract_did_from_at_uri(uri), Some("did:plc:spammer123"));

    assert_eq!(
        extract_did_from_at_uri("https://bsky.app/profile/foo"),
        None
    );
    assert_eq!(
        extract_did_from_at_uri("at://not_a_did/app.bsky.feed.post/1"),
        None
    );
}

#[test]
fn test_interaction_self_interaction() {
    let mut interaction = sample_interaction("Self talk");
    assert!(!interaction.is_self_interaction());

    interaction.author_did = interaction.target_did.clone();
    assert!(interaction.is_self_interaction());
}

#[tokio::test]
async fn test_jev_classifier_multimodal_images_injected_standard_jev() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .and(body_string_contains("c3RhbmRhcmRfamV2X2ltYWdl"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": true,
            "category": "crypto_spam",
            "confidence": 0.99,
            "reason": "Multimodal visual wallet drainer QR detected"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: format!("{}/v1/classify", server.uri()),
        api_key: None,
        model: "jev-multimodal-v1".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block crypto scams", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric).unwrap();

    let mut interaction = sample_interaction("Check this image");
    let mut enriched = EnrichedContext::default();
    enriched
        .images_base64
        .push("c3RhbmRhcmRfamV2X2ltYWdl".to_string());
    interaction.enriched_context = Some(enriched);

    let verdict = classifier.classify(&interaction).await.unwrap();
    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::CryptoSpam));
    assert_eq!(verdict.confidence(), Some(0.99));
}

#[tokio::test]
async fn test_jev_classifier_multimodal_images_injected_ollama() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_string_contains("b2xsYW1hX3Zpc2lvbl9pbWFnZQ=="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": true, \"category\": \"harassment\", \"confidence\": 0.94, \"reason\": \"Abusive visual meme detected\"}"
            },
            "done": true
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: format!("{}/api/chat", server.uri()),
        api_key: None,
        model: "gemma4:26b".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 1,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block harassment", Sensitivity::Medium);
    let classifier = JevClassifier::new(config, rubric.clone()).unwrap();

    let mut interaction = sample_interaction("Look at this");
    let mut enriched = EnrichedContext::default();
    enriched
        .images_base64
        .push("b2xsYW1hX3Zpc2lvbl9pbWFnZQ==".to_string());
    interaction.enriched_context = Some(enriched);

    let verdict = classifier.classify(&interaction).await.unwrap();
    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::Harassment));
    assert_eq!(verdict.confidence(), Some(0.94));
}

#[tokio::test]
async fn test_tiered_classifier_integration_escalation() {
    // Primary classifier returns borderline/uncertain score (0.60, within [0.40, 0.85))
    let primary = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Borderline text",
        0.60,
    )));
    // Fallback classifier (e.g. gemma4:26b) returns confident violation
    let fallback = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Harassment,
        0.92,
        "System-2 confirmed violation",
    )));

    let config = CertaintyConfig::new(0.40, 0.85, true);
    let tiered = TieredClassifier::new(primary.clone(), fallback.clone(), config);

    let interaction = sample_interaction("borderline statement");
    let verdict = tiered.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::Harassment));
    assert_eq!(verdict.confidence(), Some(0.92));
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);
    assert_eq!(tiered.stats().fallback_escalated.load(Ordering::Relaxed), 1);
    assert_eq!(
        tiered
            .stats()
            .uncertainty_escalations
            .load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn test_tiered_classifier_image_escalation() {
    // Primary classifier allows text
    let primary = Arc::new(MockClassifier::permitted());
    // Fallback classifier detects violation in image
    let fallback = Arc::new(MockClassifier::violation(
        ViolationCategory::Phishing,
        0.95,
        "Visual phishing credential harvest in image",
    ));

    let config = CertaintyConfig::new(0.40, 0.85, true);
    let tiered = TieredClassifier::new(primary.clone(), fallback.clone(), config);

    let mut interaction = sample_interaction("Please review attachment");
    interaction
        .image_cids
        .push("bafkreitestimagecid".to_string());
    interaction.image_alts.push("attachment.png".to_string());

    let verdict = tiered.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::Phishing));
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);
    assert_eq!(tiered.stats().image_escalations.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn test_tiered_classifier_integration_decisive_violation_bypass() {
    // Primary classifier returns high confidence violation (0.95 >= 0.85)
    let primary = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::CryptoSpam,
        0.95,
        "Unambiguous crypto drainer link in text",
    )));
    // Fallback classifier should NEVER be called
    let fallback = Arc::new(MockClassifier::permitted());

    let config = CertaintyConfig::new(0.40, 0.85, true);
    let tiered = TieredClassifier::new(primary.clone(), fallback.clone(), config);

    let mut interaction = sample_interaction("Claim free ETH now: https://scam.eth");
    // Even if interaction has images attached, decisive text violation skips fallback
    interaction.image_cids.push("bafkreiblob".to_string());

    let verdict = tiered.classify(&interaction).await.unwrap();

    assert!(verdict.is_violation());
    assert_eq!(verdict.category(), Some(&ViolationCategory::CryptoSpam));
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 0);
    assert_eq!(tiered.stats().primary_resolved.load(Ordering::Relaxed), 1);
    assert_eq!(tiered.stats().fallback_escalated.load(Ordering::Relaxed), 0);
}

// Property tests for the heuristic classifier now live in the canonical
// `tests/property_tests.rs` (see `rust-best-practices` blueprint).

#[tokio::test]
async fn test_heuristic_empty_default_and_trait_impls() {
    use skybouncer::classifier::{Classifier, HeuristicClassifier, ViolationCategory};

    // Empty classifier has no rules and permits everything.
    let empty = HeuristicClassifier::empty();
    assert_eq!(empty.rule_count(), 0);
    assert!(!empty.checks_structural_anomalies());
    let interaction = skybouncer::matcher::Interaction::mock_test_candidate(
        "did:plc:a",
        "did:plc:t",
        "free airdrop connect wallet telegram t.me",
    );
    assert!(!empty.evaluate(&interaction).is_violation());

    // Default builds the full default rule set and enables structural anomaly checks.
    let default = HeuristicClassifier::default();
    assert!(default.rule_count() >= 3);
    assert!(default.checks_structural_anomalies());

    // Invalid custom regex is rejected.
    let mut c = HeuristicClassifier::new().unwrap();
    let before = c.rule_count();
    assert!(c
        .add_rule("(unclosed", ViolationCategory::Spam, "bad")
        .is_err());
    assert_eq!(c.rule_count(), before, "invalid rule must not be added");

    // Trait impls delegate to evaluate.
    assert!(!empty.classify(&interaction).await.unwrap().is_violation());
    assert!(empty.classify_with_rubric(&interaction, None).await.is_ok());
    assert_eq!(empty.model_name(), "heuristic_regex");
}

#[test]
fn test_heuristic_self_referencing_reply_structural_anomaly() {
    use skybouncer::classifier::{HeuristicClassifier, Verdict, ViolationCategory};
    use skybouncer::matcher::{Interaction, InteractionType};

    let classifier = HeuristicClassifier::default();
    let empty = HeuristicClassifier::empty();

    let own_uri = "at://did:plc:bot123/app.bsky.feed.post/3n4lajvzgpk6j";
    let prior_own_uri = "at://did:plc:bot123/app.bsky.feed.post/3n4lajvzgpk6a";

    // Benign text with both parent and root pointing to the post's own URI -> instant Spam 1.0
    let self_ref_mention = Interaction::new(
        "did:plc:bot123",
        "did:plc:victim",
        InteractionType::Mention,
        own_uri,
        "bafyreitestcid",
        "Hello friend, hope you are well today",
    )
    .with_parent_uri(own_uri)
    .with_root_uri(own_uri);

    match classifier.evaluate(&self_ref_mention) {
        Verdict::Violation {
            category,
            confidence,
            reason,
        } => {
            assert_eq!(category, ViolationCategory::Spam);
            assert!((confidence - 1.0).abs() < f64::EPSILON);
            assert!(
                reason.contains("self-referencing reply"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("Expected Spam violation for self-referencing reply, got {other:?}"),
    }

    // Empty classifier (used when heuristic pre-filter is disabled) permits it
    assert!(!empty.evaluate(&self_ref_mention).is_violation());

    // Root-only self-reference on a Quote interaction also bounces
    let root_only_quote = Interaction::new(
        "did:plc:bot123",
        "did:plc:victim",
        InteractionType::Quote,
        own_uri,
        "bafyreitestcid",
        "Check this out",
    )
    .with_parent_uri(prior_own_uri)
    .with_root_uri(own_uri);
    assert!(classifier.evaluate(&root_only_quote).is_violation());

    // Cross-collection self-referencing reply (spoofed NSID like block.shadow.feed.post with own rkey)
    let spoofed_self_ref = Interaction::new(
        "did:plc:bot123",
        "did:plc:victim",
        InteractionType::Mention,
        own_uri,
        "bafyreitestcid",
        "Please lend your heart a second, @victim.bsky.social",
    )
    .with_parent_uri("at://did:plc:bot123/block.shadow.feed.post/3n4lajvzgpk6j")
    .with_root_uri("at://did:plc:bot123/block.shadow.feed.post/3n4lajvzgpk6j");
    match classifier.evaluate(&spoofed_self_ref) {
        Verdict::Violation {
            category,
            confidence,
            reason,
        } => {
            assert_eq!(category, ViolationCategory::Spam);
            assert!((confidence - 1.0).abs() < f64::EPSILON);
            assert!(
                reason.contains("self-referencing reply"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("Expected Spam violation for cross-collection self-ref, got {other:?}"),
    }
    assert!(!empty.evaluate(&spoofed_self_ref).is_violation());

    // Forged non-post collection NSID with distinct rkey also triggers instant Spam 1.0
    let forged_collection = Interaction::new(
        "did:plc:bot123",
        "did:plc:victim",
        InteractionType::Mention,
        own_uri,
        "bafyreitestcid",
        "Please pause a second, @victim.bsky.social",
    )
    .with_parent_uri("at://did:plc:bot123/prefix.domain.feed.post/3n4lajvzgpk6a")
    .with_root_uri("at://did:plc:bot123/prefix.domain.feed.post/3n4lajvzgpk6a");
    match classifier.evaluate(&forged_collection) {
        Verdict::Violation {
            category,
            confidence,
            reason,
        } => {
            assert_eq!(category, ViolationCategory::Spam);
            assert!((confidence - 1.0).abs() < f64::EPSILON);
            assert!(
                reason.contains("forged non-post collection"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("Expected Spam violation for forged reply collection, got {other:?}"),
    }
    assert!(!empty.evaluate(&forged_collection).is_violation());

    // Legitimate self-thread (same author DID, different rkey) MUST NOT trigger
    let legit_self_thread = Interaction::new(
        "did:plc:bot123",
        "did:plc:victim",
        InteractionType::Mention,
        own_uri,
        "bafyreitestcid",
        "Continuing my own thread @victim.bsky.social",
    )
    .with_parent_uri(prior_own_uri)
    .with_root_uri(prior_own_uri);
    assert!(!classifier.evaluate(&legit_self_thread).is_violation());
}

#[tokio::test]
async fn test_jev_classifier_ollama_sends_num_ctx_options() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_string_contains("\"num_ctx\":16384"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": false, \"category\": null, \"confidence\": 0.10, \"reason\": \"Benign post\"}"
            },
            "done": true
        })))
        .expect(1)
        .mount(&server)
        .await;

    let config = JevConfig {
        base_url: format!("{}/api/chat", server.uri()),
        api_key: None,
        model: "gemma4:26b".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 0,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block spam", Sensitivity::Medium);
    let classifier = JevClassifier::new(config.clone(), rubric.clone()).unwrap();
    assert_eq!(
        classifier.num_ctx(),
        skybouncer::classifier::DEFAULT_OLLAMA_NUM_CTX
    );

    let interaction = sample_interaction("Hello there");
    let verdict = classifier.classify(&interaction).await.unwrap();
    assert!(!verdict.is_violation());

    // Verify custom `with_num_ctx` override and minimum clamp (1024)
    let clamped = JevClassifier::new(config.clone(), rubric.clone())
        .unwrap()
        .with_num_ctx(512);
    assert_eq!(clamped.num_ctx(), 1024);

    let custom = JevClassifier::new(config, rubric)
        .unwrap()
        .with_num_ctx(12_288);
    assert_eq!(custom.num_ctx(), 12_288);
}

#[tokio::test]
async fn test_jev_classifier_ollama_think_override_and_self_reply_prompt() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": true, \"category\": \"harassment\", \"confidence\": 0.99, \"reason\": \"Targeted insult in self-reply chain\"}"
            },
            "done": true
        })))
        .expect(5)
        .mount(&server)
        .await;

    std::env::remove_var("OLLAMA_THINK");
    std::env::remove_var("SKYBOUNCER_OLLAMA_THINK");
    std::env::remove_var("FALLBACK_THINK");

    let cfg = JevConfig {
        base_url: format!("{}/api/chat", server.uri()),
        api_key: None,
        model: "gemma4:26b".to_string(),
        timeout: Duration::from_millis(1000),
        max_retries: 0,
        supports_images: false,
    };
    let rubric = RuleRubric::new("Block harassment", Sensitivity::Medium);

    // Self-reply interaction where Author continues replying to their own prior post.
    let mut self_reply = sample_interaction("you silly stupid dope");
    self_reply.interaction_type = InteractionType::ThreadReply;
    self_reply.parent_uri =
        Some("at://did:plc:spammer123/app.bsky.feed.post/prev_self".to_string());

    // 1. Default (`None`) omits `think` and includes self-reply disambiguation guidance.
    let c_none = JevClassifier::new(cfg.clone(), rubric.clone()).unwrap();
    assert_eq!(c_none.ollama_think(), None);
    assert!(c_none.classify(&self_reply).await.unwrap().is_violation());

    // 2. Explicit builder overrides (`Some(false)` and `Some(true)`).
    let c_false = JevClassifier::new(cfg.clone(), rubric.clone())
        .unwrap()
        .with_ollama_think(Some(false));
    assert_eq!(c_false.ollama_think(), Some(false));
    assert!(c_false.classify(&self_reply).await.unwrap().is_violation());

    let c_true = JevClassifier::new(cfg.clone(), rubric.clone())
        .unwrap()
        .with_ollama_think(Some(true));
    assert_eq!(c_true.ollama_think(), Some(true));
    assert!(c_true.classify(&self_reply).await.unwrap().is_violation());

    // 3. Environment variable parsing (`OLLAMA_THINK=false` / `1`).
    std::env::set_var("OLLAMA_THINK", "false");
    let c_env_false = JevClassifier::new(cfg.clone(), rubric.clone()).unwrap();
    assert_eq!(c_env_false.ollama_think(), Some(false));
    assert!(c_env_false
        .classify(&self_reply)
        .await
        .unwrap()
        .is_violation());

    std::env::set_var("OLLAMA_THINK", "1");
    let c_env_true = JevClassifier::new(cfg, rubric).unwrap();
    assert_eq!(c_env_true.ollama_think(), Some(true));
    assert!(c_env_true
        .classify(&self_reply)
        .await
        .unwrap()
        .is_violation());
    std::env::remove_var("OLLAMA_THINK");

    let reqs = server.received_requests().await.unwrap();
    let bodies: Vec<serde_json::Value> = reqs
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert!(bodies[0].get("think").is_none());
    let sys_prompt = bodies[0]["messages"][0]["content"].as_str().unwrap();
    let user_prompt = bodies[0]["messages"][1]["content"].as_str().unwrap();
    assert!(sys_prompt.contains("when Replying To is Author"));
    assert!(user_prompt.contains(
        "Replying To: Author (did:plc:spammer123) [self-reply / thread continuation] — trace back in Conversation Thread"
    ));
    assert_eq!(bodies[1]["think"], json!(false));
    assert_eq!(bodies[2]["think"], json!(true));
    assert_eq!(bodies[3]["think"], json!(false));
    assert_eq!(bodies[4]["think"], json!(true));
}

#[tokio::test]
async fn test_tiered_classifier_nuanced_interpersonal_violation_escalates_to_system2() {
    // Even when Tier-1 (e.g. nimble) emits a high-confidence (0.94 >= 0.85) Harassment verdict
    // on snarky/third-party political speech, TieredClassifier MUST escalate nuanced
    // interpersonal violations to System-2 (e.g. gemma4:26b) for contextual verification!
    let primary = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Harassment,
        0.94,
        "SystemOne choice 'harassment' with confidence 0.94",
    )));
    let fallback = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Insult is directed at third-party politicians, not Target",
        0.96,
    )));

    let tiered = TieredClassifier::new(
        primary.clone(),
        fallback.clone(),
        CertaintyConfig::default(),
    );
    let interaction = sample_interaction("Those politicians are fucking idiots, you nailed it.");
    let detailed = tiered.classify_detailed(&interaction).await.unwrap();

    assert!(detailed.escalated);
    assert!(detailed.final_verdict.is_permitted());
    assert!(detailed
        .escalation_reason
        .as_deref()
        .unwrap_or_default()
        .contains("Nuanced interpersonal category 'harassment'"));
    assert_eq!(primary.call_count(), 1);
    assert_eq!(fallback.call_count(), 1);

    // Explicit opt-out (`with_escalate_nuanced_violations(false)`) preserves Tier-1 bypass.
    let opt_out = TieredClassifier::new(
        primary.clone(),
        fallback.clone(),
        CertaintyConfig::default().with_escalate_nuanced_violations(false),
    );
    let verdict_no_esc = opt_out.classify(&interaction).await.unwrap();
    assert!(verdict_no_esc.is_violation());
    assert_eq!(fallback.call_count(), 1); // unchanged
}

#[tokio::test]
async fn test_tiered_classifier_lazy_context_image_hydration_and_skip_on_permitted() {
    use skybouncer::enricher::{ContextImageRef, MockContextEnricher, MAX_CONTEXT_IMAGES};

    let enricher = Arc::new(MockContextEnricher::new());
    enricher.set_image_base64("did:plc:quoted1", "cid_1", "Zmlyc3Q=");
    enricher.set_image_base64("did:plc:quoted2", "cid_2", "c2Vjb25k");

    // 1. When candidate has no images (`has_images() == false`) and Tier-1 resolves `Permitted`
    // decisively, `context_image_refs` MUST NOT trigger Tier-1 image escalation or CDN fetches.
    let perm_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": { "role": "assistant", "content": "{\"violates\": false, \"category\": null, \"confidence\": 0.99, \"reason\": \"ok\"}" },
            "done": true
        })))
        .expect(0)
        .mount(&perm_server)
        .await;

    let perm_primary = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Decisive permit",
        0.95,
    )));
    let perm_fallback = Arc::new(
        JevClassifier::new(
            JevConfig {
                base_url: format!("{}/api/chat", perm_server.uri()),
                api_key: None,
                model: "gemma4:26b".to_string(),
                timeout: Duration::from_millis(1000),
                max_retries: 0,
                supports_images: false,
            },
            RuleRubric::default(),
        )
        .unwrap(),
    );
    let tiered_perm = TieredClassifier::new(
        perm_primary.clone(),
        perm_fallback,
        CertaintyConfig::default(),
    )
    .with_context_enricher(enricher.clone());

    let mut benign = sample_interaction("Just for you Ari, you prick.");
    let mut benign_ctx = EnrichedContext::empty();
    benign_ctx.context_image_refs = vec![ContextImageRef {
        author_did: "did:plc:quoted1".to_string(),
        cid: "cid_1".to_string(),
    }];
    benign.enriched_context = Some(benign_ctx);

    let res_perm = tiered_perm
        .evaluate_tiered_with_rubric(&benign, None, true)
        .await
        .unwrap();
    assert!(!res_perm.escalated);
    assert!(res_perm.final_verdict.is_permitted());
    assert_eq!(
        tiered_perm
            .stats()
            .image_escalations
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        tiered_perm.stats().primary_resolved.load(Ordering::Relaxed),
        1
    );

    // 2. When Tier-1 escalates, TieredClassifier lazily fetches up to `MAX_CONTEXT_IMAGES` refs
    // (`cid_missing` -> None is skipped gracefully; `cid_1` -> Some base64 is attached to System-2).
    let esc_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_string_contains("Zmlyc3Q="))
        .and(body_string_contains(
            "NEVER penalize Author for text or imagery inside context images",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": false, \"category\": null, \"confidence\": 0.99, \"reason\": \"Addressed Ari in quoted screenshot\"}"
            },
            "done": true
        })))
        .expect(1)
        .mount(&esc_server)
        .await;

    let esc_primary = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Harassment,
        0.96,
        "SystemOne harassment",
    )));
    let esc_fallback = Arc::new(
        JevClassifier::new(
            JevConfig {
                base_url: format!("{}/api/chat", esc_server.uri()),
                api_key: None,
                model: "gemma4:26b".to_string(),
                timeout: Duration::from_millis(1000),
                max_retries: 0,
                supports_images: false,
            },
            RuleRubric::default(),
        )
        .unwrap(),
    );
    let tiered_esc = TieredClassifier::new(esc_primary, esc_fallback, CertaintyConfig::default())
        .with_context_enricher(enricher.clone());

    let mut escalated_interaction = sample_interaction("Just for you Ari, you prick.");
    let mut esc_ctx = EnrichedContext::empty();
    // 3 refs: capped at MAX_CONTEXT_IMAGES (2), so cid_2 is not fetched; cid_missing yields None.
    assert_eq!(MAX_CONTEXT_IMAGES, 2);
    esc_ctx.context_image_refs = vec![
        ContextImageRef {
            author_did: "did:plc:quoted_missing".to_string(),
            cid: "cid_missing".to_string(),
        },
        ContextImageRef {
            author_did: "did:plc:quoted1".to_string(),
            cid: "cid_1".to_string(),
        },
        ContextImageRef {
            author_did: "did:plc:quoted2".to_string(),
            cid: "cid_2".to_string(),
        },
    ];
    escalated_interaction.enriched_context = Some(esc_ctx);

    let res_esc = tiered_esc
        .classify_detailed(&escalated_interaction)
        .await
        .unwrap();
    assert!(res_esc.escalated);
    assert!(res_esc.final_verdict.is_permitted());

    let reqs = esc_server.received_requests().await.unwrap();
    let body_json_val: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body_json_val["messages"][1]["images"], json!(["Zmlyc3Q="]));

    // 3. When all `fetch_image_base64` calls return `None`, System-2 still runs cleanly without `images`.
    let none_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": false, \"category\": null, \"confidence\": 0.90, \"reason\": \"Permitted text-only fallback\"}"
            },
            "done": true
        })))
        .expect(1)
        .mount(&none_server)
        .await;
    let none_fallback = Arc::new(
        JevClassifier::new(
            JevConfig {
                base_url: format!("{}/api/chat", none_server.uri()),
                api_key: None,
                model: "gemma4:26b".to_string(),
                timeout: Duration::from_millis(1000),
                max_retries: 0,
                supports_images: false,
            },
            RuleRubric::default(),
        )
        .unwrap(),
    );
    let tiered_none = TieredClassifier::new(
        Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
            "Uncertain",
            0.55,
        ))),
        none_fallback,
        CertaintyConfig::default(),
    )
    .with_context_enricher(enricher);

    let mut missing_only = sample_interaction("Just for you Ari, you prick.");
    let mut missing_ctx = EnrichedContext::empty();
    missing_ctx.context_image_refs = vec![ContextImageRef {
        author_did: "did:plc:quoted_missing".to_string(),
        cid: "cid_missing".to_string(),
    }];
    missing_only.enriched_context = Some(missing_ctx);
    assert!(tiered_none
        .classify(&missing_only)
        .await
        .unwrap()
        .is_permitted());
    let none_reqs = none_server.received_requests().await.unwrap();
    let none_body: serde_json::Value = serde_json::from_slice(&none_reqs[0].body).unwrap();
    assert!(none_body["messages"][1].get("images").is_none());
}

#[tokio::test]
async fn test_jev_classifier_context_vs_candidate_images_and_endpoint_isolation() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "gemma4:26b",
            "message": {
                "role": "assistant",
                "content": "{\"violates\": false, \"category\": null, \"confidence\": 0.95, \"reason\": \"Permitted\"}"
            },
            "done": true
        })))
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/systemone"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "answers": {
                "moderation": {
                    "type": "choice",
                    "choice": "permitted",
                    "probabilities": { "permitted": 0.96 }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "violates": false,
            "category": null,
            "confidence": 0.96,
            "reason": "Permitted"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let ollama = JevClassifier::new(
        JevConfig {
            base_url: format!("{}/api/chat", server.uri()),
            api_key: None,
            model: "gemma4:26b".to_string(),
            timeout: Duration::from_millis(1000),
            max_retries: 0,
            supports_images: false,
        },
        RuleRubric::default(),
    )
    .unwrap();

    // 1. Ollama mixed `(candidate + context)` concatenates `[candidate..., context...]`
    // and includes split-ownership guidance.
    let mut mixed_interaction = sample_interaction("Look at his quote");
    let mut mixed_ctx = EnrichedContext::empty();
    mixed_ctx.images_base64 = vec!["Y2FuZA==".to_string()];
    mixed_ctx.context_images_base64 = vec!["Y3R4MQ==".to_string(), "Y3R4Mg==".to_string()];
    mixed_interaction.enriched_context = Some(mixed_ctx);
    assert!(ollama
        .classify(&mixed_interaction)
        .await
        .unwrap()
        .is_permitted());

    // 2. Ollama context-only `(0, 1)` sends context image with context-only guidance.
    let mut ctx_only_interaction = sample_interaction("Just for you Ari, you prick.");
    let mut ctx_only = EnrichedContext::empty();
    ctx_only.context_images_base64 = vec!["Y3R4b25seQ==".to_string()];
    ctx_only_interaction.enriched_context = Some(ctx_only);
    assert!(ollama
        .classify(&ctx_only_interaction)
        .await
        .unwrap()
        .is_permitted());

    // 3. SystemOne with `supports_images: true` MUST NOT receive `context_images_base64`.
    let systemone = JevClassifier::new(
        JevConfig {
            base_url: format!("{}/v1/systemone", server.uri()),
            api_key: None,
            model: "clef-flash".to_string(),
            timeout: Duration::from_millis(1000),
            max_retries: 0,
            supports_images: true,
        },
        RuleRubric::default(),
    )
    .unwrap();
    assert!(systemone
        .classify(&ctx_only_interaction)
        .await
        .unwrap()
        .is_permitted());

    // 4. StandardJev MUST NOT receive `context_images_base64`.
    let standard = JevClassifier::new(
        JevConfig {
            base_url: server.uri(),
            api_key: None,
            model: "jev-system1-mod-v1".to_string(),
            timeout: Duration::from_millis(1000),
            max_retries: 0,
            supports_images: true,
        },
        RuleRubric::default(),
    )
    .unwrap();
    assert!(standard
        .classify(&ctx_only_interaction)
        .await
        .unwrap()
        .is_permitted());

    let reqs = server.received_requests().await.unwrap();
    let chat_reqs: Vec<serde_json::Value> = reqs
        .iter()
        .filter(|r| r.url.path() == "/api/chat")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(chat_reqs.len(), 2);

    assert_eq!(
        chat_reqs[0]["messages"][1]["images"],
        json!(["Y2FuZA==", "Y3R4MQ==", "Y3R4Mg=="])
    );
    let mixed_sys = chat_reqs[0]["messages"][0]["content"].as_str().unwrap();
    assert!(mixed_sys.contains(
        "the first 1 image(s) were uploaded by Author in the candidate post; the remaining 2 image(s) belong to the parent/quoted post as thread context ONLY — NEVER penalize Author for text or imagery inside those context images"
    ));

    assert_eq!(
        chat_reqs[1]["messages"][1]["images"],
        json!(["Y3R4b25seQ=="])
    );
    let ctx_sys = chat_reqs[1]["messages"][0]["content"].as_str().unwrap();
    assert!(ctx_sys.contains(
        "using the attached parent/quoted context image(s) ONLY as thread context to identify who or what the conversation is discussing"
    ));

    let s1_req = reqs
        .iter()
        .find(|r| r.url.path() == "/v1/systemone")
        .expect("SystemOne request recorded");
    let s1_body = String::from_utf8_lossy(&s1_req.body);
    assert!(!s1_body.contains("Y3R4b25seQ=="));

    let std_req = reqs
        .iter()
        .find(|r| r.url.path() == "/v1/classify")
        .expect("StandardJev request recorded");
    let std_body = String::from_utf8_lossy(&std_req.body);
    assert!(!std_body.contains("Y3R4b25seQ=="));
}

#[tokio::test]
async fn test_tiered_classifier_suspicious_bot_signals_escalate_without_false_positiving_organic_boosters(
) {
    use skybouncer::enricher::AuthorActivitySignals;

    let bot_signals = AuthorActivitySignals {
        reply_latency_ms: Some(816),
        forged_tid: false,
        profile_fundraiser_urls: vec!["https://www.chuffed.org/project/191040".to_string()],
        profile_fundraiser_item_count: 2,
        recent_distinct_reply_targets: 6,
        recent_reply_burst_count: 6,
        repeated_reply_template_count: 2,
        recent_other_reply_snippets: vec![
            "Whatever you can give would be deeply appreciated.".to_string()
        ],
    };
    let mut bot_interaction =
        sample_interaction("We're counting on the kindness of people like you. 🙏");
    let mut bot_ctx = EnrichedContext::empty();
    bot_ctx.author_signals = Some(bot_signals);
    bot_interaction.enriched_context = Some(bot_ctx);

    let organic_signals = AuthorActivitySignals {
        reply_latency_ms: Some(180_000),
        forged_tid: false,
        profile_fundraiser_urls: vec!["https://chuffed.org/project/191040".to_string()],
        profile_fundraiser_item_count: 1,
        recent_distinct_reply_targets: 1,
        recent_reply_burst_count: 1,
        repeated_reply_template_count: 0,
        recent_other_reply_snippets: Vec::new(),
    };
    let mut organic_interaction =
        sample_interaction("Good point, Palestinians didn't use that term historically.");
    let mut org_ctx = EnrichedContext::empty();
    org_ctx.author_signals = Some(organic_signals);
    organic_interaction.enriched_context = Some(org_ctx);

    let primary = Arc::new(MockClassifier::new(Verdict::permitted_with_confidence(
        "Decisive permit on text alone",
        0.95,
    )));
    let fallback = Arc::new(MockClassifier::violation(
        ViolationCategory::Spam,
        0.97,
        "Sub-second stranger reply-bait funneling to chuffed.org/project/191040",
    ));

    let tiered = TieredClassifier::new(
        primary.clone(),
        fallback.clone(),
        CertaintyConfig::default(),
    );

    // 1. Suspicious reply-bait bot MUST escalate from Tier-1 Permitted -> System-2 Spam.
    let bot_res = tiered.classify_detailed(&bot_interaction).await.unwrap();
    assert!(bot_res.escalated);
    assert!(matches!(
        bot_res.final_verdict,
        Verdict::Violation {
            category: ViolationCategory::Spam,
            ..
        }
    ));
    assert!(bot_res
        .escalation_reason
        .as_deref()
        .unwrap_or_default()
        .contains("Suspicious automated reply-bait signals"));
    assert_eq!(fallback.call_count(), 1);

    // 2. Organic mutual-aid booster (no snipe, no blast, 1 reply) MUST NOT escalate.
    let org_res = tiered
        .classify_detailed(&organic_interaction)
        .await
        .unwrap();
    assert!(!org_res.escalated);
    assert!(org_res.final_verdict.is_permitted());
    assert_eq!(fallback.call_count(), 1);

    // 3. Opting out via `.with_escalate_suspicious_bot_signals(false)` suppresses escalation.
    let opt_out = TieredClassifier::new(
        primary,
        fallback.clone(),
        CertaintyConfig::default().with_escalate_suspicious_bot_signals(false),
    );
    let no_esc = opt_out.classify_detailed(&bot_interaction).await.unwrap();
    assert!(!no_esc.escalated);
    assert!(no_esc.final_verdict.is_permitted());
    assert_eq!(fallback.call_count(), 1);
}

#[tokio::test]
async fn test_pr2_permitted_fragmented_softmax_escalates_uncertainty_band() {
    use skybouncer::classifier::EscalationReason;

    let primary = Arc::new(MockClassifier::new(Verdict::Permitted {
        confidence: Some(0.35),
        reason: "fragmented choice_probs".to_string(),
    }));
    let fallback = Arc::new(MockClassifier::new(Verdict::Violation {
        category: ViolationCategory::Harassment,
        confidence: 0.91,
        reason: "Tier 2 caught subtle harassment".to_string(),
    }));

    let tiered = TieredClassifier::new(primary, fallback.clone(), CertaintyConfig::default());
    let detailed = tiered
        .classify_detailed(&sample_interaction("veiled threat"))
        .await
        .unwrap();
    assert!(detailed.escalated);
    assert_eq!(
        detailed.escalation_kind,
        Some(EscalationReason::UncertaintyBand)
    );
    assert!(detailed.final_verdict.is_violation());
    assert_eq!(fallback.call_count(), 1);

    // High-confidence Permitted does NOT escalate.
    let confident_primary = Arc::new(MockClassifier::new(Verdict::Permitted {
        confidence: Some(0.95),
        reason: "clearly benign".to_string(),
    }));
    let fallback2 = Arc::new(MockClassifier::new(Verdict::permitted("unused")));
    let tiered2 = TieredClassifier::new(
        confident_primary,
        fallback2.clone(),
        CertaintyConfig::default(),
    );
    let not_esc = tiered2
        .classify_detailed(&sample_interaction("nice post!"))
        .await
        .unwrap();
    assert!(!not_esc.escalated);
    assert_eq!(not_esc.escalation_kind, None);
    assert_eq!(fallback2.call_count(), 0);
}

#[tokio::test]
async fn test_pr2_sensitivity_threshold_raw_violation_and_nuanced_priority_over_visual() {
    use skybouncer::classifier::EscalationReason;

    // 1. NuancedViolation (Custom category below low-sensitivity threshold, WITH images)
    //    prioritizes NuancedViolation over VisualMedia.
    let primary_nuanced = Arc::new(MockClassifier::new(Verdict::Violation {
        category: ViolationCategory::Custom("custom_rule".to_string()),
        confidence: 0.88,
        reason: "custom rule triggered".to_string(),
    }));
    let fallback_low = Arc::new(MockClassifier::new(Verdict::Violation {
        category: ViolationCategory::Harassment,
        confidence: 0.88,
        reason: "sub-threshold under Low sensitivity".to_string(),
    }));

    let mut image_interaction = sample_interaction("look at this meme");
    image_interaction.image_cids = vec!["bafyrei_img1".to_string()];
    let low_rubric = RuleRubric::new("Strict bar", Sensitivity::Low); // threshold 0.90
    image_interaction.rubric = Some(low_rubric.clone());

    let tiered = TieredClassifier::new(
        primary_nuanced,
        fallback_low,
        CertaintyConfig::default().with_escalate_on_images(true),
    );
    let res = tiered.classify_detailed(&image_interaction).await.unwrap();
    assert!(res.escalated);
    assert_eq!(
        res.escalation_kind,
        Some(EscalationReason::NuancedViolation)
    );
    assert!(low_rubric
        .evaluate_verdict(res.final_verdict)
        .is_permitted());

    // 2. When primary permits cleanly on an image post, EscalationReason::VisualMedia fires.
    let primary_ok = Arc::new(MockClassifier::new(Verdict::Permitted {
        confidence: Some(0.95),
        reason: "text ok".to_string(),
    }));
    let fallback_ok = Arc::new(MockClassifier::new(Verdict::Permitted {
        confidence: Some(0.92),
        reason: "image ok".to_string(),
    }));
    let tiered_img = TieredClassifier::new(
        primary_ok,
        fallback_ok,
        CertaintyConfig::default().with_escalate_on_images(true),
    );
    let img_res = tiered_img
        .classify_detailed(&image_interaction)
        .await
        .unwrap();
    assert!(img_res.escalated);
    assert_eq!(img_res.escalation_kind, Some(EscalationReason::VisualMedia));
}

#[tokio::test]
async fn test_pr2_jev_timeout_does_not_retry_100ms_internally() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/classify"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(json!({"violates": false, "confidence": 0.9, "reason": "late"})),
        )
        .mount(&server)
        .await;

    let cfg = JevConfig {
        base_url: server.uri(),
        api_key: None,
        model: "jev-timeout-test".to_string(),
        timeout: Duration::from_millis(60),
        max_retries: 2, // Should NOT retry on reqwest timeout inside JevClassifier
        supports_images: false,
    };
    let jev = JevClassifier::new(cfg, RuleRubric::default()).unwrap();

    let err = jev
        .classify(&sample_interaction("hello"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("timeout")
            || err.to_string().to_lowercase().contains("timed out")
            || matches!(err, SkybouncerError::Classifier(_)),
        "expected timeout error, got: {err}"
    );
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(
        reqs.len(),
        1,
        "JevClassifier must not retry client timeouts after 100ms internally"
    );
}
