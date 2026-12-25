//! Integration and unit tests for ContextEnricher (PRD §3 & §4.2 Context-Aware Model Evaluation).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use skybouncer::enricher::{
    AppViewContextEnricher, AuthorContext, ContextEnricher, MockContextEnricher,
    NoopContextEnricher, ParentPostContext,
};
use skybouncer::matcher::{Interaction, InteractionType};

#[tokio::test]
async fn test_noop_context_enricher() {
    let enricher = NoopContextEnricher;
    let interaction = Interaction::new(
        "did:plc:author",
        "did:plc:target",
        InteractionType::DirectReply,
        "at://did:plc:author/app.bsky.feed.post/123",
        "cid_123",
        "Hello target!",
    );

    let ctx = enricher.enrich(&interaction).await;
    assert!(ctx.is_empty());
    assert!(ctx.author.is_none());
    assert!(ctx.parent_post.is_none());
    assert_eq!(ctx.format_for_classifier(), "");
}

#[tokio::test]
async fn test_mock_context_enricher() {
    let enricher = MockContextEnricher::new();
    let author_did = "did:plc:author456";
    let parent_uri = "at://did:plc:target/app.bsky.feed.post/parent789";

    enricher.set_author(
        author_did,
        AuthorContext {
            handle: Some("troll.bsky.social".to_string()),
            display_name: Some("Just Asking Questions".to_string()),
            description: Some("Free thinker debating everyone".to_string()),
            followers_count: Some(12),
            follows_count: Some(500),
            created_at: Some("2026-09-01T00:00:00Z".to_string()),
        },
    );

    enricher.set_parent_post(
        parent_uri,
        ParentPostContext {
            author_did: "did:plc:target".to_string(),
            text: "Excited to share our new research paper on climate science!".to_string(),
            cid: Some("cid_parent".to_string()),
        },
    );

    let interaction = Interaction::new(
        author_did,
        "did:plc:target",
        InteractionType::DirectReply,
        "at://did:plc:author456/app.bsky.feed.post/reply",
        "cid_reply",
        "Explain why you hate industry then?",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&interaction).await;
    assert!(!ctx.is_empty());

    let author = ctx.author.as_ref().unwrap();
    assert_eq!(author.handle.as_deref(), Some("troll.bsky.social"));
    assert_eq!(author.followers_count, Some(12));

    let parent = ctx.parent_post.as_ref().unwrap();
    assert_eq!(parent.author_did, "did:plc:target");
    assert!(parent.text.contains("research paper"));

    let formatted = ctx.format_for_classifier();
    assert!(formatted.contains("handle: @troll.bsky.social"));
    assert!(formatted.contains("name: \"Just Asking Questions\""));
    assert!(formatted.contains("followers: 12"));
    assert!(formatted.contains("In Reply To (by did:plc:target):"));
    assert!(formatted.contains("climate science"));
}

#[tokio::test]
async fn test_appview_enricher_success() {
    let mock_server = MockServer::start().await;
    let author_did = "did:plc:bob";
    let parent_uri = "at://did:plc:alice/app.bsky.feed.post/1";

    // 1. Mock app.bsky.actor.getProfile
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "bob.bsky.social",
            "displayName": "Bob The Builder",
            "description": "I build software in Rust",
            "followersCount": 420,
            "followsCount": 69,
            "createdAt": "2024-01-01T12:00:00.000Z"
        })))
        .mount(&mock_server)
        .await;

    // 2. Mock app.bsky.feed.getPosts
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [
                {
                    "uri": parent_uri,
                    "cid": "bafy_parent_cid",
                    "author": {
                        "did": "did:plc:alice",
                        "handle": "alice.bsky.social"
                    },
                    "record": {
                        "$type": "app.bsky.feed.post",
                        "text": "What is everyone working on this weekend?",
                        "createdAt": "2026-10-01T10:00:00.000Z"
                    }
                }
            ]
        })))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let interaction = Interaction::new(
        author_did,
        "did:plc:alice",
        InteractionType::DirectReply,
        "at://did:plc:bob/app.bsky.feed.post/2",
        "cid_2",
        "Building Skybouncer with pair programming!",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&interaction).await;
    assert!(!ctx.is_empty());

    let author = ctx.author.unwrap();
    assert_eq!(author.handle.as_deref(), Some("bob.bsky.social"));
    assert_eq!(author.display_name.as_deref(), Some("Bob The Builder"));
    assert_eq!(
        author.description.as_deref(),
        Some("I build software in Rust")
    );
    assert_eq!(author.followers_count, Some(420));
    assert_eq!(author.follows_count, Some(69));

    let parent = ctx.parent_post.unwrap();
    assert_eq!(parent.author_did, "did:plc:alice");
    assert_eq!(parent.text, "What is everyone working on this weekend?");
    assert_eq!(parent.cid.as_deref(), Some("bafy_parent_cid"));
}

#[tokio::test]
async fn test_appview_enricher_graceful_degradation_on_error() {
    let mock_server = MockServer::start().await;
    let author_did = "did:plc:nonexistent";
    let parent_uri = "at://did:plc:target/app.bsky.feed.post/deleted";

    // AppView returns 404 for actor and 500 for post
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": "ProfileNotFound",
            "message": "Account does not exist"
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let interaction = Interaction::new(
        author_did,
        "did:plc:target",
        InteractionType::DirectReply,
        "at://did:plc:nonexistent/app.bsky.feed.post/3",
        "cid_3",
        "Some comment",
    )
    .with_parent_uri(parent_uri);

    // Enrichment must NOT fail, but cleanly degrade to empty context
    let ctx = enricher.enrich(&interaction).await;
    assert!(ctx.is_empty());
    assert!(ctx.author.is_none());
    assert!(ctx.parent_post.is_none());
    assert_eq!(ctx.format_for_classifier(), "");
}

#[tokio::test]
async fn test_appview_fetch_follows_and_followers_delegate() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getFollows"))
        .and(query_param("actor", "did:plc:alice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "follows": [{"did": "did:plc:followed1"}, {"did": "did:plc:followed2"}],
            "cursor": null
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getFollowers"))
        .and(query_param("actor", "did:plc:alice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "followers": [{"did": "did:plc:follower1"}],
            "cursor": null
        })))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let follows = enricher.fetch_follows("did:plc:alice", 100).await;
    assert_eq!(follows, vec!["did:plc:followed1", "did:plc:followed2"]);
    let followers = enricher.fetch_followers("did:plc:alice", 100).await;
    assert_eq!(followers, vec!["did:plc:follower1"]);
}

#[tokio::test]
async fn test_appview_fetch_follow_records_extracts_rkey_and_subject() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.listRecords"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "records": [
                {
                    "uri": "at://did:plc:alice/app.bsky.graph.follow/3kabc",
                    "value": {"subject": "did:plc:bob"}
                },
                {
                    "uri": "at://did:plc:alice/app.bsky.graph.follow/3kdef",
                    "value": {"subject": null}
                }
            ],
            "cursor": null
        })))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let records = enricher.fetch_follow_records("did:plc:alice", 100).await;
    // The record with a null subject is dropped.
    assert_eq!(
        records,
        vec![("3kabc".to_string(), "did:plc:bob".to_string())]
    );
}

#[tokio::test]
async fn test_appview_resolve_handle_and_did() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.identity.resolveHandle"))
        .and(query_param("handle", "alice.bsky.social"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"did": "did:plc:alice"})))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": "did:plc:alice",
            "handle": "alice.bsky.social"
        })))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());

    // Handle -> DID delegation (plus @ stripping and DID passthrough).
    assert_eq!(
        enricher.resolve_handle("@alice.bsky.social").await,
        Some("did:plc:alice".to_string())
    );
    assert_eq!(
        enricher.resolve_handle("did:plc:already").await,
        Some("did:plc:already".to_string())
    );

    // DID -> handle delegation via the AppView profile.
    assert_eq!(
        enricher.resolve_did("did:plc:alice").await,
        Some("alice.bsky.social".to_string())
    );
    // Non-DID input returns None without a network call.
    assert_eq!(enricher.resolve_did("alice.bsky.social").await, None);
}

#[tokio::test]
async fn test_appview_fetch_image_base64_and_batch() {
    let png_bytes = b"\x89PNG\r\n\x1a\nPNGDATA".to_vec();
    let expected_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&png_bytes)
    };
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/img/feed_thumbnail/plain/did:plc:bob/bafyimg@jpeg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(png_bytes),
        )
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoints(mock_server.uri(), mock_server.uri());

    let b64 = enricher.fetch_image_base64("did:plc:bob", "bafyimg").await;
    assert_eq!(b64.as_deref(), Some(expected_b64.as_str()));

    // Invalid (empty after sanitizing) DID/CID short-circuits to None.
    assert!(enricher.fetch_image_base64("", "bafyimg").await.is_none());
    assert!(enricher
        .fetch_image_base64("did:plc:bob", "")
        .await
        .is_none());

    // Batch collects successfully-fetched images.
    let batch = enricher
        .fetch_images_base64("did:plc:bob", &["bafyimg".to_string()])
        .await;
    assert_eq!(batch.len(), 1);
}

#[tokio::test]
async fn test_appview_fetch_follows_paginates() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getFollows"))
        .and(query_param("cursor", "next"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "follows": [{"did": "did:plc:second"}],
            "cursor": null
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getFollows"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "follows": [{"did": "did:plc:first"}],
            "cursor": "next"
        })))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let follows = enricher.fetch_follows("did:plc:alice", 100).await;
    assert_eq!(follows, vec!["did:plc:first", "did:plc:second"]);
}

#[tokio::test]
async fn test_appview_enricher_accessors_and_defaults() {
    let e = AppViewContextEnricher::new();
    assert_eq!(e.appview_url(), "https://public.api.bsky.app");
    assert_eq!(e.cdn_url(), "https://cdn.bsky.app");
    // Default delegates to new().
    let d = AppViewContextEnricher::default();
    assert_eq!(d.appview_url(), "https://public.api.bsky.app");
    // from_endpoint uses the default CDN.
    let ep = AppViewContextEnricher::with_endpoint("https://custom.example");
    assert_eq!(ep.appview_url(), "https://custom.example");
    assert_eq!(ep.cdn_url(), "https://cdn.bsky.app");
}

#[tokio::test]
async fn test_appview_fetch_image_sanitizes_and_handles_non_success() {
    let mock_server = MockServer::start().await;
    // A 404 on the sanitized URL returns None.
    Mock::given(method("GET"))
        .and(path(
            "/img/feed_thumbnail/plain/did:plc:bob/bafymissing@jpeg",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoints(mock_server.uri(), mock_server.uri());
    assert!(enricher
        .fetch_image_base64("did:plc:bob", "bafymissing")
        .await
        .is_none());

    // Non-alphanumeric characters are stripped from the DID/CID; if fully stripped, None.
    assert!(enricher.fetch_image_base64("!!!", "???").await.is_none());

    // Batch of none-fetchable images yields an empty vec.
    let batch = enricher
        .fetch_images_base64("did:plc:bob", &["bafymissing".to_string()])
        .await;
    assert!(batch.is_empty());
}

#[tokio::test]
async fn test_mock_enricher_handle_resolution_and_did() {
    let enricher = MockContextEnricher::new();
    enricher.set_handle("alice.bsky.social", "did:plc:alice");
    assert_eq!(
        enricher.resolve_handle("@alice.bsky.social").await,
        Some("did:plc:alice".to_string())
    );
    // DID passthrough.
    assert_eq!(
        enricher.resolve_handle("did:plc:existing").await,
        Some("did:plc:existing".to_string())
    );
    // Unknown handle -> None.
    assert_eq!(enricher.resolve_handle("nobody.bsky.social").await, None);

    // resolve_did via the handle map reverse lookup.
    assert_eq!(
        enricher.resolve_did("did:plc:alice").await,
        Some("alice.bsky.social".to_string())
    );
    assert_eq!(enricher.resolve_did("did:plc:unknown").await, None);
}

#[tokio::test]
async fn test_mock_enricher_target_and_quoted_post_formatting() {
    let enricher = MockContextEnricher::new();
    enricher.set_target(
        "did:plc:target",
        AuthorContext {
            handle: Some("protected.bsky.social".to_string()),
            display_name: Some("Protected User".to_string()),
            description: Some("Civic researcher".to_string()),
            ..Default::default()
        },
    );
    enricher.set_quoted_post(
        "at://did:plc:target/app.bsky.feed.post/quoted1",
        ParentPostContext {
            author_did: "did:plc:target".to_string(),
            text: "Full roll-call breakdown of Tuesday's vote.".to_string(),
            cid: Some("bafyquoted1".to_string()),
        },
    );

    let interaction = Interaction::new(
        "did:plc:commenter",
        "did:plc:target",
        InteractionType::Quote,
        "at://did:plc:commenter/app.bsky.feed.post/q1",
        "bafyq1",
        "Read this thread before yelling at them!",
    )
    .with_quote_uri("at://did:plc:target/app.bsky.feed.post/quoted1");

    let ctx = enricher.enrich(&interaction).await;
    assert!(!ctx.is_empty());
    assert!(ctx.target.is_some());
    assert!(ctx.quoted_post.is_some());

    let rendered = ctx.format_for_classifier();
    assert!(rendered.contains("Target Profile (protected user) [handle: @protected.bsky.social, name: \"Protected User\", bio: \"Civic researcher\"]"));
    assert!(rendered.contains(
        "Quoted Post (by did:plc:target): \"Full roll-call breakdown of Tuesday's vote.\""
    ));
}

#[tokio::test]
async fn test_appview_enricher_target_profile_cache_and_quoted_post() {
    let mock_server = MockServer::start().await;
    let author_did = "did:plc:commenter";
    let target_did = "did:plc:protected";
    let quote_uri = "at://did:plc:protected/app.bsky.feed.post/exp1";

    // Target profile endpoint MUST be hit only ONCE across two enrich() calls due to target_cache!
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "protected.example.com",
            "displayName": "Protected Host",
            "description": "Protected bio"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "commenter.bsky.social"
        })))
        .expect(2)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": quote_uri,
                "cid": "bafyexp1",
                "author": { "did": target_did, "handle": "protected.example.com" },
                "record": {
                    "$type": "app.bsky.feed.post",
                    "text": "Explainer post content"
                }
            }]
        })))
        .expect(2)
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(mock_server.uri());
    let interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::Quote,
        "at://did:plc:commenter/app.bsky.feed.post/1",
        "bafy1",
        "Great breakdown here",
    )
    .with_quote_uri(quote_uri);

    let ctx1 = enricher.enrich(&interaction).await;
    let ctx2 = enricher.enrich(&interaction).await;
    assert_eq!(ctx1, ctx2);
    assert_eq!(
        ctx1.target.as_ref().and_then(|t| t.handle.as_deref()),
        Some("protected.example.com")
    );
    assert_eq!(
        ctx1.quoted_post.as_ref().map(|q| q.text.as_str()),
        Some("Explainer post content")
    );
}

#[tokio::test]
async fn test_appview_enricher_hops_across_blocked_post_boundary() {
    let mock_server = MockServer::start().await;
    let parent_uri = "at://did:plc:target/app.bsky.feed.post/parent";
    let blocked_gp_uri = "at://did:plc:other/app.bsky.feed.post/grandparent";
    let root_uri = "at://did:plc:troll/app.bsky.feed.post/root";

    // Hop 1: querying parent_uri hits a `#blockedPost` at parent.parent!
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "author": { "did": "did:plc:target" },
                    "record": { "$type": "app.bsky.feed.post", "text": "\"nuh uh\"" }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#blockedPost",
                    "uri": blocked_gp_uri,
                    "blocked": true
                }
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Hop 2: querying blocked_gp_uri recovers both the blocked grandparent AND the root post!
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", blocked_gp_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": blocked_gp_uri,
                    "author": { "did": "did:plc:other" },
                    "record": { "$type": "app.bsky.feed.post", "text": "No." }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#threadViewPost",
                    "post": {
                        "uri": root_uri,
                        "author": { "did": "did:plc:troll" },
                        "record": { "$type": "app.bsky.feed.post", "text": "Bad faith strawman claim" }
                    },
                    "parent": null
                }
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(mock_server.uri()).with_thread_context(true);
    let interaction = Interaction::new(
        "did:plc:other",
        "did:plc:target",
        InteractionType::DirectReply,
        "at://did:plc:other/app.bsky.feed.post/candidate",
        "bafycand",
        "He's arguing a straw man and being stupid on purpose.",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&interaction).await;
    assert_eq!(ctx.thread_ancestors.len(), 3);
    assert_eq!(ctx.thread_ancestors[0].text, "Bad faith strawman claim");
    assert_eq!(ctx.thread_ancestors[1].text, "No.");
    assert_eq!(ctx.thread_ancestors[2].text, "\"nuh uh\"");

    let role_formatted =
        ctx.format_for_interaction(&interaction.author_did, &interaction.target_did);
    assert!(role_formatted.contains("[1] OtherUser (did:plc:troll): \"Bad faith strawman claim\""));
    assert!(role_formatted.contains("[2] Author (did:plc:other): \"No.\""));
    assert!(role_formatted.contains("[3] Target (did:plc:target): \"'nuh uh'\""));
    assert!(role_formatted.contains("[IMMEDIATE PARENT — Author is replying to this post]"));
}

#[test]
fn test_subthread_reply_marks_immediate_other_user_parent_for_interaction() {
    use skybouncer::enricher::{EnrichedContext, ParentPostContext, ThreadPost};

    let target_did = "did:plc:mmtjkssv6jeneahkgfdxuy7p";
    let author_did = "did:plc:qgzzrfoh3fapodvfpeqjbtii";
    let immediate_other_did = "did:plc:kpizu7db55xo3m3vy5alpwaf";
    let third_did = "did:plc:ttabju4hgr5y6abt353dtkbd";

    let mut ctx = EnrichedContext::empty();
    ctx.parent_post = Some(ParentPostContext {
        author_did: immediate_other_did.to_string(),
        text: "AIPAC doesn't necessarily mean Jews...".to_string(),
        cid: Some("bafyparent".to_string()),
    });
    ctx.thread_ancestors = vec![
        ThreadPost {
            author_did: target_did.to_string(),
            text: "Root thread opener".to_string(),
        },
        ThreadPost {
            author_did: third_did.to_string(),
            text: "Intermediate sub-thread reply".to_string(),
        },
        ThreadPost {
            author_did: immediate_other_did.to_string(),
            text: "AIPAC doesn't necessarily mean Jews...".to_string(),
        },
    ];

    // Role-aware formatting marks ONLY the immediate parent post.
    let role_formatted = ctx.format_for_interaction(author_did, target_did);
    assert!(role_formatted.contains(&format!(
        "[3] OtherUser ({immediate_other_did}): \"AIPAC doesn't necessarily mean Jews...\" [IMMEDIATE PARENT — Author is replying to this post]"
    )));
    assert_eq!(
        role_formatted
            .matches("[IMMEDIATE PARENT — Author is replying to this post]")
            .count(),
        1
    );
    assert!(!role_formatted.contains("In Reply To (by"));

    // Role-less format_for_classifier remains compact and unchanged.
    let raw_formatted = ctx.format_for_classifier();
    assert!(!raw_formatted.contains("[IMMEDIATE PARENT"));
    assert!(!raw_formatted.contains("In Reply To"));

    // If parent_post author differs from the last resolved ancestor (e.g. partial thread fetch),
    // In Reply To is emitted explicitly alongside Conversation Thread.
    ctx.parent_post = Some(ParentPostContext {
        author_did: "did:plc:unlisted_parent".to_string(),
        text: "Separate immediate parent".to_string(),
        cid: None,
    });
    let mismatched = ctx.format_for_interaction(author_did, target_did);
    assert!(!mismatched.contains("[IMMEDIATE PARENT"));
    assert!(mismatched.contains(
        "In Reply To (by OtherUser (did:plc:unlisted_parent)): \"Separate immediate parent\""
    ));
}

#[tokio::test]
async fn test_appview_enricher_preserves_ancestor_quote_embeds_for_interaction() {
    let mock_server = MockServer::start().await;
    let target_did = "did:plc:mmtjkssv6jeneahkgfdxuy7p";
    let author_did = "did:plc:lqvsqsm4bjxqeue3bulyhvwl";
    let root_author_did = "did:plc:sailormichael0000000000";
    let quoted_did = "did:plc:7umvpuxe2vbrc3zrzuquzniu";
    let third_did = "did:plc:commenter111111111111111";
    let media_quoted_did = "did:plc:quotedmedia222222222222";
    let parent_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/3n27fphhcx22b";

    // Ancestor chain ordered oldest -> newest:
    // [1] root with `app.bsky.embed.record#view`
    // [2] intermediate with `app.bsky.embed.recordWithMedia#view`
    // [3] intermediate with non-quote `app.bsky.embed.images#view` (ignored -> None)
    // [4] immediate parent with blocked quote `#viewBlocked` (ignored -> None)
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "Charmin really earned that ratio." },
                    "embed": {
                        "$type": "app.bsky.embed.record#view",
                        "record": {
                            "$type": "app.bsky.embed.record#viewBlocked",
                            "uri": "at://did:plc:blocked/app.bsky.feed.post/1",
                            "blocked": true
                        }
                    }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#threadViewPost",
                    "post": {
                        "uri": "at://did:plc:commenter/app.bsky.feed.post/3",
                        "author": { "did": third_did },
                        "record": { "$type": "app.bsky.feed.post", "text": "Screenshot attached." },
                        "embed": {
                            "$type": "app.bsky.embed.images#view",
                            "images": [{ "fullsize": "https://cdn.bsky.app/img/1.jpg", "alt": "chart" }]
                        }
                    },
                    "parent": {
                        "$type": "app.bsky.feed.defs#threadViewPost",
                        "post": {
                            "uri": "at://did:plc:target/app.bsky.feed.post/2",
                            "author": { "did": target_did },
                            "record": { "$type": "app.bsky.feed.post", "text": "Look at the follow-up too." },
                            "embed": {
                                "$type": "app.bsky.embed.recordWithMedia#view",
                                "record": {
                                    "record": {
                                        "$type": "app.bsky.embed.record#viewRecord",
                                        "author": {
                                            "did": media_quoted_did,
                                            "handle": "mediaquoted.bsky.social"
                                        },
                                        "value": { "text": "Original quoted take with media." }
                                    }
                                },
                                "media": { "$type": "app.bsky.embed.images#view", "images": [] }
                            }
                        },
                        "parent": {
                            "$type": "app.bsky.feed.defs#threadViewPost",
                            "post": {
                                "uri": "at://did:plc:root/app.bsky.feed.post/1",
                                "author": { "did": root_author_did },
                                "record": { "$type": "app.bsky.feed.post", "text": "Unbelievable meltdown." },
                                "embed": {
                                    "$type": "app.bsky.embed.record#view",
                                    "record": {
                                        "$type": "app.bsky.embed.record#viewRecord",
                                        "author": {
                                            "did": quoted_did,
                                            "handle": "@whstancil.bsky.social"
                                        },
                                        "value": { "text": "I am very mad online about being criticized." }
                                    }
                                }
                            },
                            "parent": null
                        }
                    }
                }
            }
        })))
        .mount(&mock_server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(mock_server.uri()).with_thread_context(true);
    let interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:lqvsqsm4bjxqeue3bulyhvwl/app.bsky.feed.post/3n27g24tm3s26",
        "bafycand",
        "And now he's super sad this morning.",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&interaction).await;
    assert_eq!(ctx.thread_ancestors.len(), 4);
    assert_eq!(ctx.thread_ancestor_quotes.len(), 4);
    assert_eq!(
        ctx.thread_ancestor_quotes[0]
            .as_ref()
            .and_then(|q| q.author_handle.as_deref()),
        Some("whstancil.bsky.social")
    );
    assert_eq!(
        ctx.thread_ancestor_quotes[1]
            .as_ref()
            .and_then(|q| q.author_handle.as_deref()),
        Some("mediaquoted.bsky.social")
    );
    assert!(ctx.thread_ancestor_quotes[2].is_none());
    assert!(ctx.thread_ancestor_quotes[3].is_none());

    let role_formatted = ctx.format_for_interaction(author_did, target_did);
    assert!(role_formatted.contains(&format!(
        "[1] OtherUser ({root_author_did}): \"Unbelievable meltdown.\" [quoting OtherUser @whstancil.bsky.social ({quoted_did}): \"I am very mad online about being criticized.\"]"
    )));
    assert!(role_formatted.contains(&format!(
        "[2] Target ({target_did}): \"Look at the follow-up too.\" [quoting OtherUser @mediaquoted.bsky.social ({media_quoted_did}): \"Original quoted take with media.\"]"
    )));
    assert!(role_formatted.contains(&format!(
        "[4] Target ({target_did}): \"Charmin really earned that ratio.\" [IMMEDIATE PARENT — Author is replying to this post]"
    )));

    // `format_for_classifier()` must remain unchanged without role or quote annotations.
    let raw_formatted = ctx.format_for_classifier();
    assert!(!raw_formatted.contains("[quoting"));
    assert!(!raw_formatted.contains("[IMMEDIATE PARENT"));

    // Public `fetch_thread_ancestors` keeps its original signature and returns `Vec<ThreadPost>`.
    let raw_chain = enricher.fetch_thread_ancestors(parent_uri).await;
    assert_eq!(raw_chain.len(), 3);
}

#[tokio::test]
async fn test_quoted_ancestor_target_author_roles_is_empty_and_image_enrich() {
    use skybouncer::enricher::{EnrichedContext, QuotedAncestor, ThreadPost};

    let target_did = "did:plc:target_role";
    let author_did = "did:plc:author_role";

    // `is_empty()` treats all-`None` `thread_ancestor_quotes` as empty, and non-`None` as non-empty.
    let mut ctx = EnrichedContext::empty();
    ctx.thread_ancestor_quotes = vec![None];
    assert!(ctx.is_empty());

    ctx.thread_ancestor_quotes = vec![Some(QuotedAncestor {
        author_did: target_did.to_string(),
        author_handle: None,
        text: "Quoted Target without handle".to_string(),
    })];
    assert!(!ctx.is_empty());

    // Role formatting covers `Target (did)` (no handle) and `Author @handle (did)` quote labels.
    ctx.thread_ancestors = vec![
        ThreadPost {
            author_did: "did:plc:other".to_string(),
            text: "First post".to_string(),
        },
        ThreadPost {
            author_did: target_did.to_string(),
            text: "Second post".to_string(),
        },
    ];
    ctx.thread_ancestor_quotes = vec![
        Some(QuotedAncestor {
            author_did: target_did.to_string(),
            author_handle: None,
            text: "Quoted Target without handle".to_string(),
        }),
        Some(QuotedAncestor {
            author_did: author_did.to_string(),
            author_handle: Some("author.bsky.social".to_string()),
            text: "Quoted Author with handle".to_string(),
        }),
    ];
    let formatted = ctx.format_for_interaction(author_did, target_did);
    assert!(formatted.contains(&format!(
        "[quoting Target ({target_did}): \"Quoted Target without handle\"]"
    )));
    assert!(formatted.contains(&format!(
        "[quoting Author @author.bsky.social ({author_did}): \"Quoted Author with handle\"]"
    )));

    // `AppViewContextEnricher::enrich` exercises image fetching when `interaction.has_images()`.
    let jpeg_bytes = b"\xFF\xD8\xFF\xE0IMG".to_vec();
    let expected_img_b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(&jpeg_bytes)
    };
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/img/feed_thumbnail/plain/{author_did}/bafkreiimg@jpeg"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(jpeg_bytes),
        )
        .mount(&mock_server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoints(mock_server.uri(), mock_server.uri());
    let mut img_interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::Mention,
        "at://did:plc:author_role/app.bsky.feed.post/1",
        "bafy1",
        "check this image",
    );
    img_interaction.image_cids = vec!["bafkreiimg".to_string()];

    let enriched = enricher.enrich(&img_interaction).await;
    assert_eq!(enriched.images_base64, vec![expected_img_b64]);
}

#[tokio::test]
async fn test_appview_enricher_standalone_quote_resolves_quoted_thread_and_skips_plain_root() {
    let mock_server = MockServer::start().await;
    let target_did = "did:plc:mmtjkssv6jeneahkgfdxuy7p";
    let author_did = "did:plc:qwpty6y2kbyathbxlfcejz2p";
    let interlocutor_did = "did:plc:vasmwozbxda25bah7d6sb3ja";
    let quoted_other_did = "did:plc:otherquoted000000000000";

    // Case 1: Multi-post quoted thread (models 3n264mmxavs2v at bottom of Chuck Schumer debate).
    let thread_quote_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/3n264mmxavs2v";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", thread_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": thread_quote_uri,
                "cid": "bafyquotedthread",
                "author": { "did": target_did, "handle": "mike10010100.com" },
                "record": { "$type": "app.bsky.feed.post", "text": "So just the two things then.\n\nOr will there inevitably be more?" }
            }]
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", thread_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": thread_quote_uri,
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "So just the two things then.\n\nOr will there inevitably be more?" }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#threadViewPost",
                    "post": {
                        "uri": "at://did:plc:vasmwozbxda25bah7d6sb3ja/app.bsky.feed.post/13",
                        "author": { "did": interlocutor_did },
                        "record": { "$type": "app.bsky.feed.post", "text": "So yes I find Schumer uniquely unsatisfactory for the job" }
                    },
                    "parent": {
                        "$type": "app.bsky.feed.defs#threadViewPost",
                        "post": {
                            "uri": "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/12",
                            "author": { "did": target_did },
                            "record": { "$type": "app.bsky.feed.post", "text": "How fascinating, your list of reasons to dislike a very particular politician go back decades!" }
                        },
                        "parent": null
                    }
                }
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Case 2: Standalone quote of a single root post that itself embeds a quote (`!quotes.is_empty()`).
    let nested_quote_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/nestedroot";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", nested_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": nested_quote_uri,
                "cid": "bafynestedroot",
                "author": { "did": target_did, "handle": "mike10010100.com" },
                "record": { "$type": "app.bsky.feed.post", "text": "Charmin." }
            }]
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", nested_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": nested_quote_uri,
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "Charmin." },
                    "embed": {
                        "$type": "app.bsky.embed.record#view",
                        "record": {
                            "$type": "app.bsky.embed.record#viewRecord",
                            "author": { "did": quoted_other_did, "handle": "other.bsky.social" },
                            "value": { "text": "People are being mean to me." }
                        }
                    }
                },
                "parent": null
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Case 3: Standalone quote of a plain single root post (no parents, no embedded quote).
    let plain_root_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/plainroot";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", plain_root_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": plain_root_uri,
                "cid": "bafyplainroot",
                "author": { "did": target_did, "handle": "mike10010100.com" },
                "record": { "$type": "app.bsky.feed.post", "text": "Plain root take." }
            }]
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", plain_root_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": plain_root_uri,
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "Plain root take." }
                },
                "parent": null
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(mock_server.uri()).with_thread_context(true);

    // 1. Multi-post quoted thread is retained and tagged `[QUOTED POST]`, NOT `[IMMEDIATE PARENT]`.
    let thread_quote_interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::Quote,
        "at://did:plc:qwpty6y2kbyathbxlfcejz2p/app.bsky.feed.post/3n27kxiexm22j",
        "bafy3n27",
        "Chuck supporters are the dumbest fucks around.",
    )
    .with_quote_uri(thread_quote_uri);
    let ctx_thread = enricher.enrich(&thread_quote_interaction).await;
    assert_eq!(ctx_thread.thread_ancestors.len(), 3);
    assert!(ctx_thread.parent_post.is_none());
    assert!(ctx_thread.quoted_post.is_some());
    let rendered_thread = ctx_thread.format_for_interaction(author_did, target_did);
    assert!(rendered_thread.contains("Schumer uniquely unsatisfactory"));
    assert!(rendered_thread.contains("[QUOTED POST — Author is quote-posting this post]"));
    assert!(!rendered_thread.contains("[IMMEDIATE PARENT"));
    assert!(rendered_thread.contains(&format!("Quoted Post (by Target ({target_did})):")));

    // 2. Single root post with a nested quote embed preserves `thread_ancestors` and `[quoting OtherUser ...]`.
    let nested_quote_interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::Quote,
        "at://did:plc:qwpty6y2kbyathbxlfcejz2p/app.bsky.feed.post/qnested",
        "bafyqnested",
        "Look at this guy lol",
    )
    .with_quote_uri(nested_quote_uri);
    let ctx_nested = enricher.enrich(&nested_quote_interaction).await;
    assert_eq!(ctx_nested.thread_ancestors.len(), 1);
    assert_eq!(ctx_nested.thread_ancestor_quotes.len(), 1);
    let rendered_nested = ctx_nested.format_for_interaction(author_did, target_did);
    assert!(rendered_nested.contains("[quoting OtherUser @other.bsky.social"));
    assert!(rendered_nested.contains("[QUOTED POST — Author is quote-posting this post]"));

    // 3. Plain single root post omits redundant `thread_ancestors` while preserving `Quoted Post`.
    let plain_quote_interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::Quote,
        "at://did:plc:qwpty6y2kbyathbxlfcejz2p/app.bsky.feed.post/qplain",
        "bafyqplain",
        "Worst take ever.",
    )
    .with_quote_uri(plain_root_uri);
    let ctx_plain = enricher.enrich(&plain_quote_interaction).await;
    assert!(ctx_plain.thread_ancestors.is_empty());
    assert!(ctx_plain.thread_ancestor_quotes.is_empty());
    let rendered_plain = ctx_plain.format_for_interaction(author_did, target_did);
    assert!(!rendered_plain.contains("Conversation Thread"));
    assert!(rendered_plain.contains(&format!(
        "Quoted Post (by Target ({target_did})): \"Plain root take.\""
    )));
}

#[tokio::test]
async fn test_appview_enricher_ari_nested_view_record_and_format_preservation() {
    use skybouncer::enricher::ContextImageRef;

    let mock_server = MockServer::start().await;
    let target_did = "did:plc:mmtjkssv6jeneahkgfdxuy7p";
    let author_did = "did:plc:jbbiqk7nyatsivk2mboyqm6t";
    let quoted_did = "did:plc:ktc7mkfqnint7hmviye6wizr";
    let parent_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/3n2bnzagrqk2m";
    let screenshot_cid = "bafkreigx7ubyrt2jyulj5e45yb5br3yq4teohelvrm52454gpsnpzto6ti";

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": parent_uri,
                "cid": "bafyparent3n2b",
                "author": { "did": target_did, "handle": "mike10010100.com" },
                "record": { "$type": "app.bsky.feed.post", "text": "LMAO they're still blaming Buttigieg? Wild." }
            }]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "author": { "did": target_did, "handle": "mike10010100.com" },
                    "record": {
                        "$type": "app.bsky.feed.post",
                        "text": "LMAO they're still blaming Buttigieg? Wild."
                    },
                    "embed": {
                        "$type": "app.bsky.embed.record#view",
                        "record": {
                            "$type": "app.bsky.embed.record#viewRecord",
                            "uri": "at://did:plc:ktc7mkfqnint7hmviye6wizr/app.bsky.feed.post/3n2asybjkpk2p",
                            "author": {
                                "did": quoted_did,
                                "handle": "pierceah66.bsky.social"
                            },
                            "value": {
                                "$type": "app.bsky.feed.post",
                                "text": "Rahm’s shady bitch of a brother being very loud & wrong.",
                                "embed": {
                                    "$type": "app.bsky.embed.images",
                                    "images": [{
                                        "alt": "",
                                        "image": {
                                            "$type": "blob",
                                            "ref": { "$link": screenshot_cid }
                                        }
                                    }]
                                }
                            },
                            "embeds": [{
                                "$type": "app.bsky.embed.images#view",
                                "images": [{
                                    "thumb": format!("https://cdn.bsky.app/img/feed_thumbnail/plain/{quoted_did}/{screenshot_cid}@jpeg"),
                                    "fullsize": format!("https://cdn.bsky.app/img/feed_fullsize/plain/{quoted_did}/{screenshot_cid}@jpeg"),
                                    "alt": ""
                                }]
                            }]
                        }
                    }
                },
                "parent": null
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(mock_server.uri()).with_thread_context(true);
    let interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:jbbiqk7nyatsivk2mboyqm6t/app.bsky.feed.post/3n2btnssbrs2s",
        "bafy3n2b",
        "Just for you Ari, you prick.",
    )
    .with_parent_uri(parent_uri);

    let enriched = enricher.enrich(&interaction).await;
    assert_eq!(
        enriched.context_image_refs,
        vec![ContextImageRef {
            author_did: quoted_did.to_string(),
            cid: screenshot_cid.to_string(),
        }]
    );
    assert!(enriched.context_images_base64.is_empty());

    let interaction_fmt = enriched.format_for_interaction(author_did, target_did);
    assert!(interaction_fmt.contains(&format!(
        "[quoting OtherUser @pierceah66.bsky.social ({quoted_did}): \"Rahm’s shady bitch of a brother being very loud & wrong.\"]"
    )));
    assert!(interaction_fmt.contains("[quoted post has 1 attached image(s) (no alt text)]"));
    assert!(interaction_fmt.contains("[IMMEDIATE PARENT — Author is replying to this post]"));

    let raw_fmt = enriched.format_for_classifier();
    assert!(!raw_fmt.contains("[quoted post has"));
    assert!(!raw_fmt.contains("[quoting"));
}

#[tokio::test]
async fn test_appview_enricher_embeds_cards_gallery_cdn_fallback_and_standalone_media_quote() {
    use skybouncer::enricher::{ContextImageRef, MAX_CONTEXT_IMAGES};

    let mock_server = MockServer::start().await;
    let target_did = "did:plc:target_embed";
    let author_did = "did:plc:author_embed";
    let other_did = "did:plc:other_embed";
    let quoted_did = "did:plc:quoted_embed";
    let parent_uri = "at://did:plc:target_embed/app.bsky.feed.post/parent";

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "author": { "did": target_did },
                    "record": {
                        "$type": "app.bsky.feed.post",
                        "text": "Look at both screenshots.",
                        "embed": {
                            "$type": "app.bsky.embed.recordWithMedia",
                            "media": {
                                "$type": "app.bsky.embed.images",
                                "images": [
                                    { "alt": "Polling chart showing 60% disapproval", "image": { "ref": { "$link": "bafkreicand1" } } },
                                    { "alt": "", "image": { "ref": { "$link": "bafkreicand2" } } }
                                ]
                            },
                            "record": { "record": { "uri": "at://did:plc:quoted_embed/app.bsky.feed.post/q" } }
                        }
                    },
                    "embed": {
                        "$type": "app.bsky.embed.recordWithMedia#view",
                        "media": {
                            "$type": "app.bsky.embed.images#view",
                            "images": [
                                { "thumb": "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:target_embed/bafkreicand1@jpeg", "alt": "Polling chart showing 60% disapproval" },
                                { "thumb": "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:target_embed/bafkreicand2@jpeg", "alt": "" }
                            ]
                        },
                        "record": {
                            "record": {
                                "$type": "app.bsky.embed.record#viewRecord",
                                "author": { "did": quoted_did, "handle": "reporter.bsky.social" },
                                "value": {
                                    "text": "Full scoop inside.",
                                    "embed": {
                                        "$type": "app.bsky.embed.external",
                                        "external": {
                                            "title": "Executive Under Fire",
                                            "description": "Inside the boardroom revolt."
                                        }
                                    }
                                },
                                "embeds": [{
                                    "$type": "app.bsky.embed.images#view",
                                    "images": [{
                                        "thumb": "https://cdn.bsky.app/img/feed_thumbnail/plain/did:plc:quoted_embed/bafkreiqimg@jpeg",
                                        "alt": "Ari Emanuel portrait"
                                    }]
                                }]
                            }
                        }
                    }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#threadViewPost",
                    "post": {
                        "uri": "at://did:plc:other_embed/app.bsky.feed.post/gallery_post",
                        "author": { "did": other_did },
                        "record": {
                            "$type": "app.bsky.feed.post",
                            "text": "Gallery of receipts",
                            "embed": {
                                "$type": "app.bsky.embed.gallery",
                                "items": [{
                                    "alt": "Receipt item 1",
                                    "item": { "ref": { "$link": "bafkreigallery1" } }
                                }]
                            }
                        },
                        "embed": {
                            "$type": "app.bsky.embed.gallery#view",
                            "items": [{
                                "fullsize": format!("https://cdn.bsky.app/img/feed_fullsize/plain/{other_did}/bafkreigallery1@jpeg"),
                                "alt": "Receipt item 1"
                            }]
                        }
                    },
                    "parent": {
                        "$type": "app.bsky.feed.defs#threadViewPost",
                        "post": {
                            "uri": "at://did:plc:other_embed/app.bsky.feed.post/root_card",
                            "author": { "did": other_did },
                            "record": {
                                "$type": "app.bsky.feed.post",
                                "text": "Read this report"
                            },
                            "embed": {
                                "$type": "app.bsky.embed.external#view",
                                "external": {
                                    "title": "Senate Hearing Transcript",
                                    "description": "Verbatim testimony from Tuesday."
                                }
                            }
                        },
                        "parent": null
                    }
                }
            }
        })))
        .mount(&mock_server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(mock_server.uri()).with_thread_context(true);
    let reply = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:author_embed/app.bsky.feed.post/reply1",
        "bafyreply1",
        "What a corrupt disaster",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&reply).await;
    // Own post has 2 images so MAX_CONTEXT_IMAGES caps before the quoted post's image.
    assert_eq!(ctx.context_image_refs.len(), MAX_CONTEXT_IMAGES);
    assert_eq!(
        ctx.context_image_refs,
        vec![
            ContextImageRef {
                author_did: target_did.to_string(),
                cid: "bafkreicand1".to_string(),
            },
            ContextImageRef {
                author_did: target_did.to_string(),
                cid: "bafkreicand2".to_string(),
            },
        ]
    );
    let formatted = ctx.format_for_interaction(author_did, target_did);
    assert!(formatted.contains(
        "[link card: \"Senate Hearing Transcript\" — \"Verbatim testimony from Tuesday.\"]"
    ));
    assert!(formatted.contains("[attached 1 image(s); alt: \"Receipt item 1\"]"));
    assert!(
        formatted.contains("[attached 2 image(s); alt: \"Polling chart showing 60% disapproval\"]")
    );
    assert!(formatted.contains(
        "[quoted post link card: \"Executive Under Fire\" — \"Inside the boardroom revolt.\"]"
    ));
    assert!(formatted.contains("[quoted post attached 1 image(s); alt: \"Ari Emanuel portrait\"]"));

    // Standalone quote of a single root post that has only an image (`#view`-only `fullsize` CDN fallback,
    // no `record.embed`) retains the thread ancestor, embed summary, and ContextImageRef!
    let view_only_quote_uri = "at://did:plc:target_embed/app.bsky.feed.post/view_only_root";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", view_only_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": view_only_quote_uri,
                "cid": "bafyviewonlyroot",
                "author": { "did": target_did, "handle": "target.bsky.social" },
                "record": { "$type": "app.bsky.feed.post", "text": "Wild chart." }
            }]
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", view_only_quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": view_only_quote_uri,
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "Wild chart." },
                    "embed": {
                        "$type": "app.bsky.embed.images#view",
                        "images": [{
                            "fullsize": format!("https://cdn.bsky.app/img/feed_fullsize/plain/{target_did}/bafkreiviewonly@jpeg"),
                            "alt": ""
                        }]
                    }
                },
                "parent": null
            }
        })))
        .mount(&mock_server)
        .await;

    let standalone = Interaction::new(
        author_did,
        target_did,
        InteractionType::Quote,
        "at://did:plc:author_embed/app.bsky.feed.post/sq1",
        "bafysq1",
        "Look at those numbers",
    )
    .with_quote_uri(view_only_quote_uri);
    let ctx_sq = enricher.enrich(&standalone).await;
    assert_eq!(ctx_sq.thread_ancestors.len(), 1);
    assert_eq!(
        ctx_sq.context_image_refs,
        vec![ContextImageRef {
            author_did: target_did.to_string(),
            cid: "bafkreiviewonly".to_string(),
        }]
    );
    let fmt_sq = ctx_sq.format_for_interaction(author_did, target_did);
    assert!(fmt_sq.contains("[attached 1 image(s) (no alt text)]"));
    assert!(fmt_sq.contains("[QUOTED POST — Author is quote-posting this post]"));
}

#[tokio::test]
async fn test_enricher_new_fields_is_empty_mock_and_interaction_formatting() {
    use skybouncer::enricher::{
        ContextImageRef, EnrichedContext, PostEmbedSummary, ThreadPost, MAX_CONTEXT_IMAGES,
    };

    assert!(PostEmbedSummary::default().is_empty());
    let non_empty_summary = PostEmbedSummary {
        external_title: Some("Only Title".to_string()),
        ..Default::default()
    };
    assert!(!non_empty_summary.is_empty());

    // `is_empty()` checks all four new `EnrichedContext` fields accurately.
    let mut ctx = EnrichedContext::empty();
    ctx.image_alts = vec!["   ".to_string()];
    ctx.thread_ancestor_embeds = vec![None];
    assert!(ctx.is_empty());

    ctx.image_alts = vec!["Tweet screenshot".to_string()];
    assert!(!ctx.is_empty());

    let mut ctx_embed = EnrichedContext::empty();
    ctx_embed.thread_ancestors = vec![ThreadPost {
        author_did: "did:plc:t".to_string(),
        text: "Quoted card post".to_string(),
    }];
    ctx_embed.thread_ancestor_embeds = vec![Some(PostEmbedSummary {
        quoted_external_description: Some("Quoted description only".to_string()),
        ..Default::default()
    })];
    assert!(!ctx_embed.is_empty());
    assert!(ctx_embed
        .format_for_interaction("did:plc:a", "did:plc:t")
        .contains("[quoted post link card: \"Quoted description only\"]"));

    let mut ctx_ref = EnrichedContext::empty();
    ctx_ref.context_image_refs = vec![ContextImageRef {
        author_did: "did:plc:x".to_string(),
        cid: "bafkreix".to_string(),
    }];
    assert!(!ctx_ref.is_empty());

    let mut ctx_b64 = EnrichedContext::empty();
    ctx_b64.context_images_base64 = vec!["AQID".to_string()];
    assert!(!ctx_b64.is_empty());

    // `format_for_interaction` renders `Candidate Image Alt Text` and `Context Thread Images`;
    // `format_for_classifier` omits both and omits embed suffixes.
    let mut rich = EnrichedContext::empty();
    rich.thread_ancestors = vec![ThreadPost {
        author_did: "did:plc:t".to_string(),
        text: "Thread root".to_string(),
    }];
    rich.thread_ancestor_embeds = vec![Some(non_empty_summary.clone())];
    rich.image_alts = vec!["  ".to_string(), "Alt description for meme".to_string()];
    rich.context_images_base64 = vec!["AQID".to_string()];

    let inter_fmt = rich.format_for_interaction("did:plc:a", "did:plc:t");
    assert!(inter_fmt.contains("[link card: \"Only Title\"]"));
    assert!(inter_fmt.contains("Candidate Image Alt Text: [2] \"Alt description for meme\""));
    assert!(inter_fmt.contains(
        "Context Thread Images [1 thumbnail(s) from the parent/quoted post decoded for visual context — NOT uploaded by Author]"
    ));
    let raw_fmt = rich.format_for_classifier();
    assert!(!raw_fmt.contains("Candidate Image Alt Text"));
    assert!(!raw_fmt.contains("Context Thread Images"));
    assert!(!raw_fmt.contains("[link card:"));

    // `MockContextEnricher::set_context_image_refs` caps at MAX_CONTEXT_IMAGES and keeps `image_alts`.
    let mock = MockContextEnricher::new();
    let p_uri = "at://did:plc:t/app.bsky.feed.post/p1";
    mock.set_context_image_refs(
        p_uri,
        vec![
            ContextImageRef {
                author_did: "did:plc:q".to_string(),
                cid: "cid1".to_string(),
            },
            ContextImageRef {
                author_did: "did:plc:q".to_string(),
                cid: "cid2".to_string(),
            },
            ContextImageRef {
                author_did: "did:plc:q".to_string(),
                cid: "cid3".to_string(),
            },
        ],
    );
    let mut inter = Interaction::new(
        "did:plc:a",
        "did:plc:t",
        InteractionType::DirectReply,
        "at://did:plc:a/app.bsky.feed.post/r1",
        "bafyr1",
        "Reply text",
    )
    .with_parent_uri(p_uri);
    inter.image_alts = vec![" ".to_string(), "Chart screenshot".to_string()];
    let mocked = mock.enrich(&inter).await;
    assert_eq!(mocked.context_image_refs.len(), MAX_CONTEXT_IMAGES);
    assert_eq!(mocked.image_alts, vec!["Chart screenshot".to_string()]);
    assert!(mocked.context_images_base64.is_empty());
}

#[test]
fn test_tid_decoding_and_reply_timing_signals() {
    use skybouncer::enricher::{
        compute_reply_timing_signals, decode_tid_timestamp_us, extract_rkey_from_at_uri,
        AuthorActivitySignals,
    };

    assert_eq!(
        extract_rkey_from_at_uri("at://did:plc:abc/app.bsky.feed.post/3n2tfn2blds22"),
        Some("3n2tfn2blds22")
    );
    assert_eq!(
        extract_rkey_from_at_uri("at://alice.bsky.social/app.bsky.feed.post/123"),
        None
    );
    assert_eq!(
        extract_rkey_from_at_uri("at://did:plc:abc/app.bsky.feed.post/"),
        None
    );
    assert_eq!(extract_rkey_from_at_uri("https://bsky.app/foo"), None);

    assert!(decode_tid_timestamp_us("short").is_none());
    assert!(decode_tid_timestamp_us("3n2tfn2blds2!").is_none());
    assert!(decode_tid_timestamp_us("zzzzzzzzzzzzz").is_none()); // high bit set
    assert!(decode_tid_timestamp_us("2222222222222").is_none()); // year 1970 < min

    // Parent TID `3n2tfn2blds22` + reply 816ms later (normal recent TID rkey) vs slow 120s reply vs Wing C forged TID
    let parent_uri = "at://did:plc:target/app.bsky.feed.post/3n2tfn2blds22";
    let parent_us = decode_tid_timestamp_us("3n2tfn2blds22").expect("valid real TID");
    assert_eq!(
        compute_reply_timing_signals(&Interaction::synthetic(
            "did:plc:a",
            "did:plc:t",
            "hi",
            InteractionType::DirectReply
        )),
        (None, false)
    );

    let mut snipe = Interaction::new(
        "did:plc:liam",
        "did:plc:target",
        InteractionType::DirectReply,
        "at://did:plc:liam/app.bsky.feed.post/3n2tfn35xpx2b",
        "cid_snipe",
        "We're counting on the kindness of people like you.",
    )
    .with_parent_uri(parent_uri);
    snipe.created_at_us = parent_us + 816_000;
    let (lat_ms, forged) = compute_reply_timing_signals(&snipe);
    assert_eq!(lat_ms, Some(816));
    assert!(!forged);

    let mut slow = snipe.clone();
    slow.created_at_us = parent_us + 120_000_000;
    slow.post_uri = "at://did:plc:liam/app.bsky.feed.post/3n2tfn2blds22".to_string();
    let (slow_ms, slow_forged) = compute_reply_timing_signals(&slow);
    assert_eq!(slow_ms, Some(120_000));
    assert!(!slow_forged);

    // Wing C forged historical TID `3lvc72scgy22m` emitted at parent_us + 816ms (> 1 hour drift)
    let mut forged_inter = snipe.clone();
    forged_inter.post_uri = "at://did:plc:amal/app.bsky.feed.post/3lvc72scgy22m".to_string();
    let (f_lat, f_forged) = compute_reply_timing_signals(&forged_inter);
    assert_eq!(f_lat, Some(816));
    assert!(f_forged);

    // Future forged parent TID > commit + 2s yields None instead of 0ms false snipe
    let mut future_parent = snipe.clone();
    future_parent.created_at_us = parent_us.saturating_sub(10_000_000);
    assert_eq!(compute_reply_timing_signals(&future_parent).0, None);

    // Normal slow signals with no other flags treat as empty and do not trigger suspicion
    let normal_sig = AuthorActivitySignals {
        reply_latency_ms: Some(120_000),
        ..Default::default()
    };
    assert!(normal_sig.is_empty());
    assert!(!normal_sig.has_suspicious_bot_signals());
    assert!(normal_sig.format_summary().is_none());
}

#[tokio::test]
async fn test_appview_enricher_author_feed_signals_wing_d_v2_paypal_bio_and_organic() {
    use skybouncer::enricher::decode_tid_timestamp_us;

    let server = MockServer::start().await;
    let target_did = "did:plc:mmtjkssv6jeneahkgfdxuy7p";
    let parent_uri = "at://did:plc:mmtjkssv6jeneahkgfdxuy7p/app.bsky.feed.post/3n2tfn2blds22";
    let parent_us = decode_tid_timestamp_us("3n2tfn2blds22").unwrap();

    // Common target profile + parent post stubs
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "mike10010100.com",
            "displayName": "Mike"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": parent_uri,
                "cid": "cid_p",
                "author": { "did": target_did, "handle": "mike10010100.com" },
                "record": { "$type": "app.bsky.feed.post", "text": "Palestinians didn't use this term pre-Duke." }
            }]
        })))
        .mount(&server)
        .await;

    // 1. Wing D v2 bot (`@liamstatham.bsky.social`): 2-hop parasitic reposts quoting Chuffed 191040 + 6-stranger rapid blast
    let liam_did = "did:plc:37vosurzbz3nw7xfrsx46tad";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", liam_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": liam_did,
            "handle": "liamstatham.bsky.social",
            "displayName": "Mahmuod",
            "description": "",
            "followersCount": 7,
            "followsCount": 6
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", liam_did))
        .and(query_param("filter", "posts_no_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [
                {
                    "reason": { "$type": "app.bsky.feed.defs#reasonRepost" },
                    "post": {
                        "uri": "at://did:plc:ulj3o6vuxnvsp2bzexwb7p7o/app.bsky.feed.post/3n2jugxgj722k",
                        "author": { "did": "did:plc:ulj3o6vuxnvsp2bzexwb7p7o", "handle": "katevasey.bsky.social" },
                        "record": { "$type": "app.bsky.feed.post", "text": "Please help if you can, or repost if you can't." },
                        "embed": {
                            "$type": "app.bsky.embed.record#view",
                            "record": {
                                "$type": "app.bsky.embed.record#viewRecord",
                                "author": { "did": "did:plc:jwsylb6dmzjkikmnjncrjc4f" },
                                "value": {
                                    "text": "every bit adds up. www.chuffed.org/project/191040?utm_source=bsky",
                                    "facets": [{
                                        "features": [{ "$type": "app.bsky.richtext.facet#link", "uri": "https://www.chuffed.org/project/191040?utm_source=bsky" }]
                                    }]
                                }
                            }
                        }
                    }
                }
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", liam_did))
        .and(query_param("filter", "posts_with_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [
                {
                    "post": {
                        "uri": "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfl4p54f2k",
                        "author": { "did": liam_did },
                        "indexedAt": "2026-11-21T15:19:14.341Z",
                        "record": {
                            "text": "Whatever you can give would be deeply appreciated.",
                            "reply": { "parent": { "uri": "at://did:plc:stranger1/app.bsky.feed.post/1" }, "root": { "uri": "at://did:plc:root1/app.bsky.feed.post/1" } }
                        }
                    }
                },
                {
                    "post": {
                        "uri": "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfl2uwo52c",
                        "author": { "did": liam_did },
                        "indexedAt": "2026-11-21T15:19:12.341Z",
                        "record": {
                            "text": "Whatever you can give would be deeply appreciated.",
                            "reply": { "parent": { "uri": "at://did:plc:stranger2/app.bsky.feed.post/2" }, "root": { "uri": "at://did:plc:root2/app.bsky.feed.post/2" } }
                        }
                    }
                },
                {
                    "post": {
                        "uri": "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfgdukwf2c",
                        "author": { "did": liam_did },
                        "indexedAt": "2026-11-21T15:16:34.007Z",
                        "record": {
                            "text": "We hope you'll stand beside us during this difficult time.",
                            "reply": { "parent": { "uri": "at://did:plc:stranger3/app.bsky.feed.post/3" }, "root": { "uri": "at://did:plc:root3/app.bsky.feed.post/3" } }
                        }
                    }
                },
                {
                    "post": {
                        "uri": "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfg6xzqq2t",
                        "author": { "did": liam_did },
                        "indexedAt": "2026-11-21T15:16:28.880Z",
                        "record": {
                            "text": "Please, my children need your kindness and support.",
                            "reply": { "parent": { "uri": "at://did:plc:stranger4/app.bsky.feed.post/4" }, "root": { "uri": "at://did:plc:root4/app.bsky.feed.post/4" } }
                        }
                    }
                },
                {
                    "post": {
                        "uri": "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfdqrruv2d",
                        "author": { "did": liam_did },
                        "indexedAt": "2026-11-21T15:15:06.880Z",
                        "record": {
                            "text": "Your support could mean so much to us.",
                            "reply": { "parent": { "uri": "at://did:plc:stranger5/app.bsky.feed.post/5" }, "root": { "uri": "at://did:plc:root5/app.bsky.feed.post/5" } }
                        }
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    let enricher =
        AppViewContextEnricher::with_endpoint(server.uri()).with_author_feed_context(true);
    assert!(enricher.author_feed_context_enabled());
    assert!(!AppViewContextEnricher::new().author_feed_context_enabled());
    assert!(AppViewContextEnricher::from_env().author_feed_context_enabled());

    let mut liam_inter = Interaction::new(
        liam_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:37vosurzbz3nw7xfrsx46tad/app.bsky.feed.post/3n2tfn35xpx2b",
        "cid_liam",
        "We're counting on the kindness of people like you. 🙏",
    )
    .with_parent_uri(parent_uri);
    liam_inter.created_at_us = parent_us + 816_000;

    let liam_ctx = enricher.enrich(&liam_inter).await;
    let sig = liam_ctx.author_signals.as_ref().expect("liam signals");
    assert_eq!(sig.reply_latency_ms, Some(816));
    assert_eq!(
        sig.profile_fundraiser_urls,
        vec!["https://www.chuffed.org/project/191040".to_string()]
    );
    assert_eq!(sig.profile_fundraiser_item_count, 1);
    assert_eq!(sig.recent_distinct_reply_targets, 5);
    assert_eq!(sig.recent_reply_burst_count, 5);
    assert_eq!(sig.repeated_reply_template_count, 2);
    assert_eq!(sig.recent_other_reply_snippets.len(), 3);
    assert!(sig.has_suspicious_bot_signals());

    let inter_prompt = liam_ctx.format_for_interaction(liam_did, target_did);
    assert!(inter_prompt.contains("Author Activity Signals ["));
    assert!(inter_prompt.contains("816ms"));
    assert!(inter_prompt.contains("https://www.chuffed.org/project/191040"));
    assert!(inter_prompt.contains("5 distinct strangers"));
    assert!(!liam_ctx
        .format_for_classifier()
        .contains("Author Activity Signals"));

    // 2. Bio-only PayPal NCP extraction even when `getAuthorFeed` returns 500
    let paypal_did = "did:plc:gm2qla4s65lve4ajbwozz376";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", paypal_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": paypal_did,
            "handle": "oikoedwin.bsky.social",
            "description": "Help via https://www.paypal.com/ncp/payment/5SE9EQFREC2Q2 please",
            "followersCount": 14
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", paypal_did))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let mut paypal_inter = liam_inter.clone();
    paypal_inter.author_did = paypal_did.to_string();
    paypal_inter.created_at_us = parent_us + 90_000_000;
    let paypal_ctx = enricher.enrich(&paypal_inter).await;
    let ps = paypal_ctx.author_signals.as_ref().expect("paypal signals");
    assert_eq!(
        ps.profile_fundraiser_urls,
        vec!["https://www.paypal.com/ncp/payment/5SE9EQFREC2Q2".to_string()]
    );

    // 3. Organic booster control (1 fundraiser repost, slow 180s reply, 1 normal reply)
    let org_did = "did:plc:organicbooster1";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", org_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": org_did,
            "handle": "katevasey.bsky.social",
            "description": "Regular person posting gardening & mutual aid",
            "followersCount": 420
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", org_did))
        .and(query_param("filter", "posts_no_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [{
                "post": {
                    "uri": "at://did:plc:organicbooster1/app.bsky.feed.post/3n2abc",
                    "author": { "did": org_did },
                    "record": { "text": "Boosting https://chuffed.org/project/191040" }
                }
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", org_did))
        .and(query_param("filter", "posts_with_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [{
                "post": {
                    "uri": "at://did:plc:organicbooster1/app.bsky.feed.post/3n2old",
                    "author": { "did": org_did },
                    "indexedAt": "2026-11-21T15:15:00Z",
                    "record": {
                        "text": "Haha love that tomato variety",
                        "reply": { "parent": { "uri": "at://did:plc:friend1/app.bsky.feed.post/1" }, "root": { "uri": "at://did:plc:friend1/app.bsky.feed.post/1" } }
                    }
                }
            }]
        })))
        .mount(&server)
        .await;
    let mut org_inter = liam_inter.clone();
    org_inter.author_did = org_did.to_string();
    org_inter.created_at_us = parent_us + 180_000_000;
    let org_ctx = enricher.enrich(&org_inter).await;
    let org_sig = org_ctx.author_signals.as_ref().expect("has fundraiser url");
    assert!(!org_sig.has_suspicious_bot_signals());
    assert_eq!(org_sig.recent_distinct_reply_targets, 1);

    // 4. Plain benign commenter with slow reply & 1 unrelated friend reply drops snippet for privacy
    let plain_did = "did:plc:plaincommenter";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", plain_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": plain_did,
            "handle": "friend.bsky.social",
            "followersCount": 250
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", plain_did))
        .and(query_param("filter", "posts_no_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", plain_did))
        .and(query_param("filter", "posts_with_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [{
                "post": {
                    "uri": "at://did:plc:plaincommenter/app.bsky.feed.post/3n2p1",
                    "author": { "did": plain_did },
                    "indexedAt": "2026-11-21T15:18:00Z",
                    "record": {
                        "text": "Private dinner plans tonight?",
                        "reply": { "parent": { "uri": "at://did:plc:spouse/app.bsky.feed.post/1" }, "root": { "uri": "at://did:plc:spouse/app.bsky.feed.post/1" } }
                    }
                }
            }]
        })))
        .mount(&server)
        .await;
    let mut plain_inter = liam_inter.clone();
    plain_inter.author_did = plain_did.to_string();
    plain_inter.created_at_us = parent_us + 180_000_000;
    let plain_ctx = enricher.enrich(&plain_inter).await;
    assert!(plain_ctx.author_signals.is_none());
}

#[test]
fn parse_iso8601_utc_secs_handles_valid_and_invalid_inputs() {
    use skybouncer::enricher::parse_iso8601_utc_secs;

    assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_iso8601_utc_secs("2024-02-29T12:34:56+00:00"),
        Some(1_709_210_096)
    );
    assert_eq!(
        parse_iso8601_utc_secs("2026-11-21T15:20:19.747Z"),
        Some(1_795_274_419)
    );
    assert_eq!(
        parse_iso8601_utc_secs("  2026-11-21t00:00:00.123456-00:00  "),
        Some(1_795_219_200)
    );

    assert_eq!(parse_iso8601_utc_secs("2025-02-29T00:00:00Z"), None);
    assert_eq!(parse_iso8601_utc_secs("1969-12-31T23:59:59Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-13-01T00:00:00Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-04-31T00:00:00Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-11-21T24:00:00Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-11-21T12:60:00Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-11-21T12:00:60Z"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-11-21T12:00:00+02:00"), None);
    assert_eq!(parse_iso8601_utc_secs("2026-11-21T12:00:00.Z"), None);
    assert_eq!(parse_iso8601_utc_secs("not-a-timestamp"), None);
}

#[tokio::test]
async fn test_pr3_get_post_thread_omits_duplicate_get_posts_and_passes_depth_parent_height() {
    let server = MockServer::start().await;
    let target_did = "did:plc:focaltarget";
    let author_did = "did:plc:focalauthor";
    let parent_uri = "at://did:plc:focaltarget/app.bsky.feed.post/p1";

    // Reply/quote focal post extraction MUST NOT issue a duplicate getPosts RPC.
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "author.bsky.social"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", parent_uri))
        .and(query_param("depth", "0"))
        .and(query_param("parentHeight", "12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "cid": "bafyfocalcid999",
                    "author": { "did": target_did },
                    "record": { "$type": "app.bsky.feed.post", "text": "Focal parent text" }
                },
                "parent": {
                    "$type": "app.bsky.feed.defs#threadViewPost",
                    "post": {
                        "uri": "at://did:plc:root/app.bsky.feed.post/r0",
                        "cid": "bafyrootcid0",
                        "author": { "did": "did:plc:root" },
                        "record": { "$type": "app.bsky.feed.post", "text": "Root post" }
                    },
                    "parent": null
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(server.uri()).with_thread_context(true);
    let reply = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:focalauthor/app.bsky.feed.post/reply1",
        "bafyreply1",
        "Replying to focal",
    )
    .with_parent_uri(parent_uri);

    let ctx = enricher.enrich(&reply).await;
    let parent = ctx.parent_post.expect("parent_post extracted from focal");
    assert_eq!(parent.author_did, target_did);
    assert_eq!(parent.text, "Focal parent text");
    assert_eq!(parent.cid.as_deref(), Some("bafyfocalcid999"));
    assert_eq!(ctx.thread_ancestors.len(), 2);
}

#[tokio::test]
async fn test_pr3_cdn_image_validation_concurrency_and_budget() {
    use std::time::Duration;

    let server = MockServer::start().await;
    let author_did = "did:plc:imgauthor";
    let target_did = "did:plc:imgtarget";

    // Path traversal / invalid CIDs MUST be rejected with zero HTTP calls.
    Mock::given(method("GET"))
        .and(path("/img/feed_thumbnail/plain/did:plc:../bafybad@jpeg"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let bad_did_inter = Interaction::new(
        "did:plc:..",
        target_did,
        InteractionType::Mention,
        "at://did:plc:imgauthor/app.bsky.feed.post/bad1",
        "bafybad1",
        "bad did",
    );
    let mut bad_cid_inter = bad_did_inter.clone();
    bad_cid_inter.author_did = author_did.to_string();
    bad_cid_inter.image_cids = vec!["../secret".to_string(), "cid%2f".to_string()];

    let enricher = AppViewContextEnricher::with_endpoints(server.uri(), server.uri());
    assert!(enricher
        .enrich(&bad_did_inter)
        .await
        .images_base64
        .is_empty());
    assert!(enricher
        .enrich(&bad_cid_inter)
        .await
        .images_base64
        .is_empty());

    // Valid PNG magic bytes accepted, text/html rejected even if HTTP 200.
    let mut png_payload = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png_payload.extend_from_slice(&[0u8; 32]);
    let mut jpeg_payload = vec![0xFF, 0xD8, 0xFF, 0xE0];
    jpeg_payload.extend_from_slice(&[1u8; 32]);

    for (idx, cid) in ["bafkpng1", "bafkjpg2", "bafkjpg3", "bafkjpg4"]
        .iter()
        .enumerate()
    {
        let body = if idx == 0 {
            png_payload.clone()
        } else {
            jpeg_payload.clone()
        };
        let ct = if idx == 0 { "image/png" } else { "image/jpeg" };
        Mock::given(method("GET"))
            .and(path(format!(
                "/img/feed_thumbnail/plain/{author_did}/{cid}@jpeg"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_millis(60))
                    .insert_header("content-type", ct)
                    .set_body_bytes(body),
            )
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(format!(
            "/img/feed_thumbnail/plain/{author_did}/bafkhtml@jpeg"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_bytes(b"<html>error</html>".to_vec()),
        )
        .mount(&server)
        .await;

    let mut multi_inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::Mention,
        "at://did:plc:imgauthor/app.bsky.feed.post/multi",
        "bafymulti",
        "concurrent images",
    );
    multi_inter.image_cids = vec![
        "bafkpng1".to_string(),
        "bafkjpg2".to_string(),
        "bafkjpg3".to_string(),
        "bafkjpg4".to_string(),
        "bafkhtml".to_string(),
    ];

    let start = std::time::Instant::now();
    let enriched = enricher.enrich(&multi_inter).await;
    let elapsed = start.elapsed();
    assert_eq!(
        enriched.images_base64.len(),
        4,
        "text/html must be rejected"
    );
    assert!(
        elapsed < Duration::from_millis(210),
        "4 images with 60ms delay should fetch concurrently in <210ms, took {elapsed:?}"
    );
}

#[tokio::test]
async fn test_pr3_author_feed_excludes_self_replies_from_template_count() {
    use skybouncer::enricher::decode_tid_timestamp_us;

    let server = MockServer::start().await;
    let target_did = "did:plc:t_self";
    let author_did = "did:plc:a_self";
    let parent_uri = "at://did:plc:t_self/app.bsky.feed.post/3n2tfn2blds22";
    let parent_us = decode_tid_timestamp_us("3n2tfn2blds22").unwrap();

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "selfauthor.bsky.social",
            "followersCount": 10
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", author_did))
        .and(query_param("filter", "posts_no_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("actor", author_did))
        .and(query_param("filter", "posts_with_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [
                {
                    "post": {
                        "uri": "at://did:plc:a_self/app.bsky.feed.post/sr1",
                        "author": { "did": author_did },
                        "indexedAt": "2026-11-21T15:18:00Z",
                        "record": {
                            "text": "Following up on my own thread!",
                            "reply": {
                                "parent": { "uri": format!("at://{author_did}/app.bsky.feed.post/root1") },
                                "root": { "uri": format!("at://{author_did}/app.bsky.feed.post/root1") }
                            }
                        }
                    }
                },
                {
                    "post": {
                        "uri": "at://did:plc:a_self/app.bsky.feed.post/sr2",
                        "author": { "did": author_did },
                        "indexedAt": "2026-11-21T15:18:05Z",
                        "record": {
                            "text": "Following up on my own thread!",
                            "reply": {
                                "parent": { "uri": format!("at://{author_did}/app.bsky.feed.post/sr1") },
                                "root": { "uri": format!("at://{author_did}/app.bsky.feed.post/root1") }
                            }
                        }
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(server.uri());
    let mut inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        "at://did:plc:a_self/app.bsky.feed.post/3n2tfn35xpx2b",
        "bafynew",
        "Normal reply text",
    )
    .with_parent_uri(parent_uri);
    inter.created_at_us = parent_us + 180_000_000;

    let ctx = enricher.enrich(&inter).await;
    // Both self-replies had identical text, so excluding self-replies before template counting
    // keeps `repeated_reply_template_count` < 2 (zero suspicious bot signals).
    assert!(
        ctx.author_signals
            .as_ref()
            .is_none_or(|s| s.repeated_reply_template_count <= 1 && !s.has_suspicious_bot_signals()),
        "self-replies must be excluded before counting repeated_reply_template_count: {:?}",
        ctx.author_signals
    );
}

#[tokio::test]
async fn test_pr3_cdn_budget_cap_gif_webp_and_engagement_helpers() {
    let server = MockServer::start().await;
    let author_did = "did:plc:budget_author";

    // 5 images of 1.5 MiB each (total 7.5 MiB > 6 MiB aggregate cap): 1st GIF, 2nd WebP, 3-5 JPEG.
    let mut gif_1_5m = b"GIF89a".to_vec();
    gif_1_5m.resize(1_500_000, b'G');
    let mut webp_1_5m = b"RIFF\x00\x00\x00\x00WEBP".to_vec();
    webp_1_5m.resize(1_500_000, b'W');
    let mut jpeg_1_5m = vec![0xFF, 0xD8, 0xFF, 0xE0];
    jpeg_1_5m.resize(1_500_000, b'J');

    for (cid, ct, body) in [
        ("bafkgif0", "image/gif", gif_1_5m),
        ("bafkwebp1", "image/webp", webp_1_5m),
        ("bafkjpg2", "image/jpeg", jpeg_1_5m.clone()),
        ("bafkjpg3", "image/jpeg", jpeg_1_5m.clone()),
        ("bafkjpg4", "image/jpeg", jpeg_1_5m),
    ] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/img/feed_thumbnail/plain/{author_did}/{cid}@jpeg"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", ct)
                    .set_body_bytes(body),
            )
            .mount(&server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "budget.bsky.social",
            "followersCount": 420
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": format!("at://{author_did}/app.bsky.feed.post/p1"),
                "cid": "bafyp1",
                "author": { "did": author_did },
                "record": { "$type": "app.bsky.feed.post", "text": "Focal" },
                "likeCount": 10,
                "repostCount": 2,
                "replyCount": 5,
                "quoteCount": 1
            }]
        })))
        .mount(&server)
        .await;

    let enricher = AppViewContextEnricher::with_endpoints(server.uri(), server.uri());
    let mut inter = Interaction::new(
        author_did,
        "did:plc:target_budget",
        InteractionType::Mention,
        "at://did:plc:budget_author/app.bsky.feed.post/img5",
        "bafyimg5",
        "5 large images",
    );
    inter.image_cids = vec![
        "bafkgif0".to_string(),
        "bafkwebp1".to_string(),
        "bafkjpg2".to_string(),
        "bafkjpg3".to_string(),
        "bafkjpg4".to_string(),
    ];

    let ctx = enricher.enrich(&inter).await;
    assert!(
        ctx.images_base64.len() <= 4,
        "6 MiB budget cap must halt before decoding all 7.5 MiB (got {})",
        ctx.images_base64.len()
    );
    assert!(!ctx.images_base64.is_empty());

    assert_eq!(
        enricher.fetch_actor_followers_count(author_did).await,
        Some(420)
    );
    let snaps = enricher
        .fetch_post_engagements(&[format!("at://{author_did}/app.bsky.feed.post/p1")])
        .await;
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].like_count, 10);
}

// ============================================================================
// Tenant PDS-Proxy Authenticated AppView Fallback Tests
// ============================================================================

#[derive(Clone)]
struct MockPdsProvider {
    initial: Option<std::sync::Arc<skybase::repo::PdsRepoClient>>,
    refreshed: Option<std::sync::Arc<skybase::repo::PdsRepoClient>>,
    resolve_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    refresh_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl MockPdsProvider {
    fn new(
        initial: Option<skybase::repo::PdsRepoClient>,
        refreshed: Option<skybase::repo::PdsRepoClient>,
    ) -> Self {
        Self {
            initial: initial.map(std::sync::Arc::new),
            refreshed: refreshed.map(std::sync::Arc::new),
            resolve_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            refresh_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    fn resolve_count(&self) -> usize {
        self.resolve_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn refresh_count(&self) -> usize {
        self.refresh_calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl skybouncer::enricher::PdsClientProvider for MockPdsProvider {
    async fn resolve(
        &self,
        _target_did: &str,
    ) -> Option<std::sync::Arc<skybase::repo::PdsRepoClient>> {
        self.resolve_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.initial.clone()
    }

    async fn refresh_after_401(
        &self,
        _target_did: &str,
        _failed_client: &std::sync::Arc<skybase::repo::PdsRepoClient>,
    ) -> Option<std::sync::Arc<skybase::repo::PdsRepoClient>> {
        self.refresh_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.refreshed.clone()
    }
}

fn mock_local_pds_client(endpoint: &str, did: &str, token: &str) -> skybase::repo::PdsRepoClient {
    skybase::repo::PdsRepoClient::from_credentials(endpoint, did, token)
        .unwrap()
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true))
}

#[tokio::test]
async fn test_pds_proxy_fallback_skipped_on_public_happy_path() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let author_did = "did:plc:public_author";
    let target_did = "did:plc:public_target";
    let parent_uri = format!("at://{target_did}/app.bsky.feed.post/3root");

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "pub-author.bsky.social",
            "description": "Normal public bio",
            "followersCount": 120
        })))
        .mount(&public_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "pub-target.bsky.social",
            "displayName": "Public Target"
        })))
        .mount(&public_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", &parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "cid": "bafyroot",
                    "author": { "did": target_did },
                    "record": { "text": "Hello world" }
                }
            }
        })))
        .mount(&public_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .mount(&public_srv)
        .await;

    // PDS server must receive zero calls on the happy path.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_thread_context(true)
        .with_author_feed_context(true)
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));
    let provider = MockPdsProvider::new(
        Some(mock_local_pds_client(&pds_srv.uri(), target_did, "tok")),
        None,
    );

    let interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        format!("at://{author_did}/app.bsky.feed.post/3reply"),
        "bafyreply",
        "Nice post!",
    )
    .with_parent_uri(&parent_uri);

    let ctx = enricher.enrich_with_pds(&interaction, &provider).await;
    assert_eq!(provider.resolve_count(), 0);
    assert_eq!(
        ctx.author.as_ref().and_then(|a| a.handle.as_deref()),
        Some("pub-author.bsky.social")
    );
    assert_eq!(
        ctx.target.as_ref().and_then(|t| t.handle.as_deref()),
        Some("pub-target.bsky.social")
    );
    assert_eq!(ctx.thread_ancestors.len(), 1);
}

#[tokio::test]
async fn test_pds_proxy_fallback_recovers_suppressed_profile_feeds_and_thread() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let author_did = "did:plc:restricted_author";
    let target_did = "did:plc:protected_alice";
    let parent_uri = format!("at://{target_did}/app.bsky.feed.post/3focal");

    // Public AppView suppresses profile, thread (#threadItemNoUnauthenticated), and author feeds.
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.unspecced.defs#threadItemNoUnauthenticated",
                "uri": parent_uri
            }
        })))
        .mount(&public_srv)
        .await;

    // Tenant PDS serves authenticated AppView responses with DPoP header required.
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .and(wiremock::matchers::header_exists("dpop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "restricted.bsky.social",
            "displayName": "Restricted Troll",
            "description": "Donate at https://gofund.me/abc12345",
            "followersCount": 14,
            "labels": [{ "val": "!no-unauthenticated" }]
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .and(wiremock::matchers::header_exists("dpop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "alice.bsky.social",
            "displayName": "Alice"
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPostThread"))
        .and(query_param("uri", &parent_uri))
        .and(wiremock::matchers::header_exists("dpop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "thread": {
                "$type": "app.bsky.feed.defs#threadViewPost",
                "post": {
                    "uri": parent_uri,
                    "cid": "bafyfocal",
                    "author": { "did": target_did },
                    "record": { "text": "Protected post body" }
                }
            }
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("filter", "posts_no_replies"))
        .and(wiremock::matchers::header_exists("dpop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [{
                "post": {
                    "author": { "did": author_did },
                    "record": { "text": "Please donate https://ko-fi.com/scamfunnel" }
                }
            }]
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("filter", "posts_with_replies"))
        .and(wiremock::matchers::header_exists("dpop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [
                {
                    "post": {
                        "uri": format!("at://{author_did}/app.bsky.feed.post/r1"),
                        "author": { "did": author_did },
                        "indexedAt": "2026-12-25T15:00:00Z",
                        "record": {
                            "text": "Please check my bio link",
                            "reply": { "parent": { "uri": "at://did:plc:u1/app.bsky.feed.post/p1" } }
                        }
                    }
                },
                {
                    "post": {
                        "uri": format!("at://{author_did}/app.bsky.feed.post/r2"),
                        "author": { "did": author_did },
                        "indexedAt": "2026-12-25T15:01:00Z",
                        "record": {
                            "text": "Please check my bio link",
                            "reply": { "parent": { "uri": "at://did:plc:u2/app.bsky.feed.post/p2" } }
                        }
                    }
                }
            ]
        })))
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_thread_context(true)
        .with_author_feed_context(true)
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));
    let provider = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "live-tok",
        )),
        None,
    );

    let interaction = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        format!("at://{author_did}/app.bsky.feed.post/3reply"),
        "bafyreply",
        "Check my pinned post",
    )
    .with_parent_uri(&parent_uri);

    let ctx = enricher.enrich_with_pds(&interaction, &provider).await;
    assert_eq!(provider.resolve_count(), 1);
    assert_eq!(
        ctx.author.as_ref().and_then(|a| a.handle.as_deref()),
        Some("restricted.bsky.social")
    );
    assert_eq!(
        ctx.target.as_ref().and_then(|t| t.handle.as_deref()),
        Some("alice.bsky.social")
    );
    assert_eq!(
        ctx.parent_post.as_ref().map(|p| p.text.as_str()),
        Some("Protected post body")
    );
    let signals = ctx
        .author_signals
        .expect("author signals recovered via PDS");
    assert!(signals
        .profile_fundraiser_urls
        .iter()
        .any(|u| u.contains("gofund.me")));
    assert!(signals
        .profile_fundraiser_urls
        .iter()
        .any(|u| u.contains("ko-fi.com")));
    assert_eq!(signals.repeated_reply_template_count, 2);
}

#[tokio::test]
async fn test_pds_proxy_fallback_triggers_on_no_unauthenticated_label_with_empty_public_feeds() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let author_did = "did:plc:labeled_unauth";
    let target_did = "did:plc:protected_bob";

    // Public AppView returns profile WITH `!no-unauthenticated` label, but empty feeds.
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "labeled.bsky.social",
            "labels": [{ "val": "!no-unauthenticated" }]
        })))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "bob.bsky.social"
        })))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .mount(&public_srv)
        .await;

    // PDS should NOT be queried for getProfile (already succeeded), ONLY for getAuthorFeed!
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("filter", "posts_no_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "feed": [{
                "post": {
                    "author": { "did": author_did },
                    "record": { "text": "Support at https://gofund.me/labelonly123" }
                }
            }]
        })))
        .expect(1)
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .and(query_param("filter", "posts_with_replies"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .expect(1)
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_author_feed_context(true)
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));
    let provider = MockPdsProvider::new(
        Some(mock_local_pds_client(&pds_srv.uri(), target_did, "tok")),
        None,
    );

    let inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::Mention,
        format!("at://{author_did}/app.bsky.feed.post/3m"),
        "bafym",
        "Hey @bob",
    );

    let ctx = enricher.enrich_with_pds(&inter, &provider).await;
    assert_eq!(provider.resolve_count(), 1);
    let signals = ctx.author_signals.expect("fundraiser recovered from PDS");
    assert!(signals
        .profile_fundraiser_urls
        .iter()
        .any(|u| u.contains("gofund.me/labelonly123")));
}

#[tokio::test]
async fn test_pds_proxy_fallback_recovers_parent_and_quote_without_thread_context() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let author_did = "did:plc:auth_nothread";
    let target_did = "did:plc:targ_nothread";
    let parent_uri = format!("at://{target_did}/app.bsky.feed.post/p1");
    let quote_uri = format!("at://{target_did}/app.bsky.feed.post/q1");

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "ok.bsky.social"
        })))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&public_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", &parent_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "author": { "did": target_did },
                "record": { "text": "Parent via PDS" },
                "cid": "bafyparent"
            }]
        })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", &quote_uri))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "author": { "did": target_did },
                "record": { "text": "Quoted via PDS" },
                "cid": "bafyquote"
            }]
        })))
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_thread_context(false)
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));
    let provider = MockPdsProvider::new(
        Some(mock_local_pds_client(&pds_srv.uri(), target_did, "tok")),
        None,
    );

    let inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::DirectReply,
        format!("at://{author_did}/app.bsky.feed.post/r1"),
        "bafyr1",
        "Reply quoting you",
    )
    .with_parent_uri(&parent_uri)
    .with_quote_uri(&quote_uri);

    let ctx = enricher.enrich_with_pds(&inter, &provider).await;
    assert_eq!(
        ctx.parent_post.as_ref().map(|p| p.text.as_str()),
        Some("Parent via PDS")
    );
    assert_eq!(
        ctx.quoted_post.as_ref().map(|q| q.text.as_str()),
        Some("Quoted via PDS")
    );
}

#[tokio::test]
async fn test_pds_proxy_fallback_refreshes_once_on_401_across_all_methods() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let target_did = "did:plc:refresh_target";
    let author_did = "did:plc:refresh_author";
    let post_uri = format!("at://{author_did}/app.bsky.feed.post/p401");

    // Public AppView fails everything.
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&public_srv)
        .await;

    // PDS rejects stale token with 401 and accepts fresh token with 200.
    Mock::given(method("GET"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP stale_tok",
        ))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": "InvalidToken", "message": "expired"})),
        )
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP fresh_tok",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "refreshed.bsky.social",
            "followersCount": 777
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getRelationships"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP fresh_tok",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "actor": target_did,
            "relationships": [{
                "did": author_did,
                "blocking": format!("at://{target_did}/app.bsky.graph.block/rk401")
            }]
        })))
        .mount(&pds_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP fresh_tok",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": post_uri,
                "author": { "did": author_did, "handle": "refreshed.bsky.social" },
                "record": { "text": "Post after refresh" },
                "likeCount": 55
            }]
        })))
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));

    // 1. enrich_with_pds
    let prov1 = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "stale_tok",
        )),
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "fresh_tok",
        )),
    );
    let inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::Mention,
        &post_uri,
        "bafy401",
        "hi",
    );
    let ctx = enricher.enrich_with_pds(&inter, &prov1).await;
    assert_eq!(prov1.refresh_count(), 1);
    assert_eq!(
        ctx.author.as_ref().and_then(|a| a.handle.as_deref()),
        Some("refreshed.bsky.social")
    );

    // 2. check_actor_relationship_with_pds
    let prov2 = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "stale_tok",
        )),
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "fresh_tok",
        )),
    );
    let rel = enricher
        .check_actor_relationship_with_pds(target_did, author_did, &prov2)
        .await;
    assert_eq!(prov2.refresh_count(), 1);
    assert!(rel.target_blocks_candidate);
    assert_eq!(rel.block_rkey.as_deref(), Some("rk401"));

    // 3. fetch_post_engagements_with_pds
    let prov3 = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "stale_tok",
        )),
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "fresh_tok",
        )),
    );
    let snaps = enricher
        .fetch_post_engagements_with_pds(target_did, std::slice::from_ref(&post_uri), &prov3)
        .await;
    assert_eq!(prov3.refresh_count(), 1);
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].like_count, 55);

    // 4. fetch_actor_followers_count_with_pds
    let prov4 = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "stale_tok",
        )),
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "fresh_tok",
        )),
    );
    let followers = enricher
        .fetch_actor_followers_count_with_pds(target_did, author_did, &prov4)
        .await;
    assert_eq!(prov4.refresh_count(), 1);
    assert_eq!(followers, Some(777));

    // 5. Graceful degradation when refresh returns None
    let prov_none = MockPdsProvider::new(
        Some(mock_local_pds_client(
            &pds_srv.uri(),
            target_did,
            "stale_tok",
        )),
        None,
    );
    assert_eq!(
        enricher
            .fetch_actor_followers_count_with_pds(target_did, author_did, &prov_none)
            .await,
        None
    );
    assert_eq!(prov_none.refresh_count(), 1);
}

#[tokio::test]
async fn test_pds_proxy_fallback_engagements_fetches_only_missing_uris() {
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let target_did = "did:plc:storm_target";
    let uri_public = format!("at://{target_did}/app.bsky.feed.post/pub1");
    let uri_missing = "at://did:plc:unauth_catalyst/app.bsky.feed.post/qt1".to_string();

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": uri_public,
                "author": { "did": target_did, "handle": "alice.bsky.social" },
                "record": { "text": "Focal" },
                "likeCount": 12
            }]
        })))
        .mount(&public_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getPosts"))
        .and(query_param("uris", &uri_missing))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "posts": [{
                "uri": uri_missing,
                "author": { "did": "did:plc:unauth_catalyst", "handle": "dunker.bsky.social" },
                "record": { "text": "Ratio this" },
                "likeCount": 900
            }]
        })))
        .expect(1)
        .mount(&pds_srv)
        .await;

    let enricher = AppViewContextEnricher::with_endpoint(public_srv.uri())
        .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true));
    let provider = MockPdsProvider::new(
        Some(mock_local_pds_client(&pds_srv.uri(), target_did, "tok")),
        None,
    );

    let snaps = enricher
        .fetch_post_engagements_with_pds(
            target_did,
            &[uri_public.clone(), uri_missing.clone()],
            &provider,
        )
        .await;
    assert_eq!(snaps.len(), 2);
    assert!(snaps
        .iter()
        .any(|s| s.uri == uri_public && s.like_count == 12));
    assert!(snaps
        .iter()
        .any(|s| s.uri == uri_missing && s.like_count == 900));
}

#[tokio::test]
async fn test_engine_end_to_end_tenant_pds_proxy_fallback_enriches_and_bounces() {
    use skybouncer::classifier::{Classifier, RuleRubric, Sensitivity, Verdict, ViolationCategory};
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use std::sync::{Arc, Mutex};

    struct CaptureContextClassifier {
        captured: Arc<Mutex<Option<skybouncer::enricher::EnrichedContext>>>,
    }

    #[async_trait::async_trait]
    impl Classifier for CaptureContextClassifier {
        async fn classify(
            &self,
            interaction: &Interaction,
        ) -> Result<Verdict, skybouncer::SkybouncerError> {
            self.classify_with_rubric(interaction, None).await
        }

        async fn classify_with_rubric(
            &self,
            interaction: &Interaction,
            _rubric: Option<&RuleRubric>,
        ) -> Result<Verdict, skybouncer::SkybouncerError> {
            *self.captured.lock().unwrap() = interaction.enriched_context.clone();
            Ok(Verdict::violation(
                ViolationCategory::Spam,
                0.96,
                "Fundraiser spam verified via tenant PDS fallback",
            ))
        }

        fn model_name(&self) -> &str {
            "capture-mock"
        }
    }

    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let target_did = "did:plc:alice_e2e";
    let author_did = "did:plc:scammer_unauth";

    // Public AppView fails relationship/profile/feed lookups for restricted actor.
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getRelationships"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&public_srv)
        .await;

    // Tenant PDS handles proxied AppView reads AND sovereign modlist writes!
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getRelationships"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "actor": target_did,
            "relationships": [{ "did": author_did }]
        })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": author_did,
            "handle": "scammer-unauth.bsky.social",
            "description": "Urgent crypto giveaway https://gofund.me/e2efallback",
            "followersCount": 3
        })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", target_did))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "did": target_did,
            "handle": "alice.bsky.social"
        })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.feed.getAuthorFeed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "feed": [] })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.listRecords"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "records": [] })))
        .mount(&pds_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.createRecord"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uri": format!("at://{target_did}/app.bsky.graph.list/3list1"),
            "cid": "bafylist1"
        })))
        .up_to_n_times(1)
        .mount(&pds_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.createRecord"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uri": format!("at://{target_did}/app.bsky.graph.listitem/3item1"),
            "cid": "bafyitem1"
        })))
        .mount(&pds_srv)
        .await;

    let captured = Arc::new(Mutex::new(None));
    let classifier = Arc::new(CaptureContextClassifier {
        captured: Arc::clone(&captured),
    });
    let enricher = Arc::new(
        AppViewContextEnricher::with_endpoint(public_srv.uri())
            .with_author_feed_context(true)
            .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true)),
    );
    let pds_client = Arc::new(mock_local_pds_client(
        &pds_srv.uri(),
        target_did,
        "real_tenant_token",
    ));

    let cfg = SkybouncerConfig::new(
        [target_did],
        RuleRubric::new("Block spam", Sensitivity::Medium),
    );
    let engine = SkybouncerEngine::builder(cfg)
        .with_classifier(classifier)
        .with_enricher(enricher)
        .with_pds_client(pds_client)
        .build()
        .unwrap();

    let inter = Interaction::new(
        author_did,
        target_did,
        InteractionType::Mention,
        format!("at://{author_did}/app.bsky.feed.post/3e2e"),
        "bafye2e",
        "Hey @alice check my link",
    );

    let outcome = engine.process_interaction(inter).await.unwrap();
    assert!(
        matches!(outcome, InteractionOutcome::Bounced { .. }),
        "expected Bounced outcome, got {outcome:?}"
    );

    let ctx = captured
        .lock()
        .unwrap()
        .clone()
        .expect("classifier received enriched context recovered via tenant PDS proxy");
    assert_eq!(
        ctx.author.as_ref().and_then(|a| a.handle.as_deref()),
        Some("scammer-unauth.bsky.social")
    );
    assert!(ctx.author_signals.as_ref().is_some_and(|s| s
        .profile_fundraiser_urls
        .iter()
        .any(|u| u.contains("gofund.me"))));
}

#[tokio::test]
async fn test_engine_pds_provider_oauth_401_refresh_and_reauth_required_handling() {
    use skyauth::client::{AtprotoOAuthClient, OAuthClientMetadata};
    use skyauth::dpop::DPoPKey;
    use skyauth::session::OAuthSession;
    use skybouncer::classifier::{Classifier, RuleRubric, Sensitivity, Verdict};
    use skybouncer::engine::{SkybouncerConfig, SkybouncerEngine};
    use skybouncer::tenant::Tenant;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    struct CaptureClassifier {
        captured: Arc<Mutex<Option<skybouncer::enricher::EnrichedContext>>>,
    }

    #[async_trait::async_trait]
    impl Classifier for CaptureClassifier {
        async fn classify(
            &self,
            interaction: &Interaction,
        ) -> Result<Verdict, skybouncer::SkybouncerError> {
            self.classify_with_rubric(interaction, None).await
        }

        async fn classify_with_rubric(
            &self,
            interaction: &Interaction,
            _rubric: Option<&RuleRubric>,
        ) -> Result<Verdict, skybouncer::SkybouncerError> {
            *self.captured.lock().unwrap() = interaction.enriched_context.clone();
            Ok(Verdict::permitted("Captured"))
        }

        fn model_name(&self) -> &str {
            "capture-oauth-mock"
        }
    }

    // 1. Enrolled OAuth tenant gets 401 on initial PDS-proxy read -> refreshes token -> retries & recovers context.
    let public_srv = MockServer::start().await;
    let pds_srv = MockServer::start().await;
    let alice = "did:plc:alice_oauth_pds_fb";
    let author = "did:plc:unauth_author_oauth";

    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getRelationships"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "actor": alice,
            "relationships": [{ "did": author }]
        })))
        .mount(&public_srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("dpop-nonce", "nonce-refreshed")
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "access_token": "at_fresh_pds_fb",
                    "token_type": "DPoP",
                    "expires_in": 3600,
                    "refresh_token": "rt_fresh_pds_fb",
                    "scope": "atproto transition:generic",
                    "sub": alice
                })),
        )
        .expect(1)
        .mount(&pds_srv)
        .await;

    let profile_hits = Arc::new(AtomicUsize::new(0));
    let profile_hits_ref = Arc::clone(&profile_hits);
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", author))
        .respond_with(move |req: &wiremock::Request| {
            profile_hits_ref.fetch_add(1, Ordering::SeqCst);
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "DPoP at_fresh_pds_fb" {
                ResponseTemplate::new(200).set_body_json(json!({
                    "did": author,
                    "handle": "recovered-oauth.bsky.social",
                    "followersCount": 77
                }))
            } else {
                ResponseTemplate::new(401)
                    .set_body_json(json!({"error": "ExpiredToken", "message": "stale"}))
            }
        })
        .mount(&pds_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(query_param("actor", alice))
        .respond_with(move |req: &wiremock::Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "DPoP at_fresh_pds_fb" {
                ResponseTemplate::new(200).set_body_json(json!({
                    "did": alice,
                    "handle": "alice.bsky.social"
                }))
            } else {
                ResponseTemplate::new(401)
                    .set_body_json(json!({"error": "ExpiredToken", "message": "stale"}))
            }
        })
        .mount(&pds_srv)
        .await;

    let oauth_client = Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(OAuthClientMetadata::new(
                "http://127.0.0.1:3000/oauth/client-metadata.json",
                "http://127.0.0.1:3000/oauth/callback",
            ))
            .allow_insecure_localhost(true)
            .build()
            .unwrap(),
    );
    let captured = Arc::new(Mutex::new(None));
    let enricher = Arc::new(
        AppViewContextEnricher::with_endpoint(public_srv.uri())
            .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true)),
    );
    let engine = SkybouncerEngine::builder(SkybouncerConfig::new(
        [alice],
        RuleRubric::new("Block spam", Sensitivity::Medium),
    ))
    .with_classifier(Arc::new(CaptureClassifier {
        captured: Arc::clone(&captured),
    }))
    .with_enricher(enricher)
    .with_oauth_client(oauth_client)
    .build()
    .unwrap();

    let session = OAuthSession::new(
        alice,
        "at_stale_pds_fb",
        Some("rt_stale_pds_fb".to_string()),
        "DPoP",
        Some("atproto transition:generic".to_string()),
        Some(3600),
        DPoPKey::generate(),
        Some(pds_srv.uri()),
        Some(pds_srv.uri()),
        Some(format!("{}/oauth/token", pds_srv.uri())),
    )
    .unwrap();
    engine
        .enroll_tenant(Tenant::new(alice).with_session(session))
        .unwrap();

    let inter = Interaction::new(
        author,
        alice,
        InteractionType::Mention,
        format!("at://{author}/app.bsky.feed.post/3oauth1"),
        "bafyoauth1",
        "Hi @alice",
    );
    let outcome = engine.process_interaction(inter).await.unwrap();
    let hits = profile_hits.load(Ordering::SeqCst);
    let ctx = captured.lock().unwrap().clone().unwrap_or_else(|| {
        panic!("context not captured; outcome={outcome:?}, profile_hits={hits}")
    });
    assert_eq!(
        ctx.author.as_ref().and_then(|a| a.handle.as_deref()),
        Some("recovered-oauth.bsky.social")
    );
    assert_eq!(profile_hits.load(Ordering::SeqCst), 2);

    // 2. Refresh failure (invalid_grant) marks reauth_required, notifies listener, and degrades gracefully.
    let pds_fail = MockServer::start().await;
    let bob = "did:plc:bob_oauth_pds_fail";
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.graph.getRelationships"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "actor": bob,
            "relationships": [{ "did": author }]
        })))
        .mount(&public_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": "InvalidToken", "message": "revoked"})),
        )
        .mount(&pds_fail)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Refresh token revoked"
        })))
        .mount(&pds_fail)
        .await;

    let oauth_client2 = Arc::new(
        AtprotoOAuthClient::builder()
            .client_metadata(OAuthClientMetadata::new(
                "http://127.0.0.1:3000/oauth/client-metadata.json",
                "http://127.0.0.1:3000/oauth/callback",
            ))
            .allow_insecure_localhost(true)
            .build()
            .unwrap(),
    );
    let captured2 = Arc::new(Mutex::new(None));
    let engine2 = SkybouncerEngine::builder(SkybouncerConfig::new(
        [bob],
        RuleRubric::new("Block spam", Sensitivity::Medium),
    ))
    .with_classifier(Arc::new(CaptureClassifier {
        captured: Arc::clone(&captured2),
    }))
    .with_enricher(Arc::new(
        AppViewContextEnricher::with_endpoint(public_srv.uri())
            .with_ssrf_filter(skyauth::ssrf::SsrfFilter::new(true)),
    ))
    .with_oauth_client(oauth_client2)
    .build()
    .unwrap();
    let mut reauth_rx = engine2.subscribe_reauth_alerts();
    let bob_session = OAuthSession::new(
        bob,
        "at_revoked_bob",
        Some("rt_revoked_bob".to_string()),
        "DPoP",
        Some("atproto transition:generic".to_string()),
        Some(3600),
        DPoPKey::generate(),
        Some(pds_fail.uri()),
        Some(pds_fail.uri()),
        Some(format!("{}/oauth/token", pds_fail.uri())),
    )
    .unwrap();
    engine2
        .enroll_tenant(Tenant::new(bob).with_session(bob_session))
        .unwrap();

    let inter2 = Interaction::new(
        author,
        bob,
        InteractionType::Mention,
        format!("at://{author}/app.bsky.feed.post/3oauth2"),
        "bafyoauth2",
        "Hi @bob",
    );
    engine2.process_interaction(inter2).await.unwrap();
    assert!(engine2.tenant_registry().is_reauth_required(bob).unwrap());
    let notif = reauth_rx.try_recv().expect("reauth notification emitted");
    assert_eq!(notif.target_did, bob);
    assert!(engine2.is_tenant_paused(bob));
}
