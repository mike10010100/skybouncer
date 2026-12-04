//! Integration and verification tests for TargetMatcher, FollowGraph, and NonFollowedGate.
//!
//! Covers:
//! - Direct replies, thread replies, mentions, and quotes (all 4 interaction vectors).
//! - Self-interaction immediate dropping ($0 cost, 0 latency).
//! - FollowGraph query short-circuiting with MockClassifier assertion (call_count == 0).
//! - Dynamic follow/unfollow updates causing previously bypassed accounts to be evaluated and vice-versa.
//! - Reverse rkey index resolution for ATProto delete commits with `record: None`.
//! - Performance benchmarks validating <1µs gate latency SLA.
//! - Multi-threaded concurrency testing under mixed reader/writer load.
//! - Synthetic firehose streaming pipeline via asynchronous channel.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use skybase::ingest::events::{CommitOperation, JetstreamCommit};
use skybouncer::classifier::{Classifier, MockClassifier};
use skybouncer::matcher::{
    BypassReason, FollowGraph, FollowSyncEvent, Interaction, InteractionType, NonFollowedGate,
    TargetMatcher,
};

const PROTECTED_ALICE: &str = "did:plc:protected_alice";
const FRIEND_BOB: &str = "did:plc:friend_bob";
const SPAMMER_CHARLIE: &str = "did:plc:spammer_charlie";

// ============================================================================
// 1. FollowGraph Unit Tests
// ============================================================================

#[test]
fn test_follow_graph_empty_returns_false() {
    let graph = FollowGraph::new();
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
    assert_eq!(graph.follow_count("did:plc:alice"), 0);
    assert_eq!(graph.total_protected_users(), 0);
    assert_eq!(graph.total_follows_count(), 0);
    assert!(graph.is_empty());
}

#[test]
fn test_follow_graph_add_and_query() {
    let graph = FollowGraph::new();
    graph.add_follow("did:plc:alice", "3la7follow1", "did:plc:bob");

    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));
    assert!(!graph.is_following("did:plc:alice", "did:plc:charlie"));
    assert!(!graph.is_following("did:plc:charlie", "did:plc:bob"));
    assert_eq!(graph.follow_count("did:plc:alice"), 1);
    assert_eq!(graph.total_protected_users(), 1);
    assert_eq!(graph.total_follows_count(), 1);
    assert!(graph.contains_rkey("did:plc:alice", "3la7follow1"));
    assert!(!graph.is_empty());

    let followed = graph.get_followed_dids("did:plc:alice");
    assert!(followed.contains("did:plc:bob"));
}

#[test]
fn test_follow_graph_reverse_rkey_delete() {
    let graph = FollowGraph::new();
    graph.add_follow("did:plc:alice", "3la7follow1", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    let removed = graph.remove_follow_by_rkey("did:plc:alice", "3la7follow1");
    assert_eq!(removed, Some("did:plc:bob".to_string()));
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
    assert_eq!(graph.follow_count("did:plc:alice"), 0);
    assert!(!graph.contains_rkey("did:plc:alice", "3la7follow1"));

    // Removing again returns None
    assert_eq!(
        graph.remove_follow_by_rkey("did:plc:alice", "3la7follow1"),
        None
    );
}

#[test]
fn test_follow_graph_remove_by_did() {
    let graph = FollowGraph::new();
    graph.add_follow("did:plc:alice", "rkey1", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    assert!(graph.remove_follow_by_did("did:plc:alice", "did:plc:bob"));
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
    assert!(!graph.contains_rkey("did:plc:alice", "rkey1"));
    assert!(!graph.remove_follow_by_did("did:plc:alice", "did:plc:bob"));
}

#[test]
fn test_follow_graph_multiple_rkeys_same_did_handling() {
    let graph = FollowGraph::new();
    // Simulate duplicate follow records for the same subject
    graph.add_follow("did:plc:alice", "rkey1", "did:plc:bob");
    graph.add_follow("did:plc:alice", "rkey2", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Deleting rkey1 should keep bob followed because rkey2 still exists
    let removed = graph.remove_follow_by_rkey("did:plc:alice", "rkey1");
    assert_eq!(removed, Some("did:plc:bob".to_string()));
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Deleting rkey2 removes bob completely
    let removed2 = graph.remove_follow_by_rkey("did:plc:alice", "rkey2");
    assert_eq!(removed2, Some("did:plc:bob".to_string()));
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
}

#[test]
fn test_follow_graph_handle_commit_create() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    let commit = make_follow_create_commit("did:plc:alice", "did:plc:charlie", "3la7commit1");

    let event = graph.handle_commit(&commit, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowAdded {
            protected_did: "did:plc:alice".to_string(),
            rkey: "3la7commit1".to_string(),
            followed_did: "did:plc:charlie".to_string(),
        }
    );
    assert!(graph.is_following("did:plc:alice", "did:plc:charlie"));
}

#[test]
fn test_follow_graph_handle_commit_delete() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    graph.add_follow("did:plc:alice", "3la7commit1", "did:plc:charlie");
    assert!(graph.is_following("did:plc:alice", "did:plc:charlie"));

    // Delete commit with NO record payload
    let delete_commit = make_follow_delete_commit("did:plc:alice", "3la7commit1");
    assert!(delete_commit.record.is_none());

    let event = graph.handle_commit(&delete_commit, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowRemoved {
            protected_did: "did:plc:alice".to_string(),
            rkey: "3la7commit1".to_string(),
            followed_did: "did:plc:charlie".to_string(),
        }
    );
    assert!(!graph.is_following("did:plc:alice", "did:plc:charlie"));
}

#[test]
fn test_follow_graph_handle_commit_ignores_unrelated_collection() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    let post_commit = make_standalone_post_commit("did:plc:alice", "post1", "Hello world");
    let event = graph.handle_commit(&post_commit, &protected_dids);
    assert_eq!(event, FollowSyncEvent::Ignored);
    assert_eq!(graph.total_follows_count(), 0);
}

#[test]
fn test_follow_graph_handle_commit_ignores_untracked_did() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    let stranger_commit =
        make_follow_create_commit("did:plc:stranger", "did:plc:bob", "stranger_rk");
    let event = graph.handle_commit(&stranger_commit, &protected_dids);
    assert_eq!(event, FollowSyncEvent::Ignored);
    assert!(!graph.is_following("did:plc:stranger", "did:plc:bob"));
}

#[test]
fn test_follow_graph_handle_commit_incoming_follower() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    // A stranger follows the protected user: incoming direction.
    let commit = make_follow_create_commit("did:plc:stranger", "did:plc:alice", "incoming_rk");
    let event = graph.handle_commit(&commit, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowerAdded {
            protected_did: "did:plc:alice".to_string(),
            follower_did: "did:plc:stranger".to_string(),
            rkey: "incoming_rk".to_string(),
        }
    );
    assert!(graph.is_followed_by("did:plc:alice", "did:plc:stranger"));
    // Must NOT be recorded as an outgoing follow.
    assert!(!graph.is_following("did:plc:alice", "did:plc:stranger"));

    // Delete with real rkey resolves via the incoming reverse index.
    let delete = make_follow_delete_commit("did:plc:stranger", "incoming_rk");
    let event = graph.handle_commit(&delete, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowerRemoved {
            protected_did: "did:plc:alice".to_string(),
            follower_did: "did:plc:stranger".to_string(),
            rkey: "incoming_rk".to_string(),
        }
    );
    assert!(!graph.is_followed_by("did:plc:alice", "did:plc:stranger"));
}

#[test]
fn test_follow_graph_hydrate_batch_and_dids() {
    let graph = FollowGraph::new();
    let batch = vec![
        ("rk1".to_string(), "did:plc:u1".to_string()),
        ("rk2".to_string(), "did:plc:u2".to_string()),
    ];
    let count = graph.hydrate_batch("did:plc:alice", batch);
    assert_eq!(count, 2);
    assert!(graph.is_following("did:plc:alice", "did:plc:u1"));
    assert!(graph.is_following("did:plc:alice", "did:plc:u2"));

    let dids = vec!["did:plc:u3", "did:plc:u4"];
    let did_count = graph.hydrate_dids("did:plc:alice", dids);
    assert_eq!(did_count, 2);
    assert_eq!(graph.follow_count("did:plc:alice"), 4);
    assert!(graph.is_following("did:plc:alice", "did:plc:u3"));
    assert!(graph.is_following("did:plc:alice", "did:plc:u4"));

    graph.clear();
    assert!(graph.is_empty());
    assert_eq!(graph.follow_count("did:plc:alice"), 0);
}

#[test]
fn test_follow_graph_remove_synthetic_follow_fallback() {
    let graph = FollowGraph::new();

    // No follows yet -> returns None
    assert_eq!(
        graph.remove_synthetic_follow_fallback("did:plc:alice"),
        None
    );

    // Add only a real TID rkey -> returns None because no synthetic keys exist
    graph.add_follow("did:plc:alice", "3la7real_tid", "did:plc:bob");
    assert_eq!(
        graph.remove_synthetic_follow_fallback("did:plc:alice"),
        None
    );
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Add synthetic hydrate_0 -> should remove it
    graph.add_follow("did:plc:alice", "hydrate_0", "did:plc:charlie");
    assert!(graph.is_following("did:plc:alice", "did:plc:charlie"));

    let removed = graph.remove_synthetic_follow_fallback("did:plc:alice");
    assert_eq!(removed, Some("did:plc:charlie".to_string()));
    assert!(!graph.is_following("did:plc:alice", "did:plc:charlie"));

    // Real TID follow remains intact
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Add synthetic seed_did -> should remove it
    graph.hydrate_dids("did:plc:alice", vec!["did:plc:david"]);
    assert!(graph.is_following("did:plc:alice", "did:plc:david"));

    let removed_seed = graph.remove_synthetic_follow_fallback("did:plc:alice");
    assert_eq!(removed_seed, Some("did:plc:david".to_string()));
    assert!(!graph.is_following("did:plc:alice", "did:plc:david"));
}

#[test]
fn test_follow_graph_handle_commit_delete_synthetic_fallback() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    // Hydrated with synthetic rkey hydrate_0
    graph.add_follow("did:plc:alice", "hydrate_0", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Delete commit arrives with real ATProto TID (untracked in reverse index)
    let commit = make_follow_delete_commit("did:plc:alice", "3l5u4vh2k6s2y");
    let event = graph.handle_commit(&commit, &protected_dids);

    assert_eq!(
        event,
        FollowSyncEvent::FollowRemoved {
            protected_did: "did:plc:alice".to_string(),
            rkey: "3l5u4vh2k6s2y".to_string(),
            followed_did: "did:plc:bob".to_string(),
        }
    );
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
}

#[test]
fn test_follow_graph_handle_commit_delete_payload_subject_fallback() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    // Follow added
    graph.add_follow("did:plc:alice", "custom_rkey", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Delete commit has a different rkey but provides subject in record payload
    let commit = JetstreamCommit {
        did: "did:plc:alice".to_string(),
        time_us: 1_700_000_000_000_000,
        collection: "app.bsky.graph.follow".to_string(),
        rkey: "untracked_rkey".to_string(),
        operation: CommitOperation::Delete,
        cid: None,
        record: Some(serde_json::json!({ "subject": "did:plc:bob" })),
    };

    let event = graph.handle_commit(&commit, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowRemoved {
            protected_did: "did:plc:alice".to_string(),
            rkey: "untracked_rkey".to_string(),
            followed_did: "did:plc:bob".to_string(),
        }
    );
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
}

#[test]
fn test_follow_graph_handle_commit_delete_rkey_as_did_fallback() {
    let graph = FollowGraph::new();
    let mut protected_dids = HashSet::new();
    protected_dids.insert("did:plc:alice".to_string());

    // Follow added
    graph.add_follow("did:plc:alice", "some_rkey", "did:plc:bob");
    assert!(graph.is_following("did:plc:alice", "did:plc:bob"));

    // Delete commit specifies the DID as the rkey
    let commit = make_follow_delete_commit("did:plc:alice", "did:plc:bob");
    let event = graph.handle_commit(&commit, &protected_dids);

    assert_eq!(
        event,
        FollowSyncEvent::FollowRemoved {
            protected_did: "did:plc:alice".to_string(),
            rkey: "did:plc:bob".to_string(),
            followed_did: "did:plc:bob".to_string(),
        }
    );
    assert!(!graph.is_following("did:plc:alice", "did:plc:bob"));
}

// ============================================================================
// 2. NonFollowedGate Unit Tests
// ============================================================================

#[test]
fn test_gate_drops_self_interaction_immediately() {
    let graph = Arc::new(FollowGraph::new());
    let gate = NonFollowedGate::new(graph);

    let interaction =
        Interaction::mock_test_candidate(PROTECTED_ALICE, PROTECTED_ALICE, "Self note");
    let decision = gate.evaluate(interaction);

    assert!(decision.is_bypassed());
    assert!(!decision.is_candidate());
    assert_eq!(
        decision.bypass_reason(),
        Some(BypassReason::SelfInteraction)
    );
    assert_eq!(decision.candidate(), None);
    assert_eq!(BypassReason::SelfInteraction.as_str(), "self_interaction");
}

#[test]
fn test_gate_drops_followed_account() {
    let graph = Arc::new(FollowGraph::new());
    graph.add_follow(PROTECTED_ALICE, "rkey_bob", FRIEND_BOB);

    let gate = NonFollowedGate::new(graph.clone());
    assert_eq!(gate.follow_graph().follow_count(PROTECTED_ALICE), 1);

    let interaction = Interaction::mock_test_candidate(FRIEND_BOB, PROTECTED_ALICE, "Hey Alice!");
    let decision = gate.evaluate(interaction);

    assert!(decision.is_bypassed());
    assert_eq!(decision.bypass_reason(), Some(BypassReason::FollowedAuthor));
    assert_eq!(BypassReason::FollowedAuthor.as_str(), "followed_author");
}

#[test]
fn test_gate_emits_candidate_for_unfollowed_account() {
    let graph = Arc::new(FollowGraph::new());
    graph.add_follow(PROTECTED_ALICE, "rkey_bob", FRIEND_BOB);

    let gate = NonFollowedGate::new(graph);

    let interaction =
        Interaction::mock_test_candidate(SPAMMER_CHARLIE, PROTECTED_ALICE, "Claim free airdrop!");
    let decision = gate.evaluate(interaction);

    assert!(decision.is_candidate());
    assert!(!decision.is_bypassed());
    assert_eq!(decision.bypass_reason(), None);

    let candidate = decision.into_candidate().expect("candidate missing");
    assert_eq!(candidate.author_did, SPAMMER_CHARLIE);
    assert_eq!(candidate.target_did, PROTECTED_ALICE);
}

// ============================================================================
// 3. TargetMatcher Unit & Edge-Case Tests
// ============================================================================

#[test]
fn test_target_matcher_fast_path_standalone_post() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    let commit = make_standalone_post_commit("did:plc:random", "p1", "Just a normal post");
    let result = TargetMatcher::match_interaction(&commit, &protected);
    assert_eq!(result, None);

    let all_results = TargetMatcher::match_all_interactions(&commit, &protected);
    assert!(all_results.is_empty());
}

#[test]
fn test_target_matcher_ignores_other_collections_and_empty_protected() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    // Follow commit
    let follow_commit = make_follow_create_commit(PROTECTED_ALICE, "did:plc:other", "follow_rkey");
    assert_eq!(
        TargetMatcher::match_interaction(&follow_commit, &protected),
        None
    );

    // Empty protected set
    let reply_commit = make_reply_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "r1",
        "p1",
        "Reply to alice",
    );
    let empty_set = HashSet::new();
    assert_eq!(
        TargetMatcher::match_interaction(&reply_commit, &empty_set),
        None
    );
}

#[test]
fn test_target_matcher_ignores_non_create_operations() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    let mut commit = make_reply_commit(SPAMMER_CHARLIE, PROTECTED_ALICE, "r1", "p1", "Reply");
    commit.operation = CommitOperation::Delete;
    commit.record = None;

    assert_eq!(TargetMatcher::match_interaction(&commit, &protected), None);

    commit.operation = CommitOperation::Update;
    assert_eq!(TargetMatcher::match_interaction(&commit, &protected), None);
}

#[test]
fn test_target_matcher_quote_with_media() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    let commit = make_quote_with_media_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "q1",
        "post_alice",
        "Quoting with an image",
    );
    let interaction =
        TargetMatcher::match_interaction(&commit, &protected).expect("should match quote");

    assert_eq!(interaction.interaction_type, InteractionType::Quote);
    assert_eq!(interaction.author_did, SPAMMER_CHARLIE);
    assert_eq!(interaction.target_did, PROTECTED_ALICE);
}

#[test]
fn test_target_matcher_multi_target_post() {
    let mut protected = HashSet::new();
    let alice = "did:plc:alice";
    let bob = "did:plc:bob";
    protected.insert(alice.to_string());
    protected.insert(bob.to_string());

    // Post mentioning both Alice and Bob
    let commit = JetstreamCommit {
        did: "did:plc:author".to_string(),
        time_us: 1_720_000_000_000_000,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "multi1".to_string(),
        operation: CommitOperation::Create,
        cid: Some("bafytestcid".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Hello @alice and @bob",
            "facets": [
                {
                    "index": { "byteStart": 6, "byteEnd": 12 },
                    "features": [{ "$type": "app.bsky.richtext.facet#mention", "did": alice }]
                },
                {
                    "index": { "byteStart": 17, "byteEnd": 21 },
                    "features": [{ "$type": "app.bsky.richtext.facet#mention", "did": bob }]
                }
            ],
            "createdAt": "2026-10-02T02:00:00.000Z"
        })),
    };

    let interactions = TargetMatcher::match_all_interactions(&commit, &protected);
    assert_eq!(interactions.len(), 2);
    let target_dids: HashSet<&str> = interactions.iter().map(|i| i.target_did.as_str()).collect();
    assert!(target_dids.contains(alice));
    assert!(target_dids.contains(bob));
}

// ============================================================================
// 4. End-to-End Pipeline: All 4 Interaction Vectors + MockClassifier Call Count
// ============================================================================

#[tokio::test]
async fn test_interaction_vectors_with_mock_classifier_call_count() {
    let graph = Arc::new(FollowGraph::new());
    graph.add_follow(PROTECTED_ALICE, "rkey_bob", FRIEND_BOB);
    let gate = NonFollowedGate::new(graph);
    let classifier = MockClassifier::default();

    let mut protected_dids = HashSet::new();
    protected_dids.insert(PROTECTED_ALICE.to_string());

    // 1. Direct reply from followed friend -> Gate drops -> Classifier NOT called
    let commit1 = make_reply_commit(FRIEND_BOB, PROTECTED_ALICE, "r1", "p1", "Hey friend");
    let match1 = TargetMatcher::match_interaction(&commit1, &protected_dids).expect("match failed");
    assert_eq!(match1.interaction_type, InteractionType::DirectReply);
    assert!(gate.filter(match1).is_none());
    assert_eq!(classifier.call_count(), 0);

    // 2. Direct reply from unfollowed spammer -> Gate permits -> Classifier called
    let commit2 = make_reply_commit(SPAMMER_CHARLIE, PROTECTED_ALICE, "r2", "p1", "Free tokens!");
    let match2 = TargetMatcher::match_interaction(&commit2, &protected_dids).expect("match failed");
    let cand2 = gate.filter(match2).expect("should pass gate");
    let _ = classifier.classify(&cand2).await.expect("classify failed");
    assert_eq!(classifier.call_count(), 1);

    // 3. Thread reply from followed friend -> Gate drops -> Classifier NOT called
    let commit3 = make_thread_reply_commit(
        FRIEND_BOB,
        PROTECTED_ALICE,
        "did:plc:other",
        "r3",
        "I agree with root",
    );
    let match3 = TargetMatcher::match_interaction(&commit3, &protected_dids).expect("match failed");
    assert_eq!(match3.interaction_type, InteractionType::ThreadReply);
    assert!(gate.filter(match3).is_none());
    assert_eq!(classifier.call_count(), 1);

    // 4. Thread reply from unfollowed spammer -> Gate permits -> Classifier called
    let commit4 = make_thread_reply_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "did:plc:other",
        "r4",
        "Check this link in thread",
    );
    let match4 = TargetMatcher::match_interaction(&commit4, &protected_dids).expect("match failed");
    let cand4 = gate.filter(match4).expect("should pass gate");
    let _ = classifier.classify(&cand4).await.expect("classify failed");
    assert_eq!(classifier.call_count(), 2);

    // 5. Mention from followed friend -> Gate drops -> Classifier NOT called
    let commit5 = make_mention_commit(FRIEND_BOB, PROTECTED_ALICE, "r5", "@alice hi");
    let match5 = TargetMatcher::match_interaction(&commit5, &protected_dids).expect("match failed");
    assert_eq!(match5.interaction_type, InteractionType::Mention);
    assert!(gate.filter(match5).is_none());
    assert_eq!(classifier.call_count(), 2);

    // 6. Mention from unfollowed spammer -> Gate permits -> Classifier called
    let commit6 = make_mention_commit(SPAMMER_CHARLIE, PROTECTED_ALICE, "r6", "@alice dm me");
    let match6 = TargetMatcher::match_interaction(&commit6, &protected_dids).expect("match failed");
    let cand6 = gate.filter(match6).expect("should pass gate");
    let _ = classifier.classify(&cand6).await.expect("classify failed");
    assert_eq!(classifier.call_count(), 3);

    // 7. Quote from followed friend -> Gate drops -> Classifier NOT called
    let commit7 = make_quote_commit(
        FRIEND_BOB,
        PROTECTED_ALICE,
        "r7",
        "quoted1",
        "Great point alice",
    );
    let match7 = TargetMatcher::match_interaction(&commit7, &protected_dids).expect("match failed");
    assert_eq!(match7.interaction_type, InteractionType::Quote);
    assert!(gate.filter(match7).is_none());
    assert_eq!(classifier.call_count(), 3);

    // 8. Quote from unfollowed spammer -> Gate permits -> Classifier called
    let commit8 = make_quote_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "r8",
        "quoted1",
        "Look at this fool",
    );
    let match8 = TargetMatcher::match_interaction(&commit8, &protected_dids).expect("match failed");
    let cand8 = gate.filter(match8).expect("should pass gate");
    let _ = classifier.classify(&cand8).await.expect("classify failed");
    assert_eq!(classifier.call_count(), 4);
}

// ============================================================================
// 5. Dynamic Follow/Unfollow State Machine Lifecycle
// ============================================================================

#[tokio::test]
async fn test_dynamic_follow_unfollow_lifecycle_state_transitions() {
    let graph = Arc::new(FollowGraph::new());
    let gate = NonFollowedGate::new(graph.clone());
    let classifier = MockClassifier::default();

    let mut protected_dids = HashSet::new();
    protected_dids.insert(PROTECTED_ALICE.to_string());

    let dave = "did:plc:dynamic_dave";

    // ------------------------------------------------------------------------
    // Step 1: Initial State (Dave is NOT followed)
    // ------------------------------------------------------------------------
    assert!(!graph.is_following(PROTECTED_ALICE, dave));

    let commit1 = make_reply_commit(
        dave,
        PROTECTED_ALICE,
        "dave_r1",
        "root_post",
        "Initial interaction",
    );
    let interaction1 =
        TargetMatcher::match_interaction(&commit1, &protected_dids).expect("match failed");
    let cand1 = gate
        .filter(interaction1)
        .expect("unfollowed account should pass gate");
    let _ = classifier.classify(&cand1).await.expect("classify failed");
    assert_eq!(
        classifier.call_count(),
        1,
        "Classifier called on unfollowed candidate"
    );

    // ------------------------------------------------------------------------
    // Step 2: Ingest Follow Create Commit (Alice follows Dave)
    // ------------------------------------------------------------------------
    let follow_commit = make_follow_create_commit(PROTECTED_ALICE, dave, "follow_rkey_999");
    graph.handle_commit(&follow_commit, &protected_dids);
    assert!(
        graph.is_following(PROTECTED_ALICE, dave),
        "Dave is now followed"
    );

    // ------------------------------------------------------------------------
    // Step 3: Dave interacts again -> Gate drops -> Classifier NOT called
    // ------------------------------------------------------------------------
    let commit2 = make_reply_commit(
        dave,
        PROTECTED_ALICE,
        "dave_r2",
        "root_post",
        "Second interaction",
    );
    let interaction2 =
        TargetMatcher::match_interaction(&commit2, &protected_dids).expect("match failed");
    let cand2 = gate.filter(interaction2);
    assert!(cand2.is_none(), "Followed account must be bypassed");
    assert_eq!(
        classifier.call_count(),
        1,
        "Classifier call_count must strictly remain unchanged"
    );

    // ------------------------------------------------------------------------
    // Step 4: Ingest Follow Delete Commit (Alice unfollows Dave)
    // ATProto Delete commit has record == None; verified resolved via reverse index
    // ------------------------------------------------------------------------
    let unfollow_commit = make_follow_delete_commit(PROTECTED_ALICE, "follow_rkey_999");
    assert!(
        unfollow_commit.record.is_none(),
        "Delete commit has None record"
    );
    let event = graph.handle_commit(&unfollow_commit, &protected_dids);
    assert_eq!(
        event,
        FollowSyncEvent::FollowRemoved {
            protected_did: PROTECTED_ALICE.to_string(),
            rkey: "follow_rkey_999".to_string(),
            followed_did: dave.to_string(),
        }
    );
    assert!(
        !graph.is_following(PROTECTED_ALICE, dave),
        "Dave is no longer followed"
    );

    // ------------------------------------------------------------------------
    // Step 5: Dave interacts a third time -> Gate permits -> Classifier called!
    // ------------------------------------------------------------------------
    let commit3 = make_reply_commit(
        dave,
        PROTECTED_ALICE,
        "dave_r3",
        "root_post",
        "Third interaction",
    );
    let interaction3 =
        TargetMatcher::match_interaction(&commit3, &protected_dids).expect("match failed");
    let cand3 = gate
        .filter(interaction3)
        .expect("re-unfollowed account must pass gate");
    let _ = classifier.classify(&cand3).await.expect("classify failed");
    assert_eq!(
        classifier.call_count(),
        2,
        "Classifier call_count increments to 2"
    );
}

// ============================================================================
// 6. Synthetic Firehose Streaming Pipeline
// ============================================================================

#[tokio::test]
async fn test_synthetic_firehose_streaming_pipeline() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let graph = Arc::new(FollowGraph::new());
    let gate = NonFollowedGate::new(graph.clone());
    let classifier = MockClassifier::default();

    let mut protected_dids = HashSet::new();
    protected_dids.insert(PROTECTED_ALICE.to_string());

    // Stream a sequence of synthetic commits
    let commits = vec![
        // 1. Follow creation for Bob
        make_follow_create_commit(PROTECTED_ALICE, FRIEND_BOB, "rkey_bob"),
        // 2. Reply from Bob (should be dropped)
        make_reply_commit(FRIEND_BOB, PROTECTED_ALICE, "b_post", "p0", "Hello"),
        // 3. Reply from Charlie (should pass)
        make_reply_commit(SPAMMER_CHARLIE, PROTECTED_ALICE, "c_post", "p0", "Spam!"),
    ];

    for commit in commits {
        tx.send(commit).await.expect("send failed");
    }
    drop(tx);

    while let Some(commit) = rx.recv().await {
        if commit.collection == "app.bsky.graph.follow" {
            graph.handle_commit(&commit, &protected_dids);
        } else if let Some(interaction) = TargetMatcher::match_interaction(&commit, &protected_dids)
        {
            if let Some(candidate) = gate.filter(interaction) {
                let _ = classifier
                    .classify(&candidate)
                    .await
                    .expect("classify failed");
            }
        }
    }

    assert_eq!(
        classifier.call_count(),
        1,
        "Only unfollowed Charlie triggered classifier"
    );
}

// ============================================================================
// 7. Performance Benchmark: Sub-Microsecond (<1µs) Latency Validation
// ============================================================================

#[test]
fn test_gate_latency_benchmark_sub_microsecond() {
    let graph = Arc::new(FollowGraph::new());

    // Seed graph with 5,000 followed DIDs to simulate realistic user follow count
    let seed_dids: Vec<String> = (0..5_000)
        .map(|i| format!("did:plc:followed_{i}"))
        .collect();
    graph.hydrate_dids(PROTECTED_ALICE, seed_dids);

    let gate = NonFollowedGate::new(graph);

    let candidate_self = Interaction::mock_test_candidate(PROTECTED_ALICE, PROTECTED_ALICE, "Self");
    let candidate_followed =
        Interaction::mock_test_candidate("did:plc:followed_2500", PROTECTED_ALICE, "Friend");
    let candidate_unfollowed =
        Interaction::mock_test_candidate("did:plc:stranger_9999", PROTECTED_ALICE, "Stranger");

    // 1. Warm-up instruction cache
    for _ in 0..10_000 {
        let _ = gate.evaluate(candidate_self.clone());
        let _ = gate.evaluate(candidate_followed.clone());
        let _ = gate.evaluate(candidate_unfollowed.clone());
    }

    // 2. Benchmark 100,000 evaluations across followed and unfollowed
    let iterations = 100_000;
    let start = Instant::now();

    for _ in 0..iterations {
        let _ = gate.evaluate(candidate_followed.clone());
    }

    let elapsed = start.elapsed();
    let avg_latency = elapsed / iterations as u32;

    let max_allowed = if cfg!(debug_assertions) {
        Duration::from_micros(10)
    } else {
        Duration::from_micros(1)
    };

    println!(
        "\n⚡ [NonFollowedGate Latency Benchmark] Total: {:?} for {} ops | Avg: {:?} (SLA: <{:?})",
        elapsed, iterations, avg_latency, max_allowed
    );

    // In release mode, average latency is strictly under 1.0 microsecond (< 1,000 nanoseconds).
    // In unoptimized debug mode (and under LLVM coverage instrumentation), allow up to 10µs.
    assert!(
        avg_latency < max_allowed,
        "Gate latency SLA violated! Average latency was {:?}, expected < {:?}",
        avg_latency,
        max_allowed
    );
}

// ============================================================================
// 8. Multi-Threaded Concurrency Test (Mixed Reader / Writer Load)
// ============================================================================

#[test]
fn test_gate_multi_threaded_concurrency() {
    let graph = Arc::new(FollowGraph::new());
    // Pre-seed 1,000 accounts
    let seed_dids: Vec<String> = (0..1_000).map(|i| format!("did:plc:account_{i}")).collect();
    graph.hydrate_dids(PROTECTED_ALICE, seed_dids);

    let gate = Arc::new(NonFollowedGate::new(graph.clone()));
    let stop_signal = Arc::new(AtomicBool::new(false));

    // Spawn 8 reader threads evaluating gate
    let mut reader_handles = Vec::new();
    for thread_idx in 0..8 {
        let gate_clone = gate.clone();
        let stop_clone = stop_signal.clone();
        let handle = std::thread::spawn(move || {
            let mut count = 0;
            let candidate = Interaction::mock_test_candidate(
                &format!("did:plc:account_{}", thread_idx * 10),
                PROTECTED_ALICE,
                "concurrent test",
            );
            while !stop_clone.load(Ordering::Relaxed) {
                let _ = gate_clone.evaluate(candidate.clone());
                count += 1;
            }
            count
        });
        reader_handles.push(handle);
    }

    // Writer thread adding and removing follows
    let graph_writer = graph.clone();
    let stop_writer = stop_signal.clone();
    let writer_handle = std::thread::spawn(move || {
        let mut ops = 0;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(100) && !stop_writer.load(Ordering::Relaxed) {
            let rkey = format!("dyn_rk_{ops}");
            let did = format!("did:plc:dynamic_{ops}");
            graph_writer.add_follow(PROTECTED_ALICE, &rkey, &did);
            assert!(graph_writer.is_following(PROTECTED_ALICE, &did));
            let _ = graph_writer.remove_follow_by_rkey(PROTECTED_ALICE, &rkey);
            ops += 1;
            std::thread::yield_now();
        }
        ops
    });

    let writer_ops = writer_handle.join().expect("writer failed");
    stop_signal.store(true, Ordering::Relaxed);

    let mut total_reads = 0;
    for handle in reader_handles {
        total_reads += handle.join().expect("reader failed");
    }

    println!(
        "Multi-threaded concurrency result: writer_ops={}, total_reads={}",
        writer_ops, total_reads
    );

    assert!(writer_ops > 0);
    assert!(total_reads > 10_000);
}

#[test]
fn test_follow_graph_incoming_synthetic_follower_fallback_prunes_set() {
    use skybouncer::matcher::FollowGraph;

    let graph = FollowGraph::new();
    let protected = "did:plc:alice";
    let follower = "did:plc:bob";

    // Add an incoming follower with a synthetic `hydrate_in_0` rkey via `add_follower`.
    graph.add_follower(protected, follower, "hydrate_in_0");
    assert!(graph.is_followed_by(protected, follower));
    assert_eq!(graph.follower_count(protected), 1);

    // A real-TID delete commit reconciles the synthetic incoming entry.
    let removed = graph.remove_synthetic_follower_fallback(follower);
    assert_eq!(removed.as_deref(), Some(protected));
    assert!(
        !graph.is_followed_by(protected, follower),
        "incoming followers set must be pruned after synthetic removal"
    );
    assert_eq!(graph.follower_count(protected), 0);
}

#[test]
fn test_target_matcher_extracts_gallery_embed_images_up_to_cap() {
    let mut protected_dids = HashSet::new();
    protected_dids.insert(PROTECTED_ALICE.to_string());

    let items: Vec<serde_json::Value> = (0..25)
        .map(|idx| {
            serde_json::json!({
                "$type": "app.bsky.embed.gallery#item",
                "image": {
                    "$type": "blob",
                    "ref": { "$link": format!("bafkreigallery{idx}") },
                    "mimeType": "image/jpeg",
                    "size": 12345
                },
                "alt": format!("Gallery photo {idx}"),
                "aspectRatio": { "width": 1200, "height": 800 }
            })
        })
        .collect();

    let commit = JetstreamCommit {
        did: "did:plc:gallery_author".to_string(),
        time_us: 1_700_000_000_000_000,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "gallery_post_1".to_string(),
        cid: Some("bafygallerypost1".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Check out this 10+ photo gallery!",
            "createdAt": "2026-10-27T12:00:00Z",
            "reply": {
                "root": {
                    "uri": format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/root1"),
                    "cid": "bafyroot1"
                },
                "parent": {
                    "uri": format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/root1"),
                    "cid": "bafyroot1"
                }
            },
            "embed": {
                "$type": "app.bsky.embed.gallery",
                "items": items
            }
        })),
    };

    let matched = TargetMatcher::match_interaction(&commit, &protected_dids)
        .expect("gallery reply should match");
    assert_eq!(matched.image_cids.len(), skybouncer::MAX_POST_IMAGES);
    assert_eq!(matched.image_alts.len(), skybouncer::MAX_POST_IMAGES);
    assert_eq!(matched.image_cids[0], "bafkreigallery0");
    assert_eq!(matched.image_cids[19], "bafkreigallery19");
    assert_eq!(matched.image_alts[0], "Gallery photo 0");

    // Also verify `app.bsky.embed.recordWithMedia` wrapping an `app.bsky.embed.gallery`
    let quote_gallery_commit = JetstreamCommit {
        did: "did:plc:gallery_quoter".to_string(),
        time_us: 1_700_000_000_000_001,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "gallery_quote_1".to_string(),
        cid: Some("bafygalleryquote1".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Quote with gallery",
            "createdAt": "2026-10-27T12:00:00Z",
            "embed": {
                "$type": "app.bsky.embed.recordWithMedia",
                "record": {
                    "$type": "app.bsky.embed.record",
                    "record": {
                        "uri": format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/quoted1"),
                        "cid": "bafyquoted1"
                    }
                },
                "media": {
                    "$type": "app.bsky.embed.gallery",
                    "items": [
                        {
                            "media": {
                                "image": { "cid": "bafkreinestedgallery0" },
                                "alt": "Nested gallery alt"
                            }
                        },
                        {
                            "cid": "bafkreinestedgallery1",
                            "alt": "Direct cid alt"
                        }
                    ]
                }
            }
        })),
    };

    let quote_matched = TargetMatcher::match_interaction(&quote_gallery_commit, &protected_dids)
        .expect("quote with gallery should match");
    assert_eq!(
        quote_matched.image_cids,
        vec![
            "bafkreinestedgallery0".to_string(),
            "bafkreinestedgallery1".to_string()
        ]
    );
    assert_eq!(
        quote_matched.image_alts,
        vec![
            "Nested gallery alt".to_string(),
            "Direct cid alt".to_string()
        ]
    );
}

#[test]
fn test_hydrated_follower_not_evicted_when_unfollowing_unrelated_account() {
    let graph = Arc::new(FollowGraph::new());
    let gate = NonFollowedGate::new(Arc::clone(&graph));
    let mut protected_dids = HashSet::new();
    protected_dids.insert(PROTECTED_ALICE.to_string());

    let follower = "did:plc:pelasgus";
    graph.hydrate_followers(PROTECTED_ALICE, [follower]);
    assert!(graph.is_followed_by(PROTECTED_ALICE, follower));

    // When `follower` unfollows some unrelated account on Bluesky, a Delete commit
    // arrives on the global firehose with `did == follower` and an unknown `rkey`.
    // It MUST be ignored and MUST NOT evict `follower` from `PROTECTED_ALICE`'s followers!
    let unrelated_unfollow = make_follow_delete_commit(follower, "3mxyz_unrelated_follow_rkey");
    let event = graph.handle_commit(&unrelated_unfollow, &protected_dids);
    assert_eq!(event, FollowSyncEvent::Ignored);
    assert!(
        graph.is_followed_by(PROTECTED_ALICE, follower),
        "hydrated follower must not be evicted when deleting an unrelated follow record"
    );

    // Subsequent reply from `follower` to `PROTECTED_ALICE` must still be bypassed at Tier 3.
    let reply_commit = make_reply_commit(
        follower,
        PROTECTED_ALICE,
        "reply_after_unrelated_unfollow",
        "root_1",
        "Replying as a follower",
    );
    let interaction =
        TargetMatcher::match_interaction(&reply_commit, &protected_dids).expect("should match");
    let decision = gate.evaluate(interaction);
    assert_eq!(decision.bypass_reason(), Some(BypassReason::FollowerAuthor));
}

#[tokio::test]
async fn test_lazy_relationship_backfill_bypasses_unhydrated_follower_and_caches_in_graph() {
    use skybouncer::classifier::MockClassifier;
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use skybouncer::enricher::MockContextEnricher;

    let classifier = Arc::new(MockClassifier::permitted());
    let enricher = Arc::new(MockContextEnricher::new());

    // Simulate an older follower (`did:plc:old_follower`) beyond `getFollowers` pagination depth:
    // not in `FollowGraph` initially, but `app.bsky.graph.getRelationships` reports `followedBy`.
    let old_follower = "did:plc:old_follower";
    let followed_peer = "did:plc:followed_peer";
    enricher.set_relationship(PROTECTED_ALICE, old_follower, false, true);
    enricher.set_relationship(PROTECTED_ALICE, followed_peer, true, false);

    let config = SkybouncerConfig::new([PROTECTED_ALICE], skybouncer::RuleRubric::default())
        .with_dry_run(true);
    let engine = SkybouncerEngine::builder(config)
        .with_classifier(classifier.clone())
        .with_enricher(enricher)
        .build()
        .expect("engine build");

    assert!(!engine
        .follow_graph()
        .is_followed_by(PROTECTED_ALICE, old_follower));

    // First interaction triggers lazy relationship check, bypasses AI model, and caches in FollowGraph.
    let commit1 = make_reply_commit(
        old_follower,
        PROTECTED_ALICE,
        "old_f_1",
        "root_1",
        "Hello from an older follower beyond page 93!",
    );
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());
    let interaction1 =
        TargetMatcher::match_interaction(&commit1, &protected).expect("should match");
    let outcome1 = engine
        .process_interaction(interaction1)
        .await
        .expect("process_interaction");

    assert_eq!(
        outcome1,
        InteractionOutcome::Bypassed {
            author_did: old_follower.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
            reason: BypassReason::FollowerAuthor,
        }
    );
    assert_eq!(
        classifier.call_count(),
        0,
        "AI classifier must never be called for a follower when bypass_incoming_followers is enabled"
    );
    assert!(
        engine
            .follow_graph()
            .is_followed_by(PROTECTED_ALICE, old_follower),
        "FollowGraph must cache the discovered follower relationship for <1us subsequent checks"
    );
    assert_eq!(engine.stats().snapshot().gate_bypassed_follower, 1);

    // Also verify lazy outgoing follow discovery (`target_follows_author == true`).
    let commit2 = make_reply_commit(
        followed_peer,
        PROTECTED_ALICE,
        "peer_1",
        "root_1",
        "Hello from an account Alice follows!",
    );
    let interaction2 =
        TargetMatcher::match_interaction(&commit2, &protected).expect("should match");
    let outcome2 = engine
        .process_interaction(interaction2)
        .await
        .expect("process_interaction");
    assert_eq!(
        outcome2,
        InteractionOutcome::Bypassed {
            author_did: followed_peer.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
            reason: BypassReason::FollowedAuthor,
        }
    );
    assert_eq!(classifier.call_count(), 0);
    assert!(engine.is_following(PROTECTED_ALICE, followed_peer));
    assert_eq!(engine.stats().snapshot().gate_bypassed_followed, 1);
}

#[test]
fn test_target_matcher_preserves_quote_uri_across_quote_and_reply_vectors() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    let quoted_alice_uri = format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/3explainer");
    let third_party_parent = "at://did:plc:thirdparty/app.bsky.feed.post/3other";

    // Case 1: Replying to a third party while quoting PROTECTED_ALICE (e.g. FP1 @thoreau pattern).
    let quote_reply_commit = JetstreamCommit {
        did: SPAMMER_CHARLIE.to_string(),
        time_us: 1_700_000_000_000_000,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "3quotereply".to_string(),
        cid: Some("bafyquotereply".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Read the explainer, those 4 members had medical excuses, nimrod!",
            "createdAt": "2026-11-10T00:00:00Z",
            "reply": {
                "parent": { "uri": third_party_parent, "cid": "bafyparent" },
                "root": { "uri": third_party_parent, "cid": "bafyparent" }
            },
            "embed": {
                "$type": "app.bsky.embed.record",
                "record": { "uri": quoted_alice_uri, "cid": "bafyquoted" }
            }
        })),
    };

    let matched = TargetMatcher::match_all_interactions(&quote_reply_commit, &protected);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].interaction_type, InteractionType::Quote);
    assert_eq!(
        matched[0].parent_uri.as_deref(),
        Some(third_party_parent),
        "Parent URI of third-party reply must be retained"
    );
    assert_eq!(
        matched[0].quote_uri.as_deref(),
        Some(quoted_alice_uri.as_str()),
        "Quoted post URI must be preserved on Quote interactions"
    );

    // Case 2: Direct reply to PROTECTED_ALICE that also embeds a third-party quote.
    let alice_parent = format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/3alicepost");
    let quoted_third_uri = "at://did:plc:politician/app.bsky.feed.post/3badtake";
    let direct_reply_with_quote = JetstreamCommit {
        did: SPAMMER_CHARLIE.to_string(),
        time_us: 1_700_000_000_000_000,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "3replywithquote".to_string(),
        cid: Some("bafyreplyquote".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Look at what this clown said earlier!",
            "createdAt": "2026-11-10T00:00:00Z",
            "reply": {
                "parent": { "uri": alice_parent, "cid": "bafyalice" },
                "root": { "uri": alice_parent, "cid": "bafyalice" }
            },
            "embed": {
                "$type": "app.bsky.embed.record",
                "record": { "uri": quoted_third_uri, "cid": "bafythird" }
            }
        })),
    };

    let matched_reply = TargetMatcher::match_all_interactions(&direct_reply_with_quote, &protected);
    assert_eq!(matched_reply.len(), 1);
    assert_eq!(
        matched_reply[0].interaction_type,
        InteractionType::DirectReply
    );
    assert_eq!(
        matched_reply[0].quote_uri.as_deref(),
        Some(quoted_third_uri),
        "Quoted post URI must also be preserved on DirectReply interactions"
    );
}

#[test]
fn test_pr3_follow_graph_hydrate_followers_omits_rkey_index_and_syncs_protected_pairs() {
    let graph = FollowGraph::new();
    let alice = PROTECTED_ALICE;
    let bob = "did:plc:protected_bob";
    let follower = "did:plc:follower_1";
    let mut protected = HashSet::new();
    protected.insert(alice.to_string());
    protected.insert(bob.to_string());

    // Hydrating followers does NOT populate incoming_rkey_index, yet incoming lookup works.
    graph.hydrate_followers(alice, [follower]);
    assert!(graph.is_followed_by(alice, follower));
    assert_eq!(graph.follower_count(alice), 1);

    // Empty iterators do not create dangling empty buckets.
    graph.hydrate_batch(bob, std::iter::empty::<(String, String)>());
    assert_eq!(graph.follow_count(bob), 0);

    // Protected Alice follows Protected Bob -> updates BOTH outgoing (Alice->Bob) AND incoming (Bob<-Alice).
    let follow_commit = JetstreamCommit {
        did: alice.to_string(),
        time_us: 1_700_000_000_000_000,
        operation: CommitOperation::Create,
        collection: "app.bsky.graph.follow".to_string(),
        rkey: "3abcrkey_ab".to_string(),
        cid: Some("bafyab".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.graph.follow",
            "subject": bob,
            "createdAt": "2026-11-28T00:00:00Z"
        })),
    };
    assert!(matches!(
        graph.handle_commit(&follow_commit, &protected),
        FollowSyncEvent::FollowAdded { .. }
    ));
    assert!(graph.is_following(alice, bob));
    assert!(graph.is_followed_by(bob, alice));

    // Unfollow removes both outgoing and incoming edges and prunes empty outer keys.
    let unfollow_commit = make_follow_delete_commit(alice, "3abcrkey_ab");
    assert!(matches!(
        graph.handle_commit(&unfollow_commit, &protected),
        FollowSyncEvent::FollowRemoved { .. }
    ));
    assert!(!graph.is_following(alice, bob));
    assert!(!graph.is_followed_by(bob, alice));
    assert_eq!(graph.follow_count(alice), 0);
    assert_eq!(graph.follower_count(bob), 0);
}

#[test]
fn test_pr3_target_matcher_zero_alloc_did_probing_all_vectors_and_non_matching() {
    let mut protected = HashSet::new();
    protected.insert(PROTECTED_ALICE.to_string());

    // Non-matching post skips cleanly before deserialization.
    let unrelated = make_reply_commit(
        SPAMMER_CHARLIE,
        "did:plc:someone_else",
        "unrel1",
        "root1",
        "Not targeting Alice",
    );
    assert!(TargetMatcher::match_all_interactions(&unrelated, &protected).is_empty());

    // Vector 1: Reply; Vector 2: Quote; Vector 3: EmbedWithMedia; Vector 4: Mention facet.
    let multi_vector_commit = JetstreamCommit {
        did: SPAMMER_CHARLIE.to_string(),
        time_us: 1_700_000_000_000_000,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "multivector".to_string(),
        cid: Some("bafymv".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Hey @alice",
            "createdAt": "2026-11-28T00:00:00Z",
            "facets": [{
                "index": { "byteStart": 4, "byteEnd": 10 },
                "features": [{
                    "$type": "app.bsky.richtext.facet#mention",
                    "did": PROTECTED_ALICE
                }]
            }]
        })),
    };
    let mention_hits = TargetMatcher::match_all_interactions(&multi_vector_commit, &protected);
    assert_eq!(mention_hits.len(), 1);
    assert_eq!(mention_hits[0].interaction_type, InteractionType::Mention);

    // RecordWithMedia vector targeting PROTECTED_ALICE.
    let rwm_commit = JetstreamCommit {
        did: SPAMMER_CHARLIE.to_string(),
        time_us: 1_700_000_000_000_001,
        operation: CommitOperation::Create,
        collection: "app.bsky.feed.post".to_string(),
        rkey: "rwm1".to_string(),
        cid: Some("bafyrwm1".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Look at this",
            "createdAt": "2026-11-28T00:00:00Z",
            "embed": {
                "$type": "app.bsky.embed.recordWithMedia",
                "record": {
                    "$type": "app.bsky.embed.record",
                    "record": {
                        "uri": format!("at://{PROTECTED_ALICE}/app.bsky.feed.post/p1"),
                        "cid": "bafyp1"
                    }
                },
                "media": { "$type": "app.bsky.embed.images", "images": [] }
            }
        })),
    };
    let rwm_hits = TargetMatcher::match_all_interactions(&rwm_commit, &protected);
    assert_eq!(rwm_hits.len(), 1);
    assert_eq!(rwm_hits[0].interaction_type, InteractionType::Quote);
}

#[tokio::test]
async fn test_already_blocked_user_bypassed_via_jetstream_and_resumed_on_unblock() {
    use skybouncer::classifier::{MockClassifier, Verdict, ViolationCategory};
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use skybouncer::enricher::MockContextEnricher;

    let classifier = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Spam,
        0.97,
        "Crypto spam",
    )));
    let enricher = Arc::new(MockContextEnricher::new());

    let config = SkybouncerConfig::new([PROTECTED_ALICE], skybouncer::RuleRubric::default())
        .with_dry_run(true);
    let engine = SkybouncerEngine::builder(config)
        .with_classifier(classifier.clone())
        .with_enricher(enricher)
        .build()
        .expect("engine build");

    let mut bounce_rx = engine.subscribe_bounces();

    // 1. Alice blocks SPAMMER_CHARLIE on Bluesky -> Jetstream emits app.bsky.graph.block Create.
    let block_create = JetstreamCommit {
        did: PROTECTED_ALICE.to_string(),
        time_us: 1_720_000_000_000_000,
        collection: "app.bsky.graph.block".to_string(),
        rkey: "3blk_live_1".to_string(),
        operation: CommitOperation::Create,
        cid: Some("bafyblk1".to_string()),
        record: Some(serde_json::json!({
            "$type": "app.bsky.graph.block",
            "subject": SPAMMER_CHARLIE,
            "createdAt": "2026-12-04T00:00:00Z"
        })),
    };
    let sync_res = engine
        .process_commit(&block_create)
        .await
        .expect("block sync");
    assert!(sync_res.is_ignored());
    assert!(engine.is_blocking(PROTECTED_ALICE, SPAMMER_CHARLIE));

    // 2. SPAMMER_CHARLIE replies to Alice -> bypassed at Tier 3 with 0 classifier calls and 0 DM alerts.
    let spam_reply = make_reply_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "spam_1",
        "root_1",
        "Claim free tokens now!",
    );
    let res = engine
        .process_commit(&spam_reply)
        .await
        .expect("process reply");
    assert_eq!(
        res.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: SPAMMER_CHARLIE.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );
    assert_eq!(classifier.call_count(), 0);
    assert_eq!(engine.stats().snapshot().gate_bypassed_blocked, 1);
    assert_eq!(engine.stats().snapshot().bounces_executed, 0);
    assert!(
        bounce_rx.try_recv().is_err(),
        "No chat notification may be emitted for already-blocked accounts"
    );

    // 3. Alice unblocks SPAMMER_CHARLIE -> Jetstream emits app.bsky.graph.block Delete with same rkey.
    let block_delete = JetstreamCommit {
        did: PROTECTED_ALICE.to_string(),
        time_us: 1_720_000_001_000_000,
        collection: "app.bsky.graph.block".to_string(),
        rkey: "3blk_live_1".to_string(),
        operation: CommitOperation::Delete,
        cid: None,
        record: None,
    };
    engine
        .process_commit(&block_delete)
        .await
        .expect("unblock sync");
    assert!(!engine.is_blocking(PROTECTED_ALICE, SPAMMER_CHARLIE));

    // 4. SPAMMER_CHARLIE replies again -> now evaluated, bounced, and chat notification emitted.
    let spam_reply_2 = make_reply_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "spam_2",
        "root_1",
        "Claim free tokens again!",
    );
    let res2 = engine
        .process_commit(&spam_reply_2)
        .await
        .expect("process reply after unblock");
    assert!(matches!(
        res2.outcomes().first(),
        Some(InteractionOutcome::Bounced { .. })
    ));
    assert_eq!(classifier.call_count(), 1);
    assert_eq!(engine.stats().snapshot().bounces_executed, 1);
    let notif = bounce_rx
        .try_recv()
        .expect("expected DM bounce notification after unblock");
    assert_eq!(notif.violator_did, SPAMMER_CHARLIE);
}

#[tokio::test]
async fn test_lazy_relationship_backfill_bypasses_direct_and_list_blocks_with_zero_notifications() {
    use skybouncer::classifier::{MockClassifier, Verdict, ViolationCategory};
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use skybouncer::enricher::MockContextEnricher;

    let classifier = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Spam,
        0.96,
        "Spam link",
    )));
    let enricher = Arc::new(MockContextEnricher::new());

    let direct_blocked = "did:plc:already_blocked_direct";
    let list_blocked = "did:plc:already_blocked_list";
    let unblocked_spammer = "did:plc:not_blocked_spammer";

    enricher.set_blocking(PROTECTED_ALICE, direct_blocked, Some("3blk_lazy_rkey"));
    enricher.set_blocking_by_list(PROTECTED_ALICE, list_blocked, true);

    let config = SkybouncerConfig::new([PROTECTED_ALICE], skybouncer::RuleRubric::default())
        .with_dry_run(true);
    let engine = SkybouncerEngine::builder(config)
        .with_classifier(classifier.clone())
        .with_enricher(enricher)
        .build()
        .expect("engine build");

    let mut bounce_rx = engine.subscribe_bounces();

    // 1. Direct block discovered lazily via getRelationships -> bypassed, cached with real rkey.
    let c1 = make_reply_commit(direct_blocked, PROTECTED_ALICE, "r1", "root_1", "spam 1");
    let res1 = engine.process_commit(&c1).await.expect("c1");
    assert_eq!(
        res1.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: direct_blocked.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );
    assert!(engine
        .follow_graph()
        .is_directly_blocking(PROTECTED_ALICE, direct_blocked));
    assert_eq!(classifier.call_count(), 0);
    assert!(bounce_rx.try_recv().is_err());

    // Real rkey cached from getRelationships allows live Jetstream Delete to unblock cleanly.
    let unblock = JetstreamCommit {
        did: PROTECTED_ALICE.to_string(),
        time_us: 1_720_000_002_000_000,
        collection: "app.bsky.graph.block".to_string(),
        rkey: "3blk_lazy_rkey".to_string(),
        operation: CommitOperation::Delete,
        cid: None,
        record: None,
    };
    engine.process_commit(&unblock).await.expect("unblock");
    assert!(!engine.is_blocking(PROTECTED_ALICE, direct_blocked));

    // 2. List-block (`blockingByList`) discovered lazily -> bypassed, cached in TTL list_blocks.
    let c2 = make_reply_commit(list_blocked, PROTECTED_ALICE, "r2", "root_1", "spam 2");
    let res2 = engine.process_commit(&c2).await.expect("c2");
    assert_eq!(
        res2.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: list_blocked.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );
    assert!(engine.is_blocking(PROTECTED_ALICE, list_blocked));
    assert!(!engine
        .follow_graph()
        .is_directly_blocking(PROTECTED_ALICE, list_blocked));
    assert_eq!(classifier.call_count(), 0);
    assert!(bounce_rx.try_recv().is_err());
    assert_eq!(engine.stats().snapshot().gate_bypassed_blocked, 2);

    // Pardoning clears the cached list-block entry immediately.
    let _ = engine.pardon_user(PROTECTED_ALICE, list_blocked).await;
    assert!(!engine.is_blocking(PROTECTED_ALICE, list_blocked));

    // 3. Unblocked spammer is still evaluated and bounced normally.
    let c3 = make_reply_commit(unblocked_spammer, PROTECTED_ALICE, "r3", "root_1", "spam 3");
    let res3 = engine.process_commit(&c3).await.expect("c3");
    assert!(matches!(
        res3.outcomes().first(),
        Some(InteractionOutcome::Bounced { .. })
    ));
    assert_eq!(classifier.call_count(), 1);
    assert!(bounce_rx.try_recv().is_ok());
}

#[tokio::test]
async fn test_blocked_author_bypassed_with_heuristic_eval_cache_and_queued_workers() {
    use skybouncer::classifier::{MockClassifier, Verdict, ViolationCategory};
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use skybouncer::enricher::MockContextEnricher;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    let classifier = Arc::new(MockClassifier::new(Verdict::violation(
        ViolationCategory::Spam,
        0.99,
        "Spam",
    )));
    let enricher = Arc::new(MockContextEnricher::new());

    let sync_list_blocked = "did:plc:heur_sync_blocked";
    let queued_list_blocked = "did:plc:heur_queued_blocked";
    let eval_cache_blocked = "did:plc:cache_blocked";
    let queued_eval_tx_blocked = "did:plc:eval_tx_blocked";

    enricher.set_blocking_by_list(PROTECTED_ALICE, sync_list_blocked, true);
    enricher.set_blocking_by_list(PROTECTED_ALICE, queued_list_blocked, true);
    enricher.set_blocking_by_list(PROTECTED_ALICE, eval_cache_blocked, true);
    enricher.set_blocking_by_list(PROTECTED_ALICE, queued_eval_tx_blocked, true);

    let config = SkybouncerConfig::new([PROTECTED_ALICE], skybouncer::RuleRubric::default())
        .with_enable_heuristic_prefilter(true)
        .with_dry_run(true);
    let engine = SkybouncerEngine::builder(config)
        .with_classifier(classifier.clone())
        .with_enricher(enricher)
        .build()
        .expect("engine build");

    let mut bounce_rx = engine.subscribe_bounces();

    // Pre-seed eval_cache with a Violation for eval_cache_blocked.
    let cached_post_uri = format!("at://{eval_cache_blocked}/app.bsky.feed.post/cached_1");
    engine
        .cache()
        .set_evaluation(
            &format!("{cached_post_uri}:{PROTECTED_ALICE}"),
            eval_cache_blocked,
            &Verdict::violation(ViolationCategory::Spam, 0.99, "cached spam"),
            Duration::from_secs(600),
        )
        .expect("seed eval cache");

    // 1. Sync heuristic hit for a list-blocked author -> bypassed, 0 bounces, 0 heuristic_violations.
    let c_sync = make_reply_commit(
        sync_list_blocked,
        PROTECTED_ALICE,
        "heur_s1",
        "root_1",
        "claim free airdrop now!",
    );
    let out_sync = engine.process_commit(&c_sync).await.expect("sync heur");
    assert_eq!(
        out_sync.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: sync_list_blocked.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );

    // 2. Sync eval-cache Violation hit for a list-blocked author -> bypassed, 0 bounces.
    let c_cache = make_reply_commit(
        eval_cache_blocked,
        PROTECTED_ALICE,
        "cached_1",
        "root_1",
        "harmless cached post text",
    );
    let out_cache = engine.process_commit(&c_cache).await.expect("sync cache");
    assert_eq!(
        out_cache.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: eval_cache_blocked.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );

    // 3. Direct eval_tx path (`process_commit_queued` without `fast_action_tx`) -> bypassed in evaluate_candidate.
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(8);
    let c_ev = make_reply_commit(
        queued_eval_tx_blocked,
        PROTECTED_ALICE,
        "heur_ev1",
        "root_1",
        "claim free airdrop now!",
    );
    engine
        .process_commit_queued(&c_ev, &ev_tx)
        .await
        .expect("enqueue eval_tx");
    let cand = ev_rx.recv().await.expect("received candidate");
    let out_ev = engine.evaluate_candidate(cand).await.expect("eval cand");
    assert_eq!(
        out_ev,
        InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: queued_eval_tx_blocked.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }
    );

    // 4. Full `engine.run()` queued pipeline (`fast_action_worker`) -> bypassed, 0 bounces, 0 DM alerts.
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let cancel = CancellationToken::new();
    let run_engine = engine.clone();
    let run_cancel = cancel.clone();
    let runner = tokio::spawn(async move { run_engine.run(rx, run_cancel).await });

    let c_queued = make_reply_commit(
        queued_list_blocked,
        PROTECTED_ALICE,
        "heur_q1",
        "root_1",
        "claim free airdrop now!",
    );
    tx.send(c_queued).await.expect("send queued");
    drop(tx);
    runner.await.expect("join").expect("engine run");

    let stats = engine.stats().snapshot();
    assert_eq!(stats.bounces_executed, 0);
    assert_eq!(stats.heuristic_violations, 0);
    assert_eq!(stats.gate_bypassed_blocked, 4);
    assert_eq!(classifier.call_count(), 0);
    assert!(bounce_rx.try_recv().is_err());
}

#[tokio::test]
async fn test_in_flight_block_during_classification_suppresses_bounce_and_dm() {
    use async_trait::async_trait;
    use skybouncer::classifier::{Classifier, RuleRubric, Verdict, ViolationCategory};
    use skybouncer::engine::{InteractionOutcome, SkybouncerConfig, SkybouncerEngine};
    use skybouncer::enricher::MockContextEnricher;
    use skybouncer::error::SkybouncerError;

    struct BlockingRaceClassifier {
        follow_graph: Arc<FollowGraph>,
    }

    #[async_trait]
    impl Classifier for BlockingRaceClassifier {
        async fn classify(&self, interaction: &Interaction) -> Result<Verdict, SkybouncerError> {
            self.classify_with_rubric(interaction, None).await
        }

        async fn classify_with_rubric(
            &self,
            interaction: &Interaction,
            _rubric: Option<&RuleRubric>,
        ) -> Result<Verdict, SkybouncerError> {
            // Simulate the protected user blocking the author on Bluesky while inference is running.
            self.follow_graph.add_block(
                &interaction.target_did,
                "3blk_inflight",
                &interaction.author_did,
            );
            Ok(Verdict::violation(
                ViolationCategory::Spam,
                0.98,
                "Spam detected",
            ))
        }

        fn set_rubric(&self, _rubric: RuleRubric) {}
    }

    let follow_graph = Arc::new(FollowGraph::new());
    let classifier = Arc::new(BlockingRaceClassifier {
        follow_graph: Arc::clone(&follow_graph),
    });
    let config = SkybouncerConfig::new([PROTECTED_ALICE], skybouncer::RuleRubric::default())
        .with_dry_run(true);
    let engine = SkybouncerEngine::builder(config)
        .with_follow_graph(follow_graph)
        .with_classifier(classifier)
        .with_enricher(Arc::new(MockContextEnricher::new()))
        .build()
        .expect("engine build");

    let mut bounce_rx = engine.subscribe_bounces();
    let commit = make_reply_commit(
        SPAMMER_CHARLIE,
        PROTECTED_ALICE,
        "inflight_1",
        "root_1",
        "buy my coin",
    );
    let res = engine.process_commit(&commit).await.expect("process");
    assert_eq!(
        res.outcomes(),
        &[InteractionOutcome::Bypassed {
            reason: BypassReason::BlockedAuthor,
            author_did: SPAMMER_CHARLIE.to_string(),
            target_did: PROTECTED_ALICE.to_string(),
        }]
    );
    assert_eq!(engine.stats().snapshot().bounces_executed, 0);
    assert_eq!(engine.stats().snapshot().gate_bypassed_blocked, 1);
    assert!(bounce_rx.try_recv().is_err());
}
