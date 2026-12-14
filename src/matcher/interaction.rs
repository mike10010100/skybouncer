//! Interaction candidate models extracted from ATProto Jetstream firehose commits.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Type of interaction targeting a protected user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionType {
    /// Direct reply to a protected post (`record.reply.parent.uri`).
    DirectReply,
    /// Reply within a thread initiated by a protected user (`record.reply.root.uri`).
    ThreadReply,
    /// Explicit mention within post text facets (`app.bsky.richtext.facet#mention`).
    Mention,
    /// Quote post embedding a protected user's post (`app.bsky.embed.record`).
    Quote,
}

impl InteractionType {
    /// Returns the static string representation of this interaction type.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DirectReply => "direct_reply",
            Self::ThreadReply => "thread_reply",
            Self::Mention => "mention",
            Self::Quote => "quote",
        }
    }
}

impl fmt::Display for InteractionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Normalized candidate interaction targeting a protected user, extracted from Jetstream.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Interaction {
    /// Canonical AT-URI of the candidate post (`at://{author_did}/app.bsky.feed.post/{rkey}`).
    pub post_uri: String,
    /// CID of the post, if available.
    pub post_cid: Option<String>,
    /// Decentralized identifier (DID) of the post author.
    pub author_did: String,
    /// Protected user DID targeted by this interaction.
    pub target_did: String,
    /// Plaintext content of the post.
    pub text: String,
    /// Classification of the interaction vector (reply, mention, quote).
    pub interaction_type: InteractionType,
    /// Parent post AT-URI, if this interaction is a direct reply.
    pub parent_uri: Option<String>,
    /// Root post AT-URI, if this interaction is a thread reply.
    pub root_uri: Option<String>,
    /// Quoted post AT-URI, if this interaction embeds a quoted post (`app.bsky.embed.record`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote_uri: Option<String>,
    /// Event timestamp in monotonic microseconds since Unix epoch.
    pub created_at_us: u64,
    /// CIDs of attached images (e.g. in `app.bsky.embed.images`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_cids: Vec<String>,
    /// Alt text descriptions of attached images.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_alts: Vec<String>,
    /// Optional enriched author profile and parent post context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enriched_context: Option<crate::enricher::EnrichedContext>,
    /// Optional tenant-specific moderation rubric governing this interaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rubric: Option<crate::classifier::RuleRubric>,
}

impl Interaction {
    /// Creates a new candidate [`Interaction`].
    #[must_use]
    pub fn new(
        author_did: impl Into<String>,
        target_did: impl Into<String>,
        interaction_type: InteractionType,
        post_uri: impl Into<String>,
        post_cid: impl Into<String>,
        text: impl Into<String>,
    ) -> Self {
        Self {
            post_uri: post_uri.into(),
            post_cid: Some(post_cid.into()),
            author_did: author_did.into(),
            target_did: target_did.into(),
            text: text.into(),
            interaction_type,
            parent_uri: None,
            root_uri: None,
            quote_uri: None,
            created_at_us: 1_700_000_000_000_000,
            image_cids: Vec::new(),
            image_alts: Vec::new(),
            enriched_context: None,
            rubric: None,
        }
    }

    /// Sets the parent post AT-URI.
    #[must_use]
    pub fn with_parent_uri(mut self, uri: impl Into<String>) -> Self {
        self.parent_uri = Some(uri.into());
        self
    }

    /// Overrides the candidate post AT-URI.
    #[must_use]
    pub fn with_post_uri(mut self, uri: impl Into<String>) -> Self {
        self.post_uri = uri.into();
        self
    }

    /// Overrides the candidate post CID.
    #[must_use]
    pub fn with_post_cid(mut self, cid: impl Into<String>) -> Self {
        self.post_cid = Some(cid.into());
        self
    }

    /// Creates a synthetic, zero-timestamp interaction for dry-run simulation and
    /// command previews (CLI, bot `test` command, and web simulate endpoint).
    ///
    /// The post URI/CID are seeded with placeholder values derived from `author_did`;
    /// call [`Self::with_post_uri`] / [`Self::with_post_cid`] to override them.
    #[must_use]
    pub fn synthetic(
        author_did: &str,
        target_did: &str,
        text: &str,
        interaction_type: InteractionType,
    ) -> Self {
        Self {
            post_uri: format!("at://{author_did}/app.bsky.feed.post/synthetic"),
            post_cid: Some("bafysynthetic".to_string()),
            author_did: author_did.to_string(),
            target_did: target_did.to_string(),
            text: text.to_string(),
            interaction_type,
            parent_uri: None,
            root_uri: None,
            quote_uri: None,
            created_at_us: 0,
            image_cids: Vec::new(),
            image_alts: Vec::new(),
            enriched_context: None,
            rubric: None,
        }
    }

    /// Sets the root post AT-URI.
    #[must_use]
    pub fn with_root_uri(mut self, uri: impl Into<String>) -> Self {
        self.root_uri = Some(uri.into());
        self
    }

    /// Sets the quoted post AT-URI when the candidate embeds a quote (`app.bsky.embed.record`).
    #[must_use]
    pub fn with_quote_uri(mut self, uri: impl Into<String>) -> Self {
        self.quote_uri = Some(uri.into());
        self
    }

    /// Returns `true` if the candidate post contains attached images.
    #[must_use]
    pub fn has_images(&self) -> bool {
        !self.image_cids.is_empty()
    }

    /// Sets the attached image CIDs and alt texts.
    #[must_use]
    pub fn with_images(mut self, cids: Vec<String>, alts: Vec<String>) -> Self {
        self.image_cids = cids;
        self.image_alts = alts;
        self
    }

    /// Returns `true` if the interaction is an author interacting with themselves.
    #[must_use]
    pub fn is_self_interaction(&self) -> bool {
        self.author_did == self.target_did
    }

    /// Returns `true` if this post's reply reference (`parent_uri` or `root_uri`) points back
    /// to the post's own AT-URI (`post_uri`).
    ///
    /// In ATProto, a post's CID is computed over its record body including `reply.{parent,root}`,
    /// so a legitimately constructed post cannot reference itself with a valid CID. Automated
    /// mention-spam bots exploit missing PDS self-reference checks to file mass-mention posts
    /// under Replies (keeping their profile's main Posts tab clean) while bypassing target
    /// threadgates and triggering parent-chain cycles in thread views.
    #[must_use]
    pub fn is_self_referencing_reply(&self) -> bool {
        let own = self.post_uri.trim();
        if own.is_empty() {
            return false;
        }
        self.parent_uri.as_deref().map(str::trim) == Some(own)
            || self.root_uri.as_deref().map(str::trim) == Some(own)
    }

    /// Attaches enriched context to this interaction.
    #[must_use]
    pub fn with_enriched_context(mut self, ctx: crate::enricher::EnrichedContext) -> Self {
        self.enriched_context = Some(ctx);
        self
    }

    /// Attaches optional enriched context to this interaction.
    #[must_use]
    pub fn with_enriched_context_opt(
        mut self,
        ctx: Option<crate::enricher::EnrichedContext>,
    ) -> Self {
        self.enriched_context = ctx;
        self
    }

    /// Attaches an optional tenant-specific rule rubric.
    #[must_use]
    pub fn with_rubric(mut self, rubric: crate::classifier::RuleRubric) -> Self {
        self.rubric = Some(rubric);
        self
    }

    /// Helper for creating synthetic interactions in tests.
    #[must_use]
    pub fn mock_test_candidate(author_did: &str, target_did: &str, text: &str) -> Self {
        Self {
            post_uri: format!("at://{author_did}/app.bsky.feed.post/3mockrkey123"),
            post_cid: Some("bafyreitestmockcid123".to_string()),
            author_did: author_did.to_string(),
            target_did: target_did.to_string(),
            text: text.to_string(),
            interaction_type: InteractionType::DirectReply,
            parent_uri: Some(format!(
                "at://{target_did}/app.bsky.feed.post/3parentrkey123"
            )),
            root_uri: Some(format!("at://{target_did}/app.bsky.feed.post/3rootrkey123")),
            quote_uri: None,
            created_at_us: 1_700_000_000_000_000,
            image_cids: Vec::new(),
            image_alts: Vec::new(),
            enriched_context: None,
            rubric: None,
        }
    }
}

pub use skybase::repo::{extract_did_for_collection, extract_did_from_at_uri};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_did_from_at_uri_valid() {
        assert_eq!(
            extract_did_from_at_uri("at://did:plc:abc123def456/app.bsky.feed.post/3la7xyz"),
            Some("did:plc:abc123def456")
        );
        assert_eq!(
            extract_did_from_at_uri("at://did:web:example.com/app.bsky.feed.post/123"),
            Some("did:web:example.com")
        );
    }

    #[test]
    fn test_extract_did_from_at_uri_invalid() {
        assert_eq!(
            extract_did_from_at_uri("https://bsky.app/profile/alice"),
            None
        );
        assert_eq!(
            extract_did_from_at_uri("at://alice.bsky.social/app.bsky.feed.post/1"),
            None
        );
        assert_eq!(extract_did_from_at_uri("at://"), None);
    }

    #[test]
    fn test_extract_did_for_collection_matching() {
        assert_eq!(
            extract_did_for_collection(
                "at://did:plc:alice123/app.bsky.feed.post/post456",
                "app.bsky.feed.post"
            ),
            Some("did:plc:alice123")
        );
    }

    #[test]
    fn test_extract_did_for_collection_mismatch_or_malformed() {
        // Mismatched collection
        assert_eq!(
            extract_did_for_collection(
                "at://did:plc:alice123/app.bsky.graph.list/list456",
                "app.bsky.feed.post"
            ),
            None
        );
        // Missing rkey
        assert_eq!(
            extract_did_for_collection(
                "at://did:plc:alice123/app.bsky.feed.post/",
                "app.bsky.feed.post"
            ),
            None
        );
        // Non-did authority
        assert_eq!(
            extract_did_for_collection(
                "at://alice.bsky.social/app.bsky.feed.post/123",
                "app.bsky.feed.post"
            ),
            None
        );
        // Non-at URI
        assert_eq!(
            extract_did_for_collection(
                "https://bsky.app/profile/did:plc:alice123/post/456",
                "app.bsky.feed.post"
            ),
            None
        );
    }

    #[test]
    fn test_is_self_referencing_reply_detection() {
        let own = "at://did:plc:bot123/app.bsky.feed.post/3n4lajvzgpk6j";
        let other_own = "at://did:plc:bot123/app.bsky.feed.post/3n4lajvzgpk6k";

        // Both parent and root point to own URI (actual Wave #47 botnet pattern)
        let both = Interaction::new(
            "did:plc:bot123",
            "did:plc:victim456",
            InteractionType::Mention,
            own,
            "bafyreitest",
            "Hi victim @victim.bsky.social",
        )
        .with_parent_uri(own)
        .with_root_uri(own);
        assert!(both.is_self_referencing_reply());

        // Only parent points to own URI
        let parent_only = Interaction::new(
            "did:plc:bot123",
            "did:plc:victim456",
            InteractionType::Mention,
            own,
            "bafyreitest",
            "Hi victim",
        )
        .with_parent_uri(own)
        .with_root_uri(other_own);
        assert!(parent_only.is_self_referencing_reply());

        // Only root points to own URI
        let root_only = Interaction::new(
            "did:plc:bot123",
            "did:plc:victim456",
            InteractionType::Quote,
            own,
            "bafyreitest",
            "Hi victim",
        )
        .with_parent_uri(other_own)
        .with_root_uri(own);
        assert!(root_only.is_self_referencing_reply());

        // Normal self-thread reply (same author DID, DIFFERENT rkey) MUST NOT trigger
        let self_thread = Interaction::new(
            "did:plc:bot123",
            "did:plc:victim456",
            InteractionType::Mention,
            own,
            "bafyreitest",
            "Continuing my own thread @victim.bsky.social",
        )
        .with_parent_uri(other_own)
        .with_root_uri(other_own);
        assert!(!self_thread.is_self_referencing_reply());

        // Normal standalone mention (no reply refs) and empty post_uri MUST NOT trigger
        let standalone = Interaction::synthetic(
            "did:plc:bot123",
            "did:plc:victim456",
            "Hello @victim",
            InteractionType::Mention,
        );
        assert!(!standalone.is_self_referencing_reply());

        let empty_uri = Interaction::new(
            "did:plc:bot123",
            "did:plc:victim456",
            InteractionType::Mention,
            "",
            "bafyreitest",
            "Hello",
        )
        .with_parent_uri("")
        .with_root_uri("");
        assert!(!empty_uri.is_self_referencing_reply());
    }
}
