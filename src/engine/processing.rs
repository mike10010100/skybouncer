use super::*;

impl SkybouncerEngine {
    /// Creates a builder to configure and instantiate a [`SkybouncerEngine`].
    #[must_use]
    pub fn builder(config: SkybouncerConfig) -> SkybouncerEngineBuilder {
        SkybouncerEngineBuilder::new(config)
    }

    /// Creates a new [`SkybouncerEngine`] with direct component references.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if [`TenantRegistry`] initialization or secret migration fails.
    pub fn new(
        config: SkybouncerConfig,
        follow_graph: Arc<FollowGraph>,
        gate: Arc<NonFollowedGate>,
        classifier: Arc<dyn Classifier>,
        modlist_manager: Arc<ModListManager>,
        pds_client: Arc<PdsRepoClient>,
    ) -> Result<Self, SkybouncerError> {
        let cache = Arc::clone(modlist_manager.cache());
        let tenant_registry = Arc::new(TenantRegistry::from_connection(cache.connection())?);
        let heuristic_classifier = if config.enable_heuristic_prefilter {
            HeuristicClassifier::default()
        } else {
            HeuristicClassifier::empty()
        };
        let modlist_manager = if config.dry_run && !modlist_manager.is_dry_run() {
            Arc::new((*modlist_manager).clone().with_dry_run(true))
        } else {
            modlist_manager
        };
        let mut protected = config.protected_dids.clone();
        if let Some(ref admin) = config.admin_did {
            let clean = admin.trim();
            if !clean.is_empty() {
                protected.insert(clean.to_string());
                gate.set_bypass_incoming_followers(clean, config.rubric.bypass_incoming_followers);
            }
        }
        for did in &config.protected_dids {
            gate.set_bypass_incoming_followers(did, config.rubric.bypass_incoming_followers);
        }
        if let Ok(summaries) = tenant_registry.list_summaries() {
            for t in summaries {
                if t.is_active {
                    protected.insert(t.did.clone());
                    if let Some(ref r) = t.rubric {
                        gate.set_bypass_incoming_followers(&t.did, r.bypass_incoming_followers);
                    }
                }
            }
        }
        let protected_dids = Arc::new(RwLock::new(protected));
        let rubric = Arc::new(RwLock::new(config.rubric.clone()));
        let rate_limiter = Arc::new(EvaluationRateLimiter::new(
            config.rate_limiter_config.clone(),
        ));
        let enricher: Arc<dyn ContextEnricher> = Arc::new(NoopContextEnricher);
        let stats = Arc::new(load_persisted_stats(&cache));
        let paused = Arc::new(AtomicBool::new(false));
        let (bounce_notifier, _) = broadcast::channel(256);
        let (reauth_notifier, _) = broadcast::channel(256);
        let (storm_notifier, _) = broadcast::channel(128);
        let (storm_digest_notifier, _) = broadcast::channel(128);
        let oauth_client = Arc::new(RwLock::new(None));
        let handle_cache = Arc::new(RwLock::new(HashMap::new()));
        let dogpile_tracker = Arc::new(DogpileTracker::new(config.dogpile_config.clone()));
        let storm_stance_classifier: Arc<dyn StormStanceClassifier> =
            if config.dogpile_config.enable_llm_stance {
                if let Some(ref fb_cfg) = config.fallback_jev_config {
                    Arc::new(LlmStormStanceClassifier::new(fb_cfg.clone())?)
                } else if let Some(ref jev_cfg) = config.jev_config {
                    Arc::new(LlmStormStanceClassifier::new(jev_cfg.clone())?)
                } else {
                    Arc::new(NoopStormStanceClassifier)
                }
            } else {
                Arc::new(NoopStormStanceClassifier)
            };

        if let Ok(loaded_allowlists) = cache.load_all_allowlists() {
            let mut guard = gate.allowlist().write();
            for (prot, authors) in loaded_allowlists {
                guard.entry(prot).or_default().extend(authors);
            }
        }

        let engine = Self {
            config,
            protected_dids,
            rubric,
            follow_graph,
            gate,
            heuristic_classifier,
            classifier,
            modlist_manager,
            cache,
            tenant_registry,
            pds_client,
            rate_limiter,
            enricher,
            stats,
            paused,
            bounce_notifier,
            reauth_notifier,
            storm_notifier,
            storm_digest_notifier,
            oauth_client,
            handle_cache,
            dogpile_tracker,
            storm_stance_classifier,
            sovereign_publish_locks: Arc::new(crate::modlist::manager::StripedAsyncLocks::new()),
            classifier_circuit_breaker: Arc::new(parking_lot::Mutex::new(
                ClassifierCircuitBreaker::default(),
            )),
            in_flight_storm_evals: Arc::new(parking_lot::Mutex::new(HashSet::new())),
        };
        engine.reconcile_storms_on_startup();
        Ok(engine)
    }

    /// Configures the active [`AtprotoOAuthClient`] for automatic background session refreshes.
    pub fn set_oauth_client(&self, client: Arc<AtprotoOAuthClient>) {
        *self.oauth_client.write() = Some(Arc::clone(&client));
        self.tenant_registry.set_oauth_client(client);
    }

    /// Returns a reference to the active [`AtprotoOAuthClient`], if configured.
    #[must_use]
    pub fn oauth_client(&self) -> Option<Arc<AtprotoOAuthClient>> {
        self.oauth_client.read().clone()
    }

    /// Evaluates a single Jetstream commit through the full moderation pipeline.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if classifier evaluation, cache query, or PDS mutation fails.
    #[instrument(skip(self, commit), fields(collection = %commit.collection, did = %commit.did, rkey = %commit.rkey))]
    pub async fn process_commit(
        &self,
        commit: &JetstreamCommit,
    ) -> Result<ProcessCommitResult, SkybouncerError> {
        match self.dispatch_commit(commit) {
            CommitDispatch::Resolved(result) => Ok(result),
            CommitDispatch::Interactions(interactions) => {
                let mut outcomes = Vec::with_capacity(interactions.len());
                for interaction in interactions {
                    match self.process_interaction(interaction).await {
                        Ok(outcome) => outcomes.push(outcome),
                        Err(e) => {
                            warn!(
                                error = %e,
                                "Per-target interaction evaluation failed; continuing remaining targets"
                            );
                            self.stats
                                .errors_encountered
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(ProcessCommitResult::InteractionsProcessed(outcomes))
            }
        }
    }

    /// Evaluates a single Jetstream commit, dispatching candidate interactions to a decoupled evaluation queue.
    ///
    /// Fast-path operations (follow graph sync, non-post filtering, self/followed gate checks,
    /// dedup cache hits, and evaluation cache hits) are completed immediately (<1µs to <50µs).
    /// Candidates requiring model evaluation or remote PDS side effects are enqueued without blocking the caller.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if cache query fails.
    #[instrument(skip(self, commit, eval_tx), fields(collection = %commit.collection, did = %commit.did, rkey = %commit.rkey))]
    pub async fn process_commit_queued(
        &self,
        commit: &JetstreamCommit,
        eval_tx: &mpsc::Sender<Interaction>,
    ) -> Result<ProcessCommitResult, SkybouncerError> {
        self.process_commit_queued_with_storms(commit, eval_tx, None, None)
            .await
    }

    /// Evaluates a single Jetstream commit with decoupled evaluation, deferred fast-action, and storm-surge queues.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if cache query fails.
    pub(super) async fn process_commit_queued_with_storms(
        &self,
        commit: &JetstreamCommit,
        eval_tx: &mpsc::Sender<Interaction>,
        storm_tx: Option<&mpsc::Sender<crate::dogpile::SurgeCandidate>>,
        fast_action_tx: Option<&mpsc::Sender<(Interaction, Verdict, bool)>>,
    ) -> Result<ProcessCommitResult, SkybouncerError> {
        match self.dispatch_commit(commit) {
            CommitDispatch::Resolved(result) => Ok(result),
            CommitDispatch::Interactions(interactions) => {
                let mut outcomes = Vec::with_capacity(interactions.len());
                for interaction in interactions {
                    match self
                        .process_interaction_queued_inner(
                            interaction,
                            eval_tx,
                            storm_tx,
                            fast_action_tx,
                        )
                        .await
                    {
                        Ok(outcome) => outcomes.push(outcome),
                        Err(e) => {
                            warn!(
                                error = %e,
                                "Per-target queued interaction failed; continuing remaining targets"
                            );
                            self.stats
                                .errors_encountered
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Ok(ProcessCommitResult::InteractionsProcessed(outcomes))
            }
        }
    }

    /// Runs the commit-level tiers shared by [`Self::process_commit`] and
    /// [`Self::process_commit_queued`]: follow/config/list intercepts, post filtering,
    /// and target matching.
    ///
    /// Returns either a fully resolved [`ProcessCommitResult`] or the extracted
    /// candidate interactions awaiting per-interaction evaluation.
    pub(super) fn dispatch_commit(&self, commit: &JetstreamCommit) -> CommitDispatch {
        self.stats.commits_received.fetch_add(1, Ordering::Relaxed);
        if commit.time_us > 0 {
            self.stats
                .last_cursor_us
                .fetch_max(commit.time_us, Ordering::Relaxed);
        }

        // Tier 0: Follow Collection Intercept
        if commit.collection.as_str() == "app.bsky.graph.follow" {
            let sync_event = {
                let guard = self.protected_dids.read();
                self.follow_graph.handle_commit(commit, &guard)
            };
            if sync_event != FollowSyncEvent::Ignored {
                self.stats
                    .follow_sync_events
                    .fetch_add(1, Ordering::Relaxed);
                self.stats.follows_synced.fetch_add(1, Ordering::Relaxed);
                debug!(event = ?sync_event, "Synchronized follow graph from firehose commit");
            }
            return CommitDispatch::Resolved(ProcessCommitResult::FollowSynced(sync_event));
        }

        // Tier 0.5: Sovereign Config Collection Intercept (PRD §2.2)
        if commit.collection.as_str() == crate::modlist::SOVEREIGN_CONFIG_COLLECTION {
            if self.is_protected(&commit.did) {
                return CommitDispatch::Resolved(self.handle_sovereign_config_commit(commit));
            }
            return CommitDispatch::Resolved(ProcessCommitResult::Ignored);
        }

        // Tier 0.6: List Metadata Intercept (PRD §2.2)
        if commit.collection.as_str() == "app.bsky.graph.list" {
            if self.is_protected(&commit.did) {
                return CommitDispatch::Resolved(self.handle_list_commit(commit));
            }
            return CommitDispatch::Resolved(ProcessCommitResult::Ignored);
        }

        // Tier 0.7: Block Graph Sync & Defensive Distress Signal Intercepts (blocks & postgate detaches/disables)
        if commit.collection.as_str() == "app.bsky.graph.block" {
            let block_event = {
                let guard = self.protected_dids.read();
                self.follow_graph.handle_block_commit(commit, &guard)
            };
            if block_event != BlockSyncEvent::Ignored {
                debug!(event = ?block_event, "Synchronized block graph from firehose commit");
            }
            if commit.operation == CommitOperation::Create
                && self.is_protected(&commit.did)
                && self.config.dogpile_config.enabled
            {
                let ts = monotonic_time_us();
                self.dogpile_tracker.record_defensive_block(&commit.did, ts);
                self.stats
                    .defensive_signals_observed
                    .fetch_add(1, Ordering::Relaxed);
            }
            return CommitDispatch::Resolved(ProcessCommitResult::Ignored);
        }

        if commit.collection.as_str() == "app.bsky.feed.postgate"
            && matches!(
                commit.operation,
                CommitOperation::Create | CommitOperation::Update
            )
        {
            if self.is_protected(&commit.did) && self.config.dogpile_config.enabled {
                if let Some(ref rec) = commit.record {
                    let post_uri = rec
                        .get("post")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| {
                            format!("at://{}/app.bsky.feed.post/{}", commit.did, commit.rkey)
                        });
                    let detached_count = rec
                        .get("detachedEmbeddingUris")
                        .and_then(|v| v.as_array())
                        .map_or(0, Vec::len);
                    let disabled_quotes = rec
                        .get("embeddingRules")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|r| {
                                r.get("$type").and_then(|t| t.as_str())
                                    == Some("app.bsky.feed.postgate#disableRule")
                            })
                        });
                    let ts = monotonic_time_us();
                    self.dogpile_tracker.record_defensive_postgate(
                        &commit.did,
                        &post_uri,
                        detached_count,
                        disabled_quotes,
                        ts,
                    );
                    self.stats
                        .defensive_signals_observed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            return CommitDispatch::Resolved(ProcessCommitResult::Ignored);
        }

        // Tier 1: Post Collection & Operation Filter
        if commit.collection.as_str() != "app.bsky.feed.post"
            || commit.operation != CommitOperation::Create
        {
            return CommitDispatch::Resolved(ProcessCommitResult::Ignored);
        }

        // Tier 2: Target Matcher Extraction
        let interactions = {
            let guard = self.protected_dids.read();
            TargetMatcher::match_all_interactions(commit, &guard)
        };
        if interactions.is_empty() {
            return CommitDispatch::Resolved(ProcessCommitResult::NoMatch);
        }

        let count = u64::try_from(interactions.len()).unwrap_or(0);
        self.stats
            .interactions_matched
            .fetch_add(count, Ordering::Relaxed);

        CommitDispatch::Interactions(interactions)
    }

    /// Evaluates an extracted interaction through the fast-path gates and caches,
    /// enqueueing surviving candidates to the decoupled background evaluation queue.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if cache query or PDS mutation fails.
    #[instrument(skip(self, interaction, eval_tx), fields(author = %interaction.author_did, target = %interaction.target_did, post_uri = %interaction.post_uri))]
    pub async fn process_interaction_queued(
        &self,
        interaction: Interaction,
        eval_tx: &mpsc::Sender<Interaction>,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        self.process_interaction_queued_inner(interaction, eval_tx, None, None)
            .await
    }

    fn record_heuristic_log(
        &self,
        interaction: &Interaction,
        outcome: &Result<InteractionOutcome, SkybouncerError>,
        verdict: &Verdict,
    ) {
        let outcome_str = match outcome {
            Ok(InteractionOutcome::Bounced { .. }) => "Bounced (Heuristic Pre-filter)",
            Ok(InteractionOutcome::BelowThreshold { .. }) => {
                "Below Threshold (Heuristic Pre-filter)"
            }
            Ok(other) => other.label(),
            Err(_) => "Error (Heuristic Pre-filter)",
        };
        let target_handle = self.target_handle(&interaction.target_did);
        let log_entry = crate::modlist::cache::NewEvaluationLog::heuristic(
            interaction,
            &interaction.post_uri,
            verdict,
            crate::modlist::EvaluationLogContext {
                source: "live",
                outcome: outcome_str,
            },
            String::new(),
            target_handle,
        );
        if let Err(e) = self.cache.record_evaluation_log(&log_entry) {
            tracing::warn!(error = %e, "Failed to record evaluation log in cache");
            self.stats
                .errors_encountered
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn cache_discovered_block(
        &self,
        target_did: &str,
        author_did: &str,
        block_rkey: Option<String>,
    ) {
        if let Some(rkey) = block_rkey {
            self.follow_graph.add_block(target_did, rkey, author_did);
        } else {
            self.follow_graph.cache_list_block(target_did, author_did);
        }
    }

    async fn is_author_blocked_live(&self, target_did: &str, author_did: &str) -> bool {
        if self.follow_graph.is_blocking(target_did, author_did) {
            return true;
        }
        let pds_provider = self.pds_provider();
        let rel = self
            .enricher
            .check_actor_relationship_with_pds(target_did, author_did, &pds_provider)
            .await;
        if rel.is_blocked_by_target() {
            self.cache_discovered_block(target_did, author_did, rel.block_rkey);
            return true;
        }
        false
    }

    fn record_heuristic_violation(&self, interaction: &Interaction, verdict: &Verdict) {
        self.stats
            .heuristic_violations
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .violations_detected
            .fetch_add(1, Ordering::Relaxed);
        debug!("Heuristic pre-filter detected violation at zero cost");

        if self.config.dogpile_config.enabled {
            self.dogpile_tracker.record_evaluation_outcome(
                &interaction.target_did,
                &crate::dogpile::canonical_focal_post_uri(interaction),
                true,
                monotonic_time_us(),
            );
        }

        let eval_cache_key = format!("{}:{}", interaction.post_uri, interaction.target_did);
        let _ = self.cache.set_evaluation(
            &eval_cache_key,
            &interaction.author_did,
            verdict,
            self.config.evaluation_ttl,
        );
    }

    /// Executes a deferred fast-path verdict (`eval_cache` hit or heuristic violation) on a background worker.
    pub(super) async fn execute_deferred_action(
        &self,
        interaction: Interaction,
        verdict: Verdict,
        is_heuristic: bool,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        let author_did = interaction.author_did.clone();
        let target_did = interaction.target_did.clone();

        if self.follow_graph.is_blocking(&target_did, &author_did)
            || (verdict.is_violation()
                && self.is_author_blocked_live(&target_did, &author_did).await)
        {
            self.stats
                .gate_bypassed_blocked
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                author = %author_did,
                target = %target_did,
                "Author is already blocked by protected user; skipping deferred action"
            );
            return Ok(InteractionOutcome::Bypassed {
                reason: BypassReason::BlockedAuthor,
                author_did,
                target_did,
            });
        }

        if is_heuristic {
            self.record_heuristic_violation(&interaction, &verdict);
        } else {
            self.stats.eval_cache_hits.fetch_add(1, Ordering::Relaxed);
        }
        let outcome = self.act_on_verdict(&interaction, verdict.clone()).await;
        if is_heuristic {
            self.record_heuristic_log(&interaction, &outcome, &verdict);
        }
        outcome
    }

    async fn process_interaction_queued_inner(
        &self,
        interaction: Interaction,
        eval_tx: &mpsc::Sender<Interaction>,
        storm_tx: Option<&mpsc::Sender<crate::dogpile::SurgeCandidate>>,
        fast_action_tx: Option<&mpsc::Sender<(Interaction, Verdict, bool)>>,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        let author_did = interaction.author_did.clone();
        let target_did = interaction.target_did.clone();
        let post_uri = interaction.post_uri.clone();

        if let Some(candidate) = self.observe_interaction_for_dogpile(&interaction) {
            if let Some(tx) = storm_tx {
                let target = candidate.target_did.clone();
                let focal = candidate.focal_post_uri.clone();
                let observed_ts = candidate.observed_at_us;
                if tx.try_send(candidate).is_err() {
                    self.dogpile_tracker
                        .rollback_eval_recheck(&target, &focal, observed_ts);
                }
            }
        }

        match self.fast_path(&interaction, true).await? {
            FastPath::Resolved(outcome) => return Ok(outcome),
            FastPath::Heuristic(outcome, verdict) => {
                self.record_heuristic_log(&interaction, &outcome, &verdict);
                return outcome;
            }
            FastPath::DeferredAction {
                verdict,
                is_heuristic,
            } => {
                if let Some(action_tx) = fast_action_tx {
                    self.stats.eval_queue_depth.fetch_add(1, Ordering::AcqRel);
                    match action_tx.try_send((interaction, verdict, is_heuristic)) {
                        Ok(()) => {
                            self.stats
                                .eval_queue_enqueued
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(InteractionOutcome::QueuedForEvaluation {
                                author_did,
                                target_did,
                                post_uri,
                            });
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            self.stats.decrement_eval_queue_depth();
                            self.stats
                                .eval_queue_overflows
                                .fetch_add(1, Ordering::Relaxed);
                            warn!(
                                author = %author_did,
                                target = %target_did,
                                "Fast-action queue saturated; shedding load to preserve Jetstream throughput"
                            );
                            return Ok(InteractionOutcome::QueueOverflow {
                                author_did,
                                target_did,
                                post_uri,
                            });
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.stats.decrement_eval_queue_depth();
                            return Err(SkybouncerError::Ingestion(
                                "Fast-action queue channel closed".to_string(),
                            ));
                        }
                    }
                }
            }
            FastPath::Continue => {}
        }

        // Enqueue candidate for background evaluation
        self.stats.eval_queue_depth.fetch_add(1, Ordering::AcqRel);
        match eval_tx.try_send(interaction) {
            Ok(()) => {
                self.stats
                    .eval_queue_enqueued
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    author = %author_did,
                    target = %target_did,
                    "Candidate enqueued for background evaluation"
                );
                Ok(InteractionOutcome::QueuedForEvaluation {
                    author_did,
                    target_did,
                    post_uri,
                })
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.decrement_eval_queue_depth();
                self.stats
                    .eval_queue_overflows
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    author = %author_did,
                    target = %target_did,
                    "Evaluation queue saturated; shedding load to preserve Jetstream subscriber throughput"
                );
                Ok(InteractionOutcome::QueueOverflow {
                    author_did,
                    target_did,
                    post_uri,
                })
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.stats.decrement_eval_queue_depth();
                warn!("Evaluation queue channel closed");
                Err(SkybouncerError::Ingestion(
                    "Evaluation queue channel closed".to_string(),
                ))
            }
        }
    }

    /// Evaluates an extracted interaction through the non-followed gate, caches, classifiers, and modlist mutator synchronously.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if classifier evaluation, cache query, or PDS mutation fails.
    #[instrument(skip(self, interaction), fields(author = %interaction.author_did, target = %interaction.target_did, post_uri = %interaction.post_uri))]
    pub async fn process_interaction(
        &self,
        interaction: Interaction,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        let target_did = interaction.target_did.clone();

        if let Some(candidate) = self.observe_interaction_for_dogpile(&interaction) {
            if let Err(e) = self.evaluate_storm_candidate(candidate).await {
                tracing::warn!(error = %e, target = %target_did, "Inline storm candidate evaluation failed");
            }
        }

        match self.fast_path(&interaction, false).await? {
            FastPath::Resolved(outcome) => return Ok(outcome),
            FastPath::Heuristic(outcome, verdict) => {
                self.record_heuristic_log(&interaction, &outcome, &verdict);
                return outcome;
            }
            FastPath::DeferredAction {
                verdict,
                is_heuristic,
            } => {
                return self
                    .execute_deferred_action(interaction, verdict, is_heuristic)
                    .await;
            }
            FastPath::Continue => {}
        }

        self.evaluate_candidate(interaction).await
    }

    fn observe_interaction_for_dogpile(
        &self,
        interaction: &Interaction,
    ) -> Option<crate::dogpile::SurgeCandidate> {
        if !self.config.dogpile_config.enabled
            || interaction.is_self_interaction()
            || self
                .follow_graph
                .is_blocking(&interaction.target_did, &interaction.author_did)
        {
            return None;
        }
        let is_in_network = self
            .follow_graph
            .is_following(&interaction.target_did, &interaction.author_did)
            || self
                .follow_graph
                .is_followed_by(&interaction.target_did, &interaction.author_did);
        let ts = monotonic_time_us();
        self.dogpile_tracker
            .record_interaction(interaction, !is_in_network, ts)
    }

    /// Runs the per-interaction fast-path tiers shared by the sync and queued processors:
    /// the cost-control gate (Tier 3), pause check (Tier 3.5), dedup cache (Tier 4),
    /// evaluation TTL cache (Tier 5), and regex heuristic pre-filter (Tier 6).
    ///
    /// Returns a terminal outcome when the interaction is resolved without a model call,
    /// [`FastPath::Heuristic`] when a heuristic violation was acted upon (so the sync
    /// caller can emit its audit log), or [`FastPath::Continue`] when the caller must
    /// proceed to model evaluation (sync) or enqueueing (queued).
    async fn fast_path(
        &self,
        interaction: &Interaction,
        defer_remote_io: bool,
    ) -> Result<FastPath, SkybouncerError> {
        let author_did = interaction.author_did.clone();
        let target_did = interaction.target_did.clone();
        let post_uri = interaction.post_uri.clone();

        // Tier 3: Non-Followed Cost Control Gate (<1µs, $0 cost)
        let decision = self.gate.evaluate(interaction.clone());
        if let GateDecision::Bypassed { reason, .. } = decision {
            match reason {
                BypassReason::SelfInteraction => {
                    self.stats
                        .gate_bypassed_self
                        .fetch_add(1, Ordering::Relaxed);
                }
                BypassReason::BlockedAuthor => {
                    self.stats
                        .gate_bypassed_blocked
                        .fetch_add(1, Ordering::Relaxed);
                }
                BypassReason::FollowedAuthor => {
                    self.stats
                        .gate_bypassed_followed
                        .fetch_add(1, Ordering::Relaxed);
                }
                BypassReason::FollowerAuthor => {
                    self.stats
                        .gate_bypassed_follower
                        .fetch_add(1, Ordering::Relaxed);
                }
                BypassReason::AllowlistedAuthor => {
                    self.stats
                        .gate_bypassed_allowlist
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            debug!(reason = ?reason, "Bypassed interaction at gate with zero cost");
            return Ok(FastPath::Resolved(InteractionOutcome::Bypassed {
                reason,
                author_did,
                target_did,
            }));
        }

        // Tier 3.5: Moderation Pause Check
        if self.is_tenant_paused(&target_did) {
            debug!(
                author = %author_did,
                target = %target_did,
                "Engine or tenant is paused; bypassing interaction evaluation"
            );
            return Ok(FastPath::Resolved(InteractionOutcome::Paused {
                author_did,
                target_did,
            }));
        }

        // Tier 4: Deduplication Cache Check (<50µs, $0 cost)
        self.stats
            .candidates_evaluated
            .fetch_add(1, Ordering::Relaxed);
        if self.cache.is_bounced_for(&target_did, &author_did)? {
            self.stats.dedup_cache_hits.fetch_add(1, Ordering::Relaxed);
            debug!("Author already bounced in deduplication cache; skipping evaluation");
            return Ok(FastPath::Resolved(InteractionOutcome::AlreadyBounced {
                author_did,
                target_did,
            }));
        }

        // Tier 5: Evaluation TTL Cache Check (<50µs, $0 cost)
        let eval_cache_key = format!("{}:{}", post_uri, target_did);
        let cached_verdict = self.cache.get_evaluation(&eval_cache_key)?;
        if let Some(verdict) = cached_verdict {
            if defer_remote_io {
                debug!("Evaluation cache hit for post; deferring verdict action to worker queue");
                return Ok(FastPath::DeferredAction {
                    verdict,
                    is_heuristic: false,
                });
            }
            if verdict.is_violation() && self.is_author_blocked_live(&target_did, &author_did).await
            {
                self.stats
                    .gate_bypassed_blocked
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    author = %author_did,
                    target = %target_did,
                    "Author is already blocked by protected user; skipping cached violation verdict"
                );
                return Ok(FastPath::Resolved(InteractionOutcome::Bypassed {
                    reason: BypassReason::BlockedAuthor,
                    author_did,
                    target_did,
                }));
            }
            self.stats.eval_cache_hits.fetch_add(1, Ordering::Relaxed);
            debug!("Evaluation cache hit for post; reusing verdict");
            return Ok(FastPath::Resolved(
                self.act_on_verdict(interaction, verdict).await?,
            ));
        }

        // Tier 6: Zero-Cost Heuristic Pre-Filter (structural anomalies + regex rules, <500ns, $0 cost)
        let heuristic_verdict = self.heuristic_classifier.evaluate(interaction);
        if heuristic_verdict.is_violation() {
            if defer_remote_io {
                return Ok(FastPath::DeferredAction {
                    verdict: heuristic_verdict,
                    is_heuristic: true,
                });
            }

            if self.is_author_blocked_live(&target_did, &author_did).await {
                self.stats
                    .gate_bypassed_blocked
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    author = %author_did,
                    target = %target_did,
                    "Author is already blocked by protected user; skipping heuristic violation"
                );
                return Ok(FastPath::Resolved(InteractionOutcome::Bypassed {
                    reason: BypassReason::BlockedAuthor,
                    author_did,
                    target_did,
                }));
            }

            self.record_heuristic_violation(interaction, &heuristic_verdict);

            let outcome = self
                .act_on_verdict(interaction, heuristic_verdict.clone())
                .await;
            return Ok(FastPath::Heuristic(outcome, heuristic_verdict));
        }

        Ok(FastPath::Continue)
    }

    /// Evaluates a candidate interaction against the primary classifier model and performs PDS bounce if violated.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if classifier evaluation, cache query, or PDS mutation fails.
    pub async fn evaluate_candidate(
        &self,
        interaction: Interaction,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        self.evaluate_candidate_inner(interaction, None).await
    }

    /// Evaluates a queued candidate interaction with optional hold-and-retry when the classifier backend is offline.
    ///
    /// When [`SkybouncerConfig::hold_queue_on_classifier_unavailable`] is enabled, transient classifier network
    /// or 5xx errors cause the worker to hold its concurrency permit and retry with exponential backoff until
    /// the classifier recovers or `cancel` is triggered.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if non-transient evaluation fails or cancellation interrupts retry.
    pub async fn evaluate_candidate_queued(
        &self,
        interaction: Interaction,
        cancel: &CancellationToken,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        self.evaluate_candidate_inner(interaction, Some(cancel))
            .await
    }

    #[instrument(skip(self, interaction, cancel), fields(author = %interaction.author_did, target = %interaction.target_did, post_uri = %interaction.post_uri))]
    async fn evaluate_candidate_inner(
        &self,
        interaction: Interaction,
        cancel: Option<&CancellationToken>,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        let author_did = interaction.author_did.clone();
        let target_did = interaction.target_did.clone();
        let post_uri = interaction.post_uri.clone();

        if self.is_tenant_paused(&target_did) {
            debug!(
                author = %author_did,
                target = %target_did,
                "Engine or tenant is paused; bypassing queued evaluation"
            );
            return Ok(InteractionOutcome::Paused {
                author_did,
                target_did,
            });
        }

        // Double-check in-memory block graph in case the protected user blocked this author
        // while this candidate was waiting in the evaluation queue.
        if self.follow_graph.is_blocking(&target_did, &author_did) {
            self.stats
                .gate_bypassed_blocked
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                author = %author_did,
                target = %target_did,
                "Author blocked while candidate was queued; skipping evaluation"
            );
            return Ok(InteractionOutcome::Bypassed {
                author_did,
                target_did,
                reason: BypassReason::BlockedAuthor,
            });
        }

        // Double check dedup cache before making expensive model call,
        // in case a prior candidate from the same author already resulted in a bounce while this was queued!
        if self.cache.is_bounced_for(&target_did, &author_did)? {
            self.stats.dedup_cache_hits.fetch_add(1, Ordering::Relaxed);
            debug!(
                author = %author_did,
                target = %target_did,
                "Author bounced while candidate was queued; skipping model call"
            );
            return Ok(InteractionOutcome::AlreadyBounced {
                author_did,
                target_did,
            });
        }

        // Handle deferred Tier-5 cache hits enqueued via eval_tx without performing LLM calls.
        let eval_cache_key = format!("{post_uri}:{target_did}");
        if let Some(verdict) = self.cache.get_evaluation(&eval_cache_key)? {
            return self
                .execute_deferred_action(interaction, verdict, false)
                .await;
        }

        // Pre-enricher non-consuming rate-limit check: when already exhausted, fail closed
        // before querying AppView `getRelationships` to prevent AppView amplification under flood.
        let rate_multiplier = if self.is_storm_mode_active(&target_did) {
            3
        } else {
            1
        };
        if self.rate_limiter.is_exhausted(&target_did, rate_multiplier) {
            self.stats
                .rate_limited_evaluations
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                target = %target_did,
                author = %author_did,
                "Evaluation rate limit reached for target user; skipping relationship check and model call"
            );
            return Ok(InteractionOutcome::RateLimited {
                author_did,
                target_did,
                reason: "Tier-4 Anti-Denial-of-Wallet rate limit exceeded".to_string(),
            });
        }

        // Lazy relationship backfill: verify the live `(target_did, author_did)` relationship
        // via `app.bsky.graph.getRelationships` before invoking the AI classifier, caching any
        // discovered block (direct `blocking` or list-based `blockingByList`) or follow/follower
        // edge in `FollowGraph` so subsequent interactions are bypassed in <1µs at Tier 3.
        let pds_provider = self.pds_provider();
        let rel = self
            .enricher
            .check_actor_relationship_with_pds(&target_did, &author_did, &pds_provider)
            .await;
        if rel.is_blocked_by_target() {
            self.cache_discovered_block(&target_did, &author_did, rel.block_rkey);
            self.stats
                .gate_bypassed_blocked
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                author = %author_did,
                target = %target_did,
                direct_block = rel.target_blocks_candidate,
                list_block = rel.target_blocks_candidate_by_list,
                "Lazy relationship check confirmed protected user already blocks author; bypassing evaluation"
            );
            return Ok(InteractionOutcome::Bypassed {
                author_did,
                target_did,
                reason: BypassReason::BlockedAuthor,
            });
        }
        if rel.target_follows_candidate {
            self.follow_graph
                .add_follow(&target_did, format!("lazy_{author_did}"), &author_did);
            self.stats
                .gate_bypassed_followed
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                author = %author_did,
                target = %target_did,
                "Lazy relationship check confirmed protected user follows author; bypassing evaluation"
            );
            return Ok(InteractionOutcome::Bypassed {
                author_did,
                target_did,
                reason: BypassReason::FollowedAuthor,
            });
        }
        if rel.candidate_follows_target {
            self.follow_graph.add_follower(
                &target_did,
                &author_did,
                format!("lazy_in_{target_did}_{author_did}"),
            );
            if self.gate.bypass_incoming_followers(&target_did) {
                self.stats
                    .gate_bypassed_follower
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    author = %author_did,
                    target = %target_did,
                    "Lazy relationship check confirmed author follows protected user; bypassing evaluation"
                );
                return Ok(InteractionOutcome::Bypassed {
                    author_did,
                    target_did,
                    reason: BypassReason::FollowerAuthor,
                });
            }
        }

        // Handle Tier-6 heuristic violations enqueued via eval_tx (when no fast_action_tx was provided)
        // after live block/follow verification, avoiding redundant model calls.
        let heuristic_verdict = self.heuristic_classifier.evaluate(&interaction);
        if heuristic_verdict.is_violation() {
            self.record_heuristic_violation(&interaction, &heuristic_verdict);
            let outcome = self
                .act_on_verdict(&interaction, heuristic_verdict.clone())
                .await;
            self.record_heuristic_log(&interaction, &outcome, &heuristic_verdict);
            return outcome;
        }

        // Tier 4: Per-User Evaluation Rate Limiter (Anti-Denial-of-Wallet, PRD §5.2) - consume slot
        // Grants bounded 3x headroom while Storm Mode is active for the target.
        if !self
            .rate_limiter
            .check_and_record_with_multiplier(&target_did, rate_multiplier)
        {
            self.stats
                .rate_limited_evaluations
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                target = %target_did,
                author = %author_did,
                "Evaluation rate limit reached for target user; skipping external model call"
            );
            return Ok(InteractionOutcome::RateLimited {
                author_did,
                target_did,
                reason: "Tier-4 Anti-Denial-of-Wallet rate limit exceeded".to_string(),
            });
        }

        // Context Enricher: Fetch author profile & parent post context (PRD §3 & §4.2),
        // falling back to authenticated AppView reads proxied through the target tenant's PDS
        // when public AppView lookups fail or appear restricted (e.g. `!no-unauthenticated`).
        let enriched = self
            .enricher
            .enrich_with_pds(&interaction, &pds_provider)
            .await;
        if let Some(handle) = enriched
            .author
            .as_ref()
            .and_then(|a| a.handle.as_deref())
            .map(str::trim)
            .filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case("handle.invalid"))
        {
            let _ = self.cache.set_handle_for_did(&author_did, handle);
        }
        let interaction = if !enriched.is_empty() {
            self.stats
                .context_enrichments
                .fetch_add(1, Ordering::Relaxed);
            interaction.with_enriched_context(enriched)
        } else {
            interaction
        };

        // Tier 7: Primary Model Evaluation
        self.stats.model_evaluations.fetch_add(1, Ordering::Relaxed);
        self.stats.tier1_evaluations.fetch_add(1, Ordering::Relaxed);
        let target_rubric = self.effective_rubric_for(&target_did);
        let interaction = interaction.with_rubric(target_rubric.clone());
        // Check HTTP 500 circuit breaker before invoking backend
        {
            let mut cb = self.classifier_circuit_breaker.lock();
            if let Some(until) = cb.open_until {
                if std::time::Instant::now() < until {
                    return Err(SkybouncerError::Classifier(
                        "Classifier circuit breaker open after consecutive HTTP 500 errors"
                            .to_string(),
                    ));
                }
                cb.open_until = None;
                cb.consecutive_500s = 0;
            }
        }

        let mut retry_delay = self.config.classifier_retry_backoff;
        let mut timeout_retries: usize = 0;
        let mut http_500_retries: usize = 0;
        let detailed_eval = loop {
            match self
                .classifier
                .classify_detailed_with_stats_and_rubric(&interaction, Some(&target_rubric), true)
                .await
            {
                Ok(eval) => {
                    let mut cb = self.classifier_circuit_breaker.lock();
                    cb.consecutive_500s = 0;
                    cb.open_until = None;
                    break eval;
                }
                Err(e) => {
                    self.stats
                        .errors_encountered
                        .fetch_add(1, Ordering::Relaxed);

                    if e.is_classifier_http_500() {
                        let Some(cancel_token) = cancel.filter(|_| {
                            self.config.hold_queue_on_classifier_unavailable
                                && e.is_transient_classifier_error()
                        }) else {
                            let mut cb = self.classifier_circuit_breaker.lock();
                            cb.consecutive_500s = cb.consecutive_500s.saturating_add(1);
                            if cb.consecutive_500s >= CLASSIFIER_CIRCUIT_BREAKER_500_THRESHOLD {
                                cb.open_until = Some(
                                    std::time::Instant::now()
                                        + self.config.classifier_circuit_breaker_cooldown,
                                );
                            }
                            return Err(e);
                        };
                        if cancel_token.is_cancelled() {
                            return Err(e);
                        }
                        if http_500_retries >= self.config.max_classifier_500_retries {
                            let mut cb = self.classifier_circuit_breaker.lock();
                            cb.consecutive_500s = cb.consecutive_500s.saturating_add(1);
                            let opened =
                                cb.consecutive_500s >= CLASSIFIER_CIRCUIT_BREAKER_500_THRESHOLD;
                            if opened {
                                cb.open_until = Some(
                                    std::time::Instant::now()
                                        + self.config.classifier_circuit_breaker_cooldown,
                                );
                            }
                            warn!(
                                error = %e,
                                post_uri = %post_uri,
                                http_500_retries,
                                consecutive_500s = cb.consecutive_500s,
                                circuit_opened = opened,
                                "Classifier returned repeated HTTP 500 for candidate; releasing worker permit"
                            );
                            return Err(e);
                        }
                        http_500_retries += 1;
                        warn!(
                            error = %e,
                            post_uri = %post_uri,
                            http_500_retry = http_500_retries,
                            max_http_500_retries = self.config.max_classifier_500_retries,
                            backoff = ?retry_delay,
                            "Classifier returned HTTP 500; retrying candidate after bounded backoff"
                        );
                        tokio::select! {
                            biased;
                            _ = cancel_token.cancelled() => {
                                return Err(e);
                            }
                            _ = tokio::time::sleep(retry_delay) => {}
                        }
                        retry_delay = retry_delay
                            .saturating_mul(2)
                            .min(MAX_CLASSIFIER_RETRY_BACKOFF);
                        continue;
                    }

                    // Non-500 response resets any 500 poison-pill streak
                    {
                        let mut cb = self.classifier_circuit_breaker.lock();
                        cb.consecutive_500s = 0;
                        cb.open_until = None;
                    }

                    let Some(cancel_token) = cancel.filter(|_| {
                        self.config.hold_queue_on_classifier_unavailable
                            && e.is_transient_classifier_error()
                    }) else {
                        return Err(e);
                    };
                    if cancel_token.is_cancelled() {
                        return Err(e);
                    }
                    if e.is_classifier_timeout() {
                        if timeout_retries >= self.config.max_classifier_timeout_retries {
                            warn!(
                                error = %e,
                                post_uri = %post_uri,
                                timeout_retries,
                                "Classifier request timed out repeatedly for candidate; releasing evaluation queue permit to prevent head-of-line blocking"
                            );
                            return Err(e);
                        }
                        timeout_retries += 1;
                        warn!(
                            error = %e,
                            post_uri = %post_uri,
                            timeout_retry = timeout_retries,
                            max_timeout_retries = self.config.max_classifier_timeout_retries,
                            backoff = ?retry_delay,
                            "Classifier request timed out; retrying candidate after backoff"
                        );
                    } else {
                        warn!(
                            error = %e,
                            post_uri = %post_uri,
                            backoff = ?retry_delay,
                            "Classifier endpoint unreachable; holding evaluation queue and retrying when back online"
                        );
                    }
                    tokio::select! {
                        biased;
                        _ = cancel_token.cancelled() => {
                            return Err(e);
                        }
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    retry_delay = retry_delay
                        .saturating_mul(2)
                        .min(MAX_CLASSIFIER_RETRY_BACKOFF);
                }
            }
        };

        if detailed_eval.escalated {
            self.stats.tier2_evaluations.fetch_add(1, Ordering::Relaxed);
            if matches!(
                detailed_eval.escalation_kind,
                Some(crate::classifier::EscalationReason::VisualMedia)
            ) {
                self.stats
                    .tier2_image_escalations
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.stats
                    .tier2_uncertainty_escalations
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        let model_verdict = detailed_eval.final_verdict.clone();
        if model_verdict.is_violation() {
            self.stats
                .violations_detected
                .fetch_add(1, Ordering::Relaxed);
        }
        if self.config.dogpile_config.enabled {
            self.dogpile_tracker.record_evaluation_outcome(
                &target_did,
                &crate::dogpile::canonical_focal_post_uri(&interaction),
                model_verdict.is_violation(),
                monotonic_time_us(),
            );
        }

        // Cache the verdict with configured TTL
        let eval_cache_key = format!("{}:{}", post_uri, target_did);
        let _ = self.cache.set_evaluation(
            &eval_cache_key,
            &author_did,
            &model_verdict,
            self.config.evaluation_ttl,
        );

        // Tier 8: Rubric Sensitivity Gate & Sovereign PDS Bounce
        let outcome = self
            .act_on_verdict(&interaction, model_verdict.clone())
            .await;

        let outcome_str = match &outcome {
            Ok(outcome) => outcome.label(),
            Err(_) => "Error",
        };

        let author_handle = interaction
            .enriched_context
            .as_ref()
            .and_then(|c| c.author.as_ref())
            .and_then(|a| a.handle.clone())
            .unwrap_or_default();

        let target_handle = self.target_handle(&target_did);

        let log_entry = crate::modlist::cache::NewEvaluationLog::from_tiered(
            &interaction,
            &interaction.post_uri,
            &detailed_eval,
            &model_verdict,
            crate::modlist::EvaluationLogContext {
                source: "live",
                outcome: outcome_str,
            },
            author_handle,
            target_handle,
        );

        if let Err(e) = self.cache.record_evaluation_log(&log_entry) {
            tracing::warn!(error = %e, "Failed to record evaluation log in cache");
            self.stats
                .errors_encountered
                .fetch_add(1, Ordering::Relaxed);
        }

        outcome
    }

    /// Evaluates a classifier verdict against the rubric sensitivity threshold and executes PDS bounce if actionable.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] if PDS mutation or cache recording fails.
    #[instrument(skip(self, interaction, verdict), fields(author = %interaction.author_did, target = %interaction.target_did, post_uri = %interaction.post_uri))]
    pub async fn act_on_verdict(
        &self,
        interaction: &Interaction,
        verdict: Verdict,
    ) -> Result<InteractionOutcome, SkybouncerError> {
        let author_did = interaction.author_did.clone();
        let target_did = interaction.target_did.clone();
        let post_uri = interaction.post_uri.clone();
        let post_text = interaction.text.clone();

        match verdict {
            Verdict::Permitted { reason, .. } => {
                self.stats.permitted.fetch_add(1, Ordering::Relaxed);
                Ok(InteractionOutcome::Permitted {
                    author_did,
                    target_did,
                    reason,
                })
            }
            Verdict::Violation {
                category,
                confidence,
                reason,
            } => {
                let rubric = self.effective_rubric_for(&target_did);
                let threshold = rubric.sensitivity.threshold();
                if !rubric.meets_threshold(&category, confidence) {
                    self.stats
                        .bounces_skipped_rubric
                        .fetch_add(1, Ordering::Relaxed);
                    self.stats.permitted.fetch_add(1, Ordering::Relaxed);
                    debug!(
                        confidence = %confidence,
                        threshold = %threshold,
                        "Violation confidence below rubric threshold; skipping bounce"
                    );
                    return Ok(InteractionOutcome::BelowThreshold {
                        author_did,
                        target_did,
                        category,
                        confidence,
                        threshold,
                    });
                }

                // Final zero-cost in-memory guard: if the protected user blocked this author
                // while model classification was in flight, skip the PDS bounce and DM alert.
                if self.follow_graph.is_blocking(&target_did, &author_did) {
                    self.stats
                        .gate_bypassed_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(
                        author = %author_did,
                        target = %target_did,
                        "Author was blocked by protected user while evaluation was in flight; skipping bounce"
                    );
                    return Ok(InteractionOutcome::Bypassed {
                        author_did,
                        target_did,
                        reason: BypassReason::BlockedAuthor,
                    });
                }

                // Actionable violation: bounce on sovereign PDS
                let expires_at = rubric.bounce_duration.expires_at_us(current_time_us());
                let bounce_result = self
                    .with_pds_client_401_retry(&target_did, |pds_client| {
                        let req_rubric = rubric.clone();
                        let target_did_ref = target_did.as_str();
                        let author_did_ref = author_did.as_str();
                        let category_ref = &category;
                        let reason_ref = reason.as_str();
                        let post_uri_ref = post_uri.as_str();
                        let post_text_ref = post_text.as_str();
                        let reply_to_ref = interaction.parent_uri.as_deref();
                        async move {
                            self.modlist_manager
                                .bounce(
                                    &pds_client,
                                    BounceRequest::new(
                                        target_did_ref,
                                        author_did_ref,
                                        category_ref,
                                        confidence,
                                        reason_ref,
                                        post_uri_ref,
                                    )
                                    .with_post_text(post_text_ref)
                                    .with_reply_to_uri(reply_to_ref)
                                    .with_expires_at(expires_at)
                                    .with_rubric(&req_rubric)
                                    .with_skip_threshold_check(true),
                                )
                                .await
                        }
                    })
                    .await
                    .inspect_err(|_e| {
                        self.stats
                            .errors_encountered
                            .fetch_add(1, Ordering::Relaxed);
                    })?;

                match bounce_result {
                    BounceOutcome::Bounced(listitem_uri) => {
                        self.stats.bounces_executed.fetch_add(1, Ordering::Relaxed);
                        self.stats.bounced.fetch_add(1, Ordering::Relaxed);
                        info!(
                            violator = %author_did,
                            listitem = %listitem_uri,
                            category = %category,
                            confidence = %confidence,
                            "Bounced violator on sovereign PDS"
                        );

                        // Prefer the enriched author handle (persisting to SQLite did_handles so
                        // subsequent `recent` / dashboard / pardon lookups resolve `@handle` locally);
                        // fall back to cached mappings or one-shot DID resolution.
                        let violator_handle = match interaction
                            .enriched_context
                            .as_ref()
                            .and_then(|c| c.author.as_ref())
                            .and_then(|a| a.handle.clone())
                            .filter(|h| {
                                let t = h.trim();
                                !t.is_empty() && !t.eq_ignore_ascii_case("handle.invalid")
                            }) {
                            Some(h) => {
                                let _ = self.cache.set_handle_for_did(&author_did, &h);
                                Some(h)
                            }
                            None => match self.cached_handle_for_did(&author_did) {
                                Some(h) => Some(h),
                                None => {
                                    let resolved = self.enricher.resolve_did(&author_did).await;
                                    if let Some(ref h) = resolved {
                                        let _ = self.cache.set_handle_for_did(&author_did, h);
                                    }
                                    resolved
                                }
                            },
                        };

                        let bounce_ts = monotonic_time_us();
                        let focal_uri = crate::dogpile::canonical_focal_post_uri(interaction);
                        let digested = self.dogpile_tracker.record_storm_bounce(
                            &target_did,
                            Some(&focal_uri),
                            &author_did,
                            violator_handle.clone(),
                            category.as_str(),
                            bounce_ts,
                        );
                        if digested {
                            self.stats
                                .storm_bounces_digested
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = self.cache.increment_storm_bounces(
                                &target_did,
                                Some(&focal_uri),
                                1,
                            );
                        } else {
                            // Emit proactive bounce notification for alert dispatchers
                            let _ = self.bounce_notifier.send(BounceNotification {
                                target_did: target_did.clone(),
                                violator_did: author_did.clone(),
                                violator_handle,
                                category: category.clone(),
                                confidence,
                                reason: reason.clone(),
                                post_uri: post_uri.clone(),
                                reply_to_uri: interaction.parent_uri.clone(),
                                post_snippet: interaction.text.chars().take(200).collect(),
                                bounce_duration: rubric.bounce_duration,
                            });
                        }

                        Ok(InteractionOutcome::Bounced {
                            author_did,
                            target_did,
                            listitem_uri,
                            category,
                            confidence,
                            reason,
                        })
                    }
                    BounceOutcome::AlreadyBounced => {
                        // Double-checked locking detected concurrent task already bounced author
                        self.stats.dedup_cache_hits.fetch_add(1, Ordering::Relaxed);
                        Ok(InteractionOutcome::AlreadyBounced {
                            author_did,
                            target_did,
                        })
                    }
                    BounceOutcome::BelowThreshold => {
                        self.stats
                            .bounces_skipped_rubric
                            .fetch_add(1, Ordering::Relaxed);
                        self.stats.permitted.fetch_add(1, Ordering::Relaxed);
                        Ok(InteractionOutcome::BelowThreshold {
                            author_did,
                            target_did,
                            category,
                            confidence,
                            threshold,
                        })
                    }
                }
            }
        }
    }
}
