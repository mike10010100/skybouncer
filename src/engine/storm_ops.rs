use super::*;

use crate::dogpile::{
    apply_threadgate, apply_threadgate_if_absent, compute_composite_score_with_metrics,
    compute_direct_ratio, compute_dunk_ratio, compute_power_asymmetry, compute_structural_score,
    gates::{apply_postgate_detach_detailed, is_valid_rkey},
    parse_owned_post_uri, remove_threadgate, remove_threadgate_if_cid_matches, severity_from_score,
    AutoUnlockOutcome, CatalystInfo, PostEngagementSnapshot, StormEvent, StormNotification,
    StormStanceInput, StormStanceVerdict, StormStatus, SurgeCandidate, ThreadgatePolicy,
};

struct InFlightStormGuard {
    set: Arc<parking_lot::Mutex<HashSet<(String, String)>>>,
    key: (String, String),
}

impl Drop for InFlightStormGuard {
    fn drop(&mut self) {
        self.set.lock().remove(&self.key);
    }
}

impl SkybouncerEngine {
    /// Evaluates a Stage 1 [`SurgeCandidate`] through Stage 2 AppView engagement/catalyst
    /// enrichment, Stage 3 bundled LLM stance verification, and Storm Mode activation.
    ///
    /// Returns `Ok(Some(StormEvent))` when a dogpile storm is confirmed and persisted,
    /// or `Ok(None)` when the surge is suppressed (e.g. benign viral post or paused tenant).
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if storm persistence fails.
    #[instrument(skip(self, candidate), fields(target = %candidate.target_did, focal = %candidate.focal_post_uri))]
    pub async fn evaluate_storm_candidate(
        &self,
        candidate: SurgeCandidate,
    ) -> Result<Option<StormEvent>, SkybouncerError> {
        if !self.config.dogpile_config.enabled || self.is_tenant_paused(&candidate.target_did) {
            return Ok(None);
        }

        let in_flight_key = (
            candidate.target_did.clone(),
            candidate.focal_post_uri.clone(),
        );
        {
            let mut set = self.in_flight_storm_evals.lock();
            if !set.insert(in_flight_key.clone()) {
                return Ok(None);
            }
        }
        let _in_flight_guard = InFlightStormGuard {
            set: Arc::clone(&self.in_flight_storm_evals),
            key: in_flight_key,
        };

        let is_synthetic_mentions = candidate.focal_post_uri.ends_with("/_mentions");
        let mut fetch_uris = Vec::with_capacity(1 + candidate.recent_quote_uris.len());
        if !is_synthetic_mentions {
            fetch_uris.push(candidate.focal_post_uri.clone());
        }
        for qt_uri in &candidate.recent_quote_uris {
            if !fetch_uris.contains(qt_uri) {
                fetch_uris.push(qt_uri.clone());
            }
        }

        let pds_provider = self.pds_provider();
        let snapshots = if fetch_uris.is_empty() {
            Vec::new()
        } else {
            self.enricher
                .fetch_post_engagements_with_pds(&candidate.target_did, &fetch_uris, &pds_provider)
                .await
        };

        let mut focal_post: Option<PostEngagementSnapshot> = None;
        let mut quote_snaps: Vec<PostEngagementSnapshot> = Vec::new();
        for snap in snapshots {
            if snap.uri == candidate.focal_post_uri {
                focal_post = Some(snap);
            } else {
                quote_snaps.push(snap);
            }
        }

        quote_snaps.sort_by(|a, b| {
            let score_a = a
                .like_count
                .saturating_add(a.repost_count.saturating_mul(2));
            let score_b = b
                .like_count
                .saturating_add(b.repost_count.saturating_mul(2));
            score_b.cmp(&score_a)
        });

        let target_followers = self
            .enricher
            .fetch_actor_followers_count_with_pds(
                &candidate.target_did,
                &candidate.target_did,
                &pds_provider,
            )
            .await;

        let mut metrics = candidate.initial_metrics.clone();
        if let Some(ref fp) = focal_post {
            metrics.direct_ratio = compute_direct_ratio(
                fp.reply_count,
                fp.quote_count,
                fp.like_count,
                fp.repost_count,
            );
        }

        let max_dunk = if let Some(ref fp) = focal_post {
            quote_snaps
                .iter()
                .map(|q| compute_dunk_ratio(q.like_count, fp.like_count))
                .fold(0.0_f64, f64::max)
        } else {
            0.0
        };
        let mut top_catalyst: Option<CatalystInfo> = None;
        if let Some(top) = quote_snaps.first_mut() {
            let cat_followers = if top.author_followers.is_some() {
                top.author_followers
            } else {
                let fetched = self
                    .enricher
                    .fetch_actor_followers_count_with_pds(
                        &candidate.target_did,
                        &top.author_did,
                        &pds_provider,
                    )
                    .await;
                top.author_followers = fetched;
                fetched
            };
            let dunk = if let Some(ref fp) = focal_post {
                compute_dunk_ratio(top.like_count, fp.like_count)
            } else {
                0.0
            };
            let asym = compute_power_asymmetry(cat_followers, target_followers);
            metrics.dunk_ratio = max_dunk;
            metrics.power_asymmetry = asym;

            top_catalyst = Some(CatalystInfo {
                post_uri: top.uri.clone(),
                author_did: top.author_did.clone(),
                author_handle: top.author_handle.clone(),
                author_followers: cat_followers,
                like_count: top.like_count,
                repost_count: top.repost_count,
                quote_count: top.quote_count,
                dunk_ratio: dunk,
                text_snippet: top.text.chars().take(200).collect(),
            });
        } else {
            metrics.dunk_ratio = 0.0;
        }

        metrics.structural_score = compute_structural_score(&metrics, &self.config.dogpile_config);
        metrics.composite_score = metrics.structural_score;

        if metrics.structural_score < self.config.dogpile_config.structural_trigger_score {
            return Ok(None);
        }

        let target_handle = match self.cached_handle_for_did(&candidate.target_did) {
            Some(h) => Some(h),
            None => self.resolve_did_to_handle(&candidate.target_did).await,
        };

        let stance: Option<StormStanceVerdict> = if self.config.dogpile_config.enable_llm_stance {
            let input = StormStanceInput {
                target_did: candidate.target_did.clone(),
                target_handle: target_handle.clone(),
                focal_post_uri: candidate.focal_post_uri.clone(),
                focal_post: focal_post.clone(),
                top_quotes: quote_snaps.iter().take(3).cloned().collect(),
                sample_replies: candidate.sample_replies.clone(),
                metrics: metrics.clone(),
            };
            match self.storm_stance_classifier.classify_storm(&input).await {
                Ok(verdict) => Some(verdict),
                Err(e) => {
                    tracing::debug!(
                        target = %candidate.target_did,
                        focal = %candidate.focal_post_uri,
                        error = %e,
                        "Stage 3 storm stance check unavailable; falling back to structural score"
                    );
                    Some(StormStanceVerdict::new(
                        false,
                        0.0,
                        "structural_only",
                        "LLM stance unavailable; using structural scoring fallback",
                        "structural_fallback",
                    ))
                }
            }
        } else {
            None
        };

        let used_llm = stance
            .as_ref()
            .is_some_and(|s| s.evaluator != "structural_fallback");
        metrics.composite_score = compute_composite_score_with_metrics(
            &metrics,
            &self.config.dogpile_config,
            stance.as_ref(),
        );

        let confirmed = if used_llm {
            metrics.composite_score >= self.config.dogpile_config.confirmed_score_threshold
        } else {
            metrics.structural_score >= self.config.dogpile_config.structural_fallback_threshold
        };

        if !confirmed {
            tracing::debug!(
                target = %candidate.target_did,
                focal = %candidate.focal_post_uri,
                structural = %metrics.structural_score,
                composite = %metrics.composite_score,
                "Surge candidate suppressed after Stage 2/3 verification"
            );
            return Ok(None);
        }

        let severity = severity_from_score(metrics.composite_score);
        let focal_post_snippet: String = focal_post
            .as_ref()
            .map(|f| f.text.chars().take(200).collect())
            .unwrap_or_default();

        let mut catalyst_qt_uris: Vec<String> =
            quote_snaps.iter().map(|q| q.uri.clone()).take(15).collect();
        for u in &candidate.recent_quote_uris {
            if catalyst_qt_uris.len() >= 15 {
                break;
            }
            if !catalyst_qt_uris.contains(u) {
                catalyst_qt_uris.push(u.clone());
            }
        }

        let now_us = monotonic_time_us();
        let event = StormEvent {
            id: 0,
            target_did: candidate.target_did.clone(),
            target_handle,
            focal_post_uri: candidate.focal_post_uri.clone(),
            focal_post_snippet,
            status: StormStatus::Active,
            severity,
            started_at_us: now_us,
            updated_at_us: now_us,
            resolved_at_us: None,
            metrics,
            top_catalyst,
            catalyst_qt_uris,
            stance,
            bounces_during_storm: 0,
            threadgate_applied: false,
            auto_threadgate_applied: false,
            auto_threadgate_cid: None,
            postgate_detaches_applied: 0,
        };

        let (storm_id, created) = self.cache.upsert_active_storm_with_status(&event)?;
        let mut persisted = self.cache.get_storm(storm_id)?.unwrap_or(StormEvent {
            id: storm_id,
            ..event
        });

        if created {
            self.stats.dogpiles_detected.fetch_add(1, Ordering::Relaxed);
        }

        let (should_emit, is_escalation) = self.dogpile_tracker.activate_storm(
            &candidate.target_did,
            &candidate.focal_post_uri,
            storm_id,
            severity,
            now_us,
        );

        let base_rubric = self.rubric_for(&candidate.target_did);
        let defense = base_rubric.storm_defense;
        let mut auto_actions: Vec<String> = Vec::new();
        let mut took_pds_action = false;

        if defense.auto_tighten_sensitivity {
            let tightened = base_rubric.sensitivity.tightened();
            if tightened != base_rubric.sensitivity {
                auto_actions.push(format!(
                    "Sensitivity tightened ({} -> {}, reverts when storm ends)",
                    base_rubric.sensitivity, tightened
                ));
            }
        }

        if !is_synthetic_mentions && persisted.severity >= defense.auto_shield_min_severity {
            if defense.auto_detach_quotes
                && !persisted.catalyst_qt_uris.is_empty()
                && (!self.config.dry_run || persisted.postgate_detaches_applied == 0)
            {
                match self
                    .detach_quotes_counting_new(
                        &candidate.target_did,
                        &persisted.focal_post_uri,
                        Some(&persisted.catalyst_qt_uris),
                        false,
                    )
                    .await
                {
                    Ok((_pg_uri, _canonical, _total_detached, newly_added)) if newly_added > 0 => {
                        took_pds_action = true;
                        auto_actions.push(format!(
                            "Auto-detached {newly_added} catalyst quote-post(s)"
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(
                            storm_id,
                            target = %candidate.target_did,
                            focal = %persisted.focal_post_uri,
                            error = %e,
                            "Storm Mode auto-detach of catalyst quote-posts failed"
                        );
                    }
                }
            }

            if defense.auto_lock_replies && !persisted.threadgate_applied {
                match self
                    .try_auto_lock_thread(
                        &candidate.target_did,
                        &persisted.focal_post_uri,
                        defense.auto_lock_policy,
                    )
                    .await
                {
                    Ok(Some(_tg_uri)) => {
                        took_pds_action = true;
                        let unlock_note = if defense.auto_unlock_on_resolve {
                            "; auto-unlocks when storm ends"
                        } else {
                            ""
                        };
                        auto_actions.push(format!(
                            "Auto-locked replies ({}{unlock_note})",
                            defense.auto_lock_policy.display_label()
                        ));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(
                            storm_id,
                            target = %candidate.target_did,
                            focal = %persisted.focal_post_uri,
                            error = %e,
                            "Storm Mode auto-lock of replies failed"
                        );
                    }
                }
            }
        }

        if took_pds_action {
            if let Ok(Some(reloaded)) = self.cache.get_storm(storm_id) {
                persisted = reloaded;
            }
        }

        if should_emit || took_pds_action {
            self.stats
                .storm_alerts_emitted
                .fetch_add(1, Ordering::Relaxed);
            info!(
                storm_id,
                target = %candidate.target_did,
                focal = %candidate.focal_post_uri,
                severity = %persisted.severity,
                is_escalation,
                auto_actions = ?auto_actions,
                composite = %persisted.metrics.composite_score,
                "🌪️ Confirmed dogpile storm; Storm Mode activated"
            );
            let _ = self.storm_notifier.send(StormNotification {
                storm: persisted.clone(),
                is_escalation,
                auto_actions,
            });
        }

        Ok(Some(persisted))
    }

    /// Reconciles persisted active dogpile storms on engine startup:
    /// resolves expired `'active'` rows in SQLite and rehydrates unexpired ones
    /// into [`DogpileTracker`] so Storm Mode, digest suppression, and 3x rate-limit
    /// headroom survive restarts cleanly.
    ///
    /// Expired storms that still hold a Skybouncer-applied auto-threadgate (with
    /// `auto_unlock_on_resolve` enabled) are rehydrated at `expires_at_us = now_us` so the
    /// first async maintenance tick resolves them and performs CID-verified auto-unlock.
    pub(super) fn reconcile_storms_on_startup(&self) {
        if !self.config.dogpile_config.enabled {
            return;
        }
        let Ok(active_storms) = self.cache.list_storms(None, true, 200) else {
            return;
        };
        if active_storms.is_empty() {
            return;
        }
        let now_us = monotonic_time_us();
        let ttl_us = u64::try_from(self.config.dogpile_config.storm_mode_ttl.as_micros())
            .unwrap_or(u64::MAX);
        for storm in active_storms {
            let expires_at_us = storm.updated_at_us.saturating_add(ttl_us);
            if expires_at_us <= now_us {
                let needs_auto_unlock = storm.auto_threadgate_applied
                    && storm.threadgate_applied
                    && self
                        .rubric_for(&storm.target_did)
                        .storm_defense
                        .auto_unlock_on_resolve;
                if needs_auto_unlock {
                    self.dogpile_tracker.rehydrate_storm(
                        &storm.target_did,
                        &storm.focal_post_uri,
                        storm.id,
                        storm.severity,
                        storm.updated_at_us,
                        now_us,
                    );
                } else {
                    let _ = self.cache.update_storm_status(
                        Some(&storm.target_did),
                        storm.id,
                        StormStatus::Resolved,
                        Some(now_us),
                    );
                }
            } else {
                self.dogpile_tracker.rehydrate_storm(
                    &storm.target_did,
                    &storm.focal_post_uri,
                    storm.id,
                    storm.severity,
                    storm.updated_at_us,
                    expires_at_us,
                );
            }
        }
    }

    fn flush_storm_maintenance_returning_expired(
        &self,
    ) -> Result<Vec<StormEvent>, SkybouncerError> {
        let now_us = monotonic_time_us();
        let (expired, digests) = self.dogpile_tracker.prune_and_expire(now_us);
        let mut to_auto_unlock = Vec::new();
        for (target_did, _focal_uri, storm_id) in expired {
            if let Ok(Some(storm)) = self.cache.get_storm(storm_id) {
                if storm.auto_threadgate_applied && storm.threadgate_applied {
                    to_auto_unlock.push(storm);
                }
            }
            let _ = self.cache.update_storm_status(
                Some(&target_did),
                storm_id,
                StormStatus::Resolved,
                Some(now_us),
            );
        }
        for digest in digests {
            let _ = self.storm_digest_notifier.send(digest);
        }
        Ok(to_auto_unlock)
    }

    /// Expires stale storms/manual toggles and flushes due Storm Mode bounce digests
    /// synchronously (without performing PDS auto-unlock I/O).
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if resolving expired storms in SQLite fails.
    pub fn flush_storm_maintenance(&self) -> Result<(), SkybouncerError> {
        let _ = self.flush_storm_maintenance_returning_expired()?;
        Ok(())
    }

    /// Expires stale storms/manual toggles, flushes due Storm Mode bounce digests, and
    /// safely auto-unlocks any unmodified Skybouncer-applied threadgates on resolved storms.
    ///
    /// Returns the number of auto-locked threads unlocked on PDS.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if resolving expired storms in SQLite fails.
    pub async fn flush_storm_maintenance_async(&self) -> Result<usize, SkybouncerError> {
        let candidates = self.flush_storm_maintenance_returning_expired()?;
        let mut unlocked = 0usize;
        for storm in candidates {
            if self.try_auto_unlock_storm(&storm).await {
                unlocked = unlocked.saturating_add(1);
            }
        }
        Ok(unlocked)
    }

    /// Safely auto-unlocks a Skybouncer-applied threadgate for `storm` when
    /// `auto_unlock_on_resolve` is enabled and the PDS threadgate CID still matches.
    ///
    /// Returns `true` if a threadgate was removed from PDS.
    pub async fn try_auto_unlock_storm(&self, storm: &StormEvent) -> bool {
        if !storm.auto_threadgate_applied
            || !storm.threadgate_applied
            || storm.focal_post_uri.ends_with("/_mentions")
        {
            return false;
        }
        if !self
            .rubric_for(&storm.target_did)
            .storm_defense
            .auto_unlock_on_resolve
        {
            return false;
        }

        let target_did = storm.target_did.as_str();
        let focal_uri = storm.focal_post_uri.as_str();
        let expected_cid = storm.auto_threadgate_cid.as_deref();

        let res = self
            .with_pds_client_401_retry(target_did, |pds_client| async move {
                remove_threadgate_if_cid_matches(
                    &pds_client,
                    target_did,
                    focal_uri,
                    expected_cid,
                    self.config.dry_run,
                )
                .await
            })
            .await;

        match res {
            Ok(AutoUnlockOutcome::Unlocked) => {
                let _ = self
                    .cache
                    .mark_storm_threadgate_applied(target_did, focal_uri, false);
                true
            }
            Ok(AutoUnlockOutcome::AlreadyAbsent) => {
                let _ = self
                    .cache
                    .mark_storm_threadgate_applied(target_did, focal_uri, false);
                false
            }
            Ok(AutoUnlockOutcome::PreservedUserModified) => {
                let _ = self
                    .cache
                    .mark_storm_threadgate_applied(target_did, focal_uri, true);
                false
            }
            Err(e) => {
                self.stats
                    .errors_encountered
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    storm_id = storm.id,
                    target = %target_did,
                    focal = %focal_uri,
                    error = %e,
                    "Failed to auto-unlock Storm Mode threadgate"
                );
                false
            }
        }
    }

    /// Lists dogpile storm events optionally scoped to `target_did`.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if SQLite querying fails.
    pub fn list_storms_for(
        &self,
        target_did: Option<&str>,
        active_only: bool,
        limit: usize,
    ) -> Result<Vec<StormEvent>, SkybouncerError> {
        self.cache.list_storms(target_did, active_only, limit)
    }

    /// Returns the most recently updated active storm for `target_did`, if any.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if SQLite querying fails.
    pub fn get_latest_active_storm_for(
        &self,
        target_did: &str,
    ) -> Result<Option<StormEvent>, SkybouncerError> {
        self.cache.get_latest_active_storm_for(target_did)
    }

    /// Returns `true` if Storm Mode is currently active for `target_did`.
    #[must_use]
    pub fn is_storm_mode_active(&self, target_did: &str) -> bool {
        self.dogpile_tracker
            .is_storm_mode_active(target_did, monotonic_time_us())
    }

    /// Manually activates or deactivates Storm Mode for `target_did`.
    pub fn set_storm_mode(&self, target_did: &str, enabled: bool) {
        let now_us = monotonic_time_us();
        let cleared = self
            .dogpile_tracker
            .set_manual_storm_mode(target_did, enabled, now_us);
        if !enabled {
            for (_focal_uri, storm_id) in cleared {
                let _ = self.cache.update_storm_status(
                    Some(target_did),
                    storm_id,
                    StormStatus::Resolved,
                    Some(now_us),
                );
            }
            if let Ok(active_rows) = self.cache.list_storms(Some(target_did), true, 200) {
                for row in active_rows {
                    let _ = self.cache.update_storm_status(
                        Some(target_did),
                        row.id,
                        StormStatus::Resolved,
                        Some(now_us),
                    );
                }
            }
            let _ = self.flush_storm_maintenance();
        }
    }

    /// Manually activates or deactivates Storm Mode for `target_did` and, when turning
    /// Storm Mode off, safely auto-unlocks any unmodified Skybouncer-applied threadgates
    /// on resolved storms for `target_did`.
    ///
    /// Returns the number of auto-locked threads unlocked on PDS.
    pub async fn set_storm_mode_async(&self, target_did: &str, enabled: bool) -> usize {
        let active_before = if !enabled {
            self.cache
                .list_storms(Some(target_did), true, 200)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.set_storm_mode(target_did, enabled);
        let mut unlocked = 0usize;
        if !enabled {
            for storm in active_before {
                if self.try_auto_unlock_storm(&storm).await {
                    unlocked = unlocked.saturating_add(1);
                }
            }
        }
        unlocked
    }

    /// Dismisses an active storm by ID (optionally verifying ownership by `target_did`).
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] on cache failure or [`SkybouncerError::Config`]
    /// if a non-admin attempts to dismiss another user's storm.
    pub fn dismiss_storm(
        &self,
        caller_target_did: Option<&str>,
        storm_id: i64,
    ) -> Result<bool, SkybouncerError> {
        let Some(storm) = self.cache.get_storm(storm_id)? else {
            return Ok(false);
        };
        if let Some(required_did) = caller_target_did {
            if storm.target_did != required_did {
                return Err(SkybouncerError::Config(
                    "Access denied: you may only dismiss storms on your own account".to_string(),
                ));
            }
        }
        let now_us = monotonic_time_us();
        let updated = self.cache.update_storm_status(
            Some(&storm.target_did),
            storm_id,
            StormStatus::Dismissed,
            Some(now_us),
        )?;
        if let Some(digest) = self.dogpile_tracker.dismiss_storm(
            &storm.target_did,
            &storm.focal_post_uri,
            storm_id,
            now_us,
        ) {
            let _ = self.storm_digest_notifier.send(digest);
        }
        Ok(updated)
    }

    /// Dismisses an active storm by ID and safely auto-unlocks its Skybouncer-applied
    /// threadgate if `auto_unlock_on_resolve` is enabled and the CID still matches.
    ///
    /// Returns `(dismissed, auto_unlocked)`.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] on cache failure or [`SkybouncerError::Config`]
    /// if a non-admin attempts to dismiss another user's storm.
    pub async fn dismiss_storm_async(
        &self,
        caller_target_did: Option<&str>,
        storm_id: i64,
    ) -> Result<(bool, bool), SkybouncerError> {
        let storm_opt = self.cache.get_storm(storm_id)?;
        let dismissed = self.dismiss_storm(caller_target_did, storm_id)?;
        let auto_unlocked = if dismissed {
            if let Some(storm) = storm_opt {
                self.try_auto_unlock_storm(&storm).await
            } else {
                false
            }
        } else {
            false
        };
        Ok((dismissed, auto_unlocked))
    }

    /// Resolves a user-supplied post AT-URI, Bluesky web URL (including `@handle` URLs),
    /// or bare `rkey` while strictly verifying ownership by `protected_did`.
    async fn resolve_owned_post_uri(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
    ) -> Result<(String, String), SkybouncerError> {
        match parse_owned_post_uri(protected_did, post_uri_or_rkey) {
            Ok(pair) => Ok(pair),
            Err(orig_err) => {
                let trimmed = post_uri_or_rkey.trim();
                if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                    if let Ok(parsed) = url::Url::parse(trimmed) {
                        let segments: Vec<&str> = parsed
                            .path_segments()
                            .map(|s| s.filter(|p| !p.is_empty()).collect())
                            .unwrap_or_default();
                        if segments.len() == 4
                            && segments[0] == "profile"
                            && segments[2] == "post"
                            && !segments[1].starts_with("did:")
                        {
                            let actor = segments[1];
                            let rkey = segments[3];
                            if let Some(resolved_did) = self.resolve_handle(actor).await {
                                let candidate =
                                    format!("at://{resolved_did}/app.bsky.feed.post/{rkey}");
                                return parse_owned_post_uri(protected_did, &candidate);
                            }
                        }
                    }
                }
                Err(orig_err)
            }
        }
    }

    /// Applies an `app.bsky.feed.threadgate` reply lock on `protected_did`'s post.
    ///
    /// Returns `(threadgate_uri, canonical_post_uri)`.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] on ownership violation, OAuth failure, or PDS error.
    pub async fn lock_thread(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
        policy: ThreadgatePolicy,
    ) -> Result<(String, String), SkybouncerError> {
        let (canonical_post_uri, _) = self
            .resolve_owned_post_uri(protected_did, post_uri_or_rkey)
            .await?;
        let tg_uri = self
            .with_pds_client_401_retry(protected_did, |pds_client| {
                let post_uri_ref = canonical_post_uri.as_str();
                async move {
                    apply_threadgate(
                        &pds_client,
                        protected_did,
                        post_uri_ref,
                        policy,
                        self.config.dry_run,
                    )
                    .await
                }
            })
            .await
            .inspect_err(|_| {
                self.stats
                    .errors_encountered
                    .fetch_add(1, Ordering::Relaxed);
            })?;
        self.stats
            .threadgates_applied
            .fetch_add(1, Ordering::Relaxed);
        let _ = self
            .cache
            .mark_storm_threadgate_applied(protected_did, &canonical_post_uri, true);
        Ok((tg_uri, canonical_post_uri))
    }

    /// Removes an `app.bsky.feed.threadgate` reply lock from `protected_did`'s post.
    ///
    /// Returns the canonical post AT-URI.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] on ownership violation, OAuth failure, or PDS error.
    pub async fn unlock_thread(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
    ) -> Result<String, SkybouncerError> {
        let (canonical_post_uri, _) = self
            .resolve_owned_post_uri(protected_did, post_uri_or_rkey)
            .await?;
        self.with_pds_client_401_retry(protected_did, |pds_client| {
            let post_uri_ref = canonical_post_uri.as_str();
            async move {
                remove_threadgate(
                    &pds_client,
                    protected_did,
                    post_uri_ref,
                    self.config.dry_run,
                )
                .await
            }
        })
        .await
        .inspect_err(|_| {
            self.stats
                .errors_encountered
                .fetch_add(1, Ordering::Relaxed);
        })?;
        let _ = self
            .cache
            .mark_storm_threadgate_applied(protected_did, &canonical_post_uri, false);
        Ok(canonical_post_uri)
    }

    /// Automatically applies a reply threadgate on `protected_did`'s post **only if** no
    /// manual threadgate already exists on PDS, persisting the resulting CID so Storm Mode
    /// can safely auto-unlock it when the storm resolves.
    async fn try_auto_lock_thread(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
        policy: ThreadgatePolicy,
    ) -> Result<Option<String>, SkybouncerError> {
        let (canonical_post_uri, _) = self
            .resolve_owned_post_uri(protected_did, post_uri_or_rkey)
            .await?;
        let created = self
            .with_pds_client_401_retry(protected_did, |pds_client| {
                let post_uri_ref = canonical_post_uri.as_str();
                async move {
                    apply_threadgate_if_absent(
                        &pds_client,
                        protected_did,
                        post_uri_ref,
                        policy,
                        self.config.dry_run,
                    )
                    .await
                }
            })
            .await
            .inspect_err(|_| {
                self.stats
                    .errors_encountered
                    .fetch_add(1, Ordering::Relaxed);
            })?;

        match created {
            Some((tg_uri, cid)) => {
                self.stats
                    .threadgates_applied
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.cache.mark_storm_auto_threadgate(
                    protected_did,
                    &canonical_post_uri,
                    Some(&cid),
                );
                Ok(Some(tg_uri))
            }
            None => Ok(None),
        }
    }

    /// Detaches quote-posts (and/or disables all quotes) on `protected_did`'s post via
    /// `app.bsky.feed.postgate`.
    ///
    /// When `qt_uris` is empty/absent and `disable_all_quotes` is `false`, automatically
    /// targets any catalyst quote-post URIs stored on the corresponding storm record.
    /// Returns `(postgate_uri, canonical_post_uri, total_detached_count)`.
    ///
    /// # Errors
    /// Returns [`SkybouncerError`] on ownership violation, missing targets, or PDS error.
    pub async fn detach_quotes(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
        qt_uris: Option<&[String]>,
        disable_all_quotes: bool,
    ) -> Result<(String, String, usize), SkybouncerError> {
        let (pg_uri, canonical_post_uri, total_detached, _newly_added) = self
            .detach_quotes_counting_new(
                protected_did,
                post_uri_or_rkey,
                qt_uris,
                disable_all_quotes,
            )
            .await?;
        Ok((pg_uri, canonical_post_uri, total_detached))
    }

    async fn detach_quotes_counting_new(
        &self,
        protected_did: &str,
        post_uri_or_rkey: &str,
        qt_uris: Option<&[String]>,
        disable_all_quotes: bool,
    ) -> Result<(String, String, usize, usize), SkybouncerError> {
        let (canonical_post_uri, _) = self
            .resolve_owned_post_uri(protected_did, post_uri_or_rkey)
            .await?;

        let mut effective_qts: Vec<String> = qt_uris
            .unwrap_or(&[])
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| {
                crate::matcher::extract_did_for_collection(u, "app.bsky.feed.post").is_some()
                    && u.rsplit('/').next().is_some_and(is_valid_rkey)
            })
            .collect();

        if effective_qts.is_empty() && !disable_all_quotes {
            if let Some(storm) = self
                .cache
                .get_active_storm_by_focal_uri(protected_did, &canonical_post_uri)?
            {
                effective_qts = storm.catalyst_qt_uris;
            } else if let Ok(storms) = self.cache.list_storms(Some(protected_did), false, 20) {
                if let Some(found) = storms
                    .into_iter()
                    .find(|s| s.focal_post_uri == canonical_post_uri)
                {
                    effective_qts = found.catalyst_qt_uris;
                }
            }
        }

        if effective_qts.is_empty() && !disable_all_quotes {
            return Err(SkybouncerError::Config(
                "No catalyst quote-post URIs found for this post; provide qt_uris or enable disable_all_quotes"
                    .to_string(),
            ));
        }

        let (pg_uri, total_detached, newly_added) = self
            .with_pds_client_401_retry(protected_did, |pds_client| {
                let post_uri_ref = canonical_post_uri.as_str();
                let qts_ref = &effective_qts;
                async move {
                    apply_postgate_detach_detailed(
                        &pds_client,
                        protected_did,
                        post_uri_ref,
                        qts_ref,
                        disable_all_quotes,
                        self.config.dry_run,
                    )
                    .await
                }
            })
            .await
            .inspect_err(|_| {
                self.stats
                    .errors_encountered
                    .fetch_add(1, Ordering::Relaxed);
            })?;

        let applied_delta = u64::try_from(newly_added).unwrap_or(0);
        if applied_delta > 0 {
            self.stats
                .postgate_detaches_applied
                .fetch_add(applied_delta, Ordering::Relaxed);
            let _ = self.cache.increment_storm_postgate_detaches(
                protected_did,
                &canonical_post_uri,
                applied_delta,
            );
        }

        Ok((pg_uri, canonical_post_uri, total_detached, newly_added))
    }
}
