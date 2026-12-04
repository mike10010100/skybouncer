//! Live 24/7 firehose daemon orchestration.
//!
//! Extracted from `src/main.rs` so the daemon startup/telemetry logic is exercised by
//! tests. The public [`run`] takes an external [`CancellationToken`] so callers (and
//! tests) can drive graceful shutdown deterministically.

use std::time::Duration;

use crate::engine::{SkybouncerConfig, SkybouncerEngine, DEFAULT_MAINTENANCE_INTERVAL};
use crate::error::SkybouncerError;
use crate::stream::{run_jetstream_streamer, StreamConfig, DEFAULT_JETSTREAM_ENDPOINT};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// Executes the live 24/7 firehose streamer and moderation daemon.
/// Cold-start hydration: pre-seeds the follow graph (with real rkeys when available,
/// else DIDs) and incoming followers for each protected DID via the AppView enricher.
///
/// Best-effort: empty responses are skipped. Returns the total number of relationships
/// hydrated across all protected DIDs.
pub async fn hydrate_cold_start(
    engine: &SkybouncerEngine,
    enricher: &crate::enricher::AppViewContextEnricher,
    protected_dids: &std::collections::HashSet<String>,
) -> usize {
    let cancel = CancellationToken::new();
    hydrate_cold_start_with_cancel(engine, enricher, protected_dids, &cancel).await
}

/// Cancellable, bounded-concurrency cold-start hydration.
pub async fn hydrate_cold_start_with_cancel(
    engine: &SkybouncerEngine,
    enricher: &crate::enricher::AppViewContextEnricher,
    protected_dids: &std::collections::HashSet<String>,
    cancel: &CancellationToken,
) -> usize {
    use futures_util::stream::{self, StreamExt};

    let mut all_dids = protected_dids.clone();
    all_dids.extend(engine.protected_dids());
    if let Ok(tenants) = engine.tenant_registry().list_summaries() {
        for t in tenants {
            if t.is_active {
                all_dids.insert(t.did);
            }
        }
    }

    let dids: Vec<String> = all_dids.into_iter().collect();
    let counts: Vec<usize> = stream::iter(dids)
        .map(|did| async move {
            if cancel.is_cancelled() {
                return 0;
            }
            let mut local = 0usize;
            let follow_records = enricher.fetch_follow_records(&did, 100).await;
            if !follow_records.is_empty() {
                local = local.saturating_add(engine.hydrate_follow_records(&did, follow_records));
            } else if !cancel.is_cancelled() {
                let follows = enricher.fetch_follows(&did, 100).await;
                if !follows.is_empty() {
                    local = local.saturating_add(engine.hydrate_follows(&did, follows));
                }
            }
            if !cancel.is_cancelled() {
                let followers = enricher.fetch_followers(&did, 100).await;
                if !followers.is_empty() {
                    local = local.saturating_add(engine.hydrate_followers(&did, followers));
                }
            }
            local
        })
        .buffer_unordered(4)
        .collect()
        .await;

    counts
        .into_iter()
        .fold(0usize, |acc, n| acc.saturating_add(n))
}

/// Provisions (or verifies) the moderation list + listblock on the sovereign PDS for every
/// configured protected DID and enrolled tenant, and reconciles the sovereign rubric.
///
/// Returns the number of DIDs successfully provisioned.
pub async fn provision_pds_resources(
    engine: &SkybouncerEngine,
    protected_dids: &std::collections::HashSet<String>,
) -> usize {
    let mut all_dids = protected_dids.clone();
    if let Ok(tenants) = engine.tenant_registry().list_summaries() {
        for t in tenants {
            if t.is_active && t.has_session {
                all_dids.insert(t.did);
            }
        }
    }

    let mut provisioned = 0;
    for did in &all_dids {
        if engine
            .tenant_registry()
            .is_reauth_required(did)
            .unwrap_or(false)
        {
            continue;
        }
        match engine.ensure_mod_list(did).await {
            Ok(list_uri) => {
                provisioned += 1;
                if let Err(e) = engine.ensure_list_blocked(did, &list_uri).await {
                    warn!(did = %did, error = %e, "Could not verify auto-blocking listblock on PDS");
                }
            }
            Err(e) => {
                warn!(did = %did, error = %e, "Could not verify moderation list on PDS");
            }
        }

        if engine
            .tenant_registry()
            .is_reauth_required(did)
            .unwrap_or(false)
        {
            continue;
        }
        match engine.sync_sovereign_config(did).await {
            Ok(Some(pds_rubric)) => {
                info!(did = %did, prompt = %pds_rubric.prompt, "Synchronized sovereign rules from PDS repo");
            }
            Ok(None) => {
                if let Err(e) = engine.publish_sovereign_config(did).await {
                    warn!(did = %did, error = %e, "Could not publish initial sovereign rules to PDS");
                }
            }
            Err(e) => {
                warn!(did = %did, error = %e, "Could not sync sovereign config from PDS");
            }
        }

        if !engine
            .tenant_registry()
            .is_reauth_required(did)
            .unwrap_or(false)
        {
            if let Err(e) = engine.hydrate_blocks_from_pds(did).await {
                warn!(did = %did, error = %e, "Could not hydrate direct block records from PDS");
            }
        }
    }
    provisioned
}

/// Resolved DM bot credentials and polling interval loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotEnvSettings {
    /// Optional Bluesky bot handle (`BOT_HANDLE` / `BOT_IDENTIFIER`).
    pub bot_handle: Option<String>,
    /// Optional App Password (`BOT_APP_PASSWORD` / `BLUESKY_APP_PASSWORD`).
    pub bot_password: Option<String>,
    /// PDS endpoint (`PDS_ENDPOINT` / `SKYBOUNCER_PDS_URL`).
    pub pds_endpoint: String,
    /// Chat service endpoint (`CHAT_ENDPOINT`).
    pub chat_endpoint: String,
    /// Optional explicit chat token (`CHAT_ACCESS_TOKEN` only — never `PDS_ACCESS_TOKEN`).
    pub chat_token: Option<String>,
    /// Optional explicit bot DID (`BOT_DID` only — never inferred from `protected_dids`).
    pub bot_did: Option<String>,
    /// Polling interval (`CHAT_POLL_INTERVAL_SECS` / `SKYBOUNCER_CHAT_POLL_INTERVAL_SECS`).
    pub poll_interval: Duration,
}

impl BotEnvSettings {
    /// Loads DM bot environment settings without falling back to `PDS_ACCESS_TOKEN` or
    /// arbitrary `protected_dids`.
    #[must_use]
    pub fn from_env() -> Self {
        let bot_handle = crate::env::var(&["BOT_HANDLE", "BOT_IDENTIFIER"]);
        let bot_password = crate::env::var(&["BOT_APP_PASSWORD", "BLUESKY_APP_PASSWORD"])
            .filter(|p| !p.contains("xxxx"));
        let pds_endpoint = crate::env::var_or(
            &["PDS_ENDPOINT", "SKYBOUNCER_PDS_URL"],
            "https://bsky.social",
        );
        let chat_endpoint = crate::env::var_or(&["CHAT_ENDPOINT"], crate::DEFAULT_CHAT_ENDPOINT);
        let chat_token = crate::env::var(&["CHAT_ACCESS_TOKEN"]).filter(|t| !t.contains("xxxx"));
        let bot_did = crate::env::var(&["BOT_DID"])
            .filter(|d| !d.contains("example") && !d.contains("skybouncerbotdid"));
        let poll_secs = crate::env::parsed_or(
            &[
                "CHAT_POLL_INTERVAL_SECS",
                "SKYBOUNCER_CHAT_POLL_INTERVAL_SECS",
            ],
            crate::DEFAULT_BOT_POLL_INTERVAL.as_secs(),
        )
        .max(1);
        Self {
            bot_handle,
            bot_password,
            pds_endpoint,
            chat_endpoint,
            chat_token,
            bot_did,
            poll_interval: Duration::from_secs(poll_secs),
        }
    }
}

/// Resolves an optional ATProto DM bot client from the provided credentials/token.
///
/// Prefers App-Password login (handle + password); otherwise falls back to a bearer
/// token + DID. Returns `None` when neither is fully configured or authentication fails.
pub async fn resolve_bot_client(
    bot_handle: Option<String>,
    bot_password: Option<String>,
    pds_endpoint: &str,
    chat_endpoint: &str,
    chat_token: Option<String>,
    bot_did: Option<String>,
) -> Option<(crate::ChatClient, String)> {
    if let (Some(handle), Some(pass)) = (bot_handle, bot_password) {
        info!(handle = %handle, "Authenticating ATProto DM bot via App Password...");
        match crate::ChatClient::login_with_app_password(
            pds_endpoint,
            chat_endpoint,
            &handle,
            &pass,
        )
        .await
        {
            Ok((client, resolved_did)) => {
                let resolved_chat_url = client.base_url().await;
                info!(
                    did = %resolved_did,
                    chat_endpoint = %resolved_chat_url,
                    "ATProto DM bot authenticated successfully"
                );
                Some((client, resolved_did))
            }
            Err(e) => {
                error!(error = %e, "Failed to authenticate bot with App Password");
                None
            }
        }
    } else if let (Some(token), Some(did)) = (chat_token, bot_did) {
        match crate::ChatClient::new(chat_endpoint, token) {
            Ok(c) => Some((c, did)),
            Err(e) => {
                error!(error = %e, "Failed to initialize ChatClient from token");
                None
            }
        }
    } else {
        None
    }
}

/// Runs the live 24/7 Jetstream firehose moderation daemon until `cancel` is triggered.
///
/// Performs startup logging, engine construction, cold-start hydration, PDS provisioning
/// (skipped in shadow mode), background task supervision (engine pipeline, streamer,
/// maintenance, optional DM bot), then graceful drain and final telemetry.
///
/// # Errors
/// Returns [`SkybouncerError`] if configuration loading or engine construction fails.
pub async fn run(args: &[String], cancel: CancellationToken) -> Result<(), SkybouncerError> {
    // Initialize structured tracing subscriber
    crate::env::init_tracing();

    info!("🛡️ Starting Skybouncer v{}", env!("CARGO_PKG_VERSION"));
    info!("   Sovereign, Rule-Driven Auto-Moderation & Bouncer Service for ATProto & Bluesky");

    // Load engine configuration from environment variables
    let mut config = match SkybouncerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            error!(
                error = %e,
                "Failed to load Skybouncer configuration from environment"
            );
            return Err(e);
        }
    };

    // Override or augment from CLI arguments (logic tested in `cli::apply_daemon_overrides`).
    crate::cli::apply_daemon_overrides(&mut config, args)?;

    if config.dry_run {
        info!("╔══════════════════════════════════════════════════════════════════════════════╗");
        info!("║  🛡️  SHADOW MODE ACTIVE (--dry-run)                                         ║");
        info!("║  Streaming real-time Jetstream firehose and running live AI evaluations.    ║");
        info!("║  All remote PDS modlist mutations will be simulated with ZERO writes!       ║");
        info!("╚══════════════════════════════════════════════════════════════════════════════╝");
    }

    for line in crate::cli::format_startup_summary(&config).lines() {
        if line.starts_with('⚠') {
            warn!("{line}");
        } else {
            info!("{line}");
        }
    }

    // Build the unified Skybouncer engine with context enricher
    let enricher = std::sync::Arc::new(crate::enricher::AppViewContextEnricher::from_env());

    let engine = match SkybouncerEngine::builder(config.clone())
        .with_enricher(enricher.clone())
        .build()
    {
        Ok(eng) => eng,
        Err(e) => {
            error!(error = %e, "Failed to initialize Skybouncer engine");
            return Err(e);
        }
    };

    // Initialize Web / OAuth configuration early for background token auto-refreshes,
    // binding a persistent ES256 confidential client key (`private_key_jwt`) stored in SQLite.
    let web_config = crate::web::WebServerConfig::from_env();
    let client_key = match engine.tenant_registry().load_or_create_oauth_client_key() {
        Ok(key) => {
            info!(
                kid = %key.jwk_thumbprint(),
                "🔐 Loaded persistent ES256 confidential OAuth client key (private_key_jwt)"
            );
            Some(key)
        }
        Err(e) => {
            warn!(
                error = %e,
                "Could not load persistent OAuth client key; falling back to public client mode"
            );
            None
        }
    };
    let (oauth_client, _) = crate::web::build_oauth_client_with_key(&web_config, client_key);
    if let Some(ref oc) = oauth_client {
        info!(
            "🔑 ATProto OAuth client initialized for automatic background session token refreshes"
        );
        engine.set_oauth_client(std::sync::Arc::clone(oc));
    }

    // Background task supervision (cancellation token supplied by the caller).
    let mut join_set = JoinSet::new();

    // Start Sovereign Web Dashboard early so OAuth endpoints (e.g. client-metadata.json)
    // are actively reachable when PDS authorization servers verify OAuth client metadata
    let web_enabled = crate::env::bool_or(&["WEB_ENABLED", "SKYBOUNCER_WEB_ENABLED"], false);
    // Mirror the historical check: a set-but-empty PORT still counts as configured.
    let port_configured = std::env::var("PORT").is_ok() || std::env::var("SKYBOUNCER_PORT").is_ok();

    if web_enabled || port_configured {
        let web_port = web_config.port;
        let engine_web = std::sync::Arc::new(engine.clone());
        let cancel_web = cancel.clone();
        let web_cfg = web_config.clone();

        join_set.spawn(async move {
            if let Err(e) = crate::web::run_web_server(web_cfg, engine_web, cancel_web).await {
                error!(
                    error = %e,
                    "Sovereign web dashboard server encountered error"
                );
            }
            Ok(Default::default())
        });
        info!(
            port = web_port,
            "🌐 Sovereign Web Dashboard server activated"
        );
        // Allow TCP listener to bind before performing remote PDS verifications
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    } else {
        info!("ℹ️ Sovereign Web Dashboard disabled (WEB_ENABLED / PORT not configured)");
    }

    // Cold-start follow graph hydration via public AppView.
    let hydrated =
        hydrate_cold_start_with_cancel(&engine, &enricher, &config.protected_dids, &cancel).await;
    info!(
        count = hydrated,
        "Cold-start follow graph hydration complete"
    );

    // Ensure moderation list and listblock exist on PDS (skipped in shadow mode).
    if !config.dry_run {
        let provisioned = provision_pds_resources(&engine, &config.protected_dids).await;
        info!(
            count = provisioned,
            "Sovereign PDS resource provisioning complete"
        );
    } else if config.dry_run {
        info!("🛡️ Shadow mode active: skipping remote PDS moderation list verification");
    }

    // Event channel connecting Jetstream streamer to engine pipeline
    let (tx, rx) = mpsc::channel(config.channel_capacity);

    // Spawn engine processing loop
    let engine_clone = engine.clone();
    let cancel_engine = cancel.clone();
    join_set.spawn(async move {
        match engine_clone.run(rx, cancel_engine).await {
            Ok(stats) => Ok(stats),
            Err(e) => {
                error!(error = %e, "Engine processing loop error");
                Err(e)
            }
        }
    });

    // Spawn Jetstream firehose streamer
    let jetstream_url = crate::env::var_or(
        &["JETSTREAM_ENDPOINT", "SKYBOUNCER_JETSTREAM_URL"],
        DEFAULT_JETSTREAM_ENDPOINT,
    );
    let read_timeout_secs = crate::env::parsed_or(
        &[
            "JETSTREAM_READ_TIMEOUT_SECS",
            "SKYBOUNCER_JETSTREAM_READ_TIMEOUT_SECS",
        ],
        crate::stream::DEFAULT_READ_TIMEOUT.as_secs(),
    );
    let persisted_cursor = engine
        .stats()
        .last_cursor_us
        .load(std::sync::atomic::Ordering::Relaxed);
    let initial_cursor = crate::env::parsed_or(
        &["JETSTREAM_CURSOR", "SKYBOUNCER_JETSTREAM_CURSOR"],
        persisted_cursor,
    );
    let resume_cursor =
        crate::stream::resolve_resume_cursor(initial_cursor, crate::time::current_time_us());
    if let Some(c) = resume_cursor {
        info!(
            cursor_us = c,
            "Resuming Jetstream firehose from persisted cursor"
        );
    }
    let stream_config = StreamConfig::new(jetstream_url)
        .with_read_timeout(Duration::from_secs(read_timeout_secs))
        .with_cursor(resume_cursor.unwrap_or(0));
    let cancel_stream = cancel.clone();
    join_set.spawn(async move {
        if let Err(e) = run_jetstream_streamer(stream_config, tx, cancel_stream).await {
            error!(error = %e, "Jetstream streamer error");
        }
        Ok(Default::default())
    });

    // Spawn periodic cache maintenance
    let engine_maint = engine.clone();
    let cancel_maint = cancel.clone();
    join_set.spawn(async move {
        let _ = engine_maint
            .run_maintenance(DEFAULT_MAINTENANCE_INTERVAL, cancel_maint)
            .await;
        Ok(Default::default())
    });

    // Optional ATProto DM Bot worker
    let bot_env = BotEnvSettings::from_env();

    let bot_client_and_did = resolve_bot_client(
        bot_env.bot_handle,
        bot_env.bot_password,
        &bot_env.pds_endpoint,
        &bot_env.chat_endpoint,
        bot_env.chat_token,
        bot_env.bot_did,
    )
    .await;

    if let Some((chat_client, did)) = bot_client_and_did {
        let public_url = web_config.public_url.clone();
        let handler = crate::BotCommandHandler::new(std::sync::Arc::new(engine.clone()), did)
            .with_public_url(web_config.public_url);
        let poller_client = chat_client.clone();
        let cancel_bot = cancel.clone();
        let poll_interval = bot_env.poll_interval;
        join_set.spawn(async move {
            if let Err(e) =
                crate::run_bot_poller(poller_client, handler, poll_interval, cancel_bot).await
            {
                error!(error = %e, "ATProto DM bot worker encountered error");
            }
            Ok(Default::default())
        });
        info!("🤖 ATProto DM bot poller activated");

        // Spawn proactive ATProto DM bounce alert dispatcher
        let bounce_rx = engine.subscribe_bounces();
        let alert_client = chat_client.clone();
        let cancel_alerts = cancel.clone();
        join_set.spawn(async move {
            if let Err(e) =
                crate::run_bounce_alert_dispatcher(alert_client, bounce_rx, cancel_alerts).await
            {
                error!(
                    error = %e,
                    "ATProto DM bounce alert dispatcher encountered error"
                );
            }
            Ok(Default::default())
        });
        info!("📢 Proactive ATProto DM bounce alert dispatcher activated");

        // Spawn proactive ATProto DM re-authentication alert dispatcher
        let reauth_rx = engine.subscribe_reauth_alerts();
        let reauth_client = chat_client.clone();
        let reauth_registry = std::sync::Arc::clone(engine.tenant_registry());
        let cancel_reauth = cancel.clone();
        join_set.spawn(async move {
            if let Err(e) = crate::run_reauth_alert_dispatcher(
                reauth_client,
                reauth_registry,
                reauth_rx,
                public_url,
                cancel_reauth,
            )
            .await
            {
                error!(
                    error = %e,
                    "ATProto DM re-authentication alert dispatcher encountered error"
                );
            }
            Ok(Default::default())
        });
        info!("🔑 Proactive ATProto DM re-authentication alert dispatcher activated");

        // Spawn proactive ATProto DM dogpile storm alert dispatcher
        let storm_rx = engine.subscribe_storm_alerts();
        let storm_client = chat_client.clone();
        let cancel_storm = cancel.clone();
        join_set.spawn(async move {
            if let Err(e) =
                crate::run_storm_alert_dispatcher(storm_client, storm_rx, cancel_storm).await
            {
                error!(
                    error = %e,
                    "ATProto DM storm alert dispatcher encountered error"
                );
            }
            Ok(Default::default())
        });
        info!("⛈️ Proactive ATProto DM dogpile storm alert dispatcher activated");

        // Spawn proactive ATProto DM Storm Mode digest dispatcher
        let digest_rx = engine.subscribe_storm_digests();
        let digest_client = chat_client;
        let cancel_digest = cancel.clone();
        join_set.spawn(async move {
            if let Err(e) =
                crate::run_storm_digest_dispatcher(digest_client, digest_rx, cancel_digest).await
            {
                error!(
                    error = %e,
                    "ATProto DM storm digest dispatcher encountered error"
                );
            }
            Ok(Default::default())
        });
        info!("📦 Proactive ATProto DM Storm Mode digest dispatcher activated");
    } else {
        info!("ℹ️ ATProto DM bot disabled (BOT_APP_PASSWORD / CHAT_ACCESS_TOKEN not configured)");
    }

    info!("🚀 Skybouncer is running! Press Ctrl+C to stop.");

    #[cfg(unix)]
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(error = %e, "Failed to register SIGTERM signal handler");
            None
        }
    };
    #[cfg(unix)]
    let sigterm_fut = async {
        if let Some(ref mut s) = sigterm {
            s.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let sigterm_fut = std::future::pending::<()>();

    // Await shutdown signal or unexpected critical task exit
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received shutdown signal (Ctrl+C); initiating graceful shutdown...");
        }
        _ = sigterm_fut => {
            info!("Received SIGTERM; initiating graceful shutdown...");
        }
        _ = cancel.cancelled() => {
            info!("Cancellation token triggered; initiating graceful shutdown...");
        }
        Some(task_res) = join_set.join_next() => {
            match task_res {
                Ok(Ok(_)) => {
                    warn!("Background daemon task exited unexpectedly; initiating graceful shutdown...");
                }
                Ok(Err(e)) => {
                    error!(error = %e, "Background daemon task failed; initiating graceful shutdown...");
                }
                Err(e) => {
                    error!(error = %e, "Background daemon task panicked; initiating graceful shutdown...");
                }
            }
        }
    }

    // Graceful drain and shutdown
    cancel.cancel();
    let shutdown_timeout = Duration::from_secs(20);
    let _ = SkybouncerEngine::drain_and_shutdown(&mut join_set, &cancel, shutdown_timeout).await;

    // Persist cumulative telemetry counters so dashboard KPIs survive restarts
    if let Err(e) = engine.persist_stats() {
        warn!(error = %e, "Failed to persist dashboard telemetry counters during shutdown");
    }

    // Truncate SQLite WAL cleanly on exit
    if let Err(e) = engine.cache().checkpoint_wal_truncate() {
        warn!(error = %e, "Failed to checkpoint SQLite WAL during shutdown");
    }

    // Output final operational telemetry
    let stats = engine.stats().snapshot();
    info!("{}", crate::cli::format_final_telemetry(&stats));

    info!("🛡️ Skybouncer daemon exited cleanly.");
    Ok(())
}
