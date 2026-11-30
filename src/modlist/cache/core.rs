use super::*;

const CACHE_SCHEMA_VERSION: u16 = 2;

struct ImmediateTxGuard<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTxGuard<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, SkybouncerError> {
        conn.execute_batch("BEGIN IMMEDIATE;").map_err(|e| {
            SkybouncerError::Database(format!("Failed to start migration transaction: {e}"))
        })?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), SkybouncerError> {
        self.conn.execute_batch("COMMIT;").map_err(|e| {
            SkybouncerError::Database(format!("Failed to commit migration transaction: {e}"))
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTxGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, SkybouncerError> {
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

impl DeduplicationCache {
    /// Opens or creates a persistent SQLite cache database at the specified filesystem path.
    ///
    /// Configures WAL mode, normal synchronous durability, a 5000ms busy timeout,
    /// in-memory temporary storage, and foreign key constraints.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if directory creation or SQLite initialization fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SkybouncerError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SkybouncerError::Database(format!("Failed to create database directory: {e}"))
                })?;
            }
        }

        let conn = Connection::open(path).map_err(|e| {
            SkybouncerError::Database(format!("Failed to open SQLite database: {e}"))
        })?;

        Self::apply_pragmas(&conn, 5000)?;
        Self::init_schema(&conn)?;
        crate::crypto::set_sqlite_file_permissions(path);

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an isolated in-memory SQLite cache database (ideal for unit testing).
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, SkybouncerError> {
        let conn = Connection::open_in_memory().map_err(|e| {
            SkybouncerError::Database(format!("Failed to open in-memory SQLite: {e}"))
        })?;

        Self::apply_pragmas(&conn, 5000)?;
        Self::init_schema(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns a shared reference to the underlying SQLite connection mutex.
    #[must_use]
    pub fn connection(&self) -> Arc<Mutex<Connection>> {
        Arc::clone(&self.conn)
    }

    /// Executes a lightweight SQLite liveness probe (`SELECT 1 FROM mod_list_config LIMIT 1`)
    /// to verify database connectivity and schema readability.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if the SQLite probe fails.
    pub fn health_check(&self) -> Result<(), SkybouncerError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare_cached("SELECT 1 FROM mod_list_config LIMIT 1;")?;
        let _: Option<i64> = stmt.query_row([], |row| row.get(0)).optional()?;
        Ok(())
    }

    pub(super) fn apply_pragmas(
        conn: &Connection,
        busy_timeout_ms: u32,
    ) -> Result<(), SkybouncerError> {
        crate::util::apply_common_pragmas(conn, busy_timeout_ms)?;
        conn.pragma_update(None, "temp_store", "MEMORY")
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to set temp_store MEMORY: {e}"))
            })?;
        conn.pragma_update(None, "mmap_size", 268_435_456_i64)
            .map_err(|e| SkybouncerError::Database(format!("Failed to set mmap_size: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "OFF")
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to set foreign_keys OFF: {e}"))
            })?;
        Ok(())
    }

    pub(super) fn init_schema(conn: &Connection) -> Result<(), SkybouncerError> {
        let uv: i32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let (tenant_ver, cache_ver) = crate::util::unpack_schema_versions(uv);
        if cache_ver >= CACHE_SCHEMA_VERSION {
            conn.pragma_update(None, "foreign_keys", "ON")
                .map_err(|e| {
                    SkybouncerError::Database(format!("Failed to set foreign_keys ON: {e}"))
                })?;
            return Ok(());
        }

        // `PRAGMA foreign_keys` cannot be modified inside a SQLite transaction.
        conn.pragma_update(None, "foreign_keys", "OFF")
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to set foreign_keys OFF: {e}"))
            })?;

        let migration_res = Self::run_v1_migration(conn, tenant_ver);

        let restore_fk = conn
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| SkybouncerError::Database(format!("Failed to set foreign_keys ON: {e}")));

        migration_res?;
        restore_fk
    }

    fn run_v1_migration(conn: &Connection, tenant_ver: u16) -> Result<(), SkybouncerError> {
        let tx = ImmediateTxGuard::begin(conn)?;

        // 1. Base tables
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS mod_list_config (
                user_did TEXT PRIMARY KEY,
                list_uri TEXT NOT NULL,
                list_cid TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bounced_users (
                subject_did TEXT NOT NULL,
                listitem_uri TEXT NOT NULL,
                listitem_rkey TEXT NOT NULL,
                listitem_cid TEXT NOT NULL,
                category TEXT NOT NULL,
                confidence REAL NOT NULL,
                reason TEXT NOT NULL,
                post_uri TEXT NOT NULL,
                bounced_at INTEGER NOT NULL,
                protected_did TEXT NOT NULL DEFAULT '',
                post_text TEXT NOT NULL DEFAULT '',
                expires_at INTEGER,
                reply_to_uri TEXT,
                PRIMARY KEY (protected_did, subject_did)
            );

            CREATE TABLE IF NOT EXISTS bounce_history (
                protected_did TEXT NOT NULL DEFAULT '',
                subject_did TEXT NOT NULL,
                category TEXT NOT NULL,
                confidence REAL NOT NULL,
                reason TEXT NOT NULL,
                post_uri TEXT NOT NULL,
                post_text TEXT NOT NULL DEFAULT '',
                reply_to_uri TEXT,
                archived_at INTEGER NOT NULL,
                PRIMARY KEY (protected_did, subject_did)
            );

            CREATE TABLE IF NOT EXISTS bounced_user_rkeys (
                protected_did TEXT NOT NULL DEFAULT '',
                subject_did TEXT NOT NULL,
                listitem_rkey TEXT NOT NULL,
                listitem_uri TEXT NOT NULL,
                listitem_cid TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (protected_did, listitem_rkey)
            );

            CREATE TABLE IF NOT EXISTS evaluation_cache (
                cache_key TEXT PRIMARY KEY,
                author_did TEXT NOT NULL,
                verdict_json TEXT NOT NULL,
                evaluated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS listblock_cache (
                user_did TEXT PRIMARY KEY,
                list_uri TEXT NOT NULL,
                blocked_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS evaluation_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_us INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT 'live',
                post_uri TEXT NOT NULL,
                post_text TEXT NOT NULL DEFAULT '',
                author_did TEXT NOT NULL,
                author_handle TEXT NOT NULL DEFAULT '',
                target_did TEXT NOT NULL,
                target_handle TEXT NOT NULL DEFAULT '',
                has_images INTEGER NOT NULL DEFAULT 0,
                primary_model TEXT NOT NULL,
                primary_action TEXT NOT NULL,
                primary_confidence REAL NOT NULL,
                primary_category TEXT NOT NULL DEFAULT '',
                primary_reason TEXT NOT NULL DEFAULT '',
                escalated INTEGER NOT NULL DEFAULT 0,
                escalation_reason TEXT,
                fallback_model TEXT,
                fallback_action TEXT,
                fallback_confidence REAL,
                fallback_category TEXT,
                fallback_reason TEXT,
                final_action TEXT NOT NULL,
                final_confidence REAL NOT NULL,
                outcome TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS allowlist (
                protected_did TEXT NOT NULL,
                subject_did TEXT NOT NULL,
                reason TEXT,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (protected_did, subject_did)
            );

            CREATE TABLE IF NOT EXISTS did_handles (
                did TEXT PRIMARY KEY,
                handle TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                handle_verified INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS dashboard_stats (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                snapshot_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dogpile_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_did TEXT NOT NULL,
                target_handle TEXT,
                focal_post_uri TEXT NOT NULL,
                focal_post_snippet TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                severity TEXT NOT NULL DEFAULT 'elevated',
                started_at_us INTEGER NOT NULL,
                updated_at_us INTEGER NOT NULL,
                resolved_at_us INTEGER,
                metrics_json TEXT NOT NULL,
                catalyst_json TEXT,
                catalyst_qt_uris_json TEXT NOT NULL DEFAULT '[]',
                stance_json TEXT,
                bounces_during_storm INTEGER NOT NULL DEFAULT 0,
                threadgate_applied INTEGER NOT NULL DEFAULT 0,
                auto_threadgate_applied INTEGER NOT NULL DEFAULT 0,
                auto_threadgate_cid TEXT,
                postgate_detaches_applied INTEGER NOT NULL DEFAULT 0
            );
            ",
        )
        .map_err(|e| {
            SkybouncerError::Database(format!("Failed to initialize base cache schema: {e}"))
        })?;

        // 2. Ensure backward-compatible columns exist on legacy tables BEFORE creating indexes on them
        let alter_migrations: &[(&str, &str, &str)] = &[
            (
                "bounced_users",
                "protected_did",
                "ALTER TABLE bounced_users ADD COLUMN protected_did TEXT NOT NULL DEFAULT '';",
            ),
            (
                "bounced_users",
                "post_text",
                "ALTER TABLE bounced_users ADD COLUMN post_text TEXT NOT NULL DEFAULT '';",
            ),
            (
                "bounced_user_rkeys",
                "protected_did",
                "ALTER TABLE bounced_user_rkeys ADD COLUMN protected_did TEXT NOT NULL DEFAULT '';",
            ),
            (
                "evaluation_log",
                "source",
                "ALTER TABLE evaluation_log ADD COLUMN source TEXT NOT NULL DEFAULT 'live';",
            ),
            (
                "bounced_users",
                "expires_at",
                "ALTER TABLE bounced_users ADD COLUMN expires_at INTEGER;",
            ),
            (
                "bounced_users",
                "reply_to_uri",
                "ALTER TABLE bounced_users ADD COLUMN reply_to_uri TEXT;",
            ),
            (
                "did_handles",
                "handle_verified",
                "ALTER TABLE did_handles ADD COLUMN handle_verified INTEGER NOT NULL DEFAULT 0;",
            ),
            (
                "dogpile_events",
                "auto_threadgate_applied",
                "ALTER TABLE dogpile_events ADD COLUMN auto_threadgate_applied INTEGER NOT NULL DEFAULT 0;",
            ),
            (
                "dogpile_events",
                "auto_threadgate_cid",
                "ALTER TABLE dogpile_events ADD COLUMN auto_threadgate_cid TEXT;",
            ),
        ];
        for &(table, col, sql) in alter_migrations {
            if !column_exists(conn, table, col)? {
                conn.execute(sql, [])?;
            }
        }

        // 3. Migrate legacy bounced_users table from single-column PK (subject_did) to composite PK (protected_did, subject_did)
        let needs_pk_migration: bool = {
            let mut stmt = conn.prepare("PRAGMA table_info(bounced_users);")?;
            let mut pk_count = 0;
            let mut subject_is_pk = false;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                let pk: i64 = row.get(5)?;
                if pk > 0 {
                    pk_count += 1;
                    if name == "subject_did" {
                        subject_is_pk = true;
                    }
                }
            }
            pk_count == 1 && subject_is_pk
        };

        if needs_pk_migration {
            conn.execute_batch(
                "
                CREATE TABLE bounced_users_v2 (
                    subject_did TEXT NOT NULL,
                    listitem_uri TEXT NOT NULL,
                    listitem_rkey TEXT NOT NULL,
                    listitem_cid TEXT NOT NULL,
                    category TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    reason TEXT NOT NULL,
                    post_uri TEXT NOT NULL,
                    bounced_at INTEGER NOT NULL,
                    protected_did TEXT NOT NULL DEFAULT '',
                    post_text TEXT NOT NULL DEFAULT '',
                    expires_at INTEGER,
                    reply_to_uri TEXT,
                    PRIMARY KEY (protected_did, subject_did)
                );
                INSERT OR IGNORE INTO bounced_users_v2
                    SELECT subject_did, listitem_uri, listitem_rkey, listitem_cid,
                           category, confidence, reason, post_uri, bounced_at,
                           COALESCE(protected_did, ''), COALESCE(post_text, ''), expires_at,
                           reply_to_uri
                    FROM bounced_users;
                DROP TABLE bounced_users;
                ALTER TABLE bounced_users_v2 RENAME TO bounced_users;
                ",
            )
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to migrate bounced_users PK: {e}"))
            })?;
        }

        // 3.5. Migrate legacy bounced_user_rkeys table if it has a foreign key referencing
        // bounced_users OR uses the legacy single-column PK (listitem_rkey).
        let has_legacy_rkeys_fk: bool = {
            let mut stmt = conn.prepare("PRAGMA foreign_key_list(bounced_user_rkeys);")?;
            let mut rows = stmt.query([])?;
            let mut found = false;
            while let Some(row) = rows.next()? {
                let table: String = row.get(2)?;
                if table == "bounced_users" {
                    found = true;
                    break;
                }
            }
            found
        };

        let needs_rkeys_pk_migration: bool = {
            let mut stmt = conn.prepare("PRAGMA table_info(bounced_user_rkeys);")?;
            let mut pk_count = 0;
            let mut rkey_is_pk = false;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                let pk: i64 = row.get(5)?;
                if pk > 0 {
                    pk_count += 1;
                    if name == "listitem_rkey" {
                        rkey_is_pk = true;
                    }
                }
            }
            pk_count == 1 && rkey_is_pk
        };

        if has_legacy_rkeys_fk || needs_rkeys_pk_migration {
            conn.execute_batch(
                "
                CREATE TABLE bounced_user_rkeys_v2 (
                    protected_did TEXT NOT NULL DEFAULT '',
                    subject_did TEXT NOT NULL,
                    listitem_rkey TEXT NOT NULL,
                    listitem_uri TEXT NOT NULL,
                    listitem_cid TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (protected_did, listitem_rkey)
                );
                INSERT OR IGNORE INTO bounced_user_rkeys_v2 (protected_did, subject_did, listitem_rkey, listitem_uri, listitem_cid, created_at)
                    SELECT COALESCE(protected_did, ''), subject_did, listitem_rkey, listitem_uri, listitem_cid, created_at FROM bounced_user_rkeys;
                DROP TABLE bounced_user_rkeys;
                ALTER TABLE bounced_user_rkeys_v2 RENAME TO bounced_user_rkeys;
                ",
            )
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to migrate bounced_user_rkeys PK/FK: {e}"))
            })?;
        }

        // 4. Dependent indexes, redundant index cleanup, and backfills
        conn.execute_batch(
            "
            DROP INDEX IF EXISTS idx_bounced_users_protected;
            DROP INDEX IF EXISTS idx_allowlist_protected;

            CREATE INDEX IF NOT EXISTS idx_bounced_users_bounced_at
                ON bounced_users(bounced_at);

            CREATE INDEX IF NOT EXISTS idx_bounced_users_protected_at
                ON bounced_users(protected_did, bounced_at DESC);

            CREATE INDEX IF NOT EXISTS idx_bounced_users_subject
                ON bounced_users(subject_did);

            CREATE INDEX IF NOT EXISTS idx_bounced_users_expires
                ON bounced_users(expires_at) WHERE expires_at IS NOT NULL;

            CREATE INDEX IF NOT EXISTS idx_bounced_user_rkeys_subject
                ON bounced_user_rkeys(subject_did);

            CREATE INDEX IF NOT EXISTS idx_bounced_user_rkeys_protected
                ON bounced_user_rkeys(protected_did, subject_did);

            INSERT OR IGNORE INTO bounced_user_rkeys (protected_did, subject_did, listitem_rkey, listitem_uri, listitem_cid, created_at)
                SELECT protected_did, subject_did, listitem_rkey, listitem_uri, listitem_cid, bounced_at FROM bounced_users;

            CREATE INDEX IF NOT EXISTS idx_bounce_history_subject
                ON bounce_history(subject_did);

            INSERT OR IGNORE INTO bounce_history (
                protected_did, subject_did, category, confidence, reason,
                post_uri, post_text, reply_to_uri, archived_at
            )
            SELECT protected_did, subject_did, category, confidence, reason,
                   post_uri, post_text, reply_to_uri, bounced_at
            FROM bounced_users;

            CREATE TABLE IF NOT EXISTS evaluation_cache (
                cache_key TEXT PRIMARY KEY,
                author_did TEXT NOT NULL,
                verdict_json TEXT NOT NULL,
                evaluated_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_evaluation_cache_expires_at
                ON evaluation_cache(expires_at);

            CREATE INDEX IF NOT EXISTS idx_evaluation_cache_author
                ON evaluation_cache(author_did);

            CREATE TABLE IF NOT EXISTS listblock_cache (
                user_did TEXT PRIMARY KEY,
                list_uri TEXT NOT NULL,
                blocked_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_evaluation_log_timestamp
                ON evaluation_log(timestamp_us DESC, id DESC);

            CREATE INDEX IF NOT EXISTS idx_evaluation_log_target
                ON evaluation_log(target_did);

            CREATE INDEX IF NOT EXISTS idx_evaluation_log_source
                ON evaluation_log(source);

            CREATE INDEX IF NOT EXISTS idx_evaluation_log_target_source_ts
                ON evaluation_log(target_did, source, timestamp_us DESC, id DESC);

            CREATE INDEX IF NOT EXISTS idx_did_handles_updated
                ON did_handles(updated_at);

            CREATE INDEX IF NOT EXISTS idx_did_handles_handle_nocase
                ON did_handles(handle COLLATE NOCASE, updated_at DESC);

            CREATE INDEX IF NOT EXISTS idx_dogpile_events_target_updated
                ON dogpile_events(target_did, updated_at_us DESC);

            CREATE INDEX IF NOT EXISTS idx_dogpile_events_status_updated
                ON dogpile_events(status, updated_at_us DESC);

            CREATE INDEX IF NOT EXISTS idx_dogpile_events_target_focal_status
                ON dogpile_events(target_did, focal_post_uri, status);
            ",
        )
        .map_err(|e| {
            SkybouncerError::Database(format!("Failed to initialize cache schema indexes: {e}"))
        })?;

        let new_uv = crate::util::pack_schema_versions(tenant_ver, CACHE_SCHEMA_VERSION);
        conn.pragma_update(None, "user_version", new_uv)
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to update user_version: {e}"))
            })?;

        tx.commit()
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` to fold WAL frames back into the main database file.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if the checkpoint fails.
    pub fn checkpoint_wal_truncate(&self) -> Result<(), SkybouncerError> {
        let conn = self.conn.lock();
        let _: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| {
                SkybouncerError::Database(format!("Failed to checkpoint WAL (TRUNCATE): {e}"))
            })?;
        Ok(())
    }

    /// Runs `PRAGMA incremental_vacuum(pages)` followed by `PRAGMA optimize` to reclaim freed pages
    /// and refresh SQLite query-planner statistics.
    ///
    /// # Errors
    /// Returns [`SkybouncerError::Database`] if either pragma fails.
    pub fn run_incremental_vacuum_and_optimize(&self, pages: u32) -> Result<(), SkybouncerError> {
        let conn = self.conn.lock();
        let sql = format!("PRAGMA incremental_vacuum({pages}); PRAGMA optimize;");
        conn.execute_batch(&sql).map_err(|e| {
            SkybouncerError::Database(format!("Failed to run incremental_vacuum/optimize: {e}"))
        })?;
        Ok(())
    }
}
