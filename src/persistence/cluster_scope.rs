// SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Per-cluster isolation and versioning of the shared control schema.
//!
//! Every control table leads its primary key with `cluster_id`, and every
//! secondary index is prefixed with it. Statements name this process's cluster
//! with the [`CLUSTER`] token, which [`PersistenceStore::scoped`] renders. The
//! column has no default and must not be empty, so a statement that omits the
//! cluster fails, or under MySQL `INSERT IGNORE` writes nothing, instead of
//! writing into another cluster.
//!
//! The upgrade of a pre-cluster schema runs under the global migration lock,
//! with every node sharing the database stopped. Each step inspects
//! `information_schema` and repeats only what is still missing, so a crash at
//! any point is recovered by the next startup. Existing rows join the `default`
//! cluster. Secondary indexes keep their pre-cluster names, so an older binary
//! started by mistake finds them and issues no DDL; its first non-ignorable
//! statement then fails before it writes. On MySQL that tripwire is v0.1.0's
//! positional `INSERT IGNORE INTO tempest_deletion_safety VALUES (1, 0, 0)`,
//! which the added column turns into a column-count error; that table must
//! never return to three columns. Pre-cluster serving protocol values
//! are rewritten so that such binaries also refuse to serve; later binaries
//! compare [`SCHEMA_VERSION`] instead.

use super::deletion_coordination::PRE_CLUSTER_PROTOCOLS;
use super::{DatabaseDialect, PersistenceStore, TempestError, persistence_error, row_text};
use crate::config::{ClusterId, DEFAULT_CLUSTER_ID};

fn persistence_error_for(
    context: &str,
    subject: &str,
    error: impl std::fmt::Display,
) -> TempestError {
    persistence_error(&format!("{context} {subject}"), error)
}

/// Token naming this store's cluster in every cluster-scoped statement.
pub(super) const CLUSTER: &str = ":cluster";

/// The quoted SQL literal substituted for [`CLUSTER`]; safe because a
/// [`ClusterId`] holds only `[a-z0-9_-]`.
pub(super) fn cluster_literal(cluster_id: &ClusterId) -> std::sync::Arc<str> {
    format!("'{cluster_id}'").into()
}

/// Shared schema version written by this binary. Raise it with every schema
/// change; a binary refuses a database whose version differs from its own.
pub(super) const SCHEMA_VERSION: i32 = 1;

const SELECT_SCHEMA_VERSION: &str = "SELECT version FROM tempest_schema_version WHERE id = 1";

/// Bound on waiting for a table lock during migration DDL, in seconds.
const MIGRATION_LOCK_TIMEOUT_SECS: u32 = 30;

/// Rejects the implicit empty value MySQL `INSERT IGNORE` substitutes for an
/// omitted `NOT NULL` column; the row is then skipped rather than written.
const NON_EMPTY_CLUSTER: &str = "CHECK (cluster_id <> '')";

/// Writes the one value [`NON_EMPTY_CLUSTER`] must refuse; always rolled back.
const CHECK_PROBE: &str =
    "INSERT INTO tempest_state_revision (cluster_id, singleton_id, revision) VALUES ('', -1, 0)";

/// MySQL and MariaDB error numbers of a violated `CHECK` constraint. MySQL
/// reports the generic SQLSTATE `HY000`, so only the number identifies it.
const CHECK_VIOLATIONS: [u16; 2] = [3819, 4025];

/// First MySQL release that enforces `CHECK`; earlier ones parse and drop it.
const MYSQL_CHECK_MINIMUM: [u32; 3] = [8, 0, 16];

/// First supported MariaDB release. `CHECK` is enforced from 10.2.1, but
/// crash-safe atomic DDL, which the one-way migration relies on, from 10.6.
const MARIADB_MINIMUM: [u32; 3] = [10, 6, 0];

/// Why a MySQL-compatible server cannot enforce the cluster `CHECK` or apply
/// the migration crash-safely, from its `VERSION()` and, on MariaDB,
/// `@@check_constraint_checks`; `None` when it can. An unrecognized version is
/// refused rather than assumed capable.
pub(super) fn check_enforcement_refusal(
    version: &str,
    mariadb_checks_enabled: Option<bool>,
) -> Option<String> {
    let mariadb = version.contains("MariaDB");
    let (product, minimum) = if mariadb {
        ("MariaDB", MARIADB_MINIMUM)
    } else {
        ("MySQL", MYSQL_CHECK_MINIMUM)
    };
    // Some MariaDB builds report a replication-compatible `5.5.5-` prefix.
    let release = if mariadb {
        version.strip_prefix("5.5.5-").unwrap_or(version)
    } else {
        version
    };
    let release = release
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .next()
        .unwrap_or_default();
    let parts: Option<Vec<u32>> = release
        .split('.')
        .take(3)
        .map(|part| part.parse().ok())
        .collect();
    let Some(mut parts) = parts.filter(|parts| parts.len() >= 2) else {
        return Some(format!(
            "cannot determine whether server version {version:?} enforces CHECK constraints"
        ));
    };
    parts.resize(3, 0);
    if parts.as_slice() < minimum.as_slice() {
        let [major, minor, patch] = minimum;
        return Some(format!(
            "{product} {version} is not supported; {product} {major}.{minor}.{patch} \
             or later is required to enforce CHECK constraints and apply schema \
             changes atomically"
        ));
    }
    if mariadb && mariadb_checks_enabled == Some(false) {
        return Some("MariaDB check_constraint_checks is disabled".into());
    }
    None
}

/// Binary ASCII on MySQL, like coordination IDs.
const fn cluster_type_sql(dialect: DatabaseDialect) -> &'static str {
    match dialect {
        DatabaseDialect::Postgres => "VARCHAR(64)",
        DatabaseDialect::MySql => "VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin",
    }
}

/// `cluster_id` column definition of every control table.
pub(super) fn cluster_column_sql(dialect: DatabaseDialect) -> String {
    format!("{} NOT NULL {NON_EMPTY_CLUSTER}", cluster_type_sql(dialect))
}

/// Column added to a pre-cluster table so its rows join the default cluster.
/// The migration drops the default right after the backfill.
pub(super) fn backfill_column_sql(dialect: DatabaseDialect) -> String {
    format!(
        "{} NOT NULL DEFAULT '{DEFAULT_CLUSTER_ID}' {NON_EMPTY_CLUSTER}",
        cluster_type_sql(dialect)
    )
}

/// Refuses a schema version other than [`SCHEMA_VERSION`].
pub(super) fn check_schema_version(version: i32) -> Result<(), TempestError> {
    if version == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(TempestError::Persistence(format!(
            "database schema version {version} differs from this binary's {SCHEMA_VERSION}; \
             stop this node and run a binary matching the database"
        )))
    }
}

/// Every control table and its primary-key columns following `cluster_id`.
pub(super) const CLUSTER_SCOPED_TABLES: [(&str, &[&str]); 12] = [
    ("tempest_version_groups", &["boot_profile", "group_id"]),
    ("tempest_boot_sessions", &["client_ip"]),
    ("tempest_profile_revisions", &["boot_profile"]),
    ("tempest_state_revision", &["singleton_id"]),
    ("tempest_serving_namespace", &["id"]),
    ("tempest_serving_generation", &["id"]),
    ("tempest_deletion_safety", &["id"]),
    ("tempest_reader_capacity", &["id"]),
    ("tempest_group_readers", &["operation_id"]),
    (
        "tempest_group_deletion_reservations",
        &["boot_profile", "group_id"],
    ),
    ("tempest_group_tombstones", &["boot_profile", "group_id"]),
    ("tempest_managed_names", &["name_hash"]),
];

/// A cluster-prefixed secondary index. It keeps the name of the pre-cluster
/// index it replaces: older binaries create these indexes only when the name
/// is missing, so they never rebuild the unprefixed layout.
pub(super) struct ClusterIndex {
    pub(super) table: &'static str,
    pub(super) name: &'static str,
    pub(super) columns: &'static str,
}

/// Bounded point lookups within one cluster rather than scanning other
/// clusters' readers, sessions, or releases.
pub(super) const CLUSTER_INDEXES: [ClusterIndex; 4] = [
    ClusterIndex {
        table: "tempest_group_readers",
        name: "tempest_readers_group_idx",
        columns: "cluster_id, boot_profile, group_id",
    },
    ClusterIndex {
        table: "tempest_boot_sessions",
        name: "tempest_sessions_group_idx",
        columns: "cluster_id, boot_profile, pinned_group_id",
    },
    ClusterIndex {
        table: "tempest_boot_sessions",
        name: "tempest_sessions_base_group_idx",
        columns: "cluster_id, base_boot_profile, base_group_id",
    },
    ClusterIndex {
        table: "tempest_version_groups",
        name: "tempest_groups_inherits_from_idx",
        columns: "cluster_id, inherits_from",
    },
];

pub(super) const RESERVATIONS: &str = "tempest_group_deletion_reservations";
const RESERVATION_OPERATION_KEY: &str = "tempest_reservations_operation_key";

impl PersistenceStore {
    /// Brings every table, key and index to the cluster-scoped layout and
    /// returns how many changes were applied; zero once fully migrated.
    /// Called only under the schema migration lock, after tables exist.
    pub(super) async fn migrate_cluster_scope(&self) -> Result<usize, TempestError> {
        let mut changes = 0;
        for (table, key) in CLUSTER_SCOPED_TABLES {
            changes += self.scope_table(table, key).await?;
        }
        changes += self.scope_reservation_operation_key().await?;
        for index in &CLUSTER_INDEXES {
            changes += self.scope_index(index).await?;
        }
        changes += self.rewrite_pre_cluster_protocols().await?;
        if changes != 0 {
            tracing::info!(changes, "applied cluster-scope schema migration");
        }
        Ok(changes)
    }

    /// Refuses a database already migrated by a newer binary, before any DDL,
    /// and returns whether this binary's migration has completed, so
    /// cluster-scope catalog inspection can be skipped.
    pub(super) async fn refuse_newer_schema(&self) -> Result<bool, TempestError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS tempest_schema_version (
                id INTEGER NOT NULL PRIMARY KEY, version INTEGER NOT NULL)",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| persistence_error("migrate tempest_schema_version", e))?;
        match self.schema_version().await? {
            Some(version) if version > SCHEMA_VERSION => {
                check_schema_version(version).map(|()| false)
            }
            version => Ok(version == Some(SCHEMA_VERSION)),
        }
    }

    /// Records [`SCHEMA_VERSION`] once every migration step has completed.
    pub(super) async fn record_schema_version(&self) -> Result<(), TempestError> {
        let sql = match self.dialect {
            DatabaseDialect::Postgres => {
                "INSERT INTO tempest_schema_version (id, version) VALUES (1, $1)
                 ON CONFLICT (id) DO UPDATE SET version = excluded.version"
            }
            DatabaseDialect::MySql => {
                "INSERT INTO tempest_schema_version (id, version) VALUES (1, ?)
                 ON DUPLICATE KEY UPDATE version = VALUES(version)"
            }
        };
        sqlx::query(sql)
            .bind(SCHEMA_VERSION)
            .execute(&self.pool)
            .await
            .map_err(|e| persistence_error("record schema version", e))?;
        Ok(())
    }

    /// Refuses a MySQL-compatible server that cannot enforce `CHECK` before any
    /// DDL, so the one-way upgrade never runs on a server that would then be
    /// refused. Reads only `VERSION()` and a session variable, needing no
    /// privilege beyond connecting. PostgreSQL always enforces `CHECK`.
    pub(super) async fn require_check_capable_server(&self) -> Result<(), TempestError> {
        if self.dialect != DatabaseDialect::MySql {
            return Ok(());
        }
        let version: String = sqlx::query_scalar("SELECT VERSION()")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| persistence_error("inspect server version", e))?;
        let mariadb_checks_enabled = if version.contains("MariaDB") {
            let enabled: i64 =
                sqlx::query_scalar("SELECT CAST(@@check_constraint_checks AS SIGNED)")
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|e| persistence_error("inspect check_constraint_checks", e))?;
            Some(enabled != 0)
        } else {
            None
        };
        match check_enforcement_refusal(&version, mariadb_checks_enabled) {
            None => Ok(()),
            Some(reason) => Err(TempestError::Config(format!(
                "{reason}; SQL persistence relies on CHECK (cluster_id <> '') so that \
                 pre-cluster binaries cannot write rows without a cluster, and refuses \
                 this server before changing the schema"
            ))),
        }
    }

    /// Proves on every start that the cluster `CHECK` is actually enforced on
    /// `tempest_state_revision`, with an insert that is always rolled back.
    /// [`Self::require_check_capable_server`] has already accepted the server,
    /// so a failure here means the server ignores the constraint despite its
    /// version or the constraint was removed. PostgreSQL always enforces it.
    /// Called only under the migration lock.
    pub(super) async fn require_enforced_cluster_check(&self) -> Result<(), TempestError> {
        if self.dialect != DatabaseDialect::MySql {
            return Ok(());
        }
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| persistence_error("begin cluster CHECK probe", e))?;
        let probe = sqlx::query(CHECK_PROBE).execute(tx.executor()).await;
        tx.rollback()
            .await
            .map_err(|e| persistence_error("roll back cluster CHECK probe", e))?;
        match probe {
            Err(sqlx::Error::Database(error))
                if error
                    .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                    .is_some_and(|error| CHECK_VIOLATIONS.contains(&error.number())) =>
            {
                Ok(())
            }
            Err(error) => Err(persistence_error("probe cluster CHECK enforcement", error)),
            Ok(_) => Err(TempestError::Config(
                "tempest_state_revision accepted an empty cluster_id: this server does \
                 not enforce CHECK constraints, or CHECK (cluster_id <> '') was removed \
                 from the schema, so pre-cluster binaries could write rows without a \
                 cluster; restore the constraint or the pre-upgrade backup"
                    .into(),
            )),
        }
    }

    /// Cluster creation never performs the one-way upgrade of control state
    /// written before clusters (or left by an interrupted upgrade). Called only
    /// while the schema version is not yet current.
    ///
    /// A creation interrupted in a new database left only empty cluster-scoped
    /// tables and may be retried: a new database records its version before
    /// it writes any cluster row, so rows or an unscoped table mean an upgrade.
    pub(super) async fn refuse_creation_before_upgrade(&self) -> Result<(), TempestError> {
        let mut pre_cluster = false;
        for (table, key) in CLUSTER_SCOPED_TABLES {
            // The table exists (its first key column does) without a cluster column.
            if self.column_exists(table, key[0]).await?
                && !self.column_exists(table, "cluster_id").await?
            {
                pre_cluster = true;
                break;
            }
        }
        if !pre_cluster
            && self
                .column_exists("tempest_state_revision", "cluster_id")
                .await?
        {
            pre_cluster = self.cluster_count().await? != 0;
        }
        if !pre_cluster {
            return Ok(());
        }
        Err(TempestError::Config(
            "this database holds control state that is not yet upgraded to clusters; \
             start a node of cluster default to upgrade it, then create clusters"
                .into(),
        ))
    }

    /// Refuses a write or snapshot after another binary changed the schema.
    /// A plain read, so the shared version row never serializes clusters.
    pub(super) async fn require_current_schema(
        &self,
        tx: &mut crate::sqlx_instrumentation::TracedTransaction<'_>,
    ) -> Result<(), TempestError> {
        let version: Option<i32> = sqlx::query_scalar(SELECT_SCHEMA_VERSION)
            .fetch_optional(tx.executor())
            .await
            .map_err(|e| persistence_error("inspect schema version", e))?;
        check_schema_version(version.unwrap_or(0))
    }

    /// Offline tools run no migrations, so they require the exact schema and
    /// an existing cluster.
    pub(super) async fn require_current_cluster(&self) -> Result<(), TempestError> {
        check_schema_version(self.schema_version().await?.unwrap_or(0))?;
        self.require_cluster(false).await
    }

    async fn schema_version(&self) -> Result<Option<i32>, TempestError> {
        sqlx::query_scalar(SELECT_SCHEMA_VERSION)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| persistence_error("inspect schema version", e))
    }

    /// `default` starts without explicit creation only in a database that holds
    /// no cluster yet (new, or upgraded from before clusters, whose rows are
    /// already `default`). Once any other cluster exists, a configuration that
    /// lost its `cluster_id`, for example through a renderer that drops unknown
    /// keys, fails instead of serving an empty `default` cluster.
    pub(super) async fn default_cluster_may_start(&self) -> Result<bool, TempestError> {
        if !self.cluster_id.is_default() {
            return Ok(false);
        }
        Ok(self.cluster_count().await? == 0)
    }

    /// Initialized clusters in this database, or pre-cluster state rows.
    async fn cluster_count(&self) -> Result<i64, TempestError> {
        sqlx::query_scalar("SELECT COUNT(*) FROM tempest_state_revision WHERE singleton_id = 1")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| persistence_error("inspect clusters", e))
    }

    /// Refuses a cluster this database has never initialized unless `create`,
    /// so a mistyped `cluster_id` fails instead of starting an empty cluster.
    pub(super) async fn require_cluster(&self, create: bool) -> Result<(), TempestError> {
        let count: i64 = sqlx::query_scalar(&self.scoped(
            "SELECT COUNT(*) FROM tempest_state_revision
             WHERE cluster_id = :cluster AND singleton_id = 1",
        ))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| persistence_error("inspect cluster", e))?;
        if count != 0 || create {
            return Ok(());
        }
        Err(TempestError::Config(format!(
            "persistence.cluster_id {} does not exist in this database; \
             create it once with `tempest --create-sql-cluster`",
            self.cluster_id
        )))
    }

    /// Adds `cluster_id` (existing rows become `default`), drops its default,
    /// and rebuilds the primary key with it leading. Already-scoped tables
    /// issue no DDL, so startup never blocks behind another cluster's lease.
    async fn scope_table(&self, table: &str, key: &[&str]) -> Result<usize, TempestError> {
        let add_column = !self.column_exists(table, "cluster_id").await?;
        let drop_default = add_column || self.column_has_default(table, "cluster_id").await?;
        let expected: Vec<&str> = std::iter::once("cluster_id")
            .chain(key.iter().copied())
            .collect();
        let current = self.table_keys(table, true).await?.into_iter().next();
        let rebuild_key = current
            .as_ref()
            .is_none_or(|(_, columns)| columns != &expected);
        let mut clauses = Vec::new();
        if add_column {
            clauses.push(format!(
                "ADD COLUMN cluster_id {}",
                backfill_column_sql(self.dialect)
            ));
        }
        if rebuild_key {
            if let Some((name, _)) = &current {
                clauses.push(match self.dialect {
                    DatabaseDialect::Postgres => {
                        // Never assume the `<table>_pkey` name.
                        format!("DROP CONSTRAINT {}", quote_identifier(self.dialect, name))
                    }
                    DatabaseDialect::MySql => "DROP PRIMARY KEY".into(),
                });
            }
            clauses.push(format!("ADD PRIMARY KEY ({})", expected.join(", ")));
        }
        let mut statements = Vec::new();
        if !clauses.is_empty() {
            // One ALTER is atomic on the supported servers (MySQL 8.0.16+,
            // MariaDB 10.6+); a crash leaves the old or new layout.
            statements.push(format!("ALTER TABLE {table} {}", clauses.join(", ")));
        }
        if drop_default {
            statements.push(format!(
                "ALTER TABLE {table} ALTER COLUMN cluster_id DROP DEFAULT"
            ));
        }
        self.run_ddl(table, &statements).await
    }

    /// Operation IDs are unique per cluster rather than database-wide. The new
    /// key is added before the global one is dropped.
    async fn scope_reservation_operation_key(&self) -> Result<usize, TempestError> {
        let keys = self.table_keys(RESERVATIONS, false).await?;
        let mut statements = Vec::new();
        if !keys
            .iter()
            .any(|(_, columns)| columns == &["cluster_id", "operation_id"])
        {
            statements.push(format!(
                "ALTER TABLE {RESERVATIONS} ADD CONSTRAINT {RESERVATION_OPERATION_KEY}
                 UNIQUE (cluster_id, operation_id)"
            ));
        }
        for (name, _) in keys
            .iter()
            .filter(|(_, columns)| columns == &["operation_id"])
        {
            let name = quote_identifier(self.dialect, name);
            statements.push(match self.dialect {
                DatabaseDialect::Postgres => {
                    format!("ALTER TABLE {RESERVATIONS} DROP CONSTRAINT {name}")
                }
                DatabaseDialect::MySql => format!("ALTER TABLE {RESERVATIONS} DROP INDEX {name}"),
            });
        }
        self.run_ddl(RESERVATIONS, &statements).await
    }

    /// Replaces a pre-cluster index by a cluster-prefixed one of the same name.
    /// Every node is stopped, and the swap is one transaction on PostgreSQL and
    /// one `ALTER TABLE` on MySQL, so a crash leaves the old or new index.
    async fn scope_index(&self, index: &ClusterIndex) -> Result<usize, TempestError> {
        let ClusterIndex {
            table,
            name,
            columns,
        } = index;
        let create = format!("CREATE INDEX {} ON {} ({})", name, table, columns);
        let statements = match (
            self.index_leading_column(table, name).await?.as_deref(),
            self.dialect,
        ) {
            (Some("cluster_id"), _) => Vec::new(),
            (None, _) => vec![create],
            (Some(_), DatabaseDialect::Postgres) => vec![format!("DROP INDEX {name}"), create],
            (Some(_), DatabaseDialect::MySql) => vec![format!(
                "ALTER TABLE {table} DROP INDEX {name}, ADD INDEX {name} ({columns})"
            )],
        };
        self.run_ddl(name, &statements).await
    }

    /// First key column of `index` on `table`, or `None` when it is missing.
    pub(super) async fn index_leading_column(
        &self,
        table: &str,
        index: &str,
    ) -> Result<Option<String>, TempestError> {
        let sql = match self.dialect {
            DatabaseDialect::Postgres => {
                "SELECT CAST(a.attname AS TEXT) AS column_name
                 FROM pg_index i
                 JOIN pg_class ic ON ic.oid = i.indexrelid
                 JOIN pg_class tc ON tc.oid = i.indrelid
                 JOIN pg_namespace n ON n.oid = ic.relnamespace
                 JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                 WHERE n.nspname = current_schema() AND tc.relname = $1 AND ic.relname = $2"
            }
            DatabaseDialect::MySql => {
                "SELECT column_name AS column_name FROM information_schema.statistics
                 WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?
                   AND seq_in_index = 1"
            }
        };
        sqlx::query(sql)
            .bind(table)
            .bind(index)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| persistence_error_for("inspect index", index, e))?
            .map(|row| row_text(&row, "column_name"))
            .transpose()
    }

    /// Runs schema changes on one connection with bounded lock waits, so a node
    /// that still holds a table lock fails the migration clearly instead of
    /// hanging every startup behind the global migration lock. PostgreSQL
    /// applies the statements atomically. Returns how many statements ran.
    async fn run_ddl(&self, subject: &str, statements: &[String]) -> Result<usize, TempestError> {
        if statements.is_empty() {
            return Ok(0);
        }
        let failed = |error: sqlx::Error| {
            persistence_error_for(
                "migrate (stop every node sharing the database)",
                subject,
                error,
            )
        };
        match self.dialect {
            DatabaseDialect::Postgres => {
                let mut tx = self.pool.begin().await.map_err(failed)?;
                let timeout = format!("SET LOCAL lock_timeout = '{MIGRATION_LOCK_TIMEOUT_SECS}s'");
                for statement in std::iter::once(&timeout).chain(statements) {
                    sqlx::query(statement)
                        .execute(tx.executor())
                        .await
                        .map_err(failed)?;
                }
                tx.commit().await.map_err(failed)?;
            }
            DatabaseDialect::MySql => {
                let mut connection = self.pool.acquire().await.map_err(failed)?;
                sqlx::query(&format!(
                    "SET SESSION lock_wait_timeout = {MIGRATION_LOCK_TIMEOUT_SECS}"
                ))
                .execute(connection.executor())
                .await
                .map_err(failed)?;
                let mut result = Ok(());
                for statement in statements {
                    result = sqlx::query(statement)
                        .execute(connection.executor())
                        .await
                        .map(drop);
                    if result.is_err() {
                        break;
                    }
                }
                // The pooled connection must not keep the migration timeout.
                let reset = sqlx::query("SET SESSION lock_wait_timeout = DEFAULT")
                    .execute(connection.executor())
                    .await;
                if result.is_err() || reset.is_err() {
                    // Never return a connection in an unknown session state to the pool.
                    connection.close_on_drop();
                }
                result.map_err(failed)?;
                reset.map_err(failed)?;
            }
        }
        tracing::info!(
            subject,
            statements = statements.len(),
            "applied cluster-scope schema change"
        );
        Ok(statements.len())
    }

    /// Rewrites the pre-cluster serving protocol. Only `default`'s namespace
    /// row can hold one, so this is a single primary-key update that never
    /// touches, or waits on, another cluster's row. A non-locking read first
    /// skips the update once the row is rewritten: InnoDB would otherwise lock
    /// the row to evaluate `protocol IN (...)` and wait behind a serving lease.
    async fn rewrite_pre_cluster_protocols(&self) -> Result<usize, TempestError> {
        let current: Option<i32> = sqlx::query_scalar(&format!(
            "SELECT protocol FROM tempest_serving_namespace
             WHERE cluster_id = '{DEFAULT_CLUSTER_ID}' AND id = 1"
        ))
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| persistence_error("inspect pre-cluster serving protocol", e))?;
        if !current.is_some_and(|protocol| {
            PRE_CLUSTER_PROTOCOLS
                .iter()
                .any(|(old, _)| *old == protocol)
        }) {
            return Ok(0);
        }
        let cases: String = PRE_CLUSTER_PROTOCOLS
            .iter()
            .map(|(old, new)| format!(" WHEN {old} THEN {new}"))
            .collect();
        let old_values = PRE_CLUSTER_PROTOCOLS
            .iter()
            .map(|(old, _)| old.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let result = sqlx::query(&format!(
            "UPDATE tempest_serving_namespace SET protocol = CASE protocol{cases} END
             WHERE cluster_id = '{DEFAULT_CLUSTER_ID}' AND id = 1 AND protocol IN ({old_values})"
        ))
        .execute(&self.pool)
        .await
        .map_err(|e| persistence_error("rewrite pre-cluster serving protocol", e))?;
        let changes = usize::from(result.rows_affected() != 0);
        if changes != 0 {
            tracing::info!("rewrote pre-cluster serving protocol");
        }
        Ok(changes)
    }

    /// Primary-key (`primary`) or other unique keys of `table`, each with its
    /// columns in key order.
    pub(super) async fn table_keys(
        &self,
        table: &str,
        primary: bool,
    ) -> Result<Vec<(String, Vec<String>)>, TempestError> {
        let sql = match (self.dialect, primary) {
            (DatabaseDialect::Postgres, _) => {
                "SELECT CAST(tc.constraint_name AS TEXT) AS key_name,
                        CAST(kcu.column_name AS TEXT) AS column_name
                 FROM information_schema.table_constraints tc
                 JOIN information_schema.key_column_usage kcu
                   ON kcu.constraint_schema = tc.constraint_schema
                  AND kcu.constraint_name = tc.constraint_name
                  AND kcu.table_schema = tc.table_schema
                  AND kcu.table_name = tc.table_name
                 WHERE tc.table_schema = current_schema() AND tc.table_name = $1
                   AND tc.constraint_type = $2
                 ORDER BY tc.constraint_name, kcu.ordinal_position"
            }
            (DatabaseDialect::MySql, true) => {
                "SELECT index_name AS key_name, column_name AS column_name
                 FROM information_schema.statistics
                 WHERE table_schema = DATABASE() AND table_name = ?
                   AND index_name = 'PRIMARY'
                 ORDER BY index_name, seq_in_index"
            }
            (DatabaseDialect::MySql, false) => {
                "SELECT index_name AS key_name, column_name AS column_name
                 FROM information_schema.statistics
                 WHERE table_schema = DATABASE() AND table_name = ?
                   AND non_unique = 0 AND index_name <> 'PRIMARY'
                 ORDER BY index_name, seq_in_index"
            }
        };
        let mut query = sqlx::query(sql).bind(table);
        if self.dialect == DatabaseDialect::Postgres {
            query = query.bind(if primary { "PRIMARY KEY" } else { "UNIQUE" });
        }
        let rows = query
            .fetch_all(&self.pool)
            .await
            .map_err(|e| persistence_error_for("inspect keys", table, e))?;
        let mut keys: Vec<(String, Vec<String>)> = Vec::new();
        for row in rows {
            let name = row_text(&row, "key_name")?;
            let column = row_text(&row, "column_name")?;
            match keys.last_mut() {
                Some((last, columns)) if *last == name => columns.push(column),
                _ => keys.push((name, vec![column])),
            }
        }
        Ok(keys)
    }
}

/// Quotes a catalog-supplied identifier for DDL.
fn quote_identifier(dialect: DatabaseDialect, name: &str) -> String {
    match dialect {
        DatabaseDialect::Postgres => format!("\"{}\"", name.replace('"', "\"\"")),
        DatabaseDialect::MySql => format!("`{}`", name.replace('`', "``")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use syn::visit::{self, Visit};

    /// Statements allowed to reach rows of every cluster, each with its reason.
    /// Prefixes compare after collapsing whitespace.
    const UNSCOPED_STATEMENTS: [(&str, &str); 4] = [
        (
            "INSERT INTO tempest_state_revision (cluster_id, singleton_id, revision) VALUES ('', -1, 0)",
            "startup proves CHECK enforcement with an always rolled-back empty-cluster insert",
        ),
        (
            "SELECT COUNT(*) FROM tempest_state_revision WHERE singleton_id = 1",
            "startup and cluster creation count clusters: `default` is implicit only in a database without one, and creation refuses pre-cluster rows",
        ),
        (
            "UPDATE tempest_serving_namespace SET protocol = CASE protocol",
            "migration rewrites the pre-cluster protocol of the default cluster's row by its full primary key",
        ),
        (
            "SELECT protocol FROM tempest_serving_namespace WHERE cluster_id = '{DEFAULT_CLUSTER_ID}' AND id = 1",
            "migration reads the default cluster's protocol without locking before rewriting it",
        ),
    ];

    /// Database-wide names that intentionally have no cluster column.
    const SHARED_NAMES: [&str; 2] = ["tempest_schema_migration", "tempest_schema_version"];

    fn collapse_whitespace(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn is_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("test"))
        })
    }

    /// String literals outside `#[cfg(test)]` code, including macro arguments.
    #[derive(Default)]
    struct Literals(Vec<String>);

    macro_rules! skip_test_nodes {
        ($($visit:ident: $node:ty => $walk:ident),* $(,)?) => {$(
            fn $visit(&mut self, node: &'ast $node) {
                if !is_test(&node.attrs) {
                    visit::$walk(self, node);
                }
            }
        )*};
    }

    impl<'ast> Visit<'ast> for Literals {
        skip_test_nodes! {
            visit_item_const: syn::ItemConst => visit_item_const,
            visit_item_fn: syn::ItemFn => visit_item_fn,
            visit_item_impl: syn::ItemImpl => visit_item_impl,
            visit_item_mod: syn::ItemMod => visit_item_mod,
            visit_item_static: syn::ItemStatic => visit_item_static,
            visit_item_struct: syn::ItemStruct => visit_item_struct,
            visit_impl_item_fn: syn::ImplItemFn => visit_impl_item_fn,
            visit_impl_item_const: syn::ImplItemConst => visit_impl_item_const,
            visit_field: syn::Field => visit_field,
            visit_local: syn::Local => visit_local,
            visit_stmt_macro: syn::StmtMacro => visit_stmt_macro,
        }

        /// Doc comments and attributes are not statements.
        fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            self.0.push(literal.value());
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            fn walk(tokens: proc_macro2::TokenStream, literals: &mut Vec<String>) {
                for token in tokens {
                    match token {
                        proc_macro2::TokenTree::Group(group) => walk(group.stream(), literals),
                        proc_macro2::TokenTree::Literal(literal) => {
                            if let syn::Lit::Str(text) = syn::Lit::new(literal) {
                                literals.push(text.value());
                            }
                        }
                        _ => {}
                    }
                }
            }
            walk(mac.tokens.clone(), &mut self.0);
        }
    }

    fn production_literals(source: &str) -> Vec<String> {
        let mut literals = Literals::default();
        literals.visit_file(&syn::parse_file(source).unwrap());
        literals.0
    }

    fn production_sql() -> Vec<(String, String)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![root.clone()];
        let mut statements = Vec::new();
        while let Some(path) = pending.pop() {
            for entry in std::fs::read_dir(&path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy();
                // Whole-file test modules are included only under cfg(test).
                if path.extension().is_none_or(|ext| ext != "rs") || name.ends_with("tests.rs") {
                    continue;
                }
                let source = std::fs::read_to_string(&path).unwrap();
                let file = path.strip_prefix(&root).unwrap().display().to_string();
                statements.extend(
                    production_literals(&source)
                        .into_iter()
                        .map(|literal| (file.clone(), literal)),
                );
            }
        }
        statements
    }

    fn control_tables(literal: &str) -> Vec<String> {
        let mut tables = Vec::new();
        let mut rest = literal;
        while let Some(start) = rest.find("tempest_") {
            let name: String = rest[start..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                .collect();
            rest = &rest[start + name.len()..];
            let name = name.trim_end_matches('_').to_string();
            if !name.ends_with("_idx") && !name.ends_with("_key") && !SHARED_NAMES.contains(&&*name)
            {
                tables.push(name);
            }
        }
        tables
    }

    #[test]
    fn check_capability_follows_server_version_and_mariadb_switch() {
        for capable in [
            "8.0.16",
            "8.0.36-0ubuntu0.22.04.1",
            "8.4.3-log",
            "9.6.0",
            "10.6.0-MariaDB",
            "10.6.18-MariaDB-1:10.6.18+maria~ubu2004",
            "5.5.5-10.6.18-MariaDB",
            "11.4.2-MariaDB",
        ] {
            assert_eq!(
                check_enforcement_refusal(capable, Some(true)),
                None,
                "{capable}"
            );
        }
        assert_eq!(check_enforcement_refusal("8.0.16", None), None);
        for (incapable, expected) in [
            ("5.7.44", "MySQL 8.0.16 or later"),
            ("8.0.15", "MySQL 8.0.16 or later"),
            ("8.0.11-TiDB-v7.5.0", "MySQL 8.0.16 or later"),
            ("10.1.48-MariaDB", "MariaDB 10.6.0 or later"),
            ("10.2.1-MariaDB", "MariaDB 10.6.0 or later"),
            ("10.5.27-MariaDB", "MariaDB 10.6.0 or later"),
            ("5.5.5-10.1.48-MariaDB", "MariaDB 10.6.0 or later"),
            ("", "cannot determine"),
            ("unknown", "cannot determine"),
            ("8", "cannot determine"),
            ("8.x.1", "cannot determine"),
        ] {
            let reason = check_enforcement_refusal(incapable, Some(true)).unwrap();
            assert!(reason.contains(expected), "{incapable}: {reason}");
        }
        let reason = check_enforcement_refusal("10.6.18-MariaDB", Some(false)).unwrap();
        assert!(reason.contains("check_constraint_checks"), "{reason}");
    }

    #[test]
    fn literal_scanner_skips_test_items_and_comments() {
        let source = r##"
            // "SELECT * FROM tempest_commented"
            /// SELECT * FROM tempest_documented
            fn live() { query("SELECT a FROM tempest_live WHERE cluster_id = :cluster"); }
            fn formatted(table: &str) { query(&format!("DELETE FROM {table} WHERE cluster_id = :cluster")); }
            #[cfg(test)]
            fn helper<A, B>(value: A) -> B where A: Into<B>, B: Send { query("DELETE FROM tempest_test_only") }
            impl Store {
                #[cfg(test)]
                fn fixture() { query("DELETE FROM tempest_fixture"); }
            }
            struct Lease {
                #[cfg(test)]
                probe: std::sync::atomic::AtomicUsize,
                live: &'static str,
            }
            #[cfg(test)]
            mod tests;
            const RAW: &str = r#"UPDATE tempest_raw SET x = 1"#;
            const CHAR: char = '"';
            const AFTER: &str = "INSERT INTO tempest_after";
        "##;
        assert_eq!(
            production_literals(source),
            [
                "SELECT a FROM tempest_live WHERE cluster_id = :cluster",
                "DELETE FROM {table} WHERE cluster_id = :cluster",
                "UPDATE tempest_raw SET x = 1",
                "INSERT INTO tempest_after",
            ]
        );
    }

    /// Every DML statement on a control table names this store's cluster with
    /// one `cluster_id =` predicate per table reference, so joins and
    /// subqueries match `cluster_id` on both sides; an INSERT names the column
    /// of its target table instead. DDL and catalog probes are not DML; the
    /// remaining exceptions are listed with their reason in `UNSCOPED_STATEMENTS`.
    #[test]
    fn every_control_statement_is_cluster_scoped() {
        let mut checked = 0;
        for (file, literal) in production_sql() {
            let statement = collapse_whitespace(&literal);
            let dml = ["SELECT", "INSERT", "UPDATE", "DELETE", "WITH"]
                .iter()
                .any(|keyword| statement.starts_with(keyword));
            let references =
                control_tables(&statement).len() + statement.matches("{table}").count();
            if !dml
                || references == 0
                || statement.contains("information_schema")
                || UNSCOPED_STATEMENTS
                    .iter()
                    .any(|(prefix, _)| statement.starts_with(prefix))
            {
                continue;
            }
            checked += 1;
            for (at, _) in literal.match_indices(CLUSTER) {
                let next = literal[at + CLUSTER.len()..].chars().next();
                assert!(
                    !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'),
                    "{file}: `{CLUSTER}` must be a whole token:\n{literal}"
                );
            }
            let mut predicates = statement.matches("cluster_id = ").count();
            if statement.starts_with("INSERT") {
                assert!(
                    statement.contains("(cluster_id, "),
                    "{file}: INSERT does not name the cluster column:\n{literal}"
                );
                predicates += 1;
            }
            assert!(
                statement.contains(CLUSTER),
                "{file}: control statement is not scoped to the store's cluster:\n{literal}"
            );
            assert!(
                predicates >= references,
                "{file}: every table reference must match cluster_id:\n{literal}"
            );
        }
        assert!(checked > 60, "scanner found only {checked} statements");
    }

    /// Enumerates tables from the code instead of trusting the inventory.
    #[test]
    fn every_control_table_is_cluster_scoped() {
        // Metric names elsewhere share the prefix; tables live in persistence.
        let found: BTreeSet<String> = production_sql()
            .iter()
            .filter(|(file, _)| file.starts_with("persistence"))
            .flat_map(|(_, literal)| control_tables(literal))
            .collect();
        let scoped: BTreeSet<String> = CLUSTER_SCOPED_TABLES
            .iter()
            .map(|(table, _)| table.to_string())
            .collect();
        assert_eq!(found, scoped);
        for (file, literal) in production_sql() {
            let statement = literal.trim_start();
            if statement.starts_with("CREATE TABLE")
                && !SHARED_NAMES.iter().any(|name| statement.contains(name))
            {
                assert!(
                    literal.contains("cluster_id {cluster}"),
                    "{file}: table is created without a cluster column:\n{literal}"
                );
                assert!(
                    literal.contains("PRIMARY KEY (cluster_id, ") || literal.contains("{key}"),
                    "{file}: primary key must lead with cluster_id:\n{literal}"
                );
            }
            if statement.starts_with("PRIMARY KEY (") {
                assert!(
                    statement.starts_with("PRIMARY KEY (cluster_id, "),
                    "{literal}"
                );
                assert!(
                    !statement.contains("UNIQUE") || statement.contains("UNIQUE (cluster_id, "),
                    "{literal}"
                );
            }
            if statement.starts_with("CREATE INDEX") {
                assert!(literal.contains("CREATE INDEX {} ON {} ({})"), "{literal}");
            }
        }
        for index in &CLUSTER_INDEXES {
            assert!(index.columns.starts_with("cluster_id, "));
            assert!(scoped.contains(index.table));
        }
    }

    /// Only the backfill of pre-cluster rows may default the cluster.
    #[test]
    fn cluster_column_has_no_default_and_is_binary_ascii_on_mysql() {
        for dialect in [DatabaseDialect::Postgres, DatabaseDialect::MySql] {
            assert!(!cluster_column_sql(dialect).contains("DEFAULT"));
            assert!(backfill_column_sql(dialect).contains(" DEFAULT 'default' "));
            for column in [cluster_column_sql(dialect), backfill_column_sql(dialect)] {
                assert!(column.ends_with(NON_EMPTY_CLUSTER), "{column}");
            }
        }
        assert!(cluster_column_sql(DatabaseDialect::MySql).contains("ascii_bin"));
        assert_eq!(
            quote_identifier(DatabaseDialect::Postgres, "a\"b"),
            "\"a\"\"b\""
        );
        assert_eq!(quote_identifier(DatabaseDialect::MySql, "a`b"), "`a``b`");
    }

    #[test]
    fn only_the_current_schema_version_is_served() {
        assert!(check_schema_version(SCHEMA_VERSION).is_ok());
        for version in [0, SCHEMA_VERSION + 1] {
            let error = check_schema_version(version).unwrap_err().to_string();
            assert!(
                error.contains(&format!("version {version} differs")),
                "{error}"
            );
        }
    }
}
