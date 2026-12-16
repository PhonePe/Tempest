// SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Several clusters sharing one database, and the upgrade of a pre-cluster schema.

use super::cluster_scope::{CLUSTER_INDEXES, CLUSTER_SCOPED_TABLES, RESERVATIONS};
use super::tests::version_group;
use super::*;
use crate::features::versioning::deletion::{DeleteBlocker, DeleteError};
use sha2::Digest;

fn pin_of(group: &VersionGroup) -> BootChainPin {
    BootChainPin {
        boot_profile: group.boot_profile.clone(),
        group_id: group.group_id.clone(),
        version_id: group.version_id,
        manifest_digest: group.manifest.manifest_digest.clone(),
    }
}

fn session(profile: &str, token: Option<[u8; 32]>, pin: Option<BootChainPin>) -> BootSessionEntry {
    BootSessionEntry {
        trace_id: None,
        boot_profile: profile.into(),
        client_mac: None,
        serial: None,
        boot_epoch: 1,
        artifact_token_hash: token,
        pinned_boot_chain: pin,
        pinned_base_chain: None,
        expires_at: Instant::now() + Duration::from_secs(300),
    }
}

fn is_mysql(store: &PersistenceStore) -> bool {
    store.dialect == DatabaseDialect::MySql
}

/// Rewrites `?` placeholders for PostgreSQL in test-only statements.
fn placeholders(mysql: bool, sql: &str) -> String {
    if mysql {
        return sql.into();
    }
    let mut index = 0;
    sql.chars()
        .map(|c| {
            if c == '?' {
                index += 1;
                format!("${index}")
            } else {
                c.to_string()
            }
        })
        .collect()
}

async fn rows_in(store: &PersistenceStore, table: &str, cluster: &str) -> i64 {
    let cast = if is_mysql(store) { "SIGNED" } else { "BIGINT" };
    let sql = placeholders(
        is_mysql(store),
        &format!("SELECT CAST(COUNT(*) AS {cast}) FROM {table} WHERE cluster_id = ?"),
    );
    sqlx::query_scalar(&sql)
        .bind(cluster)
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

async fn protocol_of(store: &PersistenceStore, cluster: &str) -> i32 {
    let sql = placeholders(
        is_mysql(store),
        "SELECT protocol FROM tempest_serving_namespace WHERE cluster_id = ? AND id = 1",
    );
    sqlx::query_scalar(&sql)
        .bind(cluster)
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

async fn active_group(store: &PersistenceStore, profile: &str) -> Option<String> {
    store
        .load_version_groups()
        .await
        .unwrap()
        .into_iter()
        .find(|(group, active)| group.boot_profile == profile && *active)
        .map(|(group, _)| group.group_id)
}

#[tokio::test]
async fn clusters_keep_independent_release_and_revision_state() {
    with_isolated_test_database(assert_clusters_keep_independent_release_state).await;
}

async fn assert_clusters_keep_independent_release_state(url: String) {
    let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    let cl2 = PersistenceStore::create_cluster(&url, &"cl2".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        (cl1.cluster_id().as_str(), cl2.cluster_id().as_str()),
        ("cl1", "cl2")
    );
    let first = version_group("shared", "release-1", 1);
    // Identical profile and group IDs coexist in different clusters.
    cl1.persist_version_group(&first, 0).await.unwrap();
    cl2.persist_version_group(&first, 0).await.unwrap();

    let cl2_snapshot = cl2.load_control_snapshot(100).await.unwrap();
    let cl2_state = cl2.state_revision().await.unwrap();
    assert_eq!(cl2.version_revision("shared").await.unwrap(), 1);
    let assert_cl2_unchanged = || async {
        assert_eq!(cl2.state_revision().await.unwrap(), cl2_state);
        assert_eq!(cl2.version_revision("shared").await.unwrap(), 1);
        assert_eq!(
            active_group(&cl2, "shared").await.as_deref(),
            Some("release-1")
        );
        let snapshot = cl2.load_control_snapshot(100).await.unwrap();
        assert_eq!(snapshot.revision, cl2_snapshot.revision);
        assert_eq!(snapshot.groups, cl2_snapshot.groups);
    };

    cl1.persist_version_group(&version_group("shared", "release-2", 2), 1)
        .await
        .unwrap();
    assert_eq!(
        active_group(&cl1, "shared").await.as_deref(),
        Some("release-2")
    );
    assert_cl2_unchanged().await;

    cl1.rollback_version_group("shared", "release-1", None, 2, Some("release-2"), None)
        .await
        .unwrap();
    assert_eq!(
        active_group(&cl1, "shared").await.as_deref(),
        Some("release-1")
    );
    assert_cl2_unchanged().await;

    cl1.withdraw_version_group("shared", "release-1", None, 3)
        .await
        .unwrap();
    assert_eq!(active_group(&cl1, "shared").await, None);
    assert_cl2_unchanged().await;

    // A CAS revision of one cluster is meaningless in the other.
    assert!(matches!(
        cl2.persist_version_group(&version_group("shared", "release-3", 3), 4)
            .await,
        Err(TempestError::Conflict(_))
    ));
    let cl1_state = cl1.state_revision().await.unwrap();
    cl2.withdraw_version_group("shared", "release-1", None, 1)
        .await
        .unwrap();
    assert_eq!(cl1.state_revision().await.unwrap(), cl1_state);
    assert_eq!(cl1.version_revision("shared").await.unwrap(), 4);
    assert_eq!(cl1.load_version_groups().await.unwrap().len(), 2);

    // A fresh cluster starts empty and does not adopt `default` or any other rows.
    let cl3 = PersistenceStore::create_cluster(&url, &"cl3".parse().unwrap())
        .await
        .unwrap();
    assert!(cl3.load_version_groups().await.unwrap().is_empty());
    assert_eq!(cl3.state_revision().await.unwrap(), 0);
    assert_eq!(cl3.version_revision("shared").await.unwrap(), 0);
    // Once other clusters exist, `default` too must be created explicitly.
    let default = PersistenceStore::create_cluster(&url, &Default::default())
        .await
        .unwrap();
    assert!(default.load_version_groups().await.unwrap().is_empty());
}

#[tokio::test]
async fn boot_sessions_with_one_client_ip_are_independent_per_cluster() {
    with_isolated_test_database(assert_boot_sessions_are_independent).await;
}

async fn assert_boot_sessions_are_independent(url: String) {
    let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    let cl2 = PersistenceStore::create_cluster(&url, &"cl2".parse().unwrap())
        .await
        .unwrap();
    let release = version_group("p1", "r1", 1);
    cl1.persist_version_group(&release, 0).await.unwrap();
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    let (token1, token2) = ([1u8; 32], [2u8; 32]);
    cl1.persist_boot_session(ip, &session("p1", Some(token1), None))
        .await
        .unwrap();
    cl2.persist_boot_session(ip, &session("p2", Some(token2), None))
        .await
        .unwrap();

    // Pinning resolves only within the session's own cluster.
    assert!(
        cl1.pin_boot_session(ip, 1, &pin_of(&release))
            .await
            .unwrap()
    );
    assert!(
        !cl2.pin_boot_session(ip, 1, &pin_of(&release))
            .await
            .unwrap()
    );
    let cl2_sessions = cl2.load_boot_sessions(10).await.unwrap();
    assert_eq!(cl2_sessions.len(), 1);
    assert_eq!(cl2_sessions[0].1.boot_profile, "p2");
    assert!(cl2_sessions[0].1.pinned_boot_chain.is_none());
    let cl1_sessions = cl1.load_boot_sessions(10).await.unwrap();
    assert_eq!(
        cl1_sessions[0].1.pinned_boot_chain.as_ref(),
        Some(&pin_of(&release))
    );

    // Revocation by token never reaches the other cluster's session.
    assert!(
        !cl2.delete_boot_session_with_token(ip, &token1)
            .await
            .unwrap()
    );
    assert!(
        cl2.delete_boot_session_with_token(ip, &token2)
            .await
            .unwrap()
    );
    assert!(cl2.load_boot_sessions(10).await.unwrap().is_empty());
    assert_eq!(cl1.load_boot_sessions(10).await.unwrap().len(), 1);
    cl2.delete_boot_session(ip).await.unwrap();
    assert_eq!(cl1.load_boot_sessions(10).await.unwrap().len(), 1);

    // Pruning removes only the pruning cluster's expired rows.
    cl2.persist_boot_session(ip, &session("p2", None, None))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tempest_boot_sessions SET expires_at = '2000-01-01T00:00:00+00:00'
         WHERE cluster_id = 'cl1'",
    )
    .execute(&cl1.pool)
    .await
    .unwrap();
    cl2.prune_expired_boot_sessions().await.unwrap();
    assert_eq!(rows_in(&cl1, "tempest_boot_sessions", "cl1").await, 1);
    cl1.prune_expired_boot_sessions().await.unwrap();
    assert_eq!(rows_in(&cl1, "tempest_boot_sessions", "cl1").await, 0);
    assert_eq!(rows_in(&cl1, "tempest_boot_sessions", "cl2").await, 1);

    // The session load limit counts one cluster only.
    for host in 1..=3 {
        let ip: IpAddr = format!("198.51.100.{host}").parse().unwrap();
        cl1.persist_boot_session(ip, &session("p1", None, None))
            .await
            .unwrap();
    }
    assert_eq!(cl2.load_boot_sessions(1).await.unwrap().len(), 1);
    assert!(cl1.load_boot_sessions(2).await.is_err());
    assert_eq!(cl1.load_boot_sessions(3).await.unwrap().len(), 3);
}

#[tokio::test]
async fn retention_counts_and_prunes_one_cluster_only() {
    with_isolated_test_database(assert_retention_is_per_cluster).await;
}

async fn assert_retention_is_per_cluster(url: String) {
    let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    let cl2 = PersistenceStore::create_cluster(&url, &"cl2".parse().unwrap())
        .await
        .unwrap();
    // Together above MAX_PERSISTED_GROUPS, each cluster alone within it.
    for version in 1..=60u64 {
        let group = version_group("p", &format!("r{version}"), version);
        cl2.persist_version_group(&group, version as i64 - 1)
            .await
            .unwrap();
        cl1.persist_version_group(&group, version as i64 - 1)
            .await
            .unwrap();
    }
    assert_eq!(rows_in(&cl1, "tempest_version_groups", "cl1").await, 60);
    assert_eq!(rows_in(&cl1, "tempest_version_groups", "cl2").await, 60);
    for version in 61..=101u64 {
        let group = version_group("p", &format!("r{version}"), version);
        cl1.persist_version_group(&group, version as i64 - 1)
            .await
            .unwrap();
    }
    assert_eq!(
        rows_in(&cl1, "tempest_version_groups", "cl1").await,
        MAX_PERSISTED_GROUPS as i64
    );
    let cl2_groups = cl2.load_version_groups().await.unwrap();
    assert_eq!(cl2_groups.len(), 60);
    assert!(cl2_groups.iter().any(|(group, _)| group.group_id == "r1"));
    assert!(
        !cl1.load_version_groups()
            .await
            .unwrap()
            .iter()
            .any(|(group, _)| group.group_id == "r1")
    );
}

#[tokio::test]
async fn coordinated_deletion_leases_and_fences_are_per_cluster() {
    with_isolated_test_database(assert_coordinated_deletion_is_per_cluster).await;
}

async fn assert_coordinated_deletion_is_per_cluster(url: String) {
    let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    let cl1_peer = PersistenceStore::connect(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    let cl2 = PersistenceStore::create_cluster(&url, &"cl2".parse().unwrap())
        .await
        .unwrap();
    let cl2_peer = PersistenceStore::connect(&url, &"cl2".parse().unwrap())
        .await
        .unwrap();
    let cl3 = PersistenceStore::create_cluster(&url, &"cl3".parse().unwrap())
        .await
        .unwrap();

    // Deletion mode in cl1 and cl3 and ordinary mode in cl2 serve together.
    cl1.ensure_serving_admission(true).await.unwrap();
    cl2.ensure_serving_admission(false).await.unwrap();
    cl2_peer.ensure_serving_admission(false).await.unwrap();
    cl3.ensure_serving_admission(true).await.unwrap();
    for exclusive in [true, false] {
        let error = cl1_peer
            .ensure_serving_admission(exclusive)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("cluster cl1"), "{error}");
    }
    assert_eq!(protocol_of(&cl1, "cl1").await, runtime_protocol(true));
    assert_eq!(protocol_of(&cl1, "cl2").await, runtime_protocol(false));

    let old = version_group("p", "old", 1);
    let new = version_group("p", "new", 2);
    for store in [&cl1, &cl2, &cl3] {
        store.persist_version_group(&old, 0).await.unwrap();
        store.persist_version_group(&new, 1).await.unwrap();
    }

    // A cl1 reader blocks only cl1 deletion of that identity.
    let reader = cl1.register_reader(&pin_of(&old)).await.unwrap();
    cl3.delete_sql_group(&old, 2).await.unwrap();
    assert!(matches!(
        cl1.delete_sql_group(&old, 2).await,
        Err(DeleteError::Blocked(blockers)) if blockers == [DeleteBlocker::TransferPinned]
    ));
    drop(reader);
    tokio::time::timeout(Duration::from_secs(10), async {
        while rows_in(&cl1, "tempest_group_readers", "cl1").await != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    cl1.delete_sql_group(&old, 2).await.unwrap();

    // cl1 and cl3 tombstones and reservations do not fence cl2.
    for (cluster, expected) in [("cl1", 1), ("cl2", 0), ("cl3", 1)] {
        assert_eq!(
            rows_in(&cl1, "tempest_group_tombstones", cluster).await,
            expected
        );
        assert_eq!(rows_in(&cl1, RESERVATIONS, cluster).await, expected);
    }
    assert!(matches!(
        cl1.persist_version_group(&version_group("p", "old", 3), 3)
            .await,
        Err(TempestError::Conflict(_))
    ));
    cl2.rollback_version_group("p", "old", None, 2, Some("new"), None)
        .await
        .unwrap();
    cl2.persist_boot_session(
        "192.0.2.9".parse().unwrap(),
        &session("p", None, Some(pin_of(&old))),
    )
    .await
    .unwrap();
    assert_eq!(active_group(&cl2, "p").await.as_deref(), Some("old"));

    // Managed names are recorded per deletion-mode cluster only.
    assert!(rows_in(&cl1, "tempest_managed_names", "cl1").await >= 1);
    assert_eq!(rows_in(&cl1, "tempest_managed_names", "cl2").await, 0);
    assert!(
        cl1.check_unmanaged_admission("p", "artifact.bin")
            .await
            .is_err()
    );
    cl2.check_unmanaged_admission("p", "artifact.bin")
        .await
        .unwrap();
    assert_eq!(rows_in(&cl1, "tempest_group_readers", "cl2").await, 0);
}

fn runtime_protocol(exclusive: bool) -> i32 {
    let selected = super::deletion_coordination::PRE_CLUSTER_PROTOCOLS
        .iter()
        .map(|(_, new)| *new)
        .collect::<Vec<_>>();
    // [unselected, ordinary, deletion]
    if exclusive { selected[2] } else { selected[1] }
}

/// Pre-cluster DDL, copied verbatim from the last release without clusters.
fn pre_cluster_schema(mysql: bool) -> Vec<String> {
    let json = if mysql { "MEDIUMTEXT" } else { "TEXT" };
    let suffix = if mysql {
        " ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin"
    } else {
        ""
    };
    let names_json = if mysql {
        "TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
    } else {
        "TEXT"
    };
    let mut statements = vec![
        format!(
            "CREATE TABLE IF NOT EXISTS tempest_version_groups (
            boot_profile VARCHAR(64) NOT NULL,
            group_id VARCHAR(128) NOT NULL,
            version_id BIGINT NOT NULL,
            created_at TEXT NOT NULL,
            manifest_digest VARCHAR(128) NOT NULL,
            manifest_signature TEXT NULL,
            manifest_json {json} NOT NULL,
            files_json {json} NOT NULL,
            inherits_from VARCHAR(64) NULL,
            active BOOLEAN NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (boot_profile, group_id)
        )"
        ),
        "CREATE TABLE IF NOT EXISTS tempest_boot_sessions (
                client_ip VARCHAR(64) NOT NULL PRIMARY KEY,
                boot_profile VARCHAR(64) NOT NULL,
                client_mac VARCHAR(32) NULL,
                serial VARCHAR(128) NULL,
                trace_id VARCHAR(128) NULL,
                boot_epoch BIGINT NOT NULL DEFAULT 1,
                pinned_group_id VARCHAR(128) NULL,
                pinned_version_id BIGINT NULL,
                pinned_manifest_digest VARCHAR(128) NULL,
                base_boot_profile VARCHAR(64) NULL,
                base_group_id VARCHAR(128) NULL,
                base_version_id BIGINT NULL,
                base_manifest_digest VARCHAR(128) NULL,
                artifact_token_hash VARCHAR(64) NULL,
                expires_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"
        .into(),
        "CREATE TABLE IF NOT EXISTS tempest_profile_revisions (
                boot_profile VARCHAR(64) NOT NULL PRIMARY KEY,
                revision BIGINT NOT NULL
            )"
        .into(),
        "CREATE TABLE IF NOT EXISTS tempest_state_revision (
                singleton_id INTEGER NOT NULL PRIMARY KEY,
                revision BIGINT NOT NULL
            )"
        .into(),
        format!(
            "CREATE TABLE IF NOT EXISTS tempest_serving_namespace (id INTEGER PRIMARY KEY, protocol INTEGER NOT NULL){suffix}"
        ),
        format!(
            "CREATE TABLE IF NOT EXISTS tempest_group_tombstones (
            boot_profile VARCHAR(64) NOT NULL, group_id VARCHAR(128) NOT NULL,
            names_json {names_json} NOT NULL, PRIMARY KEY (boot_profile, group_id)){suffix}"
        ),
        "CREATE TABLE IF NOT EXISTS tempest_serving_generation (id INTEGER PRIMARY KEY, generation BIGINT NOT NULL)".into(),
    ];
    for (table, key) in [
        ("tempest_group_readers", "PRIMARY KEY (operation_id)"),
        (
            "tempest_group_deletion_reservations",
            "PRIMARY KEY (boot_profile, group_id), UNIQUE (operation_id)",
        ),
    ] {
        statements.push(format!(
            "CREATE TABLE IF NOT EXISTS {table} (
                    operation_id VARCHAR(32) NOT NULL,
                    boot_profile VARCHAR(64) NOT NULL,
                    group_id VARCHAR(128) NOT NULL,
                    version_id BIGINT NOT NULL,
                    manifest_digest VARCHAR(64) NOT NULL,
                    {key}
                ){suffix}"
        ));
    }
    for (table, index, columns) in [
        (
            "tempest_group_readers",
            "tempest_readers_group_idx",
            "boot_profile, group_id",
        ),
        (
            "tempest_boot_sessions",
            "tempest_sessions_group_idx",
            "boot_profile, pinned_group_id",
        ),
        (
            "tempest_boot_sessions",
            "tempest_sessions_base_group_idx",
            "base_boot_profile, base_group_id",
        ),
        (
            "tempest_version_groups",
            "tempest_groups_inherits_from_idx",
            "inherits_from",
        ),
    ] {
        statements.push(format!("CREATE INDEX {index} ON {table} ({columns})"));
    }
    statements.extend([
        "CREATE TABLE IF NOT EXISTS tempest_managed_names (name_hash VARCHAR(64) PRIMARY KEY)".into(),
        "CREATE TABLE IF NOT EXISTS tempest_deletion_safety (id INTEGER PRIMARY KEY, reader_tracking_exhausted INTEGER NOT NULL, ownership_ready INTEGER NOT NULL)".into(),
        "CREATE TABLE IF NOT EXISTS tempest_reader_capacity (id INTEGER PRIMARY KEY, registered_count BIGINT NOT NULL)".into(),
    ]);
    statements
}

const READER_ID: &str = "0123456789abcdef0123456789abcdef";
const RESERVATION_ID: &str = "fedcba9876543210fedcba9876543210";
const LEGACY_IP: &str = "192.0.2.10";

/// Builds the pre-cluster schema with releases, a pinned session, singletons
/// and deletion-mode state, as a pre-cluster binary would have written them.
async fn create_pre_cluster_database(url: &str) {
    let mysql = url.starts_with("mysql:");
    let pool = sqlx::AnyPool::connect(url).await.unwrap();
    for statement in pre_cluster_schema(mysql) {
        sqlx::query(&statement).execute(&pool).await.unwrap();
    }
    let digest = "00".repeat(32);
    let now = crate::timestamp::to_rfc3339(jiff::Timestamp::now());
    let expires = crate::timestamp::to_rfc3339(jiff::Timestamp::now() + Duration::from_secs(3600));
    for (group_id, version, active) in [("old", 1u64, "FALSE"), ("current", 2, "TRUE")] {
        let group = version_group("legacy", group_id, version);
        let manifest = serde_json::to_string(&PersistedManifest::from(&group.manifest)).unwrap();
        let files: Vec<PersistedFileVersion> = group.files.iter().map(Into::into).collect();
        let files = serde_json::to_string(&files).unwrap();
        sqlx::query(&placeholders(
            mysql,
            &format!(
                "INSERT INTO tempest_version_groups
                 (boot_profile, group_id, version_id, created_at, manifest_digest,
                  manifest_signature, manifest_json, files_json, active, updated_at, inherits_from)
                 VALUES (?, ?, ?, ?, ?, NULL, ?, ?, {active}, ?, NULL)"
            ),
        ))
        .bind("legacy")
        .bind(group_id)
        .bind(version as i64)
        .bind(crate::timestamp::to_rfc3339(group.created_at))
        .bind(&digest)
        .bind(manifest)
        .bind(files)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(&placeholders(
        mysql,
        "INSERT INTO tempest_boot_sessions
         (client_ip, boot_profile, boot_epoch, pinned_group_id, pinned_version_id,
          pinned_manifest_digest, expires_at, updated_at)
         VALUES (?, 'legacy', 1, 'current', 2, ?, ?, ?)",
    ))
    .bind(LEGACY_IP)
    .bind(&digest)
    .bind(&expires)
    .bind(&now)
    .execute(&pool)
    .await
    .unwrap();
    let name_hash = hex::encode(sha2::Sha256::digest(b"artifact.bin"));
    for statement in [
        "INSERT INTO tempest_profile_revisions (boot_profile, revision) VALUES ('legacy', 2)".to_string(),
        "INSERT INTO tempest_state_revision (singleton_id, revision) VALUES (1, 5)".into(),
        "INSERT INTO tempest_serving_namespace (id, protocol) VALUES (1, 3)".into(),
        "INSERT INTO tempest_serving_generation (id, generation) VALUES (1, 7)".into(),
        "INSERT INTO tempest_deletion_safety VALUES (1, 0, 1)".into(),
        "INSERT INTO tempest_reader_capacity (id, registered_count) VALUES (1, 1)".into(),
        format!(
            "INSERT INTO tempest_group_readers (operation_id, boot_profile, group_id, version_id, manifest_digest)
             VALUES ('{READER_ID}', 'legacy', 'current', 2, '{digest}')"
        ),
        format!(
            "INSERT INTO tempest_group_deletion_reservations (operation_id, boot_profile, group_id, version_id, manifest_digest)
             VALUES ('{RESERVATION_ID}', 'legacy', 'deleted', 3, '{digest}')"
        ),
        "INSERT INTO tempest_group_tombstones (boot_profile, group_id, names_json)
         VALUES ('legacy', 'deleted', '[\"artifact.bin\"]')"
            .into(),
        format!("INSERT INTO tempest_managed_names (name_hash) VALUES ('{name_hash}')"),
    ] {
        sqlx::query(&statement).execute(&pool).await.unwrap();
    }
    pool.close().await;
}

/// Every table, key and index has the cluster-scoped layout.
async fn assert_cluster_layout(store: &PersistenceStore) {
    for (table, key) in CLUSTER_SCOPED_TABLES {
        let expected: Vec<String> = std::iter::once("cluster_id")
            .chain(key.iter().copied())
            .map(String::from)
            .collect();
        let primary = store.table_keys(table, true).await.unwrap();
        assert_eq!(primary.len(), 1, "{table}");
        assert_eq!(primary[0].1, expected, "{table}");
        assert!(
            !store.column_has_default(table, "cluster_id").await.unwrap(),
            "{table}: a statement omitting the cluster must fail"
        );
    }
    let unique = store.table_keys(RESERVATIONS, false).await.unwrap();
    assert_eq!(unique.len(), 1, "{unique:?}");
    assert_eq!(unique[0].1, ["cluster_id", "operation_id"]);
    for index in &CLUSTER_INDEXES {
        assert_eq!(
            store
                .index_leading_column(index.table, index.name)
                .await
                .unwrap()
                .as_deref(),
            Some("cluster_id"),
            "{}",
            index.name
        );
    }
}

/// The upgrade placed every pre-cluster row in cluster `default`.
async fn assert_only_default_rows(store: &PersistenceStore) {
    for (table, _) in CLUSTER_SCOPED_TABLES {
        let total: i64 = sqlx::query_scalar(&format!(
            "SELECT CAST(COUNT(*) AS {}) FROM {table} WHERE cluster_id <> 'default'",
            if is_mysql(store) { "SIGNED" } else { "BIGINT" }
        ))
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(total, 0, "{table} has rows outside the default cluster");
    }
}

/// Every pre-cluster row survives in cluster `default` and is served.
async fn assert_legacy_data(store: &PersistenceStore) {
    assert_eq!(store.state_revision().await.unwrap(), 5);
    assert_eq!(store.version_revision("legacy").await.unwrap(), 2);
    let snapshot = store.load_control_snapshot(10).await.unwrap();
    assert_eq!(snapshot.groups.len(), 2);
    assert!(
        snapshot
            .groups
            .iter()
            .any(|(group, active)| group.group_id == "current" && *active)
    );
    let ip: IpAddr = LEGACY_IP.parse().unwrap();
    let (_, entry) = snapshot
        .sessions
        .iter()
        .find(|(candidate, _)| *candidate == ip)
        .unwrap();
    assert_eq!(
        entry
            .pinned_boot_chain
            .as_ref()
            .map(|pin| pin.group_id.as_str()),
        Some("current")
    );
    assert_eq!(rows_in(store, "tempest_group_readers", "default").await, 1);
    assert_eq!(rows_in(store, RESERVATIONS, "default").await, 1);
    assert_eq!(
        rows_in(store, "tempest_group_tombstones", "default").await,
        1
    );
    assert_eq!(rows_in(store, "tempest_managed_names", "default").await, 1);
}

#[tokio::test]
async fn pre_cluster_databases_migrate_into_the_default_cluster() {
    with_isolated_test_database(assert_pre_cluster_migration).await;
}

async fn assert_pre_cluster_migration(url: String) {
    create_pre_cluster_database(&url).await;
    let store = PersistenceStore::connect(&url, &Default::default())
        .await
        .unwrap();
    assert_cluster_layout(&store).await;
    assert_only_default_rows(&store).await;
    assert_legacy_data(&store).await;
    // Deletion mode survives as the new deletion protocol, and is served.
    assert_eq!(protocol_of(&store, "default").await, runtime_protocol(true));
    store.ensure_serving_admission(true).await.unwrap();
    assert!(matches!(
        store
            .persist_version_group(&version_group("legacy", "deleted", 3), 2)
            .await,
        Err(TempestError::Conflict(_))
    ));
    assert!(
        store
            .check_unmanaged_admission("legacy", "artifact.bin")
            .await
            .is_err()
    );

    // Re-running the migration is a no-op: no DDL and no protocol rewrite.
    let again = PersistenceStore::connect(&url, &Default::default())
        .await
        .unwrap();
    assert_eq!(again.migrate_cluster_scope().await.unwrap(), 0);
    assert_cluster_layout(&again).await;
    assert_eq!(again.state_revision().await.unwrap(), 5);

    // A new cluster starts empty and leaves `default` untouched.
    let before: Vec<i64> = futures_util::future::join_all(
        CLUSTER_SCOPED_TABLES
            .iter()
            .map(|(table, _)| rows_in(&store, table, "default")),
    )
    .await;
    let fresh = PersistenceStore::create_cluster(&url, &"cl9".parse().unwrap())
        .await
        .unwrap();
    assert!(fresh.load_version_groups().await.unwrap().is_empty());
    assert!(fresh.load_boot_sessions(10).await.unwrap().is_empty());
    assert_eq!(fresh.state_revision().await.unwrap(), 0);
    fresh.ensure_serving_admission(false).await.unwrap();
    assert_eq!(protocol_of(&store, "cl9").await, runtime_protocol(false));
    let after: Vec<i64> = futures_util::future::join_all(
        CLUSTER_SCOPED_TABLES
            .iter()
            .map(|(table, _)| rows_in(&store, table, "default")),
    )
    .await;
    assert_eq!(before, after);
    assert_eq!(store.state_revision().await.unwrap(), 5);
    assert_eq!(protocol_of(&store, "default").await, runtime_protocol(true));

    assert_pre_cluster_binaries_refuse(&store).await;
}

/// A pre-cluster binary started by mistake must neither write nor run DDL.
///
/// Replays, in order, the startup statements of pre-cluster binaries (v0.1.0
/// and later) that reach existing tables. On PostgreSQL the first one fails.
/// MySQL `INSERT IGNORE` downgrades missing-column and CHECK errors to
/// warnings, so the non-empty CHECK must make those inserts write nothing
/// (MariaDB instead fails them); the index names must exist so index creation
/// is skipped; and the first non-ignorable statement must fail. Its protocols
/// are refused as well.
async fn assert_pre_cluster_binaries_refuse(store: &PersistenceStore) {
    let protocols: Vec<i32> =
        sqlx::query_scalar("SELECT protocol FROM tempest_serving_namespace WHERE id = 1")
            .fetch_all(&store.pool)
            .await
            .unwrap();
    assert!(!protocols.is_empty());
    for exclusive in [false, true] {
        let accepted_by_old_binary = [1, if exclusive { 3 } else { 2 }];
        assert!(
            protocols
                .iter()
                .all(|protocol| !accepted_by_old_binary.contains(protocol)),
            "{protocols:?}"
        );
    }
    let execute =
        |statement: &'static str| async move { sqlx::query(statement).execute(&store.pool).await };
    if is_mysql(store) {
        for statement in [
            "INSERT IGNORE INTO tempest_state_revision (singleton_id, revision) VALUES (1, 0)",
            "INSERT IGNORE INTO tempest_serving_generation (id, generation) VALUES (1, 0)",
        ] {
            // Either outcome is safe; the empty-cluster check below decides.
            let _ = execute(statement).await;
        }
        // Old binaries create these only when the name is missing.
        for index in &CLUSTER_INDEXES {
            assert!(
                store
                    .index_leading_column(index.table, index.name)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        let refused = execute("INSERT IGNORE INTO tempest_deletion_safety VALUES (1, 0, 0)").await;
        assert!(refused.is_err(), "pre-cluster startup must fail here");
    } else {
        let refused = execute(
            "INSERT INTO tempest_state_revision (singleton_id, revision) VALUES (1, 0)
             ON CONFLICT (singleton_id) DO NOTHING",
        )
        .await;
        assert!(refused.is_err(), "pre-cluster startup must fail here");
    }
    // A pre-cluster node left running cannot write into any cluster either.
    for statement in [
        "INSERT INTO tempest_profile_revisions (boot_profile, revision) VALUES ('stale-node', 0)",
        "INSERT INTO tempest_boot_sessions (client_ip, boot_profile, expires_at, updated_at)
         VALUES ('192.0.2.99', 'stale-node', 'x', 'x')",
    ] {
        assert!(execute(statement).await.is_err(), "{statement}");
    }
    if is_mysql(store) {
        for statement in [
            "INSERT IGNORE INTO tempest_profile_revisions (boot_profile, revision) VALUES ('stale-node', 0)",
            "INSERT IGNORE INTO tempest_managed_names (name_hash) VALUES ('stale-node')",
        ] {
            let _ = execute(statement).await;
        }
    }
    for (table, _) in CLUSTER_SCOPED_TABLES {
        assert_eq!(rows_in(store, table, "").await, 0, "{table}");
    }
    assert_cluster_layout(store).await;
}

#[tokio::test]
async fn concurrent_pre_cluster_migrators_serialize() {
    with_isolated_test_database(assert_concurrent_migrators_serialize).await;
}

async fn assert_concurrent_migrators_serialize(url: String) {
    create_pre_cluster_database(&url).await;
    let (default, cl2) = (ClusterId::default(), "cl2".parse().unwrap());
    let (first, second, early) = tokio::join!(
        PersistenceStore::connect(&url, &default),
        PersistenceStore::connect(&url, &default),
        PersistenceStore::create_cluster(&url, &cl2),
    );
    let (first, _second) = (first.unwrap(), second.unwrap());
    // Creation either follows the upgrade or refuses to perform it.
    if let Err(error) = early {
        assert!(error.to_string().contains("not yet upgraded"), "{error}");
    }
    let other = PersistenceStore::create_cluster(&url, &cl2).await.unwrap();
    assert_cluster_layout(&first).await;
    assert_legacy_data(&first).await;
    assert!(other.load_version_groups().await.unwrap().is_empty());
    let unselected = super::deletion_coordination::PRE_CLUSTER_PROTOCOLS[0].1;
    assert_eq!(protocol_of(&first, "cl2").await, unselected);
}

#[tokio::test]
async fn interrupted_cluster_migration_recovers_on_restart() {
    with_isolated_test_database(assert_interrupted_migration_recovers).await;
}

async fn assert_interrupted_migration_recovers(url: String) {
    create_pre_cluster_database(&url).await;
    let mysql = url.starts_with("mysql:");
    let column = super::cluster_scope::backfill_column_sql(if mysql {
        DatabaseDialect::MySql
    } else {
        DatabaseDialect::Postgres
    });
    let rebuild = |table: &str, key: &str| {
        if mysql {
            vec![format!(
                "ALTER TABLE {table} ADD COLUMN cluster_id {column}, DROP PRIMARY KEY, ADD PRIMARY KEY ({key})"
            )]
        } else {
            vec![
                format!("ALTER TABLE {table} ADD COLUMN cluster_id {column}"),
                format!("ALTER TABLE {table} DROP CONSTRAINT {table}_pkey"),
                format!("ALTER TABLE {table} ADD PRIMARY KEY ({key})"),
            ]
        }
    };
    // Simulate a crash after some steps: one table has only its column, some
    // are complete, a new key coexists with the one it replaces, one index is
    // already cluster-prefixed, another is missing, and the namespace still
    // holds a pre-cluster protocol.
    let mut steps = vec![
        format!("ALTER TABLE tempest_version_groups ADD COLUMN cluster_id {column}"),
        format!("ALTER TABLE tempest_serving_namespace ADD COLUMN cluster_id {column}"),
    ];
    steps.extend(rebuild("tempest_boot_sessions", "cluster_id, client_ip"));
    steps.extend(rebuild("tempest_group_readers", "cluster_id, operation_id"));
    steps.extend(rebuild(RESERVATIONS, "cluster_id, boot_profile, group_id"));
    let index_dropped = if mysql {
        "DROP INDEX tempest_readers_group_idx ON tempest_group_readers"
    } else {
        "DROP INDEX tempest_readers_group_idx"
    };
    let sessions_index_dropped = if mysql {
        "DROP INDEX tempest_sessions_group_idx ON tempest_boot_sessions"
    } else {
        "DROP INDEX tempest_sessions_group_idx"
    };
    steps.extend([
        format!(
            "ALTER TABLE {RESERVATIONS} ADD CONSTRAINT tempest_reservations_operation_key
             UNIQUE (cluster_id, operation_id)"
        ),
        index_dropped.into(),
        "CREATE INDEX tempest_readers_group_idx
             ON tempest_group_readers (cluster_id, boot_profile, group_id)"
            .into(),
        sessions_index_dropped.into(),
    ]);
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    for step in steps {
        sqlx::query(&step).execute(&pool).await.unwrap();
    }
    pool.close().await;

    let store = PersistenceStore::connect(&url, &Default::default())
        .await
        .unwrap();
    assert_cluster_layout(&store).await;
    assert_only_default_rows(&store).await;
    assert_legacy_data(&store).await;
    assert_eq!(protocol_of(&store, "default").await, runtime_protocol(true));
    assert_eq!(store.migrate_cluster_scope().await.unwrap(), 0);
    assert_pre_cluster_binaries_refuse(&store).await;
}

#[tokio::test]
async fn unknown_clusters_are_refused_until_created() {
    with_isolated_test_database(assert_unknown_clusters_are_refused).await;
}

async fn assert_unknown_clusters_are_refused(url: String) {
    // `default` needs no creation, so single-cluster deployments are unchanged.
    let default = PersistenceStore::connect(&url, &Default::default())
        .await
        .unwrap();
    let refused = PersistenceStore::connect(&url, &"cl1".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&refused, TempestError::Config(reason) if reason.contains("--create-sql-cluster")),
        "{refused:?}"
    );
    assert!(
        PersistenceStore::recover_abandoned_readers(&url, &"cl1".parse().unwrap(), true)
            .await
            .is_err()
    );
    // A refused cluster leaves no state behind.
    assert_eq!(rows_in(&default, "tempest_state_revision", "cl1").await, 0);

    let created = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    PersistenceStore::connect(&url, &"cl1".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(created.state_revision().await.unwrap(), 0);
}

/// A configuration that lost its `cluster_id` falls back to `default`; once
/// another cluster exists that must fail rather than serve an empty cluster.
#[tokio::test]
async fn implicit_default_cluster_is_refused_once_clusters_exist() {
    with_isolated_test_database(|url| async move {
        let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
            .await
            .unwrap();
        let refused = PersistenceStore::connect(&url, &ClusterId::default())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&refused, TempestError::Config(reason) if reason.contains("--create-sql-cluster")),
            "{refused:?}"
        );
        assert_eq!(rows_in(&cl1, "tempest_state_revision", "default").await, 0);
        PersistenceStore::create_cluster(&url, &ClusterId::default())
            .await
            .unwrap();
        PersistenceStore::connect(&url, &ClusterId::default())
            .await
            .unwrap();
    })
    .await;
}

/// A cluster whose creation stopped after its state revision row is completed
/// by the next start instead of serving with missing coordination singletons.
#[tokio::test]
async fn interrupted_cluster_creation_completes_on_next_start() {
    with_isolated_test_database(|url| async move {
        let cluster: ClusterId = "cl1".parse().unwrap();
        let store = PersistenceStore::create_cluster(&url, &cluster)
            .await
            .unwrap();
        let singletons = [
            "tempest_serving_namespace",
            "tempest_serving_generation",
            "tempest_deletion_safety",
            "tempest_reader_capacity",
        ];
        let mut created = Vec::new();
        for table in singletons {
            created.push(rows_in(&store, table, "cl1").await);
            let sql = placeholders(
                is_mysql(&store),
                &format!("DELETE FROM {table} WHERE cluster_id = ?"),
            );
            sqlx::query(&sql)
                .bind("cl1")
                .execute(&store.pool)
                .await
                .unwrap();
        }
        assert!(created.iter().all(|rows| *rows == 1), "{created:?}");

        let restarted = PersistenceStore::connect(&url, &cluster).await.unwrap();
        for table in singletons {
            assert_eq!(rows_in(&restarted, table, "cl1").await, 1, "{table}");
        }
        let unselected = super::deletion_coordination::PRE_CLUSTER_PROTOCOLS[0].1;
        assert_eq!(protocol_of(&restarted, "cl1").await, unselected);
    })
    .await;
}

/// A MySQL server that accepts but ignores `CHECK`, or a schema whose
/// constraint was removed, is simulated by dropping the constraint: startup
/// must refuse it rather than silently lose the old-binary write guard. Servers
/// too old to enforce `CHECK` are refused by version before any DDL.
#[tokio::test]
async fn mysql_servers_that_ignore_check_constraints_are_refused() {
    with_isolated_test_database(|url| async move {
        if !url.starts_with("mysql:") {
            return;
        }
        let store = PersistenceStore::connect(&url, &ClusterId::default())
            .await
            .unwrap();
        // MySQL stores the column CHECK as a named table constraint; MariaDB
        // keeps it in the column definition.
        let version: String = sqlx::query_scalar("SELECT VERSION()")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        let drop_check = if version.contains("MariaDB") {
            "ALTER TABLE tempest_state_revision MODIFY COLUMN cluster_id
             VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL"
                .to_string()
        } else {
            let constraint: String = sqlx::query_scalar(
                "SELECT CONSTRAINT_NAME FROM information_schema.TABLE_CONSTRAINTS
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tempest_state_revision'
                   AND CONSTRAINT_TYPE = 'CHECK'",
            )
            .fetch_one(&store.pool)
            .await
            .unwrap();
            format!("ALTER TABLE tempest_state_revision DROP CONSTRAINT `{constraint}`")
        };
        sqlx::query(&drop_check).execute(&store.pool).await.unwrap();

        let refused = PersistenceStore::connect(&url, &ClusterId::default())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&refused, TempestError::Config(reason) if reason.contains("does not enforce CHECK")),
            "{refused:?}"
        );
        // The probe row is always rolled back.
        assert_eq!(rows_in(&store, "tempest_state_revision", "").await, 0);
    })
    .await;
}

#[tokio::test]
async fn other_schema_versions_are_refused() {
    with_isolated_test_database(assert_other_schema_versions_are_refused).await;
}

#[tokio::test]
async fn cluster_creation_never_upgrades_pre_cluster_state() {
    with_isolated_test_database(assert_creation_never_upgrades).await;
}

async fn assert_creation_never_upgrades(url: String) {
    create_pre_cluster_database(&url).await;
    let error = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&error, TempestError::Config(reason) if reason.contains("start a node of cluster default")),
        "{error:?}"
    );
    let probe = PersistenceStore::connect_unmigrated(&url, &ClusterId::default())
        .await
        .unwrap();
    for (table, _) in CLUSTER_SCOPED_TABLES {
        assert!(
            !probe.column_exists(table, "cluster_id").await.unwrap(),
            "{table} was migrated by cluster creation"
        );
    }
}

/// A fresh database needs no upgrade, so any cluster can be created first.
#[tokio::test]
async fn clusters_can_be_created_in_a_fresh_database_without_default() {
    with_isolated_test_database(|url| async move {
        let cl1 = PersistenceStore::create_cluster(&url, &"cl1".parse().unwrap())
            .await
            .unwrap();
        assert_cluster_layout(&cl1).await;
        assert_eq!(cl1.state_revision().await.unwrap(), 0);
        assert_eq!(rows_in(&cl1, "tempest_state_revision", "default").await, 0);
    })
    .await;
}

/// A creation that stopped before recording the schema version, in a new
/// database, left empty cluster-scoped tables: it is retried, not mistaken for
/// a pre-cluster database. Rows without a recorded version still mean an
/// unfinished upgrade, which creation refuses.
#[tokio::test]
async fn cluster_creation_interrupted_before_versioning_is_retried() {
    with_isolated_test_database(|url| async move {
        let cluster: ClusterId = "cl1".parse().unwrap();
        let store = PersistenceStore::create_cluster(&url, &cluster)
            .await
            .unwrap();
        for (table, _) in CLUSTER_SCOPED_TABLES {
            sqlx::query(&format!("DELETE FROM {table}"))
                .execute(&store.pool)
                .await
                .unwrap();
        }
        let forget_version = "DELETE FROM tempest_schema_version";
        sqlx::query(forget_version)
            .execute(&store.pool)
            .await
            .unwrap();

        let retried = PersistenceStore::create_cluster(&url, &cluster)
            .await
            .unwrap();
        assert_cluster_layout(&retried).await;
        assert_eq!(rows_in(&retried, "tempest_state_revision", "cl1").await, 1);
        assert_eq!(
            rows_in(&retried, "tempest_state_revision", "default").await,
            0
        );

        sqlx::query(forget_version)
            .execute(&retried.pool)
            .await
            .unwrap();
        let error = PersistenceStore::create_cluster(&url, &"cl2".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&error, TempestError::Config(reason) if reason.contains("start a node of cluster default")),
            "{error:?}"
        );
        assert_eq!(rows_in(&retried, "tempest_state_revision", "cl2").await, 0);
    })
    .await;
}

async fn assert_other_schema_versions_are_refused(url: String) {
    let store = PersistenceStore::connect(&url, &Default::default())
        .await
        .unwrap();
    store.state_revision().await.unwrap();
    sqlx::query("UPDATE tempest_schema_version SET version = version + 1 WHERE id = 1")
        .execute(&store.pool)
        .await
        .unwrap();
    // A running node stops refreshing and writing; startup and offline
    // recovery refuse.
    for error in [
        store.state_revision().await.err().unwrap(),
        store.load_control_snapshot(10).await.err().unwrap(),
        store
            .persist_version_group(&version_group("stale", "release", 1), 0)
            .await
            .err()
            .unwrap(),
        PersistenceStore::connect(&url, &Default::default())
            .await
            .err()
            .unwrap(),
        PersistenceStore::recover_abandoned_readers(&url, &Default::default(), true)
            .await
            .err()
            .unwrap(),
    ] {
        assert!(error.to_string().contains("schema version"), "{error}");
    }
}
