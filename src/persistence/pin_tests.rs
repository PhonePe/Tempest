// SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Durable first-pin prerequisites for any future coordinated SQL deletion.

use super::*;

async fn with_fixture<F, Fut>(test: F)
where
    F: FnOnce(PersistenceStore, IpAddr, BootChainPin) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(url) = crate::persistence::test_database_url() else {
        return;
    };
    let _database_slot = crate::persistence::test_database_slot().await;
    sqlx::any::install_default_drivers();
    let admin = sqlx::AnyPool::connect(&url).await.unwrap();
    let database = format!("tempest_pin_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE {database}"))
        .execute(&admin)
        .await
        .unwrap();
    let mut options: sqlx::any::AnyConnectOptions = url.parse().unwrap();
    options.database_url.set_path(&format!("/{database}"));
    let result = tokio::spawn(async move {
        let (store, ip, pin) = fixture(options.database_url.as_str()).await;
        test(store, ip, pin).await;
    })
    .await;
    crate::persistence::drop_test_database(&admin, &url, &database).await;
    admin.close().await;
    if let Err(error) = result {
        if error.is_panic() {
            std::panic::resume_unwind(error.into_panic());
        }
        panic!("pin test task cancelled: {error}");
    }
}

async fn fixture(url: &str) -> (PersistenceStore, IpAddr, BootChainPin) {
    let store = PersistenceStore::connect(url, &Default::default())
        .await
        .unwrap();
    let profile = format!("pin-{}", uuid::Uuid::new_v4());
    let group = super::tests::version_group(&profile, "release", 1);
    store.persist_version_group(&group, 0).await.unwrap();
    let ip = IpAddr::V6(std::net::Ipv6Addr::from(uuid::Uuid::new_v4().as_u128()));
    store
        .persist_boot_session(
            ip,
            &BootSessionEntry {
                trace_id: None,
                boot_profile: profile.clone(),
                client_mac: None,
                serial: None,
                boot_epoch: 2,
                artifact_token_hash: None,
                pinned_boot_chain: None,
                pinned_base_chain: None,
                expires_at: Instant::now() + Duration::from_secs(300),
            },
        )
        .await
        .unwrap();
    (
        store,
        ip,
        BootChainPin {
            boot_profile: profile,
            group_id: group.group_id,
            version_id: group.version_id,
            manifest_digest: group.manifest.manifest_digest,
        },
    )
}

#[tokio::test]
async fn first_pin_requires_exact_active_release_and_rolls_back_rejections() {
    with_fixture(|store, ip, pin| async move {
        let revision = store.state_revision().await.unwrap();
        for candidate in [
            BootChainPin {
                group_id: "missing".into(),
                ..pin.clone()
            },
            BootChainPin {
                manifest_digest: "ff".repeat(32),
                ..pin.clone()
            },
            BootChainPin {
                version_id: 2,
                ..pin.clone()
            },
            BootChainPin {
                boot_profile: "missing-profile".into(),
                ..pin.clone()
            },
        ] {
            assert!(!store.pin_boot_session(ip, 2, &candidate).await.unwrap());
            assert_eq!(store.state_revision().await.unwrap(), revision);
        }
        assert!(!store.pin_boot_session(ip, 1, &pin).await.unwrap());
        assert!(store.pin_boot_session(ip, 2, &pin).await.unwrap());
        assert_eq!(store.state_revision().await.unwrap(), revision + 1);
        assert!(!store.pin_boot_session(ip, 2, &pin).await.unwrap());
        assert_eq!(store.state_revision().await.unwrap(), revision + 1);
        store.delete_boot_session(ip).await.unwrap();
        assert!(!store.pin_boot_session(ip, 2, &pin).await.unwrap());
    })
    .await;
}

#[tokio::test]
async fn first_pin_rejects_expired_session_and_out_of_range_version() {
    with_fixture(|store, ip, pin| async move {
        let invalid = BootChainPin {
            version_id: u64::MAX,
            ..pin.clone()
        };
        assert!(matches!(
            store.pin_boot_session(ip, 2, &invalid).await,
            Err(TempestError::Persistence(_))
        ));
        let sql = match store.dialect {
            DatabaseDialect::Postgres => {
                "UPDATE tempest_boot_sessions SET expires_at = $1 WHERE client_ip = $2"
            }
            DatabaseDialect::MySql => {
                "UPDATE tempest_boot_sessions SET expires_at = ? WHERE client_ip = ?"
            }
        };
        sqlx::query(sql)
            .bind(crate::timestamp::to_rfc3339(
                jiff::Timestamp::now() - Duration::from_secs(1),
            ))
            .bind(ip.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        let revision = store.state_revision().await.unwrap();
        assert!(!store.pin_boot_session(ip, 2, &pin).await.unwrap());
        assert_eq!(store.state_revision().await.unwrap(), revision);
        store.delete_boot_session(ip).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn first_pin_waits_for_durable_writer_and_rejects_withdrawn_snapshot() {
    with_fixture(|store, ip, pin| async move {
        let revision = store.state_revision().await.unwrap();
        let mut tx = store.pool.begin().await.unwrap();
        store.bump_state_revision(&mut tx).await.unwrap();
        store
            .deactivate_groups_in_tx(&mut tx, &pin.boot_profile)
            .await
            .unwrap();
        let claim = store.pin_boot_session(ip, 2, &pin);
        tokio::pin!(claim);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut claim)
                .await
                .is_err()
        );
        tx.commit().await.unwrap();
        assert!(
            !tokio::time::timeout(Duration::from_secs(30), claim)
                .await
                .unwrap()
                .unwrap()
        );
        assert_eq!(store.state_revision().await.unwrap(), revision + 1);
        store.delete_boot_session(ip).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cancelling_waiting_first_pin_does_not_publish_or_advance_revision() {
    with_fixture(|store, ip, pin| async move {
        let revision = store.state_revision().await.unwrap();
        let mut tx = store.pool.begin().await.unwrap();
        store.lock_state_revision(&mut tx).await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                store.pin_boot_session(ip, 2, &pin)
            )
            .await
            .is_err()
        );
        drop(tx);
        assert_eq!(store.state_revision().await.unwrap(), revision);
        assert!(store.pin_boot_session(ip, 2, &pin).await.unwrap());
        store.delete_boot_session(ip).await.unwrap();
    })
    .await;
}

fn chain(group: &VersionGroup) -> BootChainPin {
    BootChainPin {
        boot_profile: group.boot_profile.clone(),
        group_id: group.group_id.clone(),
        version_id: group.version_id,
        manifest_digest: group.manifest.manifest_digest.clone(),
    }
}

/// One-file release named `name`, optionally declaring inheritance.
fn release(
    profile: &str,
    group_id: &str,
    version_id: u64,
    name: &str,
    inherits: Option<(&str, &[&str])>,
) -> VersionGroup {
    let mut group = super::tests::version_group(profile, group_id, version_id);
    group.files[0].logical_name = name.into();
    group.manifest.artifacts[0].logical_name = name.into();
    group.manifest.inherits = inherits.map(|(from, names)| {
        ReleaseInheritance::new(from, names.iter().map(|name| (*name).to_string()).collect())
            .unwrap()
    });
    group
}

async fn publish(store: &PersistenceStore, group: &VersionGroup) -> Result<(), TempestError> {
    let revision = store.version_revision(&group.boot_profile).await.unwrap();
    store.persist_version_group(group, revision).await
}

fn is_inheritance_conflict(result: &Result<(), TempestError>) -> bool {
    matches!(result, Err(error) if crate::features::versioning::inheritance_conflict_message(error).is_some())
}

#[tokio::test]
async fn first_pin_records_and_protects_the_inheritance_base_release() {
    use crate::persistence::deletion_coordination::{
        CoordinationError, CoordinationId, GroupIdentity,
    };

    with_fixture(|store, ip, pin| async move {
        let base_profile = format!("base-{}", uuid::Uuid::new_v4().simple());
        let mut base = super::tests::version_group(&base_profile, "base-r1", 10);
        let old = jiff::Timestamp::now() - Duration::from_secs(86_400);
        base.created_at = old;
        base.manifest.created_at = old;
        store.persist_version_group(&base, 0).await.unwrap();
        let base = chain(&base);

        // A stale base identity rejects the whole first pin.
        let revision = store.state_revision().await.unwrap();
        let stale = BootChainPin {
            manifest_digest: "ff".repeat(32),
            ..base.clone()
        };
        assert!(
            !store
                .pin_boot_session_with_base(ip, 2, &pin, Some(&stale))
                .await
                .unwrap()
        );
        assert_eq!(store.state_revision().await.unwrap(), revision);
        assert!(
            store
                .pin_boot_session_with_base(ip, 2, &pin, Some(&base))
                .await
                .unwrap()
        );
        let load = |client: IpAddr| {
            let store = &store;
            async move {
                store
                    .load_boot_sessions(100)
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|(candidate, _)| *candidate == client)
                    .unwrap()
                    .1
            }
        };
        let session = load(ip).await;
        assert_eq!(session.pinned_boot_chain, Some(pin.clone()));
        assert_eq!(session.pinned_base_chain, Some(base.clone()));

        // The batched upsert path persists and reloads the same pair.
        let other = IpAddr::V6(std::net::Ipv6Addr::from(uuid::Uuid::new_v4().as_u128()));
        store
            .persist_boot_session(
                other,
                &BootSessionEntry {
                    pinned_boot_chain: Some(pin.clone()),
                    pinned_base_chain: Some(base.clone()),
                    ..session.clone()
                },
            )
            .await
            .unwrap();
        let restored = load(other).await;
        assert_eq!(restored.pinned_boot_chain, Some(pin.clone()));
        assert_eq!(restored.pinned_base_chain, Some(base.clone()));
        store.delete_boot_session(other).await.unwrap();

        // A live base pin blocks withdrawal of the base release.
        let revision = store.version_revision(&base_profile).await.unwrap();
        assert!(is_inheritance_conflict(
            &store
                .withdraw_version_group(&base_profile, "base-r1", None, revision)
                .await
        ));

        // Later base publishes neither move nor prune the pinned base release.
        for version_id in 11..=110u64 {
            publish(
                &store,
                &super::tests::version_group(
                    &base_profile,
                    &format!("base-r{version_id}"),
                    version_id,
                ),
            )
            .await
            .unwrap();
        }
        let groups = store.load_version_groups().await.unwrap();
        assert!(groups.len() <= MAX_PERSISTED_GROUPS);
        assert!(groups.iter().any(|(group, active)| {
            group.boot_profile == base_profile && group.group_id == "base-r1" && !active
        }));
        assert_eq!(load(ip).await.pinned_base_chain, Some(base.clone()));

        // Coordinated deletion sees the base pin as a live session.
        let identity = GroupIdentity::new(&base).unwrap();
        let operation = || CoordinationId::new(&uuid::Uuid::new_v4().simple().to_string()).unwrap();
        assert!(matches!(
            store.reserve_group_deletion(&identity, &operation()).await,
            Err(CoordinationError::LiveSession)
        ));
        store.delete_boot_session(ip).await.unwrap();
        store
            .reserve_group_deletion(&identity, &operation())
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn durable_activation_enforces_explicit_inheritance() {
    with_fixture(|store, _ip, _pin| async move {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let base = format!("base-{id}");
        let derived = format!("derived-{id}");
        let shared: &[&str] = &["shared.efi"];

        // The base must be active before a release may inherit from it.
        assert!(is_inheritance_conflict(
            &publish(
                &store,
                &release(&derived, "d1", 1, "vmlinuz", Some((&base, shared)))
            )
            .await
        ));
        publish(&store, &release(&base, "b1", 2, "shared.efi", None))
            .await
            .unwrap();
        // Every declared name must be a member of the base release.
        assert!(is_inheritance_conflict(
            &publish(
                &store,
                &release(
                    &derived,
                    "d1",
                    3,
                    "vmlinuz",
                    Some((&base, &["missing.efi", "shared.efi"]))
                )
            )
            .await
        ));
        publish(
            &store,
            &release(&derived, "d1", 4, "vmlinuz", Some((&base, shared))),
        )
        .await
        .unwrap();
        let groups = store.load_version_groups().await.unwrap();
        let (stored, active) = groups
            .iter()
            .find(|(group, _)| group.boot_profile == derived)
            .unwrap();
        assert!(*active);
        assert_eq!(
            stored.manifest.inherits,
            Some(ReleaseInheritance::new(&base, vec!["shared.efi".into()]).unwrap())
        );

        // One level only: a derived release cannot itself be a base.
        assert!(is_inheritance_conflict(
            &publish(
                &store,
                &release(
                    &format!("third-{id}"),
                    "t1",
                    5,
                    "x",
                    Some((&derived, &["vmlinuz"]))
                )
            )
            .await
        ));
        // A new base release may not drop an inherited name or inherit itself.
        assert!(is_inheritance_conflict(
            &publish(&store, &release(&base, "b2", 6, "other.efi", None)).await
        ));
        let other = format!("other-{id}");
        publish(&store, &release(&other, "o1", 7, "o.efi", None))
            .await
            .unwrap();
        assert!(is_inheritance_conflict(
            &publish(
                &store,
                &release(&base, "b3", 8, "shared.efi", Some((&other, &["o.efi"])))
            )
            .await
        ));
        // Nor may the base be withdrawn while a release inherits from it.
        let revision = store.version_revision(&base).await.unwrap();
        assert!(is_inheritance_conflict(
            &store
                .withdraw_version_group(&base, "b1", None, revision)
                .await
        ));
        // Refusals left the durable active pair unchanged.
        let active: Vec<_> = store
            .load_version_groups()
            .await
            .unwrap()
            .into_iter()
            .filter(|(group, active)| {
                *active && (group.boot_profile == base || group.boot_profile == derived)
            })
            .map(|(group, _)| group.group_id)
            .collect();
        assert_eq!(active.len(), 2);
        assert!(active.contains(&"b1".to_string()) && active.contains(&"d1".to_string()));

        // Rollback is an activation: once the base drops the name, the
        // inheriting release cannot be restored.
        publish(&store, &release(&derived, "d2", 9, "vmlinuz", None))
            .await
            .unwrap();
        publish(&store, &release(&base, "b4", 10, "other.efi", None))
            .await
            .unwrap();
        let revision = store.version_revision(&derived).await.unwrap();
        assert!(is_inheritance_conflict(
            &store
                .rollback_version_group(&derived, "d1", None, revision, None, None)
                .await
        ));
        let restored = store
            .load_version_groups()
            .await
            .unwrap()
            .into_iter()
            .find(|(group, active)| *active && group.boot_profile == derived)
            .map(|(group, _)| group.group_id);
        assert_eq!(restored.as_deref(), Some("d2"));
    })
    .await;
}

#[tokio::test]
async fn durable_inheritance_reads_only_related_releases() {
    with_fixture(|store, _ip, _pin| async move {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let base = format!("base-{id}");
        let derived = format!("derived-{id}");
        let unrelated = format!("unrelated-{id}");
        let shared: &[&str] = &["shared.efi"];
        publish(&store, &release(&base, "b1", 1, "shared.efi", None))
            .await
            .unwrap();
        publish(
            &store,
            &release(&derived, "d1", 2, "vmlinuz", Some((&base, shared))),
        )
        .await
        .unwrap();
        publish(&store, &release(&unrelated, "u1", 3, "x", None))
            .await
            .unwrap();

        let execute = |sql: String| {
            let store = &store;
            async move {
                sqlx::query(&sql).execute(&store.pool).await.unwrap();
            }
        };
        let base_of = |profile: String| {
            let store = &store;
            async move {
                sqlx::query(&format!(
                    "SELECT inherits_from FROM tempest_version_groups
                     WHERE boot_profile = '{profile}'"
                ))
                .fetch_one(&store.pool)
                .await
                .unwrap()
                .try_get::<Option<String>, _>("inherits_from")
                .unwrap()
            }
        };
        assert_eq!(base_of(derived.clone()).await, Some(base.clone()));
        assert_eq!(base_of(base.clone()).await, None);

        // Dependent lookups trust the column, so hydration rejects any drift.
        let set_derived_base = |value: String| {
            execute(format!(
                "UPDATE tempest_version_groups SET inherits_from = {value}
                 WHERE boot_profile = '{derived}'"
            ))
        };
        set_derived_base("NULL".into()).await;
        assert!(store.load_version_groups().await.is_err());
        set_derived_base(format!("'{base}'")).await;
        store.load_version_groups().await.unwrap();

        // Unrelated active releases are never read: an unreadable one does not
        // block a base update, yet the dependent is still enforced.
        execute(format!(
            "UPDATE tempest_version_groups SET manifest_json = 'not json'
             WHERE boot_profile = '{unrelated}'"
        ))
        .await;
        publish(&store, &release(&base, "b2", 4, "shared.efi", None))
            .await
            .unwrap();
        assert!(is_inheritance_conflict(
            &publish(&store, &release(&base, "b3", 5, "other.efi", None)).await
        ));
    })
    .await;
}
