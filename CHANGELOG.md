# Changelog

All notable changes to Tempest are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `tempest::server` exports the native metric cardinality contract
  (`NATIVE_METRIC_CARDINALITY`, `BOOT_SESSIONS_METRIC`,
  `boot_sessions_cardinality`, `native_metric_names`) so external meter
  providers stop copying instrument names and limits.
- `TftpServerBuilder::with_http_tracing` runs each HTTP API request inside a
  composition-supplied span and reports its status, seeing only the method,
  route template, and the headers the composition names; standard credential
  and forwarding headers are rejected. Incoming trace context can thus reach
  request logs. The hook cannot change routing, requests, responses, or
  security.
- Per-cluster SQL persistence. A cluster is the group of Tempest nodes that
  share one control-state namespace, selected by `persistence.cluster_id`
  (default `default`, `^[a-z0-9][a-z0-9_-]{0,63}$`, rejected when the
  configuration is parsed).
  Several clusters can share one PostgreSQL or MySQL database with independent
  releases, activation, profile and state revisions, boot sessions, retention,
  serving mode and deletion lease, readers, reservations, tombstones, and
  managed names. A node reads and writes only its own cluster's rows. Limits,
  including the 100 retained groups, session load limit, 4,096 readers, 20,000
  managed names, and 100 tombstones, apply per cluster. `default` starts
  implicitly only in a database that holds no cluster yet; every other
  cluster, and `default` once another cluster exists, is created once with
  `tempest --create-sql-cluster` (`PersistenceStore::create_cluster`). Startup
  refuses a cluster that does not exist, so a mistyped or dropped ID fails
  instead of starting empty. Creation never upgrades a pre-cluster database;
  in a new database any cluster can be created without `default`. The cluster
  ID is logged at startup and exported as
  `tempest_persistence_cluster_info{cluster_id}`.
- SQL schema version. `tempest_schema_version` records the shared schema
  version. Startup refuses a database migrated by a newer binary, offline
  reader recovery requires the exact version, and every snapshot refresh and
  durable write checks it with a non-locking read, so a node left running
  after another binary migrates the database stops writing at once and fails
  closed once its snapshot exceeds `persistence.max_snapshot_age_secs`.

- Explicit release inheritance. A deploy request may declare
  `inherits: {from, names}`; only the declared names resolve from the base
  profile's release, every other missing name still fails closed, and there is
  no silent fallback. One level only. Activation (switch and rollback) returns
  HTTP 409 (`release inheritance: ...`) unless the base has an active,
  non-inheriting release containing every declared name; a declared name that
  is also an own file, or inheriting from the release's own profile, is
  rejected with HTTP 400. Activating a base release that drops an
  inherited name or declares `inherits` while others inherit from it, and
  withdrawing an inherited-from base, are refused. The declaration is part of
  the manifest digest/signature and is exposed on group responses.
- Sessions pin the base release atomically with their own release (exposed as
  `base_release` on session registration). Base pins block withdrawal and
  deletion/pruning of the base release and count for `drain_all` cutovers.
- Evidence: audit `delivery.served_from_profile` and the HTTP
  `x-tempest-served-from-profile` header identify the serving profile; the
  delivery group/manifest identify the serving release. Per-profile transfer
  metrics and transfer logs use the serving profile on both TFTP and HTTP.
  Release activation logs record the declaration.
- SQL persistence adds nullable `base_boot_profile`, `base_group_id`,
  `base_version_id`, and `base_manifest_digest` columns (and an index) to
  `tempest_boot_sessions`, and a nullable, indexed `inherits_from` column to
  `tempest_version_groups`, on startup for PostgreSQL and MySQL. The durable
  inheritance check reads only the changed profile, its base, and its
  dependents, so its cost does not grow with unrelated profiles.
- `VersionStore::atomic_switch_for_profile_with_inheritance`,
  `VersionStore::active_release_pins`,
  `VersionStore::resolve_file_for_transfer_in_boot_chains`, and
  `PersistenceStore::pin_boot_session_with_base`.

### Changed

- SQL schema: every `tempest_*` table gains a leading `cluster_id` key column;
  existing rows join cluster `default`. Reservation operation IDs are unique
  per cluster, and the four secondary indexes are rebuilt with `cluster_id`
  leading under their existing names, so pre-cluster binaries never recreate
  them. The migration is idempotent and resumable but requires stopping every
  node that shares the database, and is one-way: roll back by restoring a
  backup. Startups skip catalog inspection once the schema version is current.
  `cluster_id` keeps no column default after the backfill and carries
  `CHECK (cluster_id <> '')`, so a statement that omits it, such as one from a
  pre-cluster node left running, fails or, under MySQL `INSERT IGNORE`, writes
  nothing. MySQL requires 8.0.16 or later to enforce the check, and MariaDB
  10.6 or later (which also makes each migration `ALTER TABLE` crash-safe);
  before any DDL, startup refuses an older server by version (or
  MariaDB with `check_constraint_checks` off), and every startup probes
  enforcement and refuses a schema or server that does not enforce it.
  Migration DDL waits at most 30 seconds for a table lock, then
  fails naming the table.
- Durable serving protocol values change to 4 (unselected), 5 (ordinary), and
  6 (coordinated deletion); pre-cluster binaries refuse a migrated database.
  The offline ordinary-to-deletion migration statement now names the cluster.
- `PersistenceStore::connect` and `PersistenceStore::recover_abandoned_readers`
  take a `&config::ClusterId`; `connect` refuses a cluster that does not exist,
  except `default` in a database without clusters. `PersistenceConfig::cluster_id` is a
  `ClusterId`, which only parsing or `Default` can construct.
  `PersistenceStore::create_cluster` and `PersistenceStore::cluster_id` are
  added.
- `BootChainManifest` gains `inherits`, `BootSessionEntry` gains
  `pinned_base_chain`, and `DeliveryIdentity` gains `served_from_profile`;
  Rust struct literals constructing these public types must add the new field.
  Manifests without `inherits` keep their existing digests.
- The typed `tempest-control-client` adds `ReleaseInheritance` to deployment
  requests and group responses, plus `base_release` to session responses;
  `DeployRequest` literals must set `inherits`. The client has no
  `tempest-control-client-v*` release tag yet, so it stays at `0.1.0` and these
  fields ship in its first tagged release.

### Fixed

- Session registration during a release cutover of the requested profile
  returns HTTP 409, as documented, instead of 400 `Invalid boot_profile`.
- A node refused SQL serving admission, for example in the wrong serving mode,
  releases the namespace row lock before returning. It previously left the
  rollback to the connection pool, so the rightful coordinated-deletion owner
  starting at the same moment could fail its lock acquisition spuriously.

## [0.1.0] - 2026-11-23

### Added

- Initial public release of Tempest, a release-coherent TFTP and HTTP
  network-boot artifact server.
- TFTP serves only artifacts that belong to a published release. A client
  without a live boot session receives only members of the active `default`
  boot profile release, and a pinned session resolves strictly within its
  manifest. Files placed under the artifact root are not served over TFTP
  until they are published, and no setting restores unrestricted root
  serving. See [`UPGRADING.md`](UPGRADING.md).

[Unreleased]: https://github.com/PhonePe/Tempest/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/PhonePe/Tempest/tree/v0.1.0
