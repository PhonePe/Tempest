<!-- SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Upgrading Tempest

Each release that changes configuration, HTTP, extension-trait, persistence, or
wire behavior adds a section here, newest first.

## Upgrading to 0.2.0

`0.2.0` adds explicit release inheritance and per-cluster SQL persistence.
Releases without `inherits` behave as before and keep their manifest digests.

### Per-cluster SQL persistence

With SQL persistence, the first `0.2.0` startup migrates the shared schema so
that several clusters (groups of nodes) can share one database through
`persistence.cluster_id` (default `default`). This is a **stopped**, one-way
upgrade; the rolling procedure below does not apply to it.

1. Stop and fence **every** Tempest node of **every** cluster that uses the
   database, including restart automation and reader-recovery jobs. A
   pre-cluster node in ordinary mode that is left running keeps serving from
   its cached admission after the migration; once the migration completes, its
   writes fail because they omit the cluster column, and the rest of the
   cluster's state is unaffected. Stop it anyway: it serves stale releases.
2. Back up the control database and test the restore.
3. Leave `persistence.cluster_id` unset (or `default`) for the cluster whose
   state already lives in the database. Its releases, sessions, revisions,
   serving mode, and deletion state are kept as cluster `default`.
4. Start one upgraded node and wait for `/ready`. Under the global migration
   lock it adds a `cluster_id` column to every `tempest_*` table, backfills it
   with `default`, drops the column default, adds `CHECK (cluster_id <> '')`,
   rebuilds each primary key with `cluster_id` leading, makes reservation
   operation IDs unique per cluster, rebuilds the four secondary indexes with
   `cluster_id` leading under their existing names, rewrites the serving
   protocol values, and records schema version 1 in
   `tempest_schema_version`. Each step is detected from the catalog, so
   restarting after a crash resumes the migration. Each DDL statement waits at
   most 30 seconds for a table lock and then fails naming the table: a node
   that still holds the table open was not stopped. Other starters wait for
   the migration lock; on MySQL they give up after 30 seconds and must be
   restarted, so start them after step 5.
5. Start the remaining upgraded nodes.
6. For each additional cluster, run `tempest --create-sql-cluster` once with
   its configuration (a distinct `cluster_id`), then start its nodes. A new
   cluster starts with no state. `--create-sql-cluster` never performs this
   upgrade: against a database that still needs it, it fails and asks for step
   4 first. In a new, empty database any cluster can be created directly.

MySQL deployments need MySQL 8.0.16 or later (or MariaDB 10.6 or later, the
first release with crash-safe atomic DDL) with
the default strict SQL mode (`STRICT_TRANS_TABLES`): strict mode turns a
statement that omits the cluster into an error, and the enforced `CHECK`
makes a pre-cluster `INSERT IGNORE`, which strict mode does not reject, skip
its row instead of writing an empty cluster. Before any schema change, startup
refuses an older server by its `VERSION()`, or MariaDB with
`check_constraint_checks` off, so the one-way migration never runs on a server
that cannot enforce the guard. Every startup also proves the `CHECK` is
enforced with an insert it always rolls back, and refuses to start when it is
not.

Binaries older than `0.2.0` refuse the migrated database before writing or
changing it. On PostgreSQL their first startup insert fails. On MySQL their
ignorable inserts write nothing, they find every secondary index by name and
issue no DDL, and their first non-ignorable insert fails. Serving protocols
also change from 1/2/3 to 4 (unselected), 5 (ordinary), and 6 (coordinated
deletion), which older binaries reject. Do not edit the protocol back.

**Rollback** is a restore of the step 2 backup; there is no in-place downgrade.

Later schema-changing upgrades also stop every node of every cluster sharing
the database. From `0.2.0` on, a binary refuses to start against a different
schema version, and a running node stops writing and refreshing once another
binary has migrated the database, so its `/ready` reports `STALE` after
`persistence.max_snapshot_age_secs`. Clusters that must upgrade independently
should use separate databases. Limits (100 retained groups, session load limit,
4,096 readers, 20,000 managed names, 100 tombstones) apply per cluster.

Rust compositions must pass a validated `config::ClusterId` (`"cl1".parse()?`,
or `ClusterId::default()`): `PersistenceStore::connect(url, &cluster_id)` and
`PersistenceStore::recover_abandoned_readers(url, &cluster_id,
all_servers_stopped)`. `connect` refuses a cluster that does not exist,
except `default` in a database without clusters; create it with `PersistenceStore::create_cluster(url,
&cluster_id)`.

### Release inheritance

- **Rollout order:** upgrade every node before publishing the first release
  that declares `inherits`. An earlier node cannot verify an inheriting
  manifest's digest, so it fails closed and stops refreshing from SQL until it
  is upgraded.
- **Schema:** with SQL persistence, startup adds nullable `base_boot_profile`,
  `base_group_id`, `base_version_id`, and `base_manifest_digest` columns and
  the `tempest_sessions_base_group_idx` index to `tempest_boot_sessions`, and a
  nullable `inherits_from` column with the `tempest_groups_inherits_from_idx`
  index to `tempest_version_groups`.
  Existing releases cannot declare inheritance, so their `inherits_from` stays
  NULL. These columns are additive, but the same startup also applies the
  stopped [per-cluster migration](#per-cluster-sql-persistence).
- **Downgrade:** with SQL persistence, restore the pre-upgrade database
  backup; `0.1.0` refuses the migrated database.
- **HTTP:** session registration during a release cutover of the requested
  profile now returns `409`, as already documented, instead of
  `400 Invalid boot_profile`. Treat it as retryable after the cutover.
- **Metrics:** for inherited files, per-profile transfer metrics and transfer
  logs are labeled with the base profile that served them. Audit
  `boot_profile` remains the session profile.
- **Rust API:** struct literals for `BootChainManifest`, `BootSessionEntry`,
  and `DeliveryIdentity` must set `inherits`, `pinned_base_chain`, and
  `served_from_profile`. `tempest-control-client` `DeployRequest` literals
  must set `inherits`.

## Migrating from a Conventional TFTP Server

Tempest does not serve arbitrary files beneath `server.root` over TFTP. Before
moving boot traffic to Tempest:

1. Inventory the logical names that DHCP advertises and that boot scripts
   fetch over TFTP.
2. Publish the files that clients without a boot session need as the
   `default` boot profile release with `POST /api/v1/versions/switch`. Include
   only files that are safe for any reachable TFTP client.
3. Publish each session-specific boot profile with every logical name it needs,
   including shared bootloaders, or name shared files in an explicit
   [`inherits`](README.md#manual-and-managed-boot-delivery) declaration.
   Other missing members never fall back to another release or to raw root
   files; they return TFTP ERROR 1.
4. Without SQL persistence, publish release state again after every restart
   before admitting boot traffic.

## Rolling upgrade procedure

Back up the Tempest database, audit JSONL segments, and artifact manifests, and
test restoration before starting a new binary. Schema changes are applied in
place and no automated downgrade migration is supplied; a stateful rollback must
restore the matching backup. Drain each node before replacing it, run the new
binary against a staging copy of persistent state, verify `/ready`, and upgrade
nodes one at a time.
