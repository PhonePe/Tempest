<!-- SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Upgrading Tempest

Each release that changes configuration, HTTP, extension-trait, persistence, or
wire behavior adds a section here, newest first.

## Upgrading to 0.2.0

`0.2.0` adds explicit release inheritance. Releases without `inherits` behave
as before and keep their manifest digests.

- **Rollout order:** upgrade every node before publishing the first release
  that declares `inherits`. An earlier node cannot verify an inheriting
  manifest's digest, so it fails closed and stops refreshing from SQL until it
  is upgraded.
- **Schema:** with SQL persistence, startup adds nullable `base_boot_profile`,
  `base_group_id`, `base_version_id`, and `base_manifest_digest` columns and
  the `tempest_sessions_base_group_idx` index to `tempest_boot_sessions`, and a
  nullable `inherits_from` column with the `tempest_groups_inherits_from_idx`
  index to `tempest_version_groups`. Existing releases cannot declare
  inheritance, so their `inherits_from` stays NULL. The change is additive and
  supports the rolling upgrade procedure below.
- **Downgrade:** `0.1.0` runs against the new columns only while no inheriting
  release is stored, including inactive retained history. After that, restore
  the pre-upgrade database backup.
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
