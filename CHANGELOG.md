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
