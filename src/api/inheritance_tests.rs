// SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Explicit release inheritance: declared names resolve from a pinned base release.

use super::*;
use std::path::PathBuf;

use axum::body::to_bytes;
use tower::ServiceExt;

use crate::api::versions::{DeployRequest, PageQuery};
use crate::features::versioning::deletion::{DeleteBlocker, DeleteError};
use crate::features::versioning::{BootChainPin, ReleaseInheritance, ResolvedFile, VersionGroup};

const LOADER: &str = "boot/loader.efi";
const BASE: &str = "base";

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: Arc<ServerState>,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut config = crate::config::TempestConfig::default();
    config.server.root = root.clone();
    config.audit.enabled = true;
    config.audit.log_path = Some(root.join("audit.jsonl"));
    let state = crate::server::TftpServer::new(config).state();
    Fixture {
        _dir: dir,
        root,
        state,
    }
}

impl Fixture {
    fn publish(&self, profile: &str, group: &str, files: &[(&str, &str)]) -> VersionGroup {
        self.try_publish(profile, group, files, None).unwrap()
    }

    /// Publishes `profile` declaring that `names` resolve from the `BASE` profile.
    fn publish_inheriting(
        &self,
        profile: &str,
        group: &str,
        files: &[(&str, &str)],
        names: &[&str],
    ) -> VersionGroup {
        self.try_publish(profile, group, files, Some(inherits(BASE, names)))
            .unwrap()
    }

    fn try_publish(
        &self,
        profile: &str,
        group: &str,
        files: &[(&str, &str)],
        inherits: Option<ReleaseInheritance>,
    ) -> Result<VersionGroup, TempestError> {
        let files = files
            .iter()
            .map(|(name, bytes)| {
                let path = self
                    .root
                    .join(format!("{profile}-{group}-{}", name.replace('/', "_")));
                std::fs::write(&path, bytes).unwrap();
                ((*name).to_string(), path)
            })
            .collect();
        self.state
            .version_store
            .atomic_switch_for_profile_with_inheritance(
                profile.into(),
                group.into(),
                files,
                inherits,
            )
    }

    /// Writes `files` into the root and returns a deploy request body.
    fn deploy_body(
        &self,
        profile: &str,
        group: &str,
        files: &[(&str, &str)],
        inherits: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let files: Vec<_> = files
            .iter()
            .map(|(name, bytes)| {
                let path = self
                    .root
                    .join(format!("{profile}-{group}-{}", name.replace('/', "_")));
                std::fs::write(&path, bytes).unwrap();
                serde_json::json!({"name": name, "path": path.display().to_string()})
            })
            .collect();
        let mut body = serde_json::json!({
            "boot_profile": profile,
            "group_id": group,
            "files": files,
            "drain_timeout_ms": 50,
        });
        if let Some(inherits) = inherits {
            body["inherits"] = inherits;
        }
        body
    }

    async fn deploy(&self, body: serde_json::Value) -> (StatusCode, String) {
        let request = serde_json::from_value(body).unwrap();
        let response = deploy_version(State(self.state.clone()), Json(request))
            .await
            .into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn withdraw(&self, group: &VersionGroup) -> (StatusCode, String) {
        let request = serde_json::from_value(serde_json::json!({
            "boot_profile": group.boot_profile,
            "group_id": group.group_id,
            "manifest_digest": group.manifest.manifest_digest,
        }))
        .unwrap();
        let response = withdraw_version(State(self.state.clone()), Json(request))
            .await
            .into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    fn active_group(&self, profile: &str) -> Option<String> {
        self.state
            .version_store
            .active_boot_chain_for_profile(profile)
            .unwrap()
            .map(|pin| pin.group_id)
    }

    async fn register(&self, ip: IpAddr, profile: &str) -> String {
        self.register_body(ip, profile).await["artifact_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn register_body(&self, ip: IpAddr, profile: &str) -> serde_json::Value {
        let request = serde_json::from_value(serde_json::json!({
            "client_ip": ip.to_string(),
            "boot_profile": profile,
            "trace_id": "inherit-trace",
            "new_epoch": true,
        }))
        .unwrap();
        let response = register_session(State(self.state.clone()), Json(request))
            .await
            .into_response();
        assert_eq!(response.status(), StatusCode::CREATED);
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    fn session_pins(&self, ip: IpAddr) -> (Option<BootChainPin>, Option<BootChainPin>) {
        let session = self.state.boot_sessions.get(&ip).unwrap();
        (
            session.pinned_boot_chain.clone(),
            session.pinned_base_chain.clone(),
        )
    }

    /// TFTP resolution path; returns bytes and identity and releases the pin.
    async fn tftp(&self, ip: IpAddr, name: &str) -> Result<(Vec<u8>, BootChainPin), TempestError> {
        let resolved: ResolvedFile = self
            .state
            .resolve_file_for_boot_session(ip, DEFAULT_BOOT_PROFILE, name)
            .await?;
        let bytes = std::fs::read(&resolved.path).unwrap();
        let pinned = resolved.pinned_version.unwrap();
        self.state.version_store.unpin_version_for_profile(
            &pinned.boot_profile,
            &pinned.logical_name,
            pinned.version_id,
        );
        Ok((bytes, resolved.boot_chain.unwrap()))
    }

    async fn http(&self, ip: IpAddr, token: &str, name: &str) -> Response {
        api_router(self.state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/artifacts/{name}"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .extension(ConnectInfo(SocketAddr::new(ip, 40100)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }
}

fn inherits(from: &str, names: &[&str]) -> ReleaseInheritance {
    ReleaseInheritance::new(from, names.iter().map(|name| (*name).to_string()).collect()).unwrap()
}

fn chain(group: &VersionGroup) -> BootChainPin {
    BootChainPin {
        boot_profile: group.boot_profile.clone(),
        group_id: group.group_id.clone(),
        version_id: group.version_id,
        manifest_digest: group.manifest.manifest_digest.clone(),
    }
}

fn is_not_found(result: &Result<(Vec<u8>, BootChainPin), TempestError>) -> bool {
    matches!(
        result,
        Err(TempestError::Protocol(ProtocolError::FileNotFound(_)))
    )
}

#[tokio::test]
async fn declared_names_are_served_from_the_base_release_pinned_with_the_session() {
    let fx = fixture();
    let base_v1 = fx.publish(
        BASE,
        "base-r1",
        &[(LOADER, "base-loader-v1"), ("shim.efi", "base-shim")],
    );
    let focal = fx.publish_inheriting(
        "focal",
        "focal-r1",
        &[("vmlinuz", "focal-kernel"), ("grub.cfg", "focal-grub")],
        &[LOADER],
    );
    let ip = IpAddr::from([127, 0, 0, 1]);
    let body = fx.register_body(ip, "focal").await;
    let token = body["artifact_token"].as_str().unwrap().to_string();
    assert_eq!(body["manifest_digest"], focal.manifest.manifest_digest);
    assert_eq!(
        body["base_release"],
        serde_json::json!({
            "boot_profile": BASE,
            "group_id": "base-r1",
            "version_id": base_v1.version_id,
            "manifest_digest": base_v1.manifest.manifest_digest,
        })
    );
    assert_eq!(
        fx.session_pins(ip),
        (Some(chain(&focal)), Some(chain(&base_v1)))
    );
    assert_eq!(
        fx.state
            .version_store
            .base_pinned_boot_chain_count(&chain(&base_v1)),
        1
    );

    // A declared name resolves from the pinned base release.
    let (bytes, served) = fx.tftp(ip, LOADER).await.unwrap();
    assert_eq!(bytes, b"base-loader-v1");
    assert_eq!(served, chain(&base_v1));
    // Own names resolve from the session's release.
    let (bytes, served) = fx.tftp(ip, "grub.cfg").await.unwrap();
    assert_eq!(bytes, b"focal-grub");
    assert_eq!(served, chain(&focal));
    // Undeclared names fail closed, even when the base provides them.
    for name in ["shim.efi", "absent.efi"] {
        assert!(is_not_found(&fx.tftp(ip, name).await), "{name}");
        assert_eq!(
            fx.http(ip, &token, name).await.status(),
            StatusCode::NOT_FOUND,
            "{name}"
        );
    }

    // HTTP evidence keeps the session profile and names the serving release.
    let response = fx.http(ip, &token, LOADER).await;
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    assert_eq!(headers["x-tempest-boot-profile"], "focal");
    assert_eq!(headers["x-tempest-served-from-profile"], BASE);
    assert_eq!(headers["x-tempest-group-id"], "base-r1");
    assert_eq!(
        headers["x-tempest-manifest-digest"],
        base_v1.manifest.manifest_digest
    );
    assert_eq!(
        &to_bytes(response.into_body(), usize::MAX).await.unwrap()[..],
        b"base-loader-v1"
    );
    let response = fx.http(ip, &token, "vmlinuz").await;
    assert_eq!(response.headers()["x-tempest-boot-profile"], "focal");
    assert_eq!(response.headers()["x-tempest-served-from-profile"], "focal");
    assert_eq!(response.headers()["x-tempest-group-id"], "focal-r1");
    to_bytes(response.into_body(), usize::MAX).await.unwrap();

    let writer = fx.state.audit_writer.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(10), writer.wait_idle())
        .await
        .unwrap()
        .unwrap();
    let entries = fx
        .state
        .audit_log
        .as_ref()
        .unwrap()
        .recent_entries(None, 20)
        .unwrap();
    let loader = entries
        .iter()
        .find(|entry| entry.file_path == LOADER)
        .unwrap();
    assert_eq!(loader.boot_profile.as_deref(), Some("focal"));
    let delivery = loader.delivery.as_ref().unwrap();
    assert_eq!(delivery.served_from_profile.as_deref(), Some(BASE));
    assert_eq!(delivery.group_id.as_deref(), Some("base-r1"));
    assert_eq!(
        delivery.manifest_digest.as_deref(),
        Some(base_v1.manifest.manifest_digest.as_str())
    );
    let kernel = entries
        .iter()
        .find(|entry| entry.file_path == "vmlinuz")
        .unwrap();
    assert_eq!(
        kernel
            .delivery
            .as_ref()
            .unwrap()
            .served_from_profile
            .as_deref(),
        Some("focal")
    );
    // Metrics follow the serving release on HTTP, as on TFTP.
    let metrics_response = metrics_handler(State(fx.state.clone()))
        .await
        .into_response();
    let metrics = String::from_utf8(
        to_bytes(metrics_response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for (profile, count) in [(BASE, 1), ("focal", 1)] {
        let line = format!(
            "tempest_transfers_by_profile_transport_total{{boot_profile=\"{profile}\",transport=\"HTTP\"}} {count}\n"
        );
        assert!(metrics.contains(&line), "{line}");
    }
    assert_eq!(fx.state.active_transfers.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn base_publish_mid_session_does_not_change_the_pinned_base() {
    let fx = fixture();
    let base_v1 = fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    fx.publish_inheriting("focal", "focal-r1", &[("vmlinuz", "k")], &[LOADER]);
    let old_ip = IpAddr::from([192, 0, 2, 10]);
    fx.register(old_ip, "focal").await;

    let base_v2 = fx.publish(BASE, "base-r2", &[(LOADER, "loader-v2")]);
    let (bytes, served) = fx.tftp(old_ip, LOADER).await.unwrap();
    assert_eq!(bytes, b"loader-v1");
    assert_eq!(served, chain(&base_v1));

    let new_ip = IpAddr::from([192, 0, 2, 11]);
    fx.register(new_ip, "focal").await;
    let (bytes, served) = fx.tftp(new_ip, LOADER).await.unwrap();
    assert_eq!(bytes, b"loader-v2");
    assert_eq!(served, chain(&base_v2));

    // The inactive base release pinned only as a base cannot be deleted or pruned.
    let (_, blockers) = fx
        .state
        .version_store
        .preview_group_deletion(BASE, "base-r1")
        .unwrap();
    assert_eq!(blockers, vec![DeleteBlocker::BootSessionPinned]);
    assert!(matches!(
        fx.state.version_store.delete_retained_group(
            BASE,
            "base-r1",
            &base_v1.manifest.manifest_digest,
        ),
        Err(DeleteError::Blocked(blockers)) if blockers == vec![DeleteBlocker::BootSessionPinned]
    ));
    fx.state.version_store.prune_group_history();
    assert!(
        fx.state
            .version_store
            .list_groups()
            .iter()
            .any(|group| group.group_id == "base-r1")
    );

    // Session completion releases the base pin with the profile pin.
    fx.state.remove_boot_session(old_ip);
    assert_eq!(
        fx.state
            .version_store
            .pinned_boot_chain_count(&chain(&base_v1)),
        0
    );
    assert_eq!(
        fx.state
            .version_store
            .base_pinned_boot_chain_count(&chain(&base_v1)),
        0
    );
    fx.state
        .version_store
        .delete_retained_group(BASE, "base-r1", &base_v1.manifest.manifest_digest)
        .unwrap();
}

#[tokio::test]
async fn first_managed_request_pins_profile_and_base_together() {
    let fx = fixture();
    let base_v1 = fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    let focal = fx.publish_inheriting("focal", "focal-r1", &[("vmlinuz", "k")], &[LOADER]);
    let ip = IpAddr::from([192, 0, 2, 20]);
    // A session that was not pinned at registration (e.g. restored or raced).
    fx.state.insert_boot_session(
        ip,
        BootSessionEntry {
            trace_id: None,
            boot_profile: "focal".into(),
            client_mac: None,
            serial: None,
            boot_epoch: 1,
            artifact_token_hash: None,
            pinned_boot_chain: None,
            pinned_base_chain: None,
            expires_at: Instant::now() + Duration::from_secs(300),
        },
    );

    // The very first request names an inherited artifact.
    let (bytes, served) = fx.tftp(ip, LOADER).await.unwrap();
    assert_eq!(bytes, b"loader-v1");
    assert_eq!(served, chain(&base_v1));
    assert_eq!(
        fx.session_pins(ip),
        (Some(chain(&focal)), Some(chain(&base_v1)))
    );
    assert_eq!(
        fx.state
            .version_store
            .base_pinned_boot_chain_count(&chain(&base_v1)),
        1
    );

    fx.publish(BASE, "base-r2", &[(LOADER, "loader-v2")]);
    assert_eq!(fx.tftp(ip, LOADER).await.unwrap().0, b"loader-v1");
    assert_eq!(fx.tftp(ip, "vmlinuz").await.unwrap().0, b"k");
}

#[tokio::test]
async fn non_inheriting_sessions_are_unchanged() {
    let fx = fixture();
    fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    let focal = fx.publish("focal", "focal-r1", &[("vmlinuz", "k")]);
    let ip = IpAddr::from([127, 0, 0, 1]);
    let body = fx.register_body(ip, "focal").await;
    assert!(body.get("base_release").is_none());
    let token = body["artifact_token"].as_str().unwrap().to_string();
    assert_eq!(fx.session_pins(ip), (Some(chain(&focal)), None));
    assert!(is_not_found(&fx.tftp(ip, LOADER).await));
    assert_eq!(
        fx.http(ip, &token, LOADER).await.status(),
        StatusCode::NOT_FOUND
    );

    // A base identity on a non-inheriting release is never consulted.
    let restored = IpAddr::from([192, 0, 2, 50]);
    fx.state.insert_boot_session(
        restored,
        BootSessionEntry {
            trace_id: None,
            boot_profile: "focal".into(),
            client_mac: None,
            serial: None,
            boot_epoch: 1,
            artifact_token_hash: None,
            pinned_boot_chain: Some(chain(&focal)),
            pinned_base_chain: fx
                .state
                .version_store
                .active_boot_chain_for_profile(BASE)
                .unwrap(),
            expires_at: Instant::now() + Duration::from_secs(300),
        },
    );
    assert!(is_not_found(&fx.tftp(restored, LOADER).await));
}

#[tokio::test]
async fn publish_api_declares_inheritance_and_exposes_it_on_groups() {
    let fx = fixture();
    let (status, _) = fx
        .deploy(fx.deploy_body(BASE, "base-r1", &[(LOADER, "loader")], None))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = fx
        .deploy(fx.deploy_body(
            "focal",
            "focal-r1",
            &[("vmlinuz", "k")],
            Some(serde_json::json!({"from": BASE, "names": [LOADER]})),
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let group: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        group["inherits"],
        serde_json::json!({"from": BASE, "names": [LOADER]})
    );

    let response = list_groups(State(fx.state.clone()), Query(PageQuery::default()))
        .await
        .into_response();
    let page: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    let items = page["items"].as_array().unwrap();
    let focal = items
        .iter()
        .find(|item| item["boot_profile"] == "focal")
        .unwrap();
    assert_eq!(focal["inherits"]["from"], BASE);
    let base = items
        .iter()
        .find(|item| item["boot_profile"] == BASE)
        .unwrap();
    assert!(base.get("inherits").is_none());

    // The declaration is part of release identity.
    let declared = fx.state.version_store.list_groups();
    let declared = declared
        .iter()
        .find(|group| group.boot_profile == "focal")
        .unwrap();
    assert!(declared.manifest.verify_digest().unwrap());
    let mut tampered = declared.manifest.clone();
    tampered.inherits = None;
    assert!(!tampered.verify_digest().unwrap());

    // Malformed declarations are rejected before hashing.
    for inherits in [
        serde_json::json!({"from": BASE, "names": []}),
        serde_json::json!({"from": "bad profile", "names": [LOADER]}),
        serde_json::json!({"from": BASE, "names": ["../escape"]}),
        serde_json::json!({"from": BASE, "names": [LOADER, LOADER]}),
        serde_json::json!({"from": "other", "names": [LOADER]}),
    ] {
        let mut body = fx.deploy_body("other", "o1", &[("vmlinuz", "k")], None);
        body["inherits"] = inherits.clone();
        let (status, response) = fx.deploy(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{inherits}");
        assert!(response.starts_with("Invalid inherits:"), "{response}");
    }
    // Unknown declaration fields fail typed extraction before the handler runs.
    let mut body = fx.deploy_body("other", "o1", &[("vmlinuz", "k")], None);
    body["inherits"] = serde_json::json!({"from": BASE, "names": [LOADER], "extra": true});
    assert!(serde_json::from_value::<DeployRequest>(body).is_err());
    assert_eq!(fx.active_group("other"), None);
}

#[tokio::test]
async fn activation_refuses_unsatisfiable_inheritance() {
    let fx = fixture();
    let declare = |names: &[&str]| Some(serde_json::json!({"from": BASE, "names": names}));

    // The base profile must have an active release.
    let (status, body) = fx
        .deploy(fx.deploy_body("focal", "f1", &[("vmlinuz", "k")], declare(&[LOADER])))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("no active release"), "{body}");

    fx.publish(BASE, "base-r1", &[(LOADER, "loader")]);
    // A declared name may not also be one of the release's own files.
    let (status, body) = fx
        .deploy(fx.deploy_body(
            "focal",
            "f1",
            &[("vmlinuz", "k"), (LOADER, "own-loader")],
            declare(&[LOADER]),
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("also a release file"), "{body}");
    assert!(
        fx.try_publish(
            "focal",
            "f1",
            &[(LOADER, "own-loader")],
            Some(inherits(BASE, &[LOADER]))
        )
        .is_err()
    );
    // Every declared name must be a member of the base release.
    let (status, body) = fx
        .deploy(fx.deploy_body(
            "focal",
            "f1",
            &[("vmlinuz", "k")],
            declare(&[LOADER, "grubx64.efi"]),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("does not provide grubx64.efi"), "{body}");
    assert_eq!(fx.active_group("focal"), None);

    fx.publish_inheriting("focal", "f1", &[("vmlinuz", "k")], &[LOADER]);
    // One level only: a derived profile cannot be a base.
    let (status, body) = fx
        .deploy(fx.deploy_body(
            "jammy",
            "j1",
            &[("x", "x")],
            Some(serde_json::json!({"from": "focal", "names": ["vmlinuz"]})),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("only one level"), "{body}");

    // A new base release may not drop an inherited name...
    let (status, body) = fx
        .deploy(fx.deploy_body(BASE, "base-r2", &[("other.efi", "o")], None))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("would drop"), "{body}");
    // ...nor itself inherit while others inherit from it.
    fx.publish("other", "o1", &[("o.efi", "o")]);
    let (status, body) = fx
        .deploy(fx.deploy_body(
            BASE,
            "base-r3",
            &[(LOADER, "loader")],
            Some(serde_json::json!({"from": "other", "names": ["o.efi"]})),
        ))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("cannot inherit while"), "{body}");
    // The base cannot be withdrawn while a release inherits from it.
    let base = fx.state.version_store.list_groups();
    let base = base
        .iter()
        .find(|group| group.group_id == "base-r1")
        .unwrap();
    let (status, body) = fx.withdraw(base).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("inherits from base"), "{body}");
    assert_eq!(fx.active_group(BASE).as_deref(), Some("base-r1"));

    // A base release keeping every inherited name activates normally.
    let (status, body) = fx
        .deploy(fx.deploy_body(BASE, "base-r4", &[(LOADER, "v4"), ("new", "n")], None))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn base_pins_block_withdrawal_and_count_for_drain_all() {
    let fx = fixture();
    let base_v1 = fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    let focal = fx.publish_inheriting("focal", "focal-r1", &[("vmlinuz", "k")], &[LOADER]);
    let ip = IpAddr::from([192, 0, 2, 60]);
    fx.register(ip, "focal").await;

    // The derived profile switches away from inheritance; the session keeps its base pin.
    fx.publish("focal", "focal-r2", &[("vmlinuz", "k2")]);
    assert_eq!(
        fx.state
            .version_store
            .base_pinned_boot_chain_count(&chain(&base_v1)),
        1
    );
    let (status, body) = fx.withdraw(&base_v1).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("pinned as an inheritance base"), "{body}");
    assert_eq!(fx.active_group(BASE).as_deref(), Some("base-r1"));

    // drain_all on the base profile waits for base pins like direct pins.
    let mut body = fx.deploy_body(BASE, "base-r2", &[(LOADER, "loader-v2")], None);
    body["cutover_policy"] = serde_json::json!("drain_all");
    let (status, _) = fx.deploy(body.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(fx.active_group(BASE).as_deref(), Some("base-r1"));
    // preserve_sessions does not wait for session pins.
    body["group_id"] = serde_json::json!("base-r3");
    body["cutover_policy"] = serde_json::json!("preserve_sessions");
    let (status, response) = fx.deploy(body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let (bytes, served) = fx.tftp(ip, LOADER).await.unwrap();
    assert_eq!(bytes, b"loader-v1");
    assert_eq!(served, chain(&base_v1));
    assert_eq!(fx.session_pins(ip).0, Some(chain(&focal)));

    // Releasing the session releases the base pin; withdrawal is then allowed.
    fx.state.remove_boot_session(ip);
    let base_v3 = fx.state.version_store.list_groups();
    let base_v3 = base_v3
        .iter()
        .find(|group| group.group_id == "base-r3")
        .unwrap();
    let (status, body) = fx.withdraw(base_v3).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

impl Fixture {
    /// Installs a `preserve_sessions` cutover gate for a new release of `profile`.
    async fn gate(
        &self,
        profile: &str,
        group: &str,
        name: &str,
    ) -> crate::features::versioning::PreparedGroupReservation<'_> {
        let path = self.root.join(format!("{profile}-{group}-gate"));
        std::fs::write(&path, group).unwrap();
        let candidate = self
            .state
            .version_store
            .prepare_group(profile, group.into(), vec![(name.into(), path)])
            .unwrap();
        self.state
            .version_store
            .prepare_drain_gated_group(candidate, std::time::Duration::from_secs(1), false)
            .await
            .unwrap()
    }

    async fn register_status(&self, ip: IpAddr, profile: &str) -> StatusCode {
        let request = serde_json::from_value(serde_json::json!({
            "client_ip": ip.to_string(),
            "boot_profile": profile,
            "new_epoch": true,
        }))
        .unwrap();
        register_session(State(self.state.clone()), Json(request))
            .await
            .into_response()
            .status()
    }

    async fn rollback(&self, profile: &str, group: &str) -> (StatusCode, String) {
        let request = serde_json::from_value(serde_json::json!({
            "boot_profile": profile,
            "group_id": group,
        }))
        .unwrap();
        let response = rollback_version(State(self.state.clone()), Json(request))
            .await
            .into_response();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
}

fn is_cutover_refusal(result: &Result<(Vec<u8>, BootChainPin), TempestError>) -> bool {
    matches!(
        result,
        Err(TempestError::Protocol(ProtocolError::AccessViolation(_)))
    )
}

#[tokio::test]
async fn cutover_gates_block_first_pins_of_profile_and_base() {
    let fx = fixture();
    let base = fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    // Registered before the profile had a release, so its first read pins.
    let early = IpAddr::from([192, 0, 2, 70]);
    fx.register(early, "focal").await;
    let focal = fx.publish_inheriting("focal", "focal-r1", &[("vmlinuz", "k")], &[LOADER]);
    let late = IpAddr::from([192, 0, 2, 71]);

    // The profile's own gate also blocks an inherited name, which would
    // otherwise pin the outgoing profile release.
    let gate = fx.gate("focal", "focal-r2", "vmlinuz").await;
    assert!(is_cutover_refusal(&fx.tftp(early, LOADER).await));
    assert_eq!(fx.session_pins(early), (None, None));
    assert_eq!(
        fx.register_status(late, "focal").await,
        StatusCode::CONFLICT
    );
    drop(gate);

    let gate = fx.gate(BASE, "base-r2", LOADER).await;
    assert!(is_cutover_refusal(&fx.tftp(early, LOADER).await));
    assert_eq!(fx.session_pins(early), (None, None));
    assert_eq!(
        fx.register_status(late, "focal").await,
        StatusCode::CONFLICT
    );
    drop(gate);

    let (bytes, served) = fx.tftp(early, LOADER).await.unwrap();
    assert_eq!(bytes, b"loader-v1");
    assert_eq!(served, chain(&base));
    assert_eq!(
        fx.session_pins(early),
        (Some(chain(&focal)), Some(chain(&base)))
    );
    assert_eq!(fx.register_status(late, "focal").await, StatusCode::CREATED);
}

#[tokio::test]
async fn rollback_refuses_an_inheritance_the_base_no_longer_satisfies() {
    let fx = fixture();
    fx.publish(BASE, "base-r1", &[(LOADER, "loader-v1")]);
    fx.publish_inheriting("focal", "focal-r1", &[("vmlinuz", "k")], &[LOADER]);
    fx.publish("focal", "focal-r2", &[("vmlinuz", "k2")]);
    fx.publish(BASE, "base-r2", &[("other.efi", "o")]);

    let (status, body) = fx.rollback("focal", "focal-r1").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.starts_with("release inheritance:"), "{body}");
    assert!(
        body.contains(&format!("does not provide {LOADER}")),
        "{body}"
    );
    assert_eq!(fx.active_group("focal").as_deref(), Some("focal-r2"));

    // The refused rollback released its cutover gate.
    fx.publish(BASE, "base-r3", &[(LOADER, "loader-v3")]);
    let (status, body) = fx.rollback("focal", "focal-r1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.active_group("focal").as_deref(), Some("focal-r1"));
}
