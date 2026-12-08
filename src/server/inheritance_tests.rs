// SPDX-FileCopyrightText: 2026 PhonePe India Pvt. Ltd.
// SPDX-License-Identifier: Apache-2.0

//! TFTP wire evidence for explicit release inheritance.

use super::*;
use std::net::Ipv4Addr;

const LOADER: &str = "boot/loader.efi";
const BASE: &str = "base";

/// Reads one small artifact over TFTP and returns the DATA payload or ERROR code.
async fn tftp_read(server_addr: SocketAddr, name: &str) -> Result<Vec<u8>, u16> {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client
        .send_to(&TftpPacket::rrq(name, "octet"), server_addr)
        .await
        .unwrap();
    let mut buffer = [0u8; 600];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(30), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    match TftpPacket::parse(&buffer[..length], peer).unwrap() {
        TftpPacket::Data(data) => {
            assert_eq!(data.block, 1);
            assert!(data.data.len() < 512);
            let payload = data.data.to_vec();
            client.send_to(&TftpPacket::ack(1), peer).await.unwrap();
            Ok(payload)
        }
        TftpPacket::Error(error) => Err(error.code),
        other => panic!("unexpected TFTP reply: {other:?}"),
    }
}

#[tokio::test]
async fn tftp_rrq_serves_declared_names_from_the_pinned_base_and_audits_it() {
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    for (name, bytes) in [
        ("base-loader", "base-loader-v1"),
        ("base-grub", "base-grub"),
        ("focal-kernel", "focal-kernel"),
    ] {
        std::fs::write(root_path.join(name), bytes).unwrap();
    }
    let mut config = TempestConfig::default();
    config.server.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.server.port = 0;
    config.server.root = root_path.clone();
    config.audit.enabled = true;
    config.audit.log_path = Some(root_path.join("audit.jsonl"));
    let server = Arc::new(TftpServer::new(config));
    let state = server.state();
    let base_group = state
        .version_store
        .atomic_switch_for_profile(
            BASE.into(),
            "base-r1".into(),
            vec![
                (LOADER.into(), root_path.join("base-loader")),
                ("grub.cfg".into(), root_path.join("base-grub")),
            ],
        )
        .unwrap();
    let focal = state
        .version_store
        .atomic_switch_for_profile_with_inheritance(
            "focal".into(),
            "focal-r1".into(),
            vec![("vmlinuz".into(), root_path.join("focal-kernel"))],
            Some(
                crate::features::versioning::ReleaseInheritance::new(BASE, vec![LOADER.into()])
                    .unwrap(),
            ),
        )
        .unwrap();
    let pin = |group: &crate::features::versioning::VersionGroup| BootChainPin {
        boot_profile: group.boot_profile.clone(),
        group_id: group.group_id.clone(),
        version_id: group.version_id,
        manifest_digest: group.manifest.manifest_digest.clone(),
    };
    state.insert_boot_session(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        BootSessionEntry {
            trace_id: Some("inherit-trace".into()),
            boot_profile: "focal".into(),
            client_mac: None,
            serial: None,
            boot_epoch: 1,
            artifact_token_hash: None,
            pinned_boot_chain: Some(pin(&focal)),
            pinned_base_chain: Some(pin(&base_group)),
            expires_at: Instant::now() + Duration::from_secs(300),
        },
    );
    let running = server.clone();
    let server_task = BackgroundTaskGuard(tokio::spawn(async move {
        running.run().await.unwrap();
    }));
    tokio::time::timeout(Duration::from_secs(30), async {
        while !state.tftp_ready.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let server_addr = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        state.tftp_bound_port.load(Ordering::Acquire),
    ));

    assert_eq!(
        tftp_read(server_addr, LOADER).await.unwrap(),
        b"base-loader-v1"
    );
    assert_eq!(
        tftp_read(server_addr, "vmlinuz").await.unwrap(),
        b"focal-kernel"
    );
    // Undeclared names fail closed even when the base release provides them.
    for name in ["grub.cfg", "missing.efi"] {
        assert_eq!(
            tftp_read(server_addr, name).await,
            Err(TftpErrorCode::FileNotFound as u16)
        );
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        while state.active_transfers.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let writer = state.audit_writer.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(10), writer.wait_idle())
        .await
        .unwrap()
        .unwrap();
    let entries = state
        .audit_log
        .as_ref()
        .unwrap()
        .recent_entries(None, 10)
        .unwrap();
    let loader = entries
        .iter()
        .find(|entry| entry.file_path == LOADER)
        .unwrap();
    assert!(matches!(loader.outcome, TransferOutcome::Completed));
    assert_eq!(loader.boot_profile.as_deref(), Some("focal"));
    assert_eq!(loader.trace_id.as_deref(), Some("inherit-trace"));
    let delivery = loader.delivery.as_ref().unwrap();
    assert_eq!(delivery.served_from_profile.as_deref(), Some(BASE));
    assert_eq!(delivery.group_id.as_deref(), Some("base-r1"));
    assert_eq!(delivery.artifact_version_id, Some(base_group.version_id));
    assert_eq!(
        delivery.manifest_digest.as_deref(),
        Some(base_group.manifest.manifest_digest.as_str())
    );
    let kernel = entries
        .iter()
        .find(|entry| entry.file_path == "vmlinuz")
        .unwrap();
    let delivery = kernel.delivery.as_ref().unwrap();
    assert_eq!(delivery.served_from_profile.as_deref(), Some("focal"));
    assert_eq!(delivery.group_id.as_deref(), Some("focal-r1"));
    assert_eq!(
        state
            .version_store
            .pinned_count_for_profile(BASE, LOADER, base_group.version_id),
        0
    );
    drop(server_task);
}
