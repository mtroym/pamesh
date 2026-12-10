//! `pamesh upgrade` 跨组件目标解析、`alpha` 默认渠道与状态目录统一回归测试。

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use pa_updater::cli_support::OFFICIAL_TRIPLES;
use pa_updater::{ArtifactEntry, ArtifactFormat, MANIFEST_SCHEMA_VERSION, ReleaseManifest, SemVer, UpgradeState, generate_keypair};
use pamesh::error::PameshResult;
use pamesh::mgmt::fs_io::CliIo;
use pamesh::mgmt::run_args;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn exec_pamesh(argv: &[&str]) -> PameshResult<String> {
    let mut stdin_buf: &[u8] = b"";
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut secret_buf = Vec::new();
    let mut io = CliIo {
        stdin: &mut stdin_buf,
        stdout: &mut stdout_buf,
        stderr: &mut stderr_buf,
        secret_out: &mut secret_buf,
        stdin_is_tty: false,
        stdout_is_tty: false,
    };
    run_args(argv.iter().copied(), &mut io).await?;
    Ok(String::from_utf8(stdout_buf).expect("utf8 stdout"))
}

#[tokio::test]
async fn non_self_apply_and_rollback_require_explicit_exe() {
    let kp = generate_keypair().expect("keygen");
    let pk = kp.public_key_hex();
    let err_apply = exec_pamesh(&[
        "pamesh",
        "upgrade",
        "apply",
        "--component",
        "linkprobe",
        "--manifest-url",
        "https://releases.example.com/manifest.json",
        "--pubkey",
        &pk,
    ])
    .await
    .expect_err("non-self apply without --exe must fail closed");
    assert!(err_apply.to_string().contains("--exe"), "err={err_apply}");

    let err_rb = exec_pamesh(&["pamesh", "upgrade", "rollback", "--component", "linkprobe"])
        .await
        .expect_err("non-self rollback without --exe must fail closed");
    assert!(err_rb.to_string().contains("--exe"), "err={err_rb}");
}

#[tokio::test]
async fn cross_component_no_smoke_install_uses_alpha_channel_and_shared_upgrade_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let node_dir = tmp.path().join("node-state");
    fs::create_dir(&node_dir).expect("mkdir node_dir");
    fs::set_permissions(&node_dir, fs::Permissions::from_mode(0o700)).expect("chmod node_dir");
    fs::write(node_dir.join("identity.json"), b"{}").expect("write marker");

    let target_exe = tmp.path().join("bin").join("linkprobe");
    fs::create_dir(target_exe.parent().expect("parent")).expect("mkdir bin");

    let payload = b"#!/bin/sh\necho 'linkprobe 0.0.1'\n";
    let sha_hex = hex::encode(Sha256::digest(payload));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");

    let mut artifacts = BTreeMap::new();
    for triple in OFFICIAL_TRIPLES {
        artifacts.insert(
            format!("linkprobe-{triple}"),
            ArtifactEntry {
                url: format!("{base_url}/linkprobe-{triple}"),
                sha256: sha_hex.clone(),
                size: payload.len() as u64,
                format: ArtifactFormat::Raw,
            },
        );
    }
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: "0.0.1".to_owned(),
        min_protocol_version: 1,
        published_at: "1970-01-01T00:00:00Z".to_owned(),
        channel: "alpha".to_owned(),
        artifacts,
    };
    let manifest_bytes = manifest.to_canonical_json_bytes().expect("manifest json");
    let kp = generate_keypair().expect("keygen");
    let sig = kp.sign_manifest(&manifest_bytes);
    let mut sig_hex = String::with_capacity(sig.len() * 2 + 1);
    for b in sig {
        use std::fmt::Write as _;
        let _ = write!(&mut sig_hex, "{b:02x}");
    }
    sig_hex.push('\n');
    let pub_hex = kp.public_key_hex();

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let m_bytes = manifest_bytes.clone();
            let s_bytes = sig_hex.clone().into_bytes();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                let body: &[u8] = if path.ends_with(".sig") {
                    &s_bytes
                } else if path.ends_with(".json") {
                    &m_bytes
                } else {
                    payload
                };
                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });

    let manifest_url = format!("{base_url}/release-manifest.json");
    let exe_s = target_exe.to_string_lossy().into_owned();
    let node_s = node_dir.to_string_lossy().into_owned();

    // 不显式传 --channel 时，应默认接收 alpha 渠道（与 [upgrade].channel = "alpha" 一致）
    let out = exec_pamesh(&[
        "pamesh",
        "--json",
        "upgrade",
        "apply",
        "--component",
        "linkprobe",
        "--exe",
        &exe_s,
        "--state-dir",
        &node_s,
        "--manifest-url",
        &manifest_url,
        "--pubkey",
        &pub_hex,
        "--no-smoke",
        "--allow-insecure-loopback-http",
    ])
    .await
    .expect("apply cross-component 0.0.1 with alpha channel and --no-smoke");

    let v: serde_json::Value = serde_json::from_str(&out).expect("json output");
    assert_eq!(v["status"], "applied", "首次跨组件 --no-smoke 安装不应跳过: {v}");
    assert!(target_exe.is_file(), "目标二进制必须落盘");

    let unified_upgrade_dir = node_dir.join("upgrade");
    assert!(unified_upgrade_dir.join("upgrade-state.json").is_file());
    let persisted = UpgradeState::load_or_init(&unified_upgrade_dir, &SemVer::parse("0.0.0").expect("semver")).expect("load state");
    assert_eq!(persisted.active_version, "0.0.1");

    srv.abort();
}
