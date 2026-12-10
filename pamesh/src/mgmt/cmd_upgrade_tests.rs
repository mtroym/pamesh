use std::collections::BTreeMap;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use pa_updater::cli_support::OFFICIAL_TRIPLES;
use pa_updater::{ArtifactEntry, ArtifactFormat, MANIFEST_SCHEMA_VERSION};

use super::*;
use crate::mgmt::run_args;

fn sample_manifest_bytes() -> Vec<u8> {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "pamesh-x86_64-unknown-linux-gnu".to_owned(),
        ArtifactEntry {
            url: "https://releases.example.com/v1.2.3/pamesh-x86_64-unknown-linux-gnu".to_owned(),
            sha256: "a".repeat(64),
            size: 1024,
            format: ArtifactFormat::Raw,
        },
    );
    let m = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: "1.2.3".to_owned(),
        min_protocol_version: 1,
        published_at: "1970-01-01T00:00:00Z".to_owned(),
        channel: "alpha".to_owned(),
        artifacts,
    };
    m.to_canonical_json_bytes().expect("canonical manifest")
}

async fn exec_cli(argv: &[&str]) -> PameshResult<String> {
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
async fn keygen_sign_verify_roundtrip_and_tamper_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let key_path = tmp.path().join("release.key");
    let manifest_path = tmp.path().join("release-manifest.json");
    let sig_path = tmp.path().join("release-manifest.json.sig");

    let key_s = key_path.to_string_lossy().into_owned();
    let man_s = manifest_path.to_string_lossy().into_owned();
    let sig_s = sig_path.to_string_lossy().into_owned();

    let pub_hex = exec_cli(&["pamesh", "upgrade", "keygen", "--out-key", &key_s]).await.expect("keygen").trim().to_owned();
    assert_eq!(pub_hex.len(), 64);
    let key_mode = fs::metadata(&key_path).expect("key metadata").permissions().mode() & 0o777;
    assert_eq!(key_mode, 0o600, "private key file must be 0600");
    let seed_text = fs::read_to_string(&key_path).expect("read seed");
    assert!(!pub_hex.eq_ignore_ascii_case(seed_text.trim()), "stdout must not print private seed");

    fs::write(&manifest_path, sample_manifest_bytes()).expect("write manifest");
    exec_cli(&["pamesh", "upgrade", "sign-manifest", "--manifest", &man_s, "--signing-key-file", &key_s, "--out", &sig_s])
        .await
        .expect("sign manifest");
    assert!(sig_path.is_file());

    exec_cli(&["pamesh", "upgrade", "verify-manifest", "--manifest", &man_s, "--sig", &sig_s, "--pubkey", &pub_hex])
        .await
        .expect("verify manifest passes");

    // 篡改清单字节必须验签失败
    let mut tampered = fs::read(&manifest_path).expect("read manifest");
    tampered.push(b' ');
    fs::write(&manifest_path, &tampered).expect("write tampered");
    assert!(
        exec_cli(&["pamesh", "upgrade", "verify-manifest", "--manifest", &man_s, "--sig", &sig_s, "--pubkey", &pub_hex]).await.is_err(),
        "tampered manifest must be rejected"
    );

    // 另一把公钥必须验签失败
    fs::write(&manifest_path, sample_manifest_bytes()).expect("restore manifest");
    let other = generate_keypair().expect("other keypair");
    assert!(
        exec_cli(&["pamesh", "upgrade", "verify-manifest", "--manifest", &man_s, "--sig", &sig_s, "--pubkey", &other.public_key_hex()])
            .await
            .is_err(),
        "wrong pubkey must be rejected"
    );

    // 0644 宽权限私钥文件必须被拒绝
    fs::set_permissions(&key_path, Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(
        exec_cli(&["pamesh", "upgrade", "sign-manifest", "--manifest", &man_s, "--signing-key-file", &key_s, "--out", &sig_s])
            .await
            .is_err(),
        "0644 signing key must fail closed"
    );
}

#[test]
fn seed_decoder_supports_raw32_hex_and_base64_and_target_keys_fail_closed() {
    assert_eq!(OFFICIAL_TRIPLES.len(), 4);
    let kp = generate_keypair().expect("keygen");
    let raw_seed = kp.seed();
    assert_eq!(*decode_signing_seed_bytes(raw_seed).expect("raw32"), *raw_seed);
    let hex_seed = format!("  {}\n", hex::encode(raw_seed));
    assert_eq!(*decode_signing_seed_bytes(hex_seed.as_bytes()).expect("hex"), *raw_seed);
    let b64_seed = B64_STD.encode(raw_seed);
    assert_eq!(*decode_signing_seed_bytes(b64_seed.as_bytes()).expect("b64"), *raw_seed);
    let via_env = load_signing_seed_with_env(None, None, |name| {
        assert_eq!(name, DEFAULT_SIGNING_KEY_ENV);
        Some(Zeroizing::new(b64_seed.clone()))
    })
    .expect("env seed");
    assert_eq!(*via_env, *raw_seed);

    assert_eq!(resolve_artifact_key("pamesh", Some("x86_64-unknown-linux-gnu")).expect("bare triple"), "pamesh-x86_64-unknown-linux-gnu");
    assert_eq!(resolve_artifact_key("pa-hub", Some("pa-hub-aarch64-apple-darwin")).expect("full key"), "pa-hub-aarch64-apple-darwin");
}
