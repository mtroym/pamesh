use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::config::parse_spki_pin_hex;

#[test]
fn generate_and_verify_self_signed_cert_with_ip_sans() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("tls").join("hub.crt.pem");
    let key_path = dir.path().join("tls").join("hub.key.pem");
    let opts = CertGenOpts {
        out_cert: cert_path.clone(),
        out_key: key_path.clone(),
        sans: vec!["203.0.113.10".into(), "2001:db8::10".into(), "hub.example.com".into()],
        days: 30,
        force: false,
    };
    let res = generate_self_signed(&opts).expect("cert generation must succeed");
    assert_eq!(res.spki_sha256_hex.len(), 64);

    let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    let cert_mode = fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(key_mode, 0o600);
    assert_eq!(cert_mode, 0o644);

    let extracted = cert_pin_from_pem_file(&cert_path).expect("extract pin from pem");
    assert_eq!(extracted, res.spki_sha256_hex);

    let pin_bytes = parse_spki_pin_hex(&extracted).unwrap();
    assert!(pa_client::tls_with_spki_pins(vec![pin_bytes]).is_ok());

    // 无 --force 不得覆盖
    assert!(generate_self_signed(&opts).is_err());

    // --force 可以覆盖且更新指纹
    let force_opts = CertGenOpts { force: true, ..opts };
    let res2 = generate_self_signed(&force_opts).expect("forced overwrite must succeed");
    assert_eq!(res2.spki_sha256_hex, cert_pin_from_pem_file(&cert_path).unwrap());
}

#[test]
fn cert_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.pem");
    fs::write(&real, b"placeholder").unwrap();
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let opts = CertGenOpts { out_cert: link.clone(), out_key: dir.path().join("key.pem"), sans: vec![], days: 30, force: true };
    assert!(generate_self_signed(&opts).is_err());
    assert!(cert_pin_from_pem_file(&link).is_err());
}
