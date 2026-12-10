//! 自签 TLS 证书生成与 SPKI SHA-256 证书钉提取（给无域名 IP 直连与 overlay Hub 使用）。

use std::fs;
use std::path::{Path, PathBuf};

use pa_client::cert_spki_sha256;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256, SanType};
use zeroize::Zeroizing;

use crate::error::PameshError;

const MAX_CERT_PEM_BYTES: u64 = 256 * 1024;
const MAX_CERT_DAYS: u32 = 3650;

/// 生成自签证书的参数。
#[derive(Clone, Debug)]
pub struct CertGenOpts {
    pub out_cert: PathBuf,
    pub out_key: PathBuf,
    pub sans: Vec<String>,
    pub days: u32,
    pub force: bool,
}

/// 自签证书生成结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertGenResult {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub spki_sha256_hex: String,
    pub sans: Vec<String>,
    pub days: u32,
}

/// 生成 ECDSA P-256 自签服务端证书与 `0600` 私钥，并返回叶证书 SPKI SHA-256 指纹（64 位小写 hex）。
pub fn generate_self_signed(opts: &CertGenOpts) -> Result<CertGenResult, PameshError> {
    if opts.days == 0 || opts.days > MAX_CERT_DAYS {
        return Err(PameshError::Cert(format!("有效天数须在 1..={MAX_CERT_DAYS} 之间（当前 {}）", opts.days)));
    }
    check_output_target(&opts.out_cert, opts.force)?;
    check_output_target(&opts.out_key, opts.force)?;

    let sans: Vec<String> = if opts.sans.is_empty() {
        vec!["pamesh-hub.invalid".to_owned()]
    } else {
        opts.sans.iter().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect()
    };
    if sans.is_empty() {
        return Err(PameshError::Cert("SAN 列表不能为空".into()));
    }

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::NoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    for san in &sans {
        if let Ok(ip) = san.parse::<std::net::IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            let ia5 = san.clone().try_into().map_err(|e| PameshError::Cert(format!("无效的 SAN 域名 {san:?}：{e}")))?;
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| PameshError::Cert(format!("读取系统时钟失败：{e}")))?
        .as_secs();
    let (by, bm, bd) = unix_secs_to_ymd(now_secs.saturating_sub(86_400))?;
    let (ay, am, ad) = unix_secs_to_ymd(now_secs.saturating_add(u64::from(opts.days) * 86_400))?;
    params.not_before = rcgen::date_time_ymd(by, bm, bd);
    params.not_after = rcgen::date_time_ymd(ay, am, ad);

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| PameshError::Cert(format!("生成密钥对失败：{e}")))?;
    let cert = params.self_signed(&key_pair).map_err(|e| PameshError::Cert(format!("签发自签证书失败：{e}")))?;
    let pin = cert_spki_sha256(cert.der().as_ref()).map_err(PameshError::Cert)?;
    let pin_hex = hex::encode(pin);

    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let cert_pem = cert.pem();

    ensure_parent_dir_0700(&opts.out_key)?;
    ensure_parent_dir_0700(&opts.out_cert)?;
    pa_fs_sec::atomic_write_0600(&opts.out_key, key_pem.as_bytes())?;
    pa_fs_sec::atomic_write_with_mode(&opts.out_cert, cert_pem.as_bytes(), 0o644)?;

    Ok(CertGenResult { cert_path: opts.out_cert.clone(), key_path: opts.out_key.clone(), spki_sha256_hex: pin_hex, sans, days: opts.days })
}

/// 从 PEM 证书文件读取首张叶证书并计算 SPKI SHA-256 指纹（64 位小写 hex）。
pub fn cert_pin_from_pem_file(path: &Path) -> Result<String, PameshError> {
    let raw = pa_fs_sec::read_regular_bytes_bounded(path, MAX_CERT_PEM_BYTES)?;
    let blocks = pem::parse_many(&raw).map_err(|e| PameshError::Cert(format!("解析 PEM 失败：{e}")))?;
    let cert = blocks
        .into_iter()
        .find(|b| b.tag() == "CERTIFICATE")
        .ok_or_else(|| PameshError::Cert(format!("文件 {} 中未找到 CERTIFICATE 块", path.display())))?;
    let pin = cert_spki_sha256(cert.contents()).map_err(PameshError::Cert)?;
    Ok(hex::encode(pin))
}

fn check_output_target(path: &Path, force: bool) -> Result<(), PameshError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PameshError::Cert(format!("拒绝写入符号链接目标：{}", path.display())));
            }
            if !force {
                return Err(PameshError::Cert(format!("文件已存在：{}（如确认覆盖请加 --force）", path.display())));
            }
            if !meta.file_type().is_file() {
                return Err(PameshError::Cert(format!("目标不是常规文件：{}", path.display())));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(PameshError::io(format!("检查路径 {}", path.display()), e)),
    }
}

fn ensure_parent_dir_0700(path: &Path) -> Result<(), PameshError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = pa_fs_sec::ensure_dir_0700(parent)?;
    }
    Ok(())
}

/// 将 Unix 秒时间戳转为公历 `(year, month, day)`（Howard Hinnant 算法，避免为证书有效期单独引入 `time` 依赖）。
fn unix_secs_to_ymd(unix_secs: u64) -> Result<(i32, u8, u8), PameshError> {
    let days = i64::try_from(unix_secs / 86_400).map_err(|_| PameshError::Cert("时间戳溢出".into()))?;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    Ok((i32::try_from(year).map_err(|_| PameshError::Cert("年份溢出".into()))?, m as u8, d as u8))
}

#[cfg(test)]
#[path = "cert_tests.rs"]
mod tests;
