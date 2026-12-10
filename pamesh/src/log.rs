//! 轻量 `tracing` 日志订阅器（不引入新依赖），将事件单行原子写出到 `stderr`。
//!
//! 支持 `PAMESH_LOG`（优先）或 `RUST_LOG`（回退），格式为 `info` / `debug` / `off`
//! 或逗号分隔的 `target=level` 过滤串（如 `info,pa_link=debug,pamesh=trace`）。
//! 己方 crate 默认遵循选定级别，第三方 crate 默认封顶 `WARN`；所有控制字符、
//! 双向格式字符与零宽字符均做转义，防止远端可控字符串注入伪造日志行。

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const OTHERS_MAX: Level = Level::WARN;
const OUR_PREFIXES: [&str; 11] =
    ["pamesh", "pamesh_runtime", "pa_gate", "pa_link", "pa_client", "pa_e2e", "pa_hub", "pa_netenv", "pa_fs_sec", "pa_updater", "pa_proto"];

/// 解析后的日志过滤配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogSpec {
    pub default_ours: Option<Level>,
    pub targets: Vec<(String, Option<Level>)>,
}

impl LogSpec {
    /// 解析 `error`/`warn`/`info`/`debug`/`trace`/`off` 与 `target=level` 逗号列表。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut spec = Self { default_ours: None, targets: Vec::new() };
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((tgt, lvl_str)) = part.split_once('=') {
                let tgt = tgt.trim();
                if tgt.is_empty() {
                    return Err(format!("空日志 target：{part:?}"));
                }
                let lvl = parse_level_token(lvl_str)?;
                spec.targets.push((tgt.to_owned(), lvl));
            } else {
                spec.default_ours = parse_level_token(part)?;
            }
        }
        Ok(spec)
    }

    fn effective_level(&self, target: &str) -> Option<Level> {
        // 最长前缀匹配（`pa_link::node::direct` 优先于 `pa_link`）
        let mut best: Option<(usize, Option<Level>)> = None;
        for (pat, lvl) in &self.targets {
            let matched = target == pat || (target.starts_with(pat.as_str()) && target[pat.len()..].starts_with("::"));
            if matched && best.is_none_or(|(len, _)| pat.len() >= len) {
                best = Some((pat.len(), *lvl));
            }
        }
        if let Some((_, lvl)) = best {
            return lvl;
        }
        let ours = self.default_ours?;
        if is_ours(target) { Some(ours) } else { Some(ours.min(OTHERS_MAX)) }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        let mut max_lvl = self.default_ours;
        for (_, lvl) in &self.targets {
            if let Some(l) = lvl {
                max_lvl = Some(max_lvl.map_or(*l, |cur| cur.max(*l)));
            }
        }
        Some(match max_lvl {
            Some(l) => LevelFilter::from_level(l),
            None => LevelFilter::OFF,
        })
    }
}

fn parse_level_token(s: &str) -> Result<Option<Level>, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "off" => Ok(None),
        "error" => Ok(Some(Level::ERROR)),
        "warn" => Ok(Some(Level::WARN)),
        "info" => Ok(Some(Level::INFO)),
        "debug" => Ok(Some(Level::DEBUG)),
        "trace" => Ok(Some(Level::TRACE)),
        other => Err(format!("不支持的日志级别 {other:?}（允许 off/error/warn/info/debug/trace）")),
    }
}

fn is_ours(target: &str) -> bool {
    OUR_PREFIXES.iter().any(|p| target == *p || (target.starts_with(p) && target[p.len()..].starts_with("::")))
}

/// 按环境变量（`PAMESH_LOG` 优先、回退 `RUST_LOG`）与 `-v` 参数安装全局 `tracing` 订阅器。
pub fn install_from_env(verbose: bool, daemon_default: bool) {
    let raw_env = std::env::var("PAMESH_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("RUST_LOG").ok().filter(|s| !s.trim().is_empty()));
    let mut spec = match raw_env.as_deref() {
        Some(raw) => match LogSpec::parse(raw) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("pamesh: 忽略无效日志环境变量（{e}）");
                LogSpec { default_ours: None, targets: Vec::new() }
            }
        },
        None => LogSpec { default_ours: None, targets: Vec::new() },
    };
    if verbose {
        spec.default_ours = Some(spec.default_ours.map_or(Level::DEBUG, |cur| cur.max(Level::DEBUG)));
    } else if daemon_default && raw_env.is_none() {
        spec.default_ours = Some(Level::INFO);
    }

    if spec.default_ours.is_some() || !spec.targets.is_empty() {
        let _ = tracing::subscriber::set_global_default(StderrSubscriber { spec, next: AtomicU64::new(1) });
    }
}

struct StderrSubscriber {
    spec: LogSpec,
    next: AtomicU64,
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        self.spec.effective_level(m.target()).is_some_and(|max_lvl| *m.level() <= max_lvl)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        self.spec.max_level_hint()
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(self.next.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, e: &Event<'_>) {
        emit_event(e, &mut std::io::stderr().lock());
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

fn emit_event(e: &Event<'_>, out: &mut dyn std::io::Write) {
    let m = e.metadata();
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut buf = String::with_capacity(128);
    let _ = write!(buf, "{}.{:03} {:5} {}:", t.as_secs(), t.subsec_millis(), m.level(), m.target());
    e.record(&mut Line(&mut buf));
    buf.push('\n');
    let _ = out.write_all(buf.as_bytes());
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

struct Sanitized<'a>(&'a mut String);

impl std::fmt::Write for Sanitized<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        for c in s.chars() {
            if is_unsafe_char(c) {
                for esc in c.escape_default() {
                    self.0.push(esc);
                }
            } else {
                self.0.push(c);
            }
        }
        Ok(())
    }
}

struct Line<'a>(&'a mut String);

impl Visit for Line<'_> {
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "message" {
            self.0.push(' ');
        } else {
            let _ = write!(self.0, " {}=", f.name());
        }
        let _ = Sanitized(self.0).write_str(v);
    }

    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            self.0.push(' ');
        } else {
            let _ = write!(self.0, " {}=", f.name());
        }
        let _ = write!(Sanitized(self.0), "{v:?}");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn parses_targets_and_caps_third_party_at_warn() {
        let spec = LogSpec::parse("debug,pa_link=trace,quinn_proto=info").unwrap();
        assert_eq!(spec.effective_level("pamesh::daemon"), Some(Level::DEBUG));
        assert_eq!(spec.effective_level("pa_link::node::direct"), Some(Level::TRACE));
        assert_eq!(spec.effective_level("quinn_proto::conn"), Some(Level::INFO));
        assert_eq!(spec.effective_level("rustls::client"), Some(Level::WARN));
        assert_eq!(LogSpec::parse("off").unwrap().effective_level("pamesh"), None);
    }

    /// 守护进程链接的工作区库都按选定级别输出：漏登记的会被当成第三方封顶在 WARN，它打的 info 日志整片看不到。
    /// 直接依赖从本 crate 的清单里读（以后新加的库也盖得住），`pa_link` 经 `pa-gate` 间接链接，单独列上。
    #[test]
    fn every_linked_workspace_crate_follows_selected_level() {
        let manifest = include_str!("../Cargo.toml");
        let deps = manifest.split("\n[dependencies]\n").nth(1).and_then(|s| s.split("\n[").next()).unwrap();
        let mut ours: Vec<String> = deps
            .lines()
            .filter_map(|l| l.split_once(" = ").map(|(name, _)| name.trim()))
            .filter(|name| name.starts_with("pa-") || name.starts_with("pamesh-"))
            .map(|name| name.replace('-', "_"))
            .collect();
        assert!(ours.iter().any(|n| n == "pamesh_runtime"), "清单解析没读到 pamesh-runtime：{ours:?}");
        ours.extend(["pamesh".to_owned(), "pa_link".to_owned()]);
        let spec = LogSpec::parse("info").unwrap();
        for name in &ours {
            assert_eq!(spec.effective_level(&format!("{name}::hub_link")), Some(Level::INFO), "{name} 的 info 日志被过滤掉了");
        }
    }

    #[test]
    fn escapes_control_chars_and_writes_single_line() {
        #[derive(Default)]
        struct Spy {
            writes: usize,
            buf: Vec<u8>,
        }
        struct Capture(Arc<Mutex<Spy>>);
        impl Subscriber for Capture {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, e: &Event<'_>) {
                struct W<'a>(&'a mut Spy);
                impl std::io::Write for W<'_> {
                    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                        self.0.writes += 1;
                        self.0.buf.extend_from_slice(b);
                        Ok(b.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                if let Ok(mut g) = self.0.lock() {
                    emit_event(e, &mut W(&mut g));
                }
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        let spy = Arc::new(Mutex::new(Spy::default()));
        tracing::subscriber::with_default(Capture(spy.clone()), || {
            tracing::warn!(target: "pamesh::daemon", raw = "x\ny\r\u{202e}\x1b[31m", "line1\nline2");
        });
        let g = spy.lock().unwrap();
        let txt = std::str::from_utf8(&g.buf).unwrap();
        assert_eq!(g.writes, 1);
        assert_eq!(txt.matches('\n').count(), 1);
        assert!(!txt.contains('\r') && !txt.contains('\x1b') && !txt.contains('\u{202e}'));
    }
}
