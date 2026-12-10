//! `--log`：把 tracing 事件打到 stderr，真机实测排查用（直连没换上时看尝试停在哪一步）。
//!
//! 不加新 crate（`tracing-subscriber` 不在 Cargo.lock 里）：一个最小的 `tracing::Subscriber`，只输出事件、不管 span。
//! 自己的 crate（目标名以 `pa_`、`linkprobe` 开头）按 `--log` 的级别，别的固定只到 WARN。只看得到走 tracing 的（pa-link、
//! pa-gate、quinn）；rustls、tungstenite 用的是 `log` crate，这里没装 `log` 到 tracing 的桥，它们的日志（Relay / 信箱
//! WebSocket 那一层）看不到。
//! 每行开头是 Unix 秒（毫秒精度），和 JSONL 的 `t_ms` 对得上。pa-link 的打点里只有 cid、会话 id 前缀、地址和原因，没有秘密。

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// 第三方 crate 的事件最多到这一级。
const OTHERS: Level = Level::WARN;

/// `--log` 解析后的设置：`None` 表示不输出（空串或 `off`），`Some(level)` 表示输出到该级别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogSpec(pub Option<Level>);

/// `--log` / `LINKPROBE_LOG` 的值：认 `error` / `warn` / `info` / `debug` / `trace`（不区分大小写），
/// 空值和 `off` 当作没给 `--log`（关闭日志）；拒绝 `tracing` 默认接受的数字 `1`–`5`。
pub fn parse_level(s: &str) -> Result<LogSpec, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "off" => Ok(LogSpec(None)),
        "error" => Ok(LogSpec(Some(Level::ERROR))),
        "warn" => Ok(LogSpec(Some(Level::WARN))),
        "info" => Ok(LogSpec(Some(Level::INFO))),
        "debug" => Ok(LogSpec(Some(Level::DEBUG))),
        "trace" => Ok(LogSpec(Some(Level::TRACE))),
        _ => Err(format!("--log 只认 error / warn / info / debug / trace / off，收到 {s:?}")),
    }
}

/// 装成全局的 subscriber；已经装过（不该发生）就什么都不做。
pub fn install(ours: Level) {
    let _ = tracing::subscriber::set_global_default(Stderr { ours, next: AtomicU64::new(1) });
}

fn is_ours(target: &str) -> bool {
    target.starts_with("pa_") || target.starts_with("linkprobe")
}

struct Stderr {
    ours: Level,
    /// span 的 id 不能是 0；span 不输出，只给个不重复的号。
    next: AtomicU64,
}

impl Subscriber for Stderr {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        // tracing 的级别越啰嗦越大：TRACE > DEBUG > INFO > WARN > ERROR
        *m.level() <= if is_ours(m.target()) { self.ours } else { OTHERS }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::from_level(self.ours.max(OTHERS)))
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
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

/// 往日志行里写文本时转义控制字符（含换行、回车、ESC）和双向 / 零宽格式字符，防止对端可控字符串伪造日志行。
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

/// 一个事件的字段拼进同一行缓冲：`message` 不带名字放最前（tracing 先记它），其余 ` 名字=值`，再一次 `write_all` 写出。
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
    use super::*;

    #[test]
    fn parse_level_values() {
        assert_eq!(parse_level("debug"), Ok(LogSpec(Some(Level::DEBUG))));
        assert_eq!(parse_level("WARN"), Ok(LogSpec(Some(Level::WARN))));
        // 空值和 off 当作关闭日志、不报错；数字 1-5 拒绝
        assert_eq!(parse_level(""), Ok(LogSpec(None)), "空值应视为关闭日志");
        assert_eq!(parse_level("   "), Ok(LogSpec(None)));
        assert_eq!(parse_level("off"), Ok(LogSpec(None)), "off 应视为关闭日志");
        assert_eq!(parse_level("OFF"), Ok(LogSpec(None)));
        for n in ["1", "2", "3", "4", "5"] {
            assert!(parse_level(n).is_err(), "数字 {n} 不应被接受");
        }
        assert!(parse_level("loud").is_err());
    }

    /// 控制字符和双向格式字符必须转义（防日志伪造），且每条事件只做一次 `write` 系统调用。
    #[test]
    fn escapes_control_chars_and_writes_each_line_once() {
        use std::sync::{Arc, Mutex};
        #[derive(Default)]
        struct Spy {
            writes: usize,
            buf: Vec<u8>,
        }
        struct Capture {
            spy: Arc<Mutex<Spy>>,
        }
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
                let mut g = self.spy.lock().unwrap();
                emit_event(e, &mut W(&mut g));
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        let spy = Arc::new(Mutex::new(Spy::default()));
        tracing::subscriber::with_default(Capture { spy: spy.clone() }, || {
            let injected = "bye\n9999.000 ERROR pa_link: forged\x1b[31m";
            tracing::warn!(target: "pa_link::node", why = %injected, raw = "a\rb\u{202e}c", "line1\nline2");
        });
        let g = spy.lock().unwrap();
        let s = std::str::from_utf8(&g.buf).unwrap();
        assert_eq!(g.writes, 1, "一条日志应该只调一次 write，实际 {} 次：{s:?}", g.writes);
        assert!(s.ends_with('\n') && s.matches('\n').count() == 1, "不能被注入换行：{s:?}");
        assert!(!s.contains('\r') && !s.contains('\x1b') && !s.contains('\u{202e}'), "控制字符或双向控制符未转义：{s:?}");
    }

    /// 自己的 crate 跟 `--log`，别的固定到 WARN（只在这个线程临时装上，不碰全局）。
    #[test]
    fn ours_follow_flag_others_capped_at_warn() {
        let s = Stderr { ours: Level::DEBUG, next: AtomicU64::new(1) };
        assert_eq!(s.max_level_hint(), Some(LevelFilter::DEBUG));
        tracing::subscriber::with_default(s, || {
            assert!(tracing::enabled!(target: "pa_link::node::direct", Level::DEBUG));
            assert!(!tracing::enabled!(target: "pa_link::node::direct", Level::TRACE));
            assert!(tracing::enabled!(target: "pa_gate::bridge::relay", Level::DEBUG));
            assert!(tracing::enabled!(target: "linkprobe::run", Level::DEBUG));
            assert!(tracing::enabled!(target: "quinn_proto::connection", Level::WARN));
            assert!(!tracing::enabled!(target: "quinn_proto::connection", Level::INFO));
        });
        let quiet = Stderr { ours: Level::ERROR, next: AtomicU64::new(1) };
        assert_eq!(quiet.max_level_hint(), Some(LevelFilter::WARN));
        tracing::subscriber::with_default(quiet, || {
            assert!(tracing::enabled!(target: "pa_link::node::hs", Level::ERROR));
            assert!(!tracing::enabled!(target: "pa_link::node::hs", Level::WARN));
            assert!(tracing::enabled!(target: "rustls::conn", Level::WARN));
        });
    }
}
