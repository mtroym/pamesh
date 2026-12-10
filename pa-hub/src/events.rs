//! 事件日志：JSONL 追加写，每行带 `ev` 和 `ts`（毫秒）。事件名和字段要保持稳定，
//! `/stats` 和测试夹具（读 `hub_open`）按事件名读。

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

pub type Fields = Map<String, Value>;

#[derive(Clone)]
pub struct Events {
    out: Arc<Mutex<File>>,
}

impl Events {
    pub fn open(path: &str) -> std::io::Result<Events> {
        let mut o = OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        Ok(Events { out: Arc::new(Mutex::new(o.open(path)?)) })
    }

    pub fn log(&self, ev: &str, f: Fields) {
        if let Err(e) = self.try_log(ev, f) {
            eprintln!("write event: {e}");
        }
    }

    /// 和 `log` 一样，但把写盘错误交给调用方（补报要写成功才确认）。
    pub fn try_log(&self, ev: &str, mut f: Fields) -> std::io::Result<()> {
        f.insert("ev".into(), Value::from(ev));
        f.insert("ts".into(), Value::from(now_ms()));
        let mut line = serde_json::to_vec(&Value::Object(f)).unwrap_or_default();
        line.push(b'\n');
        let Ok(mut out) = self.out.lock() else {
            return Err(std::io::Error::other("events file mutex poisoned"));
        };
        out.write_all(&line)
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// `fields!{"a" => 1, "b" => "x"}` 拼一个有序的字段表。
#[macro_export]
macro_rules! fields {
    () => { $crate::events::Fields::new() };
    ($($k:expr => $v:expr),+ $(,)?) => {{
        let mut m = $crate::events::Fields::new();
        $( m.insert(($k).to_string(), serde_json::json!($v)); )+
        m
    }};
}

/// 合并两组字段：同名的以 b 为准。
pub fn merge(a: &Fields, b: Fields) -> Fields {
    let mut m = a.clone();
    for (k, v) in b {
        m.insert(k, v);
    }
    m
}
