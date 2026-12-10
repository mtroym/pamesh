//! `hubstress` 目标进程与 cgroup v2 内存采样器（Linux `/proc` + cgroup v2；macOS `footprint` / `ps` / `vmmap`）。

use std::time::Duration;

use tokio::time::sleep;

/// 一次采样，单位字节；拿不到的是 None。
#[derive(Clone, Copy, Default, serde::Serialize)]
struct Mem {
    /// macOS：Physical footprint
    footprint: Option<u64>,
    /// Linux：VmRSS；macOS：ps 的 RSS
    rss: Option<u64>,
    /// Linux：VmHWM（进程启动以来的 RSS 峰值）
    hwm: Option<u64>,
    cg_current: Option<u64>,
    cg_peak: Option<u64>,
    /// memory.stat 的 sock：内核 socket 缓冲（cgroup v2 算进 MemoryMax）
    cg_sock: Option<u64>,
    cg_anon: Option<u64>,
}

impl Mem {
    fn fields(&self) -> [(&'static str, Option<u64>); 6] {
        [
            ("footprint", self.footprint),
            ("RSS", self.rss),
            ("cg.current", self.cg_current),
            ("cg.peak", self.cg_peak),
            ("cg.anon", self.cg_anon),
            ("cg.sock", self.cg_sock),
        ]
    }

    fn zip(self, o: Mem, f: fn(u64, u64) -> u64) -> Mem {
        let z = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(a), Some(b)) => Some(f(a, b)),
            (a, b) => a.or(b),
        };
        Mem {
            footprint: z(self.footprint, o.footprint),
            rss: z(self.rss, o.rss),
            hwm: z(self.hwm, o.hwm),
            cg_current: z(self.cg_current, o.cg_current),
            cg_peak: z(self.cg_peak, o.cg_peak),
            cg_sock: z(self.cg_sock, o.cg_sock),
            cg_anon: z(self.cg_anon, o.cg_anon),
        }
    }
}

impl std::fmt::Display for Mem {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let parts: Vec<String> = self.fields().iter().filter_map(|(k, v)| v.map(|v| format!("{k} {:.1} MB", mb(v)))).collect();
        if parts.is_empty() {
            return f.write_str("（读不到内存：pid 不对，或者没权限）");
        }
        f.write_str(&parts.join("，"))
    }
}

fn mb(b: u64) -> f64 {
    b as f64 / (1 << 20) as f64
}

pub(crate) struct Sampler {
    pid: u32,
    cgroup: String,
    json: bool,
    base: Mem,
    /// 每一项各自的最大值
    peak: Mem,
    n: usize,
}

impl Sampler {
    pub(crate) fn new(pid: u32, cgroup: &str, json: bool) -> Sampler {
        Sampler { pid, cgroup: cgroup.to_string(), json, base: Mem::default(), peak: Mem::default(), n: 0 }
    }

    fn read(&self) -> Mem {
        let mut m = Mem::default();
        if cfg!(target_os = "linux") {
            if let Ok(s) = std::fs::read_to_string(format!("/proc/{}/status", self.pid)) {
                m.rss = kb_field(&s, "VmRSS:");
                m.hwm = kb_field(&s, "VmHWM:");
            }
        } else if cfg!(target_os = "macos") {
            m.footprint = cmd_out("footprint", &["-f", "bytes", "--noCategories", &self.pid.to_string()]).and_then(|o| {
                let i = o.find("Footprint: ")? + "Footprint: ".len();
                o[i..].split_whitespace().next()?.parse().ok()
            });
            m.rss = cmd_out("ps", &["-o", "rss=", "-p", &self.pid.to_string()]).and_then(|o| o.trim().parse::<u64>().ok()).map(|k| k << 10);
        }
        if !self.cgroup.is_empty() {
            let file = |f: &str| std::fs::read_to_string(std::path::Path::new(&self.cgroup).join(f)).ok();
            m.cg_current = file("memory.current").and_then(|s| s.trim().parse().ok());
            m.cg_peak = file("memory.peak").and_then(|s| s.trim().parse().ok());
            if let Some(st) = file("memory.stat") {
                for l in st.lines() {
                    match l.split_once(' ') {
                        Some(("sock", v)) => m.cg_sock = v.trim().parse().ok(),
                        Some(("anon", v)) => m.cg_anon = v.trim().parse().ok(),
                        _ => {}
                    }
                }
            }
        }
        m
    }

    /// 起场景之前采三次，取最小的（刚启动时还在涨）。
    pub(crate) async fn baseline(&mut self) {
        let mut b = self.read();
        for _ in 0..2 {
            sleep(Duration::from_millis(300)).await;
            b = b.zip(self.read(), u64::min);
        }
        self.base = b;
        self.peak = b;
        eprintln!("基线：{b}");
    }

    pub(crate) fn sample(&mut self, conns: &str) {
        let m = self.read();
        self.n += 1;
        self.peak = self.peak.zip(m, u64::max);
        if self.json {
            let mut v = serde_json::to_value(m).unwrap_or_default();
            v["conns"] = conns.into();
            println!("{v}");
        } else {
            eprintln!("{m}；{conns}");
        }
    }

    pub(crate) fn report(&self) {
        println!("基线  {}", self.base);
        println!("峰值  {}（{} 个采样，每项各取最大）", self.peak, self.n);
        for ((k, p), (_, b)) in self.peak.fields().iter().zip(self.base.fields()) {
            if let (Some(p), Some(b)) = (p, b) {
                println!("增量  {k} {:+.1} MB", mb(*p) - mb(b));
            }
        }
        if cfg!(target_os = "macos") {
            // 进程启动以来的峰值：每个场景单独起一个 Hub 时就是这个场景的峰值
            if let Some(o) = cmd_out("vmmap", &["-summary", &self.pid.to_string()])
                && let Some(l) = o.lines().find(|l| l.starts_with("Physical footprint (peak):"))
            {
                println!("vmmap：{}（进程启动以来）", l.trim());
            }
        }
        if let Some(h) = self.peak.hwm {
            println!("VmHWM（进程启动以来的 RSS 峰值）：{:.1} MB", mb(h));
        }
    }
}

pub(crate) fn kb_field(status: &str, key: &str) -> Option<u64> {
    let l = status.lines().find(|l| l.starts_with(key))?;
    l[key.len()..].split_whitespace().next()?.parse::<u64>().ok().map(|k| k << 10)
}

fn cmd_out(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}
