//! `linkprobe` 的命令行（用法见各子命令的 `--help`）：
//!
//! ```text
//! linkprobe init    --dir D --members lp-a,lp-b
//! linkprobe publish --dir D --hub cf=wss://host/hub --token-file F
//! linkprobe serve   --dir D --cid lp-b --hub … --token-file F --udp-port 47000 [--bind-if en1|auto] [--out b.jsonl]
//! linkprobe probe   --dir D --cid lp-a --peer lp-b --hub … --token-file F --udp-port 47000 --duration 10m [--out a.jsonl]
//! linkprobe ping    --dir D --cid lp-a --peer lp-b --hub … --token-file F [--until-direct] [--count N] [--interval 200ms] [--out p.jsonl]
//! linkprobe udpcheck [--stun host:port,…] [--rate 10/s] [--duration 20s] [--size 20] [--bind-if en1|auto] [--out u.jsonl]
//! ```
//!
//! 令牌只从文件（`--token-file`）或环境变量 `WSPROBE_TOKEN` 读，不收命令行参数（会出现在 `ps` 里）。

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use linkprobe::{
    DEFAULT_STUN, HubOpts, NodeOpts, Out, PingOpts, ProbeOpts, UdpCheckOpts, parse_per_sec, parse_rate, resolve_bind_if_with_allowlist,
    resolve_stun, roster,
};
use pa_client::{Path, Token};
use tokio_util::sync::CancellationToken;

mod log;

#[derive(Parser)]
#[command(name = "linkprobe", version = linkprobe::VERSION, about = "真网络验收和诊断用的最小 linkprobe：测试名册、回显和定速吞吐、每秒一行 JSONL")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 在一个本地目录（仓库外）里建一份只给测试用的名册和几台测试设备的身份
    Init {
        /// 测试目录（建成 0700；私钥只在这里）
        #[arg(long)]
        dir: PathBuf,
        /// 测试成员的 cid，逗号分隔，都要以 lp- 开头
        #[arg(long, value_delimiter = ',', required = true)]
        members: Vec<String>,
    },
    /// 把测试名册发到 Hub 的名册会话（重复跑只补缺的条目）
    Publish {
        #[arg(long)]
        dir: PathBuf,
        #[command(flatten)]
        hub: HubArgs,
    },
    /// 以一个测试身份上线，挂回显和吞吐两个服务，等对方来拨；Ctrl-C 结束
    Serve {
        #[command(flatten)]
        node: NodeArgs,
    },
    /// 拨对方，跑定速回显和定速吞吐，每秒一行 JSONL；到点或 Ctrl-C 结束，按 SHA-256 核对、写汇总
    Probe {
        #[command(flatten)]
        node: NodeArgs,
        /// 对方的测试身份
        #[arg(long)]
        peer: String,
        /// 跑多久
        #[arg(long, default_value = "60s", value_parser = humantime::parse_duration)]
        duration: Duration,
        /// 回显每隔多久发一条
        #[arg(long, default_value = "100ms", value_parser = humantime::parse_duration)]
        echo_every: Duration,
        /// 回显每条多少字节
        #[arg(long, default_value_t = 32)]
        echo_size: usize,
        /// 定速吞吐，字节 / 秒（可以带 k / m 后缀）；0 = 不跑吞吐
        #[arg(long, default_value = "64k", value_parser = parse_rate)]
        rate: u64,
    },
    /// 经 Link 会话对 serve 的回显发小包，一个回显一行（发送路由、往返时间）；--until-direct 换上直连就退出。表格走 stdout，JSONL 只在 --out 时写
    Ping {
        #[command(flatten)]
        node: NodeArgs,
        /// 对方的测试身份
        #[arg(long)]
        peer: String,
        /// 发送路由第一次是 quic 就打印 direct after X ms via quic 并退出；--timeout 内没换上，退出码非 0
        #[arg(long)]
        until_direct: bool,
        /// 发几个；0 = 不限。不给：带 --until-direct 时不限（到 --timeout 为止），不带时 10 个
        #[arg(long)]
        count: Option<u64>,
        /// 每隔多久发一个（至少 1ms）
        #[arg(long, default_value = "200ms", value_parser = humantime::parse_duration)]
        interval: Duration,
        /// --until-direct 最多等多久（拨通以后算起）
        #[arg(long, default_value = "30s", value_parser = humantime::parse_duration)]
        timeout: Duration,
    },
    /// 从本机一个 UDP 套接字按固定速率向几个 STUN 服务器发 Binding 请求，量每个服务器的丢包、往返时间（p50 / p90 / p99）、
    /// 抖动和 srflx。不上线、不要名册和 Hub。表格走 stdout，JSONL 只在 --out 时写
    Udpcheck {
        /// STUN 服务器 host:port，逗号分隔可以给几个（解析、去重同 serve / probe）；写域名的话开着 fake-ip 的代理时会解析成假地址
        #[arg(long, default_value = DEFAULT_STUN)]
        stun: String,
        /// 每个服务器每秒发几个（1 到 200，可以写 50/s）。默认 10：pa-hub 的 STUN 按来源限速每秒 20 个、容量 40，超过 20 会被限速、
        /// 丢包率不准（启动时提示）
        #[arg(long, default_value = "10", value_parser = parse_per_sec)]
        rate: u32,
        /// 发多久（一共发 rate × duration 轮），最长 1h（要量更久分几次跑）；发完再等一个 --timeout 收最后几个回应
        #[arg(long, default_value = "20s", value_parser = humantime::parse_duration)]
        duration: Duration,
        /// 判丢窗口（1ms 到 60s）：每个请求发出以后这么久之内回来的算收到，没回、回得更晚的算丢（另记 late、不进往返时间）。
        /// 早发的晚发的同一个规矩；往返本来就比 2 秒长的路径把它调大。每秒 tick 里还在窗口内的请求单列 in_flight、不算丢
        #[arg(long, default_value = "2s", value_parser = humantime::parse_duration)]
        timeout: Duration,
        /// 请求的字节数：20（一个头，和 Link 发的一样）或者 24 到 548 之间 4 的倍数（加一个 SOFTWARE 属性补齐）
        #[arg(long, default_value_t = 20)]
        size: usize,
        /// UDP 套接字绑到这块网卡（同 serve / probe）：auto = 挑唯一一块能用的物理网卡。也可以用环境变量 LINKPROBE_BIND_IF
        #[arg(long, env = "LINKPROBE_BIND_IF")]
        bind_if: Option<String>,
        /// 企业/隧道接口精确白名单（逗号分隔或重复传，仅支持精确接口名如 `utun4,utun6`，禁止 `*` 通配符）：显式 `--bind-if utunX` 仅在精确命中时放行
        #[arg(long, env = "LINKPROBE_CORP_IF_ALLOWLIST", value_delimiter = ',')]
        corp_if_allowlist: Vec<String>,
        /// JSONL 追加写到这个文件；不给就不写
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Args)]
struct HubArgs {
    /// Hub 的路径 name=wss://host/hub[@IP]，可以给几条（逗号分隔或者重复给，多路择优）；也可以用环境变量 LINKPROBE_HUB
    #[arg(long = "hub", env = "LINKPROBE_HUB", value_delimiter = ',', required = true)]
    hub: Vec<String>,
    /// Hub 令牌的文件（去掉首尾空白）；不给就读环境变量 WSPROBE_TOKEN
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// Hub 的 --hub-id（开了按名册成员认证的 Hub）：给了就用测试成员自己的私钥认证，信箱和 Relay 按成员计名额；
    /// 也可以用环境变量 LINKPROBE_HUB_ID。不给只用令牌
    #[arg(long, env = "LINKPROBE_HUB_ID")]
    hub_id: Option<String>,
}

#[derive(Args)]
struct NodeArgs {
    /// 测试名册的目录（init 建的，或者拷过来的 roster.json 加自己那个成员的子目录）
    #[arg(long)]
    dir: PathBuf,
    /// 以哪个测试身份上线
    #[arg(long)]
    cid: String,
    #[command(flatten)]
    hub: HubArgs,
    /// Link 的 UDP 端口（QUIC 和打洞，绑 [::]:端口）；0 = 随便一个。故障场景要挡这个端口，实测时固定一个
    #[arg(long, default_value_t = 0)]
    udp_port: u16,
    /// STUN 服务器 host:port，逗号分隔可以给几个（每个解析出 IPv4、IPv6 各一个，合起来去重，都查）；none = 不查 srflx。
    /// 默认是 Cloudflare 的两个真实 IP；写域名的话，开着 fake-ip 的代理时会解析成假地址
    #[arg(long, default_value = DEFAULT_STUN)]
    stun: String,
    /// Link 的 UDP 套接字绑到这块网卡（网卡名，比如 en1），开着 TUN 模式的 VPN / 代理时用；auto = 挑唯一一块物理网卡
    /// （永不选 VPN/隧道、网桥或虚拟网卡，开着且有 IPv4 地址）。显式隧道接口需配 `--corp-if-allowlist`。不给就不绑。
    #[arg(long, env = "LINKPROBE_BIND_IF")]
    bind_if: Option<String>,
    /// 企业/隧道接口精确白名单（逗号分隔或重复传，仅支持精确接口名如 `utun4,utun6`，禁止 `*` 通配符）：放行显式绑定隧道接口及对应 host 候选
    #[arg(long, env = "LINKPROBE_CORP_IF_ALLOWLIST", value_delimiter = ',')]
    corp_if_allowlist: Vec<String>,
    /// 开端口映射：向默认网关要 PCP / NAT-PMP / UPnP-IGD 映射（只问默认网关），拿到的外部地址当 srflx 报给对方；
    /// 状态写进 JSONL 的 nat 行。默认关
    #[arg(long)]
    portmap: bool,
    /// JSONL 追加写到这个文件；不给：serve、probe 写 stdout，ping 不写（stdout 是它的表格）
    #[arg(long)]
    out: Option<PathBuf>,
    /// pa-link 等自己的 crate 的日志打到 stderr，给级别：error / warn / info / debug / trace（off 或空值关闭）。只看得到走 tracing 的
    /// （pa-link、pa-gate、quinn），第三方的最多到 warn；rustls、tungstenite 的日志（Relay / 信箱 WebSocket 那一层）看不到。
    /// 不给就不输出。直连没换上时用 debug 看尝试停在哪一步；也可以用环境变量 LINKPROBE_LOG
    #[arg(long, env = "LINKPROBE_LOG", value_parser = log::parse_level)]
    log: Option<log::LogSpec>,
}

impl HubArgs {
    fn opts(&self) -> Result<HubOpts, String> {
        let paths = self.hub.iter().map(|s| Path::parse(s).map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?;
        let token = match &self.token_file {
            Some(f) => {
                let (tok, warn) = read_token_file(f)?;
                if let Some(w) = warn {
                    eprintln!("linkprobe: {w}");
                }
                tok
            }
            None => Token::new(std::env::var("WSPROBE_TOKEN").unwrap_or_default()),
        };
        if token.is_empty() {
            return Err("没有 Hub 令牌：给 --token-file，或者设环境变量 WSPROBE_TOKEN".into());
        }
        Ok(HubOpts { paths, token, hub_id: self.hub_id.clone() })
    }
}

fn read_token_file(f: &std::path::Path) -> Result<(Token, Option<String>), String> {
    let md = std::fs::metadata(f).map_err(|e| format!("读令牌文件 {}：{e}", f.display()))?;
    let warn = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = md.permissions().mode() & 0o777;
            (mode & 0o077 != 0)
                .then(|| format!("注意：令牌文件 {} 的权限是 {:04o}，组或其他人也能访问（建议 chmod 600）", f.display(), mode))
        }
        #[cfg(not(unix))]
        {
            let _ = md;
            None
        }
    };
    let raw = std::fs::read_to_string(f).map_err(|e| format!("读令牌文件 {}：{e}", f.display()))?;
    Ok((Token::new(raw), warn))
}

impl NodeArgs {
    /// `jsonl_to_stdout`：没给 `--out` 时 JSONL 写 stdout（serve、probe），还是不写（ping：stdout 是人看的表格）。
    async fn opts(&self, jsonl_to_stdout: bool) -> Result<NodeOpts, String> {
        if let Some(log::LogSpec(Some(l))) = self.log {
            log::install(l);
        }
        let out = match (&self.out, jsonl_to_stdout) {
            (Some(p), _) => Out::append(p).map_err(|e| format!("打开 {}：{e}", p.display()))?,
            (None, true) => Out::stdout(),
            (None, false) => Out::none(),
        };
        let mut o = NodeOpts::new(self.dir.clone(), self.cid.clone(), self.hub.opts()?, out);
        o.udp_port = self.udp_port;
        o.stun = resolve_stun(&self.stun).await;
        o.corp_if_allowlist = self.corp_if_allowlist.clone();
        o.bind_if = resolve_bind_if_with_allowlist(self.bind_if.as_deref(), &self.corp_if_allowlist, None)?;
        o.portmap = self.portmap;
        Ok(o)
    }
}

/// 第一次 Ctrl-C（或 SIGTERM）：收尾（核对、写汇总）；第二次：直接退出。
fn stop_on_signal() -> CancellationToken {
    let t = CancellationToken::new();
    let t2 = t.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut first = true;
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                Some(()) = async { match term.as_mut() { Some(s) => s.recv().await, None => std::future::pending().await } } => {}
            }
            if !first {
                std::process::exit(130);
            }
            first = false;
            eprintln!("linkprobe: 收到停止信号，收尾中（再来一次直接退出）");
            t2.cancel();
        }
    });
    t
}

async fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.cmd {
        Cmd::Init { dir, members } => {
            let rf = roster::init(&dir, &members)?;
            let names: Vec<&str> = rf.members.iter().map(|m| m.cid.as_str()).collect();
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "测试名册建好了：{}（0700）", dir.display());
            let _ = writeln!(out, "  名册会话：{}（创世 {}…）", rf.conv, &rf.genesis[..16]);
            let _ = writeln!(
                out,
                "  成员（都是 node）：{}；每个成员的私钥只在 {}/<cid>/ 里，别进仓库、别贴出来",
                names.join("、"),
                dir.display()
            );
            let _ = writeln!(
                out,
                "  签条目的 device 私钥和恢复密钥只在内存里用了一次，没有保存：这份名册以后不能加人，要变就换个目录重新 init"
            );
            let _ = writeln!(out, "下一步：单独起测试 Hub、用 umask 077 生成测试令牌（别拷线上 Hub 令牌），再发名册：");
            let _ = writeln!(
                out,
                "        linkprobe publish --dir {} --hub <name=ws(s)://测试Hub/hub> --token-file <测试令牌文件>",
                dir.display()
            );
            let _ = writeln!(
                out,
                "        另一台机器上只要 roster.json、测试令牌和它自己那个成员的子目录（拷过去后目录保持 0700、令牌保持 0600）"
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Publish { dir, hub } => {
            let p = roster::publish(&dir, &hub.opts()?, Duration::from_secs(30)).await?;
            let _ = writeln!(std::io::stdout().lock(), "发好了：Hub 上本来有 {} 条，这次发了 {} 条", p.already, p.sent);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Serve { node } => {
            let o = node.opts(true).await?;
            linkprobe::serve(o, stop_on_signal()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Probe { node, peer, duration, echo_every, echo_size, rate } => {
            let o = node.opts(true).await?;
            let p = ProbeOpts { duration, echo_every, echo_size, rate, ..ProbeOpts::new(peer) };
            let r = linkprobe::probe(o, p, stop_on_signal()).await?;
            Ok(if r.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Cmd::Ping { node, peer, until_direct, count, interval, timeout } => {
            let o = node.opts(false).await?;
            let count = count.unwrap_or(if until_direct { 0 } else { 10 });
            let p = PingOpts { until_direct, count, interval, timeout, ..PingOpts::new(peer) };
            let r = linkprobe::ping(o, p, stop_on_signal()).await?;
            Ok(if r.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Cmd::Udpcheck { stun, rate, duration, timeout, size, bind_if, corp_if_allowlist, out } => {
            let out = match &out {
                Some(p) => Out::append(p).map_err(|e| format!("打开 {}：{e}", p.display()))?,
                None => Out::none(),
            };
            let o = UdpCheckOpts {
                rate,
                duration,
                timeout,
                size,
                bind_if: resolve_bind_if_with_allowlist(bind_if.as_deref(), &corp_if_allowlist, None)?,
                corp_if_allowlist,
                ..UdpCheckOpts::new(resolve_stun(&stun).await, out)
            };
            let r = linkprobe::udpcheck(o, stop_on_signal()).await?;
            Ok(if r.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("linkprobe: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// `--token-file` 组或其他人有权限时要给出提示（含 chmod 600，且绝不泄露令牌内容）；0600 / 0400 不提示。
    #[test]
    fn token_file_warns_when_group_or_other_accessible() {
        let dir = std::env::temp_dir().join(format!("linkprobe-tok-{}", hex::encode(rand::random::<[u8; 8]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("token");
        let secret = "secret-test-token-value-9999";
        std::fs::write(&p, format!("  {secret}\n")).unwrap();
        for mode in [0o644u32, 0o640, 0o604] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let (_, warn) = read_token_file(&p).unwrap();
            let w = warn.unwrap_or_else(|| panic!("权限 {mode:04o} 应该有提示"));
            assert!(w.contains("600"), "{mode:04o}: {w}");
            assert!(!w.contains(secret), "提示里泄露了令牌：{w}");
        }
        for mode in [0o600u32, 0o400] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            let (_, warn) = read_token_file(&p).unwrap();
            assert!(warn.is_none(), "权限 {mode:04o} 不该提示：{warn:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
