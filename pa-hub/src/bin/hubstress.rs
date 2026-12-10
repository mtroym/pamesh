//! hubstress：给我们自己的 Hub（pa-hub）做内存压测的客户端，复现内存预算里的各个场景，
//! 按 pid 采样目标进程的内存，量出预算里的数字。只是客户端，用来压自己的服务：目标地址、场景和规模从参数给，
//! 令牌只从环境变量 `HUBSTRESS_TOKEN` 或 stdin（`--token-stdin`）读，不进 argv。
//!
//!   HUBSTRESS_TOKEN=… hubstress --url ws://127.0.0.1:18700 --pid 1234 --hold 20s -s relaypair,n=64 -s relaywait,n=32
//!   hubstress --token-stdin --url wss://localhost:8443 --insecure --src 127.0.0.2-127.0.0.9 --pid … -s unupgraded,n=64 < 令牌文件
//!
//! WebSocket 是自己握手、自己编帧（掩码键是 0）：压测要做的事普通客户端不让做或者做不快——只发半个帧、一直灌 ping 不读、
//! 接收缓冲设得很小、从指定的本机地址拨、在请求里带 `Cf-Connecting-Ip`。
//!
//! 内存：Linux 读 `/proc/<pid>/status` 的 VmRSS / VmHWM；给了 `--cgroup`（cgroup v2 的目录）时也读 `memory.current`、
//! `memory.peak` 和 `memory.stat` 的 `sock`（内核 socket 缓冲，算进 MemoryMax）、`anon`。macOS 用 `footprint`
//! （和 vmmap 的 Physical footprint 是同一个数）和 `ps` 的 RSS，结束时再用 `vmmap -summary` 读一次进程的峰值。

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[path = "hubstress/net.rs"]
mod net;
#[path = "hubstress/sampler.rs"]
mod sampler;
#[path = "hubstress/sock_scenarios.rs"]
mod sock_scenarios;
#[path = "hubstress/stats.rs"]
mod stats;
#[path = "hubstress/wire.rs"]
mod wire;
#[path = "hubstress/ws_scenarios.rs"]
mod ws_scenarios;

use crate::net::Env;
use crate::sampler::Sampler;

const SCENARIOS: &str = "场景（-s 名字,参数=值,…；可以给多个，同时跑；括号里是默认值）：
  idle        什么都不做（量基线）
  pingflood   一直发 WebSocket ping、一个字节都不读，被断了就重连
              path=hub|relay (hub)  n (16)  role=i|r (i，只对 relay 有用：i 是发起方，r 是响应方)
  relaypair   n 对 Relay，配对后两个方向各转一条 size 字节的消息，然后挂着
              n (64)  size (65535)  first（先各转一条这么大的；比 size 小一点时 Hub 的写缓冲按倍增长到约两倍）
              frag (1；>1 时每条消息拆成这么多个 WebSocket 分片发，Hub 要先拼成整条再转)
  relaywait   n 条等待中的 Relay 连接，各发一个声明 decl 字节、只发了 sent 字节的帧，被关了就重连
              n (32，Relay 总连接 160 条被 64 对占掉 128 条之后剩下的)  role=r|i (r)  decl (65535)  sent (32768)
  hubbacklog  先往一个 conv 里发 msgs 条 size 字节的消息，再开 n 条慢读（每隔 every 读一帧）的信箱连接从头订阅
              n (16)  msgs (64)  size (65536)  every (3s)  rcvbuf (4096)  bigpub=0|1 (1，先发一条最大的 pub)
  sigflood    receivers 条带 sig 的慢读连接，senders 条连接按 rate/秒 轮流给它们发 body 字节的信令
              senders (8)  receivers (24)  body (4096)  rate (20)  every (5s)  rcvbuf (4096)  bigpub=0|1 (0)
              backlog (0，收方再从头订阅一个有这么多条 64 KiB 消息的 conv)
              mutual=0|1 (0，1 = 收方自己也按 rate/秒 轮流给别的收方发，不用另开发方：--max-conns 全给收方)
  bighello    n 条信箱连接 /hub，各发一个最坏的 hello（读完 welcome 之后挂着），被关了就重连
              n (64)  kind（kind 的字节数，88000；带了 subs 又没给 kind 时自动缩到整条正好不超过信箱读上限 91477）
              subs (0，这么多个最短的合法 conv 名，值都是 0；11000 个约 84 KB)  caps=0|1 (1，带 caps:[\"sig\"])
              frag (1，hello 拆成几个分片发)  every (0 = 不读，每 60 秒发一个 ping 帧保活；否则每隔这么久读一帧)
  hubworst    n 条带 sig 的慢读信箱连接（接收缓冲 rcvbuf），先从头订阅一个有 backlog 条 64 KiB 消息的 conv 让推送堵着，
              再每隔 every 给下一条连接发一条 rq 字节超长 rq 的 sig（Hub 应回 why:\"bad\"、不断连接），按 frag 个分片发
              n (64)  rcvbuf (4096)  backlog (64)  every (2s)  rq (88000，整帧不超过 91477)  frag (8)
              bigpub=0|1 (1，连上就发一条同样分片的最大 pub，不等 ack)  read (5s，慢读间隔；0 = 一直不读)
  stats       n 个请求者循环请求管理口（--admin-url）的 /hub/stats（Authorization: Bearer，keep-alive，每次之间歇 pause）
              path=hub (hub)  n (8)  pause (20ms)
              convs (0，开始前先往 hs-c0…hs-c<N-1> 各发一条 1 字节的 pub，造出这么多个 conv；量大时可能要超过一分钟才起来)
              slow=0|1 (0；1 = 第一个请求者接收缓冲 4096、每 200ms 才读 512 字节，占住报表接口)
  linger      n 条 Relay 连接反复「配对前发数据 → 被 4400 关 → 不回关闭帧、不关 TCP」，cycle 之后才关掉重来
              n (64；Hub 同时 linger 的上限是持令牌的 52 条、每个来源 16 条，多出来的这几条照常关，发送队列不空才 RST)
              cycle (11s)
  unupgraded  n 条连接（wss 时先做完 TLS 握手）各发 header 字节写不完的请求头，被关了就重连
              n (64，Hub 直连口未升级的上限)  header (15000)
  orphan      被 Hub 断开以后把 socket 原样留着（不读、不关）。每条先让 Hub 往它写一堆数据、自己一个字节都不读
              path=hub|relay (hub)  n (64；relay 是对数)  cycle (hub 15s，relay 35s)
              keep (0 = 一直留到 --hold 结束)  rcvbuf (4096)  backlog (4)  msgs (2)  size (65535)
  plainflood  没令牌灌 linger：n 条连接各流水线发 reqs 个 GET /nope（最后一个带 Connection: close），不读不关
              n (32)  reqs (40)  rcvbuf (2048)  cycle (8s)  trickle (0)  cf (0)
  sockfull    所有几类连接同时「不读、还往 Hub 灌」，两个方向的内核缓冲都堆满（配 --cgroup 量 sock）：
              hub (64)、pairs (64 对)、linger (52，流水线发 reps 个带令牌的 GET /healthz?k=… 进持令牌 linger 池)、
              plain (4，reqs 个 GET /nope)、unup (64，unreqs 个 GET /nope)
              其余参数：rcvbuf (4096)  backlog (4)  size (65535)  reps (150)  reqs (150)  unreqs (2000)
                trickle (200ms)  cycle (0 = 每类自己的：hub、linger、unup 20s，plain 10s，pairs 35s)

Relay 的连接各带一个不同的 Cf-Connecting-Ip（198.18.0.0/15）：经本机监听进来的 Hub 按它算来源。
直连入口只看 TCP 对端地址，要用 --src 给多个本机地址才凑得够来源（Linux 上 127.0.0.0/8 都能绑）。";

#[derive(Parser)]
#[command(name = "hubstress", about = "给自己的 Hub 做内存压测（客户端）。令牌：环境变量 HUBSTRESS_TOKEN / HUBSTRESS_ADMIN_TOKEN，或 --token-stdin", after_help = SCENARIOS)]
struct Args {
    /// Hub 的地址：ws:// 或 wss://，要带端口，可以带路径前缀
    #[arg(long, default_value = "ws://127.0.0.1:18700")]
    url: String,
    /// 管理口地址（给 stats 场景打 /hub/stats 用；http:// 或 https://，带端口）
    #[arg(long, default_value = "http://127.0.0.1:18792")]
    admin_url: String,
    /// wss 时不校验证书（staging 的自签证书）
    #[arg(long)]
    insecure: bool,
    /// 从 stdin 的第一行读令牌（否则读环境变量 HUBSTRESS_TOKEN）
    #[arg(long)]
    token_stdin: bool,
    /// 目标进程的 pid（采样内存；0 = 不采样）
    #[arg(long, default_value_t = 0)]
    pid: u32,
    /// Linux：目标进程的 cgroup v2 目录，如 /sys/fs/cgroup/system.slice/pa-hub@main.service
    #[arg(long, default_value = "")]
    cgroup: String,
    /// 每条连接的发送缓冲（SO_SNDBUF，字节；0 = 系统默认、自动调大）。压测机和线上同机时设上：Hub 读得慢的时候，
    /// 客户端的发送缓冲会被内核调到几 MB，几百条连接加起来能顶到系统的 tcp_mem，拖慢同机别的服务。只影响客户端这一侧
    #[arg(long, default_value_t = 0)]
    sndbuf: u32,
    /// 采样间隔
    #[arg(long, default_value = "1s", value_parser = humantime::parse_duration)]
    every: Duration,
    /// 场景都起来之后挂多久
    #[arg(long, default_value = "20s", value_parser = humantime::parse_duration)]
    hold: Duration,
    /// 拨号用的本机地址，逗号分隔，可以写成 127.0.0.2-127.0.0.9；按连接轮流用
    #[arg(long, default_value = "")]
    src: String,
    /// 同时在拨号的连接数
    #[arg(long, default_value_t = 32)]
    conc: usize,
    /// 每个采样打一行 JSON
    #[arg(long)]
    json: bool,
    /// 场景：名字,参数=值,…（可以给多个，同时跑；见下面的列表）
    #[arg(short = 's', long = "scenario", required = true)]
    scenarios: Vec<String>,
}

fn main() -> std::process::ExitCode {
    let a = Args::parse();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio");
    match rt.block_on(run(a)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hubstress: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(a: Args) -> Result<(), String> {
    let token = read_token(a.token_stdin)?;
    // Ctrl-C 和 SIGTERM（`systemctl stop`）都一样：停下来、照样打汇总和每类的计数。读完令牌就装好
    //：之后（`baseline`、起场景）来的也记着，轮到等的时候马上停。不放在读令牌之前：`--token-stdin`
    // 在终端里等输入时，Ctrl-C 被接走就退不出去了
    let mut quit = Quit::new();
    let admin_token = std::env::var("HUBSTRESS_ADMIN_TOKEN").unwrap_or_default().trim().to_string();
    let mut env_raw = Env::new(&a.url, token, a.insecure, &a.src, a.conc, a.sndbuf)?;
    if let Some(env_mut) = Arc::get_mut(&mut env_raw) {
        env_mut.set_admin(&a.admin_url, admin_token)?;
    }
    let env = env_raw;
    let mut specs = Vec::new();
    for s in &a.scenarios {
        specs.push(Spec::parse(s)?);
    }
    let mut smp = (a.pid > 0).then(|| Sampler::new(a.pid, &a.cgroup, a.json));
    if let Some(s) = smp.as_mut() {
        s.baseline().await;
    }
    let stop = CancellationToken::new();
    let t0 = Instant::now();
    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel::<String>();
    let mut tasks = Vec::new();
    for sp in specs {
        let (env, stop, tx) = (env.clone(), stop.clone(), ready_tx.clone());
        tasks.push(tokio::spawn(async move {
            let name = sp.text.clone();
            let ready = Ready::new(&name, tx);
            if let Err(e) = scenario(&env, &sp, &stop, &ready).await
                && !stop.is_cancelled()
            {
                env.log(&format!("{name}: {e}"));
            }
            ready.fire();
        }));
    }
    drop(ready_tx);
    // 都起来了（或者等了一分钟）再开始计时挂着
    let mut up = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut interrupted = false;
    while up < tasks.len() {
        tokio::select! {
            s = ready_rx.recv() => match s {
                Some(s) => { up += 1; env.log(&format!("起来了：{s}（{:.1}s）", t0.elapsed().as_secs_f64())); }
                None => break,
            },
            _ = tokio::time::sleep_until(deadline) => { env.log(&format!("一分钟内只起来 {up}/{} 个场景，照样开始挂着", tasks.len())); break; }
            _ = quit.recv() => { interrupted = true; break; }
        }
    }
    let end = tokio::time::Instant::now() + a.hold;
    let mut tick = tokio::time::interval(a.every);
    while !interrupted {
        tokio::select! {
            _ = tick.tick() => if let Some(s) = smp.as_mut() { s.sample(&env.counts()) },
            _ = tokio::time::sleep_until(end) => interrupted = true,
            _ = quit.recv() => interrupted = true,
        }
    }
    if let Some(s) = smp.as_mut() {
        s.sample(&env.counts());
    }
    stop.cancel();
    for t in tasks {
        let _ = timeout(Duration::from_secs(10), t).await;
    }
    println!("\n== hubstress：{}，挂了 {:?} ==", a.scenarios.join(" "), a.hold);
    println!("{}", env.counts());
    if let Some(s) = smp {
        s.report();
    }
    Ok(())
}

/// Ctrl-C 或 SIGTERM。原来只认 Ctrl-C：`stress/stress-run.sh` 用 `systemctl stop`（SIGTERM）停第二个客户端时，它还没到自己的
/// `--hold` 就直接被杀，结尾的汇总和每类的计数一行都不打。
///
/// 处理在 `new` 时就装上：原来是第一次 poll 时才装，之前（`Sampler::baseline`）来的 SIGTERM
/// 按默认处理直接杀掉进程。装上以后来的信号由 tokio 记着，之后 `recv` 马上返回。
struct Quit {
    term: Option<tokio::signal::unix::Signal>,
    int: Option<tokio::signal::unix::Signal>,
}

impl Quit {
    fn new() -> Quit {
        use tokio::signal::unix::{SignalKind, signal};
        Quit { term: signal(SignalKind::terminate()).ok(), int: signal(SignalKind::interrupt()).ok() }
    }

    /// 等到 Ctrl-C 或 SIGTERM。装不上的那个当作永远不来。
    async fn recv(&mut self) {
        async fn one(s: &mut Option<tokio::signal::unix::Signal>) {
            if let Some(s) = s
                && s.recv().await.is_some()
            {
                return;
            }
            std::future::pending().await
        }
        tokio::select! {
            _ = one(&mut self.term) => {}
            _ = one(&mut self.int) => {}
        }
    }
}

/// 令牌不进 argv（ps 看得见），只从环境变量或 stdin 读。
fn read_token(from_stdin: bool) -> Result<String, String> {
    let t = if from_stdin {
        let mut line = String::new();
        io::stdin().read_line(&mut line).map_err(|e| format!("从 stdin 读令牌：{e}"))?;
        line.trim().to_string()
    } else {
        std::env::var("HUBSTRESS_TOKEN").unwrap_or_default().trim().to_string()
    };
    if t.is_empty() {
        return Err("没有令牌：设环境变量 HUBSTRESS_TOKEN，或者加 --token-stdin 从 stdin 给".into());
    }
    Ok(t)
}

// —— 场景参数与并发协调 ——

pub(crate) struct Spec {
    text: String,
    name: String,
    pub(crate) p: HashMap<String, String>,
}

impl Spec {
    fn parse(s: &str) -> Result<Spec, String> {
        let mut it = s.split(',');
        let name = it.next().unwrap_or("").to_string();
        const NAMES: [&str; 14] = [
            "idle",
            "pingflood",
            "relaypair",
            "relaywait",
            "hubbacklog",
            "sigflood",
            "bighello",
            "hubworst",
            "stats",
            "linger",
            "unupgraded",
            "orphan",
            "plainflood",
            "sockfull",
        ];
        if !NAMES.contains(&name.as_str()) {
            return Err(format!("没有这个场景：{name:?}（-h 看列表）"));
        }
        let mut p = HashMap::new();
        for kv in it {
            match kv.split_once('=') {
                Some((k, v)) if !k.is_empty() => p.insert(k.to_string(), v.to_string()),
                _ => return Err(format!("场景参数要写成 k=v：{kv:?}")),
            };
        }
        Ok(Spec { text: s.to_string(), name, p })
    }

    pub(crate) fn num(&self, k: &str, def: usize) -> Result<usize, String> {
        self.p.get(k).map_or(Ok(def), |v| v.parse().map_err(|_| format!("{}：参数 {k}={v:?} 不是整数", self.name)))
    }

    pub(crate) fn dur(&self, k: &str, def: Duration) -> Result<Duration, String> {
        self.p.get(k).map_or(Ok(def), |v| humantime::parse_duration(v).map_err(|_| format!("{}：参数 {k}={v:?} 不是时长", self.name)))
    }

    pub(crate) fn str<'a>(&'a self, k: &str, def: &'a str) -> &'a str {
        self.p.get(k).map_or(def, String::as_str)
    }
}

async fn scenario(env: &Arc<Env>, sp: &Spec, stop: &CancellationToken, ready: &Ready) -> Result<(), String> {
    match sp.name.as_str() {
        "idle" => {
            ready.fire();
            stop.cancelled().await;
            Ok(())
        }
        "pingflood" => ws_scenarios::ping_flood(env, sp, stop, ready).await,
        "relaypair" => ws_scenarios::relay_pair(env, sp, stop, ready).await,
        "relaywait" => ws_scenarios::relay_wait(env, sp, stop, ready).await,
        "hubbacklog" => ws_scenarios::hub_backlog(env, sp, stop, ready).await,
        "sigflood" => ws_scenarios::sig_flood(env, sp, stop, ready).await,
        "bighello" => ws_scenarios::big_hello(env, sp, stop, ready).await,
        "hubworst" => ws_scenarios::hub_worst(env, sp, stop, ready).await,
        "stats" => stats::stats(env, sp, stop, ready).await,
        "linger" => sock_scenarios::linger(env, sp, stop, ready).await,
        "unupgraded" => sock_scenarios::unupgraded(env, sp, stop, ready).await,
        "orphan" => sock_scenarios::orphan(env, sp, stop, ready).await,
        "plainflood" => sock_scenarios::plain_flood(env, sp, stop, ready).await,
        "sockfull" => sock_scenarios::sock_full(env, sp, stop, ready).await,
        _ => unreachable!("Spec::parse 已经查过"),
    }
}

/// 一个场景「起来了」：它的 n 条连接都第一次连上（或者放弃了）。只报一次。
pub(crate) struct Ready {
    name: String,
    pub(crate) tx: Mutex<Option<mpsc::UnboundedSender<String>>>,
}

impl Ready {
    pub(crate) fn new(name: &str, tx: mpsc::UnboundedSender<String>) -> Ready {
        Ready { name: name.to_string(), tx: Mutex::new(Some(tx)) }
    }
    pub(crate) fn fire(&self) {
        if let Some(tx) = self.tx.lock().expect("ready mutex poisoned").take() {
            let _ = tx.send(self.name.clone());
        }
    }
}

/// n 条里还有几条没起来；`Up` 是其中一条的份额（第一次 `up()` 或者丢掉时算数）。
struct Countdown<'a> {
    left: AtomicUsize,
    ready: &'a Ready,
}

pub(crate) struct Up<'a> {
    c: &'a Countdown<'a>,
    done: bool,
}

impl Up<'_> {
    pub(crate) fn up(&mut self) {
        if !self.done {
            self.done = true;
            if self.c.left.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.c.ready.fire();
            }
        }
    }
}

impl Drop for Up<'_> {
    fn drop(&mut self) {
        self.up();
    }
}

/// 并发跑 n 份 `f(i, up)`，每份自己挂到 `stop`；n 份都 `up()` 过之后这个场景算起来了。
pub(crate) async fn for_n<'a, F, Fut>(n: usize, ready: &'a Ready, f: F)
where
    F: Fn(usize, Up<'a>) -> Fut,
    Fut: std::future::Future<Output = ()> + 'a,
{
    if n == 0 {
        ready.fire();
        return;
    }
    let c: &'a Countdown<'a> = Box::leak(Box::new(Countdown { left: AtomicUsize::new(n), ready }));
    let futs: Vec<_> = (0..n).map(|i| f(i, Up { c, done: false })).collect();
    futures_util::future::join_all(futs).await;
}

#[cfg(test)]
#[path = "hubstress/tests.rs"]
mod tests;
