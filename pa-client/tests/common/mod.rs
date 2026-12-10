//! 集成测试的夹具：进程内的 pa-hub（`pa_hub::embed`）、能加延迟 / 黑洞 / 拒连 / 挂起 / 掐断的 TCP 代理（当成不同的路径；
//! 也能按脚本逐条处理接下来的几条新连接）、等条件成立的小工具。
//!
//! 代理只认自己的连接：它给出的 URL 带一个随机的 `via=` 参数（Hub 不看这个参数），新连接的请求行里没有它就直接关掉、
//! 不计数、不占脚本。远端那台机器上同时有别的 worktree 在跑同一套测试，它们没关干净的客户端会按老端口重连，端口被系统
//! 回收给这里新开的代理以后，这些连接就会混进来（`heartbeat_timeout_fails_over` 实测过 10 次挂 2 次，多出来的
//! 两条就是这么来的：成对出现、相隔约 120 毫秒，正好是别的客户端的「探测一轮 + 建连」）。

#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pa_client::conn::ConnConfig;
use pa_client::{Path, Token};
use pa_hub::embed;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// 测试 Hub 的令牌（只在本进程里用）。
pub const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// 整个测试的时限：超了直接失败，不挂住。
pub async fn within<F: std::future::Future>(secs: u64, f: F) -> F::Output {
    match tokio::time::timeout(Duration::from_secs(secs), f).await {
        Ok(v) => v,
        Err(_) => panic!("测试超过 {secs} 秒还没跑完"),
    }
}

/// 每 20 毫秒看一次，`d` 之内成立就返回，否则失败。
pub async fn wait_for(what: &str, d: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + d;
    while !f() {
        if Instant::now() > end {
            panic!("等了 {d:?} 还没有：{what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pa-client-it-{tag}-{}", hex::encode(rand::random::<[u8; 6]>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 进程内的 Hub。`restart` 用同一个库、同一个地址停了再起（客户端看到 1001 `hub restart`）。
pub struct TestHub {
    pub dir: PathBuf,
    pub addr: SocketAddr,
    opts: embed::Options,
    running: Option<embed::Running>,
}

impl TestHub {
    pub async fn start() -> TestHub {
        TestHub::start_with(|_| {}).await
    }

    pub async fn start_with(f: impl FnOnce(&mut embed::Options)) -> TestHub {
        let dir = tmpdir("hub");
        let mut o = embed::Options::new(TOKEN, dir.join("hub.db"), dir.join("events.jsonl"));
        o.shutdown_close = Duration::from_millis(300);
        o.conn_exit = Duration::from_millis(300);
        o.shutdown_linger = Duration::from_millis(300);
        f(&mut o);
        let running = embed::start(o.clone()).await.unwrap();
        let addr = running.addr();
        o.listen = addr.to_string();
        TestHub { dir, addr, opts: o, running: Some(running) }
    }

    pub fn url(&self) -> String {
        format!("ws://{}/hub", self.addr)
    }

    pub fn path(&self, name: &str) -> Path {
        Path::new(name, self.url()).unwrap()
    }

    pub async fn stop(&mut self) {
        if let Some(r) = self.running.take() {
            r.stop().await.unwrap();
        }
    }

    pub async fn start_again(&mut self) {
        assert!(self.running.is_none());
        // 同一个地址：刚停的监听可能还没完全放掉，重试一会儿
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match embed::start(self.opts.clone()).await {
                Ok(r) => {
                    self.running = Some(r);
                    return;
                }
                Err(e) if Instant::now() < end => {
                    let _ = e;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("Hub 起不来：{e}"),
            }
        }
    }

    pub async fn restart(&mut self) {
        self.stop().await;
        self.start_again().await;
    }

    /// 事件日志里的所有行。
    pub fn events(&self) -> String {
        std::fs::read_to_string(self.dir.join("events.jsonl")).unwrap_or_default()
    }
}

impl Drop for TestHub {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct ProxySt {
    upstream: Mutex<SocketAddr>,
    /// 每一块数据转发前等多久（两个方向各一次，所以往返多 2 倍）
    delay_ms: AtomicU64,
    /// 黑洞：数据收下就扔
    hole: AtomicBool,
    /// 新连接一进来就关（像端口没在听）
    refuse: AtomicBool,
    /// 新连接先挂着，放开以后再连上游（像 CF 边缘在等源站）
    hold: watch::Sender<bool>,
    cut: Mutex<CancellationToken>,
    /// 接下来的新连接逐条照它办，用完了按上面的开关
    script: Mutex<VecDeque<Act>>,
    /// 按脚本挂着的连接等它（`release`）
    gate: Mutex<CancellationToken>,
    /// URL 里的 `via=`：请求行里带着它的才是这个代理自己的连接
    tag: String,
    /// 认下来的连接（被拒的、按脚本处理的也算）
    accepted: AtomicU64,
    /// 请求行里没有 `tag` 的（别的进程的客户端连错了端口）
    strays: AtomicU64,
    active: AtomicI64,
}

/// 脚本里的一步：怎么处理下一条新连接。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// 按平常的开关
    Pass,
    /// 一进来就关
    Refuse,
    /// 挂着，`release` 以后再连上游
    Hold,
}

/// 本机的 TCP 代理，当成一条路径用。
pub struct Proxy {
    pub addr: SocketAddr,
    st: Arc<ProxySt>,
    stop: CancellationToken,
}

impl Proxy {
    pub async fn start(upstream: SocketAddr) -> Proxy {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let st = Arc::new(ProxySt {
            upstream: Mutex::new(upstream),
            delay_ms: AtomicU64::new(0),
            hole: AtomicBool::new(false),
            refuse: AtomicBool::new(false),
            hold: watch::channel(false).0,
            cut: Mutex::new(CancellationToken::new()),
            script: Mutex::new(VecDeque::new()),
            gate: Mutex::new(CancellationToken::new()),
            tag: hex::encode(rand::random::<[u8; 8]>()),
            accepted: AtomicU64::new(0),
            strays: AtomicU64::new(0),
            active: AtomicI64::new(0),
        });
        let stop = CancellationToken::new();
        let (st2, stop2) = (st.clone(), stop.clone());
        tokio::spawn(async move {
            loop {
                let s = tokio::select! {
                    r = ln.accept() => match r { Ok((s, _)) => s, Err(_) => continue },
                    _ = stop2.cancelled() => return,
                };
                // 掐断（`cut`）按接进来的时刻算：先接进来、还在认的连接也掐
                let cut = st2.cut.lock().unwrap().clone();
                let (st, stop) = (st2.clone(), stop2.clone());
                tokio::spawn(async move {
                    let Some(head) = screen(&st, &s).await else {
                        st.strays.fetch_add(1, Ordering::SeqCst);
                        eprintln!("代理 {addr}：一条连接的请求行里没有本代理的 via 参数（别的进程连错了端口），关掉、不计数");
                        return;
                    };
                    st.accepted.fetch_add(1, Ordering::SeqCst);
                    let act = st.script.lock().unwrap().pop_front().unwrap_or(Act::Pass);
                    if act == Act::Refuse || (act == Act::Pass && st.refuse.load(Ordering::SeqCst)) {
                        return;
                    }
                    let gate = (act == Act::Hold).then(|| st.gate.lock().unwrap().clone());
                    st.active.fetch_add(1, Ordering::SeqCst);
                    tokio::select! {
                        _ = handle(st.clone(), s, head, gate) => {}
                        _ = cut.cancelled() => {}
                        _ = stop.cancelled() => {}
                    }
                    st.active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Proxy { addr, st, stop }
    }

    pub fn url(&self) -> String {
        format!("ws://{}/hub?via={}", self.addr, self.st.tag)
    }

    pub fn path(&self, name: &str) -> Path {
        Path::new(name, self.url()).unwrap()
    }

    pub fn delay(&self, ms: u64) -> &Self {
        self.st.delay_ms.store(ms, Ordering::SeqCst);
        self
    }

    pub fn hole(&self, on: bool) -> &Self {
        self.st.hole.store(on, Ordering::SeqCst);
        self
    }

    pub fn refuse(&self, on: bool) -> &Self {
        self.st.refuse.store(on, Ordering::SeqCst);
        self
    }

    pub fn hold(&self, on: bool) -> &Self {
        self.st.hold.send_replace(on);
        self
    }

    pub fn set_upstream(&self, a: SocketAddr) {
        *self.st.upstream.lock().unwrap() = a;
    }

    /// 接下来的几条新连接逐条照 `acts` 办（用完了按平常的开关）。
    pub fn script(&self, acts: &[Act]) {
        self.st.script.lock().unwrap().extend(acts.iter().copied());
    }

    /// 放开按脚本挂着的连接。
    pub fn release(&self) {
        let old = std::mem::take(&mut *self.st.gate.lock().unwrap());
        old.cancel();
    }

    /// 掐断现有的所有连接（直接关 TCP，没有关闭帧）。
    pub fn cut(&self) {
        let old = std::mem::take(&mut *self.st.cut.lock().unwrap());
        old.cancel();
    }

    pub fn active(&self) -> i64 {
        self.st.active.load(Ordering::SeqCst)
    }

    pub fn accepted(&self) -> u64 {
        self.st.accepted.load(Ordering::SeqCst)
    }

    /// 被关掉的别人的连接。
    pub fn strays(&self) -> u64 {
        self.st.strays.load(Ordering::SeqCst)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// 读请求行（WebSocket 握手的第一行），看是不是这个代理自己的连接；是的话返回已经读到的字节（转发时先发它们）。
/// 2 秒内没读到一整行、或者行里没有 `via=<tag>` 的都不认。
async fn screen(st: &ProxySt, s: &TcpStream) -> Option<Vec<u8>> {
    let want = format!("via={}", st.tag);
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    let end = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(i) = head.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&head[..i]);
            let ours = line.split([' ', '?', '&']).any(|kv| kv == want);
            return ours.then_some(head);
        }
        if head.len() > 16 << 10 {
            return None;
        }
        tokio::time::timeout_at(end, s.readable()).await.ok()?.ok()?;
        match s.try_read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
    }
}

async fn handle(st: Arc<ProxySt>, inbound: TcpStream, head: Vec<u8>, gate: Option<CancellationToken>) {
    if let Some(g) = gate {
        g.cancelled().await;
    }
    let mut held = st.hold.subscribe();
    let _ = held.wait_for(|h| !*h).await;
    let up = *st.upstream.lock().unwrap();
    let Ok(upstream) = TcpStream::connect(up).await else { return };
    let _ = inbound.set_nodelay(true);
    let _ = upstream.set_nodelay(true);
    let (ri, wi) = inbound.into_split();
    let (ru, wu) = upstream.into_split();
    tokio::select! {
        _ = pipe(ri, wu, st.clone(), head) => {}
        _ = pipe(ru, wi, st.clone(), Vec::new()) => {}
    }
}

/// `first`：认连接时已经读出来的字节，当第一块转发（延迟、黑洞照样算）。
async fn pipe(mut r: impl AsyncRead + Unpin, mut w: impl AsyncWrite + Unpin, st: Arc<ProxySt>, first: Vec<u8>) {
    let mut buf = vec![0u8; 64 << 10];
    let mut first = (!first.is_empty()).then_some(first);
    loop {
        let n = if let Some(f) = first.take() {
            buf[..f.len()].copy_from_slice(&f);
            f.len()
        } else {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            }
        };
        let d = st.delay_ms.load(Ordering::SeqCst);
        if d > 0 {
            tokio::time::sleep(Duration::from_millis(d)).await;
        }
        if st.hole.load(Ordering::SeqCst) {
            continue;
        }
        if w.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// 测试用的连接层参数：心跳 300 毫秒、探测 3 个心跳，定期探测 60 秒（基本不会发生），Hub 重启后 300、600 毫秒补探。
pub fn fast_conn(paths: Vec<Path>) -> ConnConfig {
    ConnConfig {
        paths,
        token: Token::new(TOKEN),
        hb: Duration::from_millis(300),
        pong_timeout: Duration::from_millis(1000),
        dial_timeout: Duration::from_secs(3),
        probe_timeout: Duration::from_secs(3),
        probe_pings: 3,
        ping_timeout: Duration::from_millis(1000),
        probe_gap: Duration::from_millis(20),
        reprobe: Duration::from_secs(60),
        switch_ratio: 0.7,
        switch_min_gain_ms: 150.0,
        switch_confirm: 2,
        degraded_cooldown: Duration::from_secs(1),
        restart_followups: vec![Duration::from_millis(300), Duration::from_millis(600)],
        max_message: 1 << 20,
        tls: None,
        auth: None,
    }
}

/// 一个会一直收、存下来的接收端。
pub struct Collector<T> {
    pub items: Arc<Mutex<Vec<T>>>,
}

impl<T: Clone + Send + 'static> Collector<T> {
    pub fn spawn(mut rx: tokio::sync::mpsc::Receiver<T>) -> Collector<T> {
        let items = Arc::new(Mutex::new(Vec::new()));
        let it = items.clone();
        tokio::spawn(async move {
            while let Some(x) = rx.recv().await {
                it.lock().unwrap().push(x);
            }
        });
        Collector { items }
    }

    pub fn snapshot(&self) -> Vec<T> {
        self.items.lock().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.items.lock().unwrap().len()
    }

    pub fn any(&self, f: impl Fn(&T) -> bool) -> bool {
        self.items.lock().unwrap().iter().any(f)
    }
}
