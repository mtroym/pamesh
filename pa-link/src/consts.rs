//! 协议常量和可调参数的默认值。
//!
//! 分三类，方便规范改动时对照：
//! - **协议常量**（`pub const`）：两端必须一样，超了判违规。改它们就是改协议。
//! - **计时**（[`Timing`]）：也是协议规定的值，`Default` 就是规范的值。做成结构体只是为了测试能缩短时间
//!   （QUIC 测试不能用 tokio 的暂停时钟，见 `tests/`）；生产必须用默认值。
//! - **本地上限**（[`Limits`]）：「实现自定」的那些，`Default` 是规范给的默认值。

use std::time::Duration;

// ───────────── 协议版本与升级排空 ─────────────

/// Link 线上协议版本号（握手 `v` 字段与 `pa-link/1` ALPN 对应）。
pub const LINK_PROTOCOL_VERSION: u32 = 1;
/// `pa-link` crate 编译期版本号。
pub const LINK_CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 平滑升级排空时向对端宣告的会话关闭原因（长度严格小于 [`MAX_BYE_REASON`]）。
pub const BYE_REASON_UPGRADE: &str = "upgrade";

// ───────────── 消息、帧─────────────

/// 一条承载消息（= 一条 Noise 消息）的上限。
pub const MAX_MSG: usize = 65535;
/// Noise 认证标签。
pub const NOISE_TAG: usize = 16;
/// Noise 传输消息解密后的明文上限：65535 − 16。
pub const MAX_PLAINTEXT: usize = MAX_MSG - NOISE_TAG;
/// SESS 头：类型 u8 + seq u64 + ack u64。
pub const SESS_HDR: usize = 1 + 8 + 8;
/// 会话帧头：种类 u8 + 通道 u32。
pub const SFRAME_HDR: usize = 1 + 4;
/// 会话帧（种类 + 通道 + 内容）的上限：必须装进一条传输消息。
pub const MAX_SFRAME: usize = MAX_PLAINTEXT - SESS_HDR;

/// 握手载荷（第 1、2 条的 JSON）上限。
pub const MAX_HS_PAYLOAD: usize = 1024;
/// BYE 原因上限。
pub const MAX_BYE_REASON: usize = 64;
const _: () = assert!(BYE_REASON_UPGRADE.len() < MAX_BYE_REASON);
/// REJECT / CLOSE / RESET / END 的原因上限。
pub const MAX_REASON: usize = 256;
/// OPEN 参数、ACCEPT 结果、CTRL 的上限。
pub const MAX_JSON_BLOB: usize = 8192;
/// DATA 的内容长度上限；下限是 1。
pub const MAX_DATA: usize = 32 * 1024;
/// 服务名长度。
pub const MAX_SERVICE_NAME: usize = 64;
/// cid 长度（同 Hub 的规则）。
pub const MAX_CID: usize = 64;

// ───────────── 会话的计量─────────────

/// 计量下限：每个会话帧至少按 64 字节算（协议常量）。
pub const METER_MIN: usize = 64;
/// 重传缓冲的普通额度（DATA、OPEN、ACCEPT、REJECT）。
///
/// 按理它属于「本地上限、可以配置」那一类；可对方的重排上限（`REORDER_MAX`）正是靠
/// 「本端的重传缓冲不超过它」成立的，配大了会被对方判违规。所以这里当协议上限，
/// 写死成常量，不放进 [`Limits`]。
pub const RETX_NORMAL: usize = 4 * 1024 * 1024;
/// 重传缓冲的控制额度（CREDIT、CLOSE、RESET、END、CTRL）。协议上限，同上。
pub const RETX_CTRL: usize = 64 * 1024;
/// 重排缓冲上限（协议常量，超了是对方违规）。
pub const REORDER_MAX: usize = RETX_NORMAL + RETX_CTRL;
/// 待发区里 CTRL 最多几条。
pub const PENDING_CTRL_MAX: usize = 16;
/// 每一端让对方「等回应」的 OPEN 最多几个（开通道一方的义务，协议常量）。
///
/// 开的一方到了就让新的 Dial 等名额、不发 OPEN；接的一方交付 OPEN 时数「交付过、本端还没回 ACCEPT / REJECT、
/// 也没被对方 RESET 的 OPEN」（算上这一个），超过就是会话级违规。所以会话层要回的 REJECT 最多 16 个，
/// 走待发区和控制额度，不丢、不合并、不阻塞交付。
///
/// 接的一方的 REJECT 分到 `seq` 才算回了；开的一方的 Dial 一过名额检查就占名额。
pub const OPENS_WAITING_MAX: usize = 16;

/// 接的一方的处理函数没做决定就结束了（panic、提前返回、drop 了请求）时，会话层替它回的 REJECT 原因（
/// 接的一方在它的 ACCEPT 分到 `seq` 之前只能回 REJECT）。`denied` 留给权限拒绝。
/// 决定了 ACCEPT、ACCEPT 还在等普通额度时句柄没了：ACCEPT 照发，分到 `seq` 以后 RESET，原因也用这个。
pub const REJECT_UNDECIDED: &str = "abort";

/// Link 保留的 REJECT 原因：只由会话层发，处理函数不能用（用了 `reject` 返回错误、什么都不发）。
pub const RESERVED_REJECT: [&str; 5] = ["limit", "nosvc", "bad", "abort", "closing"];

/// 进程正常退出（或关掉 `LinkNode`）时最多等多久（「立即关」的 1 秒 + 1 秒）。
pub const EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

// ───────────── 确认─────────────

/// 一条路由累计这么多帧没确认就立即发 ACK。
pub const ACK_IMMEDIATE_FRAMES: u32 = 32;
/// 一条路由累计这么多（计量）字节没确认就立即发 ACK（按计量算）。
pub const ACK_IMMEDIATE_BYTES: usize = 64 * 1024;
/// 每条路由的在途上限 W（协议上限）。
///
/// 在途量 = 重传缓冲里 `seq` 小于这条路由发送游标的帧的计量之和；`在途量 < W` 才取下一帧，所以最多超出一帧。
/// 协议上限是 `min(512 KiB, max(64 KiB, 最近 1 秒送达量 ÷ 2))`。这个常量是默认取值的上限：实际用的
/// W = `clamp(会话最近 4 秒的送达量, 16 KiB, 64 KiB)`（`session::inflight`），慢链路上积压跟着变小。**不做成可配置的**：
/// 不许把它配成一个固定的更大值。在上限之内按送达量放大的算法（实现自定）留给以后。
/// 这是在途量的上限，不是「切到发送路由后、有进展之前最多写 64 KiB」那种按切换计的额度。
pub const INFLIGHT_W: usize = 64 * 1024;

// ───────────── 通道─────────────

/// 每个通道每个方向的初始窗口，也是窗口上限。
pub const CHAN_WINDOW: u64 = 256 * 1024;
/// 接收方累计读走这么多字节就发 CREDIT。
pub const CREDIT_BATCH: u64 = 64 * 1024;

// ───────────── 路由─────────────

/// 小帧队列（ACK、PING、PONG、BYE）最多几条。
pub const SMALLQ_MAX: usize = 64;
/// 小帧队列里 PONG 最多几个。
pub const SMALLQ_PONG_MAX: usize = 60;
/// 每条路由最多记几个在途 PING。
pub const PING_INFLIGHT_MAX: usize = 8;
/// 新路由连发几个 PING 定 `srtt` 初值。
pub const INITIAL_PINGS: u32 = 3;

// ───────────── 握手─────────────

/// 第 1 条消息的 `ts` 窗口（毫秒）。
pub const TS_WINDOW_MS: u64 = 120_000;
/// 整数字段的上限：2^53 − 1。
pub const JSON_INT_MAX: u64 = (1 << 53) - 1;
/// ALPN。
pub const ALPN: &[u8] = b"pa-link/1";
/// QUIC 的 SNI。
pub const QUIC_SNI: &str = "pa-link";

/// 路由开头的魔数。
pub const ROUTE_MAGIC: &[u8; 4] = b"LNK1";
/// prologue 的标签。
pub const PROLOGUE_TAG: &[u8] = b"pa/link/v1";

/// 计时。`Default` 就是规范的值；生产必须用默认值。
#[derive(Clone, Debug)]
pub struct Timing {
    /// 发起方等第 2 条。
    pub msg2_wait: Duration,
    /// 响应方等密钥确认。
    pub confirm_wait: Duration,
    /// 每条路由的周期 PING。
    pub ping_interval: Duration,
    /// 新路由连发 PING 的间隔。
    pub initial_ping_gap: Duration,
    /// 判死：这么久没有进展。
    pub dead_after: Duration,
    /// 写超时：路由上连续这么久没写完、也没有进展（按进度，`Core::poll_timers` 判）；握手的消息按总时长。
    pub write_timeout: Duration,
    /// 发 BYE 后等对方关。
    pub bye_wait_peer: Duration,
    /// 立即关时等 BYE 写出。
    pub bye_flush: Duration,
    /// 欠确认最多拖多久。
    pub ack_delay: Duration,
    /// 确认停滞判违规。
    pub ack_stall: Duration,
    /// CREDIT 的时间门限。
    pub credit_delay: Duration,
    /// 恢复窗口：主控方。
    pub recover_initiator: Duration,
    /// 恢复窗口：响应方。
    pub recover_responder: Duration,
    /// 自己的 END 被确认后等对方 END。
    pub end_wait_peer: Duration,
    /// 结束中最长多久。
    pub end_max: Duration,
    /// 空闲 END。
    pub idle_end: Duration,
    /// 发送路由切换的最短间隔。
    pub switch_gap: Duration,
    /// 集合外的路由挂上（或换下来）多久之后关。
    pub extra_route_grace: Duration,
    /// 恢复窗口里的重试间隔；用完之后一直用最后一个。
    pub resume_backoff: Vec<Duration>,
    /// 新建会话失败的退避；用完之后一直用最后一个。
    pub new_backoff: Vec<Duration>,
    /// Dial 超时（实现自定，默认 30 秒）。
    pub dial_timeout: Duration,
    /// 握手额度、信令额度的窗口（每分钟）。
    pub rate_window: Duration,
    /// 临时公钥缓存的过期。
    pub eph_ttl: Duration,
    /// 信令 `(from, rid)` 去重的保留期。
    pub sig_dedup_ttl: Duration,
    /// 名册没追平时排队信令的保留期：从收到时起 20 秒。
    pub sig_queue_ttl: Duration,
    /// 实例号抖动检测的窗口（握手确认之后第 4 条）。
    pub inc_flap_window: Duration,
    /// Relay：发起方等 `paired` 的本地兜底。
    pub relay_paired_wait: Duration,
    /// Relay：响应方配对后等路由开头。
    pub relay_header_wait: Duration,
    /// QUIC：握手。
    pub quic_handshake: Duration,
    /// QUIC：握手完成后等路由开头。
    pub quic_header_wait: Duration,
    /// 睡眠检测：墙钟比单调钟多走这么多就当作刚醒。
    pub sleep_jump: Duration,
    /// 驱动会话计时的最长睡眠（实现自定，兜底用）。
    pub max_tick: Duration,
    /// 对方先发的 END、本端是回 END 的一方：进入结束中这么久以后本端的 END 还没被确认，直接结束（结束流程第 4 步）。
    pub end_reply_max: Duration,
    /// 可疑触发的 Relay 建失败以后的退避（2 秒、10 秒、30 秒，之后每 30 秒），从失败的时刻算起。
    pub relay_backoff: Vec<Duration>,
    /// 建成的 Relay 活过这么久，可疑触发的退避才回到第一级。从挂上的时刻算。
    pub relay_lived: Duration,
    /// 会话响应方两次可疑触发的 Relay 之间至少隔多久（从上一次开始建算，成败都算）。
    pub relay_responder_gap: Duration,
    /// 会话响应方的发送路由连续可疑这么久以上，不受上面的间隔管（例外）。
    pub relay_responder_exempt: Duration,
    /// 可疑触发、建成了的 Relay 的频率上限的窗口（最近 60 秒，滑动）；个数在 [`Limits::relay_built_max`]。
    pub relay_rate_window: Duration,
    /// `who` 最多多久问一次（每个本地身份最多每 10 秒一次）。
    pub who_interval: Duration,
    /// `who` / `since` 的变化把一个对端的下一次重试提前，每个对端多久最多一次。
    pub who_advance_gap: Duration,
    /// 「Hub 回来」重置退避，每个本地身份多久最多一次。
    pub hub_back_gap: Duration,
    /// 信箱自己重连引起的重置，第一次重试在 0 到这么久里随机挑一个时刻。
    pub hub_back_jitter: Duration,
    /// 调了 `Signaling::refresh()` 以后最多等多久结论。
    pub refresh_wait: Duration,
    /// 看信箱连接的 `caps` / `epoch()` 的间隔（实现自定：trait 没有变化通知，按这个间隔轮询）。
    pub hub_poll: Duration,
    /// `off` 取最近这么久（单调钟）里样本的最小值。
    pub off_window: Duration,
    /// 名册不在 `CaughtUp`（`Behind` / `HomeUnreachable`）、而且超过这么久没确认过追平，`mode:"resume"` 也拒
    /// （`docs/specs/link-protocol.md` §3.2；10 分钟）。单调钟，从最近一次确认追平以后第一次确认不了算起（[`crate::Roster::confirmed`]），
    /// 只有确认才清零。
    pub roster_resume_limit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        Timing {
            msg2_wait: s(10),
            confirm_wait: s(10),
            ping_interval: s(15),
            initial_ping_gap: ms(200),
            dead_after: s(45),
            write_timeout: s(10),
            bye_wait_peer: s(2),
            bye_flush: s(1),
            ack_delay: ms(100),
            ack_stall: s(60),
            credit_delay: ms(250),
            recover_initiator: s(60),
            recover_responder: s(90),
            end_wait_peer: s(5),
            end_max: s(30),
            idle_end: s(600),
            switch_gap: s(5),
            extra_route_grace: s(10),
            resume_backoff: vec![s(1), s(3), s(10), s(30)],
            new_backoff: vec![s(2), s(10), s(60), s(300)],
            dial_timeout: s(30),
            rate_window: s(60),
            eph_ttl: s(300),
            sig_dedup_ttl: s(300),
            sig_queue_ttl: s(20),
            inc_flap_window: s(600),
            relay_paired_wait: s(35),
            relay_header_wait: s(10),
            quic_handshake: s(3),
            quic_header_wait: s(3),
            sleep_jump: s(5),
            max_tick: s(1),
            end_reply_max: s(10),
            relay_backoff: vec![s(2), s(10), s(30)],
            relay_lived: s(30),
            relay_responder_gap: s(30),
            relay_responder_exempt: s(15),
            relay_rate_window: s(60),
            who_interval: s(10),
            who_advance_gap: s(30),
            hub_back_gap: s(30),
            hub_back_jitter: s(5),
            refresh_wait: s(10),
            hub_poll: ms(500),
            off_window: s(30),
            roster_resume_limit: s(600),
        }
    }
}

/// 本地上限（实现自定，`Default` 是规范的默认值）。
#[derive(Clone, Debug)]
pub struct Limits {
    /// 每对（本地身份，对端 FPR）最多几个会话。
    pub sessions_per_pair: usize,
    /// 每个 `LinkHost` 最多几个会话。
    pub sessions_total: usize,
    /// 每个 `LinkHost` 的 Link 内存预算（按计量算）。
    pub budget: u64,
    /// 每个会话预留多少（重传 + 重排的上限）。
    pub session_reserve: u64,
    /// 每个打开的通道预留多少（接收缓冲）。
    pub channel_reserve: u64,
    /// 每个会话最多几条路由（含等对方关的）。
    pub routes_per_session: usize,
    /// 每一端没结束的通道。
    pub channels_open: usize,
    /// 每个会话没做决定的处理函数（对方 RESET 了、取消还没落地的也算）。到了上限新来的 OPEN 回 REJECT `limit`。
    pub handlers_undecided: usize,
    /// 每个（本地身份，对端 FPR）没做决定的处理函数：跟着来件句柄走，会话结束了、句柄还在的照样算，
    /// 句柄做了决定或者 drop 了才放。到了上限新来的 OPEN 回 REJECT `limit`。默认 4 × 32（每对最多 4 个会话）。
    pub handlers_undecided_per_peer: usize,
    /// 握手额度：每（本地身份，对端）每个窗口几次。
    pub handshakes_per_peer: usize,
    /// QUIC 认证前限流：每个来源地址每个窗口几次（`docs/specs/link-protocol.md` §8）。
    pub quic_preauth_per_addr: usize,
    /// QUIC 认证前限流表最多几个地址。
    pub quic_preauth_table: usize,
    /// 临时公钥缓存条数。
    pub eph_cache: usize,
    /// 每个 `from` 每个窗口几条信令。
    pub sig_per_from: usize,
    /// 名册没追平时排队的信令（每个 `from` 只留最新一条）。
    pub sig_queue: usize,
    /// 信令去重表最多几条（每个本地身份 4096 条，满了淘汰最老的）。
    pub sig_dedup_table: usize,
    /// 分给 STUN / 打洞的 UDP 包队列。
    pub side_queue: usize,
    /// quinn 还没处理的连接请求。超了 quinn 静默丢、不回包（quinn-proto 0.11 `handle_first_packet`；
    /// `ServerConfig::max_incoming` 的文档说 refused，和代码不一致）。
    pub quic_max_incoming: usize,
    /// quinn：每个连接请求的缓冲。
    pub quic_incoming_buffer: u64,
    /// quinn：所有连接请求的缓冲合计。
    pub quic_incoming_buffer_total: u64,
    /// 实例号抖动告警的门限：窗口里换了这么多次以上。
    pub inc_flap_changes: usize,
    /// 等确认的握手：每个（本地身份，对端 FPR）同时最多几个。
    pub hs_pending_per_peer: usize,
    /// 等确认的握手：每个 `LinkHost` 同时最多几个（同上）。
    pub hs_pending_total: usize,
    /// QUIC accept 第 3 步：每个来源 IP（IPv4 /32、IPv6 /64）同时最多几条「accept 了、还没
    /// 读完第 1 条」的连接。读完第 1 条以后按尝试算的那 2 条在尝试表里（`direct::attempt::AttemptCfg::unattached`）。
    pub quic_prefirst_per_ip: usize,
    /// 每个对端成员（按 FPR，所有本地身份合起来）最多占内存预算的几分之一：份额 = `budget / 它`。
    pub peer_budget_div: u64,
    /// 每个（本地身份，`from` 的 FPR）同时在等配对的 `role=r` 最多几条。
    pub sig_waiting_per_from: usize,
    /// 可疑触发、建成了的 Relay，每个会话每一端最近 [`Timing::relay_rate_window`] 里最多几条。
    pub relay_built_max: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            sessions_per_pair: 4,
            sessions_total: 64,
            budget: 256 * 1024 * 1024,
            session_reserve: (REORDER_MAX + RETX_NORMAL + RETX_CTRL) as u64,
            channel_reserve: CHAN_WINDOW,
            routes_per_session: 8,
            channels_open: 64,
            handlers_undecided: 32,
            handlers_undecided_per_peer: 128,
            handshakes_per_peer: 20,
            quic_preauth_per_addr: 60,
            quic_preauth_table: 1024,
            eph_cache: 4096,
            sig_per_from: 20,
            sig_queue: 16,
            sig_dedup_table: 4096,
            side_queue: 256,
            quic_max_incoming: 64,
            quic_incoming_buffer: 64 * 1024,
            quic_incoming_buffer_total: 1024 * 1024,
            inc_flap_changes: 3,
            hs_pending_per_peer: 8,
            hs_pending_total: 64,
            quic_prefirst_per_ip: 2,
            peer_budget_div: 4,
            sig_waiting_per_from: 2,
            relay_built_max: 2,
        }
    }
}
