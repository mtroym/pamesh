//! 128M 内存预算、入口配置常数与集中编译期 `const _` 断言。
//!
//! 调大任意核心容量、缓冲或时限若触及 128 MiB cgroup 预算或 `TimeoutStopSec=15`，直接编译失败。

use std::time::Duration;

use crate::{linger, link, mailbox, member, relay, sock, store, ws};

/// `--max-conns` 默认值（普通 `/hub` 并发连接上限）。
pub(crate) const MAX_CONNS: i64 = 64;

/// 报表接口（`/hub/stats`）同时只允许 1 个在途请求。
pub(crate) const REPORTS_AT_ONCE: usize = 1;

/// `/hub?mode=roster` 独立只读名册连接池上限（仅向成员认证连接开放）。
pub(crate) const ROSTER_SLOTS: usize = 32;

/// `/hub?mode=roster` 每 `(Space, FPR)` 最多 1 条连接。
pub(crate) const ROSTER_PER_FPR: usize = 1;

/// `POST /hub/roster` 全局并发处理上限（`docs/specs/hub-protocol.md` §6）。
pub(crate) const ROSTER_POST_CONCURRENCY: usize = 4;

/// `POST /hub/roster` 单条条目上限（16 KiB，与 `pa_proto::auth::MAX_ROSTER_ENTRY` 对齐）。
pub(crate) const ROSTER_ENTRY_MAX: usize = pa_proto::auth::MAX_ROSTER_ENTRY;

/// `POST /hub/roster` 批量请求体上限（64 KiB）与单批最多条目数（64 条）。
pub(crate) const ROSTER_BATCH_BYTES: usize = 64 << 10;
pub(crate) const ROSTER_BATCH_ENTRIES: usize = 64;

/// `POST /hub/roster` 读取请求体按进度的停滞超时（10 秒）。
pub(crate) const ROSTER_BODY_STALL: Duration = Duration::from_secs(10);

/// PAR2 两级来源限流表容量（定容预分配 + 抽样淘汰）。
pub(crate) const PAR2_T1_SOURCES: usize = 1024;
pub(crate) const PAR2_T2_SOURCES: usize = 2048;

/// `/hub/roster` 来源桶表容量（POST 与 GET 独立定容预分配）。
pub(crate) const ROSTER_HTTP_SOURCES: usize = 1024;

/// 停机时限常数（总耗时离 `TimeoutStopSec=15` 留 ≥ 5 秒余量）。
pub(crate) const SHUTDOWN_CLOSE: Duration = Duration::from_secs(3);
pub(crate) const CONN_EXIT: Duration = Duration::from_secs(3);
pub(crate) const SHUTDOWN_LINGER: Duration = Duration::from_secs(3);
pub(crate) const RT_DROP: Duration = Duration::from_millis(200);
pub(crate) const TIMEOUT_STOP: Duration = Duration::from_secs(15);

/// 请求头与直连 TLS 握手超时（10 秒）。
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// 每条未升级 HTTP 连接的读缓冲上限（16 KiB）。
pub(crate) const MAX_HTTP_BUF: usize = 16 * 1024;
/// 每条未升级 HTTP 连接的最长寿命（60 秒，到点优雅关）。
pub(crate) const MAX_UNUPGRADED_LIFE: Duration = Duration::from_secs(60);
/// 直连口每条 TLS 连接攒着没发出去的密文上限（16 KiB）。
pub(crate) const TLS_SEND_BUF: usize = 16 << 10;

/// 单个监听上未升级 HTTP 连接的限额。
#[derive(Clone, Copy)]
pub(crate) struct ListenCfg {
    pub(crate) pending: usize,
    pub(crate) per_source: Option<usize>,
    pub(crate) keep_alive: bool,
    pub(crate) linger: usize,
    pub(crate) write_timeout: Duration,
}

/// 本机反代口（`--listen`，强制回环，供 cloudflared 回源）。
pub(crate) const LOCAL: ListenCfg =
    ListenCfg { pending: 1024, per_source: None, keep_alive: true, linger: 4, write_timeout: ws::WRITE_TIMEOUT };

/// 公网直连 TLS 口（`--direct-listen`）。
pub(crate) const PUBLIC: ListenCfg =
    ListenCfg { pending: 64, per_source: Some(16), keep_alive: true, linger: 4, write_timeout: ws::WRITE_TIMEOUT };

/// ACME HTTP-01 验证口（`--acme-http`）。
pub(crate) const ACME: ListenCfg =
    ListenCfg { pending: 32, per_source: Some(8), keep_alive: false, linger: 4, write_timeout: ws::WRITE_TIMEOUT };

/// 独立管理口（`--admin-listen`，强制回环，仅挂 `/hub/stats`）。
pub(crate) const ADMIN: ListenCfg =
    ListenCfg { pending: 8, per_source: None, keep_alive: true, linger: 2, write_timeout: ws::WRITE_TIMEOUT };

/// 估算定容预分配 + 抽样淘汰表（`Vec<(K, V)>` + 两倍桶 `HashMap<K, usize>`）的内存字节数。
pub(crate) const fn sampled_table_bytes(cap: usize, slot_bytes: usize, key_bytes: usize) -> usize {
    let idx_cap = 2 * cap;
    let buckets = if idx_cap < 4 {
        4
    } else if idx_cap < 8 {
        8
    } else {
        (idx_cap * 8 / 7).next_power_of_two()
    };
    cap * slot_bytes + buckets * (key_bytes + 8 + 1) + 16
}

// —— 集中 128M 编译期预算断言 ——
const _: () = {
    // 1. 监听口与 linger 池
    assert!(linger::AUTHED_SLOTS + LOCAL.linger + PUBLIC.linger + ACME.linger <= 64, "主入口 linger 总数超过 64");
    assert!(ADMIN.pending <= 16 && ADMIN.linger <= 4, "管理口限额变大");
    assert!(LOCAL.pending == 1024 && LOCAL.per_source.is_none() && LOCAL.linger == 4, "本机口限额变更");
    assert!(PUBLIC.pending == 64 && matches!(PUBLIC.per_source, Some(16)) && PUBLIC.linger == 4, "直连口限额变更");
    assert!(ACME.pending == 32 && matches!(ACME.per_source, Some(8)) && ACME.linger == 4, "ACME 口限额变更");
    assert!(MAX_HTTP_BUF == 16 << 10 && TLS_SEND_BUF == 16 << 10 && ws::READ_BUF == 4 << 10, "每条连接缓冲上限变更");
    assert!(linger::AUTHED_SLOTS == 52 && linger::AUTHED_PER_SOURCE == 16 && linger::PLAIN_PER_SOURCE == 2, "linger 池名额变更");
    assert!(
        linger::AUTHED_LIM.stall.as_millis() == 10_000
            && linger::AUTHED_LIM.max.as_millis() == 60_000
            && linger::PLAIN_LIM.max.as_millis() == 5_000,
        "linger 时限变更"
    );

    // 2. 信箱、只读名册池、Relay、成员认证
    assert!(MAX_CONNS == 64, "--max-conns 默认值变更");
    assert!(ROSTER_SLOTS == 32 && ROSTER_PER_FPR == 1, "只读名册池必须为全局 32 槽、每 (Space, FPR) 限 1");
    assert!(pa_proto::auth::READ_LIMIT == 4096, "mode=roster 读上限必须为 4 KiB");
    assert!(ROSTER_ENTRY_MAX == 16 << 10, "单条名册条目上限必须为 16 KiB");
    assert!(pa_proto::auth::ROSTER_WRITE_LIMIT == 32 << 10, "mode=roster 写上限必须为 32 KiB");
    assert!(ROSTER_ENTRY_MAX * 4 / 3 + 2048 <= pa_proto::auth::ROSTER_WRITE_LIMIT, "mode=roster 写缓冲必须装得下最大合法名册条目");
    assert!(ROSTER_SLOTS * pa_proto::auth::ROSTER_WRITE_LIMIT <= 1 << 20, "只读名册池写缓冲总上界超过 1 MiB");
    assert!(ROSTER_POST_CONCURRENCY == 4 && ROSTER_BATCH_BYTES == 64 << 10 && ROSTER_BATCH_ENTRIES == 64, "名册写入口限额变更");

    assert!(mailbox::READ_LIMIT <= 90 << 10 && mailbox::MAX_SUBS <= 64 && mailbox::WRITE_LIMIT == 96 << 10, "信箱读写上限变更");
    assert!(mailbox::SIG_BYTES == 4 << 20 && link::SIG_QUEUE == 64 && link::SIG_BODY <= 4096 && link::RQ_MAX <= 64, "信令预算变更");

    assert!(relay::Cfg::DEFAULT.max_conns == 160 && relay::Cfg::DEFAULT.max_pairs == 64, "Relay 名额变更");
    assert!(relay::WRITE_LIMIT == 68 << 10 && relay::MAX_MSG <= 65535, "Relay 读写上限变更");
    assert!(relay::Cfg::DEFAULT.max_per_src <= 32 && relay::Cfg::DEFAULT.max_wait_r <= 4, "Relay 来源名额变更");
    assert!(relay::Cfg::DEFAULT.max_tombs == relay::MAX_TOMBS, "Relay 墓碑上限未接到 MAX_TOMBS");
    assert!(
        relay::Cfg::DEFAULT.init_wait.as_secs() <= 30
            && relay::Cfg::DEFAULT.resp_wait.as_secs() <= 10
            && relay::Cfg::DEFAULT.idle.as_secs() <= 120
            && relay::Cfg::DEFAULT.write.as_millis() <= 10_000
            && relay::Cfg::DEFAULT.tomb.as_secs() <= 600
            && relay::Cfg::DEFAULT.ping.as_millis() <= 5_000
            && relay::Cfg::DEFAULT.ping.as_millis() < relay::Cfg::DEFAULT.resp_wait.as_millis()
            && relay::Cfg::DEFAULT.ping_write.as_millis() == relay::Cfg::DEFAULT.ping.as_millis(),
        "Relay 时限变更"
    );
    assert!(
        relay::Cfg::DEFAULT.token_conns <= relay::Cfg::DEFAULT.max_conns / 4
            && relay::Cfg::DEFAULT.token_pairs <= relay::Cfg::DEFAULT.max_pairs / 4
            && relay::Cfg::DEFAULT.fpr_wait <= relay::Cfg::DEFAULT.max_per_src
            && relay::Cfg::DEFAULT.fpr_pairs <= relay::Cfg::DEFAULT.fpr_conns
            && relay::Cfg::DEFAULT.fpr_conns <= 16,
        "Relay 成员认证份额变更"
    );

    assert!(member::MAX_ENTRIES <= 1024 && member::MAX_USED <= 4096, "PAR1 成员认证名册或重放记录上限变更");
    assert!(
        member::TOKEN_SIG_BYTES + member::FPR_SIG_BYTES <= mailbox::SIG_BYTES
            && member::FPR_MB <= 8
            && member::WEB_FPR_MB == member::FPR_MB / 2
            && member::WEB_FPR_SIG_BYTES == member::FPR_SIG_BYTES / 2
            && member::WEB_SIG_RATE == link::RATE / 2.0
            && member::WEB_SIG_BURST == link::BURST / 2.0
            && member::KICK_GRACE.as_millis() <= 500,
        "成员认证信令额度、连接数或踢人时限变更"
    );

    // 3. PAR2 两级来源桶 + 名册 HTTP 来源桶内存上界（合计 < 1 MiB）
    let t1 = sampled_table_bytes(PAR2_T1_SOURCES, 32, 16);
    let t2 = sampled_table_bytes(PAR2_T2_SOURCES, 64, 48);
    let rh = sampled_table_bytes(ROSTER_HTTP_SOURCES, 32, 16) * 2;
    assert!(t1 + t2 + rh <= 1 << 20, "PAR2 入口与名册限流表内存超过 1 MiB");

    // 4. 报表、SQLite、内核缓冲、写超时与停机总时长
    assert!(REPORTS_AT_ONCE == 1 && store::PAGE_ROWS == 256 && store::CACHE_KIB <= 1024, "报表或 SQLite 预算变更");
    assert!(sock::SOCK_BUF <= 32 << 10, "监听 socket 收发缓冲变大");
    assert!(
        ws::WRITE_TIMEOUT.as_millis() <= 10_000
            && LOCAL.write_timeout.as_millis() == ws::WRITE_TIMEOUT.as_millis()
            && PUBLIC.write_timeout.as_millis() == ws::WRITE_TIMEOUT.as_millis()
            && ACME.write_timeout.as_millis() == ws::WRITE_TIMEOUT.as_millis()
            && ADMIN.write_timeout.as_millis() == ws::WRITE_TIMEOUT.as_millis(),
        "写超时变更"
    );
    assert!(
        SHUTDOWN_CLOSE.as_millis() + CONN_EXIT.as_millis() + SHUTDOWN_LINGER.as_millis() + RT_DROP.as_millis() + 5_000
            <= TIMEOUT_STOP.as_millis(),
        "停机总时长离 TimeoutStopSec 不足 5 秒"
    );
};

#[cfg(target_os = "linux")]
const _: () = assert!(sock::USER_TIMEOUT.as_secs() <= 90, "TCP_USER_TIMEOUT 变长");
