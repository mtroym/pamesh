//! 按会话跟踪 `LinkNode::snapshot()`：每 100 毫秒取一次（发送路由变了、新会话、会话没了当场写一行事件），每秒写一行每个
//! 会话的现状，结束时给每个会话一份汇总（任意 60 秒里不是因为路由死了的切换、新出现的 Relay 最多几次，每分钟的切换
//! 次数，重写字节的比例，建会话到第一次换上直连用了多久，结束时的 Relay 路由数）。只读快照，不碰 `pa-link` 的内部。

use std::collections::BTreeSet;
use std::time::Duration;

use pa_link::{Role, RouteKind, RouteSnapshot, SessId, SessSnapshot, SwitchCounts};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{Out, now_ms};

pub(crate) fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

pub(crate) fn ms_f(d: Duration) -> f64 {
    round1(d.as_secs_f64() * 1e3)
}

fn ms_opt(d: Option<Duration>) -> Value {
    d.map_or(Value::Null, |d| json!(ms_f(d)))
}

fn kind(k: Option<RouteKind>) -> Value {
    k.map_or(Value::Null, |k| k.as_str().into())
}

fn role(r: Role) -> &'static str {
    match r {
        Role::Initiator => "initiator",
        Role::Responder => "responder",
    }
}

fn total(s: &SwitchCounts) -> u64 {
    s.dead + s.silent + s.queue + s.better + s.follow
}

fn switches(s: &SwitchCounts) -> Value {
    json!({ "dead": s.dead, "silent": s.silent, "queue": s.queue, "better": s.better, "follow": s.follow })
}

fn count(s: &SessSnapshot, k: RouteKind) -> usize {
    s.routes.iter().filter(|r| r.kind == k).count()
}

fn routes(rs: &[RouteSnapshot]) -> Value {
    rs.iter()
        .map(|r| {
            json!({
                "id": r.id, "kind": r.kind.as_str(), "live": r.live, "send": r.send, "suspect": r.suspect,
                "srtt_ms": ms_opt(r.srtt), "rtt_idle_ms": ms_opt(r.rtt_idle),
            })
        })
        .collect()
}

fn send_id(s: &SessSnapshot) -> Option<u64> {
    s.routes.iter().find(|r| r.send).map(|r| r.id)
}

/// 两次快照之间按原因的切换增量：返回（非零增量对象，增量总和，单次原因或 `"multiple"`）。
fn switch_delta(prev: &SwitchCounts, cur: &SwitchCounts) -> (Map<String, Value>, u64, Option<&'static str>) {
    let pairs = [
        ("dead", cur.dead.saturating_sub(prev.dead)),
        ("silent", cur.silent.saturating_sub(prev.silent)),
        ("queue", cur.queue.saturating_sub(prev.queue)),
        ("better", cur.better.saturating_sub(prev.better)),
        ("follow", cur.follow.saturating_sub(prev.follow)),
    ];
    let mut m = Map::new();
    let mut sum = 0u64;
    let mut single = None;
    for (k, d) in pairs {
        if d > 0 {
            m.insert(k.into(), d.into());
            sum += d;
            single = Some(k);
        }
    }
    let why = match sum {
        0 => None,
        1 => single,
        _ => Some("multiple"),
    };
    (m, sum, why)
}

/// `pa-link`「换路由的预算」的滑动窗口（「最近 60 秒」），口径和 `pa-link` 的 `session/budget.rs` 的 `WINDOW` 一样（那个模块不对外）。
const WINDOW: Duration = Duration::from_secs(60);

/// 每分钟一格（从进程起来按整分钟分）：切换总数、不是因为路由死了的切换、新出现的 Relay 路由。只给人看：跨过整分钟的
/// 会被拆进两格，判通过看 [`max_60s`]。
#[derive(Clone, Copy, Default)]
struct Minute {
    switches: u64,
    nondead: u64,
    relay_added: u64,
}

/// 有增量的一次快照：取到的时刻、不是因为路由死了的切换加了几次、新出现了几条 Relay。
struct Delta {
    at: Instant,
    nondead: u64,
    relay_added: u64,
}

/// 任意 60 秒滑动窗口里 `f` 加起来最多是多少。和 `budget.rs` 一样，两次相隔不到 60 秒才算在同一个窗口里；时刻是取到快照
/// 的时刻，比真正切换的时刻最多晚 100 毫秒。
fn max_60s(d: &[Delta], f: fn(&Delta) -> u64) -> u64 {
    let (mut lo, mut sum, mut max) = (0, 0, 0);
    for hi in d {
        sum += f(hi);
        while hi.at.saturating_duration_since(d[lo].at) >= WINDOW {
            sum -= f(&d[lo]);
            lo += 1;
        }
        max = max.max(sum);
    }
    max
}

struct Track {
    first_seen: Instant,
    first_direct: Option<Instant>,
    last: SessSnapshot,
    gone: bool,
    sw_total: u64,
    sw_nondead: u64,
    minutes: Vec<Minute>,
    deltas: Vec<Delta>,
    /// 已经见过的 Relay 路由代号（第一次看到会话时已有的预填进去，不算新加的）。
    seen_relays: BTreeSet<u64>,
    relay_added: u64,
    tick_at: Instant,
    tick_delivered: u64,
}

impl Track {
    fn minute(&mut self, m: usize) -> &mut Minute {
        if self.minutes.len() <= m {
            self.minutes.resize(m + 1, Minute::default());
        }
        &mut self.minutes[m]
    }

    /// 记下这次快照：切换次数、新出现的 Relay 路由（按路由 `id` 去重）计进这一分钟，有增量的连同时刻记进 `deltas`。
    fn update(&mut self, s: SessSnapshot, now: Instant, m: usize) {
        if self.first_direct.is_none() && s.send_route == Some(RouteKind::Quic) {
            self.first_direct = Some(now);
        }
        let tot = total(&s.switches);
        let nondead = tot - s.switches.dead;
        let added = s.routes.iter().filter(|r| r.kind == RouteKind::Relay && self.seen_relays.insert(r.id)).count() as u64;
        let (d_tot, d_nd) = (tot.saturating_sub(self.sw_total), nondead.saturating_sub(self.sw_nondead));
        let b = self.minute(m);
        b.switches += d_tot;
        b.nondead += d_nd;
        b.relay_added += added;
        if d_nd > 0 || added > 0 {
            self.deltas.push(Delta { at: now, nondead: d_nd, relay_added: added });
        }
        self.relay_added += added;
        self.sw_total = tot;
        self.sw_nondead = nondead;
        self.last = s;
    }
}

pub(crate) struct Tracker {
    t0: Instant,
    node: String,
    list: Vec<Track>,
}

impl Tracker {
    pub fn new(node: &str, t0: Instant) -> Tracker {
        Tracker { t0, node: node.to_owned(), list: Vec::new() }
    }

    fn ev(&self, ev: &str, now: Instant, s: &SessSnapshot) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        m.insert("ev".into(), ev.into());
        m.insert("t_ms".into(), now_ms().into());
        m.insert("up_ms".into(), ((now - self.t0).as_millis() as u64).into());
        m.insert("node".into(), self.node.clone().into());
        m.insert("sess".into(), s.id.short().into());
        m.insert("peer".into(), s.peer.clone().into());
        m
    }

    /// 取一次快照（每 100 毫秒）：新会话写 `session`，发送路由或切换计数变了写 `route`，会话不在了写 `session_gone`。
    pub fn sample(&mut self, snaps: Vec<SessSnapshot>, now: Instant, out: &Out) {
        let m = ((now - self.t0).as_secs() / 60) as usize;
        let mut seen: Vec<(String, SessId)> = Vec::with_capacity(snaps.len());
        for s in snaps {
            seen.push((s.peer.clone(), s.id));
            let i = self.list.iter().position(|t| !t.gone && t.last.id == s.id && t.last.peer == s.peer);
            match i {
                Some(i) => {
                    let prev = &self.list[i].last;
                    let (prev_id, cur_id) = (send_id(prev), send_id(&s));
                    let (sw_map, sw_sum, sw_why) = switch_delta(&prev.switches, &s.switches);
                    if prev.send_route != s.send_route || prev_id != cur_id || sw_sum > 0 {
                        // 所有路由断掉、to 变成 null 时 SwitchCounts 不递增（它只计选出新发送路由），此时 why 记 "none" 以免和 dead 混淆
                        let why = sw_why.unwrap_or(if s.send_route.is_none() { "none" } else { "unknown" });
                        let mut e = self.ev("route", now, &s);
                        e.insert("from".into(), kind(prev.send_route));
                        e.insert("to".into(), kind(s.send_route));
                        e.insert("from_id".into(), prev_id.into());
                        e.insert("to_id".into(), cur_id.into());
                        e.insert("why".into(), why.into());
                        e.insert("switches".into(), Value::Object(sw_map));
                        out.line(&Value::Object(e));
                    }
                    self.list[i].update(s, now, m);
                }
                None => {
                    let mut e = self.ev("session", now, &s);
                    e.insert("role".into(), role(s.role).into());
                    e.insert("send_route".into(), kind(s.send_route));
                    out.line(&Value::Object(e));
                    let seen_relays: BTreeSet<u64> = s.routes.iter().filter(|r| r.kind == RouteKind::Relay).map(|r| r.id).collect();
                    let mut t = Track {
                        first_seen: now,
                        first_direct: None,
                        last: s.clone(),
                        gone: false,
                        sw_total: 0,
                        sw_nondead: 0,
                        minutes: Vec::new(),
                        deltas: Vec::new(),
                        seen_relays,
                        relay_added: 0,
                        tick_at: now,
                        tick_delivered: s.delivered,
                    };
                    t.update(s, now, m);
                    self.list.push(t);
                }
            }
        }
        for i in 0..self.list.len() {
            let t = &self.list[i];
            if !t.gone && !seen.iter().any(|(p, id)| *p == t.last.peer && *id == t.last.id) {
                let e = self.ev("session_gone", now, &t.last);
                out.line(&Value::Object(e));
                self.list[i].gone = true;
            }
        }
    }

    /// 和 `peer` 的会话从被看到到发送路由第一次是直连用了多久（和汇总里的 `direct_after_ms` 同一个口径）；还没换上是 `None`。
    pub fn direct_after(&self, peer: &str) -> Option<Duration> {
        self.list.iter().filter(|t| t.last.peer == peer).find_map(|t| t.first_direct.map(|d| d - t.first_seen))
    }

    /// 每秒一次：每个还在的会话的现状（`delivered_bps` 是这一秒对方新确认的字节数折成每秒）。
    pub fn tick(&mut self, now: Instant) -> Value {
        let v: Vec<Value> = self
            .list
            .iter_mut()
            .filter(|t| !t.gone)
            .map(|t| {
                let dt = (now - t.tick_at).as_secs_f64();
                let d = t.last.delivered.saturating_sub(t.tick_delivered);
                let bps = if dt > 0.0 { (d as f64 / dt).round() } else { 0.0 };
                t.tick_at = now;
                t.tick_delivered = t.last.delivered;
                let s = &t.last;
                json!({
                    "sess": s.id.short(), "peer": s.peer, "role": role(s.role), "send_route": kind(s.send_route),
                    "routes": routes(&s.routes), "switches": switches(&s.switches),
                    "rewritten": s.rewritten, "delivered": s.delivered, "delivered_bps": bps,
                })
            })
            .collect();
        Value::Array(v)
    }

    /// 结束时每个会话（含中途没了的）一份汇总。
    pub fn summary(&self) -> Value {
        let v: Vec<Value> = self
            .list
            .iter()
            .map(|t| {
                let s = &t.last;
                let tot = total(&s.switches);
                let per_min: Vec<u64> = t.minutes.iter().map(|b| b.switches).collect();
                let nondead: Vec<u64> = t.minutes.iter().map(|b| b.nondead).collect();
                let relay_added: Vec<u64> = t.minutes.iter().map(|b| b.relay_added).collect();
                // 「发送字节」按「对方确认的 + 重写的」算：跑完、都确认了以后，第一次写的字节就是确认了的那些
                let sent = s.delivered + s.rewritten;
                let dup = if sent > 0 { s.rewritten as f64 / sent as f64 } else { 0.0 };
                json!({
                    "sess": s.id.short(), "peer": s.peer, "role": role(s.role), "gone": t.gone,
                    "first_seen_ms": ms_f(t.first_seen - self.t0),
                    "direct_after_ms": ms_opt(t.first_direct.map(|d| d - t.first_seen)),
                    "send_route": kind(s.send_route),
                    "switches": switches(&s.switches), "switches_total": tot,
                    "switches_per_min": per_min,
                    "nondead_max_60s": max_60s(&t.deltas, |d| d.nondead),
                    "nondead_per_min": nondead, "nondead_per_min_max": nondead.iter().copied().max().unwrap_or(0),
                    "relay_added": t.relay_added, "relay_added_max_60s": max_60s(&t.deltas, |d| d.relay_added),
                    "relay_added_per_min": relay_added,
                    "relay_added_per_min_max": relay_added.iter().copied().max().unwrap_or(0),
                    "rewritten": s.rewritten, "delivered": s.delivered, "dup_ratio": (dup * 1e6).round() / 1e6,
                    "relay_routes_end": if t.gone { 0 } else { count(s, RouteKind::Relay) },
                    "quic_routes_end": if t.gone { 0 } else { count(s, RouteKind::Quic) },
                    "routes_end": if t.gone { json!([]) } else { routes(&s.routes) },
                })
            })
            .collect();
        Value::Array(v)
    }
}

#[cfg(test)]
mod tests;
