//! `SharedInner` 名册消息重放（含影子重放）、高水位校验与待落盘记录（落盘本身在 `SharedRoster` 锁外）、对端名册头观测（检查点见
//! `super::checkpoint`）及提案/成员查询。

use crate::keys::{Fpr, Kind, short_hex};
use crate::roster::{Change, Entry, Head, HeadStatus, Rec};
use crate::session_types::{Event, Incoming, Proposal, ProposalStatus};

use super::checkpoint::Via;
use super::inner::{PendingOldFormat, SharedInner};

impl SharedInner {
    /// 名册推进后核对全部挂载身份的高水位检查点（不一致即分叉冻结），追平时记下待落盘的新高水位。
    pub(crate) fn high_water(&mut self, emit: &mut dyn FnMut(Event)) {
        if self.frozen.is_some() {
            return;
        }
        let Some(head) = self.roster.head() else { return };
        // 检查所有挂载身份的历史检查点（旧格式冻结期间也当场核对）
        let mismatch = self.high_checkpoints.iter().find_map(|(&hw_n, &hw_h)| {
            if head.n >= hw_n {
                let actual = self.roster.head_at(hw_n)?.h;
                if actual != hw_h {
                    return Some((hw_n, hw_h, actual));
                }
            }
            None
        });
        if let Some((hw_n, hw_h, actual)) = mismatch {
            let ev = format!("名册第 {} 条和本地记下的不一致（本地 {}…，Hub 给的 {}…）", hw_n, short_hex(&hw_h), short_hex(&actual));
            self.fork_freeze(ev, emit);
            return;
        }
        if self.freeze().is_some() || self.roster_seq < self.roster_target || self.high.is_some_and(|hw| head.n <= hw.n) {
            return;
        }
        // 只记下要写的高水位，落盘由 `SharedRoster` 放锁以后做（慢盘不堵 Link 读名册）
        if self.pending_high.is_none_or(|p| head.n > p.n) {
            self.pending_high = Some(head);
        }
    }

    /// 高水位已写进全部 `roster_high.json`：纳入防回滚集合（只进不退）。
    pub(crate) fn commit_high(&mut self, head: Head) {
        self.high_checkpoints.insert(head.n, head.h);
        if self.high.is_none_or(|hw| head.n > hw.n) {
            self.high = Some(head);
        }
        self.changes += 1;
    }

    pub(crate) fn on_roster(&mut self, m: &Incoming<'_>, emit: &mut dyn FnMut(Event)) -> Option<Change> {
        if let Some(rs) = self.resync.as_mut() {
            self.roster_seq = self.roster_seq.max(m.seq);
            let mut fork_ev = None;
            let mut resync_done = false;
            match rs.apply(m.body) {
                Ok(c) => {
                    if let Some(got) = rs.head_at(c.pos) {
                        if let Some(exp) = self.roster.head_at(c.pos)
                            && got.h != exp.h
                        {
                            fork_ev = Some(format!(
                                "在线重放第 {} 条与本地名册分叉（本地 {}…，Hub 给的 {}…）",
                                c.pos,
                                short_hex(&exp.h),
                                short_hex(&got.h)
                            ));
                        } else if let Some(&hw_h) = self.high_checkpoints.get(&c.pos)
                            && got.h != hw_h
                        {
                            fork_ev = Some(format!(
                                "在线重放第 {} 条与高水位分叉（本地 {}…，Hub 给的 {}…）",
                                c.pos,
                                short_hex(&hw_h),
                                short_hex(&got.h)
                            ));
                        }
                    }
                    resync_done = fork_ev.is_none() && self.frozen.is_none() && rs.len() >= self.roster.len();
                }
                Err(err) => {
                    emit(Event::RosterSkip { seq: m.seq, from: m.from.to_owned(), err: err.to_string() });
                }
            }
            if let Some(ev) = fork_ev {
                self.fork_freeze(ev, emit);
            } else if resync_done {
                self.resync = None;
            }
            if self.welcomed && self.roster_seq >= self.roster_target {
                self.initial_replay_done = true;
                self.flush_pending_old_format(emit);
            }
            if self.resync.is_none() {
                self.high_water(emit);
            }
            let _ = self.caught_up_with(false, emit);
            self.changes += 1;
            return None;
        }
        let held = self.roster.old_format().is_some();
        let had_upgrade_hold = self.roster.upgrade_required().is_some();
        let res = self.roster.apply(m.body);
        let newly_held = !held && self.roster.old_format().is_some();
        let newly_upgrade_held = !had_upgrade_hold && self.roster.upgrade_required().is_some();
        // 单调推进，避免重连重放旧序号把已追平名册打回 Behind
        self.roster_seq = self.roster_seq.max(m.seq);
        let mut applied = None;
        match res {
            Err(err) => {
                if newly_held {
                    if !self.initial_replay_done && (!self.welcomed || m.seq < self.roster_target) {
                        self.pending_old_format = Some(PendingOldFormat { seq: m.seq, from: m.from.to_owned(), since: self.now() });
                    } else {
                        emit(Event::RosterOldFormat { seq: m.seq, from: m.from.to_owned() });
                    }
                }
                if newly_upgrade_held && let Some(uh) = self.roster.upgrade_required() {
                    emit(Event::RosterUpgradeRequired { op: uh.op, min_version: uh.min_version.clone(), desc: uh.desc.clone() });
                }
                if let Ok(e) = Entry::parse(m.body)
                    && let Some(slot) = self.watch.get_mut(&e.hash())
                {
                    *slot = Some(err.clone());
                }
                emit(Event::RosterSkip { seq: m.seq, from: m.from.to_owned(), err: err.to_string() });
            }
            Ok(c) => {
                let revoked: Vec<(String, Fpr)> =
                    c.revoked.iter().map(|f| (self.roster.lookup(f).map(|x| x.member.cid.clone()).unwrap_or_default(), *f)).collect();
                let added = c.added.as_ref().map(|a| (a.member.cid.clone(), a.member.kind, a.fpr));
                emit(Event::RosterApplied { seq: m.seq, from: m.from.to_owned(), pos: c.pos, op: c.entry.op_name(), added, revoked });
                if let Some(at) = c.old_format_cleared {
                    if let Some(p) = self.pending_old_format.take() {
                        emit(Event::RosterOldFormatResolved { hold_seq: p.seq, clear_seq: m.seq, at, pos: c.pos });
                    } else {
                        emit(Event::RosterOldFormatCleared { seq: m.seq, from: m.from.to_owned(), at, pos: c.pos });
                    }
                }
                applied = Some(c);
            }
        }
        self.after_apply(emit);
        applied
    }

    /// 主名册（不在影子重放时）处理完名册消息以后的收尾，顺序不能换：核对检查点 → 高水位 → 追平判定。
    /// - 检查点在高水位之前：第 n 条对不上就冻结，`high_water` 开头就返回，换进来的第 n 条不会落成防回滚高水位（Hub 在更早的
    ///   位置换的，前面那几条生效时还没有检查点对得上，管不到）；
    /// - 检查点在追平判定之前：追平判定会按条数清掉等着的名册头，先核对哈希、再按条数算到达。
    ///
    /// 名册一次长好几条也照样核对（取出的是位置小于本端条数的全部检查点），枚举模型注入前缀名册时也走这里。
    pub(crate) fn after_apply(&mut self, emit: &mut dyn FnMut(Event)) {
        if self.welcomed && self.roster_seq >= self.roster_target {
            self.initial_replay_done = true;
            self.flush_pending_old_format(emit);
        }
        self.verify_checks(emit);
        self.high_water(emit);
        let _ = self.caught_up_with(false, emit);
        self.changes += 1;
    }

    pub(crate) fn note_peer_head(&mut self, signer: &Fpr, head: Head, emit: &mut dyn FnMut(Event)) -> Option<HeadStatus> {
        if self.frozen.is_some() || self.roster.is_empty() {
            return None;
        }
        let rec = self.roster.lookup(signer).filter(|r| !r.is_revoked())?;
        let (cid, kind) = (rec.member.cid.clone(), rec.member.kind);
        if self.home_connected && self.head_bogus(&head) {
            return None;
        }
        let local = self.roster.len();
        let status = self.roster.check_head(&head);
        match status {
            HeadStatus::Forked => {
                let ev = format!("peer_head signer={cid} head={}/{}", head.n, short_hex(&head.h));
                if kind == Kind::Device {
                    self.fork_freeze(ev, emit);
                } else {
                    emit(Event::ForkClaim { evidence: ev });
                }
            }
            HeadStatus::Ahead if kind == Kind::Device => {
                // 先记检查点、再记账：旧格式冻结期间不记账，检查点照记（名册只追加，第 n 条的累积哈希冻结前后不变，和上面
                // 冻结期间照样判 `Forked` 一致）。这台 device 对同一位置前后报了两个哈希时已经冻结，回 `Forked`，和信封入口
                // 一致：pa-gate、linkprobe 按返回值记日志，回 `Ahead` 会被记成「报了更新的名册头」
                if !self.note_check(signer, head, Via::Link, emit) {
                    return Some(HeadStatus::Forked);
                }
                if self.freeze().is_none() {
                    let now = self.now();
                    let _ = self.head_ahead(head.n, local, now, "", 0, emit);
                }
            }
            HeadStatus::Ahead | HeadStatus::Known => {}
        }
        Some(status)
    }

    pub(crate) fn proposal_status(&self, hash: &[u8; 32]) -> ProposalStatus {
        if let Some(pos) = self.roster.contains(hash) {
            return ProposalStatus::Applied { pos };
        }
        if self.hard_freeze().is_some() {
            return ProposalStatus::Frozen;
        }
        match self.watch.get(hash) {
            Some(Some(e)) if e.is_stale() => ProposalStatus::LostRace,
            Some(Some(e)) => ProposalStatus::Rejected(e.clone()),
            _ => ProposalStatus::Pending,
        }
    }

    pub(crate) fn watch_entry(&mut self, e: Entry) -> Proposal {
        self.watch.insert(e.hash(), None);
        Proposal { entry: e }
    }

    pub(crate) fn proposal_forget(&mut self, hash: &[u8; 32]) {
        self.watch.remove(hash);
    }

    pub(crate) fn active_member_by_cid(&self, cid: &str) -> Option<Rec> {
        self.roster.active().find(|r| r.member.cid == cid).cloned()
    }

    pub(crate) fn active_member_by_fpr(&self, f: &Fpr) -> Option<Rec> {
        self.roster.lookup(f).filter(|r| !r.is_revoked()).cloned()
    }

    pub(crate) fn kex_clash(&self, f: &Fpr) -> bool {
        let Some(rec) = self.roster.lookup(f).filter(|r| !r.is_revoked()) else {
            return false;
        };
        let k = rec.member.kex_pub;
        self.roster.active().any(|other| other.fpr != *f && other.member.kex_pub == k)
    }
}
