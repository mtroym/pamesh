//! 对端名册头检查点（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：在册 `Kind::Device` 报来的、比本端新的名册头按报头者
//! 记下 `(n, h)`，主名册长到第 n 条时核对累积哈希，对不上按分叉冻结。
//!
//! 为什么要它：条数记账（`ahead_n` / `withheld_n`）只回答「拦不拦握手」，不看哈希。Hub 扣着被报头的那一条、在同一位置
//! （或更早的位置）送另一条签名合法的条目，条数照样到了，拦握手当场解除，被扣的那一条（比如吊销）其实没到。累积哈希覆盖
//! 第 0 到第 n 条，前面任何一条被换掉，名册长到第 n 条时都核对得出来。
//!
//! 记账规则：
//! - 两个入口（Link 握手的 `note_peer_head`、信封第 6 步的 `envelope_head`）都在条数记账**之前**记：条数记账有几处提前返回
//!   （同一封信的重投、窗口外拿不准的信、旧格式冻结期间不记账），检查点不能跟着被跳过；
//! - 同一个报头者对同一个位置前后报了两个哈希：这台 device 自相矛盾，当场按分叉冻结；
//! - 每个报头者最多 [`PEER_CHECKS_PER_SIGNER`] 个，满了只留位置低的（先核对到的），别的成员占不了它的名额；
//! - 只在内存里，Hub 的事件（welcome、`CursorAhead`、断线、喂入方停摆、放弃）一概清不掉，只有核对完、被上界淘汰、进程重启
//!   三种情况会去掉一项；
//! - 报头者在核对之前被吊销了，照样核对：吊销它的那一条一定落在第 n 条及以前，就在受审的这段历史里，不能拿受审的历史
//!   去否定它的证人。

use std::collections::BTreeMap;

use crate::keys::{Fpr, Kind};
use crate::roster::{Head, HeadStatus};
use crate::session_types::Event;

use super::HEAD_SLACK;
use super::inner::SharedInner;

/// 每个报头者在窗口（`roster.len() + HEAD_SLACK`）以外至少留得下几个检查点。总数的上限是窗口里的位置数加上它，窗口里的项
/// 不满时，窗口外能多留；满了挤掉的总是位置最高的那项。
pub(crate) const PEER_FAR_PER_SIGNER: usize = 4;
/// 每个报头者最多留的检查点个数：窗口里最多 `HEAD_SLACK` 个位置，再加窗口外的 [`PEER_FAR_PER_SIGNER`] 个。窗口里的项比
/// 名额少，所以淘汰永远轮不到它们（淘汰的是位置最高的那项，而窗口外总有更高的）。
pub(crate) const PEER_CHECKS_PER_SIGNER: usize = HEAD_SLACK.unsigned_abs() as usize + PEER_FAR_PER_SIGNER;

/// 检查点是从哪个入口记下的（只用来写冻结证据）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Via {
    Link,
    Envelope { ctr: u64 },
}

/// 一个报头者在一个位置上报的累积哈希。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PeerCheck {
    pub(crate) h: [u8; 32],
    pub(crate) via: Via,
    /// 记下时本端的条数。
    pub(crate) len_at: u32,
}

/// 一个报头者的检查点，按位置排。
pub(crate) type SignerChecks = BTreeMap<u32, PeerCheck>;

impl SharedInner {
    /// 记一个检查点（调用方已判过离谱、`check_head` 为 `Ahead`）。报头者要是在册的 `Kind::Device`，冻结了就不记。
    /// 返回 `false`：同一个报头者对这个位置以前报过别的哈希，已经按分叉冻结。
    pub(crate) fn note_check(&mut self, by: &Fpr, head: Head, via: Via, emit: &mut dyn FnMut(Event)) -> bool {
        if self.frozen.is_some() || self.roster.check_head(&head) != HeadStatus::Ahead {
            return true;
        }
        let Some(cid) = self.roster.lookup(by).filter(|r| !r.is_revoked() && r.member.kind == Kind::Device).map(|r| r.member.cid.clone())
        else {
            return true;
        };
        if let Some(prev) = self.peer_checks.get(by).and_then(|c| c.get(&head.n)) {
            if prev.h == head.h {
                return true;
            }
            let ev = format!(
                "peer_check signer={cid} n={} 同一位置前后报了两个哈希（先 {} {}，后 {} {}）",
                head.n,
                via_label(prev.via),
                hex::encode(prev.h),
                via_label(via),
                hex::encode(head.h)
            );
            self.fork_freeze(ev, emit);
            return false;
        }
        let len_at = self.roster.len();
        let checks = self.peer_checks.entry(*by).or_default();
        if checks.len() >= PEER_CHECKS_PER_SIGNER {
            // 满了只留位置低的：位置低的先核对到；诚实 device 的名册头只增不减，新报的总是更高，等老的核对完再腾出名额
            match checks.last_key_value() {
                Some((&top, _)) if head.n < top => {
                    checks.remove(&top);
                }
                _ => return true,
            }
        }
        checks.insert(head.n, PeerCheck { h: head.h, via, len_at });
        true
    }

    /// 主名册长了以后核对检查点：取出位置小于本端条数的（`head_at` 取得到值的；写成「小于等于」的话第 n 条刚生效时
    /// 取不到、会被当成核对完丢掉），逐个和本端同一位置的累积哈希比，对不上按分叉冻结。名册一次长好几条也一样。冻结了就跳过。
    pub(crate) fn verify_checks(&mut self, emit: &mut dyn FnMut(Event)) {
        if self.frozen.is_some() || self.peer_checks.is_empty() {
            return;
        }
        let len = self.roster.len();
        let mut bad: Option<(u32, Fpr, PeerCheck, [u8; 32])> = None;
        for (by, checks) in &mut self.peer_checks {
            let later = checks.split_off(&len);
            let due = std::mem::replace(checks, later);
            for (n, c) in due {
                let Some(local) = self.roster.head_at(n) else { continue };
                if local.h != c.h && bad.as_ref().is_none_or(|b| (n, *by) < (b.0, b.1)) {
                    bad = Some((n, *by, c, local.h));
                }
            }
        }
        self.peer_checks.retain(|_, c| !c.is_empty());
        let Some((n, by, c, local)) = bad else { return };
        let (cid, revoked) = self.roster.lookup(&by).map_or((String::new(), None), |r| (r.member.cid.clone(), r.revoked_at));
        let mut ev = format!(
            "peer_check signer={cid} n={n} reported={} local={} {} at_len={}",
            hex::encode(c.h),
            hex::encode(local),
            via_label(c.via),
            c.len_at
        );
        if let Some(r) = revoked {
            ev.push_str(&format!(" 报头者此后在第 {r} 条被吊销"));
        }
        self.fork_freeze(ev, emit);
    }
}

fn via_label(v: Via) -> String {
    match v {
        Via::Link => "via=link".to_owned(),
        Via::Envelope { ctr } => format!("via=env ctr={ctr}"),
    }
}
