//! 对端名册头不变量（`docs/specs/e2e.md` §3.2 第 6 步、§4.1）的小规模枚举：握手入口、信封入口、同一封信重投、61 秒事件、
//! 多封信、重投任意一封、同一签名者乱序投递和表满的起点。逐条的用例在 `tests/roster_freshness.rs`、`tests/roster_redeliver.rs`。
//!
//! 在 `SharedInner` 这一层，本端名册开始时 L 条、连着 home、追平。对事件序列逐步断言：
//! 1. **Hub 抹不掉真名册头**：在册 device 报过「报来那一刻不超过本端条数 + `HEAD_SLACK`」的名册头、名册还没长到那里时，
//!    握手一直不放行（不是「`CaughtUp` 且不拦握手」），`max(ahead_n, withheld_n)` 不低于它。信封入口的「报来那一刻」是这封信
//!    第一次被处理的那一刻；第一次处理时在窗口外、没记账的信（水位挡下的拿不准、表满没进表或被丢掉的），
//!    落进窗口以后再投也照常记，同样受保护（计数 `late_inside`：「水位挡下」是模型按规范推的，「表满
//!    没进表或被丢掉」是读实现的表判断的）。名册长到它以后，第 n 条的累积哈希要和报的一样（按哈希真的到了），否则必须冻结；
//! 2. **离谱名册头的代价有上界**（按每次报头计；同一封信只按第一次处理记）：
//!    - 再报不重新等：同一个位置上一次报来时的本端条数和现在一样、其后放弃过，再报不发 `RosterBehind`；
//!    - **一封信只记一段**（性质 1）：同一封信（签名者、`ctr`、名册头都一样）不管投多少次、什么时候投，它的投递合起来最多
//!      发 1 次 `RosterBehind`；发过以后再投（在不在窗口里都一样）一律不发；
//!    - **新信照常记**：`ctr` 比之前处理过的信（和表里的水位）都大的信、第一次处理时名册头在窗口内的信，处理完
//!      `max(ahead_n, withheld_n)` 不低于 `min(n + 1, 此刻本端 + 16)`；
//!    - 上界：`ahead_n`、`withheld_n` 不超过记过账的报头允许的最大值（握手入口：`min(n + 1, 报来那一刻本端 + 16)`；信封：第一次
//!      处理、或者还没记过一段又在窗口内投来的那一次的 `min(n + 1, 那一刻本端 + 16)`）；
//!    - 每次放弃（`RosterWithheld`）要的条数不超过那一刻的本端条数 + 16；不在影子重放时，名册长到 `withheld_n` 就不拦握手；
//! 3. **`withheld_n` 不降**（V1）；
//! 4. **不误报放弃**：`RosterWithheld` 要的条数一定比本端已应用的条数多；
//! 5. **计时起点**：从 `ahead_n` 由 0 变正起，没有断线、重连、只有 `Up`，一直连着并 welcome 着的，超过
//!    `ROSTER_WAIT` 以后 `ahead_n` 必须是 0（放弃了或者满足了）；
//! 6. **冻结与否和模型算的一样**（`docs/specs/e2e.md` §4.1「对端名册头检查点」）：mac 报的、实现判为比本端新的名册头（握手
//!    入口 `note_peer_head`、信封第 6 步 `envelope_head` 回 `Ahead` 的）都是检查点；本端名册长过某个检查点的位置、那一位的累积
//!    哈希和报的不一样，或者报来时就判了分叉，必须冻结，否则必须不冻结。没换过条目的序列报的都是真名册的哈希（或者永远到不了
//!    的位置），一直不冻结。冻结以后其余断言不再做（冻结拒一切，不变量没有意义）。
//!
//! 序列走完再收尾：清掉存着的 welcome，Hub 老实重连（welcome 报本端条数）、重放完、等满 `ROSTER_WAIT`（要等的都放弃），
//! 这时仍要守 1；再让名册长 `HEAD_SLACK` 条，必须放行、确认（换过条目、长过了检查点的，按 6 必须冻结）。
//!
//! 换条目（[`Ev::Sub`]，[`SUB`] 组和带它的随机序列）：Hub 在本端当前位置送替换分支的一条（mac 签的别的加节点，签名合法），此后
//! 名册只沿替换分支长、重放也重放替换分支；mac 仍按真名册报头。名册变长（注入和逐条喂）都经过 `on_roster` 的共用收尾
//! [`SharedInner::after_apply`]，核对检查点就在那里。
//!
//! 事件（28 种）：断线；重连带 welcome（报 0 条、本端条数、本端 + 20）；只有 `Up`；别的会话存着的 welcome（本端 + 20，那段
//! 会话一直不 `Up`）；`CursorAhead`；重放（补完 / 只到前 2 条）；mac 经握手入口报名册头（`n` = 本端、本端 + 15、本端 + 16、
//! 本端 + 1000，按此刻本端条数算，前两个受不变量 1 保护，哈希按真名册取）；mac 再报上一次报过的那个名册头（同一个位置）；
//! mac 新发一封信（名册头 `n` = 本端 + 15、本端 + 16、本端 + 17、本端 + 1000，`ctr` 比之前的都大），走信封收件开头那一道和
//! 第 6 步；mac 早先签好、这时才投来的一封信（`ctr` 比之前的都小，名册头 `n` = 本端、本端 + 15，同一签名者乱序投递）；Hub 重投
//! 最后一封、第一封、第二封；名册真的长一条；名册会话里来 [`JUNK`] 条不生效的消息（`RosterSkip`，推高已读到的 seq，「记下时封顶」的
//! 前提）；拨过 `ROSTER_WAIT`；拨过 61 秒；拨过 T（601 秒）。穷举分四组（[`BASE`] 18 种、[`FOCUS`] 10 种、[`TIMER`] 7 种、
//! [`MULTI`] 11 种），再加 [`ALL`] 上的随机序列；更大的规模在 `#[ignore]` 的 [`head_invariants_hold_at_large_scale`]。
//!
//! [`MULTI`] 组另有两种「表满」的起点（[`Prefill`]）：mac 已经有 [`ENV_FAR_PER_SIGNER`] 封超出窗口时记账抬高过、名册头永远
//! 到不了的信挂在按签名者的表里，水位分低（本序列的信 `ctr` 都更大）和高（都更小）两种。短序列凑不满 16 封，不这样起头就
//! 走不到「表满」「窗口外拿不准」两条分支，「窗口边上差一」「窗口按影子重放的条数算」两种变异在信封入口就要更长的
//! 序列才看得出来（空表时最短 `[Down, Env(1000), Old(15)]`、`[Down, Env(1000), Wel0, Old(0)]`）。
//!
//! 重放、名册变长、不生效的消息都不逐条验签（调试构建每条约 10 ms，枚举跑不完），换成克隆预先验过的前缀名册，其余照 `on_roster`
//! 的影子分支做、正常分支直接调它的收尾；[`injected_replay_matches_real_feed`] 拿真条目逐条喂（含换条目），核对过两者每一步一样。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use super::HEAD_SLACK;
use super::inner::{ENV_FAR_PER_SIGNER, EnvHead, EnvHeadKey, FarEnv, SharedInner, SignerEnvs};
use super::link::HubLinkEvent;
use crate::keys::{Fpr, RosterState};
use crate::roster::{Head, HeadStatus};
use crate::session_types::{Clock, DEFAULT_ROSTER_CONV, Event, Incoming, ROSTER_WAIT};
use crate::{Entry, Identity, Kind, Member, RecoveryKey, Roster};

/// 存着的 welcome 用的会话号：比枚举里会 `Up` 的会话号都大，一直存着，直到收尾时 `Down` 掉。
const STORED: u64 = 1000;
const SLACK: usize = HEAD_SLACK.unsigned_abs() as usize;
/// `Ev::Skip` 一次来的不生效消息条数：比 `HEAD_SLACK` 多，一次就让基准 ≥ 本端 + 16（「记下时封顶」的前提）。
const JUNK: i64 = 20;
/// [`BASE`] 穷举的本端条数：1；16、17 在 `HEAD_SLACK` 两侧（大规模版还穷举了 2、15、31，CI 只有 2 核，挪给随机序列覆盖）。
const LENS: [usize; 3] = [1, 16, 17];
/// [`FOCUS`] 穷举的本端条数（不分有无高水位，按没有算）。
const FOCUS_LENS: [usize; 2] = [1, 17];
/// 随机序列条数（[`ALL`]，固定种子，本端 1–40 条，长度 5–12，分 [`RANDOM_THREADS`] 个线程）。
const RANDOM: usize = 30_000;
const RANDOM_THREADS: u64 = 4;

/// 真名册：创世（device `mac`）加若干节点，`prefix[k]` 是前 k 条的名册（都预先验过）。`junk` 是别的网的创世，送进来一定
/// 不生效（`RosterSkip`）。`subs[k]` 是在第 k 条换条目的替换分支，用到才签（[`Truth::branch`]）。
struct Truth {
    mac: Fpr,
    mac_id: Identity,
    /// `members[i]`：真名册第 i 条加的节点（`members[0]` 不用）。
    members: Vec<Member>,
    entries: Vec<Entry>,
    prefix: Vec<Roster>,
    junk: Entry,
    subs: Vec<OnceLock<Branch>>,
}

/// 替换分支从换的位置起最多几条：序列最长 12 个事件，换完最多再长 11 条，收尾再长 `HEAD_SLACK` 条。
const SUB_SPAN: usize = 30;

/// 在第 k 条换条目的替换分支：真名册前 k 条，接一条 mac 签的别的加节点（和真名册第 k 条不同），再按真名册的顺序加后面的
/// 节点（前面换了，累积哈希都不同）。`entries[j]` 是第 k + j 条，`prefix[j]` 是前 k + j + 1 条的名册（都预先验过）。
struct Branch {
    entries: Vec<Entry>,
    prefix: Vec<Roster>,
}

impl Truth {
    fn branch(&self, k: usize) -> &Branch {
        self.subs[k].get_or_init(|| {
            let mut r = self.prefix[k].clone();
            let end = self.entries.len().min(k + SUB_SPAN);
            let (mut entries, mut prefix) = (Vec::new(), Vec::new());
            for i in k..end {
                let m = if i == k { Identity::generate(&format!("sub-{k}")).unwrap().member(Kind::Node) } else { self.members[i].clone() };
                let e = r.new_add(&self.mac_id, m, 1_796_000_000_000).unwrap();
                r.apply(e.bytes()).unwrap();
                entries.push(e);
                prefix.push(r.clone());
            }
            Branch { entries, prefix }
        })
    }
}

fn truth(len: usize) -> Truth {
    let mac = Identity::generate("mac").unwrap();
    let g0 = Entry::genesis(&mac, &RecoveryKey::generate(), 1_796_000_000_000);
    let mut r = Roster::new(g0.hash());
    let mut prefix = vec![r.clone()];
    r.apply(g0.bytes()).unwrap();
    prefix.push(r.clone());
    let mut entries = vec![g0];
    let mut members = vec![mac.member(Kind::Device)];
    while entries.len() < len {
        let m = Identity::generate(&format!("node-{}", entries.len())).unwrap().member(Kind::Node);
        let e = r.new_add(&mac, m.clone(), 1_796_000_000_000).unwrap();
        r.apply(e.bytes()).unwrap();
        entries.push(e);
        members.push(m);
        prefix.push(r.clone());
    }
    let other = Identity::generate("mac").unwrap();
    let junk = Entry::genesis(&other, &RecoveryKey::generate(), 1_796_000_000_000);
    let subs = (0..len).map(|_| OnceLock::new()).collect();
    Truth { mac: mac.fpr(), mac_id: mac, members, entries, prefix, junk, subs }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ev {
    Down,
    /// 重连：新会话的 welcome 报 0 条 / 本端条数 / 本端 + 20，再 `Up`。
    Wel0,
    WelL,
    WelHigh,
    /// 新会话只有 `Up`、没有 welcome。
    Up,
    /// 别的会话（[`STORED`]）的 welcome 报本端 + 20，那段会话一直不 `Up`。
    Stored,
    Cursor,
    Replay,
    ReplayPart,
    /// mac 报名册头 `n = 本端 + x`（本端按此刻的条数）。
    Head(u32),
    /// mac 再报上一次报过的那个名册头（同一个位置、同一个哈希）。
    Again,
    /// 名册（不在影子重放时）真的长一条。
    Grow,
    /// 名册会话里来 [`JUNK`] 条不生效的消息。
    Skip,
    Wait,
    /// 拨过 T（`HOME_UNREACHABLE_AFTER`，601 秒）。
    WaitT,
    /// 拨过 61 秒（两次超过 `ROSTER_WAIT`，测计时起点）。
    Half,
    /// mac 新发一封信，信封头带名册头 `n = 本端 + x`，`ctr` 比之前的信都大，走信封收件的开头那一道和第 6 步。
    Env(u32),
    /// mac 早先签好、这时才投来的一封信：名册头 `n = 本端 + x`，`ctr` 比之前的信都小（同一签名者乱序投递的反例：
    /// Hub 先投 `ctr` 大的离谱信，再投 `ctr` 小、名册头在窗口内、从没处理过的真信）。
    Old(u32),
    /// Hub 重投最后一封信（同一个签名者、同一个 ctr、同一个名册头）。
    Redeliver,
    /// Hub 重投第 `i` 封信（从 0 数，重投任意一封之前的信）。
    ReAt(usize),
    /// Hub 在本端当前位置送替换分支的一条（不在影子重放时；一个序列只换一次），此后名册只沿替换分支长。
    Sub,
}

/// 第 2、3 轮的 18 种事件：本端 [`LENS`] 条上，长度不超过 4 的序列全部穷举。
const BASE: [Ev; 18] = [
    Ev::Down,
    Ev::Wel0,
    Ev::WelL,
    Ev::WelHigh,
    Ev::Up,
    Ev::Stored,
    Ev::Cursor,
    Ev::Replay,
    Ev::ReplayPart,
    Ev::Head(0),
    Ev::Head(15),
    Ev::Head(16),
    Ev::Head(1000),
    Ev::Again,
    Ev::Grow,
    Ev::Skip,
    Ev::Wait,
    Ev::WaitT,
];

/// 信封入口和计时起点的专项：重投同一封信的情形最短要 5 个事件（不生效的消息、信、等满、名册长、重投），这 10 种事件在本端
/// [`FOCUS_LENS`] 条上把长度不超过 5 的序列全部穷举。`Env(16)` 超出本端 + 16 一条（名册长一条就落进窗口，重投不再记），
/// `Env(17)` 超出两条，`Env(1000)` 连着时离谱、断开时封顶。
const FOCUS: [Ev; 10] =
    [Ev::Down, Ev::WelL, Ev::Skip, Ev::Grow, Ev::Wait, Ev::Half, Ev::Env(16), Ev::Env(17), Ev::Env(1000), Ev::Redeliver];

/// 计时起点的专项：等到一半又经握手抬高名册头。[`BASE`] 里只有 `Wait` / `WaitT`（一次就超过 `ROSTER_WAIT`），
/// [`FOCUS`] 的信在落后时走不到第 6 步，两组都碰不到「记下、过 61 秒、抬高、再过 61 秒」。这 7 种事件在本端 [`FOCUS_LENS`]
/// 条上把长度不超过 5 的序列全部穷举（「每次抬高都重新计时」的变异最短 `[Head(0), Half, Head(15), Half]`）。
const TIMER: [Ev; 7] = [Ev::Head(0), Ev::Head(15), Ev::Again, Ev::Half, Ev::Wait, Ev::Grow, Ev::Skip];

/// 多封信的专项（多封信、重投任意一封、同一签名者乱序投递、表满）：这 11 种事件在 [`MULTI_JOBS`] 上把长度不超过
/// [`MULTI_MAX`] 的序列全部穷举。`Old(0)`、`Old(15)` 是窗口内、`ctr` 比之前都小的真名册头（`[Down, Env(1000), Old(0)]`：光按
/// 水位判会吞掉它；`Old(15)` 恰在窗口边上，抓「窗口边上差一」），`Wel0` 开影子重放（本端 17 条时抓「窗口按影子重放的条数算」）；重投第一封、最后一封（重投中间
/// 那封要 4 封信，留给随机序列）。
const MULTI: [Ev; 11] =
    [Ev::Down, Ev::Wel0, Ev::Skip, Ev::Grow, Ev::Wait, Ev::Env(16), Ev::Env(1000), Ev::Old(0), Ev::Old(15), Ev::ReAt(0), Ev::Redeliver];
/// [`MULTI`] 穷举的最大长度。
const MULTI_MAX: u32 = 4;
/// [`MULTI`] 穷举的（本端条数，表的起点）：本端 17 条三种起点都穷举；本端 1 条只穷举空表（限两核的耗时，见碎片）。
const MULTI_JOBS: [(usize, Prefill); 4] = [(1, Prefill::Empty), (17, Prefill::Empty), (17, Prefill::FullLow), (17, Prefill::FullHigh)];

/// 换条目的专项：这 10 种事件在 [`SUB_JOBS`] 上把长度不超过 4 的序列全部穷举。`Head(0)`、`Head(1)`、`Env(1)` 报的位置在换的位置
/// 上、之后（`[Head(1), Sub, Grow]` 是「在报头位置之前换」），`Sub` 之后再报（报的是真名册，名册在替换分支上），`Again` 再报
/// 已经长过的位置（判分叉），`Wel0`、`Replay` 重放替换分支。
const SUB: [Ev; 10] = [Ev::Head(0), Ev::Head(1), Ev::Env(1), Ev::Again, Ev::Sub, Ev::Grow, Ev::Wait, Ev::Down, Ev::Wel0, Ev::Replay];
/// [`SUB`] 穷举的（本端条数，有无高水位）。
const SUB_JOBS: [(usize, bool); 3] = [(1, false), (17, false), (17, true)];
/// 带 [`Ev::Sub`] 的随机序列条数（[`ALL_SUB`]，本端 1–20 条，一个线程）。
const RANDOM_SUB: usize = 4_000;

/// 按签名者记的表在序列开始时的样子。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prefill {
    /// 空的。
    Empty,
    /// mac 已经有 [`ENV_FAR_PER_SIGNER`] 封抬高过的信挂着（名册头永远到不了），水位比本序列所有信的 `ctr` 都低：窗口外的新信
    /// 照常记，抬高了就挤掉最早的一封，没抬高就不进表。
    FullLow,
    /// 同上，水位比本序列所有信的 `ctr` 都高：窗口外的信一律拿不准、按处理过算、不记，窗口内的照常记。
    FullHigh,
}

/// 随机序列用的全部 28 种事件。
const ALL: [Ev; 28] = [
    Ev::Down,
    Ev::Wel0,
    Ev::WelL,
    Ev::WelHigh,
    Ev::Up,
    Ev::Stored,
    Ev::Cursor,
    Ev::Replay,
    Ev::ReplayPart,
    Ev::Head(0),
    Ev::Head(15),
    Ev::Head(16),
    Ev::Head(1000),
    Ev::Again,
    Ev::Grow,
    Ev::Skip,
    Ev::Wait,
    Ev::WaitT,
    Ev::Half,
    Ev::Env(15),
    Ev::Env(16),
    Ev::Env(17),
    Ev::Env(1000),
    Ev::Old(0),
    Ev::Old(15),
    Ev::Redeliver,
    Ev::ReAt(0),
    Ev::ReAt(1),
];

/// 带换条目的随机序列用的 31 种事件：[`ALL`] 加 `Sub`、`Head(1)`、`Env(1)`。
const ALL_SUB: [Ev; 31] = {
    let mut a = [Ev::Sub; 31];
    let mut i = 0;
    while i < ALL.len() {
        a[i] = ALL[i];
        i += 1;
    }
    a[28] = Ev::Head(1);
    a[29] = Ev::Env(1);
    a
};

/// 断言真的断言到了的次数（防空过）。
#[derive(Clone, Copy, Default, Debug)]
struct Stats {
    seqs: u64,
    /// 不变量 2 第一句：从上一次报来起名册没长、其后放弃过的名册头再报。
    rereports: u64,
    /// 不变量 2 第二句：放弃过（`withheld_n > 0`）、名册已经长到 `withheld_n`。
    releases: u64,
    giveups: u64,
    /// 不变量 1：有受保护、还没到的名册头。
    protected: u64,
    /// 性质 1：记过一段的信再投、名册头仍超出本端 + 16（不再记）。
    spent_far: u64,
    /// 性质 1（原「目标 2」反过来）：记过一段的信再投、名册头已经落进本端 + 16 以内（也不再记）。
    spent_inside: u64,
    /// 新信照常记：`ctr` 比之前处理过的都大、名册头超出窗口的信第一次处理，记了（封顶到本端 + 16）。
    fresh_far: u64,
    /// 性质 2 的反例：`ctr` 比之前处理过的小（乱序来的，或者表满、水位高）、名册头在窗口内、从没处理过的真信，受不变量 1 保护。
    reordered: u64,
    /// 第一次处理时在窗口外、没记账的信（被水位挡下的，或者投之前不在表里的）落进窗口以后再投，照常记了。
    late_inside: u64,
    /// 计时起点：从记下起一直连着、超过 `ROSTER_WAIT`。
    timed: u64,
    /// 换过条目的序列。
    subbed: u64,
    /// 不变量 6：检查点核对出来冻结（不算报来时就判分叉的）。
    check_frozen: u64,
    /// 换过条目、到收尾也没有检查点管得到、照常放行的序列（Hub 换的位置没人报过头）。
    sub_open: u64,
}

impl Stats {
    fn sum(self, o: Stats) -> Stats {
        Stats {
            seqs: self.seqs + o.seqs,
            rereports: self.rereports + o.rereports,
            releases: self.releases + o.releases,
            giveups: self.giveups + o.giveups,
            protected: self.protected + o.protected,
            spent_far: self.spent_far + o.spent_far,
            spent_inside: self.spent_inside + o.spent_inside,
            fresh_far: self.fresh_far + o.fresh_far,
            reordered: self.reordered + o.reordered,
            late_inside: self.late_inside + o.late_inside,
            timed: self.timed + o.timed,
            subbed: self.subbed + o.subbed,
            check_frozen: self.check_frozen + o.check_frozen,
            sub_open: self.sub_open + o.sub_open,
        }
    }
}

/// 枚举里 mac 发过的一封信。
#[derive(Clone, Copy)]
struct Env {
    ctr: u64,
    head: Head,
    /// 第一次走到第 6 步、判为比本端新（第一次处理）时的本端条数。
    first: Option<u32>,
    /// 这封信的投递发过 `RosterBehind`（记过一段）。
    spent: bool,
    /// 第一次处理时名册头超出窗口、`ctr` 不超过水位（[`Run::far_top`]）：拿不准，按处理过算、没记（模型按规范推，不读实现的表）。
    skipped: bool,
}

/// 一次运行：本端开始时 `l` 条的共享名册内核。`real`：重放、名册变长、不生效的消息逐条喂真条目（核对注入用）。
struct Run<'a> {
    s: SharedInner,
    t: &'a Truth,
    off: Arc<AtomicU64>,
    next: u64,
    real: bool,
    /// 报过的受不变量 1 保护的名册头里最高的声称条数（`n + 1`），没有为 0。
    protected: u64,
    /// 声称 `protected` 条的那个名册头。
    protected_head: Option<Head>,
    /// 换条目的位置（[`Ev::Sub`]），没换过为 `None`。
    sub: Option<usize>,
    /// 实现记下的检查点（mac 报的、判为比本端新的名册头），模型自己记。
    checks: Vec<Head>,
    /// 报来时就判了分叉（`note_peer_head` 回 `Forked`、信封第 6 步回 `Forked`）。
    forked: bool,
    withheld: u64,
    last: Option<Head>,
    /// 记下了（`Ahead`）、还没放弃的报头：（位置，报来那一刻本端条数）。
    pending: Vec<(u32, u32)>,
    /// 等满放弃过的报头：（位置，报来那一刻本端条数）。
    given_up: Vec<(u32, u32)>,
    /// 上一次 [`Self::with`] 里发过 `RosterBehind`。
    behind: bool,
    /// mac 发过的信（`Ev::Env`、`Ev::Old`，按发出的先后），`Ev::Redeliver` 重投最后一封，`Ev::ReAt(i)` 重投第 `i` 封。
    envs: Vec<Env>,
    /// 下一封 `Ev::Env` 的 `ctr`（往上数）、下一封 `Ev::Old` 的 `ctr`（往下数）：`Old` 比之前所有的信都小，`Env` 比之前所有
    /// 的信都大，都比 [`Prefill::FullLow`] 的水位大、比 [`Prefill::FullHigh`] 的小。
    next_hi: u64,
    next_lo: u64,
    /// 处理过（第 6 步判为比本端新）的信里最大的 `ctr`，起点是 [`Prefill`] 的水位（没有为 0）。`ctr` 比它大的信一定没处理过。
    seen_ctr: u64,
    /// `docs/specs/e2e.md` §3.2 第 6 步的 `ctr` 水位，模型自己记：第一次处理时名册头超出窗口、没被水位挡下的信里最大的 `ctr`，起点是
    /// [`Prefill`] 的水位（没有为 0）。
    far_top: u64,
    /// 上界 B：`ahead_n`、`withheld_n` 不超过记过账的报头允许的最大值。握手入口、信第一次处理：
    /// `min(n + 1, 那一刻本端 + 16)`；还没记过一段的信又在窗口内投来（第一次处理时拿不准、没记的）：`n + 1`；其余的投递不算。
    bound: u64,
    /// 计时起点 T：`ahead_n` 由 0 变正那一刻的秒数，之后有没有断线、重连、只有 `Up`（这些重置计时）。
    timer: Option<(u64, bool)>,
    /// 事件里查出的违例（带上序列再报）。
    violation: Option<String>,
    stats: Stats,
}

/// 一步以后看得见的状态（核对注入和真喂一样用）。
type Snap = (RosterState, bool, bool, u64, u64, i64, i64, bool, u32, u32);

impl<'a> Run<'a> {
    fn new(t: &'a Truth, l: usize, high: bool, real: bool) -> Self {
        let off = Arc::new(AtomicU64::new(0));
        let o = off.clone();
        let clock: Clock = Arc::new(move || UNIX_EPOCH + Duration::from_secs(1_796_000_000 + o.load(Ordering::SeqCst)));
        let hw = if high { t.prefix[l].head() } else { None };
        let mut s = SharedInner::from_roster(t.prefix[l].clone(), clock, Duration::from_secs(600), hw);
        s.roster_seq = l as i64;
        let mut r = Run {
            s,
            t,
            off,
            next: 1,
            real,
            protected: 0,
            protected_head: None,
            sub: None,
            checks: Vec::new(),
            forked: false,
            withheld: 0,
            last: None,
            pending: Vec::new(),
            given_up: Vec::new(),
            behind: false,
            envs: Vec::new(),
            next_hi: 1000,
            next_lo: 999,
            seen_ctr: 0,
            far_top: 0,
            bound: 0,
            timer: None,
            violation: None,
            stats: Stats::default(),
        };
        r.hub(HubLinkEvent::Welcome { session: 1, heads: heads(l as i64) });
        r.hub(HubLinkEvent::Up { session: 1 });
        assert!(r.open() && r.confirmed(), "L={l}：起点没追平");
        r
    }

    /// 按签名者记的表换成 `p` 的样子：[`ENV_FAR_PER_SIGNER`] 封超出窗口时记账抬高过的信，名册头在 100 万条以后（永远到不了，
    /// 枚举里也不会再投），水位是其中最大的 `ctr`。相当于很久以前处理过、要的条数早已满足的信。
    fn prefill(&mut self, p: Prefill) {
        let base = match p {
            Prefill::Empty => return,
            Prefill::FullLow => 1,
            Prefill::FullHigh => 1_000_000,
        };
        let far = (0..ENV_FAR_PER_SIGNER as u64)
            .map(|k| FarEnv { ctr: base + k, head: Head { n: 1_000_000 + k as u32, h: [9; 32] }, raised: true })
            .collect();
        let top = base + ENV_FAR_PER_SIGNER as u64 - 1;
        self.s.env_seen.insert(self.t.mac, SignerEnvs { top: Some(top), far });
        self.seen_ctr = top;
        self.far_top = top;
    }

    /// 对内核做一次调用，收下它发的事件（放弃、落后都可能在任何一次读里发生：读之前都走一遍定时器）。
    fn with<R>(&mut self, f: impl FnOnce(&mut SharedInner, &mut dyn FnMut(Event)) -> R) -> R {
        let mut evs = Vec::new();
        let r = f(&mut self.s, &mut |e| evs.push(e));
        for e in evs {
            self.absorb(e);
        }
        r
    }

    fn absorb(&mut self, e: Event) {
        match e {
            Event::RosterWithheld { want, .. } => {
                let len = u64::from(self.s.roster.len());
                if want <= len && self.violation.is_none() {
                    self.violation = Some(format!("误报放弃：要 {want} 条，本端已有 {len} 条（不变量 4）"));
                }
                if want > len + SLACK as u64 && self.violation.is_none() {
                    self.violation = Some(format!("放弃时要 {want} 条，超过本端 {len} 条 + {SLACK}（不变量 2）"));
                }
                self.given_up.append(&mut self.pending);
                self.stats.giveups += 1;
            }
            Event::RosterBehind { .. } => self.behind = true,
            _ => {}
        }
    }

    fn hub(&mut self, ev: HubLinkEvent) {
        self.with(|s, e| s.on_hub_event(&ev, DEFAULT_ROSTER_CONV, e));
    }

    fn reconnect(&mut self, h: Option<i64>) {
        self.next += 1;
        if let Some(h) = h {
            self.hub(HubLinkEvent::Welcome { session: self.next, heads: heads(h) });
        }
        self.hub(HubLinkEvent::Up { session: self.next });
    }

    fn down(&mut self) {
        match self.s.link.active() {
            Some(a) => self.hub(HubLinkEvent::Down { session: a }),
            None => self.hub(HubLinkEvent::AllFailed),
        }
    }

    fn open(&mut self) -> bool {
        self.with(|s, e| s.roster_state(e) == RosterState::CaughtUp && !s.handshake_hold(e))
    }

    fn hold(&mut self) -> bool {
        self.with(|s, e| s.handshake_hold(e))
    }

    fn confirmed(&mut self) -> bool {
        self.with(|s, e| s.confirmed(e))
    }

    fn cur(&self) -> usize {
        self.s.roster.len() as usize
    }

    /// 本端这条分支（换过条目的是替换分支）前 `k` 条的名册（预先验过）。
    fn pre(&self, k: usize) -> Roster {
        match self.sub {
            Some(f) if k > f => self.t.branch(f).prefix[k - f - 1].clone(),
            _ => self.t.prefix[k].clone(),
        }
    }

    /// 本端这条分支最多能长到几条。
    fn max_len(&self) -> usize {
        match self.sub {
            Some(f) => f + self.t.branch(f).entries.len(),
            None => self.t.entries.len(),
        }
    }

    /// 本端这条分支第 `n` 条的累积哈希（模型自己算，不读实现的名册）；本端还没长到为 `None`。
    fn local_acc(&self, n: u32) -> Option<[u8; 32]> {
        let n = n as usize;
        if n >= self.cur() {
            return None;
        }
        let r = match self.sub {
            Some(f) if n >= f => &self.t.branch(f).prefix[n - f],
            _ => &self.t.prefix[n + 1],
        };
        r.head().map(|h| h.h)
    }

    /// 不变量 6：模型算的「应当冻结」——报来时就判了分叉，或者本端长过了某个检查点、那一位的累积哈希和报的不一样。
    fn expect_frozen(&self) -> bool {
        self.forked || self.checks.iter().any(|c| self.local_acc(c.n).is_some_and(|h| h != c.h))
    }

    /// 影子重放补到前 `k` 条（Hub 重新送本端已有的条目，seq 从 1 起）。
    fn replay_to(&mut self, k: usize) {
        let have = match &self.s.resync {
            Some(rs) if (rs.len() as usize) < k => rs.len() as usize,
            _ => return,
        };
        if self.real {
            self.feed(have, k, have as i64 + 1);
            return;
        }
        // `on_roster` 影子分支，条目合法、不分叉时做的事（一次补到 k 条：中间各条的 `caught_up_with` 用的是同一时刻）
        let pre = self.pre(k);
        self.with(|s, e| {
            s.roster_seq = s.roster_seq.max(k as i64);
            s.resync = Some(pre);
            // 冻结了影子重放就不再算追上（`on_roster` 影子分支的 `resync_done`）
            if k >= s.roster.len() as usize && s.frozen.is_none() {
                s.resync = None;
            }
            if s.welcomed && s.roster_seq >= s.roster_target {
                s.initial_replay_done = true;
            }
            if s.resync.is_none() {
                s.high_water(e);
            }
            let _ = s.caught_up_with(false, e);
            s.changes += 1;
        });
    }

    /// 名册（不在影子重放时）长到 `k` 条，名册会话的 seq 接着已读到的往下排。
    fn grow_to(&mut self, k: usize) {
        assert!(self.s.resync.is_none());
        let cur = self.cur();
        if k <= cur {
            return;
        }
        let seq0 = self.s.roster_seq + 1;
        if self.real {
            self.feed(cur, k, seq0);
            return;
        }
        // `on_roster` 正常分支，条目合法时做的事：换上前缀名册，收尾和 `on_roster` 共用（核对检查点、高水位、追平判定）
        let pre = self.pre(k);
        self.with(|s, e| {
            s.roster = pre;
            s.roster_seq = s.roster_seq.max(seq0 + (k - cur) as i64 - 1);
            s.after_apply(e);
        });
    }

    /// 名册会话里接着来 [`JUNK`] 条不生效的消息（影子分支、正常分支都一样：只推高已读到的 seq）。
    fn skip(&mut self) {
        let seq0 = self.s.roster_seq + 1;
        if self.real {
            let t = self.t;
            for j in 0..JUNK {
                let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq: seq0 + j, cseq: seq0 + j, from: "mac", body: t.junk.bytes() };
                self.with(|s, e| {
                    let _ = s.on_roster(&m, e);
                });
            }
            return;
        }
        // `on_roster` 两个分支里条目不生效（`RosterSkip`）时做的事：正常分支走共用的收尾，影子分支照它自己的收尾
        self.with(|s, e| {
            s.roster_seq = s.roster_seq.max(seq0 + JUNK - 1);
            if s.resync.is_none() {
                s.after_apply(e);
                return;
            }
            if s.welcomed && s.roster_seq >= s.roster_target {
                s.initial_replay_done = true;
            }
            let _ = s.caught_up_with(false, e);
            s.changes += 1;
        });
    }

    /// 逐条喂本端这条分支（换过条目的是替换分支）的真条目：第 from+1 到第 to 条，seq 从 `seq0` 起。
    fn feed(&mut self, from: usize, to: usize, seq0: i64) {
        let (t, sub) = (self.t, self.sub);
        for j in from..to {
            let entry = match sub {
                Some(f) if j >= f => &t.branch(f).entries[j - f],
                _ => &t.entries[j],
            };
            let seq = seq0 + (j - from) as i64;
            let m = Incoming { conv: DEFAULT_ROSTER_CONV, seq, cseq: seq, from: "mac", body: entry.bytes() };
            self.with(|s, e| {
                let _ = s.on_roster(&m, e);
            });
        }
    }

    /// mac 经握手入口报名册头 `head`。断言不变量 2 第一句：同一个位置上一次报来时的本端条数和现在一样、其后放弃过（从上一次
    /// 报来起名册没长），再报不重新等。
    fn report(&mut self, head: Head, what: &dyn Fn() -> String) {
        let cur = self.s.roster.len();
        let again = self.given_up.contains(&(head.n, cur));
        self.behind = false;
        let t = self.t;
        let st = self.with(|s, e| s.note_peer_head(&t.mac, head, e));
        if st == Some(HeadStatus::Forked) {
            self.forked = true;
        }
        if st == Some(HeadStatus::Ahead) {
            self.checks.push(head);
            self.pending.push((head.n, cur));
            self.bound = self.bound.max((u64::from(head.n) + 1).min(u64::from(cur) + SLACK as u64));
        }
        if again {
            self.stats.rereports += 1;
            assert!(!self.behind, "{}：从上一次报来起名册没长，放弃过的名册头 n={} 再报又重新等了（不变量 2）", what(), head.n);
        }
        // 在册 device 报的、报来那一刻不超过本端条数 + 16 的，受不变量 1 保护
        if cur > 0 && u64::from(head.n) < u64::from(cur) + SLACK as u64 && u64::from(head.n) + 1 > self.protected {
            self.protected = u64::from(head.n) + 1;
            self.protected_head = Some(head);
        }
        self.last = Some(head);
    }

    /// 投第 `i` 封信：照 `MemberSession` 收件的开头那一道（没冻结、追平了）和第 6 步（[`SharedInner::envelope_head`]）。
    /// 第 2–5 步（解析、签名者、验签、权限）对 mac 发给本端节点的信都过；`wait_known` 不建模（Hub 可以在拒收以后再投）。
    /// 「处理」指第 6 步判为比本端新（`Ahead`）：没追平（稍后重试）、离谱（拒收）、本端已有（`Known`）都不算。
    ///
    /// 断言（「同一封信只按第一次处理记」）：
    /// - 性质 1：这封信记过一段（发过 `RosterBehind`）以后再投，在不在窗口里都不再发；
    /// - 性质 2：第一次处理时名册头在本端 + 16 以内的，记了账（`max(ahead_n, withheld_n)` 不低于 `n + 1`），是真名册的受
    ///   不变量 1 保护（拦到那一条真的到），`ctr` 比之前处理过的小也一样（乱序来的）；
    /// - 新信照常记：`ctr` 比之前处理过的都大的信第一次处理，名册头超出窗口的也记了账（封顶到本端 + 16）；
    /// - 第一次处理时在窗口外、没发过 `RosterBehind` 的信，此刻名册头落进本端 + 16 以内，又是水位挡下的（模型按规范推，不读
    ///   实现的表）或者投之前不在按签名者的表里（表满没进表、被丢掉的，读实现的表）：拿不准，按没处理记，记了账、是真名册的
    ///   同样受保护；
    /// - 不变量 2 第一句：同一个位置上一次报来时的本端条数和现在一样、其后放弃过（从上一次报来起名册没长），不重新等。
    fn deliver(&mut self, i: usize, what: &dyn Fn() -> String) {
        let cur = self.s.roster.len();
        let env = self.envs[i];
        let key = EnvHeadKey { signer: self.t.mac, ctr: env.ctr, head: env.head };
        let again = self.given_up.contains(&(env.head.n, cur));
        // 投之前在不在按签名者的表里（读实现的表）：在窗口内的投递不进表、也不会把自己挤出去，投完和投之前一样
        let in_far = self.s.env_seen.get(&self.t.mac).is_some_and(|s| s.far.iter().any(|f| f.ctr == env.ctr && f.head == env.head));
        self.behind = false;
        let v = self.with(|s, e| {
            s.poll_timers(e);
            if !s.envelope_ready(e) {
                return None;
            }
            let now = s.now();
            let v = s.envelope_head(key, true, now, "n/node/cmd", 0, e);
            if v == EnvHead::Forked {
                // 照 `MemberSession`：device 的信判出分叉，按分叉冻结
                s.fork_freeze(format!("env ctr={}", key.ctr), e);
            }
            Some(v)
        });
        if v == Some(EnvHead::Forked) {
            self.forked = true;
        }
        if v != Some(EnvHead::Ahead) {
            return;
        }
        self.checks.push(env.head);
        let n1 = u64::from(env.head.n) + 1;
        let cap = u64::from(cur) + SLACK as u64;
        let (inside, claim) = (n1 <= cap, n1.min(cap));
        let fresh = env.first.is_none();
        let newest = env.ctr > self.seen_ctr;
        // 第一次处理时在窗口外、没记账（没发过 `RosterBehind`），此刻落进窗口：水位挡下的（模型推的，不读表），或者不在表里的
        // （表满没进表、被丢掉，读实现的表），拿不准，按没处理记
        let first_far = env.first.is_some_and(|f| n1 > u64::from(f) + SLACK as u64);
        let late = !fresh && !env.spent && inside && first_far && (env.skipped || !in_far);
        if fresh {
            self.envs[i].first = Some(cur);
            self.seen_ctr = self.seen_ctr.max(env.ctr);
            if !inside {
                if env.ctr <= self.far_top {
                    self.envs[i].skipped = true;
                } else {
                    self.far_top = env.ctr;
                }
            }
        }
        if env.spent {
            if inside {
                self.stats.spent_inside += 1;
            } else {
                self.stats.spent_far += 1;
            }
            assert!(
                !self.behind,
                "{}：同一封信（ctr={}，名册头 n={}，第一次处理时本端 {:?} 条）记过一段，此刻本端 {cur} 条再投又记了一段（性质 1）",
                what(),
                env.ctr,
                env.head.n,
                env.first
            );
        } else if fresh || inside {
            self.bound = self.bound.max(claim);
        }
        if self.behind {
            self.envs[i].spent = true;
        }
        if fresh && (inside || newest) {
            let kept = self.s.ahead_n.max(self.s.withheld_n);
            assert!(
                kept >= claim,
                "{}：从没处理过的信（ctr={}，名册头 n={}，本端 {cur} 条，{}）没记账：max(ahead_n, withheld_n)={kept} < {claim}",
                what(),
                env.ctr,
                env.head.n,
                if inside { "在窗口内，性质 2" } else { "超出窗口、ctr 比之前处理过的都大，新信照常记" }
            );
            self.pending.push((env.head.n, cur));
            if !inside {
                self.stats.fresh_far += 1;
            }
        }
        if late {
            let kept = self.s.ahead_n.max(self.s.withheld_n);
            assert!(
                kept >= n1,
                "{}：第一次处理时在窗口外、没记账的信（ctr={}，名册头 n={}，第一次处理时本端 {:?} 条，{}）此刻本端 {cur} 条、\
                 落进窗口，再投没记账：max(ahead_n, withheld_n)={kept} < {n1}",
                what(),
                env.ctr,
                env.head.n,
                env.first,
                if env.skipped { "被水位挡下" } else { "投之前不在表里" }
            );
            self.pending.push((env.head.n, cur));
            self.stats.late_inside += 1;
        }
        if again {
            self.stats.rereports += 1;
            assert!(!self.behind, "{}：从上一次报来起名册没长，放弃过的名册头 n={} 经信封再报又重新等了（不变量 2）", what(), env.head.n);
        }
        // 第一次处理时落在本端 + 16 以内（或者上面 `late` 那样按没处理记的）、哈希是真名册的，和握手入口一样受不变量 1 保护
        // （性质 2）
        if (fresh || late) && inside && self.t.prefix.get(env.head.n as usize + 1).and_then(Roster::head).is_some_and(|h| h == env.head) {
            if n1 > self.protected {
                self.protected_head = Some(env.head);
            }
            self.protected = self.protected.max(n1);
            if fresh && !newest {
                self.stats.reordered += 1;
            }
        }
    }

    fn head_at(&self, n: u32) -> Head {
        let h = self.t.prefix.get(n as usize + 1).and_then(Roster::head).map_or([7; 32], |hd| hd.h);
        Head { n, h }
    }

    fn step(&mut self, ev: Ev, what: &dyn Fn() -> String) {
        let ahead0 = self.s.ahead_n;
        self.step_inner(ev, what);
        if matches!(ev, Ev::Down | Ev::Wel0 | Ev::WelL | Ev::WelHigh | Ev::Up)
            && let Some(t) = self.timer.as_mut()
        {
            t.1 = true;
        }
        if ahead0 == 0 && self.s.ahead_n > 0 {
            self.timer = Some((self.off.load(Ordering::SeqCst), false));
        }
    }

    fn step_inner(&mut self, ev: Ev, what: &dyn Fn() -> String) {
        let cur = self.cur();
        let l = cur as i64;
        match ev {
            Ev::Down => self.down(),
            Ev::Wel0 => self.reconnect(Some(0)),
            Ev::WelL => self.reconnect(Some(l)),
            Ev::WelHigh => self.reconnect(Some(l + 20)),
            Ev::Up => self.reconnect(None),
            Ev::Stored => self.hub(HubLinkEvent::Welcome { session: STORED, heads: heads(l + 20) }),
            Ev::Cursor => self.hub(HubLinkEvent::CursorAhead { conv: DEFAULT_ROSTER_CONV.to_owned() }),
            Ev::Replay => self.replay_to(cur),
            Ev::ReplayPart => self.replay_to(cur.min(2)),
            Ev::Head(x) => {
                let head = self.head_at(cur as u32 + x);
                self.report(head, what);
            }
            Ev::Again => {
                if let Some(h) = self.last {
                    self.report(h, what);
                }
            }
            Ev::Grow => {
                if self.s.resync.is_none() && cur < self.max_len() {
                    self.grow_to(cur + 1);
                }
            }
            Ev::Sub => {
                if self.s.resync.is_none() && self.sub.is_none() && cur < self.t.entries.len() {
                    self.sub = Some(cur);
                    self.stats.subbed += 1;
                    self.grow_to(cur + 1);
                }
            }
            Ev::Skip => self.skip(),
            Ev::Wait => {
                self.off.fetch_add(ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
            }
            Ev::WaitT => {
                self.off.fetch_add(601, Ordering::SeqCst);
            }
            Ev::Half => {
                self.off.fetch_add(61, Ordering::SeqCst);
            }
            Ev::Env(x) | Ev::Old(x) => {
                let head = self.head_at(cur as u32 + x);
                let ctr = if matches!(ev, Ev::Env(_)) {
                    self.next_hi += 1;
                    self.next_hi - 1
                } else {
                    self.next_lo -= 1;
                    self.next_lo + 1
                };
                self.envs.push(Env { ctr, head, first: None, spent: false, skipped: false });
                self.deliver(self.envs.len() - 1, what);
            }
            Ev::Redeliver => {
                if !self.envs.is_empty() {
                    self.deliver(self.envs.len() - 1, what);
                }
            }
            Ev::ReAt(i) => {
                if i < self.envs.len() {
                    self.deliver(i, what);
                }
            }
        }
    }

    /// 每一步都读一次状态（Link 每秒读一次，到点的放弃这时发生），断言不变量 1、2 的上界和第二句、3、4、5、6。
    fn check(&mut self, what: &dyn Fn() -> String) {
        let open = self.open();
        if let Some(v) = self.violation.take() {
            panic!("{}：{v}", what());
        }
        // 不变量 6：冻结与否和模型算的一样；冻结了其余断言不再做
        let (frozen, expect) = (self.s.frozen.is_some(), self.expect_frozen());
        assert_eq!(
            frozen,
            expect,
            "{}：冻结={frozen}，模型算的应当冻结={expect}（检查点 {:?}，换的位置 {:?}，本端 {} 条，冻结证据 {:?}）",
            what(),
            self.checks.iter().map(|c| c.n).collect::<Vec<_>>(),
            self.sub,
            self.cur(),
            self.s.frozen
        );
        if frozen {
            return;
        }
        let len = u64::from(self.s.roster.len());
        if self.protected > len {
            self.stats.protected += 1;
            assert!(!open, "{}：真名册头（声称 {} 条）被抹掉，握手放行了", what(), self.protected);
            let kept = self.s.ahead_n.max(self.s.withheld_n);
            assert!(kept >= self.protected, "{}：真名册头（声称 {} 条）被调低到 {kept}", what(), self.protected);
        } else if let Some(h) = self.protected_head {
            // 不变量 1 加强：按条数到了的，必须按哈希也到了（没冻结的前提下）
            assert_eq!(self.local_acc(h.n), Some(h.h), "{}：真名册头（第 {} 条）按条数到了，哈希对不上却没冻结", what(), h.n);
        }
        assert!(self.s.withheld_n >= self.withheld, "{}：withheld_n 从 {} 降到 {}", what(), self.withheld, self.s.withheld_n);
        self.withheld = self.s.withheld_n;
        // 上界 B：拦握手、落后都不超过记过账的报头允许的最大值（同一封信不管投多少次只记一段）
        assert!(
            self.s.ahead_n <= self.bound && self.s.withheld_n <= self.bound,
            "{}：报头上界 {}，ahead_n={} withheld_n={}",
            what(),
            self.bound,
            self.s.ahead_n,
            self.s.withheld_n
        );
        // 计时起点 T：从 `ahead_n` 由 0 变正起一直连着、welcome 着，超过 `ROSTER_WAIT` 必须已经放弃或满足
        if self.s.ahead_n == 0 {
            self.timer = None;
        }
        let now = self.off.load(Ordering::SeqCst);
        if let Some((since, false)) = self.timer
            && self.s.home_connected
            && self.s.welcomed
        {
            self.stats.timed += 1;
            assert!(
                now.saturating_sub(since) <= ROSTER_WAIT.as_secs(),
                "{}：从记下名册头起连着等了 {} 秒还没放弃（ahead_n={}）",
                what(),
                now - since,
                self.s.ahead_n
            );
        }
        // 不变量 2 第二句：不在影子重放时，名册长到 withheld_n 就不拦握手
        if self.s.resync.is_none() && len >= self.s.withheld_n {
            let hold = self.hold();
            assert!(!hold, "{}：名册 {len} 条、已经长到放弃时记下的 {} 条，还拦握手", what(), self.s.withheld_n);
            if self.s.withheld_n > 0 {
                self.stats.releases += 1;
            }
        }
    }

    /// 收尾：Hub 老实重连、重放完、等满放弃（仍守 1），名册再长 16 条必须放行、确认。
    fn finish(&mut self, what: &dyn Fn() -> String) {
        self.settle();
        self.check(&|| format!("{}，老实重连、重放完、等满", what()));
        if self.s.frozen.is_none() {
            if self.protected > self.s.roster.len() as u64 {
                assert!(self.hold(), "{}：放弃以后不拦握手", what());
            }
            let cur = self.cur();
            assert!(cur + SLACK <= self.max_len(), "{}：分支不够长（本端 {cur} 条，最多 {} 条）", what(), self.max_len());
            self.grow_to(cur + SLACK);
            self.hub(HubLinkEvent::Welcome { session: self.next, heads: heads((cur + SLACK) as i64) });
            let (frozen, expect) = (self.s.frozen.is_some(), self.expect_frozen());
            assert_eq!(frozen, expect, "{}，收尾：冻结={frozen}，模型算的应当冻结={expect}", what());
        }
        if self.s.frozen.is_some() {
            if !self.forked {
                self.stats.check_frozen += 1;
            }
            return;
        }
        if self.sub.is_some() {
            self.stats.sub_open += 1;
        }
        let (open, confirmed) = (self.open(), self.confirmed());
        assert!(
            open && confirmed,
            "{}：名册从放弃那一刻再长 {SLACK} 条还没放行（withheld_n={}，ahead_n={}）",
            what(),
            self.s.withheld_n,
            self.s.ahead_n
        );
        if let Some(v) = self.violation.take() {
            panic!("{}，收尾：{v}", what());
        }
    }

    /// 清掉存着的 welcome，Hub 老实重连、重放完、等满 `ROSTER_WAIT`（重连重置计时，计时起点 T 不再断言）。
    fn settle(&mut self) {
        self.timer = None;
        self.hub(HubLinkEvent::Down { session: STORED });
        self.down();
        let cur = self.cur();
        self.reconnect(Some(cur as i64));
        self.replay_to(cur);
        self.off.fetch_add(ROSTER_WAIT.as_secs() + 1, Ordering::SeqCst);
    }

    fn snap(&mut self) -> Snap {
        let st = self.with(|s, e| s.roster_state(e));
        let (hold, conf) = (self.hold(), self.confirmed());
        let s = &self.s;
        (st, hold, conf, s.ahead_n, s.withheld_n, s.roster_seq, s.roster_target, s.resync.is_some(), s.effective_len(), s.roster.len())
    }
}

fn heads(h: i64) -> super::link::WelcomeHeads {
    Some([(DEFAULT_ROSTER_CONV.to_owned(), h)].into_iter().collect())
}

/// 跑一个序列（按签名者记的表从 `p` 起）：每步断言，最后收尾。
fn run_with(t: &Truth, l: usize, high: bool, p: Prefill, seq: &[Ev]) -> Stats {
    let mut r = Run::new(t, l, high, false);
    r.prefill(p);
    for (i, ev) in seq.iter().enumerate() {
        let what = || format!("L={l} 高水位={high} 表={p:?} {seq:?} 第 {} 步", i + 1);
        r.step(*ev, &what);
        r.check(&what);
    }
    r.finish(&|| format!("L={l} 高水位={high} 表={p:?} {seq:?}"));
    Stats { seqs: 1, ..r.stats }
}

/// 第 `code` 个长 `len` 的序列（按字母表 `alpha` 进位）。
fn nth(alpha: &[Ev], mut code: usize, len: u32) -> Vec<Ev> {
    (0..len)
        .map(|_| {
            let e = alpha[code % alpha.len()];
            code /= alpha.len();
            e
        })
        .collect()
}

/// 字母表 `alpha` 上长度不超过 `max` 的序列条数。
fn count(alpha: &[Ev], max: u32) -> u64 {
    (0..=max).map(|k| (alpha.len() as u64).pow(k)).sum()
}

/// 一组穷举：字母表、本端条数、有无高水位、最大长度、表的起点。
type Job = (&'static [Ev], usize, bool, u32, Prefill);
/// 一个随机序列线程：种子、条数、本端最多几条、（最短长度，长度跨度）、表的起点要不要随机、字母表。
type RandomJob = (u64, usize, usize, (usize, usize), bool, &'static [Ev]);

/// 固定种子（xorshift64）的随机序列：`n` 条，本端 1–`lmax` 条，长度 `lmin`–`lmin + lspan - 1`，字母表 `alpha`；
/// `prefill` 为真时表的起点也随机（一半空表，满表水位低、高各四分之一）。
fn random(t: &Truth, seed: u64, n: usize, lmax: usize, (lmin, lspan): (usize, usize), prefill: bool, alpha: &[Ev]) -> Stats {
    let mut x = seed;
    let mut rnd = |m: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % m as u64) as usize
    };
    let mut st = Stats::default();
    for _ in 0..n {
        let l = 1 + rnd(lmax);
        let high = rnd(2) == 1;
        let len = lmin + rnd(lspan);
        let p = match if prefill { rnd(4) } else { 3 } {
            0 => Prefill::FullLow,
            1 => Prefill::FullHigh,
            _ => Prefill::Empty,
        };
        let seq: Vec<Ev> = (0..len).map(|_| alpha[rnd(alpha.len())]).collect();
        st = st.sum(run_with(t, l, high, p, &seq));
    }
    st
}

/// 把 `jobs` 每组一个线程穷举到底，再加 `randoms` 个随机序列线程（各给种子），汇总；任何一组挂了原样报出来。
fn sweep(t: &Truth, jobs: &[Job], randoms: &[RandomJob]) -> Stats {
    std::thread::scope(|sc| {
        let mut hs = Vec::new();
        for &(alpha, l, high, max, p) in jobs {
            hs.push(sc.spawn(move || {
                let mut st = Stats::default();
                for len in 0..=max {
                    for code in 0..alpha.len().pow(len) {
                        st = st.sum(run_with(t, l, high, p, &nth(alpha, code, len)));
                    }
                }
                st
            }));
        }
        for &(seed, n, lmax, lens, prefill, alpha) in randoms {
            hs.push(sc.spawn(move || random(t, seed, n, lmax, lens, prefill, alpha)));
        }
        hs.into_iter().map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))).fold(Stats::default(), Stats::sum)
    })
}

/// 第 `k` 个随机线程的种子。
fn seed(k: u64) -> u64 {
    0x1234_5678_9abc_def1u64 ^ (k + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// 三种表的起点。
const PREFILLS: [Prefill; 3] = [Prefill::Empty, Prefill::FullLow, Prefill::FullHigh];

/// 穷举：[`BASE`] 在本端 [`LENS`] 条、有无高水位上，最长 4 个事件的全部序列；[`FOCUS`]、[`TIMER`] 在本端 [`FOCUS_LENS`]
/// 条上，最长 5 个事件的全部序列；[`MULTI`] 在 [`MULTI_JOBS`] 上，最长 [`MULTI_MAX`] 个事件的全部序列；[`SUB`] 在 [`SUB_JOBS`]
/// 上，最长 4 个事件的全部序列；再用固定种子在 [`ALL`] 上跑 [`RANDOM`] 个随机序列（表的起点也随机），在 [`ALL_SUB`] 上跑
/// [`RANDOM_SUB`] 个。各组分线程跑。
#[test]
fn head_invariants_hold_on_short_sequences() {
    let started = Instant::now();
    let t = truth(64);
    let base = LENS.iter().flat_map(|l| [(&BASE[..], *l, false, 4, Prefill::Empty), (&BASE[..], *l, true, 4, Prefill::Empty)]);
    let focus = FOCUS_LENS.iter().flat_map(|l| [(&FOCUS[..], *l, false, 5, Prefill::Empty), (&TIMER[..], *l, false, 5, Prefill::Empty)]);
    let multi = MULTI_JOBS.iter().map(|&(l, p)| (&MULTI[..], l, false, MULTI_MAX, p));
    let sub = SUB_JOBS.iter().map(|&(l, high)| (&SUB[..], l, high, 4, Prefill::Empty));
    let jobs: Vec<Job> = base.chain(focus).chain(multi).chain(sub).collect();
    let mut randoms: Vec<RandomJob> =
        (0..RANDOM_THREADS).map(|k| (seed(k), RANDOM / RANDOM_THREADS as usize, 40, (5, 8), true, &ALL[..])).collect();
    randoms.push((seed(RANDOM_THREADS), RANDOM_SUB, 20, (5, 8), true, &ALL_SUB[..]));
    let total = sweep(&t, &jobs, &randoms);
    let exhaustive: u64 = jobs.iter().map(|j| count(j.0, j.3)).sum();
    assert_eq!(total.seqs, exhaustive + (RANDOM + RANDOM_SUB) as u64);
    // 防空过：每条断言都真的断言到了
    assert!(total.rereports > 0 && total.releases > 0 && total.giveups > 0 && total.protected > 0, "{total:?}");
    assert!(total.spent_far > 0 && total.spent_inside > 0 && total.fresh_far > 0 && total.reordered > 0, "{total:?}");
    assert!(total.late_inside > 0, "{total:?}");
    assert!(total.timed > 0, "{total:?}");
    assert!(total.subbed > 0 && total.check_frozen > 0 && total.sub_open > 0, "{total:?}");
    eprintln!("head_invariants_hold_on_short_sequences：{total:?}，{:.1} 秒", started.elapsed().as_secs_f64());
}

/// 大规模（不进 CI，`--ignored` 手动跑；8 核机器上约一两分钟）：全部本端条数（1、2、3、15、16、17、31）、有无
/// 高水位，[`BASE`] 穷举到长度 4，[`FOCUS`]、[`TIMER`] 到长度 5，[`ALL`] 到长度 3；[`MULTI`] 在本端 1、16、17 条、有无高水位、
/// 三种表的起点上穷举到长度 5；[`SUB`] 在本端 1、2、16、17 条、有无高水位上穷举到长度 5；再加大规模的随机序列（160,000 条，
/// 空表）、100,000 条表的起点随机、长度 5–14 的和 20,000 条带换条目的（[`ALL_SUB`]，本端 1–20 条）。
#[test]
#[ignore = "大规模枚举，手动跑：cargo test -p pa-e2e --lib head_invariants_hold_at_large_scale -- --ignored"]
fn head_invariants_hold_at_large_scale() {
    let started = Instant::now();
    let t = truth(64);
    let mut jobs: Vec<Job> = Vec::new();
    for l in [1usize, 2, 3, 15, 16, 17, 31] {
        for high in [false, true] {
            for (alpha, max) in [(&BASE[..], 4), (&FOCUS[..], 5), (&TIMER[..], 5), (&ALL[..], 3)] {
                jobs.push((alpha, l, high, max, Prefill::Empty));
            }
        }
    }
    for l in [1usize, 16, 17] {
        for high in [false, true] {
            jobs.extend(PREFILLS.map(|p| (&MULTI[..], l, high, 5, p)));
        }
    }
    for l in [1usize, 2, 16, 17] {
        for high in [false, true] {
            jobs.push((&SUB[..], l, high, 5, Prefill::Empty));
        }
    }
    let mut randoms: Vec<RandomJob> = vec![(0x1234_5678_9abc_def1u64, 60_000, 31, (5, 6), false, &ALL[..])];
    randoms.extend(
        (0..2u64).map(|k| (0x0bad_f00d_1234_5678u64 ^ (k + 7).wrapping_mul(0x9e37_79b9_7f4a_7c15), 50_000, 40, (5, 8), false, &ALL[..])),
    );
    randoms.extend(
        (0..4u64).map(|k| (0x5eed_4b4b_0000_0001u64 ^ (k + 3).wrapping_mul(0x9e37_79b9_7f4a_7c15), 25_000, 40, (5, 10), true, &ALL[..])),
    );
    randoms.extend(
        (0..2u64).map(|k| (0x5eed_5b5b_0000_0001u64 ^ (k + 5).wrapping_mul(0x9e37_79b9_7f4a_7c15), 10_000, 20, (5, 8), true, &ALL_SUB[..])),
    );
    let total = sweep(&t, &jobs, &randoms);
    let exhaustive: u64 = jobs.iter().map(|j| count(j.0, j.3)).sum();
    assert_eq!(total.seqs, exhaustive + 280_000);
    assert!(total.spent_far > 0 && total.spent_inside > 0 && total.fresh_far > 0 && total.reordered > 0, "{total:?}");
    assert!(total.late_inside > 0, "{total:?}");
    assert!(total.subbed > 0 && total.check_frozen > 0 && total.sub_open > 0, "{total:?}");
    eprintln!("head_invariants_hold_at_large_scale：{total:?}，{:.1} 秒", started.elapsed().as_secs_f64());
}

/// 注入（克隆预先验过的前缀名册）和逐条喂真条目，每一步看得见的状态一样：覆盖回滚式 welcome 加重放、`CursorAhead` 以后
/// 部分重放再来低 welcome、连着时报真名册头再重放、不生效的消息（正常分支和影子分支）、名册中途变长、同一个名册头再报、
/// 信封入口和重投、乱序来的信和重投更早的信、换条目（检查点在换的位置之前、之上、之后，换完重放替换分支，没人报头的位置被换），
/// 以及收尾里的名册变长。`snap` 里有名册状态，冻结的时刻对不上就会挂。本端 16 条，有无高水位。
#[test]
fn injected_replay_matches_real_feed() {
    let t = truth(16 + 2 * SLACK + 4);
    let scripts: [&[Ev]; 12] = [
        &[Ev::Down, Ev::Head(0), Ev::Wel0, Ev::Replay, Ev::Wait],
        &[Ev::Cursor, Ev::ReplayPart, Ev::Down, Ev::Head(15), Ev::Wel0, Ev::ReplayPart, Ev::Replay, Ev::Wait],
        &[Ev::Wel0, Ev::Head(0), Ev::Replay, Ev::Head(1000), Ev::Wait],
        &[Ev::Skip, Ev::Head(16), Ev::Wait, Ev::Again, Ev::Grow, Ev::Grow, Ev::Again, Ev::Wait],
        &[Ev::Head(0), Ev::Grow, Ev::Wait, Ev::Cursor, Ev::Skip, Ev::ReplayPart, Ev::Skip, Ev::Replay, Ev::Grow],
        &[Ev::WelHigh, Ev::Skip, Ev::Head(15), Ev::Wel0, Ev::Skip, Ev::Replay, Ev::Wait, Ev::Again],
        &[Ev::Skip, Ev::Env(16), Ev::Wait, Ev::Grow, Ev::Redeliver, Ev::Env(17), Ev::Half, Ev::Grow, Ev::Redeliver, Ev::Wait],
        &[Ev::Down, Ev::Env(1000), Ev::Old(0), Ev::Wel0, Ev::Old(15), Ev::Skip, Ev::Replay, Ev::ReAt(0), Ev::Grow, Ev::ReAt(1), Ev::Wait],
        &[Ev::Head(1), Ev::Sub, Ev::Grow, Ev::Grow, Ev::Again],
        &[Ev::Env(1), Ev::Wait, Ev::Sub, Ev::Skip, Ev::Head(0), Ev::Grow, Ev::Redeliver],
        &[Ev::Sub, Ev::Head(0), Ev::Wel0, Ev::Replay, Ev::Grow, Ev::Wait],
        &[Ev::Head(3), Ev::Sub, Ev::Grow, Ev::Skip, Ev::Wait],
    ];
    for high in [false, true] {
        for seq in scripts {
            let (mut fake, mut real) = (Run::new(&t, 16, high, false), Run::new(&t, 16, high, true));
            for (i, ev) in seq.iter().enumerate() {
                let what = || format!("高水位={high} {seq:?} 第 {} 步", i + 1);
                fake.step(*ev, &what);
                real.step(*ev, &what);
                assert_eq!(fake.snap(), real.snap(), "{}", what());
            }
            for r in [&mut fake, &mut real] {
                r.settle();
            }
            assert_eq!(fake.snap(), real.snap(), "高水位={high} {seq:?} 收尾，重放完");
            // 冻结了就到此为止（和 `finish` 一样，不再长）
            if fake.s.frozen.is_none() {
                for r in [&mut fake, &mut real] {
                    let cur = r.cur();
                    r.grow_to(cur + SLACK);
                }
            }
            assert_eq!(fake.snap(), real.snap(), "高水位={high} {seq:?} 收尾");
            assert!(fake.violation.is_none() && real.violation.is_none(), "高水位={high} {seq:?}");
        }
    }
}
