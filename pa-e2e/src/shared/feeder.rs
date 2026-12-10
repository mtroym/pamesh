//! 名册喂入方存活凭据：收件循环（节点守护进程的热追平泵、网页网关的名册泵等）拿一份 [`FeederGuard`]，
//! 每轮 [`FeederGuard::beat`]；凭据全部没了（退出、panic、被 abort）或超过阈值没推进，[`SharedRoster`] 立即按
//! [`crate::RosterState::HomeUnreachable`] 上报，Link 和本机动作判定都看得到，不再等 10 分钟失联计时。
//!
//! 分角色（[`FeederRole`]）：收件循环和单独喂连接事件的泵（节点守护进程的连接事件泵）各拿各的，分开记存活和
//! 进度，拿过凭据的角色里任何一个停了都报 `HomeUnreachable`。连接事件泵停了，`Down` 进不来，名册会一直当连着。

use std::sync::Arc;
use std::time::Duration;

use crate::session_types::Error;

use super::SharedRoster;

/// 名册喂入方的角色。各角色分开记存活凭据和进度：一个角色的定时进度不能替另一个作保（节点守护进程的连接事件泵
/// 空闲时也定时报进度，合在一起记的话，收件泵退出或卡住会被它盖住）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeederRole {
    /// 收件循环：名册会话的条目由它喂（节点守护进程的热追平泵、网页网关的名册泵；网页网关同一个任务也喂连接事件，只拿这一种）。
    Inbox = 0,
    /// 单独喂连接事件（welcome、`Up` / `Down` / `AllFailed`）的泵：节点守护进程的连接事件泵。一份共享名册同一时刻只能有一个
    /// （见 [`SharedRoster::link_events_guard`]）。
    LinkEvents = 1,
}

/// 名册喂入方存活凭据：在喂入循环开始前**同步**拿（随循环的 future 一起被丢掉也算退出），每轮调 [`FeederGuard::beat`]，
/// 循环结束随 drop 归还。拿过凭据的网，名册新鲜度从此取决于喂入方：拿过凭据的角色（[`FeederRole`]）里有一个没有存活凭据、
/// 或超过 [`super::FEEDER_STALL_AFTER`]（可用 [`SharedRoster::set_feeder_stall_after`] 调）没推进，就报 `HomeUnreachable`；
/// 推进恢复（新凭据或再次 `beat`）后回到底层状态。
#[must_use = "凭据一丢掉就算喂入方退出了"]
pub struct FeederGuard {
    shared: Arc<SharedRoster>,
    role: FeederRole,
}

impl std::fmt::Debug for FeederGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeederGuard").field("net_id", &self.shared.genesis().net_id()).field("role", &self.role).finish_non_exhaustive()
    }
}

impl SharedRoster {
    /// 登记一个收件循环（[`FeederRole::Inbox`]）并返回它的存活凭据（锁中毒返回 [`Error::Poisoned`]）。
    pub fn feeder_guard(self: &Arc<Self>) -> Result<FeederGuard, Error> {
        self.attach_feeder(FeederRole::Inbox, false)
    }

    /// 登记单独喂连接事件的泵（[`FeederRole::LinkEvents`]）并返回它的存活凭据。一份共享名册同一时刻只能有一个：
    /// 会话号是各个 pa-client 自己从 1 编的，两条信箱连接喂同一份名册会把对方的会话当成自己的（`Down(1)` 断掉的是另一条
    /// 连接的会话 1）。已经有一个活着的凭据时返回 [`Error::FeederTaken`]，名册和原来那个喂入方都不受影响（不冻结）；
    /// 原来那个没了以后可以再拿。锁中毒返回 [`Error::Poisoned`]。
    pub fn link_events_guard(self: &Arc<Self>) -> Result<FeederGuard, Error> {
        self.attach_feeder(FeederRole::LinkEvents, true)
    }

    fn attach_feeder(self: &Arc<Self>, role: FeederRole, exclusive: bool) -> Result<FeederGuard, Error> {
        let mut evs = Vec::new();
        let ok = {
            let mut g = self.lock_inner()?;
            let ok = g.feeder_attach(role, exclusive, &mut |ev| evs.push(ev));
            self.sync_changes(&g);
            ok
        };
        self.dispatch_events(evs);
        if !ok {
            return Err(Error::FeederTaken);
        }
        Ok(FeederGuard { shared: self.clone(), role })
    }

    /// 喂入方最近一次推进距今多久：拿过凭据的角色里最久没推进的那个（没登记过喂入方或锁中毒返回 `None`，诊断用）。
    pub fn feeder_idle(&self) -> Option<Duration> {
        let g = self.inner.lock().ok()?;
        g.feeder.idle()
    }
}

impl FeederGuard {
    /// 喂入方推进了一次（收件循环每轮调，含空转的定时器轮）；锁中毒返回 [`Error::Poisoned`]，喂入方应退出。
    pub fn beat(&self) -> Result<(), Error> {
        let mut evs = Vec::new();
        {
            let mut g = self.shared.lock_inner()?;
            g.feeder_beat(self.role, &mut |ev| evs.push(ev));
            self.shared.sync_changes(&g);
        }
        self.shared.dispatch_events(evs);
        Ok(())
    }

    pub fn shared(&self) -> &Arc<SharedRoster> {
        &self.shared
    }

    pub fn role(&self) -> FeederRole {
        self.role
    }
}

impl Drop for FeederGuard {
    fn drop(&mut self) {
        let mut evs = Vec::new();
        if let Ok(mut g) = self.shared.inner.lock() {
            g.feeder_detach(self.role, &mut |ev| evs.push(ev));
            self.shared.sync_changes(&g);
        }
        // 正在 panic 时不调外部回调（回调再 panic 会直接 abort）；状态已经记上，Link 的每秒检查会看到
        if !std::thread::panicking() {
            self.shared.dispatch_events(evs);
        }
    }
}
