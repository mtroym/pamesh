//! 运行期名册热追平与 `PersonDirectory` 同步（核心实现已收口至 `pamesh_runtime::live_roster`）。

pub use pamesh_runtime::live_roster::{DeferredMountFn, LiveRoster, POLL_EVERY, initial_sync, spawn_pump, sync_persons_from_roster};
