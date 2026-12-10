//! 多 Hub 客户端协调器（`ClientSupervisor` reconciler，`docs/specs/e2e.md` §5.2 第 5 条）：
//! 保持「单 [`Client`] = 单 Hub」语义不变，按名册 `hubs` 列表变更动态起停或重建各 Hub 的 [`Client`]，
//! 并对外暴露按 `hub_id` 索引的 [`Client`] 集合供上层（如 `pa-gate` 为每台 Hub 构建独立 `HubSignaling`）。

use std::collections::{BTreeMap, BTreeSet};

use crate::mailbox::{Client, StartError, Streams};
use crate::path::Path;

/// 单台 Hub 的期望连接规格（由名册 `home` / `hubs` 条目映射而来）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubSpec {
    pub hub_id: String,
    pub paths: Vec<Path>,
    pub zone: Option<String>,
    /// 非空时启用 SPKI SHA-256 证书钉（自签 / 私有 CA）；为空时仅信任系统/webpki CA。
    pub spki_pins: Vec<[u8; 32]>,
    pub is_home: bool,
}

/// 一次 [`ClientSupervisor::reconcile`] 的变更摘要。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub added: Vec<String>,
    pub restarted: Vec<String>,
    pub removed: Vec<String>,
}

/// 为指定 [`HubSpec`] 构建并启动对应单 Hub [`Client`] 的工厂回调。
pub type HubFactory = Box<dyn Fn(&HubSpec) -> Result<(Client, Streams), StartError> + Send>;

struct RunningHub {
    spec: HubSpec,
    client: Client,
}

/// 多 Hub `Client` 协调器：每台 Hub 对应唯一一条独立 [`Client`]。
pub struct ClientSupervisor {
    factory: HubFactory,
    running: BTreeMap<String, RunningHub>,
}

impl ClientSupervisor {
    pub fn new(factory: HubFactory) -> Self {
        Self { factory, running: BTreeMap::new() }
    }

    /// 按期望清单 `desired` 对齐运行中的 Hub 客户端：
    /// - 移出清单的 Hub：异步 `close().await` 并移除；
    /// - 规格（地址/证书钉/zone/home 标记）发生变化的 Hub：先 `close().await` 旧实例再按新规格重建；
    /// - 新增的 Hub：直接经 `factory` 启动；
    /// - 未变化的 Hub：保持运行不动。
    ///
    /// 返回 `(变更摘要, 本次新起/重建客户端的 (hub_id, Streams) 列表)`。
    pub async fn reconcile(&mut self, desired: &[HubSpec]) -> Result<(ReconcileReport, Vec<(String, Streams)>), (String, StartError)> {
        let mut report = ReconcileReport::default();
        let mut new_streams = Vec::new();
        let mut wanted = BTreeMap::<String, &HubSpec>::new();
        for spec in desired {
            wanted.insert(spec.hub_id.clone(), spec);
        }
        // 1. 停止并移除不再存在于 desired 中的 Hub
        let to_remove: Vec<String> = self.running.keys().filter(|id| !wanted.contains_key(*id)).cloned().collect();
        for hub_id in to_remove {
            if let Some(r) = self.running.remove(&hub_id) {
                let _ = r.client.close().await;
                report.removed.push(hub_id);
            }
        }
        // 2. 重建规格变化者，启动新增者
        let wanted_ids: BTreeSet<String> = wanted.keys().cloned().collect();
        let mut started_in_batch: Vec<String> = Vec::new();
        for hub_id in wanted_ids {
            let spec = wanted[&hub_id];
            let changed = match self.running.get(&hub_id) {
                Some(cur) if cur.spec == *spec => continue,
                Some(_) => true,
                None => false,
            };
            if changed && let Some(old) = self.running.remove(&hub_id) {
                let _ = old.client.close().await;
            }
            let (client, streams) = match (self.factory)(spec) {
                Ok(pair) => pair,
                Err(e) => {
                    // 第 k 台启动失败时回滚本批次已新起/重建的客户端，避免其 Streams 被丢弃后残留孤儿连接与状态锁
                    drop(new_streams);
                    for started_id in started_in_batch.into_iter().rev() {
                        if let Some(r) = self.running.remove(&started_id) {
                            let _ = r.client.close().await;
                        }
                    }
                    return Err((hub_id, e));
                }
            };
            self.running.insert(hub_id.clone(), RunningHub { spec: spec.clone(), client });
            started_in_batch.push(hub_id.clone());
            new_streams.push((hub_id.clone(), streams));
            if changed {
                report.restarted.push(hub_id);
            } else {
                report.added.push(hub_id);
            }
        }
        Ok((report, new_streams))
    }

    pub fn get(&self, hub_id: &str) -> Option<&Client> {
        self.running.get(hub_id).map(|r| &r.client)
    }

    pub fn spec(&self, hub_id: &str) -> Option<&HubSpec> {
        self.running.get(hub_id).map(|r| &r.spec)
    }

    /// 返回当前全部运行中的 `(HubSpec, Client)` 列表（按 `hub_id` 有序）。
    pub fn clients(&self) -> Vec<(HubSpec, Client)> {
        self.running.values().map(|r| (r.spec.clone(), r.client.clone())).collect()
    }

    pub fn hub_ids(&self) -> Vec<String> {
        self.running.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.running.len()
    }

    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// 唤醒全部运行中的 Hub 客户端（如 VPN / 网络切换后打断退避立即重连）。
    pub fn kick_all(&self) {
        for r in self.running.values() {
            r.client.kick();
        }
    }

    /// 对全部运行中的 Hub 客户端发起刷新重连。
    pub fn reconnect_all(&self) {
        for r in self.running.values() {
            r.client.reconnect();
        }
    }

    /// 依次停机关闭全部 Hub 客户端。
    pub async fn close_all(&mut self) {
        let all = std::mem::take(&mut self.running);
        for (_, r) in all {
            let _ = r.client.close().await;
        }
    }
}

impl Drop for ClientSupervisor {
    fn drop(&mut self) {
        // 兜底非阻塞触发所有运行中 Hub 客户端停机，防止未调用 close_all().await 且外部持有克隆 Client 时残留连接循环
        for r in self.running.values() {
            r.client.close_nowait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::ConnConfig;
    use crate::mailbox::Config;

    fn spec(hub_id: &str) -> HubSpec {
        HubSpec {
            hub_id: hub_id.into(),
            paths: vec![Path::new("h", "ws://127.0.0.1:9/hub").unwrap()],
            zone: None,
            spki_pins: vec![],
            is_home: hub_id == "hub-a",
        }
    }

    #[tokio::test]
    async fn reconcile_rolls_back_batch_on_kth_hub_failure() {
        let dir = std::env::temp_dir().join(format!("pa-sup-rb-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let dir_clone = dir.clone();
        let mut sup = ClientSupervisor::new(Box::new(move |s: &HubSpec| {
            if s.hub_id == "hub-b" {
                return Err(StartError::new("injected kth failure"));
            }
            let conn = ConnConfig { paths: s.paths.clone(), ..Default::default() };
            let mut cfg = Config::new("A", conn);
            cfg.state_path = Some(dir_clone.join(format!("{}.json", s.hub_id)));
            Client::start(cfg)
        }));
        let err = sup.reconcile(&[spec("hub-a"), spec("hub-b")]).await.err().expect("第 2 台 Hub 失败应返回 Err");
        assert_eq!(err.0, "hub-b");
        assert!(sup.is_empty(), "失败批次中先启动的 hub-a 必须回滚并移出 running");

        let (report, streams) = sup.reconcile(&[spec("hub-a")]).await.expect("回滚应释放 hub-a 状态锁，重新拉起必须成功");
        assert_eq!(report.added, vec!["hub-a".to_string()]);
        assert_eq!(streams.len(), 1);
        drop(streams);
        sup.close_all().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
