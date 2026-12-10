//! `pa-client` — Hub 多路径连接、信箱、独立只读名册连接与 Relay 客户端库。
//!
//! # 职责边界
//! - [`conn`]：单 Hub 多路径探测择优、应用层心跳、可打断退避（[`conn::Conn::kick`] / [`conn::Conn::reconnect`]）与 `SelectedPath` 广播；
//! - [`mailbox`]：单 Hub `/hub` 信箱状态机（落盘出箱、`cseq` 对齐、游标续收、`sys_queue` 高优车道纵深防御、Link `who`/`sig`）；
//! - [`roster_conn`]：独立只读 `/hub?mode=roster` 连接，跟随主连接 `SelectedPath`、用 `pa/hub-auth/v2` 认证并支持多凭据故障轮换；
//! - [`supervisor`]：[`supervisor::ClientSupervisor`] reconciler，保持「单 `Client` = 单 Hub」并按名册 `hubs` 动态起停各 Hub 客户端；
//! - [`auth`] / [`relay`]：PAR1/PAR2 成员认证、SPKI SHA-256 证书钉与 `/relay` 二进制隧道拨号。
//!
//! # 核心不变量与安全公理
//! - **PAR2 严禁静默纯令牌回退**：[`auth::MemberAuth::new_par2`] 模式下，无论探测、403、503 或 4401 绝不回退 `plain()`；
//! - **证书钉强校验**：配置 SPKI 证书钉（[`tls_with_spki_pins`]）时常数时间比对叶证书 SPKI SHA-256，无钉时仅信任系统/webpki CA；
//! - **令牌不泄露**：[`Token`] 永不出现在 `Debug`、事件或错误串中；默认禁止在非回环明文 `ws://` 上携带凭据；
//! - **单 Hub 边界**：[`mailbox::Client`] 永远只管理单台 Hub，跨 Hub 选择与信令聚合绝不放入本 crate。
//!
//! # 权威契约
//! - 协议见 `docs/specs/hub-protocol.md`；名册同步、成员认证和证书钉见 `docs/specs/e2e.md` §4。

pub mod auth;
pub mod conn;
mod dial;
pub mod mailbox;
mod path;
pub mod relay;
pub mod roster_conn;
pub mod supervisor;
mod tls;

pub use dial::{DialError, tls_with_roots};
pub use pa_proto as proto;
pub use path::{Path, PathError, Token};
pub use roster_conn::{RosterConn, RosterConnConfig, RosterCred, RosterEvent};
pub use supervisor::{ClientSupervisor, HubFactory, HubSpec, ReconcileReport};
pub use tls::{cert_spki_sha256, tls_with_spki_pins};
pub use tokio_rustls::rustls;
