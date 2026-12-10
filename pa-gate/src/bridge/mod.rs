//! 内部桥接层：把 `pa-client`（信箱、信令、Relay）和 `pa-e2e`（共享名册、独占身份会话）接到 `pa-link` 的 trait 上
//! （一台 Hub 一个 `Signaling`，`docs/specs/link-protocol.md` §4）。
//!
//! 封闭红线：
//! - `relay` / `roster` / `signaling` 严格为 crate 私有，绝不对外暴露任何 `pa_link::*` 类型；
//! - 仅 `hubauth`（[`hubauth::HubKey`] / [`hubauth::member_auth`] / [`hubauth::member_auth_v2`]）在 `pa-gate` 根部导出，
//!   其签名仅使用 `pa_e2e` 与 `pa_client` 句柄类型。

pub(crate) mod hubauth;
pub(crate) mod relay;
pub(crate) mod roster;
pub(crate) mod signaling;

#[cfg(test)]
mod tests;
