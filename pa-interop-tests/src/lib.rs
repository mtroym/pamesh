//! 独立 STUN/TURN/WebRTC 互操作测试包。
//!
//! 本包显式位于根 `Cargo.toml` 的 `[workspace].exclude` 中并持有独立 `Cargo.lock`，
//! 仅通过 `pa_hub::embed::Options` 黑盒启停 `pa-hub` 的 STUN/TURN 服务，
//! 交叉验证 `pa-hub` 与 `pa-link`、`rtc`（`rtc-stun` / `rtc-turn`）、`webrtc` 以及 headless Chromium 的协议互操作。
#![forbid(unsafe_code)]
