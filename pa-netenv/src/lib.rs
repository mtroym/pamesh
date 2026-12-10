//! `pa-netenv`：轻量级网络环境与候选过滤原语库。
//!
//! # 职责边界与非目标
//! - **管什么**：跨平台（Linux / Android / macOS / iOS）本机网卡枚举（[`sys::interfaces`]）、IPv6 地址标志
//!   （[`V6Flags`]）、含睡眠单调钟（[`sys::boot_ms`]）、系统路由表与接口限定路由查询（[`sys::default_routes_v4`] /
//!   [`sys::default_iface`] / [`sys::route_iface`] / [`sys::route_iface_scoped`]）、OS 路由/网卡变更监听套接字原语
//!   （`NETLINK_ROUTE` / `PF_ROUTE`），以及候选地址过滤与 host 地址选择（[`filter`]）。
//! - **不管什么**：零异步运行时（不依赖 `tokio`）、零 QUIC / Noise / TLS / 密码学依赖，仅依赖 `std` 与 `libc`；
//!   供 `pa-link` 和不想拉入整棵 `pa-link` 依赖树的独立工具共享复用。
//!
//! # 核心不变量与安全公理
//! - **最小受控 `unsafe`**：仅在 [`sys`] 底层系统调用边界局部 `#[allow(unsafe_code)]`，强制
//!   `#![deny(clippy::undocumented_unsafe_blocks)]` 与 `#![deny(clippy::unwrap_used)]`，所有 `unsafe` 块均附 `// SAFETY:` 说明。
//! - **候选安全过滤**：默认构建严格拒绝回环地址、未指定/组播/链路本地/广播/CGN/RFC 2544 Fake-IP、`::/96`、
//!   IPv6 subnet-router anycast 与 NAT64 嵌私网地址；`Filter::allow_loopback` 仅在 `cfg(test)` 或 `test-hooks` 特性下存在。
//! - **双端可测解析器**：Linux `/proc/net/*` / `NETLINK_ROUTE` 与 macOS `sysctl` / `PF_ROUTE` 纯字节解析器在全平台编译导出，
//!   确保任一平台都能回归验证双端路由与事件解析逻辑。
//!
//! # 模块导航
//! - [`sys`]：系统调用边界（网卡、IPv6 标志、路由查询、单调钟、路由事件套接字）与双端纯解析器；
//! - [`filter`]：地址归一化（[`canonical`]）、候选与发送目的过滤（[`Filter`]）、网卡排除/白名单与 host 选法。

#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::unwrap_used)]

pub mod filter;
pub mod sys;

pub use filter::{
    Class, EXCLUDED_IFACES, Filter, IfClass, TUNNEL_IFACES, allowlisted, canonical, classify_if, excluded, host_class, iface_excluded,
    is_cgnat_v4, is_eui64, is_fake_ip, is_fake_ip_v4, is_local_or_private_ip, is_tunnel_iface, outgoing, pick_bind_if, resolve_bind_if,
    resolve_bind_if_with_allowlist, select_hosts, select_hosts_with_allowlist, special, usable_v4, usable_v4_opts,
    validate_corp_if_allowlist,
};
#[cfg(all(unix, any(test, feature = "test-hooks")))]
pub use sys::mask_prefix;
pub use sys::{
    DrainResult, IfAddr, RouteEvent, V6Flags, boot_ms, current_euid, default_iface, default_routes_v4, interfaces, linux_flags,
    parse_if_inet6, parse_netlink_route_msg, parse_pf_route_msg, parse_proc_route, parse_rt_dump, parse_rt_lookup, parse_rt_lookup_scoped,
    proc_v4_default_iface, proc_v4_route_iface, proc_v4_routes, proc_v6_default_iface, proc_v6_route_iface, proc_v6_routes, route_iface,
    route_iface_scoped,
};
#[cfg(unix)]
pub use sys::{drain_route_socket, open_route_socket};
