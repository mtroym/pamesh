//! 多网隔离空间（`Space`）：将老令牌网（PAR1）与 PAR2 网络（`NetGenesis`）的认证、在线表、信令、Relay、cseq 与配额彻底隔离。
//!
//! 不变量：
//! - `Space::LegacyToken` 的 SQLite `sender` 列保持裸 `<cid>`，保证对既有 v2 库的零重写兼容；
//! - `Space::Net(g)` 的 SQLite `sender` 列写作 `<net_id>/<cid>`（`is_hub_cid` 禁含 `/`），与老网和其他网络绝不冲突；
//! - 推送给客户端的 `msg` 帧中 `from` 会剥去 `<net_id>/` 前缀，保持线上协议字段整洁。

pub(crate) use pa_proto::id::NetGenesis;
use pa_proto::id::{is_valid_pid, parse_net_prefix};

/// Hub 内连接与资源的隔离空间。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub(crate) enum Space {
    /// 传统共享令牌空间（含 PAR1 `--roster-conv` 成员认证连接与纯令牌连接）。
    #[default]
    LegacyToken,
    /// PAR2 网络空间，按 32 字节创世哈希唯一标识。
    Net(NetGenesis),
}

impl Space {
    /// 若为 PAR2 网络空间，返回 16 位小写 hex `net_id`。
    pub(crate) fn net_id(&self) -> Option<String> {
        match self {
            Space::LegacyToken => None,
            Space::Net(g) => Some(g.net_id()),
        }
    }

    /// 若为 PAR2 网络空间，返回该网名册会话名 `<net_id>/sys/roster`。
    pub(crate) fn roster_conv(&self) -> Option<String> {
        self.net_id().map(|id| format!("{id}/sys/roster"))
    }

    /// 写入 SQLite `senders` / `msgs.sender` 的隔离键。
    pub(crate) fn store_sender(&self, cid: &str) -> String {
        match self {
            Space::LegacyToken => cid.to_owned(),
            Space::Net(g) => format!("{}/{cid}", g.net_id()),
        }
    }

    /// `POST /hub/roster` 落库使用的固定发送方隔离键（不占用任何成员的 `cseq`）。
    pub(crate) fn roster_store_sender(&self) -> String {
        match self {
            Space::LegacyToken => "~roster".to_owned(),
            Space::Net(g) => format!("{}/~roster", g.net_id()),
        }
    }

    /// 将库里存的 `sender` 还原为线上 `msg.from`（PAR2 剥掉 `<net_id>/` 前缀）。
    pub(crate) fn display_sender<'a>(&self, stored: &'a str) -> &'a str {
        match self {
            Space::LegacyToken => stored,
            Space::Net(_) => stored.split_once('/').map_or(stored, |(_, rest)| rest),
        }
    }

    /// 检查 PAR2 网络空间下的会话名是否带有本网 `<net_id>/` 前缀。
    pub(crate) fn owns_conv(&self, conv: &str) -> bool {
        match self {
            Space::LegacyToken => true,
            Space::Net(g) => parse_net_prefix(conv).is_some_and(|(id, rest)| !rest.is_empty() && id == g.net_id()),
        }
    }

    /// 检查 `Kind::Web` 成员在普通 `/hub` 上是否允许访问会话 `conv`：
    /// 仅允许 `w/<pid>/…`（PAR2 须带本网前缀 `<net_id>/w/<pid>/…`；`pid` 须非空且符合 `[a-z0-9._-]{1,24}`）。
    pub(crate) fn allows_web_conv(&self, conv: &str) -> bool {
        let rel = match self {
            Space::LegacyToken => conv,
            Space::Net(g) => match parse_net_prefix(conv) {
                Some((id, rest)) if id == g.net_id() => rest,
                _ => return false,
            },
        };
        let Some(after_w) = rel.strip_prefix("w/") else {
            return false;
        };
        let Some((pid, tail)) = after_w.split_once('/') else {
            return false;
        };
        is_valid_pid(pid) && !tail.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_isolation_and_web_conv_rules() {
        let g = NetGenesis([0xab; 32]);
        let net_id = g.net_id();
        let net = Space::Net(g);
        let leg = Space::LegacyToken;

        assert_eq!(leg.store_sender("mac"), "mac");
        assert_eq!(net.store_sender("mac"), format!("{net_id}/mac"));
        assert_eq!(net.display_sender(&net.store_sender("mac")), "mac");
        assert_eq!(net.roster_store_sender(), format!("{net_id}/~roster"));
        assert_eq!(net.display_sender(&net.roster_store_sender()), "~roster");
        assert_eq!(net.roster_conv().as_deref(), Some(format!("{net_id}/sys/roster").as_str()));

        assert!(net.owns_conv(&format!("{net_id}/n/mac/chat")));
        assert!(!net.owns_conv("n/mac/chat"));
        assert!(!net.owns_conv("0000000000000000/n/mac/chat"));

        // Kind::Web 仅允许 w/<pid>/...
        assert!(leg.allows_web_conv("w/alice/ui"));
        assert!(!leg.allows_web_conv("w/alice/"));
        assert!(!leg.allows_web_conv("w//ui"));
        assert!(!leg.allows_web_conv("w/Alice/ui"));
        assert!(!leg.allows_web_conv("n/mac/term"));
        assert!(!leg.allows_web_conv("sys/roster"));

        assert!(net.allows_web_conv(&format!("{net_id}/w/alice/ui")));
        assert!(!net.allows_web_conv(&format!("{net_id}/w/alice/")));
        assert!(!net.allows_web_conv(&format!("{net_id}/sys/roster")));
        assert!(!net.allows_web_conv("w/alice/ui"));
        assert!(!net.allows_web_conv("0000000000000000/w/alice/ui"));
    }
}
