//! STUN 解析策略单测：用假 DNS、假路由和暂停时钟覆盖显式列表禁公共回退、超时、禁用与默认空配置。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pa_link::direct::srflx::{FALLBACK_STUN_SERVERS, StunFallbackPolicy};
use pa_link::testkit::{FakeNetEnv, if_addr};

use crate::types::{
    DEFAULT_LINK_STUN_SPECS, STUN_RESOLVE_TIMEOUT, StunListIntent, resolve_stun_servers, resolve_stun_servers_with_timeout,
};

fn sa(s: &str) -> SocketAddr {
    s.parse().expect("socket addr")
}

fn cloudflare_pair() -> Vec<SocketAddr> {
    FALLBACK_STUN_SERVERS.to_vec()
}

fn mock_env() -> Arc<FakeNetEnv> {
    let env = FakeNetEnv::new(vec![if_addr("en0", "192.168.1.5"), if_addr("utun4", "10.9.0.2")]);
    env.set_routes(Some("en0"), Some("en0"), vec![("30.0.0.0".parse().unwrap(), 8, "utun4")]);
    env
}

fn fake_lookup(host: &str) -> io::Result<Vec<SocketAddr>> {
    match host {
        "failed.example:3478" => Err(io::Error::other("dns error")),
        "empty.example:3478" => Ok(Vec::new()),
        "fake.example:3478" => Ok(vec![sa("198.18.0.25:3478")]),
        "vpn.example:3478" => Ok(vec![sa("30.1.2.3:3478")]),
        "good.example:3478" => Ok(vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478")]),
        other => panic!("unexpected host {other}"),
    }
}

/// 走 `resolve_stun_servers_with_timeout` 同一套判定，但把解析动作换成假 DNS + 假路由。
async fn resolve_mock_with_intent(specs: &[String], intent: StunListIntent) -> Vec<SocketAddr> {
    let env = mock_env();
    resolve_stun_servers_with_timeout(
        specs,
        intent,
        STUN_RESOLVE_TIMEOUT,
        &FALLBACK_STUN_SERVERS,
        move |own_specs, fallback, allow_fallback| {
            let env = env.clone();
            async move {
                let refs: Vec<&str> = own_specs.iter().map(String::as_str).collect();
                let policy = if allow_fallback { StunFallbackPolicy::Allow } else { StunFallbackPolicy::Forbid };
                pa_link::direct::srflx::resolve_stun_with_policy(&refs, &*env, &fallback, policy, fake_lookup)
            }
        },
    )
    .await
}

async fn resolve_mock(specs: &[String]) -> Vec<SocketAddr> {
    resolve_mock_with_intent(specs, StunListIntent::from_specs(specs)).await
}

#[test]
fn stun_list_intent_from_specs_distinguishes_default_none_and_explicit() {
    assert_eq!(StunListIntent::from_specs(&[]), StunListIntent::Default);
    assert_eq!(StunListIntent::from_specs(&[" ".to_owned(), String::new()]), StunListIntent::Default);
    assert_eq!(StunListIntent::from_specs(&["none".to_owned(), " NONE ".to_owned()]), StunListIntent::Disabled);
    assert_eq!(StunListIntent::from_specs(&["none".to_owned(), "192.0.2.10:3478".to_owned()]), StunListIntent::Explicit);
    assert_eq!(StunListIntent::from_specs(&["stun.example:3478".to_owned()]), StunListIntent::Explicit);
}

#[tokio::test]
async fn explicit_stun_list_never_falls_back_to_public_cloudflare() {
    let specs = vec![
        "failed.example:3478".to_owned(),
        "good.example:3478".to_owned(),
        "empty.example:3478".to_owned(),
        "fake.example:3478".to_owned(),
        "vpn.example:3478".to_owned(),
        "203.0.113.77:3478".to_owned(),
    ];
    let got = resolve_mock(&specs).await;
    assert_eq!(got, vec![sa("198.51.100.55:3478"), sa("[2001:db8::55]:3478"), sa("203.0.113.77:3478")], "合法自建地址不能缺");
    for public in &FALLBACK_STUN_SERVERS {
        assert!(!got.contains(public), "显式列表不得出现公共 Cloudflare 地址：{got:?}");
    }

    // 单项失败。
    assert!(resolve_mock(&["failed.example:3478".to_owned()]).await.is_empty());
    // 空结果、fake-ip、分流路由。
    for spec in ["empty.example:3478", "fake.example:3478", "vpn.example:3478"] {
        let got = resolve_mock(&[spec.to_owned()]).await;
        assert!(got.is_empty(), "{spec} 应返回空：{got:?}");
    }
}

#[tokio::test]
async fn default_literals_share_the_eight_address_cap_with_roster_entries() {
    for n in [6, 7, 8] {
        let roster = (1..=n).map(|i| format!("192.0.2.{i}:3478")).collect::<Vec<_>>();
        let mut specs = vec![roster.join(", "), roster[0].clone()];
        specs.extend(DEFAULT_LINK_STUN_SPECS.iter().map(ToString::to_string));
        let got = resolve_mock_with_intent(&specs, StunListIntent::Default).await;
        let mut expected = roster.iter().map(|s| sa(s)).collect::<Vec<_>>();
        expected.extend_from_slice(&FALLBACK_STUN_SERVERS[..8 - n]);
        assert_eq!(got, expected);
    }
}

#[tokio::test]
async fn resolve_stun_servers_empty_default_none_and_literals() {
    // 空配置默认路径：内置 Cloudflare 这一对（允许默认兜底）。
    let default = resolve_stun_servers(&[]).await;
    assert_eq!(default, cloudflare_pair(), "空列表默认使用 Cloudflare 公共 STUN");
    assert_eq!(resolve_stun_servers(&["  ".to_owned(), String::new()]).await, cloudflare_pair(), "全空白按空配置处理");

    // ["none"] 大小写、空白、重复均关闭 STUN。
    for specs in [
        vec!["none".to_owned()],
        vec![" NONE ".to_owned()],
        vec!["none".to_owned(), "none".to_owned()],
        vec!["  ".to_owned(), "None".to_owned()],
    ] {
        assert!(resolve_stun_servers(&specs).await.is_empty(), "{specs:?} 应关闭 STUN");
    }

    // 显式字面量列表：只返回所列地址，不附加 Cloudflare 兜底。
    let only_custom = resolve_stun_servers(&["203.0.113.77:3478".to_owned(), "198.51.100.55:3478".to_owned()]).await;
    assert_eq!(only_custom, vec![sa("203.0.113.77:3478"), sa("198.51.100.55:3478")]);
    assert!(only_custom.iter().all(|a| !FALLBACK_STUN_SERVERS.contains(a)));

    // 混入 none 仍按显式禁回退处理。
    let mixed_none = resolve_stun_servers(&["none".to_owned(), "203.0.113.77:3478".to_owned()]).await;
    assert_eq!(mixed_none, vec![sa("203.0.113.77:3478")]);
}

#[tokio::test(start_paused = true)]
async fn explicit_stun_timeout_and_empty_result_return_empty_while_default_timeout_falls_back() {
    let explicit = vec!["stun.example:3478".to_owned()];

    // 显式列表：解析挂住，4 秒超时后返回空，不回退公共地址。
    let timed_out = resolve_stun_servers_with_timeout(
        &explicit,
        StunListIntent::Explicit,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        |_specs, fallback, allow| async move {
            assert!(fallback.is_empty(), "显式意图不得拿到兜底列表");
            assert!(!allow);
            tokio::time::sleep(Duration::from_secs(30)).await;
            vec![sa("203.0.113.99:3478")]
        },
    )
    .await;
    assert!(timed_out.is_empty(), "显式列表超时应返回空：{timed_out:?}");

    // 显式列表：解析及时完成但结果为空 -> 空，不回退。
    let empty = resolve_stun_servers_with_timeout(
        &explicit,
        StunListIntent::Explicit,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        |_specs, fallback, allow| async move {
            assert!(fallback.is_empty());
            assert!(!allow);
            Vec::new()
        },
    )
    .await;
    assert!(empty.is_empty());

    // 默认空配置：解析器收到默认列表与允许兜底；超时后按既有契约回落到 Cloudflare 这一对。
    let default_got = resolve_stun_servers_with_timeout(
        &[],
        StunListIntent::Default,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        |specs, fallback, allow| async move {
            assert_eq!(specs, DEFAULT_LINK_STUN_SPECS.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
            assert_eq!(fallback, FALLBACK_STUN_SERVERS.to_vec());
            assert!(allow);
            tokio::time::sleep(Duration::from_secs(30)).await;
            vec![sa("203.0.113.99:3478")]
        },
    )
    .await;
    assert_eq!(default_got, cloudflare_pair());
}

#[tokio::test(start_paused = true)]
async fn daemon_style_default_effective_list_preserves_fallback_on_timeout_and_explicit_forbids() {
    // daemon 在默认配置下交给 gate 的有效列表非空（名册 Hub DNS + 默认 Cloudflare 兜底），但用户意图仍是 Default。
    let effective = vec!["slow.example:3478".to_owned(), DEFAULT_LINK_STUN_SPECS[0].to_owned(), DEFAULT_LINK_STUN_SPECS[1].to_owned()];

    let expected_default = effective.clone();
    let default_got = resolve_stun_servers_with_timeout(
        &effective,
        StunListIntent::Default,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        move |specs, fallback, allow| async move {
            assert_eq!(specs, expected_default);
            assert_eq!(fallback, FALLBACK_STUN_SERVERS.to_vec());
            assert!(allow, "默认意图即使有效列表非空也必须允许默认兜底");
            tokio::time::sleep(Duration::from_secs(30)).await;
            vec![sa("203.0.113.99:3478")]
        },
    )
    .await;
    assert_eq!(default_got, cloudflare_pair(), "默认路径名册 DNS 超时应保留内置兜底这一对");

    let expected_explicit = effective.clone();
    let explicit_got = resolve_stun_servers_with_timeout(
        &effective,
        StunListIntent::Explicit,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        move |specs, fallback, allow| async move {
            assert_eq!(specs, expected_explicit);
            assert!(fallback.is_empty(), "显式意图不得拿到兜底列表");
            assert!(!allow);
            tokio::time::sleep(Duration::from_secs(30)).await;
            vec![sa("203.0.113.99:3478")]
        },
    )
    .await;
    assert!(explicit_got.is_empty(), "显式列表超时不得加入公共兜底：{explicit_got:?}");

    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    let disabled = resolve_stun_servers_with_timeout(
        &["none".to_owned()],
        StunListIntent::Disabled,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        move |_specs, _fallback, _allow| {
            let flag = flag.clone();
            async move {
                flag.store(true, Ordering::SeqCst);
                vec![sa("203.0.113.1:3478")]
            }
        },
    )
    .await;
    assert!(disabled.is_empty());
    assert!(!called.load(Ordering::SeqCst), "禁用时不应调用解析器");
}

#[tokio::test]
async fn none_disables_without_calling_resolver() {
    let called = Arc::new(AtomicBool::new(false));
    let flag = called.clone();
    let got = resolve_stun_servers_with_timeout(
        &[" NONE ".to_owned()],
        StunListIntent::Disabled,
        Duration::from_secs(4),
        &FALLBACK_STUN_SERVERS,
        move |_specs, _fallback, _allow| {
            let flag = flag.clone();
            async move {
                flag.store(true, Ordering::SeqCst);
                vec![sa("203.0.113.1:3478")]
            }
        },
    )
    .await;
    assert!(got.is_empty());
    assert!(!called.load(Ordering::SeqCst), "禁用时不应调用解析器");
}
