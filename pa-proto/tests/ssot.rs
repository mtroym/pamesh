//! `pa-proto` 四个新增 SSOT 模块（`service` / `hub` / `cli_meta` / `interaction`）契约回归测试。
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use pa_proto::cli_meta::{CLI_META_VERSION, CliMeta, CliMetaHub, FILE_CLI_META, contains_query_token};
use pa_proto::hub::{
    DEFAULT_STUN_SERVERS, DEFAULT_STUN_SERVERS_CSV, DEFAULT_STUN_URIS, HubZone, ParseHubZoneError, hub_zone_or_unknown, parse_hub_zone,
};
use pa_proto::id::NetGenesis;
use pa_proto::interaction::{Dialog, DialogOption, DialogTab, StructuredApprovalRequest, StructuredQuestion, StructuredQuestionOption};
use pa_proto::service::{
    ALL_SERVICE_SPECS, DATA_PLANE_L2_SERVICE_NAMES, DATA_PLANE_SERVICE_NAMES, STANDARD_NODE_SERVICE_NAMES, SVC_AGENT_CLOSE,
    SVC_AGENT_LAUNCH, SVC_AGENT_SESSIONS, SVC_APPROVE, SVC_FILES_PUSH, SVC_FWD_TCP, SVC_NODE_EVENTS, SVC_RTC_SIGNAL, SVC_SCREEN_INPUT,
    SVC_SCREEN_VIEW, SVC_SESSION_ITEMS, SVC_TASK_DISPATCH, SVC_TASK_LIST, SVC_TERM_ATTACH, SVC_TERM_INPUT, SVC_TERM_LIST,
    ServiceAccessLevel, service_cross_ticketable, service_is_action, service_is_node_hosted, service_is_screen, service_is_side_effect,
    service_required_level, service_spec,
};
use serde_json::{Value, json};

#[test]
fn service_specs_levels_and_lists_match_contract() {
    assert_eq!(SVC_TERM_ATTACH, "term.attach");
    assert_eq!(SVC_TERM_INPUT, "term.input");
    assert_eq!(SVC_SCREEN_VIEW, "screen.view");
    assert_eq!(SVC_SCREEN_INPUT, "screen.input");
    assert_eq!(SVC_APPROVE, "approve");
    assert_eq!(SVC_TASK_DISPATCH, "task.dispatch");
    assert_eq!(SVC_TASK_LIST, "task.list");
    assert_eq!(SVC_TERM_LIST, "term.list");
    assert_eq!(SVC_AGENT_SESSIONS, "agent.sessions");
    assert_eq!(SVC_AGENT_LAUNCH, "agent.launch");
    assert_eq!(SVC_AGENT_CLOSE, "agent.close");
    assert_eq!(SVC_SESSION_ITEMS, "session.items");
    assert_eq!(SVC_RTC_SIGNAL, "rtc.signal");
    assert_eq!(SVC_NODE_EVENTS, "node.events");
    assert_eq!(SVC_FWD_TCP, "fwd.tcp");
    assert_eq!(SVC_FILES_PUSH, "files.push");

    // 名称唯一且均符合 ServiceId 字符集 [a-z0-9._-]{1,64}
    let mut seen = BTreeSet::new();
    for spec in ALL_SERVICE_SPECS {
        assert!((1..=64).contains(&spec.name.len()), "bad len: {}", spec.name);
        assert!(
            spec.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')),
            "bad chars: {}",
            spec.name
        );
        assert!(seen.insert(spec.name), "duplicate service spec: {}", spec.name);
        assert_eq!(service_spec(spec.name), Some(spec));
        assert_eq!(service_required_level(spec.name), spec.required_level);
    }

    // L1 仅限 8 项只读/信令服务
    let expected_l1: BTreeSet<&str> =
        ["term.attach", "screen.view", "agent.sessions", "session.items", "task.list", "term.list", "rtc.signal", "node.events"]
            .into_iter()
            .collect();
    let actual_l1: BTreeSet<&str> =
        ALL_SERVICE_SPECS.iter().filter(|s| s.required_level == ServiceAccessLevel::L1).map(|s| s.name).collect();
    assert_eq!(actual_l1, expected_l1);

    // L2 写/动作与未登记服务（fail-closed）
    for l2 in [
        "term.input",
        "screen.input",
        "approve",
        "task.dispatch",
        "agent.launch",
        "agent.close",
        "fwd.tcp",
        "files.push",
        "",
        "unknown.service",
        "screen.*",
        "TERM.ATTACH",
        "term.attach ",
    ] {
        assert_eq!(service_required_level(l2), ServiceAccessLevel::L2, "expected L2 for {l2:?}");
    }
    assert_eq!(service_spec("unknown.service"), None);
    assert!(ServiceAccessLevel::L1 < ServiceAccessLevel::L2);
    assert_eq!(ServiceAccessLevel::L1.as_str(), "L1");
    assert_eq!(ServiceAccessLevel::L2.to_string(), "L2");
    assert_eq!(serde_json::from_str::<ServiceAccessLevel>("\"L1\"").unwrap(), ServiceAccessLevel::L1);
    assert_eq!(serde_json::to_string(&ServiceAccessLevel::L2).unwrap(), "\"L2\"");

    // 标准节点 13 项服务与 ALL_SERVICE_SPECS.standard_node 一一对应
    assert_eq!(STANDARD_NODE_SERVICE_NAMES.len(), 13);
    let std_from_const: BTreeSet<&str> = STANDARD_NODE_SERVICE_NAMES.into_iter().collect();
    let std_from_specs: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| s.standard_node).map(|s| s.name).collect();
    assert_eq!(std_from_const, std_from_specs);
    assert!(!std_from_specs.contains(SVC_SCREEN_INPUT));
    assert!(!std_from_specs.contains(SVC_FWD_TCP));
    assert!(!std_from_specs.contains(SVC_FILES_PUSH));

    // WebRTC 数据面 6 项服务（顺序与 rtc_signal.rs 逐字一致）
    assert_eq!(DATA_PLANE_SERVICE_NAMES, ["agent.sessions", "screen.view", "session.items", "node.events", "term.attach", "term.input"]);
    let dp_from_const: BTreeSet<&str> = DATA_PLANE_SERVICE_NAMES.into_iter().collect();
    let dp_from_specs: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| s.data_plane).map(|s| s.name).collect();
    assert_eq!(dp_from_const, dp_from_specs);

    // WebRTC 数据面 L2 服务仅 term.input
    let dp_l2: Vec<&str> =
        ALL_SERVICE_SPECS.iter().filter(|s| s.data_plane && s.required_level == ServiceAccessLevel::L2).map(|s| s.name).collect();
    assert_eq!(dp_l2, DATA_PLANE_L2_SERVICE_NAMES);

    // pa-gate 安全策略属性（action / side_effect / node_hosted / cross_ticketable + screen.* 前缀）
    let expected_actions: BTreeSet<&str> = [SVC_TERM_INPUT, SVC_SCREEN_INPUT, SVC_APPROVE, SVC_AGENT_LAUNCH, SVC_AGENT_CLOSE].into();
    let actual_actions: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| s.is_action).map(|s| s.name).collect();
    assert_eq!(actual_actions, expected_actions);

    let expected_side_effects: BTreeSet<&str> = [SVC_APPROVE, SVC_TASK_DISPATCH, SVC_FILES_PUSH].into();
    let actual_side_effects: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| s.is_side_effect).map(|s| s.name).collect();
    assert_eq!(actual_side_effects, expected_side_effects);

    let actual_not_node_hosted: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| !s.is_node_hosted).map(|s| s.name).collect();
    assert_eq!(actual_not_node_hosted, BTreeSet::from([SVC_FILES_PUSH]));

    let actual_ticketable: BTreeSet<&str> = ALL_SERVICE_SPECS.iter().filter(|s| s.cross_ticketable).map(|s| s.name).collect();
    assert_eq!(actual_ticketable, BTreeSet::from([SVC_TASK_DISPATCH]));

    for spec in ALL_SERVICE_SPECS {
        assert_eq!(service_is_action(spec.name), spec.is_action);
        assert_eq!(service_is_side_effect(spec.name), spec.is_side_effect);
        assert_eq!(service_is_node_hosted(spec.name), spec.is_node_hosted);
        assert_eq!(service_cross_ticketable(spec.name), spec.cross_ticketable);
    }
    assert!(service_is_screen(SVC_SCREEN_VIEW));
    assert!(service_is_screen("screen.audio"));
    assert!(service_is_node_hosted("screen.audio"));
    assert!(!service_cross_ticketable("screen.audio"));
    assert!(!service_is_action("unknown.service"));
    assert!(!service_is_side_effect("unknown.service"));
    assert!(!service_is_node_hosted("unknown.service"));
    assert!(!service_cross_ticketable("unknown.service"));
}

#[test]
fn hub_zone_serde_alias_parse_and_default_stun_servers() {
    assert_eq!(HubZone::default(), HubZone::Unknown);
    assert_eq!(HubZone::Public.as_str(), "public");
    assert_eq!(HubZone::Intranet.as_str(), "intranet");
    assert_eq!(HubZone::Local.as_str(), "local");
    assert_eq!(HubZone::Unknown.as_str(), "unknown");
    assert_eq!(HubZone::Intranet.to_string(), "intranet");

    // 线格式往返与 "corp" -> Intranet / "home" -> Local 别名兼容
    for (wire, expected) in [
        ("\"public\"", HubZone::Public),
        ("\"intranet\"", HubZone::Intranet),
        ("\"corp\"", HubZone::Intranet),
        ("\"local\"", HubZone::Local),
        ("\"home\"", HubZone::Local),
    ] {
        let decoded: HubZone = serde_json::from_str(wire).unwrap();
        assert_eq!(decoded, expected);
    }
    // 序列化始终输出规范名 "intranet" / "local"，配置反序列化拒绝 "unknown" 与非法值
    assert_eq!(serde_json::to_string(&HubZone::Intranet).unwrap(), "\"intranet\"");
    assert_eq!(serde_json::to_string(&HubZone::Local).unwrap(), "\"local\"");
    assert!(serde_json::from_str::<HubZone>("\"unknown\"").is_err());
    assert!(serde_json::from_str::<HubZone>("\"mars\"").is_err());

    // parse_hub_zone & FromStr & hub_zone_or_unknown
    assert_eq!(parse_hub_zone("public"), Some(HubZone::Public));
    assert_eq!(parse_hub_zone("  PUBLIC "), Some(HubZone::Public));
    assert_eq!(parse_hub_zone("intranet"), Some(HubZone::Intranet));
    assert_eq!(parse_hub_zone("corp"), Some(HubZone::Intranet));
    assert_eq!(parse_hub_zone("  CORP\t"), Some(HubZone::Intranet));
    assert_eq!(parse_hub_zone("Local"), Some(HubZone::Local));
    assert_eq!(parse_hub_zone("home"), Some(HubZone::Local));
    assert_eq!(parse_hub_zone("  HOME "), Some(HubZone::Local));
    assert_eq!(parse_hub_zone(""), None);
    assert_eq!(parse_hub_zone("unknown"), None);
    assert_eq!(parse_hub_zone("mars"), None);
    assert_eq!("corp".parse::<HubZone>(), Ok(HubZone::Intranet));
    assert_eq!("home".parse::<HubZone>(), Ok(HubZone::Local));
    assert_eq!("unknown".parse::<HubZone>(), Err(ParseHubZoneError));
    assert_eq!(hub_zone_or_unknown(None), HubZone::Unknown);
    assert_eq!(hub_zone_or_unknown(Some("home")), HubZone::Local);
    assert_eq!(hub_zone_or_unknown(Some("future_zone")), HubZone::Unknown);

    // 内置兜底的默认 STUN 只有 Cloudflare 的 IPv4、IPv6 字面量（和 pa-link 的 FALLBACK_STUN_SERVERS 一致，
    // 那一侧由 pa-gate 的测试核对）；三个常量之间逐项一致
    assert_eq!(DEFAULT_STUN_SERVERS, ["162.159.207.0:3478", "[2606:4700:49::]:3478"]);
    let expected_uris: Vec<String> = DEFAULT_STUN_SERVERS.iter().map(|s| format!("stun:{s}")).collect();
    let actual_uris: Vec<String> = DEFAULT_STUN_URIS.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(actual_uris, expected_uris);
    assert_eq!(DEFAULT_STUN_SERVERS.join(","), DEFAULT_STUN_SERVERS_CSV);
}

#[test]
fn cli_meta_covers_cli_and_daemon_backwards_compat() {
    assert_eq!(FILE_CLI_META, "cli-meta.json");
    assert_eq!(CLI_META_VERSION, 1);

    // 1. 兼容守护进程写的最小 cli-meta.json（缺少 v 与 par2）
    let minimal: CliMeta = serde_json::from_str(r#"{"roster_conv":"0123456789abcdef/sys/roster"}"#).unwrap();
    assert_eq!(minimal.v, 1);
    assert!(minimal.par2);
    assert_eq!(minimal.roster_conv.as_deref(), Some("0123456789abcdef/sys/roster"));
    assert!(minimal.hub_urls.is_empty());
    assert_eq!(minimal.parsed_hub_zone(), Ok(None));

    // 2. 兼容守护进程的 pair 输出格式
    let genesis_hex = "aa".repeat(32);
    let pair_json = json!({
        "v": 1,
        "par2": true,
        "genesis": genesis_hex,
        "roster_conv": "aaaaaaaaaaaaaaaa/sys/roster",
        "hub_id": "hub-intranet",
        "hub_zone": "intranet",
        "hub_urls": ["wss://hub.example.test/hub"],
    });
    let paired: CliMeta = serde_json::from_value(pair_json).unwrap();
    assert_eq!(paired.parse_genesis(), Ok(Some(NetGenesis([0xaau8; 32]))));
    assert_eq!(paired.parsed_hub_zone(), Ok(Some(HubZone::Intranet)));
    let reencoded = serde_json::to_value(&paired).unwrap();
    assert!(reencoded.get("hub_pins").is_none());
    assert!(reencoded.get("net_name").is_none());

    // 3. 命令行写的完整元数据往返 + CliMetaHub 投影 + corp 别名解析
    let mut full = CliMeta::new_v1();
    full.net_name = Some("home".to_owned());
    full.genesis = Some("bb".repeat(32));
    full.net_id = Some("bbbbbbbbbbbbbbbb".to_owned());
    full.roster_conv = Some("bbbbbbbbbbbbbbbb/sys/roster".to_owned());
    full.kind = Some("device".to_owned());
    full.person = Some("owner".to_owned());
    let hub = CliMetaHub {
        hub_id: Some("corp-hub".to_owned()),
        hub_urls: vec!["corp=wss://corp.example.test/hub".to_owned()],
        hub_zone: Some("corp".to_owned()),
        hub_pins: vec!["cc".repeat(32)],
    };
    full = full.with_primary_hub(hub.clone());
    assert_eq!(full.primary_hub(), hub);
    assert_eq!(full.parsed_hub_zone(), Ok(Some(HubZone::Intranet)));
    assert_eq!(hub.parsed_zone(), Ok(Some(HubZone::Intranet)));

    let full_json = serde_json::to_string(&full).unwrap();
    let full_decoded: CliMeta = serde_json::from_str(&full_json).unwrap();
    assert_eq!(full_decoded, full);

    // 4. 非法 genesis / hub_zone 与 ?k= 令牌检测
    let mut bad = CliMeta::new_v1();
    bad.genesis = Some("not-hex".to_owned());
    bad.hub_zone = Some("mars".to_owned());
    bad.hub_urls = vec!["wss://hub.example.test/hub?k=secret".to_owned()];
    assert_eq!(bad.parse_genesis(), Err("not-hex"));
    assert_eq!(bad.parsed_hub_zone(), Err("mars"));
    assert!(bad.has_query_token());
    assert!(bad.primary_hub().has_query_token());
    assert!(contains_query_token("wss://hub.example.test/hub?foo=1&K=leak"));
    assert!(contains_query_token("wss://hub.example.test/hub?k"));
    assert!(contains_query_token("wss://hub.example.test/hub?k#frag"));
    assert!(!contains_query_token("wss://hub.example.test/hub#?k=1"));
    assert!(!contains_query_token("wss://hub.example.test/hub?kind=node"));

    let mut home_meta = CliMeta::new_v1();
    home_meta.hub_zone = Some("home".to_owned());
    assert_eq!(home_meta.parsed_hub_zone(), Ok(Some(HubZone::Local)));
    assert_eq!(home_meta.primary_hub().parsed_zone(), Ok(Some(HubZone::Local)));
}

#[test]
fn interaction_wire_structs_preserve_serde_and_security_invariants() {
    // 1. StructuredQuestion 兼容 camelCase alias "multiSelect"，序列化输出 snake_case "multi_select"
    let q_from_alias: StructuredQuestion = serde_json::from_value(json!({
        "header": "环境",
        "question": "选择部署目标？",
        "multiSelect": true,
        "options": [
            { "label": "Staging", "description": "预发" },
            { "label": "Other", "requires_text_input": true }
        ]
    }))
    .unwrap();
    assert!(q_from_alias.multi_select);
    assert_eq!(q_from_alias.options.len(), 2);
    assert!(!q_from_alias.options[0].requires_text_input);
    assert!(q_from_alias.options[1].requires_text_input);

    let q_val = serde_json::to_value(&q_from_alias).unwrap();
    assert_eq!(q_val["multi_select"], true);
    assert!(q_val["options"][0].get("requires_text_input").is_none());
    assert_eq!(q_val["options"][1]["requires_text_input"], true);
    assert!(q_val["options"][1].get("description").is_none());

    let q_single = StructuredQuestion {
        header: String::new(),
        question: "继续？".to_owned(),
        multi_select: false,
        options: vec![StructuredQuestionOption { label: "Yes".to_owned(), description: None, requires_text_input: false }],
    };
    let q_single_val = serde_json::to_value(&q_single).unwrap();
    assert!(q_single_val.get("multi_select").is_none());

    // 2. StructuredApprovalRequest 空载荷默认与完整载荷往返
    let empty_req: StructuredApprovalRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(empty_req, StructuredApprovalRequest::default());
    let empty_val = serde_json::to_value(&empty_req).unwrap();
    assert!(empty_val.get("option").is_none());
    assert!(empty_val.get("text").is_none());
    assert!(empty_val.get("decision").is_none());
    assert_eq!(empty_val["allow_persistent"], false);

    let mut answers = BTreeMap::new();
    answers.insert("Q1".to_owned(), "A, C".to_owned());
    let full_req = StructuredApprovalRequest {
        option: Some(2),
        selected_options: vec![1, 3],
        answers,
        text: Some("custom".to_owned()),
        decision: Some("allow".to_owned()),
        allow_persistent: true,
    };
    let full_req_json = serde_json::to_string(&full_req).unwrap();
    assert_eq!(serde_json::from_str::<StructuredApprovalRequest>(&full_req_json).unwrap(), full_req);

    // 3. DialogOption 安全不变量：key 永不序列化且拒绝 JSON 注入
    let opt = DialogOption {
        n: 1,
        label: "Allow once".to_owned(),
        cursor: true,
        persistent: false,
        requires_text_input: false,
        key: Some("\x0b".to_owned()),
        key_label: Some("Ctrl+K".to_owned()),
    };
    let opt_val: Value = serde_json::to_value(&opt).unwrap();
    assert!(opt_val.get("key").is_none(), "internal key must never be serialized");
    assert!(opt_val.get("persistent").is_none());
    assert!(opt_val.get("requires_text_input").is_none());
    assert_eq!(opt_val["key_label"], "Ctrl+K");

    let injected_opt: DialogOption =
        serde_json::from_value(json!({ "n": 1, "label": "Allow", "cursor": true, "key": "\x03", "persistent": true })).unwrap();
    assert_eq!(injected_opt.key, None, "client-injected key must be ignored");
    assert!(injected_opt.persistent);

    // 4. Dialog & DialogTab skip_serializing_if 与往返
    let dialog = Dialog {
        question: "Run command?".to_owned(),
        options: vec![injected_opt],
        body: vec!["Run command?".to_owned()],
        hash: "deadbeef".to_owned(),
        multi_select: false,
        multi_question: true,
        tabs: vec![DialogTab { label: "Env".to_owned(), answered: true }, DialogTab { label: "Region".to_owned(), answered: false }],
    };
    let dialog_val = serde_json::to_value(&dialog).unwrap();
    assert!(dialog_val.get("multi_select").is_none());
    assert_eq!(dialog_val["multi_question"], true);
    assert_eq!(dialog_val["tabs"][0]["answered"], true);
    assert!(dialog_val["tabs"][1].get("answered").is_none());
    assert_eq!(serde_json::from_value::<Dialog>(dialog_val).unwrap(), dialog);

    let simple_dialog = Dialog {
        question: "Proceed?".to_owned(),
        options: Vec::new(),
        body: Vec::new(),
        hash: "00".to_owned(),
        multi_select: false,
        multi_question: false,
        tabs: Vec::new(),
    };
    let simple_val = serde_json::to_value(&simple_dialog).unwrap();
    assert!(simple_val.get("tabs").is_none());
    assert!(simple_val.get("multi_question").is_none());
}
