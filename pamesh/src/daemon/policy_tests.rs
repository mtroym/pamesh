use pa_gate::{PeerSelector, PolicyDir, SVC_FILES_PUSH};
use pa_proto::id::{Fpr, Kind, NetGenesis};

use super::*;
use crate::config::{ServiceConfig, ServiceDirection};

const NET: NetGenesis = NetGenesis([7; 32]);
const ME: Fpr = Fpr([1; 32]);
/// 合法的 64 位 hex 指纹：保证 `member:` 用例走到策略校验，而不是先败在指纹解析上。
const MEMBER_HEX: &str = "0202020202020202020202020202020202020202020202020202020202020202";

fn svc(name: &str, class: &str, direction: ServiceDirection, allow: &[&str]) -> ServiceConfig {
    ServiceConfig {
        name: name.to_owned(),
        direction,
        allow: allow.iter().map(|s| (*s).to_owned()).collect(),
        class: class.to_owned(),
        require_fresh_roster: false,
    }
}

fn config_err(r: PameshResult<PolicyTable>, what: &str) -> String {
    match r {
        Err(PameshError::Config(msg)) => msg,
        Err(other) => panic!("{what}：应报配置错误，实际是 {other:?}"),
        Ok(_) => panic!("{what}：违反安全公理的配置被接受了"),
    }
}

fn has_rule(table: &PolicyTable, dir: PolicyDir, service: &str, peer: PeerSelector) -> bool {
    table.rules().any(|r| r.key.dir == dir && r.key.service.as_str() == service && r.key.peer == peer)
}

#[test]
fn device_rejects_inbound_files_push_from_node_reachable_selectors() {
    let member = format!("member:{MEMBER_HEX}");
    for selector in ["same-person", "same-person:node", member.as_str()] {
        for direction in [ServiceDirection::Inbound, ServiceDirection::Both] {
            let what = format!("设备 / {direction:?} / files.push / {selector}");
            let services = [svc("files.push", "data", direction, &[selector])];
            let msg = config_err(build_policy_table(NET, ME, Kind::Device, &services), &what);
            assert!(msg.contains("设备不收节点推来的 files.push"), "{what}：错误信息没说清违反了什么：{msg}");
            assert!(msg.contains(selector), "{what}：错误信息没指出是哪个选择器：{msg}");
        }
    }
}

#[test]
fn device_files_push_keeps_device_source_and_outbound_rules() {
    let member = format!("member:{MEMBER_HEX}");

    let inbound = [svc("files.push", "data", ServiceDirection::Inbound, &["same-person:device"])];
    let table = build_policy_table(NET, ME, Kind::Device, &inbound).expect("设备收同人设备推来的 files.push 合法");
    assert!(has_rule(&table, PolicyDir::Inbound, "files.push", PeerSelector::SamePersonKind(Kind::Device)));

    let both = [svc("files.push", "data", ServiceDirection::Both, &["same-person:device"])];
    let table = build_policy_table(NET, ME, Kind::Device, &both).expect("设备与同人设备双向推文件合法");
    assert!(has_rule(&table, PolicyDir::Inbound, "files.push", PeerSelector::SamePersonKind(Kind::Device)));
    assert!(has_rule(&table, PolicyDir::Outbound, "files.push", PeerSelector::SamePersonKind(Kind::Device)));

    for selector in ["same-person", "same-person:node", member.as_str()] {
        let outbound = [svc("files.push", "data", ServiceDirection::Outbound, &[selector])];
        let table =
            build_policy_table(NET, ME, Kind::Device, &outbound).unwrap_or_else(|e| panic!("设备往外推文件（{selector}）合法：{e}"));
        assert!(table.rules().any(|r| r.key.dir == PolicyDir::Outbound && r.key.service == SVC_FILES_PUSH));
        assert!(!table.has_inbound(&NET, &ME, &SVC_FILES_PUSH), "纯出站配置不应生成 files.push 入站行");
    }
}

#[test]
fn device_inbound_rule_only_restricted_for_files_push() {
    // 设备收节点开的自定义数据服务不在这条公理里：只有 files.push 被拦。
    for selector in ["same-person", "same-person:node"] {
        let services = [svc("myapp.sync", "data", ServiceDirection::Inbound, &[selector])];
        let table = build_policy_table(NET, ME, Kind::Device, &services)
            .unwrap_or_else(|e| panic!("设备入站自定义数据服务（{selector}）合法：{e}"));
        assert!(table.rules().any(|r| r.key.dir == PolicyDir::Inbound && r.key.service.as_str() == "myapp.sync"));
    }
}

#[test]
fn node_may_receive_files_push_from_node() {
    let member = format!("member:{MEMBER_HEX}");
    for selector in ["same-person", "same-person:node", member.as_str()] {
        let services = [svc("files.push", "data", ServiceDirection::Both, &[selector])];
        let table =
            build_policy_table(NET, ME, Kind::Node, &services).unwrap_or_else(|e| panic!("节点收同人推来的文件（{selector}）合法：{e}"));
        assert!(table.has_inbound(&NET, &ME, &SVC_FILES_PUSH));
    }
}

#[test]
fn custom_service_cannot_be_declared_action() {
    let err = validate_service_name("myapp.exec", "action").expect_err("非内置名声明 class=\"action\" 应被拒");
    assert!(matches!(&err, PameshError::InvalidArg(m) if m.contains("不是内置动作类服务")), "错误信息没说清原因：{err:?}");

    // 即便只放行同人设备也拒：网关只按内置服务名认动作类，自定义名的「动作」两字在网关里不生效。
    let services = [svc("myapp.exec", "action", ServiceDirection::Inbound, &["same-person:device"])];
    for kind in [Kind::Device, Kind::Node] {
        let err = build_policy_table(NET, ME, kind, &services).expect_err("自定义动作类服务应在构建策略表时被拒");
        assert!(matches!(&err, PameshError::InvalidArg(m) if m.contains("不是内置动作类服务")), "{kind:?}：{err:?}");
    }
    let err = build_service_policies(&services).expect_err("自定义动作类服务应在提取运行期策略时被拒");
    assert!(matches!(&err, PameshError::InvalidArg(m) if m.contains("不是内置动作类服务")), "{err:?}");

    // 内置动作类服务照旧：class 必须是 action。
    let builtin = [svc("term.input", "action", ServiceDirection::Inbound, &["same-person:device"])];
    let table = build_policy_table(NET, ME, Kind::Node, &builtin).expect("内置动作类服务按 action 声明合法");
    assert!(has_rule(&table, PolicyDir::Inbound, "term.input", PeerSelector::SamePersonKind(Kind::Device)));
    assert!(validate_service_name("myapp.sync", "data").is_ok());
}
