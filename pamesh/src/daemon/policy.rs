//! `pamesh daemon` 应用服务策略构造与校验。

use std::collections::HashMap;

use pa_gate::{PeerSelector, PolicyDir, PolicyError, PolicyRule, PolicyTable, SVC_FILES_PUSH, SVC_FWD_TCP, ServiceId};
use pa_proto::id::{Fpr, Kind, NetGenesis};

use crate::config::{ServiceConfig, ServiceDirection, parse_fpr_hex};
use crate::error::{PameshError, PameshResult};

/// 内置连通性往返探测服务名（仅由守护进程内部注册，不向 UDS `serve`/`open` 开放）。
pub const SVC_PAMESH_PING: &str = "pamesh.ping";

/// 单个服务的运行期约束策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceRuntimePolicy {
    pub class: String,
    pub require_fresh_roster: bool,
}

/// 构造内置诊断服务标识 [`SVC_PAMESH_PING`]。
pub fn ping_service_id() -> ServiceId {
    ServiceId::new(SVC_PAMESH_PING).expect("static ping service id must be valid")
}

/// 校验普通应用服务标识（合法 `ServiceId`，排除 `fwd.tcp` 与保留 `pamesh.ping`）。
pub fn parse_app_service_id(name: &str) -> PameshResult<ServiceId> {
    let sid = ServiceId::new(name.trim()).map_err(|e| PameshError::InvalidArg(format!("服务名 {name:?} 无效：{e}")))?;
    if sid == SVC_FWD_TCP {
        return Err(PameshError::Api("v0.0.1 暂不支持 fwd.tcp 服务".into()));
    }
    if sid.as_str() == SVC_PAMESH_PING {
        return Err(PameshError::Api("pamesh.ping 为内部诊断保留服务，请改用 `pamesh ping`".into()));
    }
    Ok(sid)
}

/// 自定义服务名声明 `class = "action"` 时的错误说明（配置加载与 UDS `serve` 共用，口径一致）。
pub(crate) fn custom_action_class_msg(name: &str) -> String {
    format!(
        "服务 {name:?} 不是内置动作类服务，不能声明 class = \"action\"：网关只按内置服务名执行动作类约束（只收设备、名册须追平），\
         自定义名标成 action 并不会让网关只收设备；要名册追平门控请用 class = \"data\" 加 require_fresh_roster = true，\
         只想让设备打开请把 allow 设为 \"same-person:device\""
    )
}

/// 校验通过本机配置或 UDS 接口接入的应用服务名与类别：
/// - `class` 仅允许 `"data"` 或 `"action"`；
/// - 拒绝 `fwd.tcp` 与内置 `pamesh.ping`；
/// - 内置动作类服务（`ServiceId::is_action()`）要求 `class == "action"`；
/// - 非内置动作类的服务名不能声明 `class == "action"`（理由见函数体）。
pub fn validate_service_name(name: &str, class: &str) -> PameshResult<ServiceId> {
    let class = class.trim();
    if class != "data" && class != "action" {
        return Err(PameshError::Api(format!("service.class 仅支持 \"data\" 或 \"action\"（收到 {:?}）", class)));
    }
    let sid = parse_app_service_id(name)?;
    if sid.is_action() && class != "action" {
        return Err(PameshError::InvalidArg(format!("内置动作类服务 {name:?} 必须设置 class=\"action\"")));
    }
    // 网关只按内置服务名认动作类（`ServiceId::is_action`）：「只收设备、本端是设备才能发起、名册不新鲜即拒」都挂在服务名上。
    // 自定义名标成 action 在网关里不生效，节点照样能打开它，「动作类只收设备」就被一行配置绕开了，所以不让这么声明。
    if !sid.is_action() && class == "action" {
        return Err(PameshError::InvalidArg(custom_action_class_msg(sid.as_str())));
    }
    Ok(sid)
}

/// 提取每个已配置服务的运行期策略映射（同服务重复定义时要求 `class` 一致，`require_fresh_roster` 按或合并且保留配置）。
pub fn build_service_policies(services: &[ServiceConfig]) -> PameshResult<HashMap<String, ServiceRuntimePolicy>> {
    let mut map: HashMap<String, ServiceRuntimePolicy> = HashMap::new();
    for svc in services {
        let sid = validate_service_name(&svc.name, &svc.class)?;
        let class = svc.class.trim().to_owned();
        let fresh = svc.effective_require_fresh_roster();
        if let Some(prev) = map.get_mut(sid.as_str()) {
            if prev.class != class {
                return Err(PameshError::Config(format!(
                    "[[service]] {:?} 存在冲突的 class 定义（{:?} vs {:?}）",
                    sid.as_str(),
                    prev.class,
                    class
                )));
            }
            prev.require_fresh_roster |= fresh;
        } else {
            map.insert(sid.as_str().to_owned(), ServiceRuntimePolicy { class, require_fresh_roster: fresh });
        }
    }
    Ok(map)
}

fn parse_allow_selector(raw: &str, svc_name: &str) -> PameshResult<PeerSelector> {
    let trimmed = raw.trim();
    match trimmed {
        "same-person" => Ok(PeerSelector::SamePerson),
        "same-person:device" => Ok(PeerSelector::SamePersonKind(Kind::Device)),
        "same-person:node" => Ok(PeerSelector::SamePersonKind(Kind::Node)),
        _ if trimmed.starts_with("member:") => {
            let fpr = parse_fpr_hex(trimmed.trim_start_matches("member:"))?;
            Ok(PeerSelector::Member(fpr))
        }
        other => Err(PameshError::Config(format!("[[service]] {svc_name:?} 不支持 allow 选择器 {other:?}"))),
    }
}

/// 设备绝不收节点推来的 `files.push`（`docs/specs/gate-policy.md` §2 第 1 条、§3.2）。
///
/// 网关判定期不拦这一条：它是默认矩阵的取舍、能被显式策略行打开，不是编死的不变量；而配置文件同机 bot 也能改，
/// 放宽红线不能只靠改配置文件生效，所以守护进程加载配置时就拒。`member:` 指纹在加载时确认不了对方是设备还是节点
/// （名册可能还没追平，策略表加载后也不再按种类复核），一律按可能是节点处理。
fn check_device_inbound_files_push(
    local_kind: Kind,
    dir: PolicyDir,
    sid: &ServiceId,
    selector: PeerSelector,
    raw_selector: &str,
) -> PameshResult<()> {
    if local_kind != Kind::Device || dir != PolicyDir::Inbound || *sid != SVC_FILES_PUSH {
        return Ok(());
    }
    let may_match_node = match selector {
        PeerSelector::SamePersonKind(k) => k != Kind::Device,
        PeerSelector::SamePerson | PeerSelector::Member(_) | PeerSelector::CrossPerson => true,
    };
    if !may_match_node {
        return Ok(());
    }
    Err(PameshError::Config(format!(
        "[[service]] \"files.push\" 的入站放行 {:?} 可能放进节点：本机身份是设备，设备不收节点推来的 files.push\
         （docs/specs/gate-policy.md §3.2）；只收同人设备推来的文件请改用 \"same-person:device\"，只往外推文件请设 direction = \"outbound\"",
        raw_selector.trim()
    )))
}

/// 按配置构造单身份网关策略表：默认仅开放内置同人 `pamesh.ping`，外加配置明确放行的服务（默认拒）。
///
/// `local_kind` 是本地身份的种类：有的安全公理只对设备成立（设备不收节点推来的 `files.push`），违反的配置加载即拒。
pub fn build_policy_table(net: NetGenesis, local_fpr: Fpr, local_kind: Kind, services: &[ServiceConfig]) -> PameshResult<PolicyTable> {
    let mut table = PolicyTable::new();
    let ping_id = ping_service_id();
    table.insert(PolicyRule::same_person(net, local_fpr, PolicyDir::Inbound, ping_id.clone(), PeerSelector::SamePerson))?;
    table.insert(PolicyRule::same_person(net, local_fpr, PolicyDir::Outbound, ping_id, PeerSelector::SamePerson))?;

    for svc in services {
        let sid = validate_service_name(&svc.name, &svc.class)?;
        if svc.allow.is_empty() {
            continue;
        }
        let dirs: &[PolicyDir] = match svc.direction {
            ServiceDirection::Inbound => &[PolicyDir::Inbound],
            ServiceDirection::Outbound => &[PolicyDir::Outbound],
            ServiceDirection::Both => &[PolicyDir::Inbound, PolicyDir::Outbound],
        };
        for rule_str in &svc.allow {
            let selector = parse_allow_selector(rule_str, &svc.name)?;
            for &dir in dirs {
                check_device_inbound_files_push(local_kind, dir, &sid, selector, rule_str)?;
                match table.insert(PolicyRule::same_person(net, local_fpr, dir, sid.clone(), selector)) {
                    Ok(()) | Err(PolicyError::Duplicate) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(table)
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
