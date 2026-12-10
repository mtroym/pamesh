//! 跨端结构化审批与交互确认框线格式 SSOT（应用层的例子，节点和前端共用）。
//!
//! 严格保持既有 JSON 字段名、`alias`、`default` 与 `skip_serializing_if` 语义，
//! 尤其保持 [`DialogOption::key`] 为 `#[serde(skip)]`（服务端内部快捷键绝不经 JSON 暴露或接受客户端注入）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

fn is_false(v: &bool) -> bool {
    !*v
}

/// 多题 Tab 栏中单个题签（如 `← □ H1 □ H2 ✔ Submit →`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogTab {
    pub label: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub answered: bool,
}

/// 确认框里的单个选项；默认按数字键 `n` 选择该项，快捷键类确认框则由服务端按内部 `key` 映射发送。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogOption {
    pub n: usize,
    pub label: String,
    /// `❯` 当前高亮项。
    pub cursor: bool,
    /// 选择后会留下持久放行规则或切换权限模式，需额外确认。
    #[serde(default, skip_serializing_if = "is_false")]
    pub persistent: bool,
    /// 该选项属于“Other / Type something”自由文本入口，不可一键提交，须引导用户切至终端输入。
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_text_input: bool,
    /// 服务端内部快捷键字节串（如 `ctrl+k` = `"\x0b"`），绝不经 JSON 暴露或接受客户端注入。
    #[serde(skip)]
    pub key: Option<String>,
    /// 前端按钮展示角标（如 `"Ctrl+K"`）；缺省时展示数字 `n`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_label: Option<String>,
}

/// 从终端屏幕解析出来的权限确认框。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dialog {
    pub question: String,
    pub options: Vec<DialogOption>,
    pub body: Vec<String>,
    pub hash: String,
    /// `[ ]` 复选框：按数字是勾选不是确认，不能远程审批。
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_select: bool,
    /// 多题 Tab 栏标记（存在 `>=2` 个问题 Tab，如 `← □ H1 □ H2 ✔ Submit →`），用于显式区分单题与多题提交边界。
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_question: bool,
    /// 识别到的 Tab 栏题签列表（不含 `✔ Submit`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tabs: Vec<DialogTab>,
}

/// 结构化交互提问的单个选项（Hook 通道与 TUI 回退共用）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredQuestionOption {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_text_input: bool,
}

/// 结构化交互提问的单个题目。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredQuestion {
    #[serde(default)]
    pub header: String,
    pub question: String,
    #[serde(default, alias = "multiSelect", skip_serializing_if = "is_false")]
    pub multi_select: bool,
    #[serde(default)]
    pub options: Vec<StructuredQuestionOption>,
}

/// 结构化审批/提问提交载荷（向后兼容单选 `option`，并支持多选、多题答案、自由文本与决策覆写）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredApprovalRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub option: Option<usize>,
    #[serde(default)]
    pub selected_options: Vec<usize>,
    #[serde(default)]
    pub answers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default)]
    pub allow_persistent: bool,
}
