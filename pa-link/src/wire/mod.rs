//! 线上格式：路由开头和 prologue、路由帧、会话帧、JSON 载荷。
//!
//! 这里只做编解码和长度、字段的校验，不带状态；规范改格式时只动这几个文件。

pub mod header;
pub mod json;
pub mod route;
pub mod sess;
