//! 经典代理的兼容门面：仅保留对外入口的 re-export
//!
//! 实现已按职责拆分：
//! - [`crate::protocol::request`]：请求头读取与完整性判定
//! - [`crate::protocol::connect`]：CONNECT 隧道
//! - [`crate::protocol::dispatch`]：请求编排、分类与 404/431 响应
//! - [`crate::protocol::classic`]：经典转发流水线
//! - [`crate::protocol::relay`]：两条链路共用的转发原语与响应回传
//!
//! 本模块**只服务于对外兼容**：`lib.rs` 的 `pub use protocol::proxy` 让外部调用方
//! （以及历史文档里的路径）继续可用。crate 内部已改为直接引用
//! [`crate::protocol::dispatch`]，不再经过门面——内部走自己的兼容层会让"这个模块
//! 到底还有没有用"永远说不清。

pub use crate::protocol::dispatch::{handle_client, handle_client_with_addr};
