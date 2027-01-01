//! 运行时支撑：日志、缓冲区池与网络连接原语，供传输层与协议层复用
//!
//! 可见性说明：`logging` 必须保持 `pub`——[`crate::config`] 公开 re-export 了
//! `logging::LogLevel`，而 pub 模块不能 re-export pub(crate) 项；`buffer_pool`
//! 与 `net` 只被 crate 内部分层复用，不构成对外承诺。

pub(crate) mod buffer_pool;
pub mod logging;
pub(crate) mod net;
