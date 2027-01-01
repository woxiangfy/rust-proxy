//! rust-proxy 库入口
//!
//! 二进制（`src/main.rs`）只是本库的一层壳，因此把实现放进库 crate。这样做的收益：
//! - `tests/` 下的集成测试可以 `use rust_proxy::server::run_server_with_listener`
//!   起真实代理做端到端验证，不必复制一份启动逻辑；
//! - 模块可见性显式化（原先全部是 bin 私有的 `mod`，无法被任何外部测试引用）；
//! - `main.rs` 收敛到个位数行，入口与编排（[`app`]）分离。
//!
//! ## 公开 API 策略（2027-01-01 起）
//!
//! 本 crate 定位为**纯二进制应用**，库 crate 只服务两类消费者：`main.rs` 入口与
//! `tests/` 集成测试。公开面按"实际外部消费者"收敛到最小：
//!
//! - **`pub`**：[`app`]（bin 入口与启动编排）、[`config`]（CLI/TOML 配置模型）、
//!   [`server`]（`run_server*` 系列启动入口，e2e 测试使用）、`support::logging`
//!   （[`config::LogLevel`] 的定义所在，被 config 公开 re-export）、
//!   `transport::tls_client`（e2e 测试直连自签 TLS 上游用到的 `connect_tls`）；
//! - **`pub(crate)`**：`protocol`、`service`、`client`，以及 `support::{buffer_pool,
//!   net}` 与 transport 其余子模块 —— 这些只有 crate 内部分层依赖，不构成对外承诺。
//!
//! ## 目录分层（自底向上，箭头方向即依赖方向，无反向引用）
//!
//! ```text
//! 支撑层 support：buffer_pool  logging  net
//!
//! 传输层 transport：tls（服务端证书）tls_client（客户端握手）proxy_protocol  stream
//!   → support（**不依赖 config**：证书只收路径，PROXY 模式只认自己的两态枚举，
//!     配置结构的解读全部上移到 server 装配层）
//!
//! 协议层 protocol：request（读客户端请求头）dispatch（分类即解析 + 编排）
//!                 connect（CONNECT 隧道）classic（经典转发流水线）
//!                 forward（目标构造与上游请求头）relay（两条链路共用的转发原语）
//!                 path_proxy（路径前缀直连）auth  http_util  http_body  http_response
//!   → support, transport::stream, transport::tls_client
//!     （**不依赖 config**：凭据入参是协议层自有的 `auth::Credentials`，
//!       `config::AuthUser` → `Credentials` 的转换在 server 装配层）
//!
//! 配置层 config：mod（模型与运行时派生）schema（声明层唯一真源）
//!   → support::logging
//!
//! 装配与外围：
//!   server        → protocol, transport, support, config（监听、分派、优雅关闭；
//!                   三态配置在这里翻译成各层的自有类型。目录按启动阶段拆：
//!                   startup 证书/绑定/横幅、conn 连接期上下文、accept 主循环）
//!   service       → config, app::bootstrap（系统服务安装与管理，经 Startup 间接用 server；
//!                   仅 Windows SCM / Linux systemd，其他平台编译期拒绝）
//!   client        → support::net, transport::tls_client（`test-proxy` 自检客户端）
//!   app           → 以上全部 + clap 分派
//!   app::bootstrap→ config, support::logging, server（唯一的启动装配实现：
//!                   解析 → 日志 → 运行时 → `run_server`，三条入口共用）
//! ```
//!
//! 历史上这里还平铺过 `protocol::{path_proxy, proxy}` 与 `support::*` /
//! `transport::*` 的顶层别名，`protocol::proxy` 也是一个纯兼容门面。由于本 crate
//! 未发布到 crates.io、无已知嵌入方，这些无消费者的兼容承诺已全部移除；
//! `tests/source_lints.rs` 的公开面守卫会阻止顶层 `pub use` 别名回潮。
//! crate 内部一律直接引用 `crate::protocol::...` 等分层路径。

pub mod app;
pub mod config;
pub mod server;
pub mod support;
pub mod transport;

pub(crate) mod client;
pub(crate) mod protocol;
pub(crate) mod service;
