//! HTTP 代理服务器生命周期管理模块
//!
//! 负责服务器启动、TCP/TLS 监听、连接接受和优雅关闭。
//! 支持同时监听 HTTP 和 HTTPS (TLS) 两个端口。
//!
//! 三个入口都只做"把已就绪的 listener 交给 accept 循环"：
//! - [`run_server`]：完整启动（校验 → TLS 装配 → 绑定 → 横幅 → accept）
//! - [`run_server_with_listener`]：调用方已绑定，纯 HTTP
//! - [`run_server_with_self_signed_tls`]：调用方已绑定，进程内自签证书
//!
//! 文件划分（本模块只留对外入口，其余按启动阶段拆开）：
//!
//! | 文件 | 职责 |
//! | --- | --- |
//! | `startup.rs` | TLS 证书来源（用户证书 / 自签回退）、端口绑定、启动横幅 |
//! | `conn.rs` | 连接期参数 `ConnContext`、PROXY 解析、TLS 握手与分派 |
//! | `accept.rs` | accept 主循环、并发上限、优雅关闭与任务回收 |
//!
//! 证书体系与热重载仍在 [`crate::transport::tls`]，PROXY Protocol 解析仍在
//! [`crate::transport::proxy_protocol`]；本模块只做装配。
//!
//! TLS 启用语义见 `startup.rs` 的模块文档（严格：显式 `https_port` 才启用）。

mod accept;
mod conn;
mod startup;

use anyhow::Result;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::config::Args;
use crate::transport::tls::generate_self_signed_reloader;

/// 启动代理服务器，根据配置可能同时监听 HTTP 和 HTTPS (TLS) 端口
pub async fn run_server(args: &Args, shutdown_rx: Option<oneshot::Receiver<()>>) -> Result<()> {
    // 端口存在性与冲突属于配置校验，统一在 `Args::validate` 中完成。
    args.validate()?;

    let tls_reloader = startup::configure_tls(args)?;
    let (http_listener, https_listener) =
        startup::bind_listeners(args, tls_reloader.as_ref()).await?;
    startup::log_banner(args, tls_reloader.as_ref());

    let ctx = Arc::new(conn::ConnContext::from_args(args)?);
    accept::run(http_listener, https_listener, ctx, shutdown_rx).await;

    Ok(())
}

/// 在**已绑定**的监听器上运行代理（不做端口绑定与 TLS 装配）
///
/// 两个用途：
/// - 集成测试：测试先绑定 `127.0.0.1:0` 拿到临时端口，再交给代理，避免写死端口
///   或"探测空闲端口后重绑"的竞态；
/// - 嵌入式复用：上层已完成绑定（如 socket activation），只需要代理的 accept 循环。
///
/// HTTPS 不在本入口范围内——TLS 装配需要证书来源与热重载，属于 [`run_server`] 的职责。
pub async fn run_server_with_listener(
    listener: TcpListener,
    args: &Args,
    shutdown_rx: Option<oneshot::Receiver<()>>,
) -> Result<()> {
    let ctx = Arc::new(conn::ConnContext::from_args(args)?);
    accept::run(Some(listener), None, ctx, shutdown_rx).await;
    Ok(())
}

/// 在**已绑定**的监听器上运行 HTTPS 代理，服务端证书为进程内生成的自签证书
///
/// 与 [`run_server_with_listener`] 对称，区别只在传输层走 TLS。存在的理由：
/// - 集成测试需要覆盖"真实 TLS 握手 + 转发"这条链路，又不该依赖外部证书文件
///   或工作目录里的 `config.toml`；
/// - 嵌入式预览场景只关心"有一条 TLS 通道"，证书内容无意义。
///
/// 证书有效期与 [`run_server`] 的自签回退一致（10 年），且**不参与热重载**——
/// 没有外部源文件可监听。需要用户证书与热重载时走 [`run_server`]，它会按
/// `args.tls` 装配 `TlsReloader`。
///
/// `args.tls` 在本入口被忽略：HTTPS 是否启用由"调用方是否调用了本函数"决定。
pub async fn run_server_with_self_signed_tls(
    listener: TcpListener,
    args: &Args,
    shutdown_rx: Option<oneshot::Receiver<()>>,
) -> Result<()> {
    let reloader = Arc::new(generate_self_signed_reloader()?);
    let ctx = Arc::new(conn::ConnContext::from_args(args)?);
    accept::run(None, Some((listener, reloader)), ctx, shutdown_rx).await;
    Ok(())
}
