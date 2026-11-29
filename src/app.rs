//! 进程级入口编排：子命令分派与前台/服务两种启动形态的接线
//!
//! 这是从原 `main.rs` 整体搬出的"胶水层"。放在库里而不是二进制里，目的是让
//! `tests/` 下的集成测试能复用同一套启动逻辑（`run_with_cli`），而不是各自
//! 重写一遍运行时搭建。二进制侧只剩 [`crate::app::run`] 一行调用。
//!
//! 三种运行模式：
//!   1. 服务模式：命令行含 `--run-as-service`（系统服务管理器启动）
//!   2. 命令模式：`start` / `test` / `server` 子命令
//!   3. 服务管理：`server install|uninstall|start|stop|restart|status`
//!
//! 启动装配（解析 → 日志 → 运行时 → `run_server`）只在 [`bootstrap`] 里实现一份，
//! 本模块只做"选哪种形态"的分派；三条入口的平台差异收敛为
//! [`bootstrap::LaunchMode`] 与 [`bootstrap::Shutdown`] 两个参数。

pub(crate) mod bootstrap;

use anyhow::Result;
use clap::Parser;

use crate::config::{Cli, Commands, LogLevel, ServerArgs, ServerSubcommand};
use crate::support::logging;
use crate::{client, service};

pub use bootstrap::{create_runtime, LaunchMode, Shutdown, Startup};

/// 处理服务管理子命令
///
/// 根据子命令类型调用相应的服务管理函数，包括安装、卸载、启动、停止、重启和状态查询。
async fn handle_server_command(server_args: ServerArgs) -> Result<()> {
    match server_args.subcommand {
        ServerSubcommand::Install(run_args) => {
            // 安装系统服务，将运行参数嵌入服务命令行
            service::install_service(&run_args)?;
        }
        ServerSubcommand::Uninstall => service::uninstall_service()?,
        ServerSubcommand::Start => service::start_service()?,
        ServerSubcommand::Stop => service::stop_service()?,
        ServerSubcommand::Restart => service::restart_service()?,
        ServerSubcommand::Status => service::status_service()?,
    }

    Ok(())
}

/// 按已解析的命令行执行对应模式（`start` 会阻塞到服务器退出）
pub fn run_with_cli(cli: Cli) -> Result<()> {
    // 仅 Start 命令支持多线程运行时，Test 和 Server 管理命令始终使用单线程
    match cli.command {
        Commands::Start(start_args) => {
            // 装配与前台关停信号都在 bootstrap 里，这里只剩"选形态"
            Startup::from_run_args(&start_args, LaunchMode::Foreground)?.run(Shutdown::Signals)?;
        }
        Commands::Test {
            proxy_url,
            url,
            username,
            password,
        } => {
            logging::setup_logging(&None, &LogLevel::Info)?;
            let runtime = create_runtime(false)?;
            runtime.block_on(client::test_proxy(
                &proxy_url,
                &url,
                username.as_deref(),
                password.as_deref(),
            ))?;
        }
        Commands::Server(server_args) => {
            let runtime = create_runtime(false)?;
            runtime.block_on(handle_server_command(server_args))?;
        }
    }

    Ok(())
}

/// 程序主入口
///
/// 先检测是否以服务模式启动（`--run-as-service`）：系统服务环境下无法使用 clap
/// 解析参数（缺少终端 / 参数由服务管理器注入），因此优先交给 [`service::run_as_service`]。
/// 其余情况解析命令行后交给 [`run_with_cli`]。
pub fn run() -> Result<()> {
    if std::env::args().any(|a| a == "--run-as-service") {
        service::run_as_service()?;
        return Ok(());
    }

    run_with_cli(Cli::parse())
}
