//! Unix 服务：systemd / 平台原生 manager 安装与 `--run-as-service` 分派
//!
//! Linux 用 systemd 专用 manager：`<dyn ServiceManager>::native()` 在容器、非 systemd
//! 发行版里会退化成 sysv 或直接探测失败，显式指定可以把"装到哪"变成确定行为。
//! 其余 Unix（macOS / BSD）仍走平台原生探测。
//!
//! `run_as_service` 由外部服务管理器拉起，没有终端也没有信号处理器，
//! 因此不注册关停信号：SIGTERM 默认动作即可让进程退出。

use anyhow::{Context, Result};
use service_manager::{ServiceInstallCtx, ServiceLabel, ServiceManager};

use crate::app::{bootstrap, LaunchMode, Shutdown, Startup};

use super::parse_service_args;

/// 查询 systemd 单元的细分状态（`failed` / `activating` / `inactive` ...）
///
/// 只有 Linux 有意义；其他 Unix 没有 systemctl，返回 `None` 让上层按普通 stopped 处理。
/// 用 `is-active` 而不是 `status`：前者直接输出状态词，不依赖退出码的含义。
#[cfg(target_os = "linux")]
pub(super) fn inactive_state(label: &ServiceLabel) -> Option<String> {
    let output = std::process::Command::new("systemctl")
        .arg("is-active")
        .arg(label.to_script_name())
        .output()
        .ok()?;
    let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if state.is_empty() {
        None
    } else {
        Some(state)
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn inactive_state(_label: &ServiceLabel) -> Option<String> {
    None
}

/// 安装服务（平台 manager 的选择见模块注释）
pub(super) fn install(ctx: ServiceInstallCtx) -> Result<()> {
    #[cfg(target_os = "linux")]
    let manager: Box<dyn ServiceManager> =
        Box::new(service_manager::SystemdServiceManager::system());

    #[cfg(not(target_os = "linux"))]
    let manager: Box<dyn ServiceManager> =
        <dyn ServiceManager>::native().context("Failed to detect service management platform")?;

    manager.install(ctx).context("Failed to install service")?;
    Ok(())
}

/// 服务进程入口（`--run-as-service` 分支）
///
/// 由外部服务管理器拉起，没有终端也没有信号处理器：不注册关停信号，
/// SIGTERM 的默认动作即可让进程退出。装配与日志落点与 Windows 服务共用
/// [`crate::app::Startup`]，错误向上传播（非零退出码 → systemd 标记 failed）。
pub fn run_as_service() -> Result<()> {
    let start_args = parse_service_args()?;
    let startup = Startup::from_run_args(&start_args, LaunchMode::Service)?;
    bootstrap::log_service_banner(startup.args());

    // `Shutdown::None`：不做优雅关停注册，交由服务管理器的信号语义处理
    startup.run(Shutdown::None)
}
