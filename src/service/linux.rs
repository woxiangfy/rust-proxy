//! Linux 服务：systemd 安装与 `--run-as-service` 分派
//!
//! 固定用 `SystemdServiceManager::system()`，不走 `<dyn ServiceManager>::native()`
//! 探测：后者在容器、非 systemd 发行版里会退化成 sysv 或直接探测失败，把"装到
//! 哪"变成不确定行为。非 systemd 的发行版不在支持范围内（见 [`super`] 的平台契约）。
//!
//! `run_as_service` 由 systemd 拉起，没有终端，但**必须自己接管 SIGTERM**：
//! systemd 停止服务时发 SIGTERM，不注册处理器的话默认动作会立刻杀掉进程，
//! [`crate::server`] 的 drain 分支永远跑不到——"等活跃连接处理完再退出"就成了
//! 只在前台成立的承诺。

use anyhow::{Context, Result};
use service_manager::{ServiceInstallCtx, ServiceLabel, ServiceManager};

use crate::app::{bootstrap, LaunchMode, Shutdown, Startup};

use super::parse_service_args;

/// 查询 systemd 单元的细分状态（`failed` / `activating` / `inactive` ...）
///
/// `service-manager` 把 `systemctl status` 的退出码 3 统一映射成 `Stopped(None)`，
/// `failed` / `activating` 与普通 `inactive` 都落在这一类。用 `is-active` 而不是
/// `status`：前者直接输出状态词，不依赖退出码含义。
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

/// 安装服务：写 systemd unit 到 `/etc/systemd/system`，需要 root
pub(super) fn install(ctx: ServiceInstallCtx) -> Result<()> {
    let manager: Box<dyn ServiceManager> =
        Box::new(service_manager::SystemdServiceManager::system());
    manager.install(ctx).context("Failed to install service")?;
    Ok(())
}

/// 服务进程入口（`--run-as-service` 分支）
///
/// 装配与日志落点与 Windows 服务共用 [`crate::app::Startup`]，错误向上传播
/// （非零退出码 → systemd 标记 failed）。关停走 [`Shutdown::Signals`]：
/// 接住 SIGTERM 后先 drain 再退出，与前台 `start` 同一条优雅关停路径。
pub fn run_as_service() -> Result<()> {
    let start_args = parse_service_args()?;
    let startup = Startup::from_run_args(&start_args, LaunchMode::Service)?;
    bootstrap::log_service_banner(startup.args());

    // 与 Windows 服务对称：无论 drain 是否报错都先记一条停止横幅，再原样传播错误。
    // 少了这一句，`bootstrap::log_service_stopped` 在 Linux 上就是死代码
    // （clippy `-D dead-code` 会直接判 CI 失败）。
    let result = startup.run(Shutdown::Signals);
    bootstrap::log_service_stopped();
    result
}
