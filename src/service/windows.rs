//! Windows 服务：SCM 安装与 `--run-as-service` 分派
//!
//! `windows_service` crate 的 API 是"注册控制处理器 + 阻塞在 dispatcher"的模型，
//! 与 Linux 侧"接住 SIGTERM 后 drain"完全不同，因此单独成文件；本模块只在
//! `cfg(windows)` 下参与编译。
//!
//! 服务生命周期：`StartPending` → `Running` → `StopPending` → `Stopped`。
//! 收到 `Stop` / `Shutdown` 控制信号时通过 oneshot 通知 [`crate::server::run_server`]
//! 进入优雅关停，随后才把状态置为 `Stopped`，避免 SCM 认为服务"卡死"。
//!
//! 装配（解析参数、日志、运行时）走 [`crate::app::Startup`]，本模块只剩 Windows
//! 独有的 SCM 状态机与控制处理器。`run_server` 的失败**必须传播**并以非零退出码
//! 写回 SCM：吞掉它会让"端口绑定失败"看起来像一次正常停止，配置的
//! `RestartPolicy`（on-failure）也就永远不会触发。

use anyhow::{Context, Result};
use log::error;
use service_manager::{ServiceInstallCtx, ServiceLabel, ServiceManager};
use std::ffi::OsString;
use std::sync::Mutex;
use tokio::sync::oneshot;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

use crate::app::{bootstrap, LaunchMode, Shutdown, Startup};

use super::{parse_service_args, DEFAULT_SERVICE_DESCRIPTION};

/// SCM 里的服务名与 `ServiceLabel` 必须一致，否则 install 之后 status / stop 找不到
const SERVICE_NAME: &str = super::SERVICE_LABEL;

/// 关停信号发送端：控制处理器运行在 SCM 的线程上，只能通过静态变量把信号交给主线程
static SHUTDOWN_TX: Mutex<Option<oneshot::Sender<()>>> = Mutex::new(None);

define_windows_service!(ffi_service_main, service_main);

/// 安装服务，并补一条 `sc description`
///
/// `service-manager` 的 `ServiceInstallCtx` 未暴露描述字段，而 SCM 原生支持，
/// 因此装完之后再补一条 `sc` 命令。失败只告警不中断：描述属于展示信息，
/// 服务本身已经装好，不该因为这一步失败而报错。
pub(super) fn install(ctx: ServiceInstallCtx) -> Result<()> {
    let manager =
        <dyn ServiceManager>::native().context("Failed to detect service management platform")?;

    manager.install(ctx).context("Failed to install service")?;
    set_service_description(DEFAULT_SERVICE_DESCRIPTION);
    Ok(())
}

fn set_service_description(description: &str) {
    match std::process::Command::new("sc")
        .args(["description", SERVICE_NAME, description])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => println!(
            "Warning: Failed to set service description: {}",
            String::from_utf8_lossy(&o.stderr)
        ),
        Err(e) => println!("Warning: Failed to run sc: {}", e),
    }
}

/// 查询 SCM 的原始状态
///
/// `service-manager` 的 `status()` 把 `sc query` 输出里任何非 RUNNING 的取值都压成
/// `Stopped(None)`（依赖源码 `sc.rs`），所以 STOP_PENDING 看起来和已停止一样。
/// 卸载紧跟停止时这会撞上 "marked for deletion"，因此这里直接问 SCM。
///
/// 返回小写状态词，与 systemd 的 `is-active` 同一套词汇，上层用
/// [`super::is_transitional`] 统一判断。服务不存在或无权访问时返回 `None`。
pub(super) fn scm_state(label: &ServiceLabel) -> Option<&'static str> {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager as Scm, ServiceManagerAccess};

    let manager = Scm::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let service = manager
        .open_service(label.to_qualified_name(), ServiceAccess::QUERY_STATUS)
        .ok()?;
    let status = service.query_status().ok()?;

    Some(match status.current_state {
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Running => "running",
        ServiceState::ContinuePending => "continue_pending",
        ServiceState::PausePending => "pause_pending",
        ServiceState::Paused => "paused",
    })
}

/// 把当前进程交给 SCM 的 dispatcher（`--run-as-service` 分支的入口）
pub fn run_as_service() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("Failed to start service dispatcher")?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        error!("Service error: {}", e);
    }
}

/// 上报一次服务状态
///
/// 六个字段里有四个在所有迁移中取值固定，抽出来避免每个状态各写一遍
/// （历史上 `StartPending` 与 `Running` 的 `controls_accepted` 就曾不一致）。
fn report_status(
    handle: &ServiceStatusHandle,
    state: ServiceState,
    accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    wait_hint: std::time::Duration,
) -> windows_service::Result<()> {
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accepted,
        exit_code,
        checkpoint: 0,
        wait_hint,
        process_id: None,
    })
}

fn run_service() -> Result<()> {
    // ── 装配：解析参数 → 装日志 → 启动横幅（与 Unix 服务共用一份实现）──
    let start_args = parse_service_args()?;
    let startup = Startup::from_run_args(&start_args, LaunchMode::Service)?;
    bootstrap::log_service_banner(startup.args());

    // ── SCM 状态机：StartPending → Running ──
    let status_handle = service_control_handler::register(SERVICE_NAME, handle_control)
        .context("Failed to register service control handler")?;
    let accept_stop = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;

    report_status(
        &status_handle,
        ServiceState::StartPending,
        accept_stop,
        ServiceExitCode::Win32(0),
        std::time::Duration::from_secs(2),
    )?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    // 锁 poison 容错：服务生命周期的锁，panic 后继续使用内部状态
    {
        let mut guard = SHUTDOWN_TX.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(shutdown_tx);
    }

    report_status(
        &status_handle,
        ServiceState::Running,
        accept_stop,
        ServiceExitCode::Win32(0),
        std::time::Duration::default(),
    )?;

    // ── 跑服务器（阻塞到关停；错误不吞）──
    let result = startup.run(Shutdown::Channel(shutdown_rx));
    if let Err(e) = &result {
        error!("Server error: {}", e);
    }

    // ── StopPending → Stopped：退出码反映真实结果 ──
    let exit_code = if result.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::Win32(1)
    };

    report_status(
        &status_handle,
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        std::time::Duration::from_secs(2),
    )?;
    report_status(
        &status_handle,
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        std::time::Duration::default(),
    )?;

    bootstrap::log_service_stopped();
    result
}

fn handle_control(control: ServiceControl) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            log::info!(
                "Received {} control signal",
                if control == ServiceControl::Stop {
                    "stop"
                } else {
                    "shutdown"
                }
            );
            // 与 `run_service` 一致：锁 poison 时仍取出信号，避免 Stop 被静默吞掉
            let mut tx = SHUTDOWN_TX.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sender) = tx.take() {
                let _ = sender.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}
