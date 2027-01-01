//! 启动装配：把「命令行 → 运行时配置 → 日志 → Tokio 运行时 → `run_server`」收敛到一处
//!
//! 前台 `start`、Windows 服务、Linux 服务三条入口的装配顺序本应完全一致，只有
//! **关停信号来源**与**日志落点**因平台而异。此前三份实现各写一遍，差异已经开始
//! 漂移（Windows 把 `run_server` 的错误吞成"正常停止"，Unix 传播为失败退出），
//! 因此这里只保留两处平台相关的决策：
//!
//! - [`LaunchMode`]：前台还是服务（决定日志是否必须落文件）
//! - [`Shutdown`]：自己监听信号 / 由服务管理器注入
//!
//! 其余步骤（解析、校验、建运行时、错误传播）只有一份实现。

use anyhow::{Context, Result};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

use crate::config::{Args, ServerRunArgs};
use crate::server;
use crate::support::logging;

/// 启动形态：只影响日志落点
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// 前台 `start`：日志按配置决定，未配置则只写终端
    Foreground,
    /// 系统服务（SCM / systemd）：没有终端，未配置日志文件时必须落到文件
    Service,
}

/// 关停信号来源
///
/// 只有两种合法来源：一条路径都不许"不注册关停"——那等于让 SIGTERM 的默认动作
/// 直接杀进程，`run_server` 的 drain 分支永远跑不到，配置里"等活跃连接处理完"
/// 的承诺变成空话（Linux 服务模式曾因此丢过优雅关停）。
pub enum Shutdown {
    /// 自行监听 SIGINT / SIGTERM
    ///
    /// 用于前台 `start` 与 Linux 服务模式：systemd 停止服务时发 SIGTERM，
    /// 必须由进程自己接住，才能先进 drain 再退出。
    Signals,
    /// 由调用方注入：Windows 服务控制处理器收到 Stop / Shutdown 后发送
    Channel(oneshot::Receiver<()>),
}

/// 装配完成后的启动上下文
///
/// 构造即完成"解析参数 + 装日志"，[`Startup::run`] 负责建运行时并阻塞到退出。
/// 配置校验（端口冲突、超时非零等）仍在 `run_server` 入口，避免两处各校验一半。
/// Windows 服务需要在两者之间插入 SCM 状态迁移（StartPending → Running），
/// 因此拆成两步而不是一个 `run_all`。
pub struct Startup {
    args: Args,
}

impl Startup {
    /// 解析运行参数、装好日志
    ///
    /// 日志在构造期就绪：装配过程中任何失败都能落进日志文件，而不是只打到已经
    /// 不存在的 stderr 上（服务模式下 stderr 没有接收方）。
    pub fn from_run_args(run_args: &ServerRunArgs, mode: LaunchMode) -> Result<Self> {
        let args = Args::from_run_args(run_args)?;

        let log_file = match mode {
            LaunchMode::Foreground => args.log_file.clone(),
            // 服务模式没有终端：未配置日志文件时落到可执行文件旁边。工作目录由
            // SCM（System32）或 systemd（/）决定，不可依赖。
            LaunchMode::Service => Some(
                args.log_file.clone().unwrap_or_else(service_log_file),
            ),
        };
        logging::setup_logging(&log_file, &args.log_level)?;

        Ok(Self { args })
    }

    /// 合并后的运行时配置
    pub fn args(&self) -> &Args {
        &self.args
    }

    /// 建好运行时，接上关停信号，阻塞到服务器退出
    ///
    /// `run_server` 的错误原样返回：调用方据平台语义决定如何呈现
    /// （前台打错误退出 / 服务写日志并置失败状态），但**不得吞掉**——
    /// 吞掉会让"端口绑定失败"在服务管理器看来是一次正常停止，重启策略失效。
    pub fn run(self, shutdown: Shutdown) -> Result<()> {
        let runtime = create_runtime(self.args.multi_thread)?;
        // 两个分支都产出真实的接收端：没有"不注册"这一档（见 [`Shutdown`]）
        let shutdown_rx = match shutdown {
            Shutdown::Signals => spawn_shutdown_signal(&runtime)?,
            Shutdown::Channel(rx) => rx,
        };
        runtime.block_on(server::run_server(&self.args, Some(shutdown_rx)))
    }
}

/// 服务模式下未配置日志文件时的落点：可执行文件同目录的 `proxy.log`
///
/// 取不到可执行文件路径（极罕见）时退回相对路径 `proxy.log`，而不是放弃落盘：
/// 服务日志是排查启动失败的唯一线索。
fn service_log_file() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .map(|exe| {
            let mut path = exe;
            path.set_file_name("proxy.log");
            path
        })
        .unwrap_or_else(|| std::path::PathBuf::from("proxy.log"))
}

/// 创建 Tokio 运行时，根据参数选择单线程或多线程
pub fn create_runtime(multi_thread: bool) -> Result<Runtime> {
    if multi_thread {
        Runtime::new().context("无法创建多线程 Tokio 运行时")
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("无法创建单线程 Tokio 运行时")
    }
}

/// 监听操作系统关停信号，触发优雅关停
///
/// 前台 `start` 与 Linux 服务模式共用这一份实现：systemd 停止服务发的是 SIGTERM，
/// 和 Ctrl+C 一样属于"可以等活跃连接处理完再退"的信号。
/// - Linux：SIGINT（Ctrl+C）与 SIGTERM
/// - Windows：Ctrl+C（服务模式走 SCM 控制处理器，见 `service::windows`）
///
/// 返回的接收端交给 [`crate::server::run_server`] 的 `shutdown_rx`。
fn spawn_shutdown_signal(runtime: &Runtime) -> Result<oneshot::Receiver<()>> {
    let (tx, rx) = oneshot::channel();

    #[cfg(target_os = "linux")]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // 信号注册依赖 Tokio 的 I/O/信号驱动器，必须在运行时上下文内完成，
        // 否则 reactor 尚未就绪会直接 panic（linux 前台/服务启动必现）。
        let _guard = runtime.enter();
        let mut sigint = signal(SignalKind::interrupt()).context("无法注册 SIGINT 信号处理器")?;
        let mut sigterm = signal(SignalKind::terminate()).context("无法注册 SIGTERM 信号处理器")?;
        runtime.spawn(async move {
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
            let _ = tx.send(());
        });
    }

    #[cfg(windows)]
    {
        runtime.spawn(async move {
            // 注册失败仅影响优雅关停能力，不影响代理主流程本身，故忽略错误
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = tx.send(());
            }
        });
    }

    Ok(rx)
}

/// 服务启动横幅（两种平台共用一份文案，避免"Windows 只说 starting、Unix 报端口"的漂移）
pub fn log_service_banner(args: &Args) {
    match (args.port, args.tls.as_ref().map(|t| t.https_port)) {
        (Some(http_port), Some(https_port)) => log::info!(
            "Rust Proxy Service starting... HTTP port: {}, HTTPS port: {}",
            http_port,
            https_port
        ),
        (Some(http_port), None) => {
            log::info!("Rust Proxy Service starting... HTTP port: {}", http_port)
        }
        (None, Some(https_port)) => log::info!(
            "Rust Proxy Service starting... HTTPS port: {} (HTTP disabled)",
            https_port
        ),
        (None, None) => log::info!("Rust Proxy Service starting... (no listener enabled)"),
    }
}

/// 服务停止横幅
pub fn log_service_stopped() {
    log::info!("Rust Proxy Service stopped");
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// 回归：在全新的运行时上下文之外注册 unix 关停信号曾触发
    /// "there is no reactor running" panic（Linux 启动即崩溃）。
    #[test]
    fn spawn_shutdown_signal_outside_runtime_context_does_not_panic() {
        let runtime = create_runtime(false).expect("创建单线程运行时");
        let mut rx = spawn_shutdown_signal(&runtime).expect("注册关停信号");
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }
}
