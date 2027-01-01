//! 系统服务安装与管理（Windows SCM / Linux systemd）
//!
//! 对外只有六个入口：[`install_service`] / [`uninstall_service`] / [`start_service`] /
//! [`stop_service`] / [`restart_service`] / [`status_service`]，以及服务进程内的
//! [`run_as_service`]。
//!
//! **平台契约：只支持 Windows 与 Linux（systemd）**，其余平台直接编译失败（见文件
//! 末尾的 `compile_error!`）。不做"探测降级"——`<dyn ServiceManager>::native()` 在
//! 容器、非 systemd 发行版、macOS 上会悄悄换一套机制，把"装到哪"变成不确定行为。
//!
//! 平台差异压到两个函数（各子模块的 `install` 与 `run_as_service`）：
//! - **Linux**：显式 `SystemdServiceManager::system()` 写 unit，状态额外用
//!   `systemctl is-active` 细分 failed / activating；
//! - **Windows**：原生 SCM manager，装完补一条 `sc description`。
//!
//! 服务命令行的**拼装**在 [`crate::config::ServiceArgs::to_argv`]（`config` 层）：
//! 它只依赖配置类型，与平台无关；放进平台分支就意味着三份字面量各自漂移
//! （前三轮修掉的 B10 正是这个问题）。本模块只负责定位可执行文件与工作目录。

use anyhow::{Context, Result};
use clap::Parser;
use service_manager::{
    RestartPolicy, ServiceInstallCtx, ServiceLabel, ServiceManager, ServiceStartCtx, ServiceStatus,
    ServiceStatusCtx, ServiceStopCtx, ServiceUninstallCtx,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::config::{RunAsServiceArgs, ServerRunArgs};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::run_as_service;
#[cfg(windows)]
pub use windows::run_as_service;

// 平台契约：只有两套实现，其他平台不提供"尽力而为"的降级。
#[cfg(not(any(windows, target_os = "linux")))]
compile_error!(
    "rust-proxy 的系统服务只支持 Windows 与 Linux (systemd)；\
     其他平台请直接用前台 `start` 子命令运行"
);

/// 服务名（SCM 的服务名 / systemd 的 unit 名 / `ServiceLabel`）
const SERVICE_LABEL: &str = "rust-proxy";

/// 服务描述（仅 Windows 使用：`sc description` 需要，Linux 的 systemd unit 描述另配）
#[cfg(windows)]
const DEFAULT_SERVICE_DESCRIPTION: &str = "Rust HTTP Proxy Server";

/// 停止后等待状态迁移的上限
///
/// 固定 sleep 既慢又不可靠：服务本来就停着时要白等，drain 慢的时候又不够
/// （活跃 CONNECT 隧道可能几十秒才收尾）。改为轮询（见 [`wait_until_stopped`]），
/// 这里只兜住"永远停不下来"的极端情况：与 SCM 的 30 秒等待提示同一量级。
const SERVICE_STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// 状态轮询间隔：每次轮询在 Linux 上是 `systemctl` 子进程、在 Windows 上是 SCM 查询，
/// 别打太密
const SERVICE_STOP_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// start 后复检的短暂等待：Type=simple 的 unit 在 `systemctl start` 返回时可能
/// 还没完成 active/failed 迁移，立刻查一次状态会有竞态。
const SERVICE_START_VERIFY_GRACE: Duration = Duration::from_millis(300);

/// 构造服务名对应的 [`ServiceLabel`]
///
/// 常量非法只可能是代码写错（`ServiceLabel` 只拒绝空白与非法字符），
/// 用 `expect` 而不是 `unwrap` 把这条前提写进 panic 信息里。
fn service_label() -> ServiceLabel {
    SERVICE_LABEL
        .parse()
        .expect("SERVICE_LABEL must be a valid service label")
}

/// 平台原生 manager（uninstall / start / stop / status 共用）
///
/// 平台契约要求 Linux 只用 systemd，不能走 `<dyn ServiceManager>::native()` 探测
/// （在容器或非 systemd 发行版会悄悄退化成 sysv/OpenRC）；Windows 仍用 native SCM。
#[cfg(target_os = "linux")]
fn native_manager() -> Result<Box<dyn ServiceManager>> {
    Ok(Box::new(service_manager::SystemdServiceManager::system()))
}

#[cfg(windows)]
fn native_manager() -> Result<Box<dyn ServiceManager>> {
    <dyn ServiceManager>::native().context("Failed to detect service management platform")
}

/// 查询"停在半路"的细分状态（Windows 的 pending 态 / systemd 的 activating 等）
///
/// `service-manager` 只看"是不是 RUNNING"，Windows 侧的 `sc query` 解析把任何非
/// RUNNING 的取值都压成 `Stopped(None)`（依赖源码 `sc.rs` 的 `status`），所以
/// STOP_PENDING 会被误判成"已停止"。这里补一次平台原生的状态查询。
#[cfg(target_os = "linux")]
fn platform_inactive_state(label: &ServiceLabel) -> Option<String> {
    linux::inactive_state(label)
}

#[cfg(windows)]
fn platform_inactive_state(label: &ServiceLabel) -> Option<String> {
    windows::scm_state(label).map(str::to_string)
}

/// 过渡态：已经收到停止请求、但进程还没退干净
///
/// 停在这里就卸载，SCM 会把服务标成 "marked for deletion"，紧接着的 start / install
/// 都会失败——这正是原来固定 `sleep(2s)` 想盖住的问题。判断依据是平台原生状态，
/// 不是 `ServiceStatus`（后者在 Windows 上不区分 pending）。
fn is_transitional(state: Option<&str>) -> bool {
    matches!(
        state,
        Some(
            "start_pending"
                | "stop_pending"
                | "continue_pending"
                | "pause_pending"
                | "activating"
                | "reloading"
                | "deactivating"
        )
    )
}

/// 状态展示文本（纯函数，便于不依赖 systemd 的字符串级测试）
fn render_status(status: &ServiceStatus, inactive_state: Option<&str>) -> String {
    match status {
        ServiceStatus::Running => "Service is running".to_string(),
        ServiceStatus::NotInstalled => "Service is not installed".to_string(),
        ServiceStatus::Stopped(reason) => {
            let suffix = reason
                .as_deref()
                .filter(|r| !r.is_empty())
                .map(|r| format!(": {r}"))
                .unwrap_or_default();
            match inactive_state {
                Some("failed") => {
                    format!("Service is failed (unit entered failed state){suffix}")
                }
                Some(state @ ("activating" | "reloading" | "start_pending" | "continue_pending")) => {
                    format!("Service is starting ({state}){suffix}")
                }
                Some(state @ ("deactivating" | "stop_pending")) => {
                    format!("Service is stopping ({state}){suffix}")
                }
                // "stopped"（SCM）/ "inactive"（systemd）/ "unknown" 是正常停止，不加后缀
                Some(state) if !matches!(state, "stopped" | "inactive" | "unknown") => {
                    format!("Service is stopped ({state}){suffix}")
                }
                _ => format!("Service is stopped{suffix}"),
            }
        }
    }
}

/// 服务日志排查提示（Linux 给出 systemctl 命令，Windows 只给通用建议）
fn service_log_hints(label: &ServiceLabel) -> String {
    #[cfg(target_os = "linux")]
    {
        let name = label.to_script_name();
        format!(
            "Next steps:\n  systemctl status {name}\n  journalctl -u {name} -n 50 --no-pager"
        )
    }
    #[cfg(windows)]
    {
        format!("Check the service manager logs for '{}' for details.", label)
    }
}

/// 解析服务模式下的运行参数
///
/// 系统服务启动时（Windows SCM / systemd），命令行由 [`install_service`] 生成，
/// 形如 `rust-proxy --run-as-service --port 8080 --log-level info`。这条路径不经过
/// 顶层 `Cli`（`--run-as-service` 不是子命令），因此用 [`RunAsServiceArgs`]
/// （`--run-as-service` + `#[command(flatten)] ServerRunArgs`）复用同一套 `#[arg]` 定义。
///
/// 相比此前手写的逐参数 `match`，新增一个 flag 时只需改 `ServerRunArgs` 一处，
/// 不会再出现"CLI 支持、服务模式静默丢配置"的漏项。
///
/// 解析失败时 **fail-fast**：打印明确 error 并返回错误（进程以非零码退出）。
/// clap 的错误文本会指出具体参数（`--port` / 未知参数名），错误信息直接复用，
/// 避免"服务静默按默认值启动、认证配置丢失"的 fail-open 风险。
fn parse_service_args() -> Result<ServerRunArgs> {
    parse_service_args_from(std::env::args_os())
}

/// [`parse_service_args`] 的可测试版本：从给定 argv 解析服务模式参数
///
/// 单独抽出是为了在不篡改进程全局 argv 的情况下覆盖失败路径（单元测试只能
/// 安全地传自定义参数）。错误文案包含具体失败参数，便于服务日志定位。
fn parse_service_args_from<I, T>(argv: I) -> Result<ServerRunArgs>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match RunAsServiceArgs::try_parse_from(argv) {
        Ok(parsed) => Ok(parsed.run_args),
        Err(e) => {
            log::error!("Failed to parse service-mode arguments: {}", e);
            Err(anyhow::anyhow!("Invalid service-mode arguments: {}", e))
        }
    }
}

/// 把安装时的参数翻译成服务进程的启动命令行
///
/// 返回 `(可执行文件, 工作目录, 参数列表)`。命令行只带**显式指定**的选项：
/// 没传的项留给配置文件与默认值决定，避免安装时把当时的默认值固化进服务定义
/// （改默认值后老服务仍按旧值跑）。
fn build_service_command(run_args: &ServerRunArgs) -> Result<(PathBuf, PathBuf, Vec<OsString>)> {
    let exe_path = std::env::current_exe().context("Failed to get current executable path")?;
    let exe_dir = exe_path
        .parent()
        .context("Failed to get executable directory")?
        .to_path_buf();

    // argv 拼装全部收敛到 `ServiceArgs::to_argv`（见 `config/service_argv.rs`），
    // 这里只负责定位可执行文件与工作目录。
    let command_args = crate::config::ServiceArgs::from_run_args(run_args).to_argv()?;

    Ok((exe_path, exe_dir, command_args))
}

pub fn install_service(run_args: &ServerRunArgs) -> Result<()> {
    let (program, working_directory, args) = build_service_command(run_args)?;
    let label = service_label();

    let ctx = ServiceInstallCtx {
        label: label.clone(),
        program,
        args,
        contents: None,
        username: None,
        autostart: true,
        environment: None,
        restart_policy: RestartPolicy::default(),
        working_directory: Some(working_directory),
    };

    #[cfg(windows)]
    windows::install(ctx)?;
    #[cfg(target_os = "linux")]
    linux::install(ctx)?;

    println!("Service installed successfully: {}", label);
    Ok(())
}

/// 停止结果的两种"已不在运行"
///
/// `stop` 与 `uninstall` 对"没装"的期望相反：uninstall 当成功（幂等），stop 必须
/// 报错，否则会打印一句"已停止"而其实什么都没发生。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopOutcome {
    Stopped,
    NotInstalled,
}

/// 停止服务，并等它真正退到"已停止"
///
/// 四步都是踩过的坑：
/// 1. 先判定"没装"，别让 `stop` 抛平台各自的错误码——systemd 的 "Unit not loaded"
///    与 SCM 的 1062 文案完全不同，靠字符串映射不可靠；
/// 2. 只要装了就先尝试 `stop`，**不按 `ServiceStatus` 决定要不要停**：systemd 把
///    `activating` 也归进 `Stopped`，跳过 stop 会让启动中的服务一直卡到超时；
/// 3. `stop` 失败后复查一次状态：查到 `Running` 到真正调用之间有竞态，进程可能
///    自己退了（或本来就没启动），此时不该把失败报给用户；
/// 4. 轮询等状态迁移，而不是固定 `sleep`（见 [`wait_until_stopped`]），且判据是
///    **平台原生状态**：Windows 的 STOP_PENDING 在 `ServiceStatus` 里已经表现为
///    `Stopped`，只看后者会在进程还在 drain 时就去卸载。
fn stop_and_wait(manager: &dyn ServiceManager, label: &ServiceLabel) -> Result<StopOutcome> {
    let probe = || -> Result<ServiceStatus> {
        manager
            .status(ServiceStatusCtx {
                label: label.clone(),
            })
            .context("Failed to get service status")
    };

    if matches!(probe()?, ServiceStatus::NotInstalled) {
        return Ok(StopOutcome::NotInstalled);
    }

    if let Err(e) = manager.stop(ServiceStopCtx {
        label: label.clone(),
    }) {
        // 已停止 / 正在停止时 `stop` 也会失败（SCM 返回 1062），复查后放行
        if matches!(probe(), Ok(ServiceStatus::Running) | Err(_)) {
            return Err(anyhow::Error::new(e).context("Failed to stop service"));
        }
    }

    let settled = || -> Result<bool> {
        match probe()? {
            ServiceStatus::Running => Ok(false),
            ServiceStatus::NotInstalled => Ok(true),
            // 平台状态查不到（权限不足 / 服务刚消失）时只能信 `ServiceStatus`
            ServiceStatus::Stopped(_) => {
                Ok(!is_transitional(platform_inactive_state(label).as_deref()))
            }
        }
    };

    wait_until_stopped(settled, SERVICE_STOP_TIMEOUT, SERVICE_STOP_POLL_INTERVAL)
        .with_context(|| format!("Service '{}' did not stop in time", label))?;
    Ok(StopOutcome::Stopped)
}

/// 轮询直到服务真的停止
///
/// `settled` 返回 `true` = 已经不在运行、也没有停在过渡态。用闭包而不是
/// `&dyn ServiceManager`，只为了单测能喂假的判定序列。
fn wait_until_stopped<S>(mut settled: S, timeout: Duration, interval: Duration) -> Result<()>
where
    S: FnMut() -> Result<bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if settled()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow::anyhow!("service still stopping after {:?}", timeout));
        }
        std::thread::sleep(interval);
    }
}

pub fn uninstall_service() -> Result<()> {
    let label = service_label();
    let manager = native_manager()?;

    // 先停再卸：SCM 拒绝卸载 Running 的服务；systemd 会把 unit 文件删掉但进程还在，
    // 留下"文件没了、进程还在"的僵尸状态，比卸载失败更难收拾。
    // 没装就当成功（幂等），文案复用 `render_status`，别和 `status` 命令说两套话。
    if stop_and_wait(&*manager, &label)? == StopOutcome::NotInstalled {
        println!("{}", render_status(&ServiceStatus::NotInstalled, None));
        return Ok(());
    }

    manager
        .uninstall(ServiceUninstallCtx {
            label: label.clone(),
        })
        .context("Failed to uninstall service")?;

    println!("Service uninstalled successfully");
    Ok(())
}

pub fn start_service() -> Result<()> {
    let label = service_label();
    let manager = native_manager()?;

    start_and_verify(&*manager, &label)?;
    println!("Service started successfully");
    Ok(())
}

/// 启动服务，并验证它真的在跑
///
/// Linux：`systemctl start` 对 Type=simple 的 unit 只保证"已 fork"，进程随后立刻
/// 退出时它仍返回 0。必须复检状态，否则会把失败的服务报告成启动成功。
fn start_and_verify(manager: &dyn ServiceManager, label: &ServiceLabel) -> Result<()> {
    manager
        .start(ServiceStartCtx {
            label: label.clone(),
        })
        .context("Failed to start service")?;

    // 用 `cfg!` 而非 `#[cfg]`，让这段代码在所有平台都参与类型检查，运行时仅 Linux 生效。
    if cfg!(target_os = "linux") {
        let probe = || {
            manager.status(ServiceStatusCtx {
                label: label.clone(),
            })
        };

        let mut status = probe();
        if !matches!(&status, Ok(ServiceStatus::Running)) {
            std::thread::sleep(SERVICE_START_VERIFY_GRACE);
            status = probe();
        }

        match status {
            Ok(ServiceStatus::Running) => {}
            Ok(status) => {
                let inactive = platform_inactive_state(label);
                eprintln!(
                    "Service did not stay running: {}\n{}",
                    render_status(&status, inactive.as_deref()),
                    service_log_hints(label)
                );
                return Err(anyhow::anyhow!(
                    "Service '{}' failed to stay running",
                    label
                ));
            }
            Err(e) => {
                eprintln!(
                    "Failed to verify service status after start: {e}\n{}",
                    service_log_hints(label)
                );
                return Err(anyhow::anyhow!(
                    "Failed to verify service status after start: {e}"
                ));
            }
        }
    }

    Ok(())
}

pub fn stop_service() -> Result<()> {
    let label = service_label();
    let manager = native_manager()?;

    if stop_and_wait(&*manager, &label)? == StopOutcome::NotInstalled {
        return Err(anyhow::anyhow!("Service '{}' is not installed", label));
    }

    println!("Service stopped successfully");
    Ok(())
}

pub fn restart_service() -> Result<()> {
    let label = service_label();
    let manager = native_manager()?;

    // 不复用 `stop_service` / `start_service`：那两个各打一行成功文案，而 restart
    // 只想说一句；顺带省掉重复的 manager 探测与重复的等待。
    if stop_and_wait(&*manager, &label)? == StopOutcome::NotInstalled {
        return Err(anyhow::anyhow!("Service '{}' is not installed", label));
    }
    start_and_verify(&*manager, &label)?;

    println!("Service restarted successfully");
    Ok(())
}

pub fn status_service() -> Result<()> {
    let label = service_label();
    let manager = native_manager()?;

    let status = manager
        .status(ServiceStatusCtx {
            label: label.clone(),
        })
        .context("Failed to get service status")?;

    let inactive = match &status {
        ServiceStatus::Stopped(_) => platform_inactive_state(&label),
        _ => None,
    };
    println!("{}", render_status(&status, inactive.as_deref()));

    // failed 是启动失败后 systemd 留下的状态，普通 stopped（用户主动 stop）不需要提示。
    if inactive.as_deref() == Some("failed") {
        println!("{}", service_log_hints(&label));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// 快照夹具目录（与 `tests/config_golden.rs` 共用）
    fn golden_path(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/config_golden")
            .join(name)
    }

    /// 断言/更新服务 argv 金标准
    ///
    /// `UPDATE_GOLDEN=1` 时写入基线；其余情况只读。
    fn assert_golden(name: &str, actual: &str) {
        let path = golden_path(name);
        let actual = actual.replace("\r\n", "\n");
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().expect("fixture parent"))
                .expect("create fixture dir");
            std::fs::write(&path, &actual)
                .unwrap_or_else(|e| panic!("write golden {}: {e}", path.display()));
            return;
        }
        let expected = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing golden {}: {e}", path.display()));
        assert_eq!(
            expected.replace("\r\n", "\n"),
            actual,
            "golden mismatch: {}",
            path.display()
        );
    }

    /// 路径的稳定展示形式（去掉 Windows canonicalize 的 `\\?\` 前缀）
    fn norm_str(path: &Path) -> String {
        path.display()
            .to_string()
            .replace('\\', "/")
            .replace("//?/", "")
    }

    /// 把 argv 渲染成稳定文本，并归一化本机路径
    fn render_argv(args: &[OsString]) -> String {
        let cwd = std::env::current_dir().expect("cwd");
        args.iter()
            .map(|a| a.to_string_lossy().into_owned().replace('\\', "/").replace("//?/", ""))
            .collect::<Vec<_>>()
            .join("\n")
            .replace(&norm_str(&cwd), "<CWD>")
    }

    /// 服务 argv 金标准：默认空、全字段显式、auth 永不出现
    #[test]
    fn test_golden_service_argv() {
        let mut out = String::new();

        out.push_str("===== default =====\n");
        let (_, _, args) = build_service_command(&ServerRunArgs::default()).unwrap();
        out.push_str(&render_argv(&args));
        out.push('\n');

        // 全字段显式（config 用临时文件，验证 canonicalize）
        let dir = std::env::temp_dir().join(format!(
            "rust_proxy_service_golden_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "port = 8080\n").unwrap();

        let source = ServerRunArgs {
            config: Some(cfg.clone()),
            port: Some(8081),
            log_file: Some(PathBuf::from("logs/proxy.log")),
            timeout: Some(9),
            log_level: Some(crate::support::logging::LogLevel::Debug),
            multi_thread: true,
            https_port: Some(9443),
            tls_cert: Some(PathBuf::from("cert.pem")),
            tls_key: Some(PathBuf::from("key.pem")),
            proxy_protocol_mode: Some(crate::config::ProxyProtocolMode::Require),
            proxy_protocol: false,
            proxy_protocol_trusted_ips: vec![
                "10.0.0.1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
            ],
            path_proxy_prefix: Some("px".into()),
            path_proxy_insecure: true,
        };

        out.push_str("===== all_explicit =====\n");
        let (_, _, args) = build_service_command(&source).unwrap();
        let mut rendered = render_argv(&args).replace(&norm_str(&dir), "<CONFIG_DIR>");
        if let Ok(canon) = dir.canonicalize() {
            rendered = rendered.replace(&norm_str(&canon), "<CONFIG_DIR>");
        }
        out.push_str(&rendered);
        out.push('\n');

        // 安全不变量：auth 密码不在结构里，也不得出现在 argv 中
        assert!(
            !args.iter().any(|a| {
                let s = a.to_string_lossy();
                s.contains("--auth") || s.contains("password") || s.contains("secret")
            }),
            "auth material must never reach service argv: {:?}",
            args
        );

        // 旧 `--proxy-protocol` 兼容参数单独快照
        out.push_str("===== legacy_proxy_protocol =====\n");
        let legacy = ServerRunArgs {
            proxy_protocol: true,
            ..Default::default()
        };
        let (_, _, args) = build_service_command(&legacy).unwrap();
        out.push_str(&render_argv(&args));
        out.push('\n');

        let _ = std::fs::remove_dir_all(&dir);
        assert_golden("service_argv.txt", &out);
    }

    /// 服务模式解析失败必须 fail-fast，且错误信息指出具体参数
    #[test]
    fn test_parse_service_args_fail_fast_reports_offending_argument() {
        // 非数字端口：clap 的错误包含参数名与非法值
        let err = parse_service_args_from([
            "rust-proxy",
            "--run-as-service",
            "--port",
            "not-a-port",
        ])
        .expect_err("invalid --port must fail");
        let msg = err.to_string();
        assert!(msg.contains("--port"), "error must name --port: {msg}");
        assert!(
            msg.contains("not-a-port"),
            "error must show invalid value: {msg}"
        );

        // 未知参数：错误包含未知参数名
        let err = parse_service_args_from(["rust-proxy", "--run-as-service", "--bogus"])
            .expect_err("unknown flag must fail");
        let msg = err.to_string();
        assert!(msg.contains("--bogus"), "error must name --bogus: {msg}");
    }

    /// 合法服务参数走同一条解析路径（正常路径回归）
    #[test]
    fn test_parse_service_args_accepts_valid_argv() {
        let parsed = parse_service_args_from([
            "rust-proxy",
            "--run-as-service",
            "--port",
            "9090",
            "--log-level",
            "debug",
        ])
        .expect("valid argv must parse");
        assert_eq!(parsed.port, Some(9090));
        assert_eq!(parsed.log_level, Some(crate::support::logging::LogLevel::Debug));
    }

    /// 服务模式参数必须由 clap 统一解析
    ///
    /// 此前是手写 `match` 逐参数解析，新增 flag 时容易漏同步；改为复用
    /// `RunAsServiceArgs` 后，`ServerRunArgs` 上新增字段自动生效。此测试固定
    /// "服务模式能识别 install_service 写入的全部参数"这一契约。
    #[test]
    fn test_service_args_cover_install_flags() {
        let parsed = RunAsServiceArgs::try_parse_from([
            "rust-proxy",
            "--run-as-service",
            "--config",
            "config.toml",
            "--port",
            "9090",
            "--https-port",
            "9443",
            "--tls-cert",
            "cert.pem",
            "--tls-key",
            "key.pem",
            "--timeout",
            "7",
            "--log-level",
            "debug",
            "--log-file",
            "proxy.log",
            "--multi-thread",
            "--proxy-protocol-mode",
            "require",
            "--proxy-protocol-trusted-ips",
            "10.0.0.1,10.0.0.2",
            "--path-proxy-prefix",
            "px",
            "--path-proxy-insecure",
        ])
        .expect("all install_service flags must be recognised");

        let a = parsed.run_args;
        assert!(parsed.run_as_service);
        assert_eq!(a.port, Some(9090));
        assert_eq!(a.https_port, Some(9443));
        assert_eq!(a.tls_cert.as_deref(), Some(std::path::Path::new("cert.pem")));
        assert_eq!(a.tls_key.as_deref(), Some(std::path::Path::new("key.pem")));
        assert_eq!(a.timeout, Some(7));
        assert_eq!(a.log_level, Some(crate::support::logging::LogLevel::Debug));
        assert_eq!(
            a.log_file.as_deref(),
            Some(std::path::Path::new("proxy.log"))
        );
        assert!(a.multi_thread);
        assert_eq!(
            a.proxy_protocol_mode,
            Some(crate::config::ProxyProtocolMode::Require)
        );
        assert_eq!(a.proxy_protocol_trusted_ips.len(), 2);
        assert_eq!(a.path_proxy_prefix.as_deref(), Some("px"));
        assert!(a.path_proxy_insecure);
    }

    /// 未传参时回落到全默认值（服务被手动启动时不能 panic）
    #[test]
    fn test_service_args_default_is_empty() {
        let a = ServerRunArgs::default();
        assert!(a.port.is_none());
        assert!(a.config.is_none());
        assert!(a.proxy_protocol_trusted_ips.is_empty());
        assert!(!a.multi_thread);
    }

    /// 命令行拼装只带显式指定的项，且相对路径转绝对
    ///
    /// 服务进程的工作目录由 SCM / systemd 决定，相对路径必须在这里就固定下来；
    /// 未指定的项则不能写入（否则会把安装当时的默认值固化进服务定义）。
    #[test]
    fn test_build_service_command_only_emits_explicit_flags() {
        let run_args = ServerRunArgs {
            port: Some(8080),
            log_file: Some(PathBuf::from("logs/proxy.log")),
            multi_thread: true,
            ..Default::default()
        };

        let (_program, _dir, args) = build_service_command(&run_args).unwrap();
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert_eq!(args[0], "--run-as-service");
        assert!(args.windows(2).any(|w| w == ["--port", "8080"]));
        assert!(
            args.iter().any(|a| a == "--multi-thread"),
            "安装时指定多线程必须传递到服务进程"
        );

        let log_idx = args.iter().position(|a| a == "--log-file").unwrap();
        let log_path = PathBuf::from(&args[log_idx + 1]);
        assert!(
            log_path.is_absolute(),
            "日志路径必须转成绝对路径，实际：{}",
            log_path.display()
        );

        // 未显式指定的项不得出现
        for absent in [
            "--timeout",
            "--https-port",
            "--tls-cert",
            "--tls-key",
            "--path-proxy-prefix",
        ] {
            assert!(!args.iter().any(|a| a == absent), "{absent} 不该被写入");
        }
    }

    /// 服务 argv 与 CLI 子集必须逐字段可逆
    ///
    /// 这里显式列出 `ServerRunArgs` 的**全部字段**（不带 `..`）：新增字段时
    /// 该测试会编译失败，强制检查 `build_service_command` 是否同步。
    #[test]
    fn test_build_service_command_round_trips_every_explicit_field() {
        let source = ServerRunArgs {
            config: None,
            port: Some(8081),
            log_file: Some(PathBuf::from("logs/proxy.log")),
            timeout: Some(9),
            log_level: Some(crate::support::logging::LogLevel::Debug),
            multi_thread: true,
            https_port: Some(9443),
            tls_cert: Some(PathBuf::from("cert.pem")),
            tls_key: Some(PathBuf::from("key.pem")),
            proxy_protocol_mode: Some(crate::config::ProxyProtocolMode::Require),
            proxy_protocol: false,
            proxy_protocol_trusted_ips: vec![
                "10.0.0.1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
            ],
            path_proxy_prefix: Some("px".into()),
            path_proxy_insecure: true,
        };

        let cwd = std::env::current_dir().unwrap();
        let expected = ServerRunArgs {
            log_file: Some(cwd.join("logs/proxy.log")),
            tls_cert: Some(cwd.join("cert.pem")),
            tls_key: Some(cwd.join("key.pem")),
            ..source.clone()
        };

        let (_program, _dir, args) = build_service_command(&source).unwrap();
        let mut argv = vec![OsString::from("rust-proxy")];
        argv.extend(args);

        let parsed = RunAsServiceArgs::try_parse_from(argv).unwrap();
        assert!(parsed.run_as_service);
        assert_eq!(parsed.run_args, expected);
    }

    /// 风险：failed 单元必须显示为 failed，不能被 systemd 退出码 3 统一吞成 "stopped"。
    #[test]
    fn test_render_status_distinguishes_failed_and_activating() {
        assert_eq!(
            render_status(&ServiceStatus::Running, None),
            "Service is running"
        );
        assert_eq!(
            render_status(&ServiceStatus::NotInstalled, None),
            "Service is not installed"
        );

        // 用户主动 stop 的普通状态保持原样
        assert_eq!(
            render_status(&ServiceStatus::Stopped(None), Some("inactive")),
            "Service is stopped"
        );

        let failed = render_status(&ServiceStatus::Stopped(None), Some("failed"));
        assert!(failed.starts_with("Service is failed"), "{failed}");

        let activating = render_status(&ServiceStatus::Stopped(None), Some("activating"));
        assert!(activating.contains("starting"), "{activating}");

        // Windows 侧：STOP_PENDING 必须说"正在停止"，不能在关停期间报"已停止"
        let stopping = render_status(&ServiceStatus::Stopped(None), Some("stop_pending"));
        assert!(stopping.contains("stopping"), "{stopping}");
        let starting = render_status(&ServiceStatus::Stopped(None), Some("start_pending"));
        assert!(starting.contains("starting"), "{starting}");

        // "stopped"（SCM）/ "inactive"（systemd）是正常停止，不加括号后缀
        assert_eq!(
            render_status(&ServiceStatus::Stopped(None), Some("stopped")),
            "Service is stopped"
        );

        // service-manager 若将来带上 reason，后缀不能被丢掉
        let with_reason = render_status(
            &ServiceStatus::Stopped(Some("exit code 1".into())),
            Some("failed"),
        );
        assert!(with_reason.contains("exit code 1"), "{with_reason}");
    }

    /// 风险：start 复检失败时必须给出可直接执行的 systemd 排查命令，而不是只报一句错误。
    #[test]
    fn test_start_failure_hints_point_to_systemd_logs() {
        let hints = service_log_hints(&service_label());
        #[cfg(target_os = "linux")]
        {
            assert!(hints.contains("systemctl status rust-proxy"), "{hints}");
            assert!(
                hints.contains("journalctl -u rust-proxy -n 50 --no-pager"),
                "{hints}"
            );
        }
        #[cfg(windows)]
        {
            assert!(hints.contains("service manager logs"), "{hints}");
        }
    }

    /// 轮询必须一直等到服务真的停下，而不是查一次就返回
    ///
    /// 这正是"固定 sleep 2 秒"替换成轮询后要守住的契约：drain 可能要多等几轮。
    #[test]
    fn test_wait_until_stopped_polls_until_settled() {
        let calls = std::cell::Cell::new(0u32);
        let settled = || {
            calls.set(calls.get() + 1);
            Ok(calls.get() >= 3)
        };

        wait_until_stopped(settled, Duration::from_secs(1), Duration::from_millis(1)).unwrap();
        assert_eq!(calls.get(), 3, "应当轮询到第三次判定为止");
    }

    /// 已经停着时零等待：不允许再 sleep 一轮
    #[test]
    fn test_wait_until_stopped_returns_immediately_when_already_settled() {
        let calls = std::cell::Cell::new(0u32);
        let settled = || {
            calls.set(calls.get() + 1);
            Ok(true)
        };

        wait_until_stopped(settled, Duration::from_secs(1), Duration::from_millis(1)).unwrap();
        assert_eq!(calls.get(), 1);
    }

    /// 风险：停不下来时不能挂死，必须带上超时信息报错
    #[test]
    fn test_wait_until_stopped_times_out() {
        let settled = || Ok(false);

        let err = wait_until_stopped(settled, Duration::from_millis(20), Duration::from_millis(5))
            .expect_err("永远未停止必须超时报错");
        assert!(
            err.to_string().contains("still stopping"),
            "错误信息应说明超时原因：{err}"
        );
    }

    /// 状态查询本身失败时立即传播，而不是当成"没在跑"
    #[test]
    fn test_wait_until_stopped_propagates_probe_error() {
        let settled = || Err(anyhow::anyhow!("boom"));

        let err = wait_until_stopped(settled, Duration::from_secs(1), Duration::from_millis(1))
            .expect_err("查询失败必须上报");
        assert!(err.to_string().contains("boom"), "{err}");
    }

    /// 风险：Windows 的 STOP_PENDING 在 `ServiceStatus` 里等同于已停止，
    /// 若 `is_transitional` 漏判，卸载会在进程还在 drain 时执行（marked for deletion）。
    #[test]
    fn test_is_transitional_recognizes_pending_states() {
        for state in [
            "stop_pending",
            "start_pending",
            "continue_pending",
            "pause_pending",
            "activating",
            "reloading",
            "deactivating",
        ] {
            assert!(is_transitional(Some(state)), "{state} 属于过渡态");
        }

        for state in ["stopped", "inactive", "failed", "unknown", "running"] {
            assert!(!is_transitional(Some(state)), "{state} 不是过渡态");
        }
        assert!(!is_transitional(None), "查不到平台状态时不能判为过渡态");
    }
}
