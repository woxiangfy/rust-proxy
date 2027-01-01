//! 进程级启动冒烟测试
//!
//! 既有测试都绕过了真正的启动装配：`tests/e2e.rs` 直接构造 `Args`、在 `#[tokio::test]`
//! 运行时里调用 `run_server_with_listener`，`tests/config_golden.rs` 只验证参数解析。
//! 于是 `Startup::run`（建运行时 → 注册关停信号 → `block_on(run_server)`）这条只有
//! 二进制才会走的路从未被测过，Linux 上"在运行时上下文外注册 tokio signal"的启动
//! panic 能一路绿灯进发布（2027-01-01）。
//!
//! 本文件直接拉起编译出的真实二进制 `rust-proxy start`，以外部观测方式验证：
//! 1. 进程能完成完整启动装配并接受 TCP 连接；
//! 2. Linux 下发送 SIGTERM 能走优雅关停并正常退出（退出码 0）。

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// 取一个当前空闲的本地端口：绑定 0 让内核分配后立刻释放
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

/// 等待 child 退出，超时返回 `None`（不杀进程，由调用方收尾）
fn wait_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait child") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 等端口可连接；期间若子进程提前退出则带上退出状态与 stderr 直接失败
fn wait_until_accepting(child: &mut Child, port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        if let Some(status) = child.try_wait().expect("try_wait child") {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                use std::io::Read;
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("rust-proxy 启动阶段即退出（{status}），stderr:\n{stderr}");
        }
        assert!(
            Instant::now() < deadline,
            "等待 rust-proxy 监听 127.0.0.1:{port} 超时"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Linux：发 SIGTERM 触发优雅关停并等待退出（非 Linux 退化为强杀，仅验证可启动）
fn stop_process(child: &mut Child) -> Option<ExitStatus> {
    #[cfg(target_os = "linux")]
    {
        let kill = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("调用 kill -TERM");
        assert!(kill.success(), "发送 SIGTERM 失败：{kill}");
        wait_timeout(child, Duration::from_secs(5))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = child.kill();
        wait_timeout(child, Duration::from_secs(5))
    }
}

#[test]
fn binary_start_serves_and_shuts_down_gracefully() {
    let port = free_port();
    // 独立临时工作目录：避免受仓库/执行目录下残留 config.toml 影响
    let work_dir: PathBuf =
        std::env::temp_dir().join(format!("rust-proxy-startup-{}", std::process::id()));
    std::fs::create_dir_all(&work_dir).expect("创建临时工作目录");

    let mut child = Command::new(env!("CARGO_BIN_EXE_rust-proxy"))
        .args([
            "start",
            "--port",
            &port.to_string(),
            "--log-level",
            "error",
        ])
        .current_dir(&work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 rust-proxy 二进制");

    wait_until_accepting(&mut child, port, Duration::from_secs(10));
    let status = stop_process(&mut child);

    // 收尾：未按预期退出则兜底杀掉并回收，避免泄漏进程
    let status = match status {
        Some(status) => status,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("rust-proxy 未在 5 秒内响应关停信号");
        }
    };
    let _ = std::fs::remove_dir_all(&work_dir);

    #[cfg(target_os = "linux")]
    assert!(
        status.success(),
        "SIGTERM 优雅关停应以退出码 0 结束，实际：{status}"
    );
    #[cfg(not(target_os = "linux"))]
    let _ = status;
}
