//! accept 主循环：双 listener 选择、并发上限、优雅关闭与任务回收
//!
//! 三种监听组合（仅 HTTP / 仅 HTTPS / 双通道）共用同一个循环：未启用的 listener
//! 用 `pending()` 占位，`select!` 的条件守卫保证不会选中它。关停信号也归一成
//! 一个 future（未注入接收端时同样用 `pending()` 占位），因此只有一份 `select!`。

use log::{error, info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinSet;

use super::conn::{
    process_http_client_pp, process_tls_client, process_tls_client_pp, ConnContext,
};
use crate::transport::tls::{handle_tls_reload, TlsReloader, TLS_RELOAD_CHECK_INTERVAL_SECS};

/// 最大并发连接数（HTTP + HTTPS 合计）
///
/// 超出上限后新连接直接关闭（不排队），防止恶意批量连接打满文件句柄与内存。
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;

/// 用于区分 HTTP / HTTPS accept 结果的内部枚举
enum DualAccept {
    Http(std::io::Result<(tokio::net::TcpStream, SocketAddr)>),
    Https(
        std::io::Result<(tokio::net::TcpStream, SocketAddr)>,
        Arc<TlsReloader>,
    ),
}

/// 主循环：根据启用的 listener（HTTP/HTTPS）接受连接，共用线程池与优雅关闭逻辑
pub(super) async fn run(
    http_listener: Option<TcpListener>,
    https_listener: Option<(TcpListener, Arc<TlsReloader>)>,
    ctx: Arc<ConnContext>,
    shutdown_rx: Option<oneshot::Receiver<()>>,
) {
    let mut join_set = JoinSet::new();
    // 并发连接信号量：超出上限的连接直接拒绝（关闭），防止 DoS
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    if http_listener.is_none() && https_listener.is_none() {
        error!("No listeners enabled, server cannot accept connections");
        return;
    }

    // 提前克隆 HTTPS reloader 引用，供热重载 tick 触发时使用
    let https_reloader: Option<Arc<TlsReloader>> =
        https_listener.as_ref().map(|(_, r)| Arc::clone(r));

    // 证书热重载定时器：
    //   - 仅 HTTPS 启用 且 证书为"用户提供"（来自 PEM 文件）时才创建
    //   - 自签证书（自动生成）无外部文件可监听 → 不创建定时器，避免无意义的周期性唤醒
    //   - 纯 HTTP 模式 → 不创建
    let mut tls_check_interval = match &https_listener {
        Some((_, reloader)) if reloader.needs_reload_check() => {
            let mut iv = tokio::time::interval(Duration::from_secs(TLS_RELOAD_CHECK_INTERVAL_SECS));
            iv.tick().await; // 跳过第一次立即触发
            Some(iv)
        }
        _ => None,
    };

    // 关停信号归一成一个 future：没有注入接收端时用一个永不就绪的 future 占位。
    // 早先这里按「有 / 无 shutdown_rx」写了两份几乎相同的 select!，两条分支各自
    // 演化过一次（新增 tls_tick、新增 join_next），维护时要改两遍。
    let mut shutdown_rx = shutdown_rx;
    let shutdown = async move {
        match shutdown_rx.as_mut() {
            Some(rx) => {
                let _ = rx.await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(shutdown);

    loop {
        // 每轮循环根据启用的 listener 构造 accept future；
        // 未启用的 listener 用 pending() 占位，select 不会选中它的分支。
        // 注意：先计算启用标志（避免后续对 tls_check_interval 的多重借用冲突）
        let http_enabled = http_listener.is_some();
        let https_enabled = https_listener.is_some();
        let tick_enabled = tls_check_interval.is_some();

        let http_accept = async {
            match &http_listener {
                Some(l) => l.accept().await,
                None => std::future::pending::<std::io::Result<(tokio::net::TcpStream, SocketAddr)>>().await,
            }
        };
        let https_accept = async {
            match &https_listener {
                Some((l, _)) => l.accept().await,
                None => std::future::pending::<std::io::Result<(tokio::net::TcpStream, SocketAddr)>>().await,
            }
        };
        let tls_tick = async {
            match &mut tls_check_interval {
                Some(iv) => iv.tick().await,
                None => std::future::pending::<tokio::time::Instant>().await,
            }
        };
        tokio::pin!(http_accept, https_accept, tls_tick);

        let result: Option<DualAccept> = tokio::select! {
            res = &mut http_accept, if http_enabled => Some(DualAccept::Http(res)),
            res = &mut https_accept, if https_enabled => {
                let (_, reloader) = https_listener.as_ref().expect("https_accept fired means https_listener exists");
                Some(DualAccept::Https(res, Arc::clone(reloader)))
            }
            _ = &mut tls_tick, if tick_enabled => {
                handle_tls_reload(https_reloader.as_ref().expect("tick fired means reloader exists"));
                None
            }
            _ = &mut shutdown => {
                drain_joinset(&mut join_set).await;
                return;
            }
            _ = join_set.join_next(), if !join_set.is_empty() => None,
        };

        if let Some(da) = result {
            dispatch_accept_result(Some(da), &mut join_set, &ctx, &conn_semaphore);
        }
        // result == None：定时器触发或 task 完成，直接进入下一轮循环
    }
}

/// 等待所有活跃连接完成（用于优雅关闭）
async fn drain_joinset(join_set: &mut JoinSet<()>) {
    info!("Received shutdown signal, stopping server...");
    info!(
        "Waiting for {} active connections to complete...",
        join_set.len()
    );
    while join_set.join_next().await.is_some() {}
    info!("All active connections completed, server stopped");
}

/// 尝试获取一个并发连接许可。
///
/// 超出 [`MAX_CONCURRENT_CONNECTIONS`] 上限时返回 `None` 并关闭该连接（不排队），
/// 防止恶意批量连接耗尽资源。返回的许可由处理任务持有，任务结束时自动归还。
fn try_acquire_conn_permit(
    semaphore: &Arc<Semaphore>,
    addr: &SocketAddr,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match semaphore.clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            warn!(
                "Connection limit reached ({}), rejecting connection from {}",
                MAX_CONCURRENT_CONNECTIONS, addr
            );
            None
        }
    }
}

/// 将 accept 结果分发到连接处理任务
///
/// 只负责三件事：拿并发许可、把 `ConnContext` 复制进任务、按 listener 的 PROXY 模式
/// 选择处理函数。真正的解析/握手在 `conn::process_*` 中完成。
fn dispatch_accept_result(
    result: Option<DualAccept>,
    join_set: &mut JoinSet<()>,
    ctx: &Arc<ConnContext>,
    conn_semaphore: &Arc<Semaphore>,
) {
    match result {
        Some(DualAccept::Http(Ok((client, addr)))) => {
            // 超出并发上限：关闭连接并跳过
            let Some(permit) = try_acquire_conn_permit(conn_semaphore, &addr) else {
                return;
            };
            let ctx = Arc::clone(ctx);
            join_set.spawn(async move {
                // 许可在任务整个生命周期内持有，结束后自动归还信号量
                let _permit = permit;
                match ctx.pp_policy.http_mode {
                    None => ctx.handle_plain_tcp(client).await,
                    Some(mode) => process_http_client_pp(client, addr, mode, &ctx).await,
                }
            });
        }
        Some(DualAccept::Http(Err(e))) => {
            error!("Failed to accept HTTP connection: {}", e);
        }
        Some(DualAccept::Https(Ok((client, addr)), tls_reloader)) => {
            // 超出并发上限：关闭连接并跳过
            let Some(permit) = try_acquire_conn_permit(conn_semaphore, &addr) else {
                return;
            };
            let ctx = Arc::clone(ctx);
            join_set.spawn(async move {
                // 许可在任务整个生命周期内持有，结束后自动归还信号量
                let _permit = permit;
                match ctx.pp_policy.https_mode {
                    None => process_tls_client(client, addr, tls_reloader, &ctx).await,
                    Some(mode) => {
                        process_tls_client_pp(client, addr, mode, tls_reloader, &ctx).await
                    }
                }
            });
        }
        Some(DualAccept::Https(Err(e), _)) => {
            error!("Failed to accept HTTPS connection: {}", e);
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conn_permit_exhaustion_rejects_connections() {
        let sem = Arc::new(Semaphore::new(2));
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        // 前 2 个连接可获取许可
        let p1 = try_acquire_conn_permit(&sem, &addr).expect("first permit");
        let p2 = try_acquire_conn_permit(&sem, &addr).expect("second permit");

        // 第 3 个连接被拒绝（信号量耗尽）
        assert!(
            try_acquire_conn_permit(&sem, &addr).is_none(),
            "third connection must be rejected when the semaphore is exhausted"
        );

        // 释放一个许可后新连接可重新进入
        drop(p1);
        let p3 = try_acquire_conn_permit(&sem, &addr).expect("permit after release");
        drop(p2);
        drop(p3);
    }
}
