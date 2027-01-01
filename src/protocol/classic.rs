//! 经典代理转发流水线（建头 → 转发请求体 → 回传响应）
//!
//! 本模块只做编排，请求分类与入口在 [`crate::protocol::dispatch`]；
//! 发送序列、请求体转发与响应拷贝循环是两条链路共用的原语，留在
//! [`crate::protocol::relay`]。流水线三段，每段可独立阅读与测试：
//! 1. 连接上游（`connect_host` 统一处理 IPv4 / IPv6 / DNS）
//! 2. [`UpstreamHead::build`] + 请求体转发 —— 建头、转发 body
//! 3. [`relay_response`] —— 回传响应
//!
//! 请求行 → 目标（host / port / origin-form）的解析不在这里：它和"这条请求算不算
//! 代理请求"是同一个判断，已由分派层一次完成并作为 [`ClassicRequest::target`] 传入。

use crate::protocol::forward::{ForwardTarget, UpstreamHead};
use crate::protocol::http_response::send_error;
use crate::protocol::relay::{
    copy_upstream_to_client, send_upstream_request, RelayOutcome, RequestBodyForward,
    SendRequestError,
};
use crate::support::buffer_pool::BufferPool;
use crate::support::net::{connect_host, is_benign_close_error};
use log::{debug, error, info, warn};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// 读上游响应并原样转发给客户端，返回拷贝结束原因
///
/// 拷贝缓冲自适应（8KB 起步，长传输 / 大 body 翻倍到 256KB）：一次读 + 一次写，
/// 中间不做额外分配，也不解析响应语义（代理不关心内容）。
///
/// 返回值交回调用方判定交付结果：只有 [`RelayOutcome::Completed`] 才允许记「完成」，
/// 客户端断开 / 读超时 / 上游异常都已在下方按级别记录，不得再被当成正常收尾。
async fn relay_response<S, T>(
    client: &mut S,
    upstream: &mut T,
    target: &ForwardTarget<'_>,
    timeout: Duration,
) -> RelayOutcome
where
    S: AsyncWrite + Unpin,
    T: AsyncRead + Unpin,
{
    let (outcome, copy_bytes) =
        copy_upstream_to_client(client, upstream, timeout, RELAY_LINK).await;

    match &outcome {
        // 正常收尾：完成日志由调用方在判定为 Completed 后输出
        RelayOutcome::Completed => {}
        // 客户端断开：不记 error，避免正常下载中断刷屏
        RelayOutcome::ClientGone => {}
        // 客户端只连不读：连接已按超时结束，但对端仍是"异常"状态，记 warn 便于定位
        RelayOutcome::ClientStalled => {
            warn!(
                "Client stopped reading response from {}:{}, closing connection after timeout",
                target.connect_host, target.port
            );
        }
        RelayOutcome::UpstreamClosed => {
            debug!(
                "Upstream {}:{} closed before sending response body",
                target.connect_host, target.port
            );
        }
        RelayOutcome::TimedOut => {
            warn!("Response from {}:{} timed out", target.connect_host, target.port);
        }
        RelayOutcome::UpstreamError(e) => {
            if is_benign_close_error(e) {
                debug!("Read from {}:{} ended: {}", target.connect_host, target.port, e);
            } else {
                warn!("Error reading from {}:{}: {}", target.connect_host, target.port, e);
            }
        }
    }

    debug!(
        "Response copy buffer for {}:{} ended at {} KB",
        target.connect_host,
        target.port,
        copy_bytes / 1024
    );

    outcome
}

/// 日志标签：`relay` 的类型别名只接受 `&'static str`，标签由链路自己声明
const RELAY_LINK: &str = "classic";

/// 一次经典转发的输入（分派层已完成请求行解析与分类）
///
/// 三个字段的来源与用途分得很清：
/// - `head_str`：请求头原文（逐跳头过滤、分帧头判定都基于它）
/// - `target`：已解析的目标（Host 头、连接主机、origin-form）
/// - `body`：已经读进缓冲区的 body 前缀（可能为空，也可能整条 body 都在里面）
pub(super) struct ClassicRequest<'a> {
    pub head_str: &'a str,
    pub target: ForwardTarget<'a>,
    pub body: &'a [u8],
}

/// 转发一次普通代理请求（认证已在调用前完成）
///
/// 三段流水线，每段可独立阅读与测试：
/// 1. 连接上游（`connect_host` 统一处理 IPv4 / IPv6 / DNS）
/// 2. [`UpstreamHead::build`] + 请求体转发 —— 建头、转发 body
/// 3. [`relay_response`] —— 回传响应
pub(super) async fn handle_http_request_generic<S>(
    mut client: S,
    req: ClassicRequest<'_>,
    client_addr: SocketAddr,
    timeout_duration: Duration,
    buffer_pool: BufferPool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let ClassicRequest {
        head_str,
        target,
        body,
    } = req;

    // 经典代理只服务明文 http。`https://` absolute-form 是客户端用错了协议：
    // 访问 https 站点必须先 CONNECT 建隧道、再在隧道内做 TLS，而不是把绝对 URL
    // 直接交给明文代理。这里直接 400，既不连接 443（明文打到 TLS 端口必然失败），
    // 也不假装成功，省掉一次注定失败的上游连接。
    if target.scheme != "http" {
        warn!(
            "{} -> unsupported scheme '{}' in absolute-form (use CONNECT for https)",
            client_addr, target.scheme
        );
        send_error(&mut client, 400, "Bad Request", "400 Bad Request", timeout_duration).await;
        return;
    }

    info!(
        "{} -> {} {}:{} -> {}",
        client_addr, target.method, target.connect_host, target.port, target.url
    );

    // 先校验分帧头再连上游：畸形请求不该消耗一条到目标的连接（也避免把
    // 走私试探真的打到目标上）。
    let Some(head) = UpstreamHead::build(&target, head_str) else {
        warn!(
            "{} -> malformed framing headers (conflicting or non-numeric Content-Length)",
            client_addr
        );
        send_error(&mut client, 400, "Bad Request", "400 Bad Request", timeout_duration).await;
        return;
    };

    let mut upstream = match connect_host(&target.connect_host, target.port, timeout_duration).await {
        Ok(t) => t,
        Err(e) => {
            error!(
                "Failed to connect to {}:{} from {}: {}",
                target.connect_host, target.port, client_addr, e
            );
            send_error(&mut client, 502, "Bad Gateway", "502 Bad Gateway", timeout_duration).await;
            return;
        }
    };

    match send_upstream_request(
        &mut client,
        &mut upstream,
        RequestBodyForward {
            head: &head,
            buffered: body,
            timeout: timeout_duration,
            buffer_pool: &buffer_pool,
            link: RELAY_LINK,
            client_addr,
        },
    )
    .await
    {
        Ok(_) => {}
        // 写上游失败：目标已不可用，响应还没开始，给客户端一个明确的 502
        Err(SendRequestError::Upstream) => {
            send_error(&mut client, 502, "Bad Gateway", "502 Bad Gateway", timeout_duration).await;
            return;
        }
        // 客户端侧失败（应答 100 / 读请求体）：客户端已不可用，回写没有接收方
        Err(SendRequestError::Client) => return,
    }

    let outcome = relay_response(&mut client, &mut upstream, &target, timeout_duration).await;

    // 只有正常收尾才记「完成」：客户端断开 / 读超时 / 上游异常已在 relay_response 内
    // 按各自级别记录，这里再补一条 info 会把未交付的请求记成成功
    if matches!(outcome, RelayOutcome::Completed) {
        info!("Request completed: {} {}", target.method, target.url);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn addr() -> SocketAddr {
        "127.0.0.1:12345".parse().unwrap()
    }
    /// `https://` absolute-form 必须以 400 拒绝，且**不能尝试连接上游**
    ///
    /// 用一个不可能连通的 host（`example.com` 的解析在单测里不保证成功，但即使成功
    /// 也会因为 400 提前返回）即可证明"先拒绝、后连接"的顺序：响应在 handler 内部
    /// 立刻写完，不依赖任何网络。
    #[tokio::test]
    async fn test_https_absolute_form_is_rejected_with_400() {
        let (client, mut proxy_side) = tokio::io::duplex(4096);
        let head_str = "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n";
        // 与生产路径一致：URL 由分派层解析一次，这里复用它构造的目标
        let parsed = url::Url::parse("https://example.com/x").unwrap();
        let target = ForwardTarget::from_url("GET", "https://example.com/x", &parsed).unwrap();

        handle_http_request_generic(
            client,
            ClassicRequest {
                head_str,
                target,
                body: &[],
            },
            addr(),
            Duration::from_secs(1),
            BufferPool::new(),
        )
        .await;

        let mut resp = Vec::new();
        proxy_side
            .read_to_end(&mut resp)
            .await
            .expect("read 400 response from handler");

        let status_line = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        assert_eq!(
            status_line, "HTTP/1.1 400 Bad Request",
            "https absolute-form 必须回 400，实际：{:?}",
            String::from_utf8_lossy(&resp)
        );
        assert!(
            !String::from_utf8_lossy(&resp).contains("Server:"),
            "错误响应不得暴露指纹头"
        );
    }

    fn forward_target<'a>(raw: &'a str) -> ForwardTarget<'a> {
        let parsed = url::Url::parse(raw).unwrap();
        ForwardTarget::from_url("GET", raw, &parsed).unwrap()
    }

    /// 正常收尾：必须交回 `Completed`，响应字节原样写给客户端
    #[tokio::test]
    async fn test_relay_response_reports_completed_on_normal_delivery() {
        let mut client: Vec<u8> = Vec::new();
        let mut upstream: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let target = forward_target("http://example.com/");

        let outcome =
            relay_response(&mut client, &mut upstream, &target, Duration::from_millis(200)).await;

        assert!(
            matches!(outcome, RelayOutcome::Completed),
            "上游正常 EOF 必须交回 Completed，实际：{:?}",
            outcome
        );
        assert_eq!(client, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }

    /// 客户端已断开：必须交回 `ClientGone`，调用方据此不得记「完成」
    ///
    /// 回归点：此前 `relay_response` 返回 `()`，调用方无条件 `info!("Request completed")`，
    /// 客户端中途断开也会留下完成日志（与 path_proxy 曾修掉的「断开记成 completed」同型）。
    #[tokio::test]
    async fn test_relay_response_reports_client_gone_when_client_disconnected() {
        let (mut client, client_peer) = tokio::io::duplex(64);
        drop(client_peer);
        let mut upstream: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nok";
        let target = forward_target("http://example.com/");

        let outcome =
            relay_response(&mut client, &mut upstream, &target, Duration::from_millis(200)).await;

        assert!(
            matches!(outcome, RelayOutcome::ClientGone),
            "客户端已断开不得报正常完成，实际：{:?}",
            outcome
        );
    }

    /// 上游零字节即关闭：`Completed` 之外同样不得记「完成」的情形
    #[tokio::test]
    async fn test_relay_response_reports_upstream_closed_without_bytes() {
        let mut client: Vec<u8> = Vec::new();
        let mut upstream: &[u8] = b"";
        let target = forward_target("http://example.com/");

        let outcome =
            relay_response(&mut client, &mut upstream, &target, Duration::from_millis(200)).await;

        assert!(
            matches!(outcome, RelayOutcome::UpstreamClosed),
            "上游零字节 EOF 必须交回 UpstreamClosed，实际：{:?}",
            outcome
        );
        assert!(client.is_empty(), "没有任何字节可写给客户端");
    }
}
