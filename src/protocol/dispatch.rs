//! 请求编排：读头 → 分类 → 认证 → 分流到 CONNECT / 经典转发 / 路径前缀直连
//!
//! 本模块只决定"一条客户端连接上发生什么、按什么顺序"，具体转发实现在
//! [`crate::protocol::connect`] 与 [`crate::protocol::classic`]。

use crate::config::AuthUser;
use crate::protocol::auth::{check_path_auth, check_proxy_auth, send_auth_required, send_path_auth_required};
use crate::protocol::classic::{handle_http_request_generic, ClassicRequest};
use crate::protocol::connect::handle_connect_generic;
use crate::protocol::forward::ForwardTarget;
use crate::protocol::http_response::{send_404_not_found, send_head_too_large};
use crate::protocol::http_util::{head_end_offset, MAX_HEAD_BYTES};
use crate::protocol::path_proxy::{
    handle_path_proxy, PathProxyConfig, PathProxyRequest, PathProxyRuntime,
};
use crate::protocol::request::{read_request_head, HeadStatus};
use crate::support::buffer_pool::BufferPool;
use crate::support::net::is_benign_close_error;
use log::{debug, error, info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Handle an HTTP proxy client connection with buffer reuse (plain TCP entrypoint)
///
/// `auth` 为 `None` 时不启用认证；为 `Some(用户列表)` 时要求客户端通过 HTTP Basic
/// 认证（`Proxy-Authorization` 头），否则返回 407 并关闭连接。
///
/// `path_proxy` 为 `Some` 时额外启用路径前缀直连模式
/// （`/px/https://example.com/` → 直连该站点，见 [`crate::protocol::path_proxy`]）。
pub async fn handle_client(
    client: TcpStream,
    timeout: u64,
    buffer_pool: BufferPool,
    auth: Option<Arc<[AuthUser]>>,
    path_proxy: Arc<Option<PathProxyConfig>>,
) {
    let client_addr = match client.peer_addr() {
        Ok(addr) => addr,
        Err(e) => {
            error!("Failed to get client address: {}", e);
            return;
        }
    };
    handle_client_generic(client, client_addr, timeout, buffer_pool, auth, path_proxy).await;
}

/// Handle an HTTP proxy client connection with a pre-resolved address.
///
/// 用于两类场景：
/// 1. PROXY Protocol：真实客户端 IP 从 PROXY Protocol 头提取，而非从 `peer_addr()`
///    获取（后者返回的是 nginx/LB 的 IP）；
/// 2. TLS 连接：`TlsStream` 不直接暴露 `peer_addr()`，地址需在 accept 时提前获取。
pub async fn handle_client_with_addr<S>(
    client: S,
    client_addr: SocketAddr,
    timeout: u64,
    buffer_pool: BufferPool,
    auth: Option<Arc<[AuthUser]>>,
    path_proxy: Arc<Option<PathProxyConfig>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_client_generic(client, client_addr, timeout, buffer_pool, auth, path_proxy).await;
}

/// 通用客户端连接处理逻辑（与具体传输层 TCP/TLS 无关）
///
/// 接受任意 AsyncRead + AsyncWrite 流，完成请求头读取、解析、认证、分发到
/// CONNECT / HTTP 代理 / 路径前缀直连三种处理路径。
async fn handle_client_generic<S>(
    mut client: S,
    client_addr: SocketAddr,
    timeout: u64,
    buffer_pool: BufferPool,
    auth: Option<Arc<[AuthUser]>>,
    path_proxy: Arc<Option<PathProxyConfig>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let timeout_duration = Duration::from_secs(timeout);

    // 读取完整请求头（含可能的 body 前缀），常见情况零拷贝复用池化缓冲区
    let (storage, head_status) = match read_request_head(&mut client, &buffer_pool, timeout_duration)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            if is_benign_close_error(&e) {
                debug!("Read from client {} ended: {}", client_addr, e);
            } else {
                warn!("Failed to read request from client {}: {}", client_addr, e);
            }
            return;
        }
    };

    match head_status {
        // 头部超过 MAX_HEAD_BYTES：畸形或恶意，必须在分派前拒绝。
        // 历史实现把已读字节当作完整头继续处理：`head_end_offset` 找不到 `\r\n\r\n` 时
        // 退化为 `data.len()`，于是截断的头被转发给上游——上游等不到剩余头部，代理却
        // 已在发 body，两侧一直卡到各自超时；若截断点恰好落在合法请求行之后，还会把
        // 畸形流量当成正常代理请求放行。
        HeadStatus::Overflow => {
            warn!(
                "Request head from {} exceeds {} bytes, rejecting",
                client_addr, MAX_HEAD_BYTES
            );
            send_head_too_large(&mut client, timeout_duration).await;
            return;
        }
        // 客户端在头结束前断开：同样不能当完整头解析。转发时 `UpstreamHead::build`
        // 会补上结束空行，上游会把截断的头当作合法请求，客户端却已不在——
        // 白白消耗一条到目标的连接。直接丢弃，与"读到 0 字节"的处理一致。
        HeadStatus::Incomplete => {
            debug!(
                "Client {} closed before request head was complete, dropping",
                client_addr
            );
            return;
        }
        HeadStatus::Complete => {}
    }

    let data = storage.as_slice();
    // 请求头结束位置（body 起始偏移）；只有 `Complete` 才会走到这里，结束符必然存在
    let head_end = head_end_offset(data);
    let head = &data[..head_end];
    // 请求头为 ASCII，lossy 转换不会损坏后续二进制 body（body 按字节切片处理）
    let head_str = String::from_utf8_lossy(head);

    let request_line = match head_str.lines().next() {
        Some(line) => line,
        None => return,
    };

    info!("{} -> {}", client_addr, request_line);

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        warn!("Invalid request from {}: {}", client_addr, request_line);
        return;
    }

    let method = parts[0];
    let url = parts[1];

    // 第零步：路径前缀直连模式（如 /px/https://www.baidu.com/）。
    // 必须在代理请求分类之前判断——该形式是 origin-form 相对路径，会被 classify 判为
    // Invalid 而直接 404。只有前缀精确命中才接管，其余相对路径仍走 404（保持反扫描）。
    if let Some(cfg) = path_proxy.as_ref() {
        if let Some(target) = cfg.match_target(url) {
            // 复用代理认证：配置了 [[auth]] 时同样要求 Basic 凭据（401 质询）。
            // 认证成功时记录凭据所在的头，转发上游前必须剔除（否则凭据泄漏给目标站点）。
            let mut auth_header: Option<&'static str> = None;
            if let Some(users) = auth.as_deref() {
                match check_path_auth(&head_str, users) {
                    Some(source) => auth_header = Some(source.header_name()),
                    None => {
                        send_path_auth_required(&mut client, timeout_duration).await;
                        warn!("[path-proxy] authentication failed from {}", client_addr);
                        return;
                    }
                }
            }
            handle_path_proxy(
                client,
                client_addr,
                PathProxyRequest {
                    method,
                    target_url: target,
                    data,
                    head_end,
                    drop_header: auth_header,
                },
                PathProxyRuntime {
                    cfg,
                    timeout: timeout_duration,
                    buffer_pool: &buffer_pool,
                },
            )
            .await;
            return;
        }
    }

    // 第一步：判断是否为"合法代理请求"。
    // 反扫描策略：非代理格式请求直接返回 404，扫描器无法从响应识别这是代理端口。
    // 合法代理请求仅两种：
    //   1. CONNECT host:port HTTP/x.x          （HTTPS 隧道）
    //   2. METHOD http://host/... HTTP/x.x      （HTTP 代理绝对 URL）
    // 分类即解析：`url::Url` 只在这里构造一次，转发阶段直接复用同一个
    // `ForwardTarget`。两份解析器最容易出现的分歧是"分类放行、转发不认"，
    // 而这条分歧正是请求走私面的来源。
    let classified = classify_proxy_request(method, url);
    if classified.is_invalid() {
        // 不是代理请求（如 GET /、GET /admin、格式非法）→ 伪装成普通网站的 404
        debug!("Non-proxy request from {} ({} {}): returning 404", client_addr, method, url);
        send_404_not_found(&mut client, timeout_duration).await;
        return;
    }

    // 第二步：认证校验。配置了 [[auth]] 时才校验。
    // 只有确认是代理请求后才会可能返回 407，降低"被扫描识别为代理"的风险。
    if let Some(users) = auth.as_deref() {
        if !check_proxy_auth(&head_str, users) {
            send_auth_required(&mut client, timeout_duration).await;
            warn!("Proxy authentication failed from {}", client_addr);
            return;
        }
    }

    match classified {
        // CONNECT 隧道：请求头之后的字节是隧道协议数据（如 TLS ClientHello），
        // 必须保留并交给隧道
        Classified::Connect => {
            let leftover = &data[head_end..];
            handle_connect_generic(client, url, client_addr, timeout_duration, leftover).await;
        }
        // 经典转发：已解析好的目标 + 已读入的 body 前缀
        Classified::Http(target) => {
            handle_http_request_generic(
                client,
                ClassicRequest {
                    head_str: &head_str,
                    target,
                    body: &data[head_end..],
                },
                client_addr,
                timeout_duration,
                buffer_pool,
            )
            .await;
        }
        // `is_invalid()` 已在上方拦掉，走到这里说明分类逻辑自相矛盾
        Classified::Invalid => unreachable!("invalid request must return 404 before dispatch"),
    }
}

/// 代理请求分类结果：合法的两种请求各自携带后续需要的上下文
///
/// `Http` 直接带上已解析的 [`ForwardTarget`]，转发层因此不需要再解析一次请求行。
/// 这与"分类"是同一个判断的两面：能判定它是代理请求的解析结果，正是转发所需的输入。
enum Classified<'a> {
    /// 合法的 HTTPS CONNECT 隧道请求（host:port 形式）
    Connect,
    /// 合法的 HTTP 代理请求（绝对 URL 形式；scheme 只可能是 http 或 https）
    Http(ForwardTarget<'a>),
    /// 非代理请求 / 格式非法 —— 应返回 404 反扫描
    Invalid,
}

impl Classified<'_> {
    /// 把分类结果压成可比较的标签，供断言使用
    ///
    /// 测试之所以断言标签而不是整个枚举，是因为 `ForwardTarget` 里的 host/port 由
    /// 各自的用例覆盖；分类用例只关心"落到哪一类"。
    #[cfg(test)]
    fn kind(&self) -> ProxyRequestKind {
        match self {
            Classified::Connect => ProxyRequestKind::Connect,
            Classified::Http(_) => ProxyRequestKind::HttpAbsolute,
            Classified::Invalid => ProxyRequestKind::Invalid,
        }
    }

    fn is_invalid(&self) -> bool {
        matches!(self, Classified::Invalid)
    }
}

/// 分类标签（仅测试使用）
///
/// 派生 `Debug + PartialEq` 是为了让测试能写 `assert_eq!`：
/// `assert!(matches!(...))` 一旦漏掉 `assert!` 就退化成一条空语句，测试全绿但什么都没
/// 校验（本模块曾经就是这样，9 个用例对分类逻辑零覆盖）。
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyRequestKind {
    /// 合法的 HTTP 代理请求（绝对 URL 形式；scheme 只可能是 http 或 https）
    HttpAbsolute,
    /// 合法的 HTTPS CONNECT 隧道请求（host:port 形式）
    Connect,
    /// 非代理请求 / 格式非法 —— 应返回 404 反扫描
    Invalid,
}

/// 分类请求：识别"合法代理请求"与"直连/扫描请求"。
///
/// 返回 `Invalid` 时应直接返回 404，让扫描器无法识别这是代理端口。
fn classify_proxy_request<'a>(method: &'a str, url: &'a str) -> Classified<'a> {
    // 1) CONNECT: URL 必须是 host:port 形式，不含 "://"
    if method == "CONNECT" {
        // CONNECT 请求 URL 规范：hostname[:port]，不能是 URL
        if url.contains("://") {
            return Classified::Invalid;
        }
        // 允许有 port，也允许无 port（默认 443）。
        // 简单校验：至少有 host，且 host 不含空白、'/'、'?'、'#'（绝对 URL 特征）
        let has_banned = url.chars().any(|c| c == '/' || c == '?' || c == '#');
        if has_banned || url.is_empty() {
            return Classified::Invalid;
        }
        return Classified::Connect;
    }

    // 2) 其他 METHOD：必须是 "http://..." 或 "https://..." 绝对 URL 形式
    //    代理规范：客户端对 GET/POST 等发的是完整绝对 URL（scheme://host/path）
    if url.starts_with("http://") || url.starts_with("https://") {
        // 补充一：scheme 与主机之间必须有 authority。不能只依赖 `Url::parse` 的成功：
        // WHATWG 解析器会把 `http:///onlypath` 的空主机吃掉，把 `onlypath` 当成 host
        // （等价于 `http://onlypath/`），于是一条扫描请求会被判成合法代理请求。
        if authority_is_empty(url) {
            return Classified::Invalid;
        }
        // 补充二：必须能被 url 解析、含 host、且 scheme 有已知默认端口。
        // `from_url` 一并给出 Host 头（authority）与 socket 连接用的 host。
        let Ok(parsed) = url::Url::parse(url) else {
            return Classified::Invalid;
        };
        return match ForwardTarget::from_url(method, url, &parsed) {
            Some(target) => Classified::Http(target),
            None => Classified::Invalid,
        };
    }

    // 3) 其余情况：相对路径（GET /、GET /admin）、其它 scheme（ftp://）等
    Classified::Invalid
}

/// `scheme://` 之后、路径/查询/片段之前的那一段是否为空
///
/// 只看原始字节，不看解析结果：`url` crate 会为 `http:///x` 补出 `host = "x"`，
/// 用解析后的 host 判断"有没有主机"会把这类畸形请求放行。
fn authority_is_empty(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return true;
    };
    rest.split(['/', '?', '#']).next().unwrap_or_default().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(method: &str, url: &str) -> ProxyRequestKind {
        classify_proxy_request(method, url).kind()
    }

    // ─── classify_proxy_request 反扫描测试 ───
    //
    // 断言一律用 `assert_eq!`：这是安全面（决定"回 404 还是当真代理处理"），
    // 断言必须能失败。`matches!(...)` 作为语句时结果被丢弃，用例会恒绿——
    // 用它对 `classify_proxy_request` 做恒返回 `Invalid` 的变异测试也能全过。

    #[test]
    fn test_classify_connect_valid_targets() {
        // 带端口 / 不带端口（parse_host_port 补默认 443）/ 裸 IPv4
        for target in ["example.com:443", "example.com", "1.1.1.1:443"] {
            assert_eq!(
                kind("CONNECT", target),
                ProxyRequestKind::Connect,
                "CONNECT {target} 应判为合法代理请求"
            );
        }
    }

    #[test]
    fn test_classify_connect_rejects_url_form() {
        // CONNECT 的目标是 authority，不是 URL
        assert_eq!(
            kind("CONNECT", "https://example.com:443"),
            ProxyRequestKind::Invalid,
            "CONNECT 带 scheme 必须判为非法"
        );
        assert_eq!(
            kind("CONNECT", "example.com/path"),
            ProxyRequestKind::Invalid,
            "CONNECT 带路径必须判为非法"
        );
    }

    #[test]
    fn test_classify_http_absolute_valid() {
        for (method, url) in [
            ("GET", "http://example.com/a/b"),
            ("GET", "https://example.com/"),
            ("POST", "http://api.example.com/upload"),
            ("PATCH", "http://example.com:8080/x?y=1"),
        ] {
            assert_eq!(
                kind(method, url),
                ProxyRequestKind::HttpAbsolute,
                "{method} {url} 应判为绝对 URL 代理请求"
            );
        }
    }

    /// 扫描器落到代理端口时必须一律判 `Invalid`（外层回 404，不暴露代理特征）
    ///
    /// 表驱动：新增一个扫描形态只需加一行，且失败信息能直接指出是哪一行。
    #[test]
    fn test_classify_scan_requests_return_invalid() {
        let scan = [
            // 相对路径：直接浏览器 / 探针访问代理端口
            ("GET", "/"),
            ("GET", "/index.html"),
            ("GET", "/admin"),
            ("HEAD", "/"),
            ("POST", "/api/login"),
            ("OPTIONS", "*"),
            // 绝对 URL 但缺 host
            ("GET", "http:///onlypath"),
            ("GET", "https:///onlypath"),
            // 非 http(s) 协议：当前不支持
            ("GET", "ftp://files.example.com/a"),
            // CONNECT 形态的扫描/误用
            ("GET", "example.com:443"),
        ];
        for (method, url) in scan {
            assert_eq!(
                kind(method, url),
                ProxyRequestKind::Invalid,
                "{method} {url} 必须判为 Invalid（外层回 404），否则代理端口可被识别"
            );
        }
    }
}
