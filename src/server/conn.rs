//! 连接级上下文与单连接处理
//!
//! accept 循环拿到 socket 之后的一切都在这里：PROXY Protocol 解析、TLS 握手、
//! 交给 [`crate::protocol::dispatch`]。四个处理函数共享 [`ConnContext`]——一次启动内
//! 不变的连接参数，收进结构体后签名从 8~10 个参数降到 1~3 个。

use log::{info, warn};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

use crate::config::{Args, ProxyProtocolMode};
use crate::protocol::auth::Credentials;
use crate::protocol::dispatch::{handle_client, handle_client_with_addr};
use crate::protocol::path_proxy::PathProxyConfig;
use crate::support::buffer_pool::BufferPool;
use crate::transport::proxy_protocol::{resolve_real_addr, PpParseMode, PpPolicy};
use crate::transport::tls::TlsReloader;

/// TLS 握手超时：防止客户端连上后不完成握手而长期占用连接名额
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 配置层三态 → 解析层两态：`Disable` 就是"不解析"（`None`）
///
/// 这个映射放在装配层，好处是 `transport::proxy_protocol` 不必知道配置层的枚举，
/// 也就不会出现"配置加了新变体、解析层悄悄按直连处理"的静默降级。
fn pp_parse_mode(mode: ProxyProtocolMode) -> Option<PpParseMode> {
    match mode {
        ProxyProtocolMode::Disable => None,
        ProxyProtocolMode::Auto => Some(PpParseMode::Auto),
        ProxyProtocolMode::Require => Some(PpParseMode::Require),
    }
}

/// 一次启动内不变的连接处理参数
///
/// 这些值与具体连接无关（超时、缓冲池、认证表、路径前缀配置、PROXY 策略），
/// 却在 accept → dispatch → 处理函数之间逐层传递。
pub(super) struct ConnContext {
    /// 读超时（秒）
    timeout: u64,
    buffer_pool: BufferPool,
    /// 认证表；`None` 表示不启用认证
    auth: Option<Arc<Credentials>>,
    path_proxy: Arc<Option<PathProxyConfig>>,
    /// accept 分派要按 listener 选择是否先解析 PROXY 头
    pub(super) pp_policy: PpPolicy,
}

impl ConnContext {
    /// 由合并后的配置构造连接期上下文
    ///
    /// 路径前缀配置的合法性在这里校验（配置层无法记录日志）：非法前缀直接失败，
    /// 避免静默降级成"看起来启动了但其实没生效"。
    pub(super) fn from_args(args: &Args) -> anyhow::Result<Self> {
        let path_proxy = match &args.path_proxy_prefix {
            Some(prefix) => {
                let cfg = PathProxyConfig::new(
                    prefix,
                    args.path_proxy_insecure_tls,
                    args.path_proxy_rewrite_location,
                )?;
                info!(
                    "Path-prefix direct proxy enabled: /{}/http://host/path and /{}/https://host/path \
                     (insecure_tls={}, rewrite_location={})",
                    cfg.prefix(),
                    cfg.prefix(),
                    cfg.insecure_tls,
                    cfg.rewrite_location
                );
                if args.auth.is_none() {
                    warn!(
                        "Path-prefix direct proxy is open to anyone reaching this port \
                         (no [[auth]] configured); consider [[auth]] to avoid being used as an open relay"
                    );
                }
                Some(cfg)
            }
            None => None,
        };

        // 配置类型 → 协议层自有凭据：认证逻辑不依赖 `config`，凭据来源换实现时
        // 只需改这一处转换。
        let auth = args.auth.as_ref().map(|users| {
            Arc::new(Credentials::new(
                users.iter().map(|u| (u.username.clone(), u.password.clone())),
            ))
        });

        Ok(Self {
            timeout: args.timeout,
            buffer_pool: BufferPool::new(),
            auth,
            path_proxy: Arc::new(path_proxy),
            pp_policy: PpPolicy {
                http_mode: pp_parse_mode(args.http_proxy_protocol),
                https_mode: pp_parse_mode(args.https_proxy_protocol),
                trusted_ips: Arc::new(args.proxy_protocol_trusted_ips.clone()),
            },
        })
    }

    /// 把连接上下文交给协议层（HTTP/TLS 入口共用，避免逐字段克隆散落多处）
    pub(super) async fn dispatch_http<S>(&self, client: S, client_addr: SocketAddr)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        handle_client_with_addr(
            client,
            client_addr,
            self.timeout,
            self.buffer_pool.clone(),
            self.auth.clone(),
            Arc::clone(&self.path_proxy),
        )
        .await;
    }

    /// 不做 PROXY 解析的直连处理（明文 TCP）
    pub(super) async fn handle_plain_tcp(&self, client: TcpStream) {
        handle_client(
            client,
            self.timeout,
            self.buffer_pool.clone(),
            self.auth.clone(),
            Arc::clone(&self.path_proxy),
        )
        .await;
    }
}

/// PROXY Protocol 启用时的 HTTP 连接处理：解析真实地址后交给通用 HTTP 处理
pub(super) async fn process_http_client_pp(
    client: TcpStream,
    fallback_addr: SocketAddr,
    mode: PpParseMode,
    ctx: &ConnContext,
) {
    let Some((real_addr, stream)) =
        resolve_real_addr(client, fallback_addr, Some(mode), &ctx.pp_policy).await
    else {
        return; // 报文畸形，已记录日志
    };

    ctx.dispatch_http(stream, real_addr).await;
}

/// PROXY Protocol 启用时的 HTTPS 连接处理：解析真实地址 → TLS 握手 → 通用 HTTP 处理
pub(super) async fn process_tls_client_pp(
    client: TcpStream,
    fallback_addr: SocketAddr,
    mode: PpParseMode,
    tls_reloader: Arc<TlsReloader>,
    ctx: &ConnContext,
) {
    let Some((real_addr, stream)) =
        resolve_real_addr(client, fallback_addr, Some(mode), &ctx.pp_policy).await
    else {
        return; // 报文畸形，已记录日志
    };

    tls_handshake_and_dispatch(stream, real_addr, &tls_reloader, ctx).await;
}

/// 对 accept 下来的 HTTPS socket 执行 TLS 握手，成功后交给 handle_client_with_addr
pub(super) async fn process_tls_client(
    client: TcpStream,
    addr: SocketAddr,
    tls_reloader: Arc<TlsReloader>,
    ctx: &ConnContext,
) {
    tls_handshake_and_dispatch(client, addr, &tls_reloader, ctx).await;
}

/// 对任意已接入的流（`TcpStream` / `PrefixedStream<TcpStream>`）执行 TLS 握手并分派
///
/// 两个调用点只负责"是否先解析 PROXY Protocol 头"；握手超时、日志文案与错误分类
/// 集中在这里，避免同一段逻辑出现两份实现后各自漂移。
async fn tls_handshake_and_dispatch<S>(
    stream: S,
    addr: SocketAddr,
    tls_reloader: &TlsReloader,
    ctx: &ConnContext,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 获取当前 acceptor（支持热重载，每次握手获取最新版本）
    let acceptor = tls_reloader.current_acceptor();
    let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            warn!("TLS handshake failed for {}: {}", addr, e);
            return;
        }
        Err(_) => {
            warn!("TLS handshake timed out for {}", addr);
            return;
        }
    };

    ctx.dispatch_http(tls_stream, addr).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 配置层三态必须无歧义地映射为解析层两态
    ///
    /// `Disable` 不能被"顺手"映射成 `Auto`：那会让本该直连的端口去读 6 字节 PROXY 头，
    /// 表现为首包延迟甚至误判（`Auto` 会把普通 HTTP 首行读进来再回退）。
    #[test]
    fn test_pp_parse_mode_maps_disable_to_none() {
        assert_eq!(pp_parse_mode(ProxyProtocolMode::Disable), None);
        assert_eq!(
            pp_parse_mode(ProxyProtocolMode::Auto),
            Some(PpParseMode::Auto)
        );
        assert_eq!(
            pp_parse_mode(ProxyProtocolMode::Require),
            Some(PpParseMode::Require)
        );
    }
}
