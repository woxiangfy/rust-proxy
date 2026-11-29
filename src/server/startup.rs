//! 启动期装配：TLS 证书来源、端口绑定、启动横幅
//!
//! 这三步只在 [`super::run_server`] 里发生一次，且都依赖配置层类型（`Args`），
//! 所以从 `mod.rs` 拆出来单独放：`mod.rs` 只留下"绑定好的 listener 之后发生什么"，
//! 读起来就是一条 accept → 分派 → 关闭的直线。
//!
//! TLS 启用语义（严格）：
//! 1. 用户**显式指定了 `https_port`**（命令行 `--https-port` 或配置文件 `https_port`）
//!    → 必须启用 HTTPS：
//!    - 若同时提供了合法 cert+key，使用用户证书，支持热重载
//!    - 若 cert+key 缺失或加载失败，自动生成**10 年有效期自签证书**并输出 warn 日志
//!      （自签证书不参与定期重载，因为无外部源文件可监听）
//! 2. 未指定 `https_port` → **不启用 HTTPS**（即使配置了 cert+key 也忽略）

use anyhow::{Context, Result};
use log::{info, warn};
use std::sync::Arc;
use tokio::net::TcpListener;

use crate::config::{Args, ProxyProtocolMode};
use crate::transport::tls::{
    build_tls_reloader, generate_self_signed_reloader, CertFiles, TlsReloader, TlsSource,
    SELF_SIGNED_VALIDITY_YEARS, TLS_RELOAD_CHECK_INTERVAL_SECS,
};

/// 构建 TLS reloader：优先用户证书，失败回退自签
///
/// config 层已确保 `args.tls` 为 `Some` ⟺ 用户显式指定了 `https_port`，
/// 因此这里只决定用哪套证书，不再判断"要不要开 HTTPS"。
pub(super) fn configure_tls(args: &Args) -> Result<Option<Arc<TlsReloader>>> {
    let Some(tls) = &args.tls else {
        return Ok(None);
    };

    let files = CertFiles {
        cert: tls.cert_path.as_deref(),
        key: tls.key_path.as_deref(),
    };

    match build_tls_reloader(files) {
        Ok(reloader) => Ok(Some(Arc::new(reloader))),
        Err(e) => {
            // 用户已显式启用 HTTPS，cert/key 缺失或加载失败时不能静默关掉 HTTPS：
            // 回退生成 10 年自签证书并 warn（自签不参与热重载）。
            warn!(
                "Failed to load TLS certificates ({}); falling back to a self-signed \
                certificate valid for {} years.",
                e, SELF_SIGNED_VALIDITY_YEARS
            );
            match generate_self_signed_reloader() {
                Ok(reloader) => Ok(Some(Arc::new(reloader))),
                Err(gen_err) => anyhow::bail!(
                    "Failed to load TLS certificates AND failed to generate self-signed \
                    fallback: cert error: {}; self-signed error: {}",
                    e,
                    gen_err
                ),
            }
        }
    }
}

/// 绑定启用的端口，返回 `(HTTP listener, HTTPS listener + reloader)`
///
/// 两边都可能为 `None`（但不会同时为 `None`：`Args::validate` 已保证至少启用一个）。
pub(super) async fn bind_listeners(
    args: &Args,
    tls: Option<&Arc<TlsReloader>>,
) -> Result<(
    Option<TcpListener>,
    Option<(TcpListener, Arc<TlsReloader>)>,
)> {
    let http_listener = match args.port {
        Some(port) => {
            let addr = format!("0.0.0.0:{}", port);
            info!("Binding HTTP address: {}", addr);
            Some(
                TcpListener::bind(&addr)
                    .await
                    .with_context(|| format!("Failed to bind HTTP to {}", addr))?,
            )
        }
        None => {
            info!("HTTP proxy disabled (only --https-port was specified)");
            None
        }
    };

    let https_listener = match tls {
        Some(reloader) => {
            // `tls` 为 `Some` 时 `args.tls` 必然存在（见 `configure_tls`）
            let https_port = args.tls.as_ref().expect("tls config must exist").https_port;
            let addr = format!("0.0.0.0:{}", https_port);
            info!("Binding HTTPS address: {}", addr);
            let listener = TcpListener::bind(&addr)
                .await
                .with_context(|| format!("Failed to bind HTTPS to {}", addr))?;
            Some((listener, Arc::clone(reloader)))
        }
        None => None,
    };

    Ok((http_listener, https_listener))
}

/// 打印启动横幅：端口、证书来源（是否热重载）、PROXY Protocol 策略
///
/// 这些行是运维判断"实际生效的是什么配置"的唯一依据（配置可能来自 CLI、TOML
/// 或服务 argv 三处合并），所以四条分支各自把启用情况说清楚，不留"看起来启动了
/// 但其实没生效"的空间。
pub(super) fn log_banner(args: &Args, tls: Option<&Arc<TlsReloader>>) {
    info!("rust_proxy is running");

    // `args.tls` 为 `Some` 时 reloader 必然已构建（见 `configure_tls`）
    let reloader = || tls.expect("reloader must exist when tls config is present");

    match (args.port, &args.tls) {
        (Some(http_port), Some(tls_cfg)) => match &reloader().source {
            TlsSource::UserProvided { cert_path, .. } => info!(
                "HTTP port: {}, HTTPS (TLS) port: {}, cert: {} (hot reload enabled, check every {}s)",
                http_port,
                tls_cfg.https_port,
                cert_path.display(),
                TLS_RELOAD_CHECK_INTERVAL_SECS
            ),
            TlsSource::AutoSelfSigned => info!(
                "HTTP port: {}, HTTPS (TLS) port: {} (auto-generated self-signed cert, \
                {} years validity). NOT recommended for production use!",
                http_port, tls_cfg.https_port, SELF_SIGNED_VALIDITY_YEARS
            ),
        },
        (Some(http_port), None) => info!("HTTP port: {} (TLS not enabled)", http_port),
        (None, Some(tls_cfg)) => match &reloader().source {
            TlsSource::UserProvided { cert_path, .. } => info!(
                "HTTP disabled, HTTPS (TLS) port: {}, cert: {} (hot reload enabled, check every {}s)",
                tls_cfg.https_port,
                cert_path.display(),
                TLS_RELOAD_CHECK_INTERVAL_SECS
            ),
            TlsSource::AutoSelfSigned => info!(
                "HTTP disabled, HTTPS (TLS) port: {} (auto-generated self-signed cert, \
                {} years validity). NOT recommended for production use!",
                tls_cfg.https_port, SELF_SIGNED_VALIDITY_YEARS
            ),
        },
        (None, None) => unreachable!("validated above: at least one listener is enabled"),
    }

    // 分别展示 HTTP/HTTPS 两个端口实际使用的 PROXY Protocol 模式
    let show_mode = |m: ProxyProtocolMode| {
        if m == ProxyProtocolMode::Disable {
            "disable".to_string()
        } else {
            format!("{} (v1/v2 auto-detect)", m)
        }
    };
    info!(
        "PROXY Protocol: http={} https={}",
        show_mode(args.http_proxy_protocol),
        show_mode(args.https_proxy_protocol),
    );
    if !args.proxy_protocol_trusted_ips.is_empty() {
        info!(
            "PROXY Protocol trusted IPs: {:?}",
            args.proxy_protocol_trusted_ips
        );
    } else {
        info!("PROXY Protocol: no trusted IP whitelist (accepting from all sources)");
    }
}
