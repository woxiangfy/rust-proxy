//! 传输/接入原语：TLS 服务端证书体系、客户端 TLS、PROXY Protocol、前缀流适配
//!
//! 监听、连接分发与优雅关停留在 `crate::server`（装配入口），本层只提供可复用的传输件。
//! 可见性说明：`tls_client` 保持 `pub`（e2e 测试直连自签 TLS 上游时经由
//! [`tls_client::connect_tls`]，是真实的外部消费者）；
//! 其余模块为 `pub(crate)`，不构成对外承诺。

pub(crate) mod proxy_protocol;
pub(crate) mod stream;
pub(crate) mod tls;
pub mod tls_client;

/// 单元测试共享夹具（仅 `cfg(test)` 编译）：进程内自签 TLS 服务端
#[cfg(test)]
pub(crate) mod test_support;

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// 进程内统一的 rustls 密码学后端
///
/// 优先使用进程已安装的默认 provider；未安装时回退到编译期默认的 `aws-lc-rs`
/// （`rustls` 的 `aws_lc_rs` feature，与 `rcgen` 的签名后端保持一致）。
///
/// rustls 0.23.49 起 `ClientConfig::builder()` / `ServerConfig::builder()` 已弃用，
/// 由 [`CryptoProvider`] 显式驱动构建；本 crate 所有 client/server 配置都必须经
/// 这里取 provider，避免各处自行选择后端导致行为不一致。
pub(crate) fn crypto_provider() -> Arc<CryptoProvider> {
    match CryptoProvider::get_default() {
        Some(provider) => provider.clone(),
        None => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    }
}
