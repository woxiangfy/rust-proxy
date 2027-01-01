//! 单元测试共享的 TLS 夹具：进程内自签服务端（不依赖磁盘证书）
//!
//! `client.rs` 的客户端校验测试与 `protocol/path_proxy/upstream.rs` 的上游连接测试
//! 曾各复制一份完全相同的 `self_signed_server_config` / `spawn_self_signed_tls_server`，
//! 任一处升级 rustls API 都要改两遍。收敛到这里后，两处只保留各自的被测断言。

use std::net::SocketAddr;
use std::sync::Arc;

/// 生成一份仅对 `localhost` 自签的 rustls 服务端配置
fn self_signed_server_config() -> Arc<rustls::ServerConfig> {
    let key_pair = rcgen::KeyPair::generate().expect("generate key pair");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("build certificate params");
    let cert = params.self_signed(&key_pair).expect("self-sign certificate");

    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialized_der().to_vec())
        .expect("private key DER");
    let config = rustls::ServerConfig::builder_with_provider(crate::transport::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server config");
    Arc::new(config)
}

/// 起一个只接受一次握手并关闭的本地 TLS 服务端
pub(crate) async fn spawn_self_signed_tls_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls server");
    let addr = listener.local_addr().expect("tls server local_addr");
    let acceptor = tokio_rustls::TlsAcceptor::from(self_signed_server_config());

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            // 客户端拒绝时这里会返回 Err，正是"默认校验生效"的旁证
            let _ = acceptor.accept(tcp).await;
        }
    });
    addr
}
