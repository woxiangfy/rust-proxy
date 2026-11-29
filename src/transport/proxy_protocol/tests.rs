//! PROXY Protocol 解析单测：签名识别、v1/v2 边界、超长/畸形头
//!
//! 端到端的"不可信来源 / 畸形 v2 / 超长 v1"用例在 `tests/e2e.rs`（需要真实 socket），
//! 这里只保留能在纯函数层面固定的部分。

use super::*;

// ─── PROXY Protocol v1 解析测试 ───

#[test]
fn test_parse_pp_v1_tcp4() {
    let line = b"PROXY TCP4 192.168.1.100 10.0.0.1 12345 8080\r\n";
    let addr = parse_pp_v1_line(line).unwrap().unwrap();
    assert_eq!(addr.ip().to_string(), "192.168.1.100");
    assert_eq!(addr.port(), 12345);
}

#[test]
fn test_parse_pp_v1_tcp6() {
    let line = b"PROXY TCP6 ::1 ::2 12345 8080\r\n";
    let addr = parse_pp_v1_line(line).unwrap().unwrap();
    assert_eq!(addr.ip().to_string(), "::1");
    assert_eq!(addr.port(), 12345);
}

#[test]
fn test_parse_pp_v1_unknown() {
    let line = b"PROXY UNKNOWN\r\n";
    let result = parse_pp_v1_line(line).unwrap();
    assert!(result.is_none(), "UNKNOWN should return None");
}

#[test]
fn test_parse_pp_v1_malformed() {
    // 缺少字段
    assert!(parse_pp_v1_line(b"PROXY TCP4\r\n").is_err());
    // 无效端口
    assert!(parse_pp_v1_line(b"PROXY TCP4 1.2.3.4 5.6.7.8 abc 80\r\n").is_err());
    // 无效 IP
    assert!(parse_pp_v1_line(b"PROXY TCP4 not-an-ip 5.6.7.8 12345 80\r\n").is_err());
    // 非 UTF-8
    assert!(parse_pp_v1_line(b"PROXY \xff\xfe\r\n").is_err());
}

// ─── PROXY Protocol v2 解析测试 ───

#[test]
fn test_parse_pp_v2_tcp4() {
    // v2 IPv4: 签名(12) + ver_cmd(0x21) + fam(0x11=AF_INET+STREAM) + len(12)
    // + src_ip(4) + dst_ip(4) + src_port(2) + dst_port(2)
    let mut buf = Vec::new();
    buf.extend_from_slice(PP_V2_SIGNATURE);
    buf.push(0x21); // version=2, command=PROXY
    buf.push(0x11); // AF_INET + STREAM
    buf.extend_from_slice(&12u16.to_be_bytes()); // length
    buf.extend_from_slice(&[192, 168, 1, 100]); // src_ip
    buf.extend_from_slice(&[10, 0, 0, 1]); // dst_ip
    buf.extend_from_slice(&12345u16.to_be_bytes()); // src_port
    buf.extend_from_slice(&8080u16.to_be_bytes()); // dst_port

    // 直接测试 parse_pp_v2_addr（签名+头部已在 parse_proxy_protocol 中消费）
    let fam = 0x11u8;
    let addr_data = &buf[16..]; // 跳过签名(12) + ver_cmd(1) + fam(1) + len(2)
    let addr = parse_pp_v2_addr(fam, addr_data).unwrap().unwrap();
    assert_eq!(addr.ip().to_string(), "192.168.1.100");
    assert_eq!(addr.port(), 12345);
}

#[test]
fn test_parse_pp_v2_tcp6() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0x21, 0x21]); // ver_cmd=PROXY, fam=AF_INET6+STREAM
    buf.extend_from_slice(&36u16.to_be_bytes()); // length=36
    // src_ip (16 bytes)
    let src_ip: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]; // ::1
    buf.extend_from_slice(&src_ip);
    // dst_ip (16 bytes)
    buf.extend_from_slice(&[0; 16]);
    // src_port (2 bytes)
    buf.extend_from_slice(&54321u16.to_be_bytes());
    // dst_port (2 bytes)
    buf.extend_from_slice(&443u16.to_be_bytes());

    let fam = 0x21u8;
    let addr_data = &buf[4..]; // 跳过 ver_cmd + fam + len
    let addr = parse_pp_v2_addr(fam, addr_data).unwrap().unwrap();
    assert_eq!(addr.ip().to_string(), "::1");
    assert_eq!(addr.port(), 54321);
}

#[test]
fn test_parse_pp_v2_local() {
    // LOCAL 命令（ver_cmd=0x20）→ 无地址
    let fam = 0x00u8; // UNSPEC
    let result = parse_pp_v2_addr(fam, &[]).unwrap();
    assert!(result.is_none(), "UNSPEC family should return None");
}

#[test]
fn test_parse_pp_v2_data_too_short() {
    // IPv4 数据不足 12 字节 → 错误
    let fam = 0x11u8;
    let short_data = &[1, 2, 3]; // 只有 3 字节
    assert!(parse_pp_v2_addr(fam, short_data).is_err());
}

/// 风险：半截 PROXY 头必须在上限时间内超时，不能永久占用连接。
///
/// 用 `start_paused` 虚拟时钟，避免真实等待 `PP_HEADER_TIMEOUT_SECS` 秒；
/// 客户端保持连接不关闭，服务端只能靠超时退出。
#[tokio::test(start_paused = true)]
async fn test_pp_header_parse_times_out() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let (server, _) = listener.accept().await.expect("accept");

    // 签名匹配但行不完整：解析会进入 v1 行读取并等待剩余的 CRLF。
    client
        .write_all(b"PROXY TCP4 1.2.3.4 5.6.7.8 12345 80")
        .await
        .expect("write partial header");

    let started = tokio::time::Instant::now();
    let err = match parse_proxy_protocol(server, PpParseMode::Auto).await {
        Ok(_) => panic!("半截头必须超时失败"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(
        started.elapsed(),
        std::time::Duration::from_secs(PP_HEADER_TIMEOUT_SECS),
        "超时应使用统一上限，而不是无限等待"
    );
}

// ─── PROXY Protocol 安全校验测试 ───
// v2 未知命令 / 超长 len / 超长 v1 头 / 不可信来源不解析，均是对真实 socket
// 的端到端用例（tests/e2e.rs），这里不再复刻常量与位运算断言。

#[test]
fn test_is_proxy_signature_detects_v1_prefix() {
    assert!(is_proxy_signature(b"PROXY TCP4 1.2.3.4"));
    assert!(is_proxy_signature(b"PROXY UNKNOWN"));
}

#[test]
fn test_is_proxy_signature_detects_v2_signature() {
    // v2 签名前 6 字节：\r\n\r\n\0\r
    assert!(is_proxy_signature(b"\r\n\r\n\x00\rQUIT"));
}

#[test]
fn test_is_proxy_signature_rejects_plain_http() {
    // 普通 HTTP 代理请求首行不会被误判为 PROXY Protocol
    assert!(!is_proxy_signature(b"GET http://example.com/"));
    assert!(!is_proxy_signature(b"CONNECT example.com:443"));
    assert!(!is_proxy_signature(b"POST /path HTTP/1.1"));
}

#[test]
fn test_is_proxy_signature_rejects_short_input() {
    // 不足 6 字节无法判断签名，应视为非 PROXY（交给普通流量处理）
    assert!(!is_proxy_signature(b""));
    assert!(!is_proxy_signature(b"GET"));
    assert!(!is_proxy_signature(b"PROX"));
}

// ─── 模式文案（日志里区分 auto / require）───

#[test]
fn test_pp_parse_mode_display_matches_config_wording() {
    // 日志文案必须与配置层的取值一致，否则运维按日志里的词改配置会发现"无此值"
    assert_eq!(PpParseMode::Auto.to_string(), "auto");
    assert_eq!(PpParseMode::Require.to_string(), "require");
}
