//! 配置层单测：加载、CLI 覆盖、默认值派生、校验与路径解析
//!
//! 单独成文件是为了让 [`super`] 保持可读：装配与派生逻辑约 360 行，测试约 800 行，
//! 混在一起时阅读顺序被测试打断。`use super::*;` 是有意的——这些用例验证的是
//! 父模块的私有派生规则（`from_config` / `resolve_*_path`），不是对外 API。

use super::*;

#[test]
fn test_parse_auth_multiple_users() {
    let toml_str = r#"
port = 8080

[[auth]]
username = "admin"
password = "secret"

[[auth]]
username = "user2"
password = "pass2"
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    let auth = config.auth.expect("auth should be present");
    assert_eq!(auth.len(), 2);
    assert_eq!(auth[0].username, "admin");
    assert_eq!(auth[0].password, "secret");
    assert_eq!(auth[1].username, "user2");
    assert_eq!(auth[1].password, "pass2");
}

#[test]
fn test_parse_no_auth_keeps_backward_compatibility() {
    // 不配置 [[auth]] 段时应解析为 None，保持向后兼容
    let toml_str = r#"
port = 9090
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert!(config.auth.is_none());
}

#[test]
fn test_parse_single_auth_user() {
    let toml_str = r#"
[[auth]]
username = "admin"
password = "p@ss"
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    let auth = config.auth.expect("auth should be present");
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].username, "admin");
    assert_eq!(auth[0].password, "p@ss");
}

/// 至少启用一个端口的校验：错误文案必须与 `server` 原先的实现逐字一致
#[test]
fn test_validate_requires_at_least_one_port() {
    let args = Args {
        port: None,
        log_file: None,
        timeout: Args::DEFAULT_TIMEOUT,
        log_level: Args::DEFAULT_LOG_LEVEL,
        multi_thread: false,
        auth: None,
        tls: None,
        http_proxy_protocol: ProxyProtocolMode::Auto,
        https_proxy_protocol: ProxyProtocolMode::Auto,
        proxy_protocol: ProxyProtocolMode::Auto,
        proxy_protocol_trusted_ips: Vec::new(),
        path_proxy_prefix: None,
        path_proxy_insecure_tls: false,
        path_proxy_rewrite_location: true,
    };
    let err = args.validate().expect_err("no listener must fail");
    assert_eq!(
        err.to_string(),
        "Neither HTTP nor HTTPS proxy is enabled. Specify --port and/or --https-port."
    );
}

/// 端口冲突校验：仅在 HTTP 与 HTTPS 同时启用时触发
#[test]
fn test_validate_rejects_port_conflict() {
    let run_args = ServerRunArgs {
        port: Some(18080),
        https_port: Some(18080),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    let err = args.validate().expect_err("port conflict must fail");
    assert_eq!(
        err.to_string(),
        "HTTP port 18080 conflicts with HTTPS port 18080; please specify different ports"
    );
}

/// `timeout = 0` 会让每一次读/写都在零时限内失败（写方向接入超时后尤其明显：
/// 连错误响应都写不出去），必须在启动时拒绝而不是带着坏配置跑起来。
#[test]
fn test_validate_rejects_zero_timeout() {
    let args = Args::from_run_args(&ServerRunArgs {
        port: Some(8080),
        timeout: Some(0),
        ..Default::default()
    })
    .unwrap();
    let err = args.validate().expect_err("timeout=0 must fail");
    assert_eq!(err.to_string(), "timeout must be greater than 0 (got 0)");
}

/// 仅 HTTPS（无 HTTP 端口）与双端口不冲突时校验通过
#[test]
fn test_validate_allows_only_https_and_distinct_ports() {
    let only_https = Args::from_run_args(&ServerRunArgs {
        https_port: Some(9443),
        ..Default::default()
    })
    .unwrap();
    only_https.validate().expect("only HTTPS must be valid");

    let both = Args::from_run_args(&ServerRunArgs {
        port: Some(8080),
        https_port: Some(9443),
        ..Default::default()
    })
    .unwrap();
    both.validate().expect("distinct ports must be valid");
}

#[test]
fn test_parse_tls_full_config() {
    // 完整 TLS 配置应正确解析
    let toml_str = r#"
port = 8080
https_port = 8443
tls_cert = "/etc/proxy/cert.pem"
tls_key = "/etc/proxy/key.pem"
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert_eq!(config.https_port, Some(8443));
    assert_eq!(
        config.tls_cert.as_ref().map(|p| p.display().to_string()),
        Some("/etc/proxy/cert.pem".into())
    );
    assert_eq!(
        config.tls_key.as_ref().map(|p| p.display().to_string()),
        Some("/etc/proxy/key.pem".into())
    );
}

#[test]
fn test_parse_tls_partial_config_uses_default_port() {
    // 仅配置证书和私钥时，https_port 为 None，不启用 HTTPS
    let toml_str = r#"
tls_cert = "cert.pem"
tls_key = "key.pem"
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert!(config.https_port.is_none());
    assert!(config.tls_cert.is_some());
    assert!(config.tls_key.is_some());
}

#[test]
fn test_parse_no_tls_keeps_backward_compatibility() {
    // 不配置 TLS 字段时，所有 TLS 相关字段应为 None
    let toml_str = r#"
port = 8080
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert!(config.https_port.is_none());
    assert!(config.tls_cert.is_none());
    assert!(config.tls_key.is_none());
}

#[test]
fn test_from_run_args_tls_enabled_when_both_cert_and_key_provided() {
    // 同时提供证书和私钥 + 显式 https_port → Args.tls 应为 Some
    let run_args = ServerRunArgs {
        port: Some(8080),
        https_port: Some(9443),
        tls_cert: Some("/tmp/cert.pem".into()),
        tls_key: Some("/tmp/key.pem".into()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    let tls = args.tls.expect("TLS should be enabled");
    assert_eq!(tls.https_port, 9443);
    assert_eq!(
        tls.cert_path.as_ref().map(|p| p.display().to_string()),
        Some("/tmp/cert.pem".into())
    );
    assert_eq!(
        tls.key_path.as_ref().map(|p| p.display().to_string()),
        Some("/tmp/key.pem".into())
    );
}

#[test]
fn test_from_run_args_tls_disabled_when_only_cert_provided() {
    // 新语义：显式 https_port → 必启用 HTTPS；
    // 仅提供 cert 而无 key（cert/key 不完整）→ Args.tls 仍为 Some，
    // cert_path=Some(key 文件缺失), key_path=None，由 server 层回退到自签证书
    let run_args = ServerRunArgs {
        port: Some(8080),
        https_port: Some(9443),
        tls_cert: Some("/tmp/cert.pem".into()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    let tls = args.tls.expect(
        "TLS should be enabled when https_port is explicitly set (even if only cert provided)",
    );
    assert_eq!(tls.https_port, 9443);
    assert!(tls.cert_path.is_some());
    assert!(tls.key_path.is_none());
}

#[test]
fn test_from_run_args_tls_disabled_when_no_https_port_even_with_cert_and_key() {
    // 新语义（严格）：未指定 https_port → 不启用 HTTPS，
    // 即使同时提供了 cert + key 也必须忽略
    let run_args = ServerRunArgs {
        port: Some(8080),
        tls_cert: Some("/tmp/cert.pem".into()),
        tls_key: Some("/tmp/key.pem".into()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert!(
        args.tls.is_none(),
        "TLS must NOT be enabled when https_port is not specified, even with cert+key"
    );
}

#[test]
fn test_from_run_args_command_line_overrides_config_tls() {
    // 命令行参数的 https_port 应优先于配置文件
    // 使用相对路径的证书文件（相对于配置文件目录解析）
    let toml_str = r#"
port = 8080
https_port = 8443
tls_cert = "cert.pem"
tls_key = "key.pem"
"#;
    let tmp_dir = std::env::temp_dir().join("test_tls_override_dir");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        https_port: Some(9999), // 命令行覆盖
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    let tls = args.tls.expect("TLS should be enabled");
    assert_eq!(tls.https_port, 9999, "命令行 https_port 应覆盖配置文件");
    // 证书路径应解析为配置文件目录下的相对路径
    assert_eq!(tls.cert_path, Some(tmp_dir.join("cert.pem")));
    assert_eq!(tls.key_path, Some(tmp_dir.join("key.pem")));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_port_none_when_only_https_port_specified() {
    // 新语义：指定 https_port 但未指定 port → args.port == None（仅 HTTPS 模式）
    let run_args = ServerRunArgs {
        https_port: Some(8443),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.port, None, "port must be None when only https_port is specified");
    assert!(args.tls.is_some(), "TLS must be enabled");
}

#[test]
fn test_port_uses_default_when_neither_specified() {
    // 都未指定 → args.port == Some(DEFAULT_PORT)（默认仅 HTTP 模式）
    let run_args = ServerRunArgs {
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.port, Some(Args::DEFAULT_PORT));
    assert!(args.tls.is_none(), "TLS must be disabled when https_port not specified");
}

#[test]
fn test_port_explicit_overrides_default() {
    // 显式指定 port → 使用指定值（即使 https_port 也指定）
    let run_args = ServerRunArgs {
        port: Some(9090),
        https_port: Some(8443),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.port, Some(9090), "explicit port should be preserved");
    assert!(args.tls.is_some());
}

#[test]
fn test_port_from_config_when_only_port_in_config() {
    // 配置文件指定 port 但未指定 https_port → args.port == Some(配置 port)
    let toml_str = r#"
port = 7777
"#;
    let tmp_dir = std::env::temp_dir().join("test_port_from_config_dir");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.port, Some(7777));
    assert!(args.tls.is_none());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ─── PROXY Protocol 可信 IP 测试 ───

#[test]
fn test_parse_proxy_protocol_trusted_ips_from_config() {
    let toml_str = r#"
port = 8080
proxy_protocol_mode = "auto"
proxy_protocol_trusted_ips = ["10.0.0.1", "192.168.1.100"]
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert_eq!(
        config.proxy_protocol_mode,
        Some(ProxyProtocolMode::Auto)
    );
    assert_eq!(config.proxy_protocol_trusted_ips.len(), 2);
    assert_eq!(
        config.proxy_protocol_trusted_ips[0],
        "10.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(
        config.proxy_protocol_trusted_ips[1],
        "192.168.1.100".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn test_parse_proxy_protocol_trusted_ips_default_empty() {
    let toml_str = r#"
port = 8080
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert!(config.proxy_protocol_trusted_ips.is_empty());
}

#[test]
fn test_from_run_args_proxy_protocol_trusted_ips_cli_override() {
    // CLI 参数应覆盖配置文件中的可信 IP
    let toml_str = r#"
port = 8080
proxy_protocol_trusted_ips = ["10.0.0.1"]
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_trusted_ips_dir");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let cli_ips = vec![
        "192.168.1.1".parse().unwrap(),
        "192.168.1.2".parse().unwrap(),
    ];
    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        proxy_protocol: true,
        proxy_protocol_trusted_ips: cli_ips.clone(),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol_trusted_ips, cli_ips);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_from_run_args_proxy_protocol_trusted_ips_from_config() {
    // CLI 未指定时应使用配置文件中的可信 IP
    let toml_str = r#"
port = 8080
proxy_protocol_trusted_ips = ["10.0.0.1", "10.0.0.2"]
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_trusted_ips_dir2");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        proxy_protocol: true,
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol_trusted_ips.len(), 2);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ─── ProxyProtocolMode 枚举单元测试 ───

#[test]
fn test_pp_mode_default_is_auto() {
    let run_args = ServerRunArgs {
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Auto);
}

#[test]
fn test_pp_mode_cli_flag_true_is_auto() {
    // 旧 `--proxy-protocol` 布尔参数现在映射为 Auto（全自动识别），不再强制 Require
    let run_args = ServerRunArgs {
        proxy_protocol: true,
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Auto);
}

#[test]
fn test_pp_mode_cli_mode_overrides_flag() {
    let run_args = ServerRunArgs {
        proxy_protocol_mode: Some(ProxyProtocolMode::Auto),
        proxy_protocol: true,
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Auto);
}

#[test]
fn test_pp_mode_from_config_mode_field() {
    let toml_str = r#"
port = 8080
proxy_protocol_mode = "auto"
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_mode_cfg");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Auto);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_pp_mode_unknown_legacy_key_is_fatal() {
    // 旧的布尔 `proxy_protocol = true` 已从 Config 移除；现在它属于未知键，
    // 配置文件解析失败，必须直接退出而不是静默按默认值启动。
    let toml_str = r#"
port = 8080
proxy_protocol = true
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_mode_flag_cfg");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    };
    assert!(
        Args::from_run_args(&run_args).is_err(),
        "unknown legacy key must fail closed"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_pp_mode_http_https_independent_overrides() {
    // 全局默认 auto，http 覆盖为 disable、https 覆盖为 require，
    // 两个端口应各自使用覆盖值，互不影响
    let toml_str = r#"
port = 8080
proxy_protocol_mode = "auto"
http_proxy_protocol = "disable"
https_proxy_protocol = "require"
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_mode_http_https_cfg");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    // 全局默认仍为 auto
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Auto);
    // http/https 各用覆盖值
    assert_eq!(args.http_proxy_protocol, ProxyProtocolMode::Disable);
    assert_eq!(args.https_proxy_protocol, ProxyProtocolMode::Require);

    // 未配置覆盖时，两端都回退到全局默认
    let toml_str2 = r#"
port = 8080
proxy_protocol_mode = "auto"
"#;
    std::fs::write(&config_file, toml_str2).unwrap();
    let args2 = Args::from_run_args(&ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(args2.http_proxy_protocol, ProxyProtocolMode::Auto);
    assert_eq!(args2.https_proxy_protocol, ProxyProtocolMode::Auto);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_pp_mode_config_disable_overrides_default_auto() {
    // 默认是 Auto，但配置文件显式指定 disable 应覆盖默认
    let toml_str = r#"
port = 8080
proxy_protocol_mode = "disable"
"#;
    let tmp_dir = std::env::temp_dir().join("test_pp_mode_disable_cfg");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(args.proxy_protocol, ProxyProtocolMode::Disable);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_pp_mode_fromstr_aliases() {
    use std::str::FromStr;
    assert_eq!(
        ProxyProtocolMode::from_str("disable").unwrap(),
        ProxyProtocolMode::Disable
    );
    assert_eq!(
        ProxyProtocolMode::from_str("off").unwrap(),
        ProxyProtocolMode::Disable
    );
    assert_eq!(
        ProxyProtocolMode::from_str("false").unwrap(),
        ProxyProtocolMode::Disable
    );
    assert_eq!(
        ProxyProtocolMode::from_str("auto").unwrap(),
        ProxyProtocolMode::Auto
    );
    assert_eq!(
        ProxyProtocolMode::from_str("detect").unwrap(),
        ProxyProtocolMode::Auto
    );
    assert_eq!(
        ProxyProtocolMode::from_str("require").unwrap(),
        ProxyProtocolMode::Require
    );
    assert_eq!(
        ProxyProtocolMode::from_str("on").unwrap(),
        ProxyProtocolMode::Require
    );
    assert_eq!(
        ProxyProtocolMode::from_str("true").unwrap(),
        ProxyProtocolMode::Require
    );
    assert!(ProxyProtocolMode::from_str("invalid").is_err());
}

#[test]
fn test_pp_mode_display_roundtrip() {
    for mode in [
        ProxyProtocolMode::Disable,
        ProxyProtocolMode::Auto,
        ProxyProtocolMode::Require,
    ] {
        let s = mode.to_string();
        assert_eq!(s.parse::<ProxyProtocolMode>().unwrap(), mode);
    }
}

// ─── 路径前缀直连模式配置测试 ───

#[test]
fn test_parse_path_proxy_from_config() {
    let toml_str = r#"
port = 8080
path_proxy_prefix = "px"
path_proxy_insecure_tls = true
path_proxy_rewrite_location = false
"#;
    let config: Config = toml::from_str(toml_str).unwrap();
    assert_eq!(config.path_proxy_prefix.as_deref(), Some("px"));
    assert!(config.path_proxy_insecure_tls);
    assert_eq!(config.path_proxy_rewrite_location, Some(false));
}

#[test]
fn test_path_proxy_defaults_when_absent() {
    // 未配置时：模式关闭、默认校验证书、默认重写 Location
    let config: Config = toml::from_str("port = 8080\n").unwrap();
    assert!(config.path_proxy_prefix.is_none());
    assert!(!config.path_proxy_insecure_tls);
    assert_eq!(config.path_proxy_rewrite_location, None);
}

#[test]
fn test_from_run_args_path_proxy_cli_overrides_config() {
    let toml_str = r#"
port = 8080
path_proxy_prefix = "from-config"
path_proxy_rewrite_location = false
"#;
    let tmp_dir = std::env::temp_dir().join("test_path_proxy_cli_dir");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let config_file = tmp_dir.join("config.toml");
    std::fs::write(&config_file, toml_str).unwrap();

    let run_args = ServerRunArgs {
        config: Some(config_file.clone()),
        proxy_protocol_trusted_ips: Vec::new(),
        path_proxy_prefix: Some("px".into()),
        path_proxy_insecure: true,
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert_eq!(
        args.path_proxy_prefix.as_deref(),
        Some("px"),
        "CLI 前缀应覆盖配置文件"
    );
    assert!(args.path_proxy_insecure_tls);
    assert!(
        !args.path_proxy_rewrite_location,
        "配置文件的关闭开关应生效"
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_from_run_args_path_proxy_disabled_by_default() {
    let run_args = ServerRunArgs {
        ..Default::default()
    };
    let args = Args::from_run_args(&run_args).unwrap();
    assert!(args.path_proxy_prefix.is_none());
    assert!(args.path_proxy_rewrite_location, "默认应重写 Location");
}

// ─── 路径解析（C2 合并后的一致性） ───

#[test]
fn test_resolve_keeps_absolute_paths() {
    let abs = std::env::temp_dir().join("abs.log");
    let cfg = std::env::temp_dir().join("config.toml");
    assert_eq!(Args::resolve_log_file_path(&abs, Some(&cfg)), abs);
    assert_eq!(
        Args::resolve_path_relative_to_config(&abs, Some(&cfg)),
        abs,
        "绝对路径不应被改写"
    );
}

#[test]
fn test_resolve_relative_to_config_dir() {
    let dir = std::env::temp_dir().join("rust_proxy_cfg_resolve");
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("config.toml");
    let rel = std::path::PathBuf::from("proxy.log");

    // 日志与证书走同一套规则：相对配置文件所在目录
    assert_eq!(
        Args::resolve_log_file_path(&rel, Some(&cfg)),
        dir.join("proxy.log")
    );
    assert_eq!(
        Args::resolve_path_relative_to_config(&rel, Some(&cfg)),
        dir.join("proxy.log")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_resolve_log_file_falls_back_to_exe_dir() {
    // 无配置文件时日志落到可执行文件同目录（服务模式下 cwd 不可靠）
    let rel = std::path::PathBuf::from("fallback.log");
    let resolved = Args::resolve_log_file_path(&rel, None);
    assert!(resolved.is_absolute(), "应返回绝对路径：{resolved:?}");
    assert!(resolved.ends_with("fallback.log"));
}

// ─── 严格解析：拼错/放错键必须报错（而非静默忽略） ───

#[test]
fn test_config_rejects_unknown_key() {
    let dir = std::env::temp_dir().join("rust_proxy_cfg_unknown");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("config.toml");
    // 典型拼写错误：proxy_protocal_mode（少一个 o）
    std::fs::write(&f, "proxy_protocal_mode = \"auto\"\n").unwrap();
    let err = load_config(&f).expect_err("拼错的键必须报错");
    assert!(
        format!("{err:#}").contains("Failed to parse config"),
        "错误信息应指出解析失败：{err:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_config_rejects_wrong_value_type() {
    // 风险：类型错误（如把端口写成字符串）必须失败关闭，不能静默落回默认值——
    // 静默降级会让用户以为改过了，实际仍监听旧端口。
    let dir = std::env::temp_dir().join("rust_proxy_cfg_wrong_type");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("config.toml");
    std::fs::write(&f, "port = \"8080\"\n").unwrap();
    let err = load_config(&f).expect_err("类型错误必须报错");
    assert!(
        format!("{err:#}").contains("Failed to parse config"),
        "错误信息应指出解析失败：{err:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_config_rejects_top_level_key_placed_after_auth_table() {
    // TOML 语义：开过 [[auth]] 之后写的键都属于该数组元素。
    // 把顶层键写在其后会被当成 AuthUser 的字段，必须报错，
    // 否则用户会以为"路径前缀已启用"而实际没有。
    let dir = std::env::temp_dir().join("rust_proxy_cfg_misplaced");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("config.toml");
    std::fs::write(
        &f,
        "[[auth]]\nusername = \"a\"\npassword = \"b\"\npath_proxy_prefix = \"px\"\n",
    )
    .unwrap();
    assert!(load_config(&f).is_err(), "错位的键必须报错");
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── fail-closed：配置是核心信息，读取/解析失败必须退出 ───

#[test]
fn test_missing_explicit_config_is_fatal() {
    let missing = std::env::temp_dir().join("rust_proxy_missing_config.toml");
    let _ = std::fs::remove_file(&missing);
    let run_args = ServerRunArgs {
        config: Some(missing),
        ..Default::default()
    };
    assert!(
        Args::from_run_args(&run_args).is_err(),
        "显式指定的配置文件不存在时必须失败"
    );
}

#[test]
fn test_invalid_config_is_fatal_from_run_args() {
    let dir = std::env::temp_dir().join("rust_proxy_fail_closed");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("config.toml");
    std::fs::write(&f, "proxy_protocal_mode = \"auto\"\n").unwrap();
    let run_args = ServerRunArgs {
        config: Some(f),
        ..Default::default()
    };
    let err = Args::from_run_args(&run_args).expect_err("损坏的配置必须失败");
    assert!(
        format!("{err:#}").contains("Failed to parse config"),
        "错误信息应指出解析失败：{err:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ─── 敏感信息：密码不得进入 Debug/日志 ───

#[test]
fn test_auth_password_is_redacted_in_debug() {
    let user = AuthUser {
        username: "admin".into(),
        password: "top-secret".into(),
    };
    let user_debug = format!("{user:?}");
    assert!(!user_debug.contains("top-secret"));
    assert!(user_debug.contains("***"));

    let config = Config {
        auth: Some(vec![user]),
        ..Default::default()
    };
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains("top-secret"));
}
