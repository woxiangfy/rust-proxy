//! 配置层：模型定义、加载、CLI 合并与运行时派生

use anyhow::{Context, Result};
use clap::Parser;
use serde::Deserialize;
use std::path::PathBuf;

// `LogLevel` 属于日志域，定义在 `support::logging`。
// 这里重新导出，既保持 `config::LogLevel` 这个既有路径可用，又让依赖方向变成
// `config → support::logging`（单向），避免 logging 为了一个枚举反查配置模块。
pub use crate::support::logging::LogLevel;

// 声明层：配置项的唯一真源。`ServerRunArgs` / `Config` / `ServiceArgs`
// 均由 `src/config/schema.rs` 的字段表生成，这里重导出以保持既有路径
// `config::ServerRunArgs` / `config::Config` 不变。
mod schema;
/// 服务参数 → 服务进程 argv（只依赖配置类型，因此留在本层）
mod service_argv;
pub use schema::{Config, ServerRunArgs, ServiceArgs};

#[derive(Parser, Debug)]
#[command(name = "rust-proxy")]
#[command(about = "A simple HTTP proxy server")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocolMode {
    /// 完全禁用 PROXY Protocol
    Disable,
    /// 自动检测（默认）：连接开头匹配 PROXY v1/v2 签名时解析，否则按普通流量处理
    #[default]
    Auto,
    /// 强制要求：所有连接必须以 PROXY Protocol 头开头，否则断开
    Require,
}

impl std::fmt::Display for ProxyProtocolMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyProtocolMode::Disable => write!(f, "disable"),
            ProxyProtocolMode::Auto => write!(f, "auto"),
            ProxyProtocolMode::Require => write!(f, "require"),
        }
    }
}

impl std::str::FromStr for ProxyProtocolMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "disable" | "off" | "false" => Ok(ProxyProtocolMode::Disable),
            "auto" | "detect" => Ok(ProxyProtocolMode::Auto),
            "require" | "on" | "true" | "forced" => Ok(ProxyProtocolMode::Require),
            _ => Err(format!(
                "Invalid proxy_protocol mode: {} (valid: disable, auto, require)",
                s
            )),
        }
    }
}

#[derive(clap::Subcommand, Debug)]
pub enum Commands {
    Start(ServerRunArgs),

    Test {
        /// 代理服务器 URL，必须包含 http:// 或 https:// 协议头
        /// 例：http://10.0.0.1:8080 / https://10.0.0.1:8443
        /// 支持在 URL 中嵌入认证凭证：http://user:pass@host:port
        /// HTTPS 代理会跳过证书验证（等价于 curl --proxy-insecure），以支持自签证书
        proxy_url: String,
        /// 代理用户名（优先级高于 URL 中的 userinfo 部分）
        #[arg(long)]
        username: Option<String>,
        /// 代理密码（优先级高于 URL 中的 userinfo 部分）
        #[arg(long)]
        password: Option<String>,
        #[arg(default_value = "https://api.myip.la/cn")]
        url: String,
    },

    Server(ServerArgs),
}

#[derive(clap::Parser, Debug)]
pub struct ServerArgs {
    #[command(subcommand)]
    pub subcommand: ServerSubcommand,
}

/// 服务管理子命令
///
/// `Install` 携带完整的运行参数（与 `start` 一致），因此该枚举各变体大小差异较大；
/// 枚举仅在启动时构造一次，装箱带来的间接访问反而无收益。
#[allow(clippy::large_enum_variant)]
#[derive(clap::Subcommand, Debug)]
pub enum ServerSubcommand {
    Install(ServerRunArgs),
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
}

#[derive(clap::Parser, Debug)]
pub struct RunAsServiceArgs {
    #[arg(long)]
    pub run_as_service: bool,

    #[command(flatten)]
    pub run_args: ServerRunArgs,
}

/// 单个代理认证用户
///
/// 通过配置文件的 `[[auth]]` 段定义。配置后，客户端必须通过 HTTP Basic 认证
/// （携带 `Proxy-Authorization` 头）才能使用代理。
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AuthUser {
    /// 用户名
    pub username: String,
    /// 密码（明文存储于配置文件中）
    pub password: String,
}

/// 手写 `Debug`：密码不进入任何日志或调试输出（安全不变量）。
impl std::fmt::Debug for AuthUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthUser")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

/// TLS 配置信息（证书+私钥+HTTPS监听端口）
///
/// **启用语义**：只有当用户**显式指定了 `https_port`**（命令行 `--https-port`
/// 或配置文件 `https_port`）时才会启用 HTTPS 代理。
/// 即使同时配置了 `tls_cert` + `tls_key` 但未指定 `https_port`，也**不会**启用 HTTPS。
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// HTTPS 代理监听端口
    pub https_port: u16,
    /// TLS 证书文件路径（PEM 格式），None 表示需自动生成自签证书
    pub cert_path: Option<PathBuf>,
    /// TLS 私钥文件路径（PEM 格式），None 表示需自动生成自签证书
    pub key_path: Option<PathBuf>,
}

/// Final merged server configuration
#[derive(Debug, Clone)]
pub struct Args {
    /// HTTP 代理监听端口
    ///
    /// - `Some(port)`：启用 HTTP 代理监听
    /// - `None`：不启用 HTTP 代理（仅在用户指定了 `https_port` 但未指定 `port` 时出现）
    pub port: Option<u16>,
    pub log_file: Option<PathBuf>,
    pub timeout: u64,
    pub log_level: LogLevel,
    pub multi_thread: bool,
    /// 代理认证用户列表。为 `None` 时不启用认证；为 `Some(空)` 时表示
    /// 配置了 `[auth]` 段但没有有效用户（此时任何客户端都无法通过认证）。
    pub auth: Option<Vec<AuthUser>>,
    /// TLS 配置。为 `None` 时不监听 HTTPS 端口。
    pub tls: Option<TlsConfig>,
    /// HTTP 端口实际使用的 PROXY Protocol 模式（缺省回退到全局默认）
    pub http_proxy_protocol: ProxyProtocolMode,
    /// HTTPS 端口实际使用的 PROXY Protocol 模式（缺省回退到全局默认）
    pub https_proxy_protocol: ProxyProtocolMode,
    /// PROXY Protocol 全局默认模式（供日志/回退使用；http/https 字段已给出每个端口的最终值）
    pub proxy_protocol: ProxyProtocolMode,
    /// PROXY Protocol 可信代理 IP 列表（空列表表示不限制）
    pub proxy_protocol_trusted_ips: Vec<std::net::IpAddr>,
    /// 路径前缀直连模式的前缀（`None` 表示不启用该模式）
    ///
    /// 启用后 `/px/https://example.com/` 这类请求会由代理服务器直连上游并回传内容。
    /// 前缀合法性在 `server` 层构造 [`crate::protocol::path_proxy::PathProxyConfig`] 时校验。
    pub path_proxy_prefix: Option<String>,
    /// 路径前缀直连模式是否跳过上游 TLS 证书校验
    pub path_proxy_insecure_tls: bool,
    /// 路径前缀直连模式是否重写 3xx 响应的 `Location`（默认 true）
    pub path_proxy_rewrite_location: bool,
}

impl Args {
    pub const DEFAULT_PORT: u16 = 8080;
    pub const DEFAULT_TIMEOUT: u64 = 30;
    pub const DEFAULT_LOG_LEVEL: LogLevel = LogLevel::Info;
    pub const DEFAULT_CONFIG_FILE: &'static str = "config.toml";

    /// 启动前校验运行时配置
    ///
    /// 把「至少启用一个端口」与「HTTP/HTTPS 端口冲突」前移到配置层：
    /// 错误文案保持与 `server` 原先的实现逐字一致，调用方只需在绑定端口前
    /// 调一次。证书缺失/加载失败不在这里处理——那是自签回退路径，不是配置错误。
    pub fn validate(&self) -> Result<()> {
        if self.timeout == 0 {
            anyhow::bail!("timeout must be greater than 0 (got 0)");
        }

        if self.port.is_none() && self.tls.is_none() {
            anyhow::bail!(
                "Neither HTTP nor HTTPS proxy is enabled. Specify --port and/or --https-port."
            );
        }

        if let (Some(http_port), Some(tls)) = (self.port, self.tls.as_ref()) {
            if http_port == tls.https_port {
                anyhow::bail!(
                    "HTTP port {} conflicts with HTTPS port {}; please specify different ports",
                    http_port,
                    tls.https_port
                );
            }
        }

        Ok(())
    }

    fn find_default_config() -> Option<PathBuf> {
        if let Ok(current_dir) = std::env::current_dir() {
            let config_path = current_dir.join(Self::DEFAULT_CONFIG_FILE);
            if config_path.exists() && config_path.is_file() {
                return Some(config_path);
            }
        }
        
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                let config_path = exe_dir.join(Self::DEFAULT_CONFIG_FILE);
                if config_path.exists() && config_path.is_file() {
                    return Some(config_path);
                }
            }
        }
        
        None
    }

    /// 从 CLI 子集解析出运行时配置
    ///
    /// 流程：加载 TOML（唯一完整模型）→ CLI 覆盖进配置 → 派生运行时视图。
    /// 配置文件是核心信息：显式指定或自动发现到的文件读取/解析失败都直接返回错误；
    /// 只有在完全没有找到配置文件时，才按 CLI 与默认值启动。
    pub fn from_run_args(run_args: &ServerRunArgs) -> Result<Self> {
        let config_path = run_args.config.clone().or_else(Self::find_default_config);
        let mut config = match config_path.as_ref() {
            Some(path) => load_config(path)?,
            None => Config::default(),
        };
        config.apply_cli(run_args)?;
        Ok(Self::from_config(&config, config_path.as_ref()))
    }

    /// 由有效 TOML 配置派生运行时视图（默认值、端口规则、TLS、PROXY Protocol）
    ///
    /// 这里只做派生，不再引入第二套并行配置来源。
    fn from_config(config: &Config, config_path: Option<&PathBuf>) -> Self {
        // TLS 启用语义（严格）：
        //   只有显式 https_port 才启用 HTTPS；cert/key 缺失由 server 层回退自签证书。
        //   未指定 https_port 时忽略 cert/key。
        let tls = config.https_port.map(|port| TlsConfig {
            https_port: port,
            cert_path: config
                .tls_cert
                .as_ref()
                .map(|p| Self::resolve_path_relative_to_config(p, config_path)),
            key_path: config
                .tls_key
                .as_ref()
                .map(|p| Self::resolve_path_relative_to_config(p, config_path)),
        });

        let global_pp = config.proxy_protocol_mode.unwrap_or(ProxyProtocolMode::Auto);

        Self {
            // port 派生语义：
            //   - port 显式指定 → Some(port)
            //   - port 未指定 + https_port 指定 → None（仅 HTTPS 模式，不启用 HTTP）
            //   - port 未指定 + https_port 未指定 → Some(DEFAULT_PORT)（默认仅 HTTP 模式）
            port: match (config.port, config.https_port.is_some()) {
                (Some(p), _) => Some(p),
                (None, true) => None,
                (None, false) => Some(Self::DEFAULT_PORT),
            },
            log_file: config
                .log_file
                .as_ref()
                .map(|lf| Self::resolve_log_file_path(lf, config_path)),
            timeout: config.timeout.unwrap_or(Self::DEFAULT_TIMEOUT),
            log_level: config.log_level.unwrap_or(Self::DEFAULT_LOG_LEVEL),
            multi_thread: config.multi_thread,
            // 认证信息仅来自配置文件（命令行不暴露用户名/密码）
            auth: config.auth.clone(),
            tls,
            // PROXY Protocol：http/https 端口使用全局默认或各自覆盖值
            http_proxy_protocol: config.http_proxy_protocol.unwrap_or(global_pp),
            https_proxy_protocol: config.https_proxy_protocol.unwrap_or(global_pp),
            proxy_protocol: global_pp,
            proxy_protocol_trusted_ips: config.proxy_protocol_trusted_ips.clone(),
            path_proxy_prefix: config.path_proxy_prefix.clone(),
            path_proxy_insecure_tls: config.path_proxy_insecure_tls,
            path_proxy_rewrite_location: config.path_proxy_rewrite_location.unwrap_or(true),
        }
    }

    /// 将相对路径解析为绝对路径（相对于配置文件所在目录）
    fn resolve_path_relative_to_config(path: &PathBuf, config_path: Option<&PathBuf>) -> PathBuf {
        if path.is_absolute() {
            return path.clone();
        }

        if let Some(config_path) = config_path {
            if let Some(config_dir) = config_path.parent() {
                let resolved = config_dir.join(path);
                if let Ok(canonical) = resolved.canonicalize() {
                    return canonical;
                }
                return resolved;
            }
        }

        path.clone()
    }

    /// 日志文件路径解析：相对配置目录，其次相对可执行文件目录
    ///
    /// 与 [`Self::resolve_path_relative_to_config`] 的差别只在最后一级回退：日志文件
    /// 在"没有配置文件"时仍需要一个稳定落点。服务模式下工作目录不可靠
    /// （Windows SCM 默认 `System32`、systemd 默认 `/`），因此回退到可执行文件同目录，
    /// 而不是 `cwd`。
    fn resolve_log_file_path(log_file: &PathBuf, config_path: Option<&PathBuf>) -> PathBuf {
        if log_file.is_absolute() {
            return log_file.clone();
        }

        // 有配置文件时与证书/密钥走同一套解析规则（内含 canonicalize 尝试）
        if config_path.and_then(|c| c.parent()).is_some() {
            return Self::resolve_path_relative_to_config(log_file, config_path);
        }

        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                return exe_dir.join(log_file);
            }
        }

        log_file.clone()
    }
}

/// Load configuration from a TOML file
pub fn load_config(config_path: &PathBuf) -> Result<Config> {
    let content = std::fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read config file: {}", config_path.display()))?;
    let config: Config = toml::from_str(&content)
        .with_context(|| format!("Failed to parse config file: {}", config_path.display()))?;
    Ok(config)
}

#[cfg(test)]
mod tests;
