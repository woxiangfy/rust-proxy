# rust-proxy 使用手册

轻量级 HTTP/HTTPS 代理服务器，异步高并发，拿来即用。支持 Windows 与 Linux（仅 systemd），macOS 等其他平台不在支持范围。

## 功能特性

- HTTP/HTTPS 代理（CONNECT 隧道），支持多用户 HTTP Basic 认证
- **HTTPS 代理接入**：客户端可用 `https://` 连接代理；显式指定 `--https-port` 才启用，证书缺失/加载失败时自动生成 10 年自签证书，用户证书支持热重载
- **路径前缀直连**：不配代理，直接请求 `/px/https://example.com/` 由服务器代取（类似 gh-proxy）
- **PROXY Protocol**：挂在 nginx/HAProxy 后自动识别真实客户端 IP
- **TLS 单栈**：服务端、自检客户端、路径模式上游统一使用 rustls；客户端默认用**系统信任库**校验证书（Windows 证书库 / macOS Keychain / Linux CA bundle），不链接 OpenSSL
- **纯流式转发**：动态缓冲区池（8KB → 256KB 自适应），内存占用与文件大小无关
- Windows / Linux（systemd）系统服务，支持优雅关停与日志滚动

## 快速开始

```bash
# 启动（自动寻找运行目录下的 config.toml）
./rust-proxy start

# 指定端口 / 配置文件
./rust-proxy start --port 3128
./rust-proxy start --config /path/to/config.toml

# 测试代理
./rust-proxy test http://127.0.0.1:8080
```

### 启用 HTTPS 代理接入

- HTTPS **只有显式指定** `--https-port`（或配置 `https_port`）才启用；只给证书不给端口不生效。
- 证书缺失或加载失败 → 自动生成 10 年自签证书，并输出 warn 日志。
- `--port` 默认 8080；若**只给 `--https-port` 而不给 `--port`**，则仅启用 HTTPS。
- 证书/私钥支持绝对路径与相对配置文件目录的路径。

```bash
# 自备证书
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes
./rust-proxy start --tls-cert cert.pem --tls-key key.pem --https-port 8443

# 仅 HTTPS（自动自签，适合测试）
./rust-proxy start --https-port 8443

# HTTP + HTTPS 同时启用
./rust-proxy start --port 8080 --https-port 8443 --tls-cert cert.pem --tls-key key.pem

# 客户端接入
curl -x http://127.0.0.1:8080 https://example.com
curl -x https://127.0.0.1:8443 --proxy-insecure https://example.com
curl -x https://127.0.0.1:8443 --proxy-cacert cert.pem https://example.com
```

## 命令参数

### start

| 参数 | 说明 | 默认 |
| --- | --- | --- |
| `--port` | HTTP 监听端口（未指定且未指定 `--https-port` 时默认 8080） | 8080（条件默认） |
| `--https-port` | HTTPS 监听端口，显式指定才启用 HTTPS | 无 |
| `--tls-cert` / `--tls-key` | PEM 证书 / 私钥（PKCS#8 或 RSA） | 无（缺失则自签） |
| `--timeout` | 读写超时（秒） | 30 |
| `--log-level` | 日志级别（trace / debug / info / warn / error） | info |
| `--log-file` | 日志文件（指定后不再输出到控制台） | 无 |
| `--config` | 配置文件路径 | 运行目录 config.toml |
| `--multi-thread` | 启用多线程 Tokio 运行时 | false |
| `--proxy-protocol` | 等价于 `--proxy-protocol-mode auto`（兼容保留） | false |
| `--proxy-protocol-mode` | `auto` / `disable` / `require` | auto |
| `--proxy-protocol-trusted-ips` | 可信代理 IP，逗号分隔 | 无（接受所有来源） |
| `--path-proxy-prefix` | 启用路径前缀直连模式并指定前缀（如 `px`） | 无 |
| `--path-proxy-insecure` | 路径模式跳过上游 TLS 校验 | false |

### test

```bash
./rust-proxy test https://127.0.0.1:8443                     # 目标默认 https://api.myip.la/cn
./rust-proxy test https://127.0.0.1:8443 https://example.com
```

代理地址**必须带 `http://` 或 `https://`**。`https://` 接入自动跳过代理证书校验（支持自签）；目标 HTTPS 经 CONNECT 隧道后用系统信任库校验（rustls + `rustls-native-certs`）。

### server（系统服务，需管理员权限）

```bash
./rust-proxy server install --port 8080 --log-file proxy.log
./rust-proxy server start | stop | restart | uninstall
sc query rust-proxy          # Windows 验证
```

`server install` 参数与 `start` 一致（`--log-file` 默认落到可执行文件同目录 `proxy.log`），参数在安装时写入服务配置。停止/关机时等待活跃连接处理完毕再退出。`uninstall` 先停服务再删定义，且**幂等**：服务未安装时打印提示并返回成功。Linux 只支持 systemd（unit 位于 `/etc/systemd/system/rust-proxy.service`），非 systemd 环境 `install` 直接失败；服务进程参数解析失败时记录 error 并非零退出，不回退默认值。

## 配置文件

TOML，所有项可选，**优先级：命令行 > 配置文件 > 默认值**。配置采用**严格解析**：未知键直接报错（例如把 `proxy_protocol_mode` 拼错、或把顶层键写在 `[[auth]]` 之后）；`--config` 指定文件或自动发现的 `config.toml` 读取/解析失败时记录 error 并非零退出。完整带注释样例见 [`config.example.toml`](config.example.toml)。

```toml
port = 8080
timeout = 60
log_level = "info"
log_file = "proxy.log"

# HTTPS 代理（显式设置 https_port 才启用）
https_port = 8443
tls_cert = "cert.pem"
tls_key = "key.pem"

# 认证：配置后客户端必须通过 Basic 认证
# [[auth]]
# username = "admin"
# password = "secret"

# PROXY Protocol（默认 auto）
# proxy_protocol_mode = "auto"        # auto / disable / require
# http_proxy_protocol = "disable"     # 可选：按端口覆盖
# https_proxy_protocol = "auto"
# proxy_protocol_trusted_ips = ["10.0.0.1"]

# 路径前缀直连模式（省略即不启用）
# path_proxy_prefix = "px"
# path_proxy_insecure_tls = false
# path_proxy_rewrite_location = true
```

## 路径前缀直连模式

客户端不配代理，把目标完整 URL 拼在路径前缀后：

```text
http://1.2.3.4/px/https://www.baidu.com/     → 访问 https://www.baidu.com/
http://1.2.3.4/px/http://example.com/a.txt   → 访问 http://example.com/a.txt
```

```bash
./rust-proxy start --port 80 --path-proxy-prefix px --path-proxy-insecure
curl -O http://1.2.3.4/px/https://example.com/file.zip
curl "http://1.2.3.4/px/https://api.example.com/search?q=rust&page=2"
curl -X POST -d "k=v" http://1.2.3.4/px/https://postman-echo.com/post
curl -u admin:secret "http://1.2.3.4/px/https://example.com/file.zip"
```

**行为要点**

| 场景 | 行为 |
| --- | --- |
| 前缀精确命中 | 解析目标 URL，直连上游后回传 |
| `/{prefix}`、`/{prefix}/`、其他相对路径 | 404（保持反扫描特性，前缀即路径口令） |
| 目标非法 / 非 http(s)；上游不可达 | 400 / 502 |
| 畸形 `Content-Length`（非数字或多个不一致值） | 400（避免代理与上游对 body 边界理解不同） |
| `Transfer-Encoding` | 整行原样转发（`gzip, chunked` 不折叠）；存在 `chunked` 时丢弃 `Content-Length` |
| 请求体 | 按 Content-Length / chunked 流式转发；两者并存时以 chunked 为准并丢弃 Content-Length（防请求走私） |
| 响应体 | 原始字节流式转发，chunked / gzip / br 原样保留 |
| 上游 3xx | `Location` 重写为 `/{prefix}/<绝对URL>`（可关） |
| 逐跳头 | `Connection`、`Keep-Alive`、`Proxy-*`、`Upgrade`、`TE`、`Trailer`、`Expect` 及 `Connection` 点名的自定义字段不转发；`Host` 重写为上游主机 |
| 认证 | 复用 `[[auth]]`，接受 `Authorization` 或 `Proxy-Authorization`，质询回 401；用于本代理认证的头不转发给上游 |
| `Expect: 100-continue` | 代理直接回 100，不转发给上游 |

**安全提示**：该端口相当于「URL 网关」，任何可达客户端都能借它访问服务器可达的任意地址（含内网、云元数据）。生产环境务必配置 `[[auth]]`、使用不易猜到的前缀（如 `dl-8f3c2a`），不要裸奔在公网；未配置认证时启动会输出 warn 日志。

**前缀命名**：自动去掉首尾空白与 `/`，只允许 ASCII 字母、数字、`-`、`_`、`.`，大小写敏感；非法字符启动即报错退出。

**已知限制**

- 不支持 WebSocket 升级与非 http(s) 协议（`ftp://`、`file://`）；需要 WebSocket 请用 CONNECT 模式。
- 目标 URL 不做 percent-decoding，`%20` 原样传给上游。
- 页面内站内绝对路径链接（`href="/abs"`）会丢前缀导致 404，相对路径正常；本模式适合按 URL 下载文件 / 调接口，不适合通用反代。
- 上游 `Set-Cookie` 的 `Domain` 与代理域名不符，Cookie 通常不会保存。

**性能**：与经典代理共用纯流式拷贝链路，内存与文件大小无关；缓冲区随传输自适应扩到 256KB（5s 或累计 32MB 触发，取先到者）。实测 512MB 单连接下载 RSS 恒定约 9MB，HTTP 上游约 1.1GB/s、HTTPS 上游约 0.55GB/s（TLS record 上限）。`timeout` 是单次读写超时，不是总时长——持续有数据就不会中断。

## 客户端接入

```bash
# curl
curl -x http://127.0.0.1:8080 http://httpbin.org/ip
curl -x http://127.0.0.1:8080 https://httpbin.org/ip
curl -x https://127.0.0.1:8443 --proxy-insecure https://httpbin.org/ip

# 环境变量
export http_proxy=http://127.0.0.1:8080; export https_proxy=http://127.0.0.1:8080   # Linux/macOS
$env:http_proxy="http://127.0.0.1:8080"; $env:https_proxy="http://127.0.0.1:8080"   # PowerShell
```

不支持 FTP 协议。日志默认输出到 stderr，格式 `YYYY-MM-DD HH:MM:SS 级别 消息`（本地时间）；指定 `--log-file` 后仅写文件，单文件超过 10MB 自动滚动为 `proxy.YYYYMMDD_HHMMSS.log`，最多保留 10 个。

## 挂在 nginx/HAProxy 后

默认 `auto` 全自动识别：每个连接独立检测 PROXY v1/v2 签名，匹配则解析真实 IP，不匹配则前缀数据回退给应用层正常处理（不截断），天然兼容「HTTP 直连 + HTTPS 经 nginx」混合场景。

- `auto`（默认，推荐）：自动识别
- `disable`：完全禁用
- `require`：强制要求带 PROXY 头，否则断开（上游全是 LB 时可用）

```nginx
stream {
    server {
        listen 443;
        proxy_pass $backend;   # 指向 rust-proxy 的 HTTPS 端口
        ssl_preread on;
        proxy_protocol on;
    }
}
```

建议同时配置 `--proxy-protocol-trusted-ips` 限制来源，防止客户端伪造 IP。`require` 模式必须两端同时开启，否则普通连接会被丢弃。

## 常见问题

| 问题 | 处理 |
| --- | --- |
| 端口被占用 | 换端口或停止占用进程：`netstat -ano \| findstr :8080`（Win）、`lsof -i :8080`（Linux） |
| 代理无法连接 / 日志无权限 | 检查防火墙、服务状态与端口；日志路径无权限时用 `sudo` 或改用可写目录 |
| HTTPS 代理接入失败 | 确认显式指定 `--https-port`；检查证书路径、PEM 格式、证书与私钥是否匹配、链是否完整、端口是否冲突 |
| TLS 握手超时 | 客户端 TLS 版本不支持（rustls 支持 1.2/1.3）、未信任自签证书（需 `--proxy-insecure` 或导入 CA）、中间设备拦截 |
| 客户端收到 `502 Bad Gateway` | 代理连不上目标：目标宕机、端口不通、DNS 失败或超过读超时；代理不会静默断开 |
| 客户端收到 `431` / `400` | 请求头超过 64KB 回 431 且不转发；分帧头自相矛盾（多个不一致或非数字 `Content-Length`）回 400；CL 与 `Transfer-Encoding: chunked` 并存时按 RFC 7230 §3.3.3 丢弃 CL；截断请求头直接丢弃不转发 |
| 上游 `Host` 不对 / 缺失 | 经典代理按 RFC 7230 §5.4 以绝对 URL authority 重写（含端口、IPv6 方括号）；漏发时自动补写 |
| 把 `https://` 绝对 URL 直接发给明文代理 | 回 `400 Bad Request`，不尝试连接 443；访问 https 必须先 `CONNECT host:443` 建隧道 |

```bash
openssl x509 -in cert.pem -text -noout    # 验证证书
openssl rsa -in key.pem -check -noout     # 验证私钥
```

自签证书不参与热重载；用户证书每 1 小时检查一次 mtime，变化则原子替换 `TlsAcceptor`，已建立连接不受影响，失败则保留旧证书继续服务。更新时建议 `mv` 原子替换，避免读到半截文件。

## 架构

代码整理为库（`src/lib.rs`）+ 薄壳二进制（`src/main.rs`），集成测试可复用同一份实现起真实代理。客户端请求入口为 `protocol/dispatch.rs`（对外经 `protocol/proxy.rs` 门面 re-export），保持 `<S: AsyncRead + AsyncWrite>` 泛型，HTTP 明文与 TLS 行为一致。代码按 `support / transport / protocol / config / server / service / app` 分层，`transport` 与 `protocol` 不依赖 `config`。

完整模块职责表、分层依赖图与请求流程见 [`docs/project.md`](docs/project.md)。

**构建依赖**：rustls 默认 crypto provider（`aws-lc-rs`）含 C/汇编实现，本地构建只需 C/C++ 编译器（非 FIPS 构建不依赖 CMake；Windows x86_64 未装 NASM 时自动使用其自带的预编译汇编对象）；Linux 构建与测试由 GitHub Actions CI 覆盖。服务端/客户端统一使用 rustls，不再依赖 `native-tls` 与 OpenSSL 工具链。
