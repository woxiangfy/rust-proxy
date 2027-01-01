# rust-proxy 项目说明

> L2 专项文档：系统需求、业务模型与总体架构设计。本文档描述"为什么这样设计、边界在哪里"；面向使用者的命令行/配置细节见 [`README.md`](../README.md)。

## 1. 项目定位

`rust-proxy` 是一个单二进制、异步高并发的轻量级 HTTP/HTTPS 代理服务器，面向个人自建、内网出口与挂在反向代理后的场景。

**设计目标**

- 拿来即用：默认参数即可运行，配置项全部可选且有合理默认。
- 低内存流式转发：转发链路只做字节流拷贝，内存占用与文件大小无关。
- 单栈 TLS：服务端、客户端、上游连接全部使用 rustls，不依赖 OpenSSL 工具链。
- 安全默认：严格配置解析、请求分帧互斥、逐跳头剥离、fail-closed 的错误处理。
- 可运维：支持 Windows 服务与 Linux systemd，支持优雅关停、日志滚动、证书热重载。

**明确的非目标**

- 不支持 FTP、WebSocket 升级（路径前缀模式）以及其他非 HTTP(S) 协议。
- 不支持 macOS、OpenRC、sysvinit 及无 init 的容器环境作为系统服务运行。
- 不提供缓存、内容改写、规则路由等通用反代能力（路径前缀模式只做按 URL 的直连下载/接口调用）。

## 2. 支持平台

| 平台 | 支持范围 |
| --- | --- |
| Windows | 前台运行、SCM 系统服务 |
| Linux | 前台运行、systemd 系统服务（仅 systemd；非 systemd 时 `install` 明确失败） |
| 其他 | 编译期由 `service` 模块拒绝；不作为支持平台 |

## 3. 功能需求

| 编号 | 能力 | 关键行为 |
| --- | --- | --- |
| F1 | HTTP 代理（经典模式） | 解析 absolute-form 请求，转发到目标 origin，支持 `Content-Length` 与 chunked 请求体流式转发 |
| F2 | HTTPS 隧道（CONNECT） | 回 `200 Connection Established` 后双向透传，建连失败回 `502` |
| F3 | 多用户 Basic 认证 | `[[auth]]` 可配置多组用户名/密码；未认证回 `407`（路径模式同时接受 `Authorization`，质询回 `401`）；凭据不泄漏给上游 |
| F4 | HTTPS 代理接入 | 显式配置 `https_port` 才启用；证书缺失或加载失败时自动生成 10 年自签证书并输出 warn；用户证书按 mtime 每小时检查、原子热替换 |
| F5 | 路径前缀直连 | 精确命中 `/{prefix}/<绝对URL>` 时由代理直连上游，其余路径 404；3xx 的 `Location` 默认重写；支持上游 TLS 校验开关与认证复用 |
| F6 | PROXY Protocol | 支持 v1/v2 自动识别（`auto`）、禁用（`disable`）、强制（`require`）；可按 HTTP/HTTPS 端口覆盖；`trusted_ips` 限制来源 |
| F7 | 系统服务 | `server install/start/stop/restart/uninstall/status`，安装参数写入服务定义；`uninstall` 幂等 |
| F8 | 自检客户端 | `test <proxy_url> [target]` 经代理做 CONNECT 隧道并验证目标连通性 |
| F9 | 配置体系 | 优先级 命令行 > 配置文件 > 默认值；TOML 严格解析（未知键报错）；相对路径解析规则明确 |
| F10 | 可观测性 | 日志级别可配；默认 stderr，指定 `--log-file` 后仅写文件，单文件超过 10MB 自动滚动并最多保留 10 个 |

### 3.1 非功能与安全约束

- **流式与内存**：请求/响应体不整体缓冲；缓冲区池 8KB 起步自适应扩到 256KB（5s 或累计 32MB 触发，先到者）。
- **超时语义**：`timeout` 是单次读写超时，不是请求总时长；持续有数据不会被打断。
- **并发控制**：accept 循环最多同时处理 4096 条连接，超出上限直接拒绝（不排队）。
- **健壮性**：客户端半截请求头直接丢弃不转发；请求头超过 64KB 回 `431`；上游不可达回 `502` 而非静默断开。
- **请求走私防护**：多个不一致的 `Content-Length` 或非数字长度回 `400`；`Transfer-Encoding: chunked` 与 `Content-Length` 并存时按 RFC 7230 §3.3.3 丢弃后者；路径模式请求体同样遵循。
- **反扫描**：非法/非代理请求返回最小化 404，不暴露 `Server` 头；路径前缀未精确命中一律 404。
- **配置 fail-closed**：`--config` 或自动发现的 `config.toml` 解析失败、服务模式参数解析失败均记录 error 并非零退出，不回退默认值。

## 4. 业务模型

### 4.1 配置模型

配置声明集中在 `config/schema.rs` 一张宏字段表中，同时生成三类载体：

- `ServerRunArgs`：clap 命令行适配（`start` / `server install` 等复用）
- `Config`：TOML 模型（`deny_unknown_fields` 严格解析）
- `ServiceArgs`：服务安装参数（CLI 子集，结构上不含 `auth`）

字段按来源分为：双源字段（CLI 可覆盖 TOML）、仅 CLI 字段（`--config`、兼容用 `--proxy-protocol`）、仅 TOML 字段（`auth`、分端口 PROXY Protocol、`path_proxy_rewrite_location`）。合并规则在声明中显式给出：`copy_opt`/`clone_opt`、布尔并集（CLI 只能把 false 置 true）、列表非空覆盖、`log_file` 相对当前进程目录解析、旧 `--proxy-protocol` 仅在未给 `--proxy-protocol-mode` 时生效。

**端口启用规则**

- 显式设置了 `port` → 启用 HTTP；未给 `port` 且未给 `https_port` → 默认 8080 启用 HTTP。
- 仅给 `https_port` 不给 `port` → 纯 HTTPS 模式。
- 给了 `tls_cert`/`tls_key` 但未给 `https_port` → 忽略证书，不启用 HTTPS。
- `port == https_port` → 启动前校验失败。

**路径规则**

- 配置文件内的相对路径（证书、私钥、日志文件等）相对配置文件所在目录解析；CLI 的 `--log-file` 相对当前进程目录解析。
- 路径前缀自动裁剪首尾空白与 `/`，仅允许 ASCII 字母、数字、`-`、`_`、`.`，大小写敏感。

### 4.2 请求处理模型

单条客户端连接的处理顺序（`protocol/dispatch.rs`）：

```text
accept / TLS 握手（可选 PROXY 头解析）
  → 读请求头（Complete / Incomplete / Overflow）
  → 分类并解析转发目标（全链路只解析一次）
  → 认证校验（启用 auth 时）
  → 三分流：
       CONNECT        → 建立上游 TCP 连接 → 200 → 双向拷贝
       经典代理请求   → 构造上游请求 → 转发请求体 → 回传响应
       路径前缀请求   → 拼接目标 URL → 连接上游（http / https）→ 重建响应头/重写 Location → 流式回传
  → 错误路径：400 / 401 / 404 / 407 / 431 / 502 由统一的响应骨架生成
```

**经典代理与路径模式共享的转发原语**（`protocol/relay.rs`、`protocol/forward.rs`）：

- 上游请求头重建：逐跳头剥离（含 `Connection` 点名的自定义字段）、`Host` 按绝对 URL 重写/补写、`Expect: 100-continue` 由代理直接应答。
- 请求体按 `Content-Length` 或 chunked 流式转发；响应体原始字节流式透传，保留上游编码。
- 两条链路共用同一份建头与拷贝循环，仅日志来源标签（`RelayLink`）不同。

### 4.3 路径前缀直连的安全模型

启用后对应端口等价于「URL 网关」，任何可达客户端都能借它访问服务器可达的任意地址（含内网与云元数据）。缓解手段：

- 前缀本身是路径口令，不命中即 404（不暴露网关存在）。
- 复用 `[[auth]]` 认证，凭据隔离不转发上游。
- 未配置认证时启动输出 warn。
- 不支持非 http(s) 目标（400）；畸形内容长度（400）；上游不可达（502）。

### 4.4 服务生命周期模型

- 前台与服务模式共用同一套启动装配（`app::bootstrap`）：解析 → 初始化日志 → 建立 Tokio 运行时 → `run_server`。
- 关停信号：前台与 Linux 服务由进程自行监听 SIGINT/SIGTERM；Windows 服务由 SCM 控制处理器经 oneshot 注入。收到信号后停止 accept、等待活跃连接 drain 完成再退出。
- 服务模式无终端，未配置 `--log-file` 时日志落到可执行文件同目录的 `proxy.log`。
- 服务安装参数经 `ServiceArgs::to_argv` 序列化，平台差异只存在于 `service/linux.rs` 与 `service/windows.rs`。

## 5. 总体架构

### 5.1 分层与依赖方向

依赖方向自下而上，不得反向引用：

```text
support     buffer_pool / logging / net
   ↑
transport   tls（服务端证书、自签、热重载）/ tls_client（客户端握手）/ proxy_protocol / stream
   ↑        （不依赖 config：只收路径与自有枚举）
protocol    request / dispatch / connect / classic / forward / relay / path_proxy
            auth / http_util / http_body / http_response
   ↑        （不依赖 config：使用协议层自有 Credentials 等类型）
config      mod（模型与运行时派生）/ schema（声明层唯一真源）/ service_argv
   ↑
装配与外围  server（startup / conn / accept）/ service / client / app / app::bootstrap
```

- `lib.rs` 的公开面按"实际外部消费者"收敛：`pub` 仅保留 `app`（bin 入口）、`config`（配置模型）、`server`（`run_server*` 启动入口）、`support`（`logging::LogLevel` 被 config 公开 re-export，模块须 pub）与 `transport`（`tls_client::connect_tls` 供 e2e 直连自签 TLS 上游）；`protocol`、`service`、`client`、`support::{buffer_pool, net}` 及 transport 其余子模块均为 `pub(crate)`。`main.rs` 仅为薄壳。
- 顶层不得出现 `pub use` 平铺别名，`tests/source_lints.rs` 的 `lib_public_surface_is_minimal` 守卫强制执行；新增公开模块须先确认真实消费者，并同步更新守卫白名单与 lib.rs 模块文档。
- 配置结构到各层自有类型的翻译集中在 `server` 装配层（如 `config::AuthUser` → `auth::Credentials`、`ProxyProtocolMode` → `PpParseMode`）。

### 5.2 启动与连接流程

```text
app::run
  └─ app::bootstrap::Startup::from_run_args（解析配置 + 初始化日志）
       └─ Startup::run（建 Tokio 运行时）
            └─ server::run_server
                 ├─ server/startup：TLS 证书来源（用户证书/自签回退）、端口绑定、启动横幅
                 └─ server/accept：accept 主循环
                      └─ server/conn：ConnContext、PROXY 解析、TLS 握手
                           └─ protocol::dispatch::handle_client（按传输层泛型 S: AsyncRead+AsyncWrite）
```

`server` 提供三个入口：`run_server`（常规）、`run_server_with_listener`（测试注入已绑定监听器）、`run_server_with_self_signed_tls`（自签 TLS 场景）。路径模式、CONNECT 与经典代理均复用同一泛型连接处理链路，因此 HTTP 明文与 TLS 下的行为一致。

### 5.3 模块职责

| 模块 | 职责 |
| --- | --- |
| `lib.rs` / `main.rs` | 库入口（分层导出、保留少数旧路径别名）/ 薄壳二进制 |
| `app.rs` / `app/bootstrap.rs` | 子命令分派 / 唯一启动装配（解析 → 日志 → Tokio 运行时 → `run_server`） |
| `server/mod.rs` | 启动入口：`run_server` / `run_server_with_listener` / `run_server_with_self_signed_tls` |
| `server/startup.rs` | TLS 证书来源（用户证书 / 自签回退）、端口绑定、启动横幅 |
| `server/conn.rs` | 连接期参数 `ConnContext`、PROXY 解析、TLS 握手与分派 |
| `server/accept.rs` | accept 主循环、4096 并发上限、优雅关闭与任务回收 |
| `config/mod.rs` / `config/schema.rs` / `config/tests.rs` | 配置加载、运行时派生与校验 / 声明层字段表（统一生成 CLI、TOML、服务参数）/ 配置层单测 |
| `config/service_argv.rs` | 服务安装参数与 argv 序列化/反序列化 |
| `protocol/dispatch.rs` | 请求编排：读头 → 分类（同时解析转发目标）→ 认证 → 分流 |
| `protocol/request.rs` | 请求头读取与完整性判定（`Complete` / `Incomplete` / `Overflow`） |
| `protocol/connect.rs` | CONNECT 隧道：建连、200 应答、双向转发、502 |
| `protocol/classic.rs` | 经典代理转发流水线（建头 → 请求体 → 响应回传） |
| `protocol/relay.rs` | 两条链路共用的转发原语：上游请求发送、请求体转发、响应拷贝循环与 `RelayOutcome`（outcome 的日志/交付映射由各链路自行处理，对照表见模块文档） |
| `protocol/forward.rs` | 转发目标解析（IPv6 双表示）与上游建头（经典 / 路径前缀共用） |
| `protocol/path_proxy.rs` | 路径前缀模式：前缀匹配、配置校验与请求编排（门面） |
| `protocol/path_proxy/upstream.rs` | 路径前缀模式：上游连接建立（http / https TLS） |
| `protocol/path_proxy/response.rs` | 路径前缀模式：响应头读取/重建、Location 重写与响应流回传 |
| `protocol/auth.rs` | Basic 凭据校验（等时比较）、407 / 401 质询；入参为自有 `Credentials` |
| `protocol/http_util.rs` | 头部结束查找、逐跳头判定、authority 构造 |
| `protocol/http_body.rs` | chunked 分帧状态机与流式转发 |
| `protocol/http_response.rs` | 代理自产响应骨架（404 / 407 / 401 / 431 / 502 / 400） |
| `transport/tls.rs` | TLS 证书加载、自签回退、mtime 热重载 |
| `transport/tls_client.rs` | 客户端 TLS 配置与握手：系统根证书 / `insecure` 跳过校验 |
| `transport/proxy_protocol.rs` | PROXY Protocol v1/v2 解析、真实地址解析（不依赖 config） |
| `transport/stream.rs` | `PrefixedStream`（PROXY 前缀回填 / CONNECT 提前读） |
| `support/net.rs` | 上游连接（DNS/IPv4/IPv6）、`host:port` 解析、错误分级 |
| `support/buffer_pool.rs` | 自适应缓冲区池 |
| `support/logging.rs` | 按大小滚动日志（10MB / 10 个文件） |
| `client.rs` | `test` 自检客户端（CONNECT + TLS） |
| `service/`（`mod` + `windows` + `linux`） | 系统服务安装与管理：仅 Windows SCM 与 Linux systemd，其他平台编译期拒绝 |

## 6. 测试与质量保障

| 测试资产 | 覆盖内容 | 约束 |
| --- | --- | --- |
| 各模块 `#[cfg(test)]` 单元测试 | 分帧、分类、认证、配置合并、日志滚动、缓冲区池、服务参数等 | 不写业务源码目录产物；白盒单测随模块存放（可独立 `tests.rs`），不进 `tests/` |
| `tests/e2e.rs` | 18 类端到端主链路：反扫描、认证、CONNECT、路径代理、PROXY Protocol、TLS、chunked、502/431/400、Host 重写、截断请求头、逐跳头等 | 仅 loopback，不依赖外网；IO 超时 5s；拆分须用「单入口 + `tests/e2e/*.rs` 子模块 + `common.rs` 夹具」，禁止拆成多个顶层 `tests/*.rs`（各自成为独立测试二进制） |
| `tests/config_golden.rs` + `tests/fixtures/config_golden/` | CLI/TOML 合并矩阵、Args 全字段、help 逐字文本、未知键错误、端口校验与自签回退 | 除 `UPDATE_GOLDEN=1` 外只读夹具 |
| `tests/source_lints.rs` | 全仓扫描丢弃结果的 `matches!` 语句，附带检测器正反自测 | 与 `cargo test` 一起执行 |

CI（`.github/workflows/ci.yml`）在 Windows 与 Linux 上执行四道门：

1. `cargo check --locked --all-targets`
2. `cargo clippy --locked --all-targets -- -D warnings`
3. `cargo test --locked --no-fail-fast`
4. `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`（公开文档不得有断链）

## 7. 已知边界与后续演进

- 路径前缀模式不支持 WebSocket 与非 http(s) 协议；页面内站内绝对路径链接会丢前缀，定位为下载/接口转发而非通用反代。
- 上游 `Set-Cookie` 的 `Domain` 与代理域名不符，Cookie 通常不会保存。
- 自签证书不参与热重载（无外部源文件可监听）；用户证书热重载检查周期为 1 小时。
- 系统服务仅覆盖 Windows 与 Linux systemd；其他平台仅支持前台运行（编译期拒绝服务模块）。
- 构建依赖 C/C++ 编译器：rustls 默认 `aws-lc-rs` 的 `aws-lc-sys` 非 FIPS 构建默认走 `cc` 构建路径（预生成绑定 + Windows 预编译汇编对象），不依赖 CMake / NASM；仅在启用 FIPS、`bindgen` 或 `NO_ASM` 等可选回退路径时才需要 CMake。

## 8. 相关文档

- 用户手册：[`README.md`](../README.md)
- 配置样例：[`config.example.toml`](../config.example.toml)
- 开发规范与文档体系：[`AGENTS.md`](../AGENTS.md)
- 变更记录：[`docs/changes/`](changes/)
