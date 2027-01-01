# 仓库总览与开发约定

> 本文档为仓库全局通用规范（L1 根文档）。执行任务前**必须**优先读取并严格遵循以下约定。

## 一、项目概述

- **项目名称**：rust-proxy（当前版本 0.2.13）
- **核心定位**：轻量级 HTTP/HTTPS 代理服务器。支持 CONNECT 隧道、多用户 Basic 认证、HTTPS 代理接入（自签证书自动生成 + 证书热重载）、路径前缀直连模式（`/px/<绝对URL>`）、PROXY Protocol（nginx/HAProxy 后还原真实 IP），可安装为 Windows 服务 / Linux systemd 服务。
- **技术栈**：Rust（edition 2021）· Tokio 异步运行时 · rustls 0.23（服务端/客户端统一 TLS，不链接 OpenSSL）· clap 4（CLI）· serde + toml（配置）· log + env_logger（日志）· service-manager / windows-service（系统服务）
- **支持平台**：Windows、Linux（仅 systemd）。macOS、OpenRC、sysvinit、无 init 容器不在支持范围（服务模块在编译期拒绝其他平台）。

## 二、仓库结构

| 路径 | 类型 | 说明 |
| --- | --- | --- |
| `src/` | 业务源码 | 库入口 `lib.rs` + 薄壳二进制 `main.rs`，按 `support / transport / protocol / config / server / service / client / app` 分层 |
| `tests/` | 测试目录 | 集成与守卫测试：`e2e.rs`（真实 loopback 端到端）、`config_golden.rs`（配置/CLI 金标准快照）、`source_lints.rs`（源码巡检）；夹具存放于 `tests/fixtures/` |
| `docs/` | 全局文档 | 全仓库专项文档（`project.md`）与变更记录（`changes/`） |
| `.github/workflows/` | CI 配置 | `ci.yml`（check / clippy / test / doc 四道门）、`release.yml`（发布构建） |
| `config.example.toml` | 配置样例 | 带注释的 TOML 配置参考，随配置项变更同步维护 |
| `README.md` | 用户手册 | 面向使用者的功能说明、参数表、配置示例与 FAQ（不受 docs 文档层级约束，但需与行为同步） |

> **维护规则**：新增、删除或重命名顶层目录时，**必须**同步更新上表。

## 三、常用命令

> Agent 在验证修改、运行测试或构建前，优先使用以下标准命令：

- **依赖与工具链**：`Cargo.lock` 纳入版本管理，CI 一律使用 `--locked`；本地需 stable 工具链 + C/C++ 编译器（`aws-lc-sys` 非 FIPS 构建默认走 `cc` 构建路径，不依赖 CMake；Windows x86_64 缺 NASM 时用其自带预编译汇编对象）
- **检查编译**：`cargo check --locked --all-targets`
- **运行测试**：`cargo test --locked --no-fail-fast`
  - 仅单元测试：`cargo test --locked --lib`
  - 仅端到端：`cargo test --locked --test e2e`
  - 仅金标准：`cargo test --locked --test config_golden`
  - 有意更新金标准夹具：`UPDATE_GOLDEN=1 cargo test --locked --test config_golden`（PowerShell：`$env:UPDATE_GOLDEN = "1"; cargo test --locked --test config_golden`）
- **静态检查**：`cargo clippy --locked --all-targets -- -D warnings`
- **文档检查**：`RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`
- **构建/启动**：`cargo build --release --locked`；本地运行 `cargo run -- start --port 8080`

## 四、开发与交付约定

### 4.1 架构优先与变更原则

- **全局视野，拒绝临时凑合**：在修复 Bug 或实现小功能时，**严禁**为了图快而绕过既有架构、强行硬编码或破坏模块分层。
- **边界防御**：修改前必须先理清上下游依赖关系。如需引入跨模块调用、新的公共方法或改变既有数据流向，**必须**遵循既定架构设计，不得私自打破模块隔离。
- **重构与修复并重**：若发现现有架构存在明显技术债务导致 Bug 频发，应优先在合理范围内对其进行内聚性修复，或将其标记并列入“待决策问题”中。

### 4.2 工作流与决策机制

- **同步更新（强约束）**：任何代码或核心逻辑变更，**必须**在同一次任务中同步更新对应的**测试用例**与**相关文档**，禁止只改代码不改测试/文档。
- **延迟汇总决策**：
  - **常规/低风险问题**（如变量命名、局部实现细节、常规边界处理）：按行业最佳实践或默认约定**直接处理**，并在最终汇报中简述处理方式。
  - **高风险/阻塞性决策**（如架构变动、破坏性 API 修改、跨模块依赖调整、需求歧义）：**暂缓执行该分支**，优先完成无阻塞部分；在任务结束时，集中列出「待决策问题」。
- **待决策问题**：若存在待决策，需要分析、提供方案，给出优劣对比和建议。

### 4.3 测试规范

- **目录隔离**：黑盒集成测试脚本与测试产物**必须**统一存放于根目录 `tests/` 下。测试夹具放 `tests/fixtures/`，临时目录用系统临时目录并在用例结束清理。模块内白盒单测（`#[cfg(test)] mod tests` 或同目录 `tests.rs`，`use super::*` 验证私有派生逻辑）随模块存放、不进 `tests/`：`tests/` 只能触及公开 API，搬运会迫使公开面为测试让步（如 `src/config/tests.rs`）。
- **集成测试拆分形态**：`tests/` 下每个顶层 `.rs` 都是**独立测试二进制**（各自编译并链接共享夹具），故禁止按功能拆成多个顶层 `tests/*.rs`。触及拆分阈值（单文件 > 2000 行、或夹具区 > 500 行、或出现与现有夹具不重叠的第二套夹具群）时，采用「单入口 + 子模块」：保留 `tests/<name>.rs` 作入口，以 `mod` 引入 `tests/<name>/*.rs`，共享夹具放 `tests/<name>/common.rs`，二进制数与 CI 成本不增。
- **零污染原则**：严禁在业务源码目录中生成测试日志、临时文件或中间产物（如已生成，任务结束前必须清理）。
- **回归必补**：新增功能、核心逻辑变更或 Bug 修复，**必须**补充对应的单元测试或回归测试用例，且确保全部测试通过后再交付。

### 4.4 项目专属约定

- **分层依赖方向（硬约束）**：`support ← transport ← protocol ← config`，装配层 `server / service / app` 依赖下层；`transport` 与 `protocol` **不得依赖 `config`**（证书只收路径、PROXY 只认自有枚举、认证用协议层自有 `Credentials`），配置解读与类型翻译一律在 `server` 装配层完成。新代码使用分层路径（`crate::protocol::...` 等）。**公开面收敛**：lib.rs 仅 `pub` 真实外部消费者所需的模块（app / config / server / support / transport），其余 `pub(crate)`，顶层禁止 `pub use` 平铺别名（`tests/source_lints.rs` 守卫强制）；新增公开模块须先确认真实消费者并同步守卫白名单。
- **配置声明唯一真源**：新增/修改配置项必须从 `src/config/schema.rs` 入手，由声明层统一生成 CLI、TOML 解析与服务参数；同步更新 `config.example.toml`、`README.md` 参数表，并更新 `tests/fixtures/config_golden/` 夹具。
- **金标准不可静默漂移**：`tests/config_golden.rs` 冻结所有用户可见行为（CLI 名、help 文案、TOML 键、合并优先级、服务 argv、错误文案）。任何对外行为变更都必须显式重生成夹具并在变更记录中说明；除 `UPDATE_GOLDEN` 模式外夹具只读。
- **源码巡检守卫**：禁止 `matches!(...);` 这类结果被丢弃的语句（`tests/source_lints.rs` 全仓扫描）。新增守卫测试须同时附带检测器自身的正反用例，防止误报导致被整体禁用。
- **help 文本无 Markdown 语法**：clap 的 help/报错文案中写 `x` 而不是 `` [`x`] ``，否则终端会原样输出方括号（已有守卫与金标准双重校验）。
- **TLS 与依赖约束**：服务端、客户端、路径模式上游统一走 rustls；禁止引入 OpenSSL / native-tls。新增依赖须同步更新 Cargo.lock。
- **平台边界**：平台差异用 `#[cfg(...)]` 或独立平台文件（如 `service/windows.rs`、`service/linux.rs`）；Linux 只支持 systemd，非 systemd 环境必须显式失败，不得静默降级。
- **安全面优先**：请求走私（CL/TE 并存、多值 CL、畸形 chunked）、截断请求头、逐跳头泄漏、凭据外泄等安全语义均由端到端用例覆盖，修改解析/转发链路时必须保持这些用例通过。
- **测试可离线运行**：端到端测试一律只用 loopback（127.0.0.1 临时端口 + 假上游），不依赖外网；慢速头用例用 Tokio 虚拟时钟（`tokio::time::pause()`），禁止真实 sleep 长等。
- **文档同步范围**：改动对外行为时，同步更新 `README.md`（用户手册）、`docs/project.md`（设计总览，若涉及架构/模型）、`config.example.toml`（若涉及配置），并在 `docs/changes/YYYY-MM-DD.md` 记录。

## 五、三级文档体系与管理规范

### 5.1 层级定义

| 层级 | 路径 | 职责范围 |
| --- | --- | --- |
| **L1 根文档** | `AGENTS.md` | 仓库全局规则、工作流约束与通用规范。 |
| **L2 专项文档** | `docs/<topic>.md` | 跨模块设计、架构说明、全局规范与变更记录。 |
| **L3 子项目文档** | `<subproject>/AGENTS.md` 或 `docs/` | 特定子项目或模块的局部约定与专属说明（如存在，优先遵循局部覆盖规则）。 |

> 本项目为单一 Rust crate，无多子项目结构；模块级说明优先写入模块 rustdoc（`src/lib.rs` 已有分层说明），不单独设 L3 文档目录。

### 5.2 编写与拆分硬性限制

- **命名规范**：所有文档文件与目录统一使用**小写字母 + 中划线**（如 `docs/architecture-design.md`）。
- **精简原则**：保持内容高密度、易读，发现过期或冗余信息时**主动清理**。
- **体积红线（触发即拆分）**：单份 Markdown 文档**不得超过 30KB** 且**总行数不得超过 500 行**，变更记录例外。
- **拆分方式**：当文档触及红线时，建立同名目录存放子文档，原文件降级为目录索引。
  - *示例*：`docs/pro-abc.md` 超限 → 新建 `docs/pro-abc/` 存放细节文档，并将 `docs/pro-abc.md` 改写为子文档导航索引。

## 六、文档索引

| 文档名称 | 相对路径 | 说明 |
| --- | --- | --- |
| 项目说明 | `docs/project.md` | 系统需求、业务模型与总体架构设计 |
| 变更日志目录 | `docs/changes/` | 每日详细变更记录存放目录 |
| 使用手册 | `README.md` | 功能特性、参数表、配置示例、客户端接入与 FAQ |
| 配置样例 | `config.example.toml` | 带注释的 TOML 配置参考 |

> **维护规则**：新增全局专项文档时，**必须**同步登记至上表。

## 七、变更记录规范

- 完成实质性代码修改、重构或配置变更后，**必须**将详细变更写入 `docs/changes/YYYY-MM-DD.md`（若当天文件已存在，则按时间倒序或分条追加，勿覆盖历史内容）。
- 不受体积红线约束
