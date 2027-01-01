//! 源码级巡检：把"看起来在断言、实际是空语句"的测试写法挡在 CI 外。
//!
//! 背景（2026-11-29）：`src/protocol/dispatch.rs` 的 9 个分类用例全部写成
//! `matches!(classify(...), Kind::X);` —— 表达式结果被丢弃，用例恒绿，而
//! `cargo test` 与 `clippy -D warnings` 都不会报错。这类"假绿"比没有测试更危险：
//! 它让一个安全面（反扫描分类）看起来有覆盖。
//!
//! 为什么不用 lint：`#![deny(unused_results)]` 对普通表达式有效，但 `matches!` 是
//! std 宏，lint 在宏展开内被抑制（实测：模块内写 `true;` 会报错，写
//! `matches!(x, Y);` 不报）。因此只能用文本扫描守住。
//!
//! 判据：以 `matches!` 开头的行，找到该宏调用的配对右括号；若其后紧跟 `;`，
//! 说明这是一条语句、结果被丢弃 → 违规。作为函数尾表达式（后接 `}`）或作为
//! `assert!(...)` 的实参（后接 `,` / `)`）时不算违规：
//!
//! ```text
//! matches!(k, Kind::A);                       // 后接 `;`  → 违规（结果被丢弃）
//! matches!(                                          // 后接 `,`  → 合法（assert! 的实参）
//!     k, Kind::A
//! );
//! fn is_a(k: Kind) -> bool { matches!(k, Kind::A) }   // 尾表达式 → 合法
//! ```
//!
//! 已知取舍：这是对**书写形式**的约束，不是语法分析。`let _ = matches!(...)` 仍能绕过，
//! 但那属于刻意规避，不在本守卫的防御范围内。

use std::path::{Path, PathBuf};

/// 递归收集目录下的 `.rs` 文件
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// 从 `chars[start]` 的左括号位置出发，返回配对右括号之后第一个非空白字符
///
/// 找不到配对（或括号不配对）时返回 `None`，此时按"不是语句"处理：
/// 宁可漏报也不误报——误报会让 CI 变成噪音，最终被整条注释掉。
fn char_after_macro(chars: &[char], start: usize) -> Option<char> {
    let mut depth = 0usize;
    for (i, &c) in chars.iter().enumerate().skip(start) {
        match c {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    // 起手就是右括号：offset 算错了，交给调用方按"无法判定"处理
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return chars[i + 1..].iter().copied().find(|c| !c.is_whitespace());
                }
            }
            _ => {}
        }
    }
    None
}

/// 在给定文本里找出"语句位置上的 `matches!`"违规点，返回 1-based 行号
///
/// 逐字符切行而不是用 `text.lines()` + 累加长度：源文件可能混用 CRLF 与 LF，
/// 按 `len + 1` 推偏移会在 CRLF 文件上逐行漂移一位，进而把左括号定位到别处。
fn bare_matches_in_text(text: &str) -> Vec<usize> {
    let chars: Vec<char> = text.chars().collect();
    let mut hits = Vec::new();

    let mut line_no = 1usize;
    let mut line_start = 0usize;
    while line_start < chars.len() {
        // 行尾：下一个 '\n'（或文件末尾）
        let line_end = chars[line_start..]
            .iter()
            .position(|&c| c == '\n')
            .map(|p| line_start + p)
            .unwrap_or(chars.len());

        let line: String = chars[line_start..line_end].iter().collect();
        let trimmed = line.trim_start();
        if trimmed.starts_with("matches!") {
            // `matches!` 之后紧跟 `(`：位置 = 行首 + 前导空白 + 8 个 ASCII 字符
            let indent = line.chars().count() - trimmed.chars().count();
            let paren = line_start + indent + "matches!".len();
            if char_after_macro(&chars, paren) == Some(';') {
                hits.push(line_no);
            }
        }

        line_start = line_end + 1;
        line_no += 1;
    }

    hits
}

/// 在给定文件里找出违规点，返回 `文件:行号` 描述
fn bare_matches_in(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    bare_matches_in_text(&text)
        .into_iter()
        .map(|line| format!("{}:{}", path.display(), line))
        .collect()
}

/// 全仓（`src/` + `tests/`）不得出现丢弃结果的 `matches!` 语句
///
/// 违规时的报错信息直接给出文件与行号，改法只有一种：把语句包进 `assert!`，
/// 或者换成 `assert_eq!`（需要类型实现 `PartialEq + Debug`）。
#[test]
fn no_bare_matches_in_statement_position() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("tests"), &mut files);

    // 守卫自身的健全性：扫不到文件时这条用例是空转，必须显式失败
    assert!(
        files.len() > 20,
        "源码巡检只找到 {} 个 .rs 文件，路径可能配错了（工作目录：{}）",
        files.len(),
        root.display()
    );

    let hits: Vec<String> = files.iter().flat_map(|f| bare_matches_in(f)).collect();

    assert!(
        hits.is_empty(),
        "发现 {} 处丢弃结果的 `matches!` 语句（测试会恒绿，等于没有断言）：\n{}\n\
         改法：包进 `assert!(...)`，或改用 `assert_eq!` 并给类型派生 PartialEq + Debug。",
        hits.len(),
        hits.join("\n")
    );
}

/// 从 lib.rs 文本中提取顶层 `pub mod` 声明的模块名
///
/// 只匹配语句位置的 `pub mod name;`（允许前导空白），`pub(crate) mod`、
/// 文档注释（`//!` 行首）与字符串字面量中的内容都不会命中。
fn pub_mods_in_text(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            line.strip_prefix("pub mod ")?
                .trim_end()
                .strip_suffix(';')?
                .trim()
                .to_string()
                .into()
        })
        .collect()
}

/// 从 lib.rs 文本中提取顶层 `pub use` re-export 行
///
/// 语句位置逐行匹配即可：lib.rs 的 re-export 均为单行书写，格式由 rustfmt 保证。
fn pub_uses_in_text(text: &str) -> Vec<String> {
    text.lines()
        .filter(|line| line.trim_start().starts_with("pub use "))
        .map(|line| line.trim().to_string())
        .collect()
}

/// lib.rs 的公开面守卫：`pub mod` 只允许真实外部消费者所需的模块，
/// 顶层一律不得出现 `pub use` 平铺别名
///
/// 背景（2027-01-01）：本 crate 定位为纯二进制应用，库 crate 只服务 `main.rs`
/// 与 `tests/` 集成测试。历史上 8 个模块全 `pub` 并平铺了 10 条顶层别名
/// （`protocol::{path_proxy, proxy}`、`support::*`、`transport::*` 等），把
/// `BufferPool`、`RollingWriter` 等内部实现细节变成无人使用的长期兼容承诺，
/// 已全部收敛/移除。新增公开模块属于 API 决策，必须在 lib.rs 显式评估后
/// 同步更新本白名单，而不是顺手加一行 `pub mod`。
///
/// 白名单与真实消费者的对应关系：
/// - `app`：`main.rs` 的唯一入口
/// - `config`：CLI/TOML 配置模型（`config_golden` / `e2e` 使用）
/// - `server`：`run_server*` 启动入口（`config_golden` / `e2e` 使用）
/// - `support`：`logging::LogLevel` 被 `config` 公开 re-export，pub 模块不能
///   re-export pub(crate) 项，因此必须保持 pub
/// - `transport`：`tls_client::connect_tls` 供 e2e 直连自签 TLS 上游
#[test]
fn lib_public_surface_is_minimal() {
    let lib_rs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src").join("lib.rs");
    let text = std::fs::read_to_string(&lib_rs)
        .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", lib_rs.display()));

    // 守卫自身的健全性：解析不到任何模块声明说明 lib.rs 结构变了，必须显式失败
    let mods = pub_mods_in_text(&text);
    assert!(
        !mods.is_empty(),
        "lib.rs 中解析不到任何 `pub mod` 声明，公开面守卫已失效，需要按新结构重写"
    );

    let mut expected = vec![
        "app".to_string(),
        "config".to_string(),
        "server".to_string(),
        "support".to_string(),
        "transport".to_string(),
    ];
    expected.sort_unstable();
    let mut actual = mods.clone();
    actual.sort_unstable();

    assert_eq!(
        actual, expected,
        "lib.rs 的 `pub mod` 白名单不匹配。公开面按\"实际外部消费者\"收敛，新增公开模块前请先：\n\
         1) 确认存在真实的 bin/tests 消费者；2) 在 lib.rs 模块文档中登记用途；\n\
         3) 同步更新本用例的 expected 白名单与 docs/changes 变更记录。"
    );

    let uses = pub_uses_in_text(&text);
    assert!(
        uses.is_empty(),
        "lib.rs 顶层不得出现 `pub use` 平铺别名（历史教训：无消费者的别名会把内部实现细节\n\
         变成长期兼容承诺）。确需对外暴露某模块条目时，直接将该模块声明为 `pub` 并写明消费者。\n\
         发现违规：\n{}",
        uses.join("\n")
    );
}

/// 检测器自身的单测：既不能漏掉违规，也不能把 `pub(crate)` 误判成 `pub`
#[cfg(test)]
mod public_surface_detector_self_test {
    use super::{pub_mods_in_text, pub_uses_in_text};

    const GOOD: &str = "\
//! 库入口
pub mod app;
pub mod config;
pub(crate) mod protocol;
pub(crate) mod service;
";

    #[test]
    fn extracts_only_pub_mods() {
        // `pub(crate) mod` 与文档注释都不算公开模块
        assert_eq!(pub_mods_in_text(GOOD), vec!["app", "config"]);
    }

    #[test]
    fn flags_extra_pub_mod() {
        let text = format!("{GOOD}pub mod client;\n");
        assert_eq!(pub_mods_in_text(&text), vec!["app", "config", "client"]);
    }

    #[test]
    fn flags_flat_alias_pub_use() {
        let src = "pub use protocol::{path_proxy, proxy};\npub use support::{buffer_pool};\n";
        assert_eq!(pub_uses_in_text(src).len(), 2);
    }

    #[test]
    fn allows_pub_crate_use() {
        // `pub(crate) use` 是 crate 内部接线，不属于公开面，不得误报
        let src = "pub(crate) use schema::{Config, ServerRunArgs};\n";
        assert!(pub_uses_in_text(src).is_empty());
    }

    #[test]
    fn ignores_pub_use_in_doc_comment() {
        let src = "//! 历史上这里平铺过 `pub use protocol::proxy` 别名。\npub mod app;\n";
        assert_eq!(pub_mods_in_text(src), vec!["app"]);
        assert!(pub_uses_in_text(src).is_empty());
    }
}


/// 检测器自身的单测：既不能漏掉"空语句"，也不能误报合法写法
///
/// 没有这组用例的话，巡检脚本写错（比如匹配到 `assert!` 的实参）会把整仓的
/// 正常测试判成违规，最终被人加一行 `#[ignore]` 关掉——守卫就白写了。
#[cfg(test)]
mod detector_self_test {
    use super::bare_matches_in_text;

    #[test]
    fn flags_statement_position_matches() {
        let src = "fn t() {\n    matches!(a, B);\n}\n";
        assert_eq!(bare_matches_in_text(src), vec![2]);
    }

    #[test]
    fn flags_multi_line_statement_matches() {
        let src = "fn t() {\n    matches!(\n        a,\n        B\n    );\n}\n";
        assert_eq!(bare_matches_in_text(src), vec![2]);
    }

    #[test]
    fn allows_matches_inside_assert() {
        // 单行与多行两种 assert 写法都不是语句位置
        let src = "fn t() {\n    assert!(matches!(a, B));\n    assert!(\n        matches!(a, B),\n        \"msg\"\n    );\n}\n";
        assert!(bare_matches_in_text(src).is_empty());
    }

    #[test]
    fn allows_matches_as_tail_expression() {
        // 函数尾表达式：结果是返回值，没有丢弃问题
        let src = "fn is_b(a: A) -> bool {\n    matches!(\n        a,\n        B\n    )\n}\n";
        assert!(bare_matches_in_text(src).is_empty());
    }

    #[test]
    fn allows_let_bound_matches() {
        let src = "fn t() {\n    let is_b = matches!(a, B);\n}\n";
        assert!(bare_matches_in_text(src).is_empty());
    }

    /// CRLF 混排时行首偏移不能漂移
    ///
    /// 源文件换行风格不统一（Windows 检出 / 编辑器保存）时，按 `len + 1` 推偏移会
    /// 逐行偏一位，最终把左括号定位到别处——早期版本因此直接 panic 在 `depth -= 1`。
    #[test]
    fn handles_crlf_line_endings() {
        let bad = "fn t() {\r\n    matches!(a, B);\r\n}\r\n";
        assert_eq!(bare_matches_in_text(bad), vec![2]);

        let good = "fn t() {\r\n    assert!(matches!(a, B));\r\n}\r\n";
        assert!(bare_matches_in_text(good).is_empty());
    }
}
