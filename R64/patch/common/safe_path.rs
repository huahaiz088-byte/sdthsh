/*!
 * EC Update / EC Project Manager - 统一安全路径模块 (R63 修复)
 *
 * @description 所有「外部输入 -> 文件系统路径」必须经过本模块。
 *  - 单段名字白名单校验（拒绝 `/` `\` `..` 绝对路径 NUL 控制字符）
 *  - 词法层边界检查（不依赖文件系统）
 *  - 规范化层边界检查（防符号链接逃逸，canonicalize 结果必须仍在根内）
 *  - 提供统一的 project/version/file 三类校验入口
 *
 * 设计原则：**默认拒绝**。任何一个校验失败都必须返回 Err，不允许 fallback 到
 * 「原样拼接」。这是与旧实现最大的区别——旧实现是「拼了再说」。
 */

use std::path::{Component, Path, PathBuf};

/// 路径校验错误。全部为「拒绝」，没有「放行但警告」的档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// 空字符串
    Empty,
    /// 超过长度上限
    TooLong,
    /// 含白名单外字符（含 `/` `\` NUL 控制字符）
    IllegalChar,
    /// 含 `.` / `..` 段或以 `.` 开头
    DotSegment,
    /// 含 `..` 子串
    Traversal,
    /// 绝对路径（以 `/` 或 `\` 或盘符开头）
    Absolute,
    /// 词法层逃出根目录
    Escape,
    /// 规范化后逃出根目录（符号链接）
    SymlinkEscape,
    /// 目标不存在 / 无法规范化
    Unresolvable,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            PathError::Empty => "路径段为空",
            PathError::TooLong => "路径段超长",
            PathError::IllegalChar => "路径段含非法字符",
            PathError::DotSegment => "路径段为 . 或 .. 或以 . 开头",
            PathError::Traversal => "路径段含 .. 序列",
            PathError::Absolute => "不允许绝对路径",
            PathError::Escape => "路径逃出根目录",
            PathError::SymlinkEscape => "符号链接指向根目录之外",
            PathError::Unresolvable => "路径无法规范化",
        };
        f.write_str(s)
    }
}

impl std::error::Error for PathError {}

/// 单段名字的最大长度
pub const MAX_COMPONENT_LEN: usize = 128;
/// 版本号最大长度
pub const MAX_VERSION_LEN: usize = 64;

/// 单段名字白名单：ASCII 字母数字 + `-` `_` `.`
///
/// 额外约束（缺一不可）：
///  - 非空且 <= MAX_COMPONENT_LEN
///  - 不等于 `.` / `..`
///  - 不以 `.` 开头（挡住 `.`、`..`、`.hidden`、`....`）
///  - 不以 `.` 结尾（挡住 `a.`，它会和 `a` 落到同一个 `a.json`）
///  - 不含 `..` 子串（挡住 `a..b` 这类会在 with_extension 下退化的名字）
///  - 不含路径分隔符与 NUL
pub fn validate_component(s: &str) -> Result<&str, PathError> {
    if s.is_empty() {
        return Err(PathError::Empty);
    }
    if s.len() > MAX_COMPONENT_LEN {
        return Err(PathError::TooLong);
    }
    if s == "." || s == ".." {
        return Err(PathError::DotSegment);
    }
    if s.starts_with('.') || s.ends_with('.') {
        return Err(PathError::DotSegment);
    }
    if s.contains("..") {
        return Err(PathError::Traversal);
    }
    for c in s.chars() {
        let ok = c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
        if !ok {
            // 这里同时挡住 '/', '\\', '\0', ':', '*', '?', '"', '<', '>', '|'
            return Err(PathError::IllegalChar);
        }
    }
    Ok(s)
}

/// 项目 ID：03 侧由 `Uuid::new_v4()` 生成，形状固定为 8-4-4-4-12 十六进制。
/// 只接受小写或大写十六进制，长度必须 36。
pub fn validate_uuid(s: &str) -> Result<&str, PathError> {
    if s.len() != 36 {
        return Err(PathError::IllegalChar);
    }
    let b = s.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        let is_dash_pos = i == 8 || i == 13 || i == 18 || i == 23;
        if is_dash_pos {
            if c != b'-' {
                return Err(PathError::IllegalChar);
            }
        } else if !c.is_ascii_hexdigit() {
            return Err(PathError::IllegalChar);
        }
    }
    Ok(s)
}

/// 版本号：1~3 段，每段 `[0-9A-Za-z_-]{1,20}`，总长 <= 64。
///
/// 与旧实现的差别：旧 `is_semver_version` 只数点号个数，`/data/x.1.2` 能通过；
/// 新实现逐段校验字符集，任何 `/` `\` `.` 空段都会在第一步被拒绝。
/// 同时保留 `v1.0.0`、`1.0.0-rc1`、`42` 这些真实在用的形态，避免业务回退。
pub fn validate_version(s: &str) -> Result<&str, PathError> {
    if s.is_empty() {
        return Err(PathError::Empty);
    }
    if s.len() > MAX_VERSION_LEN {
        return Err(PathError::TooLong);
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 3 {
        return Err(PathError::IllegalChar);
    }
    for p in &parts {
        if p.is_empty() || p.len() > 20 {
            return Err(PathError::IllegalChar);
        }
        if !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(PathError::IllegalChar);
        }
    }
    Ok(s)
}

/// 词法层边界检查：`p` 必须是 `root` 的**严格子路径**，且中途的 `..` 不得把深度压回根。
///
/// 实现要点：
/// 1. 先要求 `p` 的前 `root.components().count()` 个组件与 `root` **逐组件相同**。
///    这一步同时处理绝对根（`/data/.../projects`）与相对根（`projects`）。
/// 2. 再看剩余部分：只允许 `Normal` / `CurDir`；出现 `ParentDir` 就把深度减一，
///    减到负数即说明逃出根；出现 `RootDir` / `Prefix` 直接失败
///    （`base.join("/abs")` 会得到 `/abs`，它的第 2 个组件就不等于根的组件）。
///
/// 不用 `Path::starts_with`：它按组件比较，`a/b/../..` 会被误判为在 `a/b` 之下。
pub fn is_lexically_within(root: &Path, p: &Path) -> bool {
    let mut root_iter = root.components();
    let mut p_iter = p.components();

    // 1) 前缀必须逐组件相同
    for rc in root_iter.by_ref() {
        match p_iter.next() {
            Some(pc) if pc == rc => {}
            _ => return false,
        }
    }

    // 2) 剩余部分不得回退到根之上
    let mut depth: i32 = 0;
    for c in p_iter {
        match c {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    depth > 0
}

/// 规范化函数签名。生产传 `std::fs::canonicalize`，测试可注入假实现。
pub type Resolver<'a> = &'a dyn Fn(&Path) -> std::io::Result<PathBuf>;

/// 把一个「根 + 若干段」解析为绝对路径，并做两层边界检查。
///
/// - 词法层：任何段含 `/` `\` `..` 或整体绝对路径 => 立即拒绝
/// - 规范化层：`resolve(root)` 与 `resolve(joined)` 都必须成功，且后者必须
///   以前者为前缀（逐组件），否则说明中间有符号链接把路径带出了根
pub fn resolve_within(root: &Path, segments: &[&str], resolve: Resolver) -> Result<PathBuf, PathError> {
    if segments.is_empty() {
        return Err(PathError::Empty);
    }
    for s in segments {
        validate_component(s)?;
    }

    let mut joined = root.to_path_buf();
    for s in segments {
        joined.push(s);
    }

    if !is_lexically_within(root, &joined) {
        return Err(PathError::Escape);
    }

    let root_real = resolve(root).map_err(|_| PathError::Unresolvable)?;
    let joined_real = resolve(&joined).map_err(|_| PathError::Unresolvable)?;

    // 逐组件前缀判断：`/a/bc` 不得被 `/a/b` 通过
    if !component_prefix(&root_real, &joined_real) {
        return Err(PathError::SymlinkEscape);
    }
    Ok(joined_real)
}

/// 逐组件前缀判断，避免 `starts_with` 的字符串级误判。
fn component_prefix(root: &Path, target: &Path) -> bool {
    let mut ri = root.components();
    for tc in target.components() {
        match ri.next() {
            Some(rc) => {
                if rc != tc {
                    return false;
                }
            }
            None => return true,
        }
    }
    // target 比 root 短或等长 => 不是严格子路径
    false
}

/// 解析「根 + 项目 + 版本 + 后缀」这种固定形状的存储路径。
///
/// 与旧实现的差别：旧实现是 `root.join(project).join(format!("{}.iec", version))`，
/// `join` 遇到绝对路径会丢弃 root；新实现逐段校验，绝对路径在第一步就被拒。
pub fn storage_path(
    root: &Path,
    project: &str,
    version: &str,
    suffix: &str,
    resolve: Resolver,
) -> Result<PathBuf, PathError> {
    validate_component(project)?;
    validate_version(version)?;
    let file = format!("{}{}", version, suffix);
    resolve_within(root, &[project, &file], resolve)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_resolve(p: &Path) -> std::io::Result<PathBuf> {
        // 测试用：只做词法规范化，把 `..` 消掉，不碰真实文件系统
        let mut out = PathBuf::new();
        for c in p.components() {
            match c {
                Component::ParentDir => {
                    out.pop();
                }
                Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        Ok(out)
    }

    #[test]
    fn rejects_absolute_version() {
        assert_eq!(validate_version("/data/ecupdate-linux/updateEC.1.2"), Err(PathError::IllegalChar));
    }

    #[test]
    fn rejects_traversal_component() {
        assert_eq!(validate_component(".."), Err(PathError::DotSegment));
        // R64 修正：校验顺序是 Empty -> TooLong -> == "."/".." -> starts_with('.')
        // -> contains("..") -> 字符集。`../x` 先命中 starts_with('.')，所以是 DotSegment。
        assert_eq!(validate_component("../x"), Err(PathError::DotSegment));
        // 不以 '.' 开头、但含 '..' 的串才走到 Traversal 分支
        assert_eq!(validate_component("a..b"), Err(PathError::Traversal));
        assert_eq!(validate_component("a/b"), Err(PathError::IllegalChar));
    }

    #[test]
    fn accepts_normal_values() {
        assert!(validate_version("1.0.0").is_ok());
        assert!(validate_version("42").is_ok());
        assert!(validate_component("momonew").is_ok());
        assert!(validate_uuid("123e4567-e89b-12d3-a456-426614174000").is_ok());
    }

    #[test]
    fn symlink_escape_is_rejected() {
        // 注入一个「把 evil 段解析到 /etc」的假 resolver，模拟符号链接
        let evil = |p: &Path| -> std::io::Result<PathBuf> {
            if p.to_string_lossy().contains("evil") {
                Ok(PathBuf::from("/etc/passwd"))
            } else {
                fake_resolve(p)
            }
        };
        let r = resolve_within(Path::new("/srv/root"), &["evil"], &evil);
        assert_eq!(r, Err(PathError::SymlinkEscape));
    }
}
