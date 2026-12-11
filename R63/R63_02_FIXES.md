# R63_02_FIXES · 修改清单与前后差异

- 补丁应用器：`output/momo/r63/patch/apply_patches.py`
- 补丁文件：`R63_PATCH_01.diff`（31,413 B，SHA-256 `6ea0c1f14624375d4e07624791ed204c23c6ef8709dc69d37e6b0cca91c91b37`）、`R63_PATCH_03.diff`（29,317 B，SHA-256 `24e1844c09d0df6d2846dc8b91560baea48547988f5c7e60ad85f2fe8fceb33e`）
- 应用结果：**41 条精确替换，41 命中**，见 `[L3]`
- 可应用性：`git apply` → 21 个触碰文件与补丁树逐字节相同，`VERDICT: IDENTICAL`，见 `[L4]`

## 一、总览

| 类别 | 数量 |
|---|---|
| 新增文件 | 4 |
| 修改文件 | 17 |
| 精确替换条目 | 41 |
| 新增代码行 | 约 470（含 `safe_path.rs` 256 行、`auth.rs` 各 63 行） |

新增（`[L3]` 前四行）：

```
+ 01_ecupdate_server_rust/src/utils/safe_path.rs
+ 01_ecupdate_server_rust/src/utils/auth.rs
+ 03_easyclick_project_mgmt/backend/src/utils/safe_path.rs
+ 03_easyclick_project_mgmt/backend/src/utils/auth.rs
```

修改（`[L3]` 后 17 行）：`01` 的 `main.rs`、`server.rs`、`storage/download/validator.rs`、`storage/upload/processor.rs`、`storage/upload/validator.rs`、`storage/version/manager.rs`、`utils/mod.rs`；`03` 的 `handlers/{bugs,projects,resources}.rs`、`main.rs`、`services/{bug,hot_update,project,resource}.rs`、`utils/{mod,paths}.rs`。

## 二、四条设计原则

1. **单一可信根 + 逐段校验**。所有落盘路径由「可信根 + 已校验组件」拼成，不拼接任何未经校验的外部字符串。
2. **校验在最前面，写盘在最后面**。任何 `if` 判断都不能晚于它要保护的副作用（V-63-08 的教训）。
3. **默认拒绝**。令牌未配置 ⇒ 503，不是放行；hash 缺失 ⇒ 拒绝下载，不是跳过校验。
4. **边界判定按路径组件，不按字符串前缀**。`projectsX/a` 不能被判成「在 `projects` 内」。

## 三、新模块 API

`utils/safe_path.rs`（两个 crate 各一份，内容一致，SHA-256 `16f54eedef5c507d15f3023a66e27522b251f23eb91cf229056b0282d4f3c75d`）：

```rust
pub const MAX_COMPONENT_LEN: usize = 128;
pub const MAX_VERSION_LEN: usize = 64;

pub fn validate_component(s: &str) -> Result<&str, PathError>;  // 单段：拒绝 . .. 空 含分隔符 含控制字符 超长
pub fn validate_uuid(s: &str) -> Result<&str, PathError>;       // 8-4-4-4-12 十六进制
pub fn validate_version(s: &str) -> Result<&str, PathError>;    // 字符集 + 长度，允许 1.0.0 / v2.5.70 / 1.0.0-rc1
pub fn is_lexically_within(root: &Path, p: &Path) -> bool;      // 组件级包含性，不依赖 canonicalize
pub fn resolve_within(root: &Path, p: &Path) -> Result<PathBuf, PathError>; // canonicalize 版，用于已存在路径
```

`is_lexically_within` 的实现要点——**逐组件比对 + 深度计数**，不是 `starts_with`：

```rust
let mut depth: i32 = 0;
for c in p_iter {
    match c {
        Component::Normal(_) => depth += 1,
        Component::CurDir => {}
        Component::ParentDir => { depth -= 1; if depth < 0 { return false; } }
        _ => return false,
    }
}
depth > 0
```

`utils/auth.rs`（01 版：默认拒绝；03 版：默认放行 + 强制回环）：

```rust
/// 常量时间比较，避免逐字节提前返回泄漏令牌前缀
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff: u8 = 0;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}
```

01 的门禁语义：`EC_ADMIN_TOKEN` 未配置 ⇒ **503 默认拒绝**；已配置 ⇒ 校验 `Authorization: Bearer <token>` 或 `X-Admin-Token`。

## 四、关键 before / after（真实 hunk，取自 `R63_PATCH_01.diff` / `R63_PATCH_03.diff`）

### 4.1 V-63-09 · 01 任意目录写

```diff
-    let project = &params.project_name;
-    let version = &params.version;
+    // 旧实现是 `projects_dir.join(project)` 再 `join(format!("{}.iec", version))`，
+    // 而 `Path::join` 遇到绝对路径会**丢弃前面的累积** —— `version` 传
+    // `/data/ecupdate-linux/updateEC.1.2` 时，落盘路径直接变成那个绝对路径（V-63-09）。
+    let project = crate::utils::safe_path::validate_component(&params.project_name)
+        .map_err(|_| UploadError::InvalidVersion)?;
+    let version = crate::utils::safe_path::validate_version(&params.version)
+        .map_err(|_| UploadError::InvalidVersion)?;
```

并在 `file_path` 构造后加双保险：

```diff
     let file_path = storage_path.join(&file_name);
+    if !crate::utils::safe_path::is_lexically_within(projects_dir, &file_path) {
+        return Err(UploadError::InvalidVersion);
+    }
```

### 4.2 V-63-08 · 覆盖确认搬到写盘之前

```diff
+    // 覆盖确认必须发生在任何写盘之前。
+    // 旧实现在 `save_file` + `rename` 之后（原第 125 行）才判 `confirm_replace`，
+    // 于是 409 响应返回时文件**已经被替换**，而元数据里的 `file_hash` 仍是旧值（V-63-08）。
+    if !is_first_upload && !params.confirm_replace {
+        return Err(UploadError::VersionChangeRequiresConfirmation);
+    }
     let file_name = format!("{}.iec", version);
@@
-    if !is_first_upload && !params.confirm_replace {
-        return Err(UploadError::VersionChangeRequiresConfirmation);
-    }
```

顺序断言：`confirm_replace` 判定在 96 行，`save_file` 在 108 行。

### 4.3 V-63-10 · `keep` 下溢

```diff
+        // `keep = 0` 时 `usize` 下溢成 `usize::MAX`，`Vec::swap` 越界 panic；
+        // `Cargo.toml` 里 `panic = 'abort'` ⇒ 整个进程 SIGABRT（V-63-10）。
+        let keep = keep.max(1);
+
         let config = ProjectConfig::load(&self.project, &self.base_dir)?;
```

### 4.4 V-63-11 · hash 字段名与 fail-closed

```diff
+    let hash = target_version["file_hash"]
+        .as_str()
+        .or_else(|| target_version["md5"].as_str());
+    let expected_md5 = match hash {
+        Some(h) if h.len() == 32 => Some(h.to_string()),
+        _ => return Err(DownloadError::InvalidProjectData),
+    };
```

旧实现读 `["md5"]`，而序列化字段是 `file_hash`（`meta/version.rs:47`）⇒ 恒为 `None` ⇒ 整段校验被跳过。新实现两个字段都认，**都没有就报错**。

### 4.5 V-63-01 · 03 删除的三道闸门

```diff
-        let mut conn = pool.begin().await?;
+        // 1) ID 必须是 UUID 形状（03 的 id 全部由 Uuid::new_v4() 生成）
+        crate::utils::safe_path::validate_uuid(id)
+            .map_err(|_| sqlx::Error::Protocol("invalid project id".to_string()))?;
+
+        let mut conn = pool.begin().await?;
+
+        // 2) 必须真的存在这一行。旧实现即使 id 不存在也会继续删盘。
+        let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM projects WHERE id = ?")
+            .bind(id).fetch_optional(&mut *conn).await?;
+        if exists.is_none() {
+            return Err(sqlx::Error::RowNotFound);
+        }
```

```diff
-        let project_dir = ProjectPaths::root(id);
+        // 3) 目录删除：canonicalize 后必须仍在存储根之内
+        let project_dir = match ProjectPaths::root(id) {
```

### 4.6 V-63-14 · 项目名白名单 + 元数据边界

```diff
+        crate::utils::safe_path::validate_component(&self.project)
+            .map_err(|e| VersionError::Io(format!("非法项目名: {e}")))?;
         let project_dir = self.base_dir.join(&self.project);
+        if !crate::utils::safe_path::is_lexically_within(&self.base_dir, &project_dir) {
+            return Err(VersionError::Io("项目目录越界，拒绝删除".to_string()));
+        }
```

配置文件里的 `file_path` 也被当作不可信输入：

```diff
             .map(|v| self.base_dir.join(&v.file_path))
+            .filter(|p| crate::utils::safe_path::is_lexically_within(&self.base_dir, p))
             .ok_or_else(|| VersionError::NotFound(version.to_string()))?;
```

## 五、23 条收紧的业务影响

来源 `[L1]` 第 119–123 行。逐条评估结论：

| 类别 | 条数 | 结论 |
|---|---|---|
| 无业务影响（原本就是非法输入） | 22 | 放行 |
| 需产品确认 | 1 | `a b.py`——含空格的资源文件名现在被拒。如果产品允许空格文件名，把空格加入 `validate_component` 白名单即可，位置在 `safe_path.rs` 的字符集判定 |

`a b.py` 这一条必须由产品定，我不替产品做决定。

## 六、部署与迁移

1. **01 必须先配 `EC_ADMIN_TOKEN`**，否则 12 个管理端点返回 503（这是设计意图：默认拒绝）。客户端用的 3 个接口（`check_update` / `download_latest` / `get_version`）不受影响。
2. **`file_hash` 缺失的旧版本会下载失败**（fail-closed）。上线前先跑一致性检查：
   ```bash
   python - <<'PY'
   import json,glob,re
   bad=[p for p in glob.glob('/data/ecupdate-linux/api/projects/*.json')
        for v in json.load(open(p)).get('versions',[])
        if not re.fullmatch(r'[0-9a-f]{32}', str(v.get('file_hash','')))]
   print(len(bad), bad[:10])
   PY
   ```
3. **`alpha.beta` 与 `alpha` 的碰撞未修**（U-4），需要迁移脚本 + 双写期，不能热改。
4. 03 的 `EC_ALLOW_ANONYMOUS != 1` 时强制回环，避免「打了补丁但绑了 0.0.0.0」的半吊子状态。

## 七、有意不改的地方

| 项 | 为什么 |
|---|---|
| 03 全路由鉴权 | 项目没有用户体系，加 token 会改所有调用方约定，属产品决策 |
| 03 CORS `*` | `salvo_cors` 0.88.1 不在 crates.io，`allow_origin` 是替换还是追加未验证；不能验证的改动不上 |
| 03 剩余 52 处 `unwrap` | 只有 1 处确认可达；批量改会引入未测路径 |
| `check_update` 版本选择 | 未审完，改了等于赌 |
| `FileStorage::save_file` 的 `OpenOptions` | 未确认是否跟随符号链接；需要单独一轮 |

## 八、编译验证的真实边界

本机**没有 MSVC 链接器**（`link.exe` 被 coreutils 的 `link` 抢名字），`cargo check` / `cargo test` 跑不起来。所以：

- 语法：`rustfmt --emit stdout` 对 21 个改动文件全部通过（`[L2]` `checked=21 ok=21 fail=0`）——**这只证明能解析，不证明能编译**。
- 类型：靠手工签名审计。已发现并修掉 1 处真实类型错误——`ProjectPaths::updates()` 改成返回 `Result` 后，`fs::create_dir_all(...)` 的 `?` 用法必须显式 `map_err`：

```diff
-        fs::create_dir_all(ProjectPaths::updates(&project.id))?;
+        fs::create_dir_all(ProjectPaths::updates(&project.id).map_err(crate::utils::path_error)?)?;
```

- 行为：用 `wasm32-unknown-unknown` + Node 跑**真实的 `std::path` 代码**（unix 语义，与 Linux 一致），见 `[L1]`。

**结论：补丁的语法与路径语义已验证；完整编译未验证。** 这一条写在 `R63_04_UNKNOWN.md` 里，不藏。
