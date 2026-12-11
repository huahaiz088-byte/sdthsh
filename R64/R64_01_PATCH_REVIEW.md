# R64_01 · 16 条修复的独立复核

复核方法：不看 R63 的修复说明，直接读 `patch/R63_PATCH_01.diff`、`patch/R63_PATCH_03.diff`、`patch/common/safe_path.rs`，与修前源码（`src_audit/jyfdtumj/`）逐行对照；再用隔离环境里的实际二进制打请求。

八项检查的口径：

| 代号 | 检查项 | 判"通过"的标准 |
|---|---|---|
| C1 | 修前源码 | 能定位到具体行，且行为与 R63 描述一致 |
| C2 | 补丁实际内容 | 补丁里确实有这段代码，不是说明文档里的代码 |
| C3 | 新代码调用点 | 新校验函数被**调用**，不是只定义 |
| C4 | 所有入口 | 同一漏洞的所有入口都走新校验 |
| C5 | 绕过路径 | 列举并逐一试过绕过形态 |
| C6 | 鉴权覆盖 | 修完之后的鉴权矩阵 |
| C7 | fail-open | 缺配置/异常输入时是拒绝还是放行 |
| C8 | 符号链接 / TOCTOU | 校验与文件操作之间是否有窗口 |

---

## 汇总表

| 编号 | 严重度 | 标题 | 结论 | 运行时证据 |
|---|---|---|---|---|
| V-63-01 | 严重 | 03 未认证任意目录递归删除 | **修复有效** | K1/K2 → 400，canary intact |
| V-63-02 | 低 | 03 资源上传文件名未校验 | **修复有效** | 未单测（源码级） |
| V-63-03 | 高 | 03 热更 `version` 逃出项目目录 | **修复有效** | 未单测（源码级） |
| V-63-04 | 中 | 03 畸形 multipart 触发 panic | **修复不完整 1/53** | 未单测 |
| V-63-05 | 中 | 03 Bug 附件跨项目 IDOR | **修复有效** | 未单测（需两项目数据） |
| V-63-06 | 中 | 03 资源下载跨项目 IDOR | **修复有效** | 未单测（需两项目数据） |
| V-63-07 | 高 | 03 零认证 + CORS `*` + 可配 `0.0.0.0` | **修复不完整 2/29** | J1–J7、L1–L3 |
| V-63-08 | 高 | 01 覆盖确认在写盘之后 | **修复有效** | C1–C3 → 409 后 md5 未变 |
| V-63-09 | 严重 | 01 `version` 绝对路径任意写 | **修复有效** | B1/B2 → 400，0 artifacts |
| V-63-10 | 高 | 01 `keep=0` → SIGABRT | **修复有效** | 未单测（源码级） |
| V-63-11 | 高 | 01 下载完整性校验恒失效 | **有效但引入回归** | 未单测（需存量配置） |
| V-63-12 | 中 | 01 `/server.log` 零认证读写 | **修复有效** | 源码级（路由已删） |
| V-63-13 | 中 | 01 `?project=../x` 任意 `.json` 读 | **修复有效（原点位）** | H5 → 404 |
| V-63-14 | 低 | 01 `delete_project` 未校验项目名 | **修复有效** | 源码级 |
| V-63-15 | 中 | 01 `a` 与 `a.` 同落 `a.json` | **修复有效（写入侧）** | 源码级 |
| V-63-16 | 高 | 01 12 个管理端点零认证 | **修复有效** | A1–A5、G1–G3 |

统计：有效 13 / 有效但有回归 1 / 不完整 2 / 无效 0 / 无法验证 0。

---

## V-63-01 · 03 未认证任意目录递归删除（严重）

**C1 修前源码** `services/project.rs:132-150`（原）：

```rust
pub async fn delete(pool: &MySqlPool, id: &str) -> Result<(), sqlx::Error> {
    let mut conn = pool.begin().await?;
    sqlx::query("DELETE FROM projects WHERE id = ?").bind(id).execute(&mut *conn).await?;
    conn.commit().await?;
    let project_dir = ProjectPaths::root(id);
    if project_dir.exists() { fs::remove_dir_all(&project_dir)?; }
```

`ProjectPaths::root` = `Path::new(base_dir).join(project_id)`。`id` 来自 URL 路径参数，`join` 遇绝对路径丢弃前缀。R63 描述一致。

**C2 补丁内容**：三道闸门，写在 `services/project.rs:134-165`（新）：`validate_uuid(id)` → `SELECT id FROM projects WHERE id = ?` 必须命中 → `ProjectPaths::root(id)` + `ensure_within_root` canonicalize。

**C3 调用点**：`validate_uuid` 被调用两次（服务层 + `ProjectPaths::root` 内部），不是只定义。`ensure_within_root` 在 `remove_dir_all` 之前调用。

**C4 所有入口**：`ProjectPaths::root()` 是**唯一**的项目根构造点，`updates()/bugs()/resources()/update_file()/bug_file()/resource_file()` 全部经由它，且它自身先 `validate_uuid`。这条设计比"在每个 handler 加校验"强，新加的业务代码默认就在保护圈内。

**C5 绕过**：试了 `/etc`、`..`、`../..`、`%2Froot%2Fr64_canary`、`..%2F..%2Froot%2Fr64_canary`。全部 400，canary 目录两次检查都 `intact`。

**C6 鉴权**：handler 加了 `token_ok` + `require_project_id`。**但 `token_ok` 在 `EC_API_TOKEN` 未配置时返回 `true`** —— 此时 `DELETE /api/projects/{uuid}` 匿名返回 200（`CASE|J4`）。这是设计取舍（无令牌 → 强制回环），不是"任意目录删除"的回归：路径穿越已被三道闸门封死，匿名删的只是**真实存在、UUID 合法**的项目。缺陷性质从"任意目录"降为"授权"，归入 V-63-07 统计。

**C7 fail-open**：`validate_uuid` 失败 → `sqlx::Error::Protocol` → handler 走 500/400 分支，不落盘。`ProjectPaths::root` 失败 → `Err(_) => return Ok(())` —— 注意这里**先 commit 了 DB 删除再返回 Ok**，即目录不删但记录已删。这是 fail-closed 方向（宁可不删文件），可接受。

**C8 符号链接/TOCTOU**：`ensure_within_root` 先 `canonicalize(base)` 再 `canonicalize(p)`，然后 `p_real.starts_with(&base_real)`。`Path::starts_with` 按组件比较，`/a/bc` 不会被 `/a/b` 误判。canonicalize 与 `remove_dir_all` 之间仍有窗口，但要赢这个窗口需要在存储根内创建符号链接——即已有写权限。降为纵深。

**结论：修复有效。**

---

## V-63-02 · 03 资源上传文件名未校验（低）

**C1** `services/resource.rs:31-50`：`ProjectPaths::resource_file(&project_id, &file_name)` 直接 `join(file_name)`。salvo `form.rs:169-179` 已剔除 `/ \ NUL < > : " | ? *`，残留 `..`、`a.`、`.hidden`。

**C2** `services/resource.rs:36-42`：`validate_component(&file_name)` 失败即 `return Err(path_error(e))`。

**C3** 调用点在循环内，每个文件都过。

**C4** `ProjectPaths::resource_file` 内部**也**调 `validate_component`，双层。

**C5** `..` → `DotSegment`；`a.` → `DotSegment`（`ends_with('.')` 分支）；`.hidden` → `DotSegment`；`a..b` → `Traversal`。四种都被拒。

**C6** 上传 handler 已接 `token_ok`。

**C7** 失败返回 4xx，不建目录不写文件。

**C8** `create_dir_all(parent)` 在写之前，parent 是 `<base>/<uuid>/resources`，uuid 已被 `root()` 校验，不构成逃逸。

**结论：修复有效。**

---

## V-63-03 · 03 热更 `version` 逃出项目目录（高）

**C1** `services/hot_update.rs:86-101`：`ProjectPaths::update_file(project_id, &version)` → `updates(id).join(format!("{}.iec", version))`，`version` 是 multipart 普通字段。

**C2** `ProjectPaths::update_file` 新增 `safe_path::validate_component(version)?`，并且签名改成返回 `Result`。这个签名改动是关键：**所有调用点必须显式处理 Err，编译器强制**。

**C3** `services/hot_update.rs:93` 加了 `.map_err(crate::utils::path_error)?`。

**C4** `update_file` 只有热更上传一个调用点，已覆盖。

**C5** `../../x` → `DotSegment`；`/etc/x` → `IllegalChar`；`a..b` → `Traversal`。

**C6** 该 handler 未接 `token_ok`（属 V-63-07 缺口），但路径穿越本身已封。

**C7** `?` 传播 → 4xx。

**C8** 无符号链接复核，但文件名段已不含 `/`，无法构造链接路径。

**结论：修复有效。**

---

## V-63-04 · 03 畸形 multipart 触发 panic（中）→ **不完整 1/53**

**C1** `handlers/resources.rs:37`：`req.form_data().await.unwrap()`。

**C2** 改成 `match ... { Ok(d) => d, Err(e) => { 400 } }`。这一处修得对。

**C3/C4 —— 这里出问题。** 同型的 `unwrap()` 全仓还有 52 处，且**都在 handler 里、都可从请求触发**：

| 位置 | 触发条件 | 后果 |
|---|---|---|
| `handlers/hot_updates.rs:60` | `form_data().await` 失败 | panic |
| `handlers/hot_updates.rs:62` | multipart 缺 `version` 字段 | `Option::unwrap` panic |
| `handlers/hot_updates.rs:70` | multipart 缺 `file` 文件 | `Option::unwrap` panic |
| `handlers/hot_updates.rs:71` | 文件无 filename | panic |
| `handlers/hot_updates.rs:79` | 临时文件读失败 | panic |
| `handlers/hot_updates.rs:115-116` | JSON 缺 `version_id` | panic |
| `handlers/projects.rs:32` | 请求体不是合法 JSON | panic |
| `handlers/projects.rs:35-36` | JSON 缺 `name`/`platform` | panic |
| `handlers/history.rs:29` | 请求体不是合法 JSON | panic |
| `handlers/history.rs:32-36` | JSON 缺任一字段 | panic |
| `handlers/resources.rs:140-142` | 下载时参数/文件名缺失 | panic |

**C5 影响面**：`POST /api/projects` 带 `{}` 就能打崩一个请求。**但不构成进程级 DoS** —— 03 的 `Cargo.toml` **没有 `[profile.release]` 段**，默认 `panic = "unwind"`，panic 在 tokio 任务边界被捕获，只死一条连接。对比 01 的 `Cargo.toml:47` 是 `panic = 'abort'`，那才是整进程退出。

**C6** 这些 handler 多数也未接 `token_ok`（见 V-63-07）。

**C7/C8** 不适用。

**结论：修复不完整（1/53）。** 已修的那一处是正确的；把"1 处已修"读成"panic 类问题已解决"是错的。影响定级：**低**（单请求 500 / 连接重置 + 日志噪声），不是 DoS。此定级为源码推理（档 A），未做运行时验证。

---

## V-63-05 · 03 Bug 附件跨项目 IDOR（中）

**C1** `handlers/bugs.rs:256`：`let _project_id = ...`，拿到就丢；`fs::read(&bug.file_path)` 直接返回任意 bug 的附件。

**C2** 改成 `let project_id`，并在 `BugService::get` 之后加：

```rust
if bug.project_id != project_id { 403 }
```

**C3/C4** 判断在 `fs::read` **之前**，顺序正确。

**C5** 用 A 项目的 `project_id` + B 项目的 `bug_id` → 403。绕不过（比较的是 DB 行里的 `project_id`）。

**C6** 该 handler 未接 `token_ok`，匿名可打，但越权已被拦。

**C7** 比较失败 → 403，不读文件。

**C8** 无 TOCTOU（先查 DB 再读固定路径）。

**结论：修复有效。** 未做运行时验证（需构造两项目两 bug 的数据），档位 A。

---

## V-63-06 · 03 资源下载跨项目 IDOR（中）

**C1** `handlers/resources.rs:140`：`let _project_id = req.param::<String>("project_id").unwrap();`

**C2** 改成 `project_id`，加 `if resource.project_id != project_id { 403 }`。

**C3/C4** 在 `fs::read` 之前。

**C5** 同上，比较 DB 行字段，绕不过。

**C6** 未接 `token_ok`。

**C7** 403，不读文件。

**C8** 该 handler 仍留 `req.param(...).unwrap()` 与 `Path::new(&resource.file_path).file_name().unwrap()`，畸形参数会 panic（归入 V-63-04 的 52 处）。

**结论：修复有效。**

---

## V-63-07 · 03 零认证 + CORS `*` + 可配 `0.0.0.0`（高）→ **不完整 2/29**

**C1** `main.rs:59` 原为 `format!("{}:{}", CONFIG.server.host, CONFIG.server.port)`；`main.rs:60-67` 是 `Cors::new().allow_origin("*")`；全路由零认证。

**C2** 补丁只改了三件事：

1. `main.rs:81-96`：无 `EC_API_TOKEN` 且未设 `EC_ALLOW_ANONYMOUS=1` → 强制 `127.0.0.1`
2. `handlers/projects.rs` 的 `delete_project` 加 `token_ok`
3. `handlers/resources.rs` 的 `upload_resources` 加 `token_ok`

**C3 调用点数**：`grep -c "token_ok" R63_PATCH_03.diff` = 4，其中 1 处是文档注释、1 处是函数定义，**实际调用点 2 个**。

**C4 —— 这里出问题。** 03 的 `api/*.rs` 里一共 **29 个 handler 绑定**，只有 2 个接了 `token_ok`：

| 已接令牌（2） | 未接令牌（27，节选写操作） |
|---|---|
| `DELETE /api/projects/{id}` | `POST /api/projects` |
| `POST /api/projects/{id}/resources` | `PUT /api/projects/{id}` |
| | `DELETE /api/history/{id}` |
| | `PUT /api/bugs/{id}`、`DELETE /api/bugs/{id}` |
| | `PUT /api/bugs/{id}/status` |
| | `DELETE /api/projects/{id}/updates/{version_id}` |
| | `PUT /api/projects/{id}/resources/{resource_id}`、`DELETE` 同路径 |
| | `POST /api/projects/{id}/uploads`（热更上传） |
| | `GET /api/projects`、`GET /api/dashboard`、`GET /api/projects/{id}/history` … |

**C5 CORS 一项完全没修。** `main.rs:61` 仍是 `allow_origin("*")`，补丁里没有任何 CORS 相关 hunk。

**C6 鉴权矩阵（运行时，令牌模式）**：

```
CASE|L1 DELETE /api/projects/{uuid} 无令牌|expect=401|got=401|PASS
CASE|L3 GET /api/projects 带令牌|expect=OBSERVE|got=200|OBSERVE
```

只验证了 DELETE 一条。其余 27 条**没有逐个打**，所以"27 条匿名可调"这个结论来自源码（档 A），不是运行时实证。

**C7 fail-open**：`token_ok` 在 `EC_API_TOKEN` 为空时 `return true`。这个 fail-open 由 `main.rs` 的强制回环兜底 —— **但 `EC_ALLOW_ANONYMOUS=1` 一设，兜底就没了**，得到一个 0.0.0.0 上全匿名的文件系统 API。注释里写了"不推荐"，但没有任何运行时告警之外的阻断。

**C8** 不适用。

**结论：修复不完整（2/29）。** 三个子项里"可配 0.0.0.0"修了、"零认证"修了 2/29、"CORS `*`"没修。把它算作"已修"会严重高估安全水位。

---

## V-63-08 · 01 覆盖确认在写盘之后（高）

**C1** `upload/processor.rs:86-124`：`save_file` + `rename` 在前，`if !is_first_upload && !confirm_replace { 409 }` 在后。

**C2** 补丁把这段判断搬到 `let file_name = format!(...)` **之前**，并删掉了原位置的那一段（diff 里 `@@ -120,10 +138,6` 是纯删除）。

**C3/C4** 只有一个上传入口 `POST /api/upload/file`。

**C5 运行时实证**：

```
CASE|C1 首次上传 v1.0.0|got=200|md5=e1faffb3e614e6c2fba74296962386b7
CASE|C2 重复上传 v1.0.0 未确认覆盖|expect=409|got=409
CASE|C3 409 后磁盘内容未被替换|expect=e1faffb3...|got=e1faffb3...
```

C3 是核心：409 之后重新计算磁盘上文件的 md5，与 C1 完全一致 ⇒ 文件确实没被替换。这是"用磁盘状态验证，不用响应码验证"。

**C6** 上传 handler 已接 `admin_gate`。

**C7** 409 是拒绝语义，正确。

**C8** 判断提前到写盘前，窗口消失。

**结论：修复有效。**

---

## V-63-09 · 01 `version` 绝对路径任意写（严重）

**C1** `upload/processor.rs:86-88`：`let file_path = storage_path.join(format!("{}.iec", version));`。`version` 过的是 `is_semver_version`：

```rust
fn is_semver_version(version: &str) -> bool {
    version.contains('.') && version.split('.').count() == 3
}
```

**这里必须修正 R63 的描述。** "任意目录"不准确，修前约束是**恰好两个点号**或**纯数字**。`evidence/pathlab_run.txt` 第 11 行：

```
01-version  old  REJECT  "/etc/cron.d/x.1.2"  格式校验拒绝
```

`/etc/cron.d/x.1.2` 有 3 个点 → `count == 4` → 拒。第 9 行 `/data/ecupdate-linux/updateEC.1.2` 有 2 个点 → 过 → `ESCAPE`。

**C2** 补丁换掉两处：`validate_component(&project_name)` + `validate_version(&version)`，再加一道 `is_lexically_within(projects_dir, &file_path)`。

**C3** 两个新校验的返回值都被 `?`/`map_err` 消费，不是丢弃。

**C4** `process_upload` 是唯一写 `.iec` 的入口。

**C5 绕过尝试**：

| 输入 | 修前 | 修后 |
|---|---|---|
| `/data/ecupdate-linux/updateEC.1.2` | ACCEPT → 逃逸 | REJECT |
| `/etc/cron.d/x.1.2` | REJECT（3 点） | REJECT |
| `a/b.c.d` | ACCEPT（相对，落 `momonew/a/`） | REJECT |
| `..` | ACCEPT（生成 `...iec` 文件） | REJECT |
| `1.2.3 `（尾空格） | ACCEPT | REJECT |
| `1..2` | ACCEPT | REJECT |
| `""` | ACCEPT（`.iec`） | REJECT |

运行时（打的是修后二进制）：

```
CASE|B1 version=../../etc/pwn.1.2|got=400|PASS
CASE|B2 version=/tmp/pwn.1.2|got=400|PASS
B_escape_artifacts=0
```

`B_escape_artifacts=0` 是实际 `find /etc /tmp -name '*pwn*'` 的结果，不是推断。

**C6** 上传 handler 已接 `admin_gate`。

**C7** 全拒，无 fallback。

**C8 —— 01 这边是词法检查，不是 canonicalize。** `is_lexically_within` 只看路径字符串组件，**不解析符号链接**。如果 `projects_dir/<project>` 是一个指向根外的符号链接，词法检查会通过，`save_file` 里的 `create_dir_all(parent)` 会跟着链接走。这与 03 的 `ensure_within_root`（canonicalize）不对称。要利用得先在存储根内造符号链接 ⇒ 需要既有写权限 ⇒ 纵深问题，不是独立远程原语。见 `R64_03_NEW_FINDINGS.md` 的 V-64-04。

**结论：修复有效**（严重度维持"严重"的理由只剩 logrotate 那一条路，见 `R64_04_ROOT_CHAIN.md`）。

---

## V-63-10 · 01 `keep=0` → SIGABRT（高）

**C1** `version/manager.rs:493-500`：`versions.swap(keep - 1, pos)`，`keep: usize`，`keep=0` 时 `0usize - 1` 下溢成 `usize::MAX`，`swap` 越界 panic；`Cargo.toml:47` 是 `panic = 'abort'` ⇒ SIGABRT。

**C2** 两道：`let keep = keep.max(1);` + 三重边界 `if pos >= keep && keep >= 1 && keep <= versions.len() && pos < versions.len()`。

**C3** `keep` 被重新绑定，后续全用新值。

**C4** `cleanup` 只有一个入口 `DELETE /api/versions/cleanup`。

**C5** `keep=0` → 1；`keep=999` → 不满足 `keep <= versions.len()`，不 swap。`versions` 为空时 `keep=1 > len=0`，不 swap。

**C6** 该端点已接 `admin_gate`。

**C7** 钳制是 fail-safe 方向。

**C8** 有 `Mutex` 保护（`.lock()` 在 `keep` 钳制之前）。

**结论：修复有效。** 未做运行时验证（需构造 `keep=0` 的清理请求），档位 A。注意：`keep.max(1)` 单独就足够，三重边界是冗余保险 —— 冗余不是错，但说明修复者自己也不确定。

---

## V-63-11 · 01 下载完整性校验恒失效（高）→ **有效但引入回归**

**C1** `download/validator.rs:87`：`target_version["md5"]`。而 `VersionMeta` 序列化出的键是 `file_hash`（`meta/version.rs:47`），`md5` 恒为 `None` ⇒ `processor.rs` 里 `if let Some(expected_md5) = ...` 整段跳过 ⇒ 校验是死代码。

**C2** 改成先读 `file_hash`、回退 `md5`，且**缺失即拒绝**。

**C3** `expected_md5` 被 `processor.rs` 的 `if let Some` 消费。

**C4** `validate_download` 同时服务 `download` 和 `download_latest`，两处都覆盖。

**C5 回归在这里。** `VersionMeta.file_hash` 是 `#[serde(default)] pub file_hash: String`。存量配置若缺该字段 → 反序列化成 `""` → `h.len() == 32` 不成立 → `InvalidProjectData` → 下载 400。修前行为是"跳过校验、正常返回文件"。所以：

| 配置状态 | 修前 | 修后 |
|---|---|---|
| `file_hash` 是 32 位 | 不校验，返回文件 | 校验，正确则返回 |
| `file_hash` 缺失/空 | 不校验，返回文件 | **400 下载验证失败** |

**C6** 下载接口按设计匿名（客户端不带令牌），未改。

**C7** 这是 fail-closed，安全方向正确，可用性方向有代价。

**C8** 不适用。

**结论：修复有效但引入条件性可用性回归。** 档位 A，**未在真实存量配置上实测**（隔离环境里的 `demo.json` 是修后二进制自己写的，一定带 `file_hash`，测不出来）。建议上线前先扫一遍存量配置里 `file_hash` 为空的比例。

---

## V-63-12 · 01 `/server.log` 零认证读写（中）

**C1** `main.rs:74-78`：`web::resource("/server.log")` 同时挂 GET（`get_log`）与 DELETE（`clear_log`）。

**C2** 整个 `.service(...)` 块被删，换成三行注释。diff 是纯删除 + 注释，无残留。

**C3/C4** 路由表里 `grep "/server.log"` 结果为 0。

**C5** 请求 `/server.log` 现在落到默认 404。

**C6** 日志仍可走 `/api/get/log` / `/api/clear/log`，这两个已接 `admin_gate`。

**C7** 删路由 = 彻底关闭，不是 fail-open。

**C8** 不适用。

**结论：修复有效。**

---

## V-63-13 · 01 `?project=../x` 任意 `.json` 读（中）

**C1** `server.rs:977` `get_versions`：`data.projects_dir.join(format!("{}.json", project))`，`project` 未校验。

**C2** 两处补：

1. `server.rs:990-993` `get_versions` 里 `validate_component(project)` → 400
2. `download/validator.rs:36-40` 里 `validate_component(project)` → `ProjectNotFound`

**C3/C4 —— 这里出问题。** 走 `format!("{}.json", project)` 的入口有三个，补丁只覆盖两个：

| 入口 | 是否校验 | 依据 |
|---|---|---|
| `GET /api/versions`（`get_versions`） | ✅ | `server.rs:990` |
| `GET /api/download/file/...`、`/api/download/{p}/latest` | ✅ | 都经 `validate_download` |
| `GET /api/check/update`（`check_update`） | ❌ | `server.rs:291` 无校验，直接进 `check_update_fn` → `ProjectConfig::load` |

**`check_update` 是 V-63-13 的同型未覆盖点，本轮实测可利用 → 新编号 V-64-01。** 详见 `R64_03_NEW_FINDINGS.md`。

**C5** 原点位：`?project=../probe` 修后返回 400（`CASE|E1`）。`download_latest` 走 `../probe2` 返回 404（`CASE|H5`），说明 `validate_download` 生效。

**C6** `get_versions` 现在要 `admin_gate`；`check_update` 按设计匿名。

**C7** 拒绝语义正确。

**C8** 词法校验，未 canonicalize。`a.json` 若是符号链接，`fs::read_to_string` 会跟随 —— 但要先在存储根内造链接，纵深问题。

**结论：修复有效（就 R63 列出的那个点位）；同型点位未覆盖，另计 V-64-01。**

---

## V-63-14 · 01 `delete_project` 未校验项目名（低）

**C1** `version/manager.rs:448-470`：`base_dir.join(&self.project)` + `remove_dir_all`，被前置 `is_project_active()` 拦住（`Path::file_name()` 对 `..` 返回 `None` ⇒ `with_extension` 原样返回 ⇒ 读目录 EISDIR ⇒ 先 Err）。**当前不可达。**

**C2** 加 `validate_component(&self.project)` + `is_lexically_within`。

**C3/C4** `delete_project` 一个入口。

**C5** `..`/`a/b`/`/etc` 全部在 `validate_component` 阶段被拒。

**C6** 该端点已接 `admin_gate`。

**C7** 拒绝语义正确。

**C8** 词法检查，同 V-63-09。

**结论：修复有效**（纵深防御，原本就不可达）。

---

## V-63-15 · 01 `a` 与 `a.` 同落 `a.json`（中）

**C1** `Path::with_extension("json")` 会吃掉尾部的点：`a.` → `a` → `a.json`，与 `a` 撞名。

**C2** `validate_component` 增加 `s.ends_with('.')` → `DotSegment`。

**C3/C4 —— 写入侧覆盖，读取侧不全。** 写配置的路径是 `process_upload` → `validate_component(&params.project_name)` ✅。读配置的路径：`get_versions` ✅、`validate_download` ✅、`check_update` ❌（V-64-01）。但 `check_update` 只是读，撞名写不进去，所以 V-63-15 这个"配置覆盖"的命题本身已被关闭。

**C5** `a.` → `DotSegment`；`a..b` → `Traversal`（防止 `with_extension` 二次退化）；`.hidden` → `DotSegment`。

**C6** 上传端点已接 `admin_gate`。

**C7** 拒绝语义正确。

**C8** 不适用。

**结论：修复有效（写入侧）。**

---

## V-63-16 · 01 12 个管理端点零认证（高）

**C1** `server.rs` 12 个管理端点全部无鉴权。

**C2/C3 调用点数**：`grep -c "admin_gate(&req)" R63_PATCH_01.diff` = **12**，与端点一一对应：

```
get_projects / get_system_stats / upload_file / get_log / clear_log
delete_project / delete_version / cleanup_versions / set_project_status
get_versions / switch_version / rollback_version
```

三个客户端接口（`check_update`、`download`、`download_latest`）**故意不加**，与"客户端不带令牌"的设计一致。

**C4** 12/12，无遗漏。路由表共 16 项 = 12 管理 + 3 客户端 + 1 已删（`/server.log`）。

**C5 运行时**：

```
无令牌 + 已配 token  →  401 {"error":"缺少管理令牌"}       (A1/A2/A4/A5)
无令牌 + 未配 token  →  503 {"error":"管理接口已禁用：未配置 EC_ADMIN_TOKEN"}  (G1/G2/G3)
正确令牌            →  200                                  (A3)
```

**C6** 12 个全接。

**C7 fail-closed 确认**：未配置令牌时返回 503 而不是放行。这是这次补丁里设计得最对的一处。

**C8** `admin_gate` 用常量时间比较（`ct_eq`，逐字节 XOR 累积），不泄漏令牌前缀。

**结论：修复有效。** 唯一瑕疵是 R63 文档把"已配令牌但请求没带"也写成 503，实际是 401 —— 行为正确，文档口径需要改。

---

## 附：补丁自身的编译与测试

| 检查 | 结果 | 日志 |
|---|---|---|
| `cargo check` base-01 | rc=0 | `evidence/r64_build.log:584` |
| `cargo check` patched-01 | rc=0 | `evidence/r64_build.log:647` |
| `cargo check` base-03 | rc=0 | `evidence/r64_build.log:1165` |
| `cargo check` patched-03 | rc=0 | `evidence/r64_build.log:1177` |
| `cargo build` patched-01 | 成功 2m28s | 同上 |
| `cargo build` patched-03 | 成功 2m51s | 同上 |
| `cargo test` 01 | 5 passed / 0 failed | `evidence/r64_cargo_test.log:8` |
| `cargo test` 03 | 4 passed / 0 failed | `evidence/r64_cargo_test.log:15` |

**一个必须记下的过程错误**：`common/safe_path.rs` 的单元测试最初写的是

```rust
assert_eq!(validate_component("../x"), Err(PathError::IllegalChar));
```

第一次 `cargo test` 直接失败（`left: Err(DotSegment), right: Err(IllegalChar)`）。我第一反应改成 `Traversal`，又错一次——因为校验顺序是 `Empty → TooLong → == "."/".." → starts_with('.') → contains("..") → 字符集`，`../x` 先命中 `starts_with('.')`。最终改成 `DotSegment`，并补了 `a..b → Traversal` 这个真正走到该分支的用例。

**这是我自己的断言错，不是被测代码错。** 修的是补丁文件，不是生产代码。
