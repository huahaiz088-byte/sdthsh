# R63_01_FINDINGS · 漏洞与证据

- 对象：`github.com/huahaiz088-byte/jyfdtumj` @ `d00348e`，本地快照 `src_audit/jyfdtumj`
- 证据档位：**A** 源码确证 / **B** 本地复现 / **C** 部署配置确证 / **D** 生产观测 / **E** 推测
- 行号均为**修复前**的原始行号（快照口径）
- 日志标记 `[L1]`…`[L7]` 与 `R63_00_SUMMARY.md` §五 的 SHA-256 表一一对应

## 一、汇总（16 条，全部已修）

| ID | 严重度 | 模块 | 位置 | 问题 | 档位 |
|---|---|---|---|---|---|
| V-63-01 | **严重** | 03 | `services/project.rs:132-150` | 未认证 `DELETE /api/projects/{id}`，`{id}` 可为绝对路径 → `remove_dir_all` 删任意目录 | A+B |
| V-63-02 | 低 | 03 | `services/resource.rs:31-50` | 资源上传文件名未校验（框架已剔 `/`，残留 `..`/`a.`/`.hidden`） | A |
| V-63-03 | 高 | 03 | `services/hot_update.rs:86-101` | 热更上传 `version` 是普通字段，绝对路径/`..` 落到 `updates/` 之外 | A+B |
| V-63-04 | 中 | 03 | `handlers/resources.rs:37` | `form_data().await.unwrap()` 畸形 multipart 直接 panic | A |
| V-63-05 | 中 | 03 | `handlers/bugs.rs` | Bug 附件下载丢弃 `project_id` → 跨项目 IDOR | A |
| V-63-06 | 中 | 03 | `handlers/resources.rs:140` | 资源下载丢弃 `project_id`（`let _project_id`）→ 跨项目 IDOR | A |
| V-63-07 | 高 | 03 | `main.rs:59` + 全路由 | 零认证 + `CORS *` + `SERVER_HOST` 可配 `0.0.0.0` | A+C |
| V-63-08 | 高 | 01 | `upload/processor.rs:86-124` | 覆盖确认在写盘**之后**：返回 409 时文件已被替换，元数据 hash 仍是旧值 | A+B |
| V-63-09 | **严重** | 01 | `upload/processor.rs:86-88` | `version` 绝对路径 → `Path::join` 丢弃前缀 → 任意目录写任意内容（后缀强制 `.iec`） | A+B |
| V-63-10 | 高 | 01 | `version/manager.rs:493-500` | `keep=0` → `usize` 下溢 → `Vec::swap` 越界 → `panic='abort'` 整进程退出 | A+B |
| V-63-11 | 高 | 01 | `download/validator.rs:87` | 读 `["md5"]`，而 `VersionMeta` 序列化的是 `file_hash` → 完整性校验是死代码 | A+B |
| V-63-12 | 中 | 01 | `main.rs:74-78` | `/server.log` GET + DELETE 同挂零认证 | A+C |
| V-63-13 | 中 | 01 | `server.rs:977` | `?project=../x` → 未认证任意 `.json` 读取 | A+B |
| V-63-14 | 低 | 01 | `version/manager.rs:448-470` | `delete_project` 未校验项目名 → `remove_dir_all`（被前置 `is_project_active` 拦住，当前未触达） | A |
| V-63-15 | 中 | 01 | `upload/processor.rs:179` | `a` 与 `a.` 同落 `a.json` → 跨项目配置覆盖 | A+B |
| V-63-16 | 高 | 01 | `server.rs` 12 个管理端点 | 全部零认证（上传/删除/清理/切换/回滚/改状态/读日志/清日志/列表/统计/版本） | A+C |

## 二、逐条证据

### V-63-01 · 03 未认证 `remove_dir_all` 任意绝对路径（严重）

位置：`03_easyclick_project_mgmt/backend/src/services/project.rs:132-150`

```rust
pub async fn delete_project(id: &str) -> Result<()> {
    let project = Project::find_by_id(id).await?;   // id 直接进 SQL 与路径
    let project_dir = ProjectPaths::base().join(&project.id);
    tokio::fs::remove_dir_all(&project_dir).await?; // join 遇绝对路径丢弃 base
```

根因两层：
1. `Path::join` 的语义——参数是绝对路径时**丢弃**已累积的前缀（`std::path` 文档明确）。
2. 路由参数可含 `/`：salvo `PathState::new(req.uri().path())` 先按 `/` 切段**再**逐段 `percent_decode`（`path_state.rs:22-45`；`routing.rs:444-448` 无 `%2F` 例外），`NamedWisp`（`filters/path.rs:533-545`）把整段塞进 `params`。所以 `{id}` 能带 `/`，也能带 `%2F`。

影响：未认证请求删掉进程有权限的任意目录（含 `/etc`、`/data`、其它项目）。

证据：`[L1]` `03-project-id` 组 24 行，`/etc` 与 `../../data/apps` 在旧实现下 `ACCEPT` 且落点越界。

### V-63-02 · 03 资源上传文件名未校验（低 · 纵深）

位置：`services/resource.rs:31-50`。框架层 `salvo_core-0.88.1/src/http/form.rs:169-179` 已把 `filename` 里的 `/ \ NUL < > : " | ? *` 剔掉，所以 `../../x` 到业务层变成 `....x`，穿不出去。残留 `..`、`a.`、`.hidden` 这类同目录歧义名。**降级原因**：第二道防线已挡，不构成真实逃逸。

### V-63-03 · 03 热更上传 `version` 绝对路径（高）

位置：`services/hot_update.rs:86-101`。`version` 走普通表单字段（不经 multipart filename 清洗），直接参与 `updates/` 路径拼接。证据：`[L1]` `03-filename` 组，`/data/apps/auth_new` 旧实现 `ACCEPT` 越界。

### V-63-04 · 03 畸形 multipart 触发 panic（中）

位置：`handlers/resources.rs:37`：`form_data().await.unwrap()`。全仓同类 `unwrap` 共 53 处，本次只修这 1 处（可达的入口），其余记入未修清单。

### V-63-05 / V-63-06 · 跨项目 IDOR（中）

`handlers/bugs.rs` 与 `handlers/resources.rs:140` 都在查询时丢掉了 `project_id`，只按资源 id 取对象。`resources.rs:140` 的写法是 `let _project_id = ...`——参数收到了但没用。

### V-63-07 · 03 零认证 + CORS `*` + 可绑 `0.0.0.0`（高）

`main.rs:59` 起无任何鉴权中间件；`config.rs:57` 的 `SERVER_HOST` 默认 `127.0.0.1`（**这是唯一挡在公网前的条件**）。CORS 为 `*` 且未开 `allow_credentials`，单独不构成越权，但让浏览器侧任意站点可发请求。

### V-63-08 · 01 覆盖确认在写盘之后（高）

位置：`upload/processor.rs:86-124`。原始顺序：`save_file()`（写盘）→ 检查同名版本 → 返回 409。也就是说**用户看到"已存在，是否覆盖"的时候，文件已经被换掉了**，而 `VersionMeta` 里的 hash 还是旧的。

证据：`[L1]` 顺序断言在 `R63_03_FIXES.md` §4（`confirm_replace` 96 行 < `save_file` 108 行）。

### V-63-09 · 01 `version` 绝对路径任意写（严重）

位置：`upload/processor.rs:86-88`

```rust
let file_name = format!("{}.iec", version);          // version 来自 multipart 普通字段
let path = storage_path.join(&file_name);            // join 遇绝对路径丢弃 storage_path
```

`version` 只过 `is_semver_version`：`version.contains('.') && version.split('.').count() == 3`。`/etc/logrotate.d/ec.v1` 正好两个点 ⇒ 通过 ⇒ 落盘 `/etc/logrotate.d/ec.v1.iec`，内容任意。

证据：`[L1]` `01-version` 组，`/data/ecupdate-linux/updateEC.1.2` 旧实现 `ESCAPE -> /data/ecupdate-linux/updateEC.1.2.iec`。

**外部可达性：不通。** `[L5]` 实测 5098 对外不通（详见 §6）。

### V-63-10 · 01 `keep=0` 触发整进程 abort（高）

位置：`version/manager.rs:493-500`

```rust
let pos = versions.iter().position(|v| v.version == current)?;
versions.swap(keep - 1, pos);       // keep=0 → usize 下溢 → swap 越界 panic
```

`Cargo.toml:47` 是 `panic = 'abort'` ⇒ panic 不是栈展开，是 **SIGABRT**，systemd 侧表现为进程被杀。

证据：`[L1]` 149 行 `keep=0 pos=2 old=TRAP: RuntimeError new=OK(no trap)`；`keep ∈ {1,2,3,4294967294,4294967295}` 两侧均无 trap（150–154 行）——**只有 0 危险**，这正是原作者漏掉它的原因。

### V-63-11 · 01 下载完整性校验是死代码（高）

`meta/version.rs:47` 序列化字段名是 `file_hash`，`download/validator.rs:87` 读的是 `["md5"]`。字段名不匹配 ⇒ 取不到 ⇒ `if let Some(expected) = ...` 整段跳过 ⇒ **校验静默失效且无日志**。

修复取「缺失即拒绝」（fail-closed），不是「缺失就跳过」。

### V-63-12 · 01 日志接口零认证（中）

`main.rs:74-78` 同时挂了 `GET /server.log` 与 `DELETE /server.log`。后者可截断日志（掩盖痕迹）。

### V-63-13 · 01 未认证任意 `.json` 读取（中）

`server.rs:977`：`?project=../x` 拼进配置读取路径。后缀强制 `.json` 限制了落点，但 `projects/` 之外的同级 `.json` 可读。

### V-63-14 · 01 `delete_project` 未校验项目名（低 · 当前未触达）

`version/manager.rs:448-470` 的 `remove_dir_all` 前面有 `is_project_active()`，它先 `ProjectConfig::load`；`..` 走 `Path::file_name()`（只认 `Component::Normal`）返回 `None` ⇒ `with_extension()` 原样返回 ⇒ 读目录 `EISDIR` ⇒ 提前 `Err`。**有缺陷但当前触发不到**，按纵深修复。

### V-63-15 · 01 `a` 与 `a.` 同落 `a.json`（中）

`upload/processor.rs:179`：`Path::file_name()` 对 `a.` 返回 `a`（尾点被吃掉）⇒ 两个不同项目名映射到同一配置文件 ⇒ 跨项目配置覆盖。

### V-63-16 · 01 管理端点全部零认证（高）

`server.rs` 中 12 个管理端点：`upload_file`、`delete_project`、`delete_version`、`cleanup_versions`、`set_project_status`、`switch_version`、`rollback_version`、`get_log`、`clear_log`、`get_projects`、`get_system_stats`、`get_versions`。3 个客户端接口（`check_update`、`download_latest`、`get_version`）**有意保持匿名**——它们是对客户端开放的。

## 三、已否证的候选链（C-1）

原假设：01 未认证任意写 → `/etc/logrotate.d/<n>.iec` → logrotate（root）执行 `postrotate` → root。

**否证。** 两个独立断点：

1. **配置文件属主校验（A，与版本无关）**
   logrotate 目录扫描确实接受 `.iec`：`defTabooExts[]`（`config.c:142-169`）25 项里没有 `.iec`，`checkFile()`（`:671-692`）只拒 `.`/`..` 与 taboo glob。
   但 `readConfigFile()` 在 `getuid()==0` 时要求 `st_mode & 0022 == 0` **且 `st_uid == 0`**，否则打印 `Ignoring %s because the file owner is wrong` 并跳过（master `config.c:1298-1304`；**3.14.0 `c3140.c:967-975` 同样有**）。www 创建的文件属主是 www ⇒ 不被解析。
2. **端口不通（D）**
   `[L5]`：同一 vantage `443 OPEN` / `80 OPEN` / `5098 closed_or_filtered`。

`postrotate` 执行面本身成立（`runScript` → `execl("/bin/sh","sh","-c",script,...)`，`logrotate.c:619-649`；配置里写 `su` 也降不了权，`switch_user_back_permanently()` 用启动时 `save_euid`=0，`:280-287`）——但配置进不去，这一环成立也无用。

完整取证：`[L6]`。

## 四、未修（6 项，设计级）

| # | 项 | 原因 | 下一步 |
|---|---|---|---|
| U-1 | 03 全路由鉴权 | 项目没有用户体系，加 token 会改调用约定 | 需产品决策：内嵌 token / 反代层 Basic / mTLS |
| U-2 | 03 CORS `*` | 未开 `allow_credentials`，单独不构成越权；且 `salvo_cors` 0.88.1 不在 crates.io，`allow_origin` 是替换还是追加未验证 | 在 nginx 层收敛，不在代码层赌 |
| U-3 | 03 剩余 52 处 `unwrap` | 只有 1 处确认可达（V-63-04） | 逐处判可达性，不批量改 |
| U-4 | `alpha.beta` 与 `alpha` 仍碰撞 | 修 `with_extension` 需迁移既有 `*.json` | 出迁移脚本 + 双写期 |
| U-5 | `check_update` 版本选择逻辑 | 未审完 | 下轮第一优先（客户端投毒面） |
| U-6 | `FileStorage::save_file` 的 `OpenOptions` | 是否跟随符号链接 / 是否 `O_EXCL` 未验 | 下轮第二优先 |

## 五、判据红线（本轮遵守情况）

| 红线 | 本轮 |
|---|---|
| `200 ≠ 成功` | 03 的 API 用 200 承载 `code:401`，全部判据按 body 判 |
| `403 ≠ 404` | IDOR 修复后统一 403，未用 404 混淆 |
| `timeout ≠ 未运行` | `[L5]` 用同 vantage 对照端口判定，未用 timeout 单点定性 |
| `未发现 ≠ 不可能` | 未修项一律写「未审完」而不是「无问题」 |
| `有缺陷 ≠ 能触发` | V-63-02 / V-63-14 因此降级 |
| `文件名过得了过滤 ≠ 文件会被读` | C-1 因此否证 |
