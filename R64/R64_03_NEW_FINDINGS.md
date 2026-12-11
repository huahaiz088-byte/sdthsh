# R64_03 · 新发现

本轮任务书的 Part 4 要求"主动找没被审过的漏洞"。实际找到 **5 条**（1 条运行时实证、4 条源码级），另有 2 个点位**审了但没找到可利用路径**，也一并记下——审过没找到，和没审，是两件事。

| 编号 | 严重度 | 目标 | 结论来源 | 状态 |
|---|---|---|---|---|
| V-64-01 | 中 | 01 `check_update` | **运行时实证** | 可利用，未修 |
| V-64-02 | 高 | 03 鉴权覆盖 2/29 | 源码 | 部分修复，缺口 27 |
| V-64-03 | 中 | 01 V-63-11 的兼容回归 | 源码 | 修出来的新问题 |
| V-64-04 | 低 | 01 词法检查 vs 03 canonicalize | 源码 | 纵深缺口 |
| V-64-05 | 低 | 03 剩余 52 处 `unwrap` | 源码 | 单请求 panic |
| — | — | 01 `storage/file.rs` `OpenOptions` | 源码 | **审了，无新原语** |
| — | — | `auth-push.service` / `push_gateway.py` | — | **不在仓库，无法验证** |

---

## V-64-01 · 01 `check_update` 项目名穿越（中）

### 一句话

`GET /api/check/update?project=../<任意>` 未认证、无校验，直接进 `ProjectConfig::load(project, base_dir)` → `base_dir.join(project).with_extension("json")`，把存储根之外的 `*.json` 当项目配置读出来。

### 代码路径（档 A）

`server.rs:291` 起：

```rust
pub async fn check_update(
    query: web::Query<UpdateRequest>,
    data: web::Data<AppState>,
    req: actix_web::HttpRequest,
) -> HttpResponse {
    let client_ip = get_client_ip(&req).clone();
    ...
    match check_update_fn(&req, &query.project, &query.version, &data.projects_dir) {
```

`query.project` 从进函数到进 `check_update_fn` **一次校验都没有**。而同一个仓库里，`get_versions`（`server.rs:990`）和 `validate_download`（`download/validator.rs:36`）都已经加了 `validate_component(project)`。补丁覆盖了两个入口，漏了第三个。

### 运行时实证（档 B）

三组对照，同一台机、同一条请求、只改一个变量：

```
== 对照 1：探针文件存在 ==
CASE|I1 project=../probe2 (存在)|got=200|{"dialog":false,"download_timeout":300,
  "download_url":"http://127.0.0.1:15098/api/download/../probe2/latest","force":fal

== 对照 2：删除探针文件 ==
CASE|I2 project=../probe2 (已删除)|got=400|{"error":"项目 ../probe2 不存在或配置无效"}

== 对照 3：指向系统文件 /etc/hostname（非 json）==
CASE|I3 project=../../../../etc/hostname|got=400|{"error":"项目 ../../../../etc/hostname 不存在或配置无效"}
```

日志：`evidence/r64_t01c_result.txt`（641 B，SHA-256 `f849ab5d…`）。

`%2F` 编码变体同样命中：

```
CASE|H2 check_update?project=..%2Fprobe2|got=200|{"download_url":".../api/download/../probe2/latest",...}
```

### 影响边界（不要夸大）

`ProjectConfig::load` 做的是 `base_dir.join(project).with_extension("json")`，所以：

- 目标文件**必须**以 `.json` 结尾（`/etc/hostname` → `/etc/hostname.json`，不存在 → 400）
- 目标文件**必须**能反序列化成 `ProjectConfig`，否则 serde 失败 → 同一个 400
- 泄漏的是**结构化字段**：`md5`/`file_hash`、`version`、`msg`、`download_url`、`force`、`dialog`、`download_timeout`

所以它是 **跨目录读取项目配置 + 弱存在性预言机**，不是任意文件读。I3 就是这条边界的证明。

可读到的典型目标：`projects/../*.json`（同级的备份配置、其它租户配置）、`projects/../../api/*.json`。

### 为什么 R63 漏了

R63 的 V-63-13 写的是 `server.rs:977`，那是 `get_versions` 的行号。`check_update` 在 `server.rs:291`，同一个文件、同一个 `format!("{}.json", project)` 拼法，但**不在那一条的描述范围内**。这不是"补丁写错了"，是"清单少列了一个入口"。

### 修法

`server.rs:310` 之前加一行，与 `get_versions` 完全一致：

```rust
if crate::utils::safe_path::validate_component(&query.project).is_err() {
    return HttpResponse::BadRequest().json(json!({"error": "非法的 project 参数"}));
}
```

不改 `check_update_fn` 的签名，不动客户端协议。

---

## V-64-02 · 03 鉴权覆盖 2/29（高）

### 一句话

补丁给 03 加了 `token_ok`，但只接进 **2 个 handler**；其余 **27 个**在配置了 `EC_API_TOKEN` 之后仍然匿名可调，其中至少 8 个是写/删操作。

### 计数依据（档 A）

```bash
$ grep -rhoE "_handlers::[a-z_]+" src/api/*.rs | sort -u | wc -l
29
$ grep -c "token_ok" patch/R63_PATCH_03.diff
4          # 其中 1 处文档注释、1 处函数定义 ⇒ 实际调用点 2
```

两个调用点：

- `handlers/projects.rs:129` — `delete_project`
- `handlers/resources.rs:32` — `upload_resources`

### 未覆盖的写操作（节选）

| 方法 | 路径 | handler |
|---|---|---|
| POST | `/api/projects` | `create_project` |
| PUT | `/api/projects/{id}` | `update_project` |
| POST | `/api/projects/{id}/history` | `create_history` |
| DELETE | `/api/history/{id}` | `delete_history` |
| POST | `/api/projects/{id}/bugs` | `create_bug` |
| PUT | `/api/bugs/{id}` | `update_bug` |
| DELETE | `/api/bugs/{id}` | `delete_bug` |
| PUT | `/api/bugs/{id}/status` | `update_bug_status` |
| PUT / DELETE | `/api/projects/{id}/resources/{rid}` | `update_resource` / `delete_resource` |
| POST | `/api/projects/{id}/uploads` | `upload_update` |
| PUT / DELETE | `/api/projects/{id}/version` | `enable_version` |
| DELETE | `/api/projects/{id}/updates/{vid}` | `delete_update` |

运行时侧只验证了其中一条：

```
CASE|L1 DELETE /api/projects/{uuid} 无令牌|expect=401|got=401|PASS
CASE|L3 GET /api/projects 带令牌|expect=OBSERVE|got=200|OBSERVE
```

其余 27 条**没打**，所以这条结论定档 **A（源码）**，不是 D（实测）。我不用 7 条用例的通过去覆盖 29 条。

### 危害

运维配了 `EC_API_TOKEN`，看到 `DELETE` 返回 401，会合理推断"鉴权开了"。实际上 `POST /api/projects` 匿名能建、`DELETE /api/history/{id}` 匿名能删、`DELETE /api/projects/{id}/updates/{vid}` 匿名能删热更文件。**令牌给了假的安全感**，这比完全没令牌更危险。

### 修法（两种，选一种）

**A. 中间件式**（推荐）：在 `Router` 上挂一个 hoop，白名单放行 `GET`，其余全部过 `token_ok`。一处改动覆盖 29 条，新加路由默认在保护圈内。

```rust
#[handler]
async fn auth_hoop(req: &mut Request, res: &mut Response, ctrl: &mut FlowCtrl) {
    let open = req.method() == salvo::http::Method::GET;
    if open || crate::utils::auth::token_ok(req) { ctrl.call_next().await; }
    else { res.status_code(StatusCode::UNAUTHORIZED); res.render(Json(json!({"error":"unauthorized"}))); ctrl.skip_rest(); }
}
```

**B. 逐个补**：29 处 `token_ok`。可维护性差，漏一个就是一条新缺口，不推荐。

同时把 `main.rs:61` 的 `allow_origin("*")` 改成显式白名单——这一项补丁**一行都没动**。

---

## V-64-03 · V-63-11 的修法引入兼容回归（中 · 可用性）

### 一句话

下载校验从"恒跳过"改成"缺失即拒绝"，而存量配置里 `file_hash` 可能是空串，这批项目的下载会从正常返回变成 400。

### 依据（档 A）

`meta/version.rs:46-47`：

```rust
#[serde(default)]
pub file_hash: String,
```

`#[serde(default)]` ⇒ 老配置缺这个键时反序列化成 `""`，不报错。

补丁 `download/validator.rs:109-115`：

```rust
let hash = target_version["file_hash"].as_str()
    .or_else(|| target_version["md5"].as_str());
let expected_md5 = match hash {
    Some(h) if h.len() == 32 => Some(h.to_string()),
    _ => return Err(DownloadError::InvalidProjectData),
};
```

`""` 的 `len()` 是 0，不进 `Some(h) if h.len()==32`，落到 `_` ⇒ `InvalidProjectData`。

修前 `processor.rs` 的消费点是 `if let Some(expected_md5) = &validation.expected_md5`，`None` 就整段跳过，**照样返回文件**。

| 配置状态 | 修前 | 修后 |
|---|---|---|
| `file_hash` 32 位 | 不校验，返回 | 校验，对则返回 |
| `file_hash` 缺失/空 | 不校验，**返回** | **400 下载验证失败** |

### 为什么本轮测不出来

隔离环境里的 `demo.json` 是**修后二进制自己写出来的**，必然带 `file_hash`。要测这条得有真实存量配置。所以标"条件性回归，未实测"。

### 修法

上线前先跑一条 SQL/脚本统计存量配置里 `file_hash` 为空的比例：

```bash
grep -L '"file_hash":"[0-9a-f]\{32\}"' projects/*.json | wc -l
```

若为 0，这条回归不存在；若不为 0，把 `_ => return Err(...)` 改成"空则跳过校验 + 打 WARN 日志"，或者先跑一遍回填脚本（重算文件 md5 写回 `file_hash`）。

---

## V-64-04 · 01 用词法检查，03 用 canonicalize（低 · 纵深）

### 一句话

同一个补丁，两个 crate 用了两套边界检查：03 的 `ensure_within_root` 做 `canonicalize`，01 的 `is_lexically_within` 只看路径字符串。01 这一侧不防符号链接。

### 依据（档 A）

`01/upload/processor.rs`（补丁新增）：

```rust
if !crate::utils::safe_path::is_lexically_within(projects_dir, &file_path) {
    return Err(UploadError::InvalidVersion);
}
```

`is_lexically_within` 的文档注释自己写得很清楚："**不用 `Path::starts_with`**……词法层边界检查（不依赖文件系统）"。它不解析符号链接。

`03/utils/paths.rs` 的 `ensure_within_root` 则是：

```rust
let base_real = std::fs::canonicalize(base)?;
let p_real = std::fs::canonicalize(p)?;
if p_real == base_real || !p_real.starts_with(&base_real) { return Err(SymlinkEscape); }
```

### 可利用性

要利用得先让 `projects_dir/<project>` 成为指向根外的符号链接 —— 那需要**已经在存储根内有写权限**。所以这不是独立的远程原语，是"拿到一层写权限之后能不能直接跳出去"的问题。

对比：03 那边因为 `remove_dir_all` 的破坏性，做了 canonicalize；01 这边是写文件，破坏性低一档，词法检查 + 文件名白名单（无 `/`、无 `..`）已经把**远程**路径封死。

### 修法

把 03 的 `ensure_within_root` 抄到 01，或者把 `safe_path` 里加一个 `canonicalize_within(root, p)` 两边共用。属于加固，不阻塞上线。

---

## V-64-05 · 03 剩余 52 处 `unwrap`（低）

### 一句话

补丁消掉 3 处 `unwrap`，还剩 52 处，其中十余处可直接从请求触发 panic。**但不是 DoS** —— 03 没有 `panic = 'abort'`。

### 依据（档 A）

```bash
$ grep -rn "\.unwrap()" src --include=*.rs | wc -l
55          # 基线
```

补丁消掉 3 处（`resources.rs:32` 的 `form_data`、`projects.rs:128` 的 `param`、`resources.rs:140` 的 `param`），剩 **52**。

可直接触发的位置：

| 位置 | 触发 | 结果 |
|---|---|---|
| `handlers/projects.rs:32` | `POST /api/projects` 带非法 JSON | panic |
| `handlers/projects.rs:35` | `POST /api/projects` 带 `{}` | `Option::unwrap` panic |
| `handlers/projects.rs:36` | 同上，缺 `platform` | panic |
| `handlers/history.rs:29` | `POST .../history` 带非法 JSON | panic |
| `handlers/history.rs:32-36` | JSON 缺任一字段 | panic |
| `handlers/hot_updates.rs:60` | 非法 multipart | panic |
| `handlers/hot_updates.rs:62` | multipart 缺 `version` | panic |
| `handlers/hot_updates.rs:70` | multipart 缺 `file` | panic |
| `handlers/hot_updates.rs:115-116` | JSON 缺 `version_id` | panic |
| `handlers/resources.rs:140-142` | 下载时参数缺失 | panic |

### 为什么不定 DoS

01 的 `Cargo.toml:47` 是 `panic = 'abort'`，panic 直接 SIGABRT 整进程。**03 的 `Cargo.toml` 没有 `[profile.release]` 段**（`grep -n "profile" Cargo.toml` 无输出），默认 `panic = "unwind"`。panic 在 tokio 任务边界被捕获，死一条连接，进程活着。

R63 把 V-63-04 定为"中"，隐含了进程级影响。按 03 的实际编译配置，正确档位是 **低**：单请求 500 / 连接重置 + 日志噪声。

这个定级是**源码推理**，本轮没做运行时验证（没打畸形 JSON）。要升级成实测，得重开一台机器。

### 修法

用 `axum`/`salvo` 的提取器（`req.parse_json::<NewProject>().await` 走 `Result`），一次性消掉 `Value` + `unwrap` 那一片；剩下 `param::<String>().unwrap()` 改成 `require_project_id`。

---

## 附 A · 01 `storage/file.rs` 审了，没找到新原语

任务书 Part 4 点名要看 `OpenOptions` / `tempfile` / 符号链接 / 原子替换。结论：**没有可利用的写入原语**，但有两个性质值得记下来。

源码（`storage/file.rs:12-36`）：

```rust
pub fn save_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
    let temp_file = NamedTempFile::new_in(path.parent().unwrap_or_else(|| Path::new(".")))?;
    fs::write(temp_file.path(), content)?;
    #[cfg(unix)] { perms.set_mode(0o644); temp_file.as_file().set_permissions(perms)?; }
    temp_file.persist(path).map_err(...)?;
    Ok(())
}
```

**性质 1 · `persist` 不跟随目标符号链接。** `persist` 底层是 `rename(2)`。`rename` 对目标是符号链接的情况，替换的是**链接本身**，不是它指向的文件。所以"把 `path` 做成指向 `/etc/passwd` 的软链，再上传"这条路**不通**。

**性质 2 · `create_dir_all(parent)` 会跟随符号链接。** 如果 `parent`（即 `projects_dir/<project>`）是符号链接，`create_dir_all` 会跟着走，`persist` 就落在链接指向的目录里。这一条是 V-64-04 的具体后果，前提仍是"先在存储根内造链接"。

**性质 3 · 权限写死 0644。** 不继承 umask，也不看父目录。副作用：如果 `projects_dir` 是 0700 且属主是 root，写出的文件仍是 0644，任何本地用户可读。属于加固项，不是漏洞。

**一个理论 TOCTOU**：`NamedTempFile::new_in` 到 `fs::write(temp_file.path(), ...)` 之间，temp 文件路径已存在但内容未写。若攻击者能在同一目录内创建同名文件（需要该目录写权限），可以替换成符号链接，让 `fs::write` 写到别处。同样需要既有写权限 ⇒ 纵深。

---

## 附 B · `auth-push.service` / `push_gateway.py` 不在仓库，无法验证

```bash
$ grep -rn "auth-push\|push_gateway\|auth_new" src_audit/jyfdtumj/
(0 results)
```

R63 里"最值钱一条"——`auth-push.service` 以 **root** 跑 **www 可写**的 `push_gateway.py` + `Restart=always`——**全部来自生产侧观测，源码不在本次审计范围**。

所以 R64 对它只能做一件事：**标记无法验证**。不能因为仓库里找不到就说它不存在，也不能拿 R63 的观测当本轮的实测。要闭合它，需要拿到 `push_gateway.py` 与 `auth-push.service` 的文件内容（读生产镜像或让修复方提供），这超出本轮"只读源码 + 隔离环境"的边界。

同理，`04_deployment_config/updateEC.service.vendor` 是仓库里**唯一**的 systemd unit，`User=root`（第 12 行）—— 这是 M1 的档 C 依据，不是实测。
