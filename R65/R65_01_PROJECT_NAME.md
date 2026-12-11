# R65_01 · 01 项目名穿越：从"补一处"改成"补汇点"

> 结论先行：`check_update` 只是 **7 个穿越入口里的 1 个**。
> 逐个补入口是错的 —— 修法应该是把校验塞进 `ProjectConfig` 的路径构造函数，
> 一次收口 19 个调用点，并且让以后新增的调用点默认在保护圈内。

---

## 一、根因不是 `check_update` 少一行

`storage/meta/project.rs:31-50`（修前）：

```rust
pub fn load(project: &str, base_dir: &Path) -> Result<Self, ProjectConfigError> {
    let path = base_dir.join(project).with_extension("json");   // ← 直接拼
    ...
}

pub fn exists(project: &str, base_dir: &Path) -> Result<bool, ProjectConfigError> {
    let path = base_dir.join(project).with_extension("json");   // ← 直接拼
    ...
}

pub fn save(&self, projects_dir: &Path) -> Result<(), ProjectConfigError> {
    let path = projects_dir.join(&self.name).with_extension("json");  // ← 直接拼
    ...
}
```

`project` 从 HTTP 参数一路进来，**这三个函数自己一次校验都没有**。所以问题不是"某个 handler 忘了校验"，而是"校验责任被摊派给了每一个调用方"。

R63 的做法是逐个调用方补：`get_versions` 补了、`validate_download` 补了、`process_upload` 补了。**补了 3 个，漏了 7 个。**

---

## 二、清点：19 个调用点 + 5 处直接拼路径

### 2.1 `ProjectConfig::load / exists / get_active_version`（17 处）

| # | 位置 | `project` 来源 | R63 后是否校验 | R65 后 |
|---|---|---|---|---|
| 1 | `server.rs:854`（上传 409 分支） | form `projectName` | 间接（processor 先校验） | ✅ 结构 |
| 2 | `storage/update/checker.rs:30` | **query `project`** | ❌ | ✅ 显式 + 结构 |
| 3 | `processor.rs:58` `exists` | form `projectName` | ✅ processor | ✅ 结构 |
| 4 | `processor.rs:62` | 同上 | ✅ | ✅ |
| 5 | `processor.rs:77` | 同上 | ✅ | ✅ |
| 6 | `processor.rs:197` | 同上 | ✅ | ✅ |
| 7 | `processor.rs:243` | 同上 | ✅ | ✅ |
| 8 | `upload/validator.rs:81` `exists` | form `projectName` | ✅ `validate_upload` | ✅ |
| 9 | `upload/validator.rs:102` `get_active_version` | 同上 | ✅ | ✅ |
| 10 | `manager.rs:50` `switch_version` | **query `project`** | ❌ | ✅ 结构 |
| 11 | `manager.rs:175` `get_active` | 同上 | ❌ | ✅ |
| 12 | `manager.rs:265` `is_project_active` | 同上 | ❌ | ✅ |
| 13 | `manager.rs:271` `version_exists` | 同上 | ❌ | ✅ |
| 14 | `manager.rs:301` `load_all_projects` | `file_stem()` 磁盘来的 | N/A | ✅（非法名只跳过，不 panic） |
| 15 | `manager.rs:371` `set_project_status` | **query `project`** | ❌ | ✅ |
| 16 | `manager.rs:402` `delete_version` | **query `project`** | ❌ | ✅ |
| 17 | `manager.rs:480` `cleanup_versions` | **query `project`** | ❌ | ✅ |

### 2.2 `ProjectConfig::save`（2 处）

| # | 位置 | 写入名来源 | R63 后 | R65 后 |
|---|---|---|---|---|
| 18 | `processor.rs:194` | `config.name`（反序列化结果） | ❌ | ✅ 结构 |
| 19 | `processor.rs:229` | 同上 | ❌ | ✅ |

### 2.3 直接 `format!("{}.json")` 拼路径（5 处，不走 ProjectConfig）

| 位置 | 是否校验 | 说明 |
|---|---|---|
| `server.rs:977`（`get_versions`） | ✅ R63 | 补了 `validate_component` |
| `download/validator.rs:38` | ✅ R63 | 同上 |
| `processor.rs:175` | ✅ | project 已在 `process_upload` 开头校验 |
| `manager.rs:458` `_config_file`（未使用） | ✅ | `delete_project` 已校验 `self.project` |
| `manager.rs:464` `config_file` | ✅ | 同上 |

---

## 三、7 个穿越入口的实际状态

`project` 全部来自 `query.get("project")`（**查询串，不是路径段**），所以不需要 `%2F` 编码就能带 `/`。

| 入口 | 方法 | R63 前鉴权 | R63 后鉴权 | R63 后 project 校验 | 可达性 |
|---|---|---|---|---|---|
| `/api/check/update` | GET | 匿名（设计） | 匿名（设计） | ❌ | **公网可达**（见 §五） |
| `/api/version/switch` | POST | 匿名 | `admin_gate` | ❌ | 需令牌 |
| `/api/version/rollback` | POST | 匿名 | `admin_gate` | ❌ | 需令牌 |
| `/api/version` | DELETE | 匿名 | `admin_gate` | ❌ | 需令牌 |
| `/api/versions/cleanup` | DELETE | 匿名 | `admin_gate` | ❌ | 需令牌 |
| `/api/project` | DELETE | 匿名 | `admin_gate` | ✅ manager 内部 | — |
| `/api/project/status` | PUT | 匿名 | `admin_gate` | ❌ | 需令牌 |

**所以 `check_update` 是唯一一个"匿名 + 未校验"的组合** —— 这正是它必须优先修的原因。其余 5 个在 R63 之后需要令牌，但它们仍然是"令牌到手即穿越"的放大器。

### 写侧比读侧更值得注意

`switch_version` 与 `set_project_status` 最后都会 `config.save(base_dir)`，而 `save` 用的是 **`config.name`（从被读的那个 JSON 里反序列化出来的字段）**，不是 `self.project`。这意味着：

```
project=../evil  →  读 api/evil.json  →  里面的 "name" 字段决定写到哪
```

修前，这条链能把一个 `ProjectConfig` 形状的 JSON **写到任意 2 点号以内的路径**。修后 `save` 也走 `config_path`，一并封死。

---

## 四、R65 的修法：两道

### 4.1 结构层（覆盖 19 个调用点）

`src/storage/meta/project.rs` 新增：

```rust
fn config_path(project: &str, base_dir: &Path) -> Result<PathBuf, ProjectConfigError> {
    safe_path::validate_component(project)
        .map_err(|e| ProjectConfigError::InvalidName(e.to_string()))?;
    let p = base_dir.join(project).with_extension("json");
    if !safe_path::is_lexically_within(base_dir, &p) {
        return Err(ProjectConfigError::InvalidName("path escapes base_dir".to_string()));
    }
    Ok(p)
}
```

`load` / `exists` / `save` 三处全部改走它。新增错误变体：

```rust
#[error("invalid project name: {0}")]
InvalidName(String),
```

**为什么这是对的**：和 03 的 `ProjectPaths::root()` 同一个思路 —— 校验写在**汇点**，不写在调用方。以后谁再加一个 `ProjectConfig::load`，默认就在保护圈内，不需要记得补一行。

### 4.2 显式层（只给 `check_update`）

`server.rs:307` 函数入口加：

```rust
if crate::utils::safe_path::validate_component(&query.project).is_err() {
    return HttpResponse::BadRequest().json(json!({
        "error": "非法的 project 参数",
        "solution": "项目名只能包含字母、数字、下划线、连字符与点号，且不能以点号开头或结尾",
        "version": "0.0.1"
    }));
}
```

结构层已经能挡住，这一道是为了**状态码语义**：让非法输入返回 400 而不是让下游把 `InvalidName` 映射成 500 或 404。防御纵深 + 可观测性，不是重复劳动。

---

## 五、兼容性影响（必须在上线前确认）

`validate_component` 的白名单是 `[A-Za-z0-9._-]`，且拒绝首尾点号与 `..`。

现有上传校验 `VersionMeta::validate_version_format` 是 `[A-Za-z0-9.]`（`meta/version.rs:101-105`）—— **允许点号出现在任意位置，包括开头**。

两者差集：

| 名字 | 旧上传校验 | 新读取校验 | 后果 |
|---|---|---|---|
| `momonew` | ✅ | ✅ | 无影响 |
| `my-proj` / `my_proj` | ❌ 传不上去 | ✅ 能读 | 无影响（本来就不存在） |
| `.hidden` | ✅ **能传上去** | ❌ 读不到 | **存量项目会 404** |
| `a.b` | ✅ | ✅ | 无影响 |
| `a.` | ✅ | ❌ | **存量会 404**（且与 `a` 撞名） |

**上线前跑一条命令确认没有这两类存量：**

```bash
ls -a projects/ | grep -E '^\.[^.]|\.$' || echo "clean"
```

若命中，先改名（同时改 JSON 里的 `name` 字段），再上补丁。

---

## 六、验证

### 6.1 编译

见 `R65_02_03_AUTH.md` §六（同一台机器、同一轮构建），`RESULT[patched-01] rc=0`。

### 6.2 运行时（三组对照，与 R64 同法）

探针文件 `api/probe2.json` 放在 `projects/` 的**上一级**：

| # | 请求 | 期望 | 说明 |
|---|---|---|---|
| I1 | `?project=../probe2`（探针存在） | **400** | 修前是 200 |
| I2 | `?project=../probe2`（删掉探针） | 400 | 对照组，排除"固定 400" |
| I3 | `?project=probe2`（探针在 projects/ 内） | 200 | 正对照，证明校验没误杀合法名 |
| I4 | `?project=..%2Fprobe2` | 400 | 编码变体 |
| I5 | `?project=momonew`（真实项目） | 200 | 业务回归 |

I1 与 I3 必须一 400 一 200 —— 这是"校验生效"与"服务没坏"同时成立的唯一证明。实测结果见 `R65_02_03_AUTH.md` §六。
