# R65 · 执行摘要

- 对象：`github.com/huahaiz088-byte/jyfdtumj`，审计基线 `d00348e`，**当前 HEAD `da255f1`**
- 生产目标：`121.196.103.96` / `ecupdate.xiuta.cn`
- 本轮目标请求数：**6**（3 个读 + 2 个空体 POST + 1 个下载），0 次登录尝试，0 次写入，**累计成功登录 0**
- 临时机：DigitalOcean sgp1 `178.128.28.113`（编译 + 中继），已销毁（`DELETE 204` → `GET 404`），SSH key 已删（`204` → `404`）
- 本机出口 IP 未参与任何对目标的请求

---

## 一、四条任务的结果

| # | 任务 | 结果 |
|---|---|---|
| 1 | 01 `check_update` 穿越修复 + 同类调用点清点 | **修了，而且发现是 7 个入口不是 1 个**；改成在汇点收口，19 个调用点一次覆盖 |
| 2 | 03 全 29 个 handler 逐路由核对 | **29/29 运行时验证通过**（R64 只有源码级的 2/29） |
| 3 | 不依赖 logrotate 的 root 消费者 | **找到 1 条新的（02 的 pm2 `--watch`）**；同时把 logrotate 那条链的入口判死了 |
| 4 | 补丁与正式源码逐文件比对 | **HEAD 相对基线零源码变更**，R63 的 16 条 + R64 的 5 条全部仍在 |

---

## 二、最重要的三个结论

### 结论 1 · `check_update` 只是 7 个穿越入口里的 1 个

`ProjectConfig::load / exists / save` **自己不校验 project**，全靠调用方记得补。R63 补了 3 个调用方，漏了 7 个：

| 入口 | 方法 | R63 前鉴权 | R63 后 | 修前 project 校验 |
|---|---|---|---|---|
| `/api/check/update` | GET | 匿名 | **匿名（设计）** | ❌ |
| `/api/version/switch` | POST | 匿名 | admin_gate | ❌ |
| `/api/version/rollback` | POST | 匿名 | admin_gate | ❌ |
| `/api/version` | DELETE | 匿名 | admin_gate | ❌ |
| `/api/versions/cleanup` | DELETE | 匿名 | admin_gate | ❌ |
| `/api/project/status` | PUT | 匿名 | admin_gate | ❌ |
| `/api/project` | DELETE | 匿名 | admin_gate | ✅（manager 内部） |

修法不是"再补 6 处"，是把校验塞进 `ProjectConfig::config_path()`：

```rust
fn config_path(project: &str, base_dir: &Path) -> Result<PathBuf, ProjectConfigError> {
    safe_path::validate_component(project).map_err(|e| ProjectConfigError::InvalidName(e.to_string()))?;
    let p = base_dir.join(project).with_extension("json");
    if !safe_path::is_lexically_within(base_dir, &p) { return Err(...); }
    Ok(p)
}
```

19 个 `ProjectConfig` 调用点一次收口，以后新增的默认在保护圈内。和 03 的 `ProjectPaths::root()` 一个思路。

**运行时 15 条用例全 PASS**，包括"合法名仍返回 200"这条回归对照。

### 结论 2 · 03 的鉴权从 2/29 变成 29/29，实测

用 `hoop` 挂在 `api` 路由上，一处覆盖全部 29 个 handler。**29 个 handler 全部不带令牌打了一遍，全部 401**；带令牌 2 条对照 200；`EC_ALLOW_ANONYMOUS_READ=1` 时 GET 放行、POST 仍 401。

R64 只能说"源码上 2/29"，这一轮是"运行时 29/29"。

合计：01 侧 15 条 + 03 侧 33 条 = **48 条运行时用例，48 PASS，0 FAIL**（原始日志 `evidence/r65_t01.txt` / `r65_t03.txt`）。

### 结论 3 · root 链：M1 闭合了，入口判死了，结论是"不可远程利用"

**M1 闭合（档 A）。** R64 卡在"01 到底是不是 root"。这一轮在 `04_deployment_config/` 找到三个 `updateEC-service.sh` 变体，第 56 行全是：

```bash
nohup "$(realpath "$APP_PATH")" > "$(realpath "$LOG_FILE")" 2>&1 &
```

**没有任何 `su` / `runuser` / `setuid` / `sudo -u`。** 加上 unit 的 `User=root` ⇒ **01 进程以 root 运行**。

**入口判死（档 D）。** 这一轮纠正了 R64 的一个错误：R64 用 `https://121.196.103.96/api/get/projects` 得到 nginx 404，判"443 没反代到 01"——**漏了 Host 头**。nginx 按 `server_name` 分 vhost，IP 直连落 default server，404 是预期行为。

带上正确 Host 之后（`ecupdate.xiuta.cn` → `121.196.103.96`）：

| 请求 | 结果 | 含义 |
|---|---|---|
| `GET /api/check/update?project=momonew&version=0.0.0` | **200** `application/json` 329 B | 应用在这个 vhost 上，公网可达 |
| `GET /api/download/momonew/latest` | **200** `octet-stream` 3,363,524 B，magic `IEC2` | 下载通 |
| `GET /api/get/projects` | **403** 146 B `text/html` nginx | **nginx 层挡住** |
| `POST /api/upload/file`（空体） | **403** 146 B nginx | **写入原语不可达** |
| `POST /api/version/switch`（无令牌） | **403** 146 B nginx | 管理接口不可达 |

⇒ nginx 只放行了 `check_update` 与 `download` 两个**只读、面向客户端**的路径，其余全部 403。

**所以 C-1 的完整状态是：**

| 环 | 结论 | 档 |
|---|---|---|
| ① 未认证写入 | 修前成立，**但公网不可达**（nginx 403） | A + **D** |
| ② `/etc/logrotate.d/x.y.iec` 落点 | 成立 | A |
| ③ logrotate 读目录所有文件 | 成立（`defTabooExts` 无 `.iec`） | A |
| ④ 属主门 | **通过**（01 是 root，写出 0644 root 文件） | **A**（原 C/U） |
| ⑤ `postrotate` 以 root 执行 | 成立（写 `su` 也不降权） | A |

**闭环 0 条，但这次是"进不去"而不是"写不进"** —— 和 R64 的结论方向一致，理由换了一个更硬的那个（nginx 403，D 档，不再依赖未知量）。

---

## 三、新增发现

| 编号 | 严重度 | 内容 |
|---|---|---|
| V-65-01 | 中 | 01 的 7 个 `project` 穿越入口（`check_update` 只是其中之一），含 2 个**写**入口（`switch_version` / `set_project_status` 会把 `config.name` 当路径写盘） |
| V-65-02 | 低 | 01 在 `ProjectConfigError::InvalidName` 上原本会退化成 500；已改成 404（`error.rs` + `cleanup_versions` 补 NotFound 分支） |
| V-65-03 | 中 | 02 的 `deploy.sh` 用 `pm2 start ... --watch`，且 `chown -R $USER`；若以 root 部署，改 `api/server.js` 即触发 root 重启执行。**02 未部署，条件性** |
| V-65-04 | 信息 | 生产 443 的访问控制**不在应用层，在 nginx 的 location 白名单**。这是当前唯一在起作用的边界，但它不在仓库里、没人维护、也没有测试 |

---

## 四、补丁状态：一个都没合

`compare/d00348e...da255f1` → `ahead_by 1` / `total_commits 1` / **13 个文件，全部是 `r62/*.md` 文档，零源码变更**。

也就是说：

> HEAD 的源码 ≡ 审计基线 `d00348e` 的源码 ⇒ **R63 的 16 条 + R64 的 5 条，一条都没修**。

这不是推测，是 git tree 内容寻址的直接结果 —— 没有路径落在 `01_*` / `03_*` 下，这些路径的 blob SHA 必然逐个相同。

补丁涉及 **24 个文件**（4 新增 + 20 修改），逐文件改前/改后 SHA-256 见 `R65_04` §2。
拿你的检出跑同一条命令，落在"改前"列说明**修复没进你的树**。

R63/R64 两轮都卡在同一个地方：本机无 `gh`、无 `GITHUB_TOKEN`、`git credential fill` 被沙箱拦。
`harness/r64/push_r64.sh` 已写好并演练过（25 文件 / 4,286 插入 / 分支 `r64-patch-delivery`），**卡 token**。

---

## 五、交付物

```
Desktop/R65/
├── R65_00_SUMMARY.md          本文件
├── R65_01_PROJECT_NAME.md     19 个调用点清点 + 汇点修法 + 兼容性
├── R65_02_03_AUTH.md          29 个 handler 矩阵 + hoop + CORS + 监听/反代关系
├── R65_03_ROOT_CONSUMERS.md   M1 闭合 + 非 logrotate 消费者搜索
├── R65_04_PATCH_STATUS.md     补丁 vs HEAD 逐文件比对（24 文件哈希 + 可应用性实测）
├── R65_05_UNKNOWN.md          未执行/未审/不可达
├── patch/
│   ├── R65_PATCH_01_full.diff   基线 → R65 全量（12 文件 = 10 改 + 2 新增）  40,924 B
│   ├── R65_PATCH_03_full.diff   基线 → R65 全量（12 文件 = 10 改 + 2 新增）  36,582 B
│   ├── R65_INCR_01.diff         仅 R65 增量（4 文件）                        7,270 B
│   └── R65_INCR_03.diff         仅 R65 增量（1 文件）                        4,999 B
├── evidence/                  10 份原始文件（9 日志 + 复原的探测脚本）
└── SHA256SUMS.txt             全部 20 个交付文件的哈希
```

`*_full.diff` 直接打在**当前 HEAD 的源码**上（因为补丁从未提交）；`*_INCR_*.diff` 打在 **R63 补丁之上**。

**四个补丁全部实测过 `git apply --check`**，并且 `*_full` 应用后的树与"实际编译、实际跑测试"的树
**逐文件 SHA-256 完全相同（01: 76/76，03: 36/36，零差异）**。详见 `R65_04` §4。

⚠ 打补丁前先看 `R65_04` §4.3：**Windows 的 CRLF 检出会让 `git apply` 报"patch does not apply"**，
那不是补丁坏了，是行尾。补丁是 LF 口径的。

---

## 六、一句话

补丁能编译、能跑、29 个接口全测过；root 链的五环里有四环是通的，唯一断的那一环是 nginx 的一个 403 —— 而这个 403 不在代码里，不在仓库里，也没有任何测试守着它。

**并且这些修复一条都没进仓库。** 现在仓库里的 `da255f1` 和审计时的 `d00348e` 在源码上没有任何区别 —— 补丁在桌面上，不在分支上。
