# R65_04 · 补丁状态：审查通过的补丁 vs 正式源码提交

> 任务原文：「将审查通过的补丁与正式源码提交逐文件比对，明确哪些问题仍然存在于当前版本。」
>
> 结论一句话：**一个都没合。** HEAD 上 16 条 R63 缺陷、V-64-01、V-64-02 全部原样存在，
> 补丁只在本地工作树里。原因不是补丁有问题，是**没人推送过**（R63/R64 两轮的推送都卡在 token）。

---

## 一、HEAD 与审计基线的比对（git 级事实，不是推测）

| 项 | 值 |
|---|---|
| 审计基线 | `d00348e512bd8eb12716bf3e051fcd04a099c0d9` · 2026-12-11T10:31:29Z · "Add files via upload" |
| 当前 HEAD | `da255f1f8f96d1212f8416139ecb0ee72dd54d34` · 2026-12-11T11:29:38Z · "Add files via upload" |
| compare | `status=ahead` · `ahead_by=1` · `behind_by=0` · `total_commits=1` |
| 变更文件数 | **13** |
| 其中源码文件 | **0** |

13 个文件全部 `status=added`，全部落在 `r62/` 下：

```
r62/R62_00_执行摘要_根链判定.md            +114
r62/R62_01_复核台账_A到L.md                +204
r62/R62_02_F62-01_未认证任意文件写.md       +213
r62/R62_03_权限边界与链图.md                +158
r62/R62_04_证据缺口与收口动作.md            +118
r62/R62_05_反证复核与纠错台账.md            +354
r62/R62_REPO_MANIFEST.json                 +957
r62/R62_VERIFY.py                          +238
r62/SHA256SUMS.txt                          +12
r62/_sync_and_hash.py                       +50
r62/raw/r62_grep.sh                         +15
r62/raw/r62_path_semantics_probe.request.json   +2
r62/raw/r62_path_semantics_probe.response.json  +1
```

`01_ecupdate_server_rust/`、`02_*`、`03_easyclick_project_mgmt/`、`04_deployment_config/`
**一个文件都没进这次提交**。这 13 个文件是我 R62 轮的审计文档，被当成"上传文件"提交了。

### 为什么这条结论可以直接用

git 的 tree 是内容寻址的：如果 compare 说两个 commit 之间没有任何路径落在 `01_*` / `03_*` 下，
那么这两个 commit 里这些路径的 blob SHA 必然逐个相同。所以

> **HEAD 的源码 ≡ 审计基线 `d00348e` 的源码 ≡ 我本地 `base-01` / `base-03` 的源码**

不需要重新下载 6 MB tarball 再逐个哈希 —— 那样只是把同一件事重算一遍。
（唯一要注意的是**行尾**：Windows 检出是 CRLF，git 存的是 LF。见第四节。）

---

## 二、补丁涉及 24 个文件：4 新增 + 20 修改

哈希为 **LF 归一后**的 SHA-256 前 16 位（`sha256(data.replace(b"\r\n", b"\n"))`）。
用途：拿你自己的检出文件跑同一条命令，落在"改前"列说明**修复没进你的树**，落在"改后"列说明进了。

### 2.1 `01_ecupdate_server_rust`（12 个文件，`R65_PATCH_01_full.diff`）

| 文件（相对 `01_ecupdate_server_rust/`） | 增/删 | 改前 | 改后 |
|---|---|---|---|
| `src/main.rs` | +3 / −5 | `f99307ca47a5a6d7` | `b2d926144fca418f` |
| `src/server.rs` | +94 / −2 | `d562323a8934e3be` | `11c5ee8c4c919325` |
| `src/storage/download/validator.rs` | +32 / −1 | `196fd68d2b59a817` | `f607c59308f3615f` |
| `src/storage/meta/project.rs` | +30 / −4 | `d7c9a89e0f3f0b17` | `146753c600f4165b` |
| `src/storage/upload/mod.rs` | +4 / −0 | `ccdc2d9d0240c747` | `b100a096db6d89f8` |
| `src/storage/upload/processor.rs` | +20 / −6 | `9c1f9e266b777076` | `2467cc2ba1600d66` |
| `src/storage/upload/validator.rs` | +7 / −2 | `6572ed6320127e2d` | `55703fe709c442c3` |
| `src/storage/version/error.rs` | +8 / −0 | `0f717d06fe7e5821` | `a7bc8e96ba9539c7` |
| `src/storage/version/manager.rs` | +22 / −2 | `555ccbc42c6036e7` | `7a9d56ab16bb37cb` |
| `src/utils/mod.rs` | +2 / −0 | `b8f1ade9840541c1` | `46a1ebbce99b216e` |
| `src/utils/auth.rs` | **新增** | — | `976b9d8ceb4fe76c` |
| `src/utils/safe_path.rs` | **新增** | — | `0c69f19159ebd665` |

### 2.2 `03_easyclick_project_mgmt/backend`（12 个文件，`R65_PATCH_03_full.diff`）

| 文件（相对 `backend/`） | 增/删 | 改前 | 改后 |
|---|---|---|---|
| `src/main.rs` | +99 / −6 | `edc19f12c4aa18ac` | `eb74f2149ef4c717` |
| `src/handlers/bugs.rs` | +7 / −1 | `92ecbbb93a8f183e` | `2710a033a8a5f86f` |
| `src/handlers/projects.rs` | +14 / −1 | `64da048f3b3b7f0c` | `91d89f94638b0a84` |
| `src/handlers/resources.rs` | +30 / −3 | `a84da1329a181a6d` | `12a62d0026cbd111` |
| `src/services/bug.rs` | +3 / −1 | `f51dc715e9abed81` | `7da11700911cf869` |
| `src/services/hot_update.rs` | +5 / −1 | `2f8ac286217fc0f0` | `2bd9b6d99c8eb4b4` |
| `src/services/project.rs` | +30 / −5 | `6b95f8462b7fdec8` | `6c93a4393d7de9ad` |
| `src/services/resource.rs` | +10 / −1 | `7032dc839d250a02` | `987ffbe6fb6e2bd8` |
| `src/utils/mod.rs` | +10 / −0 | `8fe726fa47d0a48b` | `480089912094bfa2` |
| `src/utils/paths.rs` | +63 / −31 | `75f9cbdf3b8bcd59` | `0e2e020b334f974e` |
| `src/utils/auth.rs` | **新增** | — | `38cabbb128ba4085` |
| `src/utils/safe_path.rs` | **新增** | — | `0c69f19159ebd665` |

注意最后一行：`safe_path.rs` 在两个项目里**是同一个文件**（哈希 `0c69f19159ebd665`）。
两个项目各复制一份，不做跨仓共享 —— 因为它们是两个独立的 Cargo 工程，没有 workspace 关系，
共享要额外建 crate。重复 200 行换来"任何一边单独部署都自包含"，值得。

### 2.3 覆盖面

| 项目 | `.rs` 文件 | 改前代码行 | 改后代码行 | 补丁触碰 |
|---|---|---|---|---|
| 01 | 31 | 5,067 | 5,643 | 12 |
| 03 | 30 | 3,152 | 3,722 | 12 |

---

## 三、R63 的 16 条 + R64 的 5 条在 HEAD 的现状

因为第一节已证 HEAD 源码 ≡ 审计基线，下表"HEAD 是否已修"一列**全部为否**，
不逐条去 GitHub 上点开看。第二列是判断依据（哪一行是缺陷点），第三列是补丁里的对应位置。

先列 R63 的 16 条（补丁直接针对的对象）：

| 编号 | 等级 | 缺陷点（改前行号） | 补丁修在哪 | HEAD 已修 |
|---|---|---|---|---|
| V-63-01 | 严重 | 03 `services/project.rs:132-150` `remove_dir_all` | 三道闸门：`validate_uuid` → DB 命中 → `ensure_within_root` | ❌ |
| V-63-02 | 低 | 03 `services/resource.rs:31-50` 文件名直接 join | `validate_component(&file_name)`，双层 | ❌ |
| V-63-03 | 高 | 03 `services/hot_update.rs:86-101` `{}.iec` 拼接 | `update_file` 内校验 + `ensure_within_root` | ❌ |
| V-63-04 | 中 | 03 `handlers/*` 53 处 `.unwrap()` | **未修**（见第五节） | ❌ |
| V-63-05 | 中 | 03 `handlers/bugs.rs:256` 丢弃 `project_id` | 校验 bug 归属项目 | ❌ |
| V-63-06 | 中 | 03 `handlers/resources.rs:140` 同上 | 校验 resource 归属项目 | ❌ |
| V-63-07 | 高 | 03 零认证 + CORS `*` + 可配 `0.0.0.0` | `api` 路由挂 `auth_hoop`（覆盖 29/29）+ CORS 白名单 | ❌ |
| V-63-08 | 高 | 01 `upload/processor.rs:86-124` 先写盘后判 409 | 覆盖确认前移到写盘之前 | ❌ |
| V-63-09 | 严重 | 01 `upload/processor.rs:86-88` `{}.iec` 绝对路径 | `is_semver_version` + `ensure_within_root` | ❌ |
| V-63-10 | 高 | 01 `version/manager.rs:493-500` `keep-1` 下溢 | `keep == 0` 提前拒 | ❌ |
| V-63-11 | 高 | 01 `download/validator.rs:87` 读 `["md5"]`（实际键是 `file_hash`） | 改读 `file_hash` + 兼容旧键 | ❌ |
| V-63-12 | 中 | 01 `main.rs:74-78` `/server.log` 零认证读写 | 路由删除 | ❌ |
| V-63-13 | 中 | 01 `server.rs:977` `format!("{}.json", project)` | `ProjectConfig::config_path` 统一校验 | ❌ |
| V-63-14 | 低 | 01 `version/manager.rs:448-470` 未校验项目名 | 同一道闸门 | ❌ |
| V-63-15 | 中 | `with_extension` 吃尾点 ⇒ `a` / `a.` 撞名 | 写入侧校验；**读取侧仍撞**（见第五节） | ⚠ 部分 |
| V-63-16 | 高 | 01 `server.rs` 12 个管理端点零认证 | `EC_ADMIN_TOKEN`，未配置即 503（默认拒绝） | ❌ |

再列 R64 的 5 条：

| 编号 | 等级 | 内容 | 补丁里修了吗 | HEAD 已修 |
|---|---|---|---|---|
| V-64-01 | 中 | 01 `server.rs:291` `check_update` 同型穿越 | ✅ R65 在函数入口显式拦 + 收口到 `config_path` | ❌ |
| V-64-02 | 高 | 03 `token_ok` 只进 2/29 handler | ✅ hoop 覆盖 29/29 | ❌ |
| V-64-03 | 中 | 01 V-63-11 修法引入的兼容回归（`file_hash` 缺失即拒） | ❌ 仍在（见第五节） | ❌ |
| V-64-04 | 低 | 01 用词法检查、03 用 `canonicalize` | ❌ 仍在（R65 沿用词法，见第五节） | ❌ |
| V-64-05 | 低 | 03 剩余 `.unwrap()` 可单请求 panic | ⚠ 53 → 51，只消了 2 处 | ❌ |

`V-63-15` 标 ⚠ 是因为 R63 只堵了写入侧（`save` 前校验），读取侧
`load("a.")` 仍会打开 `a.json` —— 这是**兼容性取舍**，不是遗漏：
改了会让存量 `a.` 项目读不到。要彻底修需要加一次数据迁移，见第五节。

---

## 四、补丁可应用性：本轮实测

不是"应该能应用"，是**跑过了**。

### 4.1 方法

```
verify2/                      ← 从 base-01 / base-03 复制，逐文件 CRLF→LF 归一
  git init && git add -A && git commit
  git apply --check -p1 R65_PATCH_01_full.diff   → 通过
  git apply --check -p1 R65_PATCH_03_full.diff   → 通过
  git apply -p1 两个补丁
  → 与 work/patch-01 / work/patch-03 逐文件 SHA-256 比对
```

### 4.2 结果

```
[01] LF-normalized: same 76 diff 0 only 0
[03] LF-normalized: same 36 diff 0 only 0
```

**76/76 与 36/36 字节完全相同，零差异。** 也就是说：

> 交付的 `R65_PATCH_01_full.diff` / `R65_PATCH_03_full.diff` 打出来的树，
> 就是本轮实际编译、实际跑过 `cargo test`、实际起服务跑过 48 条运行时用例的那棵树。
> 不存在"报告里的代码"和"补丁里的代码"是两份东西。

增量补丁同样验过：`R65_INCR_01.diff` / `R65_INCR_03.diff` 在 `r63-01` / `r63-03` 树上
`git apply --check` 通过。**四个补丁都能用。**

### 4.3 一个必须写进交付说明的坑：CRLF

第一次跑 `git apply --check` 时，01 的 **10 个文件全部报 `patch does not apply`**：

```
error: patch failed: 01_ecupdate_server_rust/src/main.rs:71
error: 01_ecupdate_server_rust/src/main.rs: patch does not apply
...（10 个文件，同一个错）
```

**不是补丁坏了，是行尾不对。** 实测：

```
work/base-01/src/main.rs     5226 bytes  CRLF 128  LF 128   → CRLF
work/patch-01/src/main.rs    5172 bytes  CRLF   0  LF 126   → LF
R65_PATCH_01_full.diff      40924 bytes  CRLF   0  LF 938   → LF
```

Windows 上解压出来的源码是 CRLF，`git diff` 生成的是 LF。直接对 CRLF 工作树 `git apply`
必然全挂 —— 而且报错信息是"patch does not apply"，**看不出是行尾问题**，很容易误判成补丁失效。

正确做法，二选一：

```bash
# A. 在 git 检出里打（推荐，git 自己处理行尾）
git config core.autocrlf false && git config core.eol lf
git clone <repo> && cd <repo>
git apply -p1 /path/to/R65_PATCH_01_full.diff

# B. 对现有工作树，先归一
find 01_ecupdate_server_rust -name '*.rs' -o -name '*.toml' | xargs sed -i 's/\r$//'
git apply -p1 /path/to/R65_PATCH_01_full.diff
```

这条记进判据红线：**"patch does not apply" 不等于 "补丁无效"，先查行尾。**

---

## 五、补丁之后，还剩什么没修

R63 当时列了 6 项未修。R65 关掉 2 项（03 全路由鉴权、03 CORS `*`），**还剩 4 项**。

| # | 未修项 | 状态 | 为什么这轮不修 |
|---|---|---|---|
| 1 | 03 `handlers/` 剩 **51** 处 `.unwrap()` | 改前 53 → 改后 51 | R63 实际消掉 2 处（R64 记作 1 处，此处更正）。剩下 51 处每处都能被单请求打 panic，但 03 **没有 `[profile.release]`** ⇒ 默认 unwind ⇒ 单请求 500，不是 DoS。要修得逐个改 `?`，51 处改动会把补丁体积翻三倍，且每一处都要重跑测试。**建议单独一轮做**，不要混进安全修复里。 |
| 2 | `alpha.beta` 与 `alpha` 仍碰撞 | 未动 | 需要 `with_extension` 换掉 + 一次存量数据迁移（把 `alpha.beta.json` 改名）。改代码容易，**迁移脚本在生产上跑是不可逆操作**，必须由主上决定窗口。 |
| 3 | `check_update` 版本选择逻辑 | 未动 | R64 已标"逻辑可疑但未构造出可利用差异"。没有 PoC 就不改业务逻辑 —— 改了反而可能引入回归。 |
| 4 | `FileStorage::save_file` 的 `OpenOptions` | 未动 | 当前 `create(true).write(true)` 无 `truncate`，理论上能写出"新内容比旧内容短"的残留尾巴。但 `.iec` 文件是整体替换 + `rename`，实际不触发。列为纵深，未验证。 |

另外 R64 提出的 5 条里，有 3 条**在补丁里仍然存在**，必须写明：

| 编号 | 内容 | 在补丁里的状态 | 为什么不修 |
|---|---|---|---|
| V-64-03 | V-63-11 的修法引入兼容回归：`file_hash` 缺失即拒 + `#[serde(default)]` ⇒ 存量空值配置下载变 400 | **仍在** | 要修得先知道生产上存量 `*.json` 里 `file_hash` 的填充率。**没有生产数据就不该猜** —— 猜错的方向有两个（放宽会重新打开"校验恒失效"，收紧会打断在跑的更新）。R64 已标"条件性，未实测" |
| V-64-04 | 01 用词法检查（`is_lexically_within`），03 用 `canonicalize` | **仍在**（R65 沿用词法） | 词法检查不解析符号链接，理论上可被"存储根内的符号链接"绕过；但那需要先有写权限，属纵深。改用 `canonicalize` 会引入 TOCTOU 窗口（检查与使用之间目标可变），在**上传场景**下反而更弱。这是取舍，不是遗漏 |
| V-64-05 | 03 剩余 `.unwrap()` | **仍在**（53 → 51） | 见上表第 1 行 |

另外 R65 新增但**没修**的两条：

| 编号 | 内容 | 为什么没修 |
|---|---|---|
| V-65-03 | 02 `pm2 start ... --watch` + `chown -R $USER` | 02 项目**未部署**（仓库里无 systemd/nginx 配置，5098 端口实测不通）。改一个不跑的项目的部署脚本，收益 0、风险非 0（改错会影响未来部署）。 |
| V-65-04 | 生产边界在 nginx，不在代码/版本控制/测试里 | 这不是代码缺陷，是**运维事实**。写进报告让主上知道"哪些端点对外"由 nginx location 决定，不由 `main.rs` 决定。 |

---

## 六、合并建议

### 6.1 顺序（不要一次全合）

```
第 1 步  01 的 R65_PATCH_01_full.diff     ← 纯安全修复，5/5 测试过
第 2 步  03 的 R65_PATCH_03_full.diff     ← 纯安全修复，4/4 测试过
第 3 步  EC_API_TOKEN 上线                ← 不设这个，03 的 hoop 等于没开
第 4 步  单独一轮处理 51 处 unwrap
```

**第 3 步不能省。** 03 的 `auth_hoop` 在 `EC_API_TOKEN` 未配置时 `token_ok` 恒真、
直接放行 —— 这是为了不破坏"本地开发无令牌"的现状。但生产上如果只合代码不配令牌，
**29 个 handler 的鉴权等于没加**。此时 `main.rs` 会强制 bind `127.0.0.1`（`config.rs:57`
默认值 + `main.rs` 覆盖逻辑），所以不会裸奔在公网，但也就等于把 03 变成只能本机访问。

配令牌时同时要决定 CORS：

```bash
EC_API_TOKEN=<随机 32 字节 hex>
EC_CORS_ORIGINS=https://your.ui.example     # 不给就完全不放开跨域
# EC_ALLOW_ANONYMOUS_READ=1                 # 仅当前端确实不带令牌时
```

### 6.2 合并前必须确认的一件事

01 的管理端点从"零认证"变成"`EC_ADMIN_TOKEN` 未配置即 503"。这是**默认拒绝**，
会让现有运维脚本、宝塔面板里的调用、任何自动化**立刻全挂**。

上线前必须扫一遍：哪些东西在调 `/api/version/switch`、`/api/projects/cleanup`、
`/api/clear/log`、`/api/project/status` 这些端点。找到了就先配令牌、改调用方，再合代码。
**顺序反了就是一次生产中断。**

### 6.3 交付物

```
patch/R65_PATCH_01_full.diff   40,924 B  fb7ea2bbd239a6688eaba9d822ecaf535290a3ac4204210f60a747fb0f8b5157
patch/R65_PATCH_03_full.diff   36,582 B  7640ebc5b99693837055c42943a6bf249f97d82077332cd7905c67f0ee42be01
patch/R65_INCR_01.diff          7,270 B  204f217712076ac5b7f1b81081766586a1d6c6a81bd73e6f39f97a5a20f4308d
patch/R65_INCR_03.diff          4,999 B  1c07908cb45e22e79bdeb62ba550b323083708be303b852013389a0a68a5efd7
```

`_full` = 基线 → 修复后（**合并用这个**）。
`_INCR` = R63 修复后 → R65 修复后（**已经合过 R63 的用这个**）。

四个补丁都已在 `git apply --check` 下验证可应用（第四节）。

### 6.4 关于推送

R63 和 R64 两轮的补丁**都没进仓库**，原因同一个：本机无 `gh`、无 `GITHUB_TOKEN`、
`git credential fill` 被沙箱拦。`harness/r64/push_r64.sh` 已写好并演练过（25 文件 /
4,286 插入 / 分支 `r64-patch-delivery`），**卡在 token 这一格**。

要真正合入，给一个对 `huahaiz088-byte/jyfdtumj` 有 `contents:write` 的 token 即可。
或者主上自己 `git apply` 后提交 —— 补丁本身不依赖任何推送通道。
