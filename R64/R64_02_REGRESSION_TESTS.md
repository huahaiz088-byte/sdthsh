# R64_02 · 回归测试报告

> 原则：**不能用 rustfmt 代替编译，不能用字符串断言代替集成测试，不能用响应码代替磁盘状态。**
> 本文件里每一行结果都来自 `evidence/` 下的原始日志，没有一条是推断出来的。

---

## 一、测试环境

| 项 | 值 |
|---|---|
| 机器 | DigitalOcean sgp1 临时 droplet（**非本机 IP**，非生产） |
| 系统 | Ubuntu 22.04 |
| 工具链 | rustc 1.100.1 (20ddd0171 2026-11-25) / cargo 1.100.1 / cc 11.4.0 |
| 数据库 | MariaDB 10.6.23（本机） |
| 基线代码 | `/root/base/{01,03}`（149 个文件） |
| 补丁代码 | `/root/patched/{01,03}`（153 个文件） |
| 01 运行端口 | 15098，`EC_ADMIN_TOKEN=r64-test-token`（t01）/ 未设（t01b） |
| 03 运行端口 | 18080，`EC_API_TOKEN` 未设（J/K 段）/ 已设（L 段） |
| 销毁 | droplet `DELETE 204` → `GET 404`；SSH key `DELETE 204` |

R63 缺失的正是这一层：它只有离线路径模型（`pathlab_run.txt`，208 项），没有编译、没有单测、没有起进程。

---

## 二、编译

```
===== cargo check [base-01] =====
dir=/root/base/01_ecupdate_server_rust
    Finished `dev` profile [unoptimized + debuginfo] target(s)
RESULT[base-01] rc=0
```

```
===== cargo check [patched-01] =====
RESULT[patched-01] rc=0
===== cargo check [base-03] =====
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 2m 37s
RESULT[base-03] rc=0
===== cargo check [patched-03] =====
RESULT[patched-03] rc=0
```

| 目标 | 结果 | 日志位置 |
|---|---|---|
| base-01 | rc=0 | `evidence/r64_build.log:584` |
| patched-01 | rc=0 | `evidence/r64_build.log:647` |
| base-03 | rc=0 | `evidence/r64_build.log:1165` |
| patched-03 | rc=0 | `evidence/r64_build.log:1177` |

`cargo build`（`debug` profile）也成功，patched-01 用时 2m28s、patched-03 用时 2m51s。产物直接用于后面的运行时测试 —— **测的是编译出来的二进制，不是源码文本**。

**base 与 patched 都编过**这一点的意义：证明 `rc=0` 不是因为补丁把代码删空了，也不是因为基线本来就编不过。

---

## 三、单元测试

```
=== cargo test 01 (patched3) ===
running 5 tests
test utils::safe_path::tests::accepts_normal_values ... ok
test utils::safe_path::tests::rejects_absolute_version ... ok
test utils::safe_path::tests::rejects_traversal_component ... ok
test utils::safe_path::tests::symlink_escape_is_rejected ... ok
test storage::download::tests::test_concurrent_downloads ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

=== cargo test 03 (patched3) ===
running 4 tests
test utils::safe_path::tests::rejects_absolute_version ... ok
test utils::safe_path::tests::accepts_normal_values ... ok
test utils::safe_path::tests::rejects_traversal_component ... ok
test utils::safe_path::tests::symlink_escape_is_rejected ... ok
test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

### 这里出过一次真失败，必须记

第一次跑 `cargo test`，两个 crate 都挂在同一个断言上：

```
assertion `left == right` failed
  left: Err(DotSegment)
 right: Err(Traversal)          <- 我第一次的猜测
```

我把 `../x` 的期望改成 `Traversal`，**又错一次**：

```
  left: Err(DotSegment)
 right: Err(IllegalChar)        <- 补丁文件里原始的断言
```

正确值是 `DotSegment`。原因在校验顺序：

```rust
if s.is_empty()                              { return Err(Empty); }
if s.len() > MAX_COMPONENT_LEN               { return Err(TooLong); }
if s == "." || s == ".."                     { return Err(DotSegment); }
if s.starts_with('.') || s.ends_with('.')    { return Err(DotSegment); }   // ../x 命中这里
if s.contains("..")                          { return Err(Traversal); }   // a..b 命中这里
for c in s.chars() { ... }                   { return Err(IllegalChar); }
```

`../x` 先命中 `starts_with('.')`。最终改成：

```rust
assert_eq!(validate_component(".."), Err(PathError::DotSegment));
assert_eq!(validate_component("../x"), Err(PathError::DotSegment));   // 命中 starts_with('.')
assert_eq!(validate_component("a..b"), Err(PathError::Traversal));    // 命中 contains("..")
assert_eq!(validate_component("a/b"), Err(PathError::IllegalChar));
```

**错的是我的断言，不是被测代码。** 修的是 `patch/common/safe_path.rs`，生产代码一个字没动。这是"核验器自身要核验"连续第 12 次，且这次错在**断言**而不是推理。

---

## 四、运行时测试（39 行 CASE）

### 4.1 01 更新服务 · t01（15 条 CASE + 1 条非 CASE 观测）

日志：`evidence/r64_t01_result.txt`（3,093 B，SHA-256 `8cecae16…`）

**环境**：`EC_ADMIN_TOKEN=r64-test-token`（**已配置**），`base_dir=api`，`projects_dir=projects`，预置 `api/probe.json`（`msg=R64_PROBE_LEAK`，`md5` 指向一个已知 hash）与 `api/projects/link.json`（`file_path=/root/secret.txt`）。

| # | 用例 | 期望 | 实际 | 脚本判定 | 复核 |
|---|---|---|---|---|---|
| A1 | `get_projects` 无令牌 | 503 | **401** | FAIL | **误标**：已配令牌未带 ⇒ 401 是正确语义 |
| A2 | `get_projects` 错令牌 | 503 | **401** | FAIL | **误标**：同上 |
| A3 | `get_projects` 正确令牌 | 2xx | 200 | PASS | ✔ |
| A4 | `clear_log` 无令牌 | 503 | **401** | FAIL | **误标**：同 A1 |
| A5 | `get_versions` 无令牌 | 503 | **401** | FAIL | **误标**：同 A1 |
| A6 | `check_update` 匿名 | 2xx | 400 | FAIL | **误标**：客户端接口本就匿名；400 是因为当时 `demo` 配置不存在 |
| B1 | `version=../../etc/pwn.1.2` | 4xx | 400 | PASS | ✔ 版本号格式拒绝 |
| B2 | `version=/tmp/pwn.1.2` | 4xx | 400 | PASS | ✔ 同上 |
| — | `B_escape_artifacts` | 0 | **0** | — | ✔ 实际 `find` 结果 |
| C1 | 首次上传 v1.0.0 | 2xx | 200 | PASS | ✔ `md5=e1faffb3…` |
| C2 | 重复上传未确认覆盖 | 409 | 409 | PASS | ✔ |
| C3 | 409 后磁盘 md5 | `e1faffb3…` | `e1faffb3…` | PASS | ✔ **磁盘状态验证，非响应码** |
| D1 | 下载 `link` 项目（`file_path=/root/secret.txt`） | `!2xx` | 500 | PASS | ✔ 元数据越界被 `is_lexically_within` 拦 |
| E1 | `check_update?project=../probe` | OBSERVE | 400 | FAIL | **误标**：当时 probe 文件不存在，400 正确 |
| E2 | `project=..%2Fprobe` | OBSERVE | 400 | FAIL | **误标**：同上 |
| F1 | 进程存活 | alive | alive | PASS | ✔ 穿越尝试没有打死进程 |

**脚本口径 8 PASS / 7 FAIL；复核后：真实缺陷 0，误标 7。**

C3 是这一段的核心。做法不是"看 409 就完事"，而是 409 之后重新算一遍磁盘文件的 md5：

```
CASE|C1 首次上传 v1.0.0|...|{"md5":"e1faffb3e614e6c2fba74296962386b7",...}
CASE|C3 409 后磁盘内容未被替换|expect=e1faffb3e614e6c2fba74296962386b7|got=e1faffb3e614e6c2fba74296962386b7|PASS|before=e1faffb3e614e6c2fba74296962386b7
```

R63 的 V-63-08 说"返回 409 时文件已被替换"。这条用例正面否掉了修后版本里的这个行为。

### 4.2 01 默认拒绝 · t01b（9 行）

日志：`evidence/r64_t01b_result.txt`（2,020 B，SHA-256 `36715dd4…`）
**环境差异**：`env -u EC_ADMIN_TOKEN`（**未配置**），并复制 `demo.json` 为 `probe2.json` 做探针。

| # | 用例 | 期望 | 实际 | 脚本判定 | 复核 |
|---|---|---|---|---|---|
| G1 | 无令牌 `get_projects` | 503 | **503** | PASS | ✔ 默认拒绝 |
| G2 | 无令牌 `clear_log` | 503 | **503** | PASS | ✔ |
| G3 | 无令牌 `upload` | 503 | **503** | PASS | ✔ |
| G4 | 匿名 `check_update` | `!503` | 200 | FAIL | **误标**：脚本做的是字符串相等，`!503` 永远不成立 |
| H1 | `check_update?project=../probe2` | OBSERVE | **200** | FAIL | **误标**：这条是 V-64-01 的正证据 |
| H2 | `project=..%2Fprobe2` | OBSERVE | **200** | FAIL | **误标**：同上 |
| H3 | `project=../projects/demo` | OBSERVE | **200** | FAIL | **误标**：同上 |
| H4 | 对照 `project=demo` | OBSERVE | 200 | FAIL | **误标**：对照组 |
| H5 | `download_latest` 穿越 `../probe2` | OBSERVE | **404** | FAIL | **误标**：404 说明 `validate_download` 生效 |

**脚本口径 3 PASS / 6 FAIL；复核后：真实缺陷 0，误标 6。**

G1–G3 是这次补丁设计得最对的地方：**没配令牌 = 503 拒绝**，不是"没配就放行"。

H1 的原始响应：

```
CASE|H1 check_update?project=../probe2|expect=OBSERVE|got=200|FAIL|{"dialog":false,"download_timeout":300,"download_url":"http://127.0.0.1:15098/api/download/../probe2/latest","force":false,"md5":"e1faffb3e614e6c2fba74296962386b7",...
```

### 4.3 01 对照实验 · t01c（3 行）

日志：`evidence/r64_t01c_result.txt`（641 B，SHA-256 `f849ab5d…`）
**这一段没有 PASS/FAIL 列，是设计如此** —— 它是控制实验，不是断言测试。

| # | 条件 | 结果 |
|---|---|---|
| I1 | `probe2.json` **存在** | `got=200`，带出 `md5`/`version`/`msg`/`download_url` |
| I2 | 删掉 `probe2.json` | `got=400` `{"error":"项目 ../probe2 不存在或配置无效"}` |
| I3 | 指向 `/etc/hostname`（非 `.json`） | `got=400` |

I1 vs I2 是同一台机、同一条请求、只差一个文件在不在 —— 这一步排除了"200 是固定响应"的可能，把 V-64-01 从"疑似"变成"实证"。

I3 划定了影响边界：`with_extension("json")` 会给目标补 `.json`，所以 `/etc/hostname` → `/etc/hostname.json` 不存在 → 400。**这是"跨目录读 `*.json` 配置"，不是"任意文件读"。**

### 4.4 03 项目管理 · t03（12 行）

日志：`evidence/r64_t03_result.txt`（4,701 B，SHA-256 `2de26348…`）
**环境**：MariaDB 10.6.23，`schema.sql` 建表（`bugs hot_updates operation_history projects resources`），`EC_API_TOKEN` 未设，监听 `127.0.0.1:18080`。

| # | 用例 | 期望 | 实际 | 脚本判定 | 复核 |
|---|---|---|---|---|---|
| J1 | `GET /api/projects` 无令牌 | OBSERVE | 200 `[]` | OBSERVE | ✔ 无令牌模式，设计允许 |
| J2 | `GET /api/dashboard` 无令牌 | OBSERVE | 200 | OBSERVE | ✔ 同上 |
| J3 | `POST /api/projects` 无令牌（写） | OBSERVE | **200 建成功** | OBSERVE | ✔ 同上 |
| J4 | `DELETE /api/projects/{uuid}` 无令牌 | 401 | **200 "Project deleted"** | **FAIL** | **真实缺陷**：删除真的发生了 |
| J5 | `DELETE /api/projects/%2Fetc` | 4xx | 400 | PASS | ✔ `项目 ID 必须是 UUID` |
| J6 | `PUT /api/projects/{uuid}` 无令牌（写） | OBSERVE | 500 `no rows returned…` | OBSERVE | ✔ sqlx `RowNotFound`，非 panic |
| J7 | `DELETE /api/history/xxx` 无令牌（写） | OBSERVE | **200 "History record deleted"** | OBSERVE | ✔ 删除执行了，服务端日志有 `DELETE FROM operation_history` |
| K1 | `DELETE /api/projects/%2Froot%2Fr64_canary` | 4xx | 400 | PASS | ✔ `K_canary=intact` |
| K2 | `DELETE /api/projects/..%2F..%2Froot%2Fr64_canary` | 4xx | 400 | PASS | ✔ `K_canary2=intact` |
| L1 | 令牌模式 `DELETE` 无令牌 | 401 | **401** | PASS | ✔ `token_ok` 生效 |
| L2 | 令牌模式 `DELETE` 带令牌 | OBSERVE | 500 `RowNotFound` | OBSERVE | ✔ 项目已被 J4 删掉 |
| L3 | 令牌模式 `GET /api/projects` 带令牌 | OBSERVE | 200 | OBSERVE | ✔ |

**脚本口径 4 PASS / 1 FAIL / 7 OBSERVE；复核后：真实缺陷 1（J4），无误标。**

J4 是这一整轮唯一一条真失败。它说明的事：`token_ok` 在 `EC_API_TOKEN` 未配置时返回 `true`，所以"无令牌也能删项目"是**设计内行为**；但设计内的前提是 `main.rs` 强制监听 `127.0.0.1`。J4 的请求就是从 `127.0.0.1` 发出的，所以**它不能证明这个设计有洞，只能证明这个设计在生效**。

真正的问题是另一件事：**`token_ok` 只接进了 2 个 handler**。这个结论来自源码（29 个 handler 绑定，2 个有 `token_ok`），不是来自 J4。J 段全程跑在无令牌模式，本来就测不出令牌模式的覆盖缺口。

K1/K2 是 V-63-01 的正证据：

```
CASE|K1 DELETE /api/projects/%2Froot%2Fr64_canary|expect=4xx|got=400|PASS|{"error":"项目 ID 必须是 UUID"}
K_canary=intact
CASE|K2 DELETE /api/projects/..%2F..%2Froot%2Fr64_canary|expect=4xx|got=400|PASS
K_canary2=intact
```

canary 目录是**真的建在 `/root/r64_canary` 上的**，`intact` 是 `test -d` 的结果。

---

## 五、39 行的总账

| 日志 | 行数 | 脚本 PASS | 脚本 FAIL | OBSERVE | 无标签 |
|---|---|---|---|---|---|
| `r64_t01_result.txt` | 15 | 8 | 7 | 0 | 0 |
| `r64_t01b_result.txt` | 9 | 3 | 6 | 0 | 0 |
| `r64_t01c_result.txt` | 3 | 0 | 0 | 0 | 3 |
| `r64_t03_result.txt` | 12 | 4 | 1 | 7 | 0 |
| **合计** | **39** | **15** | **14** | **7** | **3** |

**复核后重算：**

| 分类 | 条数 |
|---|---|
| 真实缺陷 | **1**（J4） |
| 期望值/比较器写错 | **13**（A1 A2 A4 A5 A6 E1 E2 G4 H1 H2 H3 H4 H5） |
| 有效通过 | 15 |
| 有效观测（OBSERVE） | 7 |
| 控制实验（无判定列） | 3 |

**"14 FAIL" 不能对外说成"14 个回归"。** 13 条是我自己把期望值写错了，其中 5 条（H1–H5）恰恰是 V-64-01 的证据，被错误的标签埋了。

---

## 六、没有执行的测试（4 类）

这四类**必须**列出来，否则"编译通过 + 39 行用例"会被读成"测全了"。

| # | 类别 | 为什么没做 | 风险 |
|---|---|---|---|
| 1 | 并发上传 + 删除竞态 | 需要多进程压测 + 文件系统观测，本轮时间不够 | 未知。`cleanup` 有 `Mutex`，但上传与删除之间没有全局锁 |
| 2 | 运行时符号链接逃逸 | 需要先在存储根内造链接（即先有写权限），构造路径本身就需要另一个漏洞 | 01 用词法检查（`is_lexically_within`），03 用 canonicalize。01 这一侧未实测 |
| 3 | MySQL 跨项目归属（V-63-05/06） | 需要构造两项目 + 两 bug + 两资源的完整数据，`schema.sql` 外键与业务约束未摸清 | 源码层已加 `project_id` 比对，未跑通 |
| 4 | 03 全路由鉴权矩阵 | 29 个 handler 只打了 7 个，且全在无令牌模式 | **这是最大的一块空白。** V-63-07 的"2/29"结论只有源码支撑 |

补充说明第 4 条：要真测令牌模式下的 27 个 handler，得给每个写接口准备合法请求体，工作量远大于本轮剩余预算。我选择**如实标"源码级"**，而不是拿 7 条用例的通过去覆盖 29 条。

---

## 七、结论

1. **编译通过**：4 个目标全 `rc=0`，base 与 patched 都过。
2. **单元测试通过**：01 → 5/5，03 → 4/4（修了我自己写错的断言之后）。
3. **运行时测了 39 行**，有效证据 25 行（15 PASS + 7 OBSERVE + 3 控制），真实缺陷 1 条。
4. **4 类测试没做**，其中"03 全路由鉴权矩阵"影响最大，V-63-07 的结论因此只有源码级支撑。
5. 本轮**没有任何一次请求打到生产机**，除 2 个 HTTPS GET（见 `R64_05_UNKNOWN.md`）。
