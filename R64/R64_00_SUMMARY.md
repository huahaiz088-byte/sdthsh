# R64 · R63 修复补丁独立复核与完整攻击链继续审查

- 对象：`github.com/huahaiz088-byte/jyfdtumj` @ `d00348e`（R63 审计快照）
- 授权口径：源码审计 + 离线编译 + 隔离环境运行时测试；生产目标 `121.196.103.96` 只做 2 个 HTTPS GET
- 生产请求数：**2**（控制组 `/`、探针组 `/api/get/projects`），0 写请求，0 次登录，**累计成功登录 0**
- 隔离环境：DigitalOcean sgp1 临时 droplet（Ubuntu 22.04 / rustc 1.100.1 / MariaDB 10.6.23），用后已销毁（`DELETE 204` → `GET 404`，SSH key `DELETE 204`）
- 本机出口 IP 未参与任何对目标机的请求

---

## 一、五个必答问题

### Q1 · 16 条修复里真正有效多少条

**13 条完全有效，另有 1 条有效但引入可用性回归，合计 14/16 的漏洞面被关掉。**

| 结论 | 条数 | 编号 |
|---|---|---|
| 修复有效 | 13 | V-63-01 02 03 05 06 08 09 10 12 13 14 15 16 |
| 修复有效但引入回归 | 1 | V-63-11 |
| 修复不完整 | 2 | V-63-04、V-63-07 |
| 修复无效 | 0 | — |
| 无法验证 | 0 | — |

判据不是"补丁写了就算修"，而是逐条过八项检查：修前源码 → 补丁实际内容 → 新代码调用点 → 所有入口是否都走新校验 → 绕过路径 → 鉴权覆盖 → fail-open → 校验与文件操作之间的符号链接/TOCTOU。逐条证据见 `R64_01_PATCH_REVIEW.md`。

三条含金量最高的运行时实证：

```
CASE|B1 version=../../etc/pwn.1.2|expect=4xx|got=400|PASS
CASE|B2 version=/tmp/pwn.1.2|expect=4xx|got=400|PASS
B_escape_artifacts=0 (期望 0)
```
```
CASE|C2 重复上传 v1.0.0 未确认覆盖|expect=409|got=409|PASS
CASE|C3 409 后磁盘内容未被替换|expect=e1faffb3...|got=e1faffb3...|PASS
```
```
CASE|G1 无令牌 get_projects|expect=503|got=503|PASS
CASE|G2 无令牌 clear_log|expect=503|got=503|PASS
CASE|G3 无令牌 upload|expect=503|got=503|PASS
```
来源：`evidence/r64_t01_result.txt`、`evidence/r64_t01b_result.txt`（SHA-256 见 §五）。

### Q2 · 有多少不完整、多少回归

**不完整 2 条，回归 1 条。**

**V-63-04（不完整 · 1/53）**：只修了 `handlers/resources.rs:32` 一处 `form_data().await.unwrap()`。同型的还有 `handlers/hot_updates.rs:60/62/70`、`handlers/projects.rs:32/35/36`、`handlers/history.rs:29/32/33/35/36`。全仓基线 55 处 `unwrap()`，补丁消掉 3 处，剩 **52 处**。

**V-63-07（不完整 · 2/29）**：`token_ok` 只接进了 **2 个 handler**——`handlers/projects.rs` 的 `delete_project`、`handlers/resources.rs` 的 `upload_resources`。03 一共 **29 个 handler 绑定**，其余 27 个在配置了 `EC_API_TOKEN` 之后**仍然匿名可调**，包括 `POST /api/projects`（写）、`PUT /api/projects/{id}`（写）、`DELETE /api/history/{id}`（写）、`DELETE /api/bugs/{id}`（写）、`DELETE /api/projects/{id}/updates/{version_id}`（删文件）。另外 `main.rs:61` 的 `allow_origin("*")` **一行都没动**，CORS 全开这一项完全没修。

**回归 1 条（V-63-11）**：修法是把 `["md5"]` 改成读 `file_hash`（缺失时回退 `md5`），并且**缺失即拒绝**：

```rust
let expected_md5 = match hash {
    Some(h) if h.len() == 32 => Some(h.to_string()),
    _ => return Err(DownloadError::InvalidProjectData),
};
```

`VersionMeta.file_hash` 带 `#[serde(default)]`，存量配置里若该字段为空串（R63 之前写出的配置），下载会从"跳过校验、正常返回文件"变成 **400 下载验证失败**。这是条件性回归，档位 A（源码），未在真实存量配置上实测。

### Q3 · 完整编译是否通过

**通过。四个目标全部 `rc=0`。**

```
RESULT[base-01]    rc=0
RESULT[patched-01] rc=0
RESULT[base-03]    rc=0
RESULT[patched-03] rc=0
```

`cargo test`：

```
test result: ok. 5 passed; 0 failed   (01)
test result: ok. 4 passed; 0 failed   (03)
```

`cargo build` 也通过（01 用时 2m28s、03 用时 2m51s）。来源：`evidence/r64_build.log`（37,450 B / 1,180 行）、`evidence/r64_cargo_test.log`。

R63 那句"208 项通过"对应的只是**离线路径模型**（`evidence/pathlab_run.txt`），不是编译也不是集成测试。本轮把编译这一格补上了。

**但这不是"全部通过"。** 4 类运行时测试仍未执行，见 Q4 与 `R64_05_UNKNOWN.md`。

### Q4 · 是否有新的可验证漏洞

**有 2 条，1 条运行时实证、1 条源码级。**

**V-64-01（中）· `check_update` 项目名穿越 —— 运行时实证**

`GET /api/check/update?project=../probe2` 返回 200 并带出配置内容。这是 V-63-13 的同型点位，但**不在 R63 的 16 条清单里**，补丁也没覆盖。

```
CASE|I1 project=../probe2 (存在)|got=200|{"download_url":"http://127.0.0.1:15098/api/download/../probe2/latest","md5":"e1faffb3...","version":"1.0.0"}
CASE|I2 project=../probe2 (已删除)|got=400|{"error":"项目 ../probe2 不存在或配置无效"}
CASE|I3 project=../../../../etc/hostname|got=400
```

I1 与 I2 是同一台机、同一个请求、只差一个文件存在与否 —— 排除了"固定响应"的可能。I3 说明读取面受限于"必须能按 `ProjectConfig` 反序列化的 `.json`"，所以它是**跨目录配置读取 + 路径存在性预言机**，不是任意文件读。来源：`evidence/r64_t01c_result.txt`。

**V-64-02（高，源码级）· 03 鉴权覆盖 2/29**

见 Q2 的 V-63-07 部分。运行时在令牌模式下只验证了 `DELETE /api/projects/{uuid}`（`CASE|L1` 无令牌 → 401，`PASS`），其余 27 个 handler **没有逐个打**，所以这一条按源码定档 A，不冒充运行时实证。

### Q5 · 是否有完整低权→root 链

**0 条闭环。** 但 R63 给 C-1 挂的"**已否证**"标签**过宽，本轮撤回**，改判"**未闭合，卡两个未知项**"。

撤回理由（三条独立证据）：

1. **属主这道门是条件性的，不是绝对的。** R63 的否证建立在"写文件的是 www"上。但仓库里 `04_deployment_config/updateEC.service.vendor:12` 写的是 `User=root`。若 01 真按这个 unit 跑，它写出的文件 `st_uid==0`、mode 0644，logrotate 的两道门（属主 + 无组/其他写位）**都能过**。所以 ring ④ 是否成立，取决于一个至今未知的量：**01 进程的实际 euid（M1）**。
2. **文件名这道门也能过。** logrotate 的 `include /etc/logrotate.d` 会读目录下**所有**非常规扩展名的文件，`defTabooExts[]` 里没有 `.iec`。而上传落盘名是 `<version>.iec`，只要 `version` 取 `/etc/logrotate.d/x.y`（恰好两个点号，能过修前的 `is_semver_version`），落盘就是 `/etc/logrotate.d/x.y.iec` —— 会被解析。
3. **真正硬断的是入口。** 5098 从两个 vantage 都连不上（D 档）；443 上 `/api/get/projects` 返回的是 nginx 自己的 404 页而不是 actix 的 JSON 错误体（D 档），说明这条路径没有反代到 01。这条不依赖版本、不依赖属主、不依赖文件名，是唯一与三个未知量都无关的断点。

完整推演、每一环的档位、以及"为什么 `postrotate` 即使写了 `su` 也仍是 root"见 `R64_04_ROOT_CHAIN.md`。

---

## 二、运行时用例的真实统计（含一次自我纠错）

脚本口径：

```
== r64_t01_result.txt   15 cases   8 PASS   7 FAIL
== r64_t01b_result.txt   9 cases   3 PASS   6 FAIL
== r64_t01c_result.txt   3 cases   0 PASS   0 FAIL
== r64_t03_result.txt   12 cases   4 PASS   1 FAIL   7 OBSERVE
== 合计                 39         15        14
```

**这个 14 不能读成 14 个缺陷。** 逐行复核后：

| 分类 | 条数 | 说明 |
|---|---|---|
| 真实缺陷 | **1** | `CASE|J4 DELETE /api/projects/{uuid} 无令牌 → 200 "Project deleted"` |
| 我的期望值写错 | **13** | 见下 |

13 条误标的构成：

- **4 条**：`A1/A2/A4/A5` 我把期望写成 `503`，实际是 `401`。补丁的语义是"**没配** `EC_ADMIN_TOKEN` → 503 默认拒绝；**配了但请求没带** → 401 令牌无效"。两种都是拒绝，行为正确，是我把文档口径当成了断言。
- **1 条**：`A6` 期望 `2xx`，实际 400 —— `check_update` 是**客户端接口，按设计就该匿名**，400 是因为当时 `demo` 配置还不存在，不是鉴权拒绝。
- **2 条**：`E1/E2` 期望写 `OBSERVE`，脚本按字面判 `FAIL`；当时 probe 文件尚未创建，400 是正确结果。
- **1 条**：`G4` 期望写 `!503`，实际 200 —— 满足期望，但脚本做的是字符串相等比较。
- **5 条**：`H1–H5` 同样是 `OBSERVE` 型被写成 `FAIL`。这 5 条的内容就是 V-64-01 的证据。

这是"核验器自身要核验"的**第 12 次**，而且这次错在**测试脚本的断言**，不在被测代码。已在 `R64_02_REGRESSION_TESTS.md` 里按行标注，不重跑、不改日志、只加复核列。

---

## 三、R63 需要修正的两处

**修正 1 · C-1 的"已否证"撤回。** 见 Q5。R63_02 里 ring ④ 标的是 `A（否证）`，应降为 `条件性`：属主门只在"01 非 root"时成立，而 M1 未知。

**修正 2 · V-63-09 的描述过宽。** R63 写"任意目录写任意内容"。实测与源码都表明修前校验是：

```rust
fn is_semver_version(version: &str) -> bool {
    version.contains('.') && version.split('.').count() == 3
}
```

即**恰好两个点号**（或纯数字）。`/etc/cron.d/x.1.2`（3 个点）会被拒——`evidence/pathlab_run.txt` 第 11 行原样记录了这个 REJECT：

```
01-version  old  REJECT  "/etc/cron.d/x.1.2"  格式校验拒绝
01-version  old  ACCEPT  "/data/ecupdate-linux/updateEC.1.2"  ESCAPE -> ...updateEC.1.2.iec
```

所以准确表述是"**任意恰好含两个点号的绝对路径 + `.iec` 后缀**"。这个约束对 logrotate 目标可绕（文件名里加一个点即可），但对 `/etc/cron.d/`、`/root/.ssh/authorized_keys` 这类单点路径不可绕。严重度维持"严重"的理由只剩一条：它能落到 `/etc/logrotate.d/*.iec`。

---

## 四、交付物

```
R64/
├── R64_00_SUMMARY.md          本文件
├── R64_01_PATCH_REVIEW.md     16 条 × 8 项检查逐条结论
├── R64_02_REGRESSION_TESTS.md 编译/单测/运行时全量结果与 39 行复核
├── R64_03_NEW_FINDINGS.md     V-64-01…V-64-05
├── R64_04_ROOT_CHAIN.md       C-1 重估 + 五条进机通道现状
├── R64_05_UNKNOWN.md          未执行、未审、不可达清单
├── patch/                     5 个文件 + SHA256SUMS.txt
└── evidence/                  13 个原始日志 + SHA256SUMS.txt
```

`patch/` 与 `evidence/` 各自带一份 `SHA256SUMS.txt`，生成时已 `grep -v SHA256SUMS` 排除自身，不自引用。

## 五、关键证据文件哈希

| 文件 | SHA-256 | 大小 |
|---|---|---|
| `evidence/r64_build.log` | `e3c49376236e75df624c72eecb112918dce3881abf7ce38c444f945829dd1d1a` | 37,450 B |
| `evidence/r64_cargo_test.log` | `fba52b3d099ede5930382305de1958b0d2534a86cbf1f23ab1a3cc22ff05ee76` | 850 B |
| `evidence/r64_t01_result.txt` | `8cecae16c5ed7217983a9bcd56e6a8e0e07ccdfab9641154c98faa9c293a2aeb` | 3,093 B |
| `evidence/r64_t01b_result.txt` | `36715dd4cae27853acbf9cd65f4816c1881aa6628ce5e208173bb3d94d8883dd` | 2,020 B |
| `evidence/r64_t01c_result.txt` | `f849ab5d3408f8e69306c7f92a349525a1b68791cfada01998ca84b08719bee9` | 641 B |
| `evidence/r64_t03_result.txt` | `2de26348af3e9fd94959678a29e92e55d305a8e2eb03f9e78c4b285e0b5d687e` | 4,701 B |
| `evidence/r64_https_probe.txt` | `7534e8318ca8f180f806110653cf650840dcfa5dc6e873c2b2f2bce75b7806ce` | 2,486 B |
| `evidence/pathlab_run.txt` | `dcfd700a37e31fc6433ee2edd77452b4f6969c9492a8f251291c0643f92f5ebd` | 16,384 B |
| `patch/R63_PATCH_01.diff` | `fc051a5df89e48fed15ca4f029cdebc2b8e647b467be4adf2526446a84db4d3d` | 31,763 B |
| `patch/R63_PATCH_03.diff` | `f1eaeb25b6f828ec3bf90ef20789ebb8a666886aed0c5d4d380dcda97b0c8cdb` | 29,667 B |
| `patch/common/safe_path.rs` | `0c69f19159ebd665880bb899e06c1864141846983bb9d673d116b9d576539f2b` | 9,410 B |

## 六、一句话总结

补丁**能编译、能跑、把 13 条关掉了**；但它只覆盖了 01 的 12 个管理端点和 03 的 2 个 handler，`check_update` 这条同型穿越还在线上代码里活着，03 的 27 个写接口在令牌模式下仍然匿名。root 链没闭环，断在"进不去"，不是断在"写不进去"。
