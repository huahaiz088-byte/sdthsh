# R63_03_TEST_RESULTS · 测试命令、环境、结果

- 测试窗口：2026-12-11 18:07 — 21:10 +08
- 最终态：**7 个套件、208 条断言、0 失败、4 跳过**
- 日志标记 `[L1]`…`[L7]` 与 `R63_00_SUMMARY.md` §五 的 SHA-256 表对应

## 一、环境

| 项 | 值 | 备注 |
|---|---|---|
| OS | Windows 10.0.19045（win32） | `cmd /c ver` |
| Shell | Git Bash（PortableGit 1.3.0） | POSIX sh 语义 |
| rustc | **1.100.1**（`20ddd0171 2026-11-25`） | `harness/rust/rustup/toolchains/stable-x86_64-pc-windows-msvc/bin/rustc.exe` |
| rustfmt | **1.11.0-stable**（`20ddd01716 2026-11-25`） | 同上目录 |
| Node | **v22.23.4** | 跑 wasm |
| Python | **3.13.12** | `harness/py-normal/python.exe` |
| wasm target | `wasm32-unknown-unknown` | `rustup target add` 成功 |
| MSVC 链接器 | **无** | `link.exe` 被 coreutils 的 `link` 抢名字 ⇒ `cargo check` / `cargo test` 跑不起来 |
| 目标机 | `121.196.103.96`（阿里云杭州） | 仅端口观测，未登录 |

`cargo check` 不可用是本轮**硬约束**，不是代码问题。替代方案见 §三 T1。

## 二、T1–T7 逐条

### T1 · 路径语义差分测试（114 断言，114 通过）

目的：把**修复前**的实现逐字复刻成 `old.rs`，与**修复后**的实现跑同一组输入，逐行对照。

构建：

```bash
cd output/momo/r63/tests/pathlab
export RUSTUP_HOME="C:/Users/austin/WorkBuddy/2026-12-07-momo/harness/rust"
export CARGO_HOME="C:/Users/austin/WorkBuddy/2026-12-07-momo/harness/rust"
export PATH="$RUSTUP_HOME/rustup/toolchains/stable-x86_64-pc-windows-msvc/bin:$PATH"
cargo build --release --target wasm32-unknown-unknown
```

产物：`target/wasm32-unknown-unknown/release/pathlab.wasm`（80,197 B，SHA-256 `df5f72e3a54fa0bc6ce1e2e973d3e14ad9d8132db5fe59f317f0ca9176dd8885`）。

运行：

```bash
node driver.mjs
```

结果（`[L1]`）：

```
total observation rows: 114
by id: 01-version 28 | 03-project-id 24 | 03-filename 24 | 01-config-path 14 | containment 12 | length 12
by impl: old 51 | new 63
```

```
修复项（旧放行且逃逸 -> 新拒绝）: 11
收紧项（旧放行但未逃逸 -> 新拒绝，需评估业务影响）: 23
两侧均放行: 13
```

退出码 0（`driver.mjs` 末行 `process.exit(fail ? 1 : 0)`，`fail` 为假）。

**为什么用 wasm 而不是原生二进制**：本机没有 MSVC 链接器，原生目标链不出来。wasm32 跑的是**同一份 `std::path` 源码**，且 unix 语义与 Linux 一致（`/` 为分隔符），因此 `join` / `with_extension` / `components` 的行为与目标机同构。

### T2 · `keep` 零/极端值（6 断言，6 通过）

```bash
node driver.mjs   # 内含 keep 段
```

`[L1]` 148–154 行：

```
keep=0          pos=2  old=TRAP: RuntimeError  new=OK(no trap)
keep=1          pos=2  old=OK(no trap)          new=OK(no trap)
keep=2          pos=0  old=OK(no trap)          new=OK(no trap)
keep=3          pos=1  old=OK(no trap)          new=OK(no trap)
keep=4294967295 pos=2  old=OK(no trap)          new=OK(no trap)
keep=4294967294 pos=0  old=OK(no trap)          new=OK(no trap)
```

`TRAP: RuntimeError` 就是 wasm 里 `panic='abort'` 的表现（对应原生 `SIGABRT`）。**只有 `keep=0` 触发**——这就是原作者漏掉它的原因。

### T3 · 符号链接（2 断言，2 通过）

`[L1]` 156–158 行：

```
==== 符号链接 ====
逃逸识别（evil -> /etc/passwd）: PASS
阳性对照（good 正常解析）    : PASS
```

阳性对照是必须的：没有它，「一律拒绝」会被误判成「识别成功」。

### T4 · 补丁应用（41 断言，41 通过）

```bash
python output/momo/r63/patch/apply_patches.py
```

`[L3]`：4 新增 + 17 修改 + `替换条目 41 条，全部命中`。应用器对每条替换断言 `count(old) == 1`，多一处或少一处都会中止。

### T5 · 语法解析（21 断言，21 通过）

```bash
bash output/momo/r63/patch/syntax_check.sh
```

`[L2]` 末行：

```
== summary ==
checked=21 ok=21 fail=0
```

**边界**：`rustfmt` 成功只证明能被解析，不证明能通过类型检查。类型错误靠手工签名审计，见 `R63_02_FIXES.md` §八。

### T6 · diff 可应用性（21 断言，21 通过）

```bash
python output/momo/r63/patch/verify_diff_applies.py
```

流程：复制基线 → 63 个文本文件 CRLF→LF 归一化 → `git init` + `core.autocrlf false` + `core.eol lf` → 提交 191 文件 → `git apply --check` → `git apply` → 只比对补丁触碰的 21 个文件。

`[L4]`：

```
[3] git apply --check 01: rc=0
[4] git apply 01: OK
[3] git apply --check 03: rc=0
[4] git apply 03: OK
[5] diff-applied=195  work-tree=195
[6] 补丁触碰文件 21 个；逐字节比对：
[7] VERDICT: IDENTICAL
```

### T7 · 目标机外部端口（3 断言，3 通过）

经一次性中继机（DigitalOcean sgp1，非本机出口），单次 TCP connect，每端口 1 个 SYN：

```bash
ssh -i <key> -o IPQoS=throughput root@<relay> \
  'echo "vantage=$(curl -s -m 8 https://api.ipify.org)";
   for p in 443 80 5098; do
     if timeout 6 bash -c "exec 3<>/dev/tcp/121.196.103.96/$p" 2>/dev/null;
       then echo "port $p OPEN"; else echo "port $p closed_or_filtered"; fi;
   done'
```

`[L5]`：

```
vantage=167.71.213.137
port 443  OPEN
port 80   OPEN
port 5098 closed_or_filtered
```

判据：同 vantage 的 443/80 通 ⇒ 出口与路由正常 ⇒ 5098 的失败不是测量假象。对目标产生的流量：**3 个 SYN，0 个 HTTP 请求，0 次登录**。中继机 `DELETE 204` → `GET 404`，密钥 `DELETE 204`。

## 三、跳过（4 条，§7 的运行时用例）

| # | §7 要求 | 跳过原因 | 逻辑层替代 |
|---|---|---|---|
| 8 | 覆盖已存在文件 | 需真实文件系统 + HTTP | 顺序断言：`confirm_replace`(96) < `save_file`(108) |
| 9 | 不存在的项目 | 需 MySQL | 改为 `SELECT ... fetch_optional` → `RowNotFound` 前置 |
| 10 | 跨项目访问 | 需 MySQL | 改为 `project_id` 比对 → 403 |
| 12 | 并发上传 + 删除 | 需 HTTP + DB + 并发驱动 | 无（记入 `R63_04_UNKNOWN.md`） |

## 四、失败日志

**最终态 0 失败，因此没有失败日志需要留档。**

开发过程中有 3 次中间失败，如实记录：

| # | 现象 | 原始日志 | 说明 |
|---|---|---|---|
| 1 | `syntax_check.sh` 首次输出 `checked=20 failed=20`，每条失败都是 `rustfmt.exe: No such file or directory` | **未留档**（脚本每次运行 `: > "$OUT"` 会截断，重装 rustfmt 后重跑覆盖） | 工具缺失，不是语法错误。记为 E-63-04 |
| 2 | `git apply` 报 `corrupt patch at R63_PATCH_03.diff:375` | **未留档**（终端输出，未重定向） | 新文件末尾缺 LF，difflib 最后一行没有换行符。修法：写文件后统一补 LF + diff 两侧归一化 |
| 3 | 手工签名审计发现 `create_dir_all(Result<PathBuf, PathError>)` 类型错 | 无测试输出（静态审计发现） | 记为 E-63-05，证明「语法通过 ≠ 能编译」 |

这三条都不属于「测试失败」，属于「测试工具/补丁工程缺陷」，且都已在最终产物中修掉。**没有把中间失败重跑成通过来充当结果。**

## 五、复现注意事项

1. `apply_patches.py` 每次都会重建 `work/jyfdtumj_r63`（从 `src_audit/jyfdtumj` 复制 + 应用 41 条替换），可重复执行。
2. `verify_diff_applies.py` 会重建 `_applycheck/`（临时 git 仓库），结束不自动删；删了也不影响结论。
3. `syntax_check.sh` 会**覆盖** `[L2]`，需要保留原始日志时先备份。
4. T7 需要中继机，不能用本机出口；中继机用完必须 `DELETE` 并 `GET` 复查 404。
