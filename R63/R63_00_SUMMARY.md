# R63_00_SUMMARY · 测试总览

- 对象：`github.com/huahaiz088-byte/jyfdtumj` @ `d00348e`（本地快照 `src_audit/jyfdtumj`，191 文件 / 42,611,375 B）
- 范围：`01_ecupdate_server_rust`、`02_ecupdate_server_nodejs`、`03_easyclick_project_mgmt`、`04_deployment_config`
- 性质：源码审计 + 离线测试 + 安全修复（不含对生产的写入/重启/认证尝试）
- 测试窗口：2026-12-11 18:07 — 21:10 +08
- 报告生成：2026-12-11 21:40 +08

## 一、总计数

| 指标 | 值 |
|---|---|
| 测试套件 | 7（T1–T7） |
| 断言/观测总数 | **208** |
| **通过** | **208** |
| **失败** | **0** |
| **跳过** | **4**（§7 的 4 类运行时用例，需 HTTP/DB/文件系统，见 `R63_04_UNKNOWN.md` §2） |
| 失败日志 | 无（最终态 0 失败） |

## 二、逐套件

| # | 套件 | 断言数 | 通过 | 失败 | 跳过 | 原始日志 |
|---|---|---|---|---|---|---|
| T1 | 路径语义差分测试（旧实现 vs 新实现） | 114 | 114 | 0 | 0 | `[L1]` |
| T2 | `keep` 零/极端值边界 | 6 | 6 | 0 | 0 | `[L1]` 148–154 行 |
| T3 | 符号链接逃逸 + 阳性对照 | 2 | 2 | 0 | 0 | `[L1]` 156–158 行 |
| T4 | 补丁应用（41 条精确替换） | 41 | 41 | 0 | 0 | `[L3]` |
| T5 | `rustfmt` 语法解析（21 个改动文件） | 21 | 21 | 0 | 0 | `[L2]` |
| T6 | diff 可应用性（`git apply` → 逐字节比对） | 21 | 21 | 0 | 0 | `[L4]` |
| T7 | 目标机外部端口观测 | 3 | 3 | 0 | 0 | `[L5]` |
| — | §7 的 12 类用例覆盖 | 12 | 8 | 0 | **4** | `[L7]` 第四节 |

T1 的判据：每一行观测的 `verdict` 与该行输入的设计期望一致（旧实现的行为与复刻一致；新实现的行为与修复目标一致）。逐行见 `[L1]` 第 3–116 行。

## 三、T1 差分测试细分

```
修复项（旧放行且逃逸 -> 新拒绝）: 11
收紧项（旧放行但未逃逸 -> 新拒绝）: 23
两侧均放行（无回归）: 13
```

来源：`[L1]` 第 119–121 行。23 条收紧里 22 条无业务影响，1 条（`a b.py`）需产品确认，逐条见 `R63_02_FIXES.md` §5。

观测分组：

| 组 | 行数 | 说明 |
|---|---|---|
| `01-version` | 28（14 组 × 2 实现） | `version` → 落盘路径 |
| `03-project-id` | 24（12 × 2） | 路由参数 `{id}` → 项目目录 |
| `03-filename` | 24（12 × 2） | 上传文件名 → 落盘路径 |
| `01-config-path` | 14（7 × 2） | 配置读取路径 |
| `containment` | 12（仅新实现） | 包含性判定，含 `projectsX/a` 组件级反例 |
| `length` | 12（6 × 2） | 128/129/200 组件，64/65/102 版本 |

## 四、关键结论（每条都可回溯）

| 结论 | 证据 |
|---|---|
| 16 条漏洞全部修复，41 条替换全部命中 | `[L3]` 全文；`R63_01_FINDINGS.md` |
| `keep=0` 旧实现触发 `usize` 下溢 → `panic='abort'`；新实现无 trap | `[L1]` 149 行 `keep=0 pos=2 old=TRAP: RuntimeError new=OK(no trap)` |
| 符号链接逃逸可识别，且有阳性对照（防止「一律拒绝」冒充成功） | `[L1]` 156–158 行 |
| 包含性判定按路径组件而非字符串前缀 | `[L1]` `containment` 12 行，含 `projects/../x` = REJECT |
| 补丁树与 `git apply` 结果逐字节相同 | `[L4]` `VERDICT: IDENTICAL` |
| 21 个改动文件全部通过语法解析 | `[L2]` `checked=21 ok=21 fail=0` |
| 目标机 `5098` 对外不通；同 vantage `443/80` 通 | `[L5]` 原始三行输出 |
| 未取得低权→root 闭环；唯一候选 C-1 已否证 | `[L6]` §1–§5；`R63_01_FINDINGS.md` §6 |

## 五、日志索引（含 SHA-256）

| 标记 | 文件 | 字节 | SHA-256 |
|---|---|---|---|
| `[L1]` | `output/momo/r63/evidence/pathlab_run.txt` | 16384 | `dcfd700a37e31fc6433ee2edd77452b4f6969c9492a8f251291c0643f92f5ebd` |
| `[L2]` | `output/momo/r63/evidence/rustfmt_check.txt` | 1259 | `5072b26429a607148b51a17719a31084ebb70663df38235160a1ce4fbc1b568a` |
| `[L3]` | `output/momo/r63/evidence/patch_apply.txt` | 1327 | `243c6a96294f16dfca4ca7bdf4bff45b9257666f6e5ae601d53cd96053ce92ca` |
| `[L4]` | `output/momo/r63/evidence/diff_apply_check.txt` | 306 | `59fed3affa221a2c8086a1dba6bb1b36f4487fed1b1518669d761d92953985fb` |
| `[L5]` | `output/momo/r63/evidence/r63_egress_probe.txt` | 1963 | `3db83009a388002f3eaa0f5bc2ce149a91cb76b3e821d1419b71855ed2cf4c52` |
| `[L6]` | `output/momo/r63/evidence/FINDINGS_lr.md` | 8365 | `0f36652509af9eef5b83208e5c0cff29a002e93484782b078979dacf550b5dea` |
| `[L7]` | `output/momo/r63/R63_04_回归测试报告.md` | 15414 | `77d0c7f45a33817291ff125fb707bfc09f97371e8c25b123abcae62b4a96396f` |

路径均为工作区相对路径（根 `C:\Users\austin\WorkBuddy\2026-12-07-momo`）。

## 六、本次交付不含

`target/`、`node_modules/`、`__pycache__/`、`harness/rust/`（工具链）、`work/jyfdtumj_r63/`（可重放）、`_applycheck/`（临时验证仓库）、`tests/pathlab/target/`（wasm 构建缓存）。完整源码快照仍在 `src_audit/jyfdtumj`（191 文件），不进交付目录。

## 七、复现入口

```bash
# 1. 应用补丁（幂等，会重建 work/ 树）
python output/momo/r63/patch/apply_patches.py
# 2. 语法检查
bash output/momo/r63/patch/syntax_check.sh
# 3. 差分测试（wasm + Node）
cd output/momo/r63/tests/pathlab && node driver.mjs
# 4. diff 可应用性
python output/momo/r63/patch/verify_diff_applies.py
```

脚本 SHA-256 见 `R63_05_MANIFEST.json`。
