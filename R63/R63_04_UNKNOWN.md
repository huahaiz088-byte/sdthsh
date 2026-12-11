# R63_04_UNKNOWN · 未验证事项与缺失条件

规则：**没有证据就写未知**。本节所有条目都不进入结论，只进入「待确认」。

## 一、部署事实（影响「是不是外部攻击面」）

### U-A · 01 更新服务是否以 root 运行

- 已知：仓库内 `04_deployment_config/updateEC.service.vendor:12` 写 `User=root`（档 **C**，是仓库里的配置，不等于线上 unit）。
- 缺什么：生产上是否装了这份 unit、是否改过 `User=`、是否根本不是 systemd 拉起。
- 怎么补（只读，一条命令）：
  ```bash
  ps -o user=,pid=,cmd= -p $(pgrep -f updateEC | head -1)
  systemctl show updateEC -p User,ExecStart,Restart
  ```
- 影响：决定「进机之后」的横向价值。**不影响外部结论**——`5098` 已实测不通（`[L5]`）。
- 为什么没补：五条进机通道全断（SSH 公钥-only、宝塔需机内 `admin_path`、`momo_qc1` 403、`JWT_SECRET` 已轮换、我方出口曾被限流），外部观测不到进程属主。

### U-B · 443 是否把 `/api/` 反代到 5098（部分未验）

- 已验：`5098` 直连不通（`[L5]`）。
- 未验：`443` 上的 nginx 是否有 `location /api/ → 127.0.0.1:5098` 这类反代。本轮**没有向 443 发任何请求**。
- 影响：如果存在反代，V-63-09 等未认证接口会重新变成外部可达。
- 怎么补：一次 `curl -m 5 https://<TARGET>/api/get/projects`，看是 nginx 404 还是应用响应。会进对端日志，需单独授权。

### U-C · 03 是否在生产运行

- 已知：`config.rs:57` 默认 `SERVER_HOST=127.0.0.1`（A）；R62 记录「现网无 8080」（E，未复核）。
- 未知：03 是否以任何形式部署。
- 影响：V-63-01（未认证任意目录删除）的实际危害取决于它是否在跑、以什么身份跑。本轮按「代码缺陷已修」处理，**不宣称生产可利用**。

### U-D · 客户端拿到 `.iec` 后会不会执行

- 已知：服务端可以把 `projects/<p>/<v>.iec` 换成任意字节（V-63-09 修复前）。
- 未知：客户端有没有签名校验、哈希校验、下载后是否直接执行。
- 客户端源码不在手上。**不因为服务端文件能被替换就断言客户端执行。**
- 怎么补：拿到客户端 APK / 客户端源码，看下载后到安装的那段。

## 二、运行时验证（影响「测试覆盖是否完整」）

### U-E · 完整编译未验证

- 缺什么：`cargo check` / `cargo test` / `cargo build`。
- 为什么缺：本机**没有 MSVC 链接器**，`link.exe` 被 coreutils 的 `link` 抢名字；`x86_64-pc-windows-gnu` target 下载被 SIGTERM 中断。
- 已做的替代：`rustfmt` 语法解析 21/21（`[L2]`）+ 手工签名审计（发现并修掉 1 处真实类型错误）+ wasm 真实执行（`[L1]`）。
- 影响：**补丁的语法与路径语义已验证，完整编译未验证。** 上线前必须在有工具链的机器上跑一次 `cargo check`。

### U-F · 4 类 §7 用例未执行

| # | 用例 | 缺什么 |
|---|---|---|
| 8 | 覆盖已存在文件 | 真实文件系统 + HTTP 服务 |
| 9 | 不存在的项目 | MySQL |
| 10 | 跨项目访问 | MySQL |
| 12 | 并发上传 + 删除 | HTTP + DB + 并发驱动 |

- 已做的替代：顺序断言（`confirm_replace` 96 行 < `save_file` 108 行）、`RowNotFound` 前置、`project_id` 比对 → 403。
- 未做的：并发竞态**没有任何替代**，属真实空白。

### U-G · logrotate 运行时未执行

- 结论来自**上游源码直读**（档 A），不是容器运行（本机无 Docker）。
- 影响面：C-1 的 ④ 环否证依赖 `readConfigFile()` 的属主校验。3.14.0 与 master 两份源码都读了，都有该校验，所以**与版本无关**。
- 未验：目标机实际 logrotate 版本（`logrotate --version` 没跑）。但因为两版行为一致，这一项不影响结论。

## 三、源码未审完（影响「还有没有别的洞」）

| # | 项 | 状态 | 为什么没审完 |
|---|---|---|---|
| U-H | `01/server.rs::check_update` 版本选择逻辑 | 未审 | 本轮优先修已确认的 16 条；这是下一轮第一优先（客户端投毒面） |
| U-I | `01/storage/file.rs` 的 `OpenOptions` | 未审 | 是否跟随符号链接、是否 `O_EXCL`、临时文件权限都未看。V-63-09 修复后这是唯一残留的写入面风险 |
| U-J | 03 剩余 52 处 `unwrap` | 只修 1 处可达的 | 逐处判可达性成本高，批量改会引入未测路径 |
| U-K | 03 的默认 `DATABASE_URL`（`mysql://root:password@localhost:3306/ecmanager`） | 未验生产是否真用 | 如果生产真用这个，03 = 一个未认证接口 + 一个 root 数据库账号。比文件系统面更值钱 |
| U-L | `auth-push.service` + `push_gateway.py` | **连「是否部署」都未证** | 这是目前唯一「root + `Restart=always` + 脚本可写」形状的候选。查法：03 的接口/日志里是否有该服务痕迹，或从已泄露配置文件里找 unit 名 |

## 四、工程/流程缺口（影响「可追溯性」）

### U-M · 源码快照不是 git 仓库

- `src_audit/jyfdtumj` 是下载的目录树，**没有 `.git`**。所以：
  - 没有本地 commit 谱系，无法 `git log` / `git diff` 回溯；
  - 版本锚点只有上游 commit `d00348e` + 本地快照的逐文件 SHA-256。
- 交付目录 `R63/` 本身已 `git init`（分支 `r63-fix`），但那是**交付物的版本**，不是源码的版本。
- 影响：`R63_05_MANIFEST.json` 的 `git.commit` 记录的是交付目录的 commit，`source.commit` 记录的是上游 `d00348e`，两者不可混用。

### U-N · 3 次中间失败的原始日志未留档

| # | 失败 | 为什么没留 |
|---|---|---|
| 1 | `rustfmt` 未安装 → `checked=20 failed=20` | `syntax_check.sh` 每次运行 `: > "$OUT"` 截断输出文件，重装后重跑覆盖 |
| 2 | `git apply` → `corrupt patch at R63_PATCH_03.diff:375` | 终端输出，未重定向到文件 |
| 3 | `create_dir_all` 类型错 | 静态审计发现，无测试输出 |

- 影响：这三条只能靠文档追溯（E-63-04 / E-63-05 / 本报告），没有原始日志可对撞。
- 改进：以后 `syntax_check.sh` 应写成 `$OUT.$(date +%s)` 带时间戳，不覆盖。

### U-O · 23 条收紧里 1 条需产品确认

- `a b.py`（含空格的资源文件名）现在被拒。
- 若产品允许空格文件名，把空格加入 `validate_component` 白名单即可（`safe_path.rs` 字符集判定处）。
- 我不替产品做这个决定。

### U-P · CORS 修复已撤回

- 想给 03 加 `EC_CORS_ORIGINS` 多来源白名单，但 `salvo_cors` 0.88.1 在 crates.io 不存在（返回 `NoSuchKey`），`Cors::allow_origin` 是替换还是追加**未验证**。
- 处理：撤回，不在代码层赌。建议在 nginx 层收敛。

## 五、明确没有做的事

- 没有对生产做任何写入、重启、认证尝试。
- 没有爆破任何口令。
- 没有跑部署脚本。
- 没有读生产镜像。
- 没有用本机出口访问目标（全部经一次性中继机）。
- 没有把「未验证」写成「安全」。

## 六、下一轮优先级

1. `auth-push.service` 是否部署（不需要进机，从 03 的接口/日志痕迹找）。
2. `check_update` 版本选择逻辑（客户端投毒面）。
3. `FileStorage::save_file` 的 `OpenOptions`（符号链接 / `O_EXCL`）。
4. 有工具链的机器上跑一次 `cargo check`（补 U-E）。
5. 若拿到进机通道：`ps -o user= -p $(pgrep -f updateEC)`（补 U-A）。
