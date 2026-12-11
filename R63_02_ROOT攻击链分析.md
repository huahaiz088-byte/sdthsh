# R63_02 · ROOT 攻击链分析

> 起点：**低权服务用户**（`www` / 服务进程自身权限），不是「已拿到 root」。
> 终点：**root 代码执行**。
> 判定纪律：只有**闭环**才叫 root 链。缺一环就写「断」，并写清断在哪。
> 本轮结论：**闭环 0 条**。C-1 在复审中被**否证**（两个独立断点，见下）。其余 8 条候选逐条否定。
> 复审记录：`evidence/FINDINGS_lr.md`（上游源码，原始副本在 `src_audit/lr_probe/`）、`evidence/r63_egress_probe.txt`（外部出口观测）。

---

## 第一节 · 方法论：root 进程消费什么

提权不是「写了个文件」，而是「写了个**root 会主动读走并执行**的文件」。所以要先枚举 root 侧的消费者，再倒推落点。

| 消费者 | 加载规则 | 对文件名的要求 | `.iec` 后缀能否落在里面 |
|---|---|---|---|
| Vixie cron `/etc/cron.d/` | 目录扫描 | **含 `.` 的文件名一律跳过**（`cron/database.c`） | ✗ 断 |
| `run-parts`（`/etc/cron.{hourly,daily,weekly,monthly}`、`/etc/update-motd.d`） | 目录扫描 | 文件名只能含 `[A-Za-z0-9_-]`，**含 `.` 跳过** | ✗ 断 |
| systemd | 按后缀精确匹配 | 必须是 `.service` / `.timer` / `.socket` / `.path` … | ✗ 断（我们只能产出 `X.service.iec`） |
| sudo `/etc/sudoers.d/` | 目录扫描 | **含 `.` 或 `~` 的文件名一律忽略** | ✗ 断 |
| **logrotate `/etc/logrotate.d/`** | 目录扫描：先按 `tabooext` 过滤文件名，再逐文件校验**属主必须是 uid 0**、且不得组/其他可写 | `.iec` 过得了第一道，**过不了第二道** | **✗ 断（属主）** |
| `/etc/ld.so.preload`、`/root/.ssh/authorized_keys`、`/etc/passwd`、`/etc/rc.local` | 精确文件名 | 完全一致 | ✗ 断 |
| `/etc/nginx/conf.d`、`/etc/rsyslog.d`、`/usr/lib/tmpfiles.d` | 后缀 `.conf` | `.conf` | ✗ 断 |
| `/etc/profile.d/` | `.sh` 后缀 | `.sh` | ✗ 断 |
| Python `sitecustomize.py` / `usercustomize.py` | 精确模块名 | `.py` | ✗ 断 |
| git hooks（`.git/hooks/post-*`） | 精确文件名 | 无后缀 | ✗ 断 |

**这一格是本轮最大的教训。** 上一版只查了 `tabooext`，就宣布「`.iec` 能落进 `/etc/logrotate.d`，所以 `.iec` 后缀封不死 root」，并据此推翻了 R62。复审查了第二道门：`readConfigFile()` 在 `getuid()==0` 时要求配置文件 `st_uid==0` 且 `st_mode & 0022 == 0`，否则打印 `Ignoring %s because the file owner is wrong` 直接跳过。

`www` 在 `/etc/logrotate.d/` 里创建的文件属主必然是 `www`。**第一道门开着，第二道门锁死。** 3.14.0（目标机基线版本）与 master 都有这道校验 —— **与版本无关**。

⇒ 正确表述是：`.iec` 后缀封死了 9 类落点里的 9 类，logrotate 只是「文件名不被拒」，不是「文件会被读」。R62 的结论方向对，理由不全；本轮的「推翻」**作废**。

---

## 第二节 · 候选链逐条

### C-1 · 01 未认证任意写 → `/etc/logrotate.d/*.iec` → logrotate 以 root 执行（**已否证 · 两个独立断点**）

| 字段 | 内容 | 档位 |
|---|---|---|
| **① 初始入口** | `POST /api/upload/file`（multipart/form-data），`version` 是普通文本字段，`file` 是文件字段 | A |
| **② 未认证/低权条件** | 该端点零认证（`main.rs:61` 只有 `RequestLogger`）。不需要任何凭据、不需要登录、不需要 CSRF token | A |
| **③ 可控数据/文件** | `version` 控制**落盘绝对路径**（`Path::join` 遇绝对路径丢弃前缀）；`file` 的内容控制**文件字节**。文件名强制 `<version>.iec` | A+B |
| **④ root 进程如何消费** | `/etc/cron.daily/logrotate`（root）→ `logrotate /etc/logrotate.conf` → `include /etc/logrotate.d` → 目录扫描接受 `.iec`（`config.c:142-169`/`:671-692`）→ **但 `readConfigFile` 要求 `st_uid==0`**（`config.c:1298-1304`，3.14.0 为 `c3140.c:967-975`）→ www 写的文件属主是 www → **打印 `Ignoring ... file owner is wrong` 并跳过，配置根本不被解析** | **A（否证）** |
| **⑤ 触发机制** | 假设 ④ 通过：`postrotate` 要求 `numRotated>0`（`logrotate.c:2841-2849`），攻击者可自选 `size 1` + 自建日志文件强制触发；`runScript` 走 `execl("/bin/sh","sh","-c",script,...)`（`:619-649`），且配置里写 `su` 也降不了权 —— `switch_user_back_permanently()` 用的是启动时的 `save_euid`=0（`:280-287`）。**这一环本身成立，但 ④ 已经断了，成立也无用** | **A** |
| **⑥ 所需权限条件** | ① 01 必须以 root 运行；② **文件必须以 uid 0 创建**（这才是 ④ 的硬门槛，不是「能不能写进目录」） | C（仓库 unit）/ D 未知 |
| **⑦ 完整提权因果** | **因果断在 ④**：未认证 POST 确实能落盘 `/etc/logrotate.d/<n>.iec`（若 01 是 root），但落下的文件属主非 0 ⇒ logrotate 不读 ⇒ 无 `postrotate` ⇒ 无 root 执行 | — |
| **⑧ 源码文件 + 行号** | `01/src/storage/upload/processor.rs:86-88`（落盘路径）；`01/src/storage/upload/validator.rs:44-46`（`is_semver_version` 只数点号）；`04_deployment_config/updateEC.service.vendor:12`（`User=root`）；`04_deployment_config/updateEC.service.vendor:7`（`WorkingDirectory=/data/ecupdate-linux`） | A/C |
| **⑨ 本地可复现离线测试** | 路径逃逸部分：**已复现**（差分测试 `01-version` 组，`/data/ecupdate-linux/updateEC.1.2` 旧实现落盘 `/data/ecupdate-linux/updateEC.1.2.iec`）。logrotate 读取部分：**本机无 Linux，未复现**。验证命令见下 | B / 缺 |

**载荷（留档，说明「如果能读，会怎么打」；实际已被属主校验挡掉）**
```
/var/log/secure {
    daily
    rotate 1
    missingok
    notifempty
    postrotate
        /bin/sh -c 'id > /tmp/.r63 && chmod 666 /tmp/.r63'
    endscript
}
```
注意 `version` 必须是「含恰好两个点」的字符串才能通过修复前的 `is_semver_version`：`/etc/logrotate.d/ec.v1` 正好两个点（`logrotate.d` 一个、`ec.v1` 一个）。

**④⑤ 的验证方式（本轮已做，未用容器）**：本机无 Docker / 无 Linux 运行时，改用上游源码直读 —— 比容器更硬，因为它给的是「代码怎么写的」而不是「某一版跑出来什么样」。取证：`config.c`（master，92,038 B，sha `2eebd25daf81`）、`logrotate.c`（master，116,578 B，sha `8ec3e2e642ba`）、`config.c@3.14.0`（Gitee 镜像，50,262 B，1,930 行）。完整记录见 `evidence/FINDINGS_lr.md`。

**第二个断点（外部可达性，已观测）**：即使 ④ 侥幸成立，还有 M2。用一次性中继机（DO sgp1，非本机 IP）做单次 TCP connect：

```
vantage=167.71.213.137
port 443  OPEN
port 80   OPEN
port 5098 closed_or_filtered
```

同一 vantage 上 443/80 通、5098 不通 ⇒ 测量有效，**5098 对外不可达**（档 D）。与 `01/src/config/mod.rs:57` 默认 `SERVER_HOST=127.0.0.1` 一致。原始记录：`evidence/r63_egress_probe.txt`。

**判定：C-1 否证。** 两个独立断点：
1. **④ 属主校验**（源码，档 A，版本无关）—— www 写的文件 uid≠0，logrotate 拒读。
2. **② 端口不可达**（外部观测，档 D）—— 未认证 POST 到不了 01。

**残余变体 C-1'（记录，但不成立为提权）**：若 01 确实以 root 运行（M1，仓库 unit `User=root`，档 C），那它「以 root 写任意路径任意内容」本身就是 **root 代码执行**，不需要 logrotate、不需要 `.iec` 后缀、不需要等 cron.daily —— 直接写 `/etc/cron.d/`、`/root/.ssh/authorized_keys`、`/etc/ld.so.preload` 即可。所以 C-1' 的全部价值落在 M1（是否 root）与「谁能调用到它」上，**logrotate 这一环是多余的**。而 M2 已观测为「不可达」⇒ 外部打不到 ⇒ C-1' 只剩「内网 / 本机横向」场景，不是外部 root RCE。

---

### C-2 · 01 任意写 → 覆盖 `updateEC` 可执行文件 → systemd 重启（**断**）

- 落点需要文件名 `updateEC`，实际只能写 `updateEC.iec`。
- `updateEC.service.vendor:8` 是 `ExecStart=/data/ecupdate-linux/updateEC-service.sh start`，脚本里 `APP_PATH="./updateEC"`，`nohup "$(realpath "$APP_PATH")"`。**只认这一个名字**。
- 写 `updateEC.iec` 不会被 `realpath ./updateEC` 取到。**断**。
- 变体：能不能写 `updateEC-service.sh.iec`？一样不行，`ExecStart` 写死了 `updateEC-service.sh`。

**断点：文件名后缀。**

---

### C-3 · 01 `delete_project` → `remove_dir_all` → 删掉 `/data/ecupdate-linux` → systemd 反复重启（**断**）

- V-63-14 当前不可达（`is_project_active()` 前置拦截，详见 R63_01）。
- 即使可达：删目录 ≠ 代码执行。systemd `Restart=on-failure` 会反复拉起失败的服务，是 DoS 不是提权。
- **断点：前置校验 + 因果不成立。**

---

### C-4 · 03 未认证 `remove_dir_all` 任意绝对路径（**断，且不是提权**）

- V-63-01 真实可达，但它是**破坏性原语**：`DELETE /api/projects/%2Fetc` 会递归删 `/etc`。
- 这是 root 级破坏（如果 03 以 root 跑），**不是 root 代码执行**。删掉 `/etc` 之后系统起不来，攻击者也进不去。
- 唯一可能的二阶用法：删掉某个目录让后续的「创建目录 + 写入」落到受控位置 —— 但 01/03 的写路径都是 `create_dir_all(parent)`，删掉后重建的还是同一个路径，不改变权限归属。
- **断点：原语类型不匹配（破坏 ≠ 执行）。**

---

### C-5 · 01 任意写 → `/etc/cron.d/<n>.iec`（**断**）

Vixie cron / cronie 在扫描 `/etc/cron.d` 时，**文件名含 `.` 的直接跳过**。我们的文件必然含 `.iec`。**断点：文件名规则。**

---

### C-6 · 01 任意写 → `/etc/sudoers.d/<n>.iec`（**断**）

sudo 明确忽略含 `.` 或 `~` 的文件（防止编辑器备份文件生效）。**断点：文件名规则。**

---

### C-7 · 01 任意写 → `/etc/systemd/system/<n>.service.iec`（**断**）

systemd 按后缀精确匹配 unit 类型，`X.service.iec` 不是 unit。**断点：后缀精确匹配。**

---

### C-8 · 01 任意写 → `/etc/cron.daily/<n>.iec`（**断**）

`run-parts` 要求文件名只含 `[A-Za-z0-9_-]`，含 `.` 跳过。**断点：文件名规则。**

---

### C-9 · 01 任意写 → `/root/.ssh/authorized_keys` / `/etc/ld.so.preload` / `/etc/passwd`（**断**）

都需要**精确文件名**。`.iec` 后缀去不掉：`format!("{}.iec", version)` 无条件追加，`version` 里塞 `/..` 也无法消掉尾部 `.iec`（差分测试已验证 `..` → `...iec`，`a/b.c.d` → `a/b.c.d.iec`）。**断点：后缀不可消除。**

---

### C-10 · 01 任意写 → 替换其他项目的 `.iec` 包 → 客户端执行（**未知，且不是 root 链**）

- 服务端确实可以把 `projects/<p>/<v>.iec` 换成任意内容（V-63-09 修复前）。
- **客户端拿到新包之后会不会执行、怎么校验、有没有签名** —— 客户端源码不在手上。§4 明确要求：**不得因为服务端文件被替换就断言客户端执行**。
- 标记 **未知（E）**。这不是 root 链，是供应链/客户端投毒面，单独记在 R63_05 的未知项里。

---

## 第三节 · 六条禁止结论的自查

| # | 禁止结论 | 本轮是否犯过 | 自查结果 |
|---|---|---|---|
| 1 | 文件可写 = root 提权 | **犯了一次，已自纠** | 上一版把「`.iec` 能写进 `/etc/logrotate.d`」直接当成「root 会执行它」，漏了属主校验。复查后 C-1 否证，见第一节 |
| 2 | 路径穿越 = 任意文件写 | 没犯 | 明确写了「后缀强制 `.iec`，`/etc/passwd` 这类精确文件名落不了地」 |
| 3 | 任意文件写 = 代码执行 | 没犯 | C-2 / C-5 ~ C-9 逐条否定，每条写明断点 |
| 4 | 无认证 = 一定能公网访问 | 没犯，且已观测 | M2 本轮实测：5098 从外部不可达（档 D） |
| 5 | 运行在 root = 已找到提权 | 没犯 | M1 是**前提**，写进 ⑥ 而不是结论 |
| 6 | 客户端下载 = 客户端执行 | 没犯 | C-10 直接标未知 |

---

## 第四节 · 结论与卡点

**闭环 root 链：0 条。**

**曾被列为「差两个前提」的链：0 条**（C-1 已否证，两个断点互相独立，任一个都足以断链）。

| 卡点 | 状态 | 证据 |
|---|---|---|
| **M1：01 是否以 root 运行** | **仍未知** | 仓库 `updateEC.service.vendor:12` 写 `User=root`（档 C，是**仓库里的配置**，不等于线上 unit）。只读验证命令：`ps -o user= -p $(pgrep -f updateEC)`。本轮无 shell，未取 |
| **M2：01 的 HTTP 端口是否对外可达** | **已闭合 = 否** | `evidence/r63_egress_probe.txt`：同一 vantage 443/80 通、5098 不通（档 D） |

**M2 闭合带来的直接后果**：V-63-09（未认证任意写）**不可从公网触发**。它仍然是一个真实缺陷（已修），但攻击面限于「已在本机 / 内网」的场景。§3 要求的「未认证 ≠ 公网可达」这条判据，这次是拿观测落地的，不是靠推理。

**M1 的两种取值都不产生外部 root 链**：
- M1 = root ⇒ 01 自己就是 root，但它监听回环、外部打不到（M2）。要利用必须先有本机/内网立足点。
- M1 = www ⇒ 01 只能以 www 身份写文件，且后缀强制 `.iec` ⇒ 落不到任何 root 消费者的有效文件名上（见第五节）。

**关于 `auth-push.service` + `push_gateway.py`（R62 候选）**：它需要的是**一次 www 级写入**。01 提供不了（后缀 `.iec` + 端口不可达），03 也提供不了（salvo 剔 `/`，见第五节）。所以这条拼接的正确前置不是「01 的任意写」，而是**先拿到一个 www 级的代码执行**（webshell / 应用层 RCE）。本轮没有找到这样的原语，也没有验证 `auth-push.service` 是否真的部署在这台机器上 —— 后者是下一轮第一优先。

---

## 第五节 · 被否定的「看起来像」的路径（留档，避免下轮重复劳动）

| 看起来像 | 实际 | 断在哪 |
|---|---|---|
| 01 上传可覆盖 `config.toml` | 只能写 `config.toml.iec` | 后缀 |
| 01 上传写 `/etc/logrotate.d/x.iec` | 文件名过得了 taboo 过滤，但 `readConfigFile` 拒绝非 uid 0 属主的配置文件 | **属主** |
| 01 上传可覆盖 `updateEC.pid` | 只能写 `updateEC.pid.iec` | 后缀 |
| 03 上传可覆盖 `auth_new` 的 Python 文件 | 只能写 `<name>.iec`，且 salvo 剔 `/` | 后缀 + 框架 |
| 01 `/server.log` DELETE 可截断任意文件 | `clear_log` 只操作 `cfg.paths.base_dir` 下的日志文件，路径不由请求决定 | 参数不可控 |
| 01 `?project=../x` 可读 `/etc/passwd` | 强制追加 `.json` | 后缀 |
| 03 `delete` 可删 `/etc` 从而让 01 崩溃后 systemd 用恶意 unit 重启 | systemd unit 在 `/etc/systemd/system`，删 `/etc` 是删自己 | 因果 |
| `keep=0` 可被反复触发做持久 DoS | 是，但 `panic='abort'` 后 systemd `Restart=on-failure` 会拉起；是 DoS 不是提权 | 原语类型 |
