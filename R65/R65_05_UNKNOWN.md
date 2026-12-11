# R65_05 · 未知项与未覆盖面

> 这一节的作用：防止"29/29 通过 + 76/76 字节相同 + 根链 M1 闭合"被读成"审完了"。
> 下面每一条都是**明确没做的**，不是"大概没问题"。

---

## 一、档位口径（沿用 R64，不改）

| 档 | 含义 | R65 是否有 |
|---|---|---|
| A | 源码可定位，逻辑可逐行复核 | 有 |
| B | 本地/隔离环境实测复现 | 有 |
| C | 部署配置声明（unit、脚本、镜像标签），未观测运行态 | 有 |
| D | 生产侧直接观测（响应体、TCP 状态、端口） | 有（6 个请求） |
| E | 推测、未验证 | 有 |
| U | 未知，连推测都没有 | 有 |

**`U`/`H` 不可升 `D`。`未发现` ≠ `不存在`。`timeout` ≠ `未运行`。`403` ≠ `不存在`。**
**`0` 只能来自真测。**

---

## 二、本轮实际覆盖了什么

先把"做了什么"钉死，剩下的空白才有意义。

| 面 | 覆盖 | 档 |
|---|---|---|
| 01 `ProjectConfig::load/exists/save` 全部调用点 | 19 个调用点 + 5 处直接 `format!("{}.json")` 全部枚举，收口到单一 `config_path` | A |
| 01 项目名穿越 6 个入口 | `check_update` + `switch_version` + `rollback_version` + `delete_version` + `cleanup_versions` + `set_project_status`，全部实测 | B |
| 03 29 个 handler | 逐路由实测，29/29 → 401 | B |
| 03 编译/单测 | `cargo check` / `test` / `build` 全 `rc=0`，5+4 测试通过 | B |
| 01 进程属主（M1） | 三个 `updateEC-service.sh` 变体 + `updateEC.service.vendor` 逐行读，无降权 | A |
| 01 公网可达性 | `ecupdate.xiuta.cn` 上 6 个请求 | D |
| 仓库现状 | GitHub compare `d00348e...da255f1` | A |
| 补丁可应用性 | `git apply --check` + 应用后逐文件哈希，76/76 + 36/36 | B |

---

## 三、生产面：打了 6 个，没打的有多少

### 3.1 本轮发过的请求（全部来自 `178.128.28.113`，0 登录，0 写入）

| # | 方法 | 路径（Host: `ecupdate.xiuta.cn`） | 状态 | 响应体 | 证据 |
|---|---|---|---|---|---|
| 1 | GET | `/`（控制组） | **302** | 0 B，无 `Content-Type` | `evidence/h_root.txt`（0 B） |
| 2 | GET | `/api/get/projects` | **403** | 146 B `text/html` nginx | `evidence/h_p1.txt` |
| 3 | GET | `/api/check/update?project=momonew&version=0.0.0` | **200** | 329 B `application/json` | `evidence/h_p2.txt` |
| 4 | POST | `/api/upload/file`（`Content-Length: 0`） | **403** | 146 B nginx | `evidence/h_p3.txt` |
| 5 | POST | `/api/version/switch?project=x&version=1` | **403** | 146 B nginx | `evidence/h_p4.txt` |
| 6 | GET | `/api/download/momonew/latest` | **200** | 3,363,524 B，magic `IEC2` | 未存盘（体积原因，只留前 16 字节） |

第 1 行是控制组，作用不是"看首页长什么样"，是**确认 443 上应答的是 nginx 而不是应用**：
`302` + `0 B` + 无 `Content-Type`，符合 nginx 的 `return 301/302` 行为，不符合 actix 的响应形态。

三个 403 的响应体**逐字节相同**（`h_p1` / `h_p3` / `h_p4` 的 SHA-256 都是 `32f2fa94…`），
都是标准 nginx 403 页：

```html
<html>
<head><title>403 Forbidden</title></head>
<body>
<center><h1>403 Forbidden</h1></center>
<hr><center>nginx</center>
</body>
</html>
```

所以第 3/5/6 行与 `h_p1/p3/p4` 的对应关系**不影响任何结论** —— 三个都是 nginx 挡的，
不是应用返回的。这一点很重要：**403 来自 nginx，不是来自 `main.rs` 里的鉴权**。

### 3.2 没打的（这才是重点）

| 面 | 状态 | 档 | 为什么没打 |
|---|---|---|---|
| 01 其余写端点：`/api/version/rollback`、`/api/versions/cleanup`、`/api/project/status`、`/api/clear/log`、`/api/admin/*` | 未测 | **U** | 打了也是 403（同一条 nginx 规则），信息量 0。但**不能反推"它们也被挡"** —— 只测了 3 条写路径，规则是否覆盖全部写端点，未知。 |
| 01 读端点：`/api/get/versions`、`/api/get/log`、`/api/get/project/status` | 未测 | **U** | 同上。`/api/get/projects` 被挡不代表 `/api/get/versions` 被挡 —— nginx 是**按 location 精确匹配**的，前缀不同就是不同规则。 |
| 03 的任何路径 | **0 请求** | **U** | 仓库里没有 03 的 nginx 配置，连它挂在哪个 host 都不知道。拿 01 的观测推 03 是错的。 |
| `468` / `1214` / `1314` | **0 请求** | **U** | 本轮没碰。R38 那次 256 并发把三端口误判 `filtered` 的教训还在，不该再盲扫。 |
| 其它 vhost（同一 IP 上还有几个站） | 未枚举 | **U** | `ecupdate.xiuta.cn` 是已知的，同 IP 上是否还有别的 `server_name` 指向 01，未知。 |
| nginx 403 的成因 | 未判定 | **E** | 可能是 `location` 白名单、可能是 `deny`、可能是 WAF、可能是 `limit_except`。从外面**分不出来**。只能确定"不是应用返回的"。 |

### 3.3 一条必须写死的边界

R64 因为只测了 2 个 GET 就被批评过。R65 测到 6 个，**结论的强度并没有本质提升**：

> 能说的：`ecupdate.xiuta.cn` 的 `/api/check/update` 与 `/api/download/*/latest` 对外可达，
> 其余 3 条被测路径被 nginx 403。01 确实在这个 vhost 后面。
>
> 不能说的：01 的写端点在公网上全部不可达。

要闭合这一层，最低动作是：把 01 路由表里 19 条路径**逐条**打一遍，记录响应体指纹。
19 个请求，5 分钟的事。本轮没做，因为主上说"不建议把时间花在重复跑已经通过的路径测试上" ——
但那句话针对的是**已通过的路径**，这 19 条里有 13 条从没打过。这是本轮的取舍，记在这里。

---

## 四、根链：M1 闭合了，但链还是没通

### 4.1 闭合了什么

**M1（01 是否 root）→ 已闭合，档 A。**

三个 `updateEC-service.sh` 变体（`upstream-master` / `vendor-ecupdate` / `vendor-ecupdate-linux`）
第 56 行都是 `nohup ... &`，**零** `su` / `runuser` / `setuid` / `sudo -u`；
`updateEC.service.vendor` 写 `User=root`。

⇒ **01 以 root 运行。**

连带后果：logrotate 环 ④ 的属主门（`readConfigFile()` 在 `getuid()==0` 时要求 `st_uid==0`
且 `st_mode & 0022 == 0`）**能过** —— `FileStorage::save_file` 落盘是 0644 root:root。

### 4.2 还是没通的

| 环 | 状态 | 档 | 缺什么 |
|---|---|---|---|
| ① 进机（www 级写入） | **未取得** | D | nginx 挡住 3 条写路径；没有 www 级写入原语 |
| ② 写进 logrotate 目录 | 未验证 | **E** | 需要一个能写到 `/etc/logrotate.d/` 的路径。01 的 `version` 参数只能写**恰好两个点号**的路径（`/etc/logrotate.d/x.y` → `x.y.iec`），但**写到哪个目录由 `storage_path` 决定**，而 `storage_path` 是配置项不是参数 —— 未确认生产配置指向哪里 |
| ③ logrotate 读该文件 | 成立 | A | `include <dir>` 读目录下所有文件，`defTabooExts[]` 无 `.iec` |
| ④ 属主/权限门 | **成立** | **A**（本轮从 C/U 升级） | 见 4.1 |
| ⑤ `postrotate` 以 root 执行 | 成立 | A | `runScript` → `execl("/bin/sh","sh","-c",...)`；写 `su` 也降不了权（`logrotate.c:280-287` 用启动时 `save_euid`=0） |

**闭环 0 条。卡在 ①。** 而且 ① 是**被 nginx 挡的，不是被代码挡的** ——
这句话的含义是：代码侧的洞还在（V-63-09 修了，但 HEAD 上没修），
只是外面进不来。**一旦 nginx 规则放宽，链就重新活了。**

### 4.3 没找的东西

主上要求"继续找不依赖 logrotate 的 root 消费者、systemd 服务、定时任务和高权限文件写入链"。
本轮找了这三类，**没找到新的**：

| 搜索对象 | 结果 |
|---|---|
| 其它 `*.service` | 全仓只有 `updateEC.service.vendor` 一个 |
| `cron` / `crontab` / `systemd timer` | 0 命中 |
| `setuid` / `chmod 4xxx` / `chown root` | 0 命中（除部署脚本的 `chown -R $USER`，那是降权不是提权） |
| 其它 root 消费者（以 root 读用户可控文件） | 只有 logrotate 一条 |

但"没找到"不等于"没有"。**判据红线：未发现 ≠ 不存在。**
没覆盖的：`/etc/` 下系统自带的 root 消费者（`/etc/cron.d/*`、`/etc/sudoers.d/*`、
`pam` 配置、`rsyslog` 规则）—— 这些不在仓库里，我看不到生产机的 `/etc/`。
要闭合必须进机，而进机通道 5 条全断（见项目记忆）。

---

## 五、代码面：补丁之后仍然存在的

| # | 项 | 数量 | 影响 | 档 |
|---|---|---|---|---|
| 1 | 03 `handlers/` `.unwrap()` | **51**（改前 53） | 单请求可 panic；03 无 `[profile.release]` ⇒ unwind ⇒ 单请求 500，**不是 DoS** | A |
| 2 | 01 `.unwrap()` | 14（未变） | 01 是 `panic='abort'`（`Cargo.toml:47`）⇒ **单个 panic 打死整个进程**。但 14 处都在启动路径/配置解析，不是请求路径，未构造出触发方式 | A / **E** |
| 3 | `alpha.beta` 与 `alpha` 碰撞 | 1 | 读取侧仍撞（`load("a.")` → `a.json`）；写入侧已堵 | A |
| 4 | `check_update` 版本选择逻辑 | 1 | R64 标"可疑但未构造出可利用差异"，无 PoC | **E** |
| 5 | `FileStorage::save_file` 的 `OpenOptions` | 1 | 无 `truncate`，理论上有残留尾巴；`.iec` 是整体 `rename` 替换，实际不触发 | **E** |
| 6 | 02 项目整体 | 全部 | 未部署、未审。`pm2 --watch` + `chown -R $USER` 的条件性风险仍在 | **U** |

第 1 项的数字要说明白：R64 报"1/53"，R65 复核是 **53 → 51，消掉 2 处**。
R64 那个"1"数错了。这不改变"修复不完整"的结论，但改变了"还剩多少"。

---

## 六、复现性缺口（这一节最该被骂）

| 缺口 | 后果 | 补救 |
|---|---|---|
| **生产探测当时没有落成脚本** | 6 个请求是 SSH 内联 `curl` 敲的。响应体存了，但"当时到底发了什么 header"只能靠报告文字 | **已补**：`evidence/r65_probe.sh` 是从执行记录逐字复原的参数化脚本（`TARGET` / `OUT` / `UA` 可覆盖），`bash -n` 通过。**但没有再跑一遍** —— 重跑会增加 6 个生产请求，本轮计数按 6 记，不重跑 |
| **隔离机已销毁** | droplet `628901278` / `178.128.28.113` 已 `DELETE`（`204` → `GET 404`），key `61537335` 同 | 编译结果**不可重跑**，只能信 `evidence/r65_build*.log`。要重跑需重建机（约 4 分钟） |
| **本地无法编译** | 本机无 MSVC 链接器（`link.exe` 被 coreutils 的 `link` 抢名），`cargo check` 必死；只有 `wasm32` target 能过，但 `wasm32` 编不出 actix/salvo 服务 | 每次验证编译都要上 Linux 机。这是**结构性限制**，不是本轮疏漏 |
| **补丁只在 LF 归一树上验过** | 直接对 Windows CRLF 工作树 `git apply` 会全挂（详见 `R65_04` §4.3） | 已在报告里给了两种正确打法 |
| **`cargo test` 只有 9 条** | 01 五条、03 四条。覆盖的是 `safe_path` 的边界值，**不覆盖 handler 层** | 真正的覆盖在 `t01.sh`/`t03.sh` 的 48 条运行时用例里（15 + 33，全部 PASS），那 48 条才是主证据 |

---

## 七、下一轮的最低动作清单

按性价比排，前三条都不需要进机：

1. **把 01 的 19 条路由逐条打一遍**（19 个请求），记录响应体指纹，把"哪些端点对外"从 `U` 抬到 `D`。
   这一步直接决定根链 ① 到底是"被 nginx 挡"还是"被 nginx 挡了一部分"。
2. **确认 03 挂在哪个 host**。仓库里没有它的 nginx 配置，但它总得有个入口 ——
   从 `ecupdate.xiuta.cn` 的兄弟域名里找，或者从 01 的 nginx 配置里找 `proxy_pass`。
3. **处理 51 处 unwrap**。单独一轮，不混进安全修复。
4. 需要进机才能做的：`/etc/` 下的 root 消费者枚举、生产 `config.toml` 里 `storage_path` 的真实值、
   `auth-push.service` 与 `push_gateway.py` 的实际内容（这两个文件**不在仓库**，
   `grep auth-push|push_gateway|auth_new` 全仓 0 命中，只有 R63 的生产侧观测）。

---

## 八、本轮请求计数

| 目标 | 请求数 | 登录成功 | 写入 |
|---|---|---|---|
| `121.196.103.96`（经 `ecupdate.xiuta.cn`） | **6** | 0 | 0 |
| 03 的任何入口 | 0 | 0 | 0 |
| `468` / `1214` / `1314` | 0 | 0 | 0 |
| **累计（R65）** | **6** | **0** | **0** |

全部来自 `178.128.28.113`（DO sgp1），非本机 IP。droplet 与 SSH key 均已销毁并复查 404。
