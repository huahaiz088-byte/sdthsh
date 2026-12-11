# logrotate 探针 · C-1 第 ④⑤ 环验证记录

> 目的：只用上游源码，回答 R63_02 链 C-1 的两个 E 级字段 —— ④ root 进程会不会读 `.iec`、⑤ 读到了会不会以 root 执行。
> 纪律：不碰生产、不装软件、不猜版本行为。结论全部给到文件 + 行号。
> 结果：**④ 环否证**（不是「未验证」，是「确认不成立」）。C-1 直接变体死。

---

## 0. 取证对象

| 文件 | 来源 | 大小 | sha256 前 12 | 行数 |
|---|---|---|---|---|
| `config.c`（master） | GitHub contents API，默认分支 | 92,038 B | `2eebd25daf81` | 2,509 |
| `logrotate.c`（master） | 同上 | 116,578 B | `8ec3e2e642ba` | 3,619 |
| `c3140.c`（tag `3.14.0`） | Gitee 镜像 `mirrors/logrotate@3.14.0`（GitHub API 已限流、raw 域名 TLS 不通） | 50,262 B | — | 1,930 |

选 3.14.0 的理由：目标机是 Alibaba Cloud Linux 3（RHEL8 系），基线包为 `logrotate-3.14.0`。**版本决定结论，所以两个版本都查。**

---

## 1. 后缀这一环：`.iec` 确实能过 taboo 过滤（R63 原结论成立）

`config.c:142-169` 的 `defTabooExts[]` 全表（逐字）：

```
",v" ".bak" ".cfsaved" ".disabled" ".dpkg-bak" ".dpkg-del" ".dpkg-dist"
".dpkg-new" ".dpkg-old" ".dpkg-tmp" ".new" ".old" ".orig" ".pacnew" ".pacorig"
".pacsave" ".rhn-cfg-tmp-*" ".rpmnew" ".rpmorig" ".rpmsave" ".swp" ".ucf-dist"
".ucf-new" ".ucf-old" "~"
```

`.iec` 不在表里。`checkFile()`（`config.c:671-692`）只做两件事：拒绝 `.` / `..`，拒绝命中 taboo glob。所以 `ec.v1.iec` 返回 1。

`readConfigPath()`（`config.c:864` 起）在 `S_ISDIR` 分支里 `opendir` → `readdir` → `checkFile` 过滤 → `qsort` → `chdir(path)` → 对每个幸存文件调 `readConfigFile(namelist[i], defConfig)`。3.14.0 结构相同（`c3140.c:579-648`）。

⇒ **「目录扫描不按后缀白名单」这一点成立。R63 上一版的 ④ 环前半段没错。**

---

## 2. 属主这一环：`readConfigFile` 直接拒绝非 root 属主的配置文件（决定性）

master `config.c:1283-1305`：

```c
if (getuid() == ROOT_UID) {
    if ((sb_config.st_mode & 07533) != 0400) {
        message(MESS_WARN, "Potentially dangerous mode on %s: 0%o\n", ...);
    }
    if (sb_config.st_mode & 0022) {
        message(MESS_ERROR,
                "Ignoring %s because it is writable by group or others.\n", configFile);
        close(fd); return 1;
    }
    if (sb_config.st_uid != ROOT_UID) {
        message(MESS_ERROR,
                "Ignoring %s because the file owner is wrong (should be root or user with uid 0).\n",
                configFile);
        close(fd); return 1;
    }
}
```

3.14.0 `c3140.c:944-976` 同一逻辑（措辞 `it is writable by group or others`，属主分支多一次 `getpwuid(ROOT_UID)` 比对，仍然要求 `st_uid == 0`）：

```c
if (sb_config.st_uid != ROOT_UID && (pw == NULL ||
        sb.st_uid != pw->pw_uid || pw->pw_uid != ROOT_UID)) {
    message(MESS_ERROR,
            "Ignoring %s because the file owner is wrong (should be root or user with uid 0).\n",
            configFile);
    close(fd); return 0;
}
```

`www` 在 `/etc/logrotate.d/` 里创建的文件，属主必然是 `www`（uid≠0）。**校验失败 ⇒ 文件根本不被解析 ⇒ `postrotate` 不存在。**

⇒ **C-1 的第 ④ 环断在这里，而且与版本无关：3.14.0 与 master 都拦。**

顺带记一条**不是防线**的东西：`findNeedRotating`（`logrotate.c:1497-1530`）里那个「父目录不能是 world-writable / 非 root 组可写」的检查，条件是 `(log->flags & LOG_FLAG_SU) == 0 && getuid() == ROOT_UID`。攻击者只要在自己写的配置块里加一行 `su root root`，这个检查就整个跳过（`LOG_FLAG_SU` 被置位）。它自己的报错文案还在教人加 `su`。**不能把它当缓解措施。**

---

## 3. 执行这一环：`postrotate` 确实是 `/bin/sh -c`，且 `su` 拦不住（成立，但对 C-1 已无意义）

master `logrotate.c:619-649`：

```c
static int runScript(const struct logInfo *log, const char *logfn,
                     const char *logrotfn, const char *script, const char **errmsg)
{
    ...
    pid = fork();
    if (pid == 0) {
        if (log->flags & LOG_FLAG_SU) {
            if (switch_user_back_permanently() != 0) { exit(1); }
        }
        execl("/bin/sh", "sh", "-c", (char *) script, "logrotate_script",
              (char *) logfn, (char *) logrotfn, (char *) NULL);
        ...
    }
    return waitpid_checked(pid, errmsg);
}
```

调用点 `logrotate.c:2841-2871`：`if (log->post && ...)` → `runScript(log, logfn, logrotfn, log->post, &errmsg)`。

`su` 为什么不能降权：`switch_user_back_permanently()`（`logrotate.c:280-287`）→ `switch_user(save_euid, save_egid)`，而 `save_euid` 是进程启动时的 `geteuid()`。logrotate 由 cron.daily 以 root 拉起 ⇒ `save_euid = 0` ⇒ 子进程回到 root 再 `execl`。配置里写 `su www www` 也没用。

触发门槛：`postrotate` 要求 `numRotated > 0`（`logrotate.c:2841-2849`，否则打印 "not running postrotate script, since no logs were rotated"），`numRotated` 来自 `state->doRotate`（`:2718-2726`）。攻击者写配置时可自选目标日志并加 `size 1`，自己造一个 2 字节文件即可让轮转必然发生。**这一环可控。**

⇒ ⑤ 环从 E 升到 **A**（源码确证），但它现在只对「root 自己写文件」的变体有意义。

---

## 4. 一条看着像绕过的路径：符号链接（不通）

`readConfigFile` 用 `open(configFile, O_RDONLY)`（master `:1257`，3.14.0 同），**没有 `O_NOFOLLOW`**。所以 `/etc/logrotate.d/x.iec -> /某个 root 拥有的文件` 会通过属主校验（`fstat` 看的是目标）。

但要用它，前提是**已存在一个内容受控的 root 属主文件**。能造出这种文件，说明已经有 root 级写入 —— 又回到「已经是 root」。**这不是绕过，是循环论证。**

同理，硬链接需要目标目录可写，`/etc/logrotate.d` 是 `root:root 0755`。**不通。**

---

## 5. 判定

| 环 | 原档位 | 现档位 | 依据 |
|---|---|---|---|
| ④ 目录扫描接受 `.iec` | E | **A（成立）** | `config.c:142-169` / `:671-692` / `:864` |
| ④ 配置文件被解析 | E | **A（否证）** | `config.c:1298-1304`；`c3140.c:967-975` |
| ⑤ `postrotate` 以 root 执行 | E | **A（成立）** | `logrotate.c:619-649` / `:2841-2871` / `:280-287` |

**C-1（www 直接写 `/etc/logrotate.d/*.iec` → root）否证。断点：属主校验，不是后缀。版本无关。**

**残余变体 C-1'**：由 root 身份的 01 进程写这个文件 → 属主校验通过 → 链成立，但**logrotate 变成多余的一环**，因为「以 root 写任意路径任意内容」本身就已经是 root 代码执行（写 `/etc/cron.d/`、`/root/.ssh/authorized_keys`、`/etc/ld.so.preload` 都行，不需要后缀，也不需要等 cron.daily）。C-1' 的全部价值落在 M1/M2 两个部署事实上，与 logrotate 无关。

---

## 6. 未执行的部分（如实标注）

- **没有跑容器验证**。本机无 Docker / 无 Linux 运行时，`docker run` 无法执行。上面的结论全部来自源码阅读，不是运行时观测。
- 若要在目标同版本环境复核，最小只读命令（不改任何配置）：
  ```bash
  logrotate --version
  ls -ld /etc/logrotate.d
  # 造一个非 root 属主的 .iec，只看 logrotate -d 是否报 "file owner is wrong"
  install -o nobody -g nobody -m 0644 /dev/null /etc/logrotate.d/_probe.iec
  logrotate -d /etc/logrotate.conf 2>&1 | grep -i "_probe"
  rm -f /etc/logrotate.d/_probe.iec
  ```
  预期：`Ignoring /etc/logrotate.d/_probe.iec because the file owner is wrong`。
  **注意这条会写 `/etc/logrotate.d/`，属于对生产的写操作，本轮授权范围内不执行。**

---

## 7. 这一轮的方法论教训（第 11 次「核验器自身要核验」）

上一版 R63_02 我只查了 `tabooext` 就宣布「`.iec` 能落进 `/etc/logrotate.d`」，把一个**必要条件**当成了**充分条件**。真实判定要过两道门：文件名过滤 + 文件属主/权限校验。我漏了第二道。

这和 R62-E（把框架处理后的 filename 当原值）、R63（`create_dir_all` 编译错）是同一类错：**只验证了自己想到的那一道门。**
