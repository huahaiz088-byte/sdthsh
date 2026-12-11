# R65_03 · 不依赖 logrotate 的 root 消费者

> 任务书的第 3 条要求"回到源码，继续找不依赖 logrotate 的 root 消费者、systemd 服务、定时任务和高权限文件写入链"。
> 这一节先把 M1 闭合，再给出全量搜索结果，最后说明为什么结论仍然是"不可远程利用"。

---

## 一、M1 闭合：01 确实以 root 运行

R64 卡在这一格：仓库里 `updateEC.service.vendor:12` 写 `User=root`，但 `Type=forking` + 包装脚本可能降权，所以只能标"档 C，未知"。

**这一轮找到了包装脚本本身。** `04_deployment_config/` 里有三个变体：

```
updateEC-service.sh.upstream-master
updateEC-service.sh.vendor-ecupdate
updateEC-service.sh.vendor-ecupdate-linux
```

三个文件的 `start_service()` 完全一致，第 56 行：

```bash
nohup "$(realpath "$APP_PATH")" > "$(realpath "$LOG_FILE")" 2>&1 &
```

全文件搜降权动作：

```bash
$ grep -n "nohup\|su \|runuser\|setuid\|sudo" updateEC-service.sh.*
updateEC-service.sh.upstream-master:56:    nohup "$(realpath "$APP_PATH")" > ...
updateEC-service.sh.vendor-ecupdate:56:    nohup "$(realpath "$APP_PATH")" > ...
updateEC-service.sh.vendor-ecupdate-linux:56:    nohup "$(realpath "$APP_PATH")" > ...
```

**零命中降权。** 调用链：

```
systemd  User=root
   └─ ExecStart=/data/ecupdate-linux/updateEC-service.sh start
        └─ nohup /data/ecupdate-linux/updateEC  ← 继承 root euid
```

**M1 = root，档 A（源码 + 部署配置），不再是 U。**

### 这条为什么重要

它把 logrotate 链的第 ④ 环从"条件性"变成"通过"：

`FileStorage::save_file`（`storage/file.rs:20-32`）对写出的文件显式 `set_mode(0o644)`。以 root 身份写 ⇒ `st_uid == 0`、`st_mode & 0022 == 0`，logrotate 的两道门（属主 + 无组/其他写位）**全部通过**。

R63 那句"www 写的文件被属主门拦"在**这个部署形态下根本不成立** —— 因为写文件的不是 www。

---

## 二、全量搜索：还有哪些 root 消费者

### 2.1 搜索范围与方法

```bash
grep -rn "/etc/\|/usr/\|/var/spool\|/root/\|systemctl\|crontab\|/lib/systemd" \
     --include=*.rs --include=*.js --include=*.sh --include=*.py \
     --include=*.service --include=*.vendor .
```

三棵树（01 Rust / 02 Node / 03 Salvo）+ `04_deployment_config/`。

### 2.2 结果

| # | 消费者 | 是否 root | 能否被上传内容驱动 | 状态 |
|---|---|---|---|---|
| 1 | **logrotate**（系统） | 是 | 是（写 `/etc/logrotate.d/x.y.iec`） | 入口被 nginx 403 挡住（D） |
| 2 | **01 自己**（`updateEC`） | **是**（M1 已闭合） | 是（上传就是它的功能） | 它的写入原语不可达（D） |
| 3 | 02 的 pm2 `--watch` | 取决于部署用户 | 是（改 `api/server.js`） | **02 未部署**；且上传只能写 `<project>.iec`，改不到 `server.js` |
| 4 | `auth-push.service` + `push_gateway.py` | 是（R63 生产侧观测） | 未知 | **不在仓库**，本轮无法验证 |
| 5 | EasyClick 客户端引擎（消费 `.iec`） | 未知 | 是（下载即安装） | **闭源**，无源码 |
| 6 | `deploy.sh` 的 `sudo` 写 nginx 配置 | 是 | 否（人工执行） | 一次性部署脚本，无请求触发面 |
| 7 | 03 的 systemd / 反代 | 未知 | — | **仓库里没有 03 的任何 unit 或 nginx 配置** |

### 2.3 逐个说明

**#3 · 02 的 pm2 `--watch`（新发现 V-65-03）**

`02/update/deploy.sh:44-47`：

```bash
sudo mkdir -p $PROJECT_DIR $LOG_DIR
sudo chown -R $USER:$USER $PROJECT_DIR $LOG_DIR
cp -r . $PROJECT_DIR
npm install
pm2 start api/server.js --name "easyclick-update" --watch
```

`--watch` 的意思是"文件变了就重启进程"。项目目录 `chown -R $USER`，如果部署时 `$USER=root`（用 root 跑 deploy.sh 很常见），那么：

> 写 `api/server.js` → pm2 检测到变化 → 重启 → 新代码以 root 跑。

**但 02 的写入面到不了 `server.js`**：上传落盘名是 `<project>.iec` / `<project>.json`，项目名有严格正则。所以这条链**在当前代码里不可触发**，只是一个设计缺陷（"上传目录和代码目录在同一个被 watch 的树里"）。

而且 02 未部署（R62 结论，本轮未复核）。

**#4 · `auth-push.service` / `push_gateway.py`**

```bash
$ grep -rn "auth-push\|push_gateway\|auth_new" src_audit/jyfdtumj/
(0 results)
```

R63 把它列为"最值钱一条"，但**全部来自生产侧观测，源码不在仓库**。本轮无法推进，只能保持"无法验证"。

**#5 · `.iec` 消费者**

`easyclick_client_update_evidence_20261211/00_README.md` 明确写了：

> 负责"请求 `/api/check/update`、下载 `.iec`、校验 MD5、安装更新"的那段代码，我们一份都没有。它属于 EasyClick 引擎，闭源。

`.iec` 是 `IEC2` 容器（本轮从生产实测下载到 3,363,524 B，magic `IEC2`，熵接近 8），解包需要密钥，我们只有 6 个样本、没有明文。

所以"上传恶意 `.iec` → 某个 root 权限的模拟器/引擎执行"这条链：

- 上传不可达（nginx 403）
- 即使可达，消费端的权限**未知**
- 消费端是否与 01 同机**未知**

**档 E，不作为结论。**

**#6 · `deploy.sh`**

`sudo bash -c 'cat > /etc/nginx/sites-available/easyclick <<EOF ...'`、`sudo ln -s`、`sudo systemctl restart nginx`。全是人工执行的一次性动作，没有请求触发面。**不是攻击面。**

---

## 三、为什么结论是"不可远程利用"

五环状态：

| 环 | 内容 | 结论 | 档 |
|---|---|---|---|
| ① | 未认证写入 `POST /api/upload/file`，`version` 走 `Path::join` 丢前缀 | 修前成立，**但公网 403** | A + D |
| ② | 落点 `/etc/logrotate.d/x.y.iec`（两个点号） | 成立 | A |
| ③ | logrotate `include <dir>` 读目录下所有文件，`defTabooExts` 无 `.iec` | 成立 | A |
| ④ | 属主门：`st_uid==0` 且 `mode&0022==0` | **通过**（01 是 root，写 0644） | **A** |
| ⑤ | `postrotate` → `execl("/bin/sh","sh","-c",script)` as root | 成立（`save_euid`=0，写 `su` 不降权） | A |

**唯一断的是 ①，而 ① 断在 nginx。**

这是本轮最重要的一句话：**这条链的防线不在代码里，在一个 nginx 的 location 白名单里。** 那个白名单不在仓库、没有版本控制、没有测试、没有任何人会在改路由时想起它。

---

## 四、生产 443 的实际暴露面（档 D）

从 `178.128.28.113`（DO sgp1，非本机）实测，6 个请求：

| # | 请求 | 结果 | 判读 |
|---|---|---|---|
| 1 | `GET /` | 302 | 跳转（未跟随） |
| 2 | `GET /api/check/update?project=momonew&version=0.0.0` | **200** `application/json` 329 B | **应用可达** |
| 3 | `GET /api/download/momonew/latest` | **200** `octet-stream` 3,363,524 B，magic `IEC2` | 下载可达 |
| 4 | `GET /api/get/projects` | **403** 146 B `text/html` nginx | nginx 挡 |
| 5 | `POST /api/upload/file`（空体） | **403** 146 B nginx | **写入原语不可达** |
| 6 | `POST /api/version/switch`（无令牌） | **403** 146 B nginx | 管理接口不可达 |

判据说明：403 的响应体是 `146 B` 的 nginx 默认页，和应用的 JSON 错误体（`{"error":...}`）在 `Content-Type` 与字节数上都不同。这不是"看状态码猜"，是**看响应体指纹**。

**结论：nginx 只放行了 `check_update` 和 `download` 两个只读的客户端接口。** 其余全部 403。

### 这条与 R64 的关系

R64 的结论是"入口没找到"，依据是 `https://121.196.103.96/api/get/projects` 返回 nginx 404。

**那个判据是错的**：nginx 按 `server_name` 分 vhost，IP 直连落 default server，返回 404 是**预期行为**，推不出"没有反代"。R65 带上 `Host: ecupdate.xiuta.cn` 之后，同一个路径返回的是 **403**（不是 404），而 `check_update` 返回 **200 的 JSON**。

**同一个服务，同一个端口，换一个 Host 头，结论从"不可达"变成"可达但有白名单"。**

---

## 五、剩余的可推进方向

| 方向 | 能回答什么 | 需要什么 |
|---|---|---|
| 进机跑 `ps -o uid,cmd -C updateEC` | 把 M1 从档 A 升到档 D | 一条命令，需要进机通道 |
| 读 nginx 配置（`/www/server/panel/vhost/nginx/*.conf`） | 白名单是谁配的、还有哪些 location、有没有 `internal` 误用 | 需要进机 |
| 拿 `push_gateway.py` + `auth-push.service` | 闭合 R63 那条"最值钱"的链 | 文件本身 |
| 拿 EasyClick 引擎二进制 | 判断 `.iec` 消费端的权限 | 安装包 |

**四条都需要进机或拿文件，本轮一条都不具备。**

所以本轮的诚实结论是：**root 链的五个环里有四个已被证实成立，第五个（入口）被一个不在仓库里的 nginx 规则挡住。这条链既不能说"已否证"，也不能说"可利用"——它是"四环成立 + 一环由外部配置兜底"。**
