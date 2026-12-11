#!/usr/bin/env bash
# R65 生产面探测脚本（从 R65 执行时的 SSH 内联命令复原，参数化以便复跑）
#
# 用法：
#   TARGET=ecupdate.xiuta.cn ./probe.sh              # 默认目标
#   TARGET=example.com      ./probe.sh
#
# 只发 GET 与空体 POST。不发带 body 的写请求，不带凭据，不跟随跳转。
# 每条都记录 code / bytes / content_type —— 判据是响应体指纹，不是状态码。

set -u
TARGET="${TARGET:-ecupdate.xiuta.cn}"
OUT="${OUT:-./probe_out}"
UA="${UA:-curl/8}"
CONNECT_TIMEOUT="${CONNECT_TIMEOUT:-8}"
MAX_TIME="${MAX_TIME:-20}"

mkdir -p "$OUT"
CURL=(curl -sk --max-time "$MAX_TIME" --connect-timeout "$CONNECT_TIMEOUT" -A "$UA")

hit() {
  # hit <name> <method> <path> [extra curl args...]
  local name="$1" method="$2" path="$3"; shift 3
  local body="$OUT/$name.body" meta
  meta=$("${CURL[@]}" -o "$body" -w 'code=%{http_code} bytes=%{size_download} type=%{content_type}' \
         -X "$method" "$@" "https://$TARGET$path")
  local magic
  magic=$(od -An -tx1 -N4 "$body" 2>/dev/null | tr -d ' \n')
  printf '%-12s %-6s %-46s %s magic=%s\n' "$name" "$method" "$path" "$meta" "${magic:-none}"
}

echo "vantage=$("${CURL[@]}" -m 8 https://api.ipify.org 2>/dev/null || echo unknown)"
echo "target=$TARGET"
echo "-----"

# 控制组：确认 443 上确实是 nginx 在应答（302 到 https，body 0 字节）
hit ctl-root      GET  "/"

# 读端点
hit read-projects GET  "/api/get/projects"
hit read-check    GET  "/api/check/update?project=momonew&version=0.0.0"

# 写端点（空体，缺参数必被应用拒；用来判断 nginx 层是否放行到应用）
hit write-upload  POST "/api/upload/file" -H "Content-Length: 0"
hit write-switch  POST "/api/version/switch?project=x&version=1"

# 下载（3 MB 级，只留前 16 字节判断 magic）
hit read-download GET  "/api/download/momonew/latest"

echo "-----"
echo "body files in $OUT/"
echo "判定：146 B + text/html + nginx 签名 = nginx 层拦；application/json = 应用应答"
