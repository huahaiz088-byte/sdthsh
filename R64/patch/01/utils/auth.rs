/*!
 * EasyClick 更新系统 - 管理接口门禁（R63 新增）
 *
 * @description 01 原本 18 个路由全部零认证。下载/检查类接口必须对客户端开放
 * （客户端不带令牌），但**状态变更类**接口没有任何理由匿名可用。
 *
 * 本模块只做一件事：`admin_gate` 对管理类接口做令牌校验。
 *  - 未配置 `EC_ADMIN_TOKEN` => **默认拒绝**（503），不是默认放行
 *  - 已配置 => 校验 `Authorization: Bearer <token>` 或 `X-Admin-Token`
 *
 * 为什么默认拒绝而不是默认放行：默认放行等于没修。宁可让运维在升级后
 * 看到 503 并去配一个环境变量，也不要让「忘了配」变成「继续裸奔」。
 */

use actix_web::{HttpRequest, HttpResponse};
use serde_json::json;

/// 常量时间比较，避免逐字节提前返回泄漏令牌前缀。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 管理接口门禁。`Some(resp)` = 立即返回；`None` = 放行。
pub fn admin_gate(req: &HttpRequest) -> Option<HttpResponse> {
    let expect = std::env::var("EC_ADMIN_TOKEN").unwrap_or_default();
    if expect.is_empty() {
        return Some(
            HttpResponse::ServiceUnavailable().json(json!({
                "error": "管理接口已禁用：未配置 EC_ADMIN_TOKEN",
                "hint": "设置 EC_ADMIN_TOKEN=<随机串> 后重启服务；/api/check/update 与 /api/download/* 不受影响"
            })),
        );
    }

    let got = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v).trim().to_string())
        .or_else(|| {
            req.headers()
                .get("x-admin-token")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
        });

    match got {
        Some(g) if ct_eq(g.as_bytes(), expect.as_bytes()) => None,
        Some(_) => Some(
            HttpResponse::Unauthorized().json(json!({"error": "管理令牌无效"})),
        ),
        None => Some(
            HttpResponse::Unauthorized().json(json!({"error": "缺少管理令牌"})),
        ),
    }
}
