/*!
 * EC Project Manager - 鉴权与参数守卫（R63 新增）
 *
 * @description 03 原本「全路由零认证 + CORS *」。本模块提供两个最小守卫：
 *  - `token_ok`：配置了 `EC_API_TOKEN` 时校验 Bearer / X-Api-Token
 *  - `require_project_id`：把路径参数 `{id}` 先按 UUID 形状校验再交给业务层
 */

use salvo::prelude::*;

/// 令牌校验。未配置 `EC_API_TOKEN` 时返回 true —— 此时 `main.rs` 会强制只监听回环地址。
pub fn token_ok(req: &Request) -> bool {
    let expect = match std::env::var("EC_API_TOKEN") {
        Ok(v) if !v.is_empty() => v,
        _ => return true,
    };
    let got = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v).to_string())
        .or_else(|| {
            req.headers()
                .get("x-api-token")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.to_string())
        });
    matches!(got, Some(g) if g == expect)
}

/// 取路径参数 `{id}` 并做 UUID 形状校验。03 的项目 ID 全部由 `Uuid::new_v4()` 生成。
pub fn require_project_id(req: &Request) -> Result<String, &'static str> {
    let id = req.param::<String>("id").ok_or("缺少项目 ID")?;
    crate::utils::safe_path::validate_uuid(&id).map_err(|_| "项目 ID 必须是 UUID")?;
    Ok(id)
}
