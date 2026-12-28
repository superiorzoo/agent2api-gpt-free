//! agent2api-gpt-free：ChatGPT 免费号网页通道生图/改图插件（provider_category: "web"）。

mod account;
mod auth;
mod http;
mod image_gen;
mod login;
mod models;
mod pow;
mod quota;
mod turnstile;
mod txt;
mod util;
mod webapi;

use agent2api_wasm_sdk::{self as sdk, error_rules::{attach, class}, json, Error, Result, Value};

const PROVIDER_ID: &str = "gpt-free";

fn metadata() -> Value {
    let meta = json!({
        "id": PROVIDER_ID,
        "label": "ChatGPT 免费生图",
        "order": 100,
        "capabilities": {
            "chat": false,
            "stateful": true,
            "refresh": true,
            "model_refresh": false,
            "usage": true,
            "checkin": false,
            "claims": false,
            "web_login": true,
            "anonymous_default_session": false,
            "env_credentials": false,
            "supports_default_model": false,
            "system_proxy_when_unset": false,
            "sse_model_rewrite": false,
            "sse_strip_newline_chunks": false,
            "refresh_uses_account": true
        },
        "login_methods": [
            {
                "kind": "token",
                "label": "导入 ChatGPT Token",
                "placeholder": "Access Token（可附 Refresh Token）",
                "extra_fields": [
                    { "key": "refreshToken", "label": "Refresh Token（可选）", "optional": true, "multiline": false, "secret": true }
                ]
            }
        ],
        "account_features": {
            "identifier": ["email", "uid"],
            "expiry": ["expiresAt"],
            "usage": true,
            "concurrency": true,
            "concurrency_default": 1
        },
        "usage_query": { "concurrency": 1, "min_interval_ms": 2000 },
        "error_semantics": [
            { "semantic": "relogin_required", "codes": ["token_invalidated", "refresh_token_expired", "relogin_failed", "account_deactivated"] },
            { "semantic": "refresh_unconfirmed", "codes": ["refresh_unconfirmed"] },
            { "semantic": "verification_required", "codes": ["email_otp_required", "upstream_challenge", "mfa_requires_totp"] },
            { "semantic": "quota_exhausted", "codes": ["quota_exhausted"] },
            { "semantic": "no_usage_retry", "codes": ["content_policy_violation", "upstream_prepare_rejected", "model_not_supported", "invalid_prompt", "invalid_n", "invalid_image_input"] }
        ],
        "default_models": models::models()
    });
    attach(
        meta,
        vec![
            class("auth", &[401], &["token_invalidated", "refresh_token_expired", "relogin_failed"]),
            class("quota", &[429], &["quota_exhausted"]),
            class("content", &[400], &["content_policy_violation"]),
            class("rate_limit", &[429], &["rate_limited"]),
        ],
        vec![],
    )
}

fn classify(params: &Value) -> Value {
    let status = params["status"].as_u64().unwrap_or(502) as u16;
    let body = &params["body"];
    let msg = body.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("");
    if status == 401 || code == "token_invalidated" || code == "refresh_token_expired" {
        let text = if msg.is_empty() { "ChatGPT 登录态失效".to_string() } else { msg };
        return json!({ "kind": "token_expired", "status": 401, "message": text });
    }
    if status == 429 || code == "quota_exhausted" {
        let text = if msg.is_empty() { "生图额度不足或限流".to_string() } else { msg };
        return json!({ "kind": "quota_limited", "status": 429, "message": text });
    }
    if code == "content_policy_violation" {
        let text = if msg.is_empty() { "内容策略拒绝".to_string() } else { msg };
        return json!({ "kind": "content_blocked", "status": 400, "message": text });
    }
    json!({
        "kind": "fatal",
        "status": if (400..600).contains(&status) { status } else { 502 },
        "message": if msg.is_empty() { format!("上游请求失败（HTTP {status}）") } else { msg }
    })
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "provider.info" => Ok(metadata()),
        "ping" => Ok(json!(true)),
        "admin.action" if params["action"] == "auth.methods" => Ok(login::methods(params["payload"]["locale"].as_str().unwrap_or("zh-CN"))),
        "admin.action" if params["action"] == "quota.sources" => {
            let sources = params["payload"]["report"]["quotaSources"].clone();
            Ok(if sources.is_array() { sources } else { json!([]) })
        }
        "account.normalize" => account::normalize(&params),
        "account.view" => Ok(account::view(&params["secret"])),
        "account.identity" => Ok(json!(account::identity(&params["secret"]))),
        "token.ensure" => Ok(json!(account::ensure_token(false)?)),
        "token.refresh" => Ok(json!(account::ensure_token(true)?)),
        "token.expiring" => Ok(json!(account::expiring(&params))),
        "models.list" | "models.refresh" => models::list(),
        "usage.query" => quota::query(),
        "images.capabilities" => Ok(json!({ "generation": true, "editing": true })),
        "images.generate" => image_gen::generate(&params, false),
        "images.edit" => image_gen::generate(&params, true),
        "classify" => Ok(classify(&params)),
        "is_error_response" => {
            let status = params["status"].as_u64().unwrap_or(502);
            Ok(json!(!(200..300).contains(&status)))
        }
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "本插件仅提供生图能力" })),
        "cooldown_models" => Ok(json!({ "models": [] })),
        _ => Err(Error::unsupported()),
    }
}

sdk::export_provider!(handle);
