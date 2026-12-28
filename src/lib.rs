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
            // token_invalidated 不放进 relogin_required：保留宿主 usage.query 遇普通 401 先调 token.refresh 续期再重试一次的流程
            { "semantic": "relogin_required", "codes": ["refresh_token_expired", "account_deactivated", "password_verify_failed", "relogin_failed"] },
            { "semantic": "refresh_unconfirmed", "codes": ["refresh_unconfirmed"] },
            { "semantic": "verification_required", "codes": ["email_otp_required", "upstream_challenge", "mfa_requires_totp"] },
            { "semantic": "quota_exhausted", "codes": ["quota_exhausted"] },
            // no_usage_retry 在宿主语义里表示“余额查询失败不重试”（implies_relogin=false），仅用于续期/额度查询临时错误
            { "semantic": "no_usage_retry", "codes": ["refresh_temporarily_unavailable", "refresh_transient_blocked", "refresh_rejected_retryable", "login_rate_limited", "login_temp_failed", "upstream_quota_missing", "credential_changed", "totp_verify_failed", "token_exchange_failed"] }
        ],
        "default_models": models::models()
    });
    attach(
        meta,
        vec![
            class("auth", &[401], &["token_invalidated", "refresh_token_expired", "relogin_failed"]),
            class("auth", &[400], &["password_verify_failed"]),
            class("quota", &[429], &["quota_exhausted"]),
            class("rate_limit", &[429], &["rate_limited"]),
            // 参数/内容类确定性错误 hard_stop：ReturnError，不冷却、不整家降级、不换号重发
            hard_class("bad_request", &[400], &["invalid_prompt", "invalid_n", "model_not_supported", "invalid_image_input", "missing_reference_image", "too_many_images", "unsupported_parameter", "invalid_size", "reference_fetch_failed"]),
            hard_class("bad_request", &[400, 422], &["upstream_prepare_rejected"]),
            hard_class("content", &[400], &["content_policy_violation"]),
        ],
        vec![],
    )
}

fn hard_class(kind: &str, statuses: &[u16], codes: &[&str]) -> Value {
    let mut v = class(kind, statuses, codes);
    v["hardStop"] = json!(true);
    v
}

fn classify(params: &Value) -> Value {
    let status = params["status"].as_u64().unwrap_or(502) as u16;
    let raw_body = &params["body"];
    let decoded;
    let body = if let Some(s) = raw_body.as_str() {
        decoded = serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({ "message": s }));
        &decoded
    } else {
        raw_body
    };
    let nested = body.get("error").filter(|v| v.is_object()).unwrap_or(body);
    let msg = nested.get("message").or_else(|| body.get("message")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let code = body.get("providerCode").or_else(|| body.get("provider_code")).or_else(|| nested.get("code")).or_else(|| body.get("code")).and_then(|v| v.as_str()).unwrap_or("");
    if (status == 401 && !matches!(code, "password_verify_failed" | "upstream_challenge")) || matches!(code, "token_invalidated" | "refresh_token_expired" | "relogin_required") {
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
        // error.policy / retry.decision 只在对话与 HTTP 计划链路调用；images.generate/edit 的防重扣费
        // 依赖宿主对 HTTP >= 500 转 image_output_uncertain 及 error_rules 的 hardStop 规则。
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "本插件仅提供生图能力" })),
        "cooldown_models" => Ok(json!({ "models": [] })),
        _ => Err(Error::unsupported()),
    }
}

sdk::export_provider!(handle);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_semantics_and_hard_stop_rules_valid() {
        let m = metadata();
        let semantics = m["error_semantics"].as_array().unwrap();
        for entry in semantics {
            let codes: Vec<&str> = entry["codes"].as_array().unwrap().iter().filter_map(|c| c.as_str()).collect();
            if entry["semantic"] == "relogin_required" {
                assert!(!codes.contains(&"token_invalidated"), "token_invalidated 不应阻断宿主先刷新 RT 的流程");
            }
            if entry["semantic"] == "no_usage_retry" {
                for c in codes {
                    assert_ne!(c, "content_policy_violation");
                    assert_ne!(c, "invalid_prompt");
                }
            }
        }
        let classes = m["error_classifications"].as_array().expect("error_classifications attached");
        let hs: Vec<&Value> = classes.iter().filter(|c| c["hardStop"] == json!(true)).collect();
        assert_eq!(hs.len(), 3);
        for c in &hs {
            assert!(c["kind"].is_string() && c["codes"].is_array() && c["statuses"].is_array());
        }
    }

    #[test]
    fn classify_handles_provider_code_and_string_body() {
        let r = classify(&json!({"status": 401, "body": {"providerCode": "password_verify_failed", "message": "bad pw"}}));
        assert_eq!(r["kind"], "fatal");
        let r2 = classify(&json!({"status": 401, "body": "{\"message\":\"token expired\"}"}));
        assert_eq!(r2["kind"], "token_expired");
        assert_eq!(r2["message"], "token expired");
        let r3 = classify(&json!({"status": 429, "body": {"providerCode": "quota_exhausted"}}));
        assert_eq!(r3["kind"], "quota_limited");
    }
}
