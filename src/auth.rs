//! 登录与令牌刷新：邮箱+密码+TOTP（OpenAI OAuth，非 Codex CLI）与 Refresh Token 续期。
//! 协议参考 magpie-gptpool python/auth_worker.py（上游源自 yang0/chatgpt2api-dsh scripts/auth-worker.py，MIT）与 chatgpt2api internal/service/account.go（MIT，见 licenses/THIRD_PARTY.md）。

use agent2api_wasm_sdk::{Error, Result, Value};
use hmac::{Hmac, Mac};
use serde_json::{json, Value as JsonValue};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::http::{self, CookieJar};
use crate::{pow, util};

pub const AUTH_BASE: &str = "https://auth.openai.com";
pub const CLIENT_ID: &str = "app_2SKx67EdpoN0G6j64rFvigXD";
pub const AUDIENCE: &str = "https://api.openai.com/v1";
pub const REDIRECT_URI: &str = "https://platform.openai.com/auth/callback";
pub const AUTH0_CLIENT: &str = "eyJuYW1lIjoiYXV0aDAtc3BhLWpzIiwidmVyc2lvbiI6IjEuMjEuMCJ9";
const SEC_CH_UA: &str = "\"Chromium\";v=\"145\", \"Google Chrome\";v=\"145\", \"Not/A)Brand\";v=\"99\"";

#[derive(Debug, Clone)]
pub struct TokenBundle {
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: String,
}

fn bundle_from_value(v: &Value) -> Option<TokenBundle> {
    let at = v.get("access_token")?.as_str()?.trim().to_string();
    if at.is_empty() {
        return None;
    }
    Some(TokenBundle {
        access_token: at,
        refresh_token: v.get("refresh_token").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
        id_token: v.get("id_token").and_then(|x| x.as_str()).unwrap_or("").trim().to_string(),
    })
}

pub fn totp_code(secret: &str, now_sec: i64) -> Result<String> {
    let normalized: String = secret
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
        .collect();
    if normalized.is_empty() {
        return Err(Error::http(400, "TOTP Secret 为空").with_code("invalid_totp_secret"));
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut buffer: u32 = 0;
    let mut bytes: Vec<u8> = Vec::new();
    for ch in normalized.bytes() {
        let Some(pos) = alphabet.iter().position(|&b| b == ch) else {
            return Err(Error::http(400, "2FA Secret 不是有效的 Base32 字符串").with_code("invalid_totp_secret"));
        };
        buffer = (buffer << 5) | (pos as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((buffer >> bits) & 0xFF) as u8);
            buffer &= (1u32 << bits).wrapping_sub(1);
        }
    }
    let counter = (now_sec.div_euclid(30)) as u64;
    let mut mac = Hmac::<Sha1>::new_from_slice(&bytes).map_err(|_| Error::http(400, "TOTP 密钥无效"))?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let n = ((hash[offset] as u32 & 0x7f) << 24) | ((hash[offset + 1] as u32) << 16) | ((hash[offset + 2] as u32) << 8) | (hash[offset + 3] as u32);
    Ok(format!("{:06}", (n & 0x7fffffff) % 1_000_000))
}

fn try_login_sentinel(jar: &mut CookieJar, did: &str, flow: &str) -> Option<String> {
    let ua = util::UA_AUTH;
    let p_req = pow::build_login_req_p(ua).ok()?;
    let body_obj = json!({ "p": p_req, "id": did, "flow": flow });
    let body_bytes = serde_json::to_vec(&body_obj).ok()?;
    let headers = json!({
        "Content-Type": "text/plain;charset=UTF-8",
        "Referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html",
        "Origin": "https://sentinel.openai.com",
        "User-Agent": ua,
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    let reply = http::request("POST", "https://sentinel.openai.com/backend-api/sentinel/req", headers, Some(&body_bytes), 25_000, 1024 * 1024, Some(jar), false).ok()?;
    if reply.status != 200 {
        return None;
    }
    let data: Value = serde_json::from_slice(&reply.body).ok()?;
    let token = data.get("token").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if token.is_empty() {
        return None;
    }
    let pw = data.get("proofofwork").and_then(|v| v.as_object());
    let pow_required = pw.and_then(|o| o.get("required")).and_then(|b| b.as_bool()).unwrap_or(false);
    let seed = pw.and_then(|o| o.get("seed")).and_then(|s| s.as_str()).unwrap_or("");
    let diff = pw.and_then(|o| o.get("difficulty")).and_then(|s| s.as_str()).unwrap_or("0");
    let p_val = if pow_required && !seed.is_empty() {
        pow::build_login_sentinel_tokens(ua, did, flow, Some(seed), Some(diff)).unwrap_or(p_req)
    } else {
        p_req
    };
    jar.set("oai-sc", &format!("0{token}"));
    let sentinel_json = json!({ "p": p_val, "t": "", "c": token, "id": did, "flow": flow });
    serde_json::to_string(&sentinel_json).ok()
}

fn login_headers(did: &str, referer: &str, sentinel: Option<String>) -> Value {
    let mut h = json!({
        "accept": "application/json",
        "accept-language": "zh-CN,zh;q=0.9",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "priority": "u=1, i",
        "user-agent": util::UA_AUTH,
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\"",
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "referer": referer,
        "oai-device-id": did
    });
    if let Some(s) = sentinel {
        h["openai-sentinel-token"] = JsonValue::String(s);
    }
    h
}

fn url_path_only(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest.as_bytes().get(auth_end) != Some(&b'/') {
        return "/";
    }
    let p = &rest[auth_end..];
    let end = p.find(['?', '#']).unwrap_or(p.len());
    &p[..end]
}

fn extract_code(continue_url: &str, expected_state: &str) -> Result<String> {
    let origin = util::origin_of(continue_url);
    let origin_ok = origin.as_deref() == Some("https://auth.openai.com")
        || (origin.as_deref() == Some("https://platform.openai.com") && matches!(url_path_only(continue_url), "/auth/callback" | "/"));
    if !origin_ok {
        return Err(Error::http(502, "登录回调地址来源不符合预期").with_code("oauth_state_mismatch"));
    }
    // code 从 continue_url 本地解析（不请求该 URL），换码在固定 oauth/token 端点用 PKCE verifier 强绑定。
    // state 若上游返回且与本地不一致则拒绝；上游省略 state 时交由 PKCE 保证换码安全。
    if !expected_state.is_empty() {
        if let Some(st) = util::query_param_from_url(continue_url, "state") {
            if st != expected_state {
                return Err(Error::http(502, "登录回调 state 参数不匹配").with_code("oauth_state_mismatch"));
            }
        }
    }
    match util::query_param_from_url(continue_url, "code") {
        Some(code) if !code.trim().is_empty() => Ok(code),
        _ => Err(Error::http(502, "登录回调缺少授权 code 参数").with_code("oauth_state_mismatch")),
    }
}

fn extract_step_code(body_json: &Value, expected_state: &str) -> Result<(String, String)> {
    let page_type = body_json
        .pointer("/page/type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let cu = body_json.get("continue_url").and_then(Value::as_str).unwrap_or("").trim();
    if cu.is_empty() {
        return Ok((String::new(), page_type));
    }
    // 中间 continue_url（如 mfa_challenge / 邮箱验证步骤）不含 code，交回 page_type 分支处理。
    let has_code = util::query_param_from_url(cu, "code").map(|c| !c.trim().is_empty()).unwrap_or(false);
    if !has_code {
        return Ok((String::new(), page_type));
    }
    let code = extract_code(cu, expected_state)?;
    Ok((code, page_type))
}

fn looks_like_html(body: &[u8]) -> bool {
    let start = body.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(body.len());
    if body.get(start) == Some(&b'<') {
        return true;
    }
    let head = String::from_utf8_lossy(&body[start..body.len().min(start + 512)]).to_ascii_lowercase();
    head.contains("<html") || head.contains("<!doctype")
}

pub(crate) fn classify_refresh_http_error(status: u16, headers: &Value, body: &[u8]) -> Error {
    let cf_mitigated = headers
        .as_object()
        .map(|map| {
            map.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("cf-mitigated")
                    && v.as_str()
                        .map(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("none"))
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    let html = looks_like_html(body);
    let (code, msg) = http::extract_error_detail(body);
    let ecode = code.trim().to_ascii_lowercase();
    let parsed_obj = serde_json::from_slice::<Value>(body).ok().filter(Value::is_object);

    let expired = !cf_mitigated
        && !html
        && parsed_obj.is_some()
        && matches!(status, 400..=403)
        && (ecode == "invalid_grant"
            || (matches!(ecode.as_str(), "invalid_token" | "token_revoked" | "refresh_token_expired" | "refresh_token_invalidated")
                && matches!(status, 400 | 401)));
    if expired {
        return Error::http(401, format!("Refresh Token 已失效（{ecode}），请重新登录或导入新的凭证")).with_code("refresh_token_expired");
    }

    if status == 429 || ecode == "rate_limit_exceeded" || ecode == "too_many_requests" {
        return Error::http(503, format!("Refresh Token 续期触发上游限流（HTTP {status}），请稍后重试")).with_code("refresh_temporarily_unavailable");
    }
    if cf_mitigated || html || ecode.contains("unsupported_country") {
        return Error::http(503, format!("Refresh Token 续期被上游防护或地区策略暂时拦截（HTTP {status}），请检查代理出口后重试")).with_code("refresh_transient_blocked");
    }
    if matches!(status, 400..=403) {
        let detail = if !msg.is_empty() { msg } else if !ecode.is_empty() { ecode } else { format!("HTTP {status}") };
        return Error::http(503, format!("Refresh Token 续期被上游拒绝但未确认 RT 失效（HTTP {status}）：{detail}")).with_code("refresh_rejected_retryable");
    }
    Error::http(503, format!("Refresh Token 续期暂未完成（HTTP {status}），稍后重试")).with_code("refresh_temporarily_unavailable")
}

fn classify_login_failure(step: &str, status: u16, body: &[u8]) -> Error {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let (code, msg) = http::extract_error_detail(body);
    let detail = if !msg.is_empty() {
        msg
    } else if !code.is_empty() {
        code.clone()
    } else {
        format!("HTTP {status}")
    };

    if code == "account_deactivated" || lower.contains("account_deactivated") {
        return Error::http(401, "该 ChatGPT 账号已封禁或注销（account_deactivated）").with_code("account_deactivated");
    }
    if code == "cloudflare_challenge" || (status == 403 && looks_like_html(body)) {
        return Error::http(403, "登录上游返回人机验证/代理拦截页，请更换更干净的代理出口后重试").with_code("upstream_challenge");
    }
    if code == "email_otp_required" || lower.contains("email_otp") {
        return Error::http(403, "上游触发邮箱验证风控（email_otp），密码登录无法直接完成。请更换更干净的代理出口稍后重试，或改用 Access Token / Refresh Token 导入").with_code("email_otp_required");
    }
    if lower.contains("unsupported_country_region_territory") || lower.contains("unsupported_country") {
        return Error::http(403, "登录上游地区/服务限制，请检查该代理出口地区").with_code("service_restricted");
    }
    if status == 429 {
        return Error::http(429, format!("登录请求触发上游限流（429）：{detail}")).with_code("login_rate_limited");
    }
    if step == "password" && matches!(status, 400 | 401) {
        return Error::http(400, format!("密码校验失败：{detail}")).with_code("password_verify_failed");
    }
    if step == "mfa" && matches!(status, 400 | 401) {
        return Error::http(400, format!("两步验证（TOTP）未通过，请检查 2FA 密钥与时钟：{detail}")).with_code("totp_verify_failed");
    }
    if step == "exchange" {
        return Error::http(502, format!("授权码换取 Token 失败（上游 HTTP {status}）：{detail}")).with_code("token_exchange_failed");
    }
    let safe_status = if (400..600).contains(&status) && status != 401 { status } else { 502 };
    if step == "authorize" {
        return Error::http(safe_status, format!("登录授权页初始化失败（HTTP {status}）：{detail}")).with_code("login_authorize_unavailable");
    }
    Error::http(safe_status, format!("登录步骤 {step} 暂未完成（HTTP {status}）：{detail}")).with_code("login_temp_failed")
}

pub fn login_password(email: &str, password: &str, totp_secret: &str) -> Result<TokenBundle> {
    let email = email.trim_matches(util::is_js_whitespace).to_string();
    if email.is_empty() || email.encode_utf16().count() > 254 || password.is_empty() || password.encode_utf16().count() > 512 {
        return Err(Error::http(400, "邮箱或密码为空/长度超限").with_code("missing_login"));
    }
    let ua = util::UA_AUTH;
    let mut jar = CookieJar::new();
    let did = util::uuid_v4()?;
    jar.set("oai-did", &did);

    let verifier = util::b64url_no_pad(&util::random_bytes(64)?);
    let challenge = util::b64url_no_pad(&Sha256::digest(verifier.as_bytes()));
    let state = util::b64url_no_pad(&util::random_bytes(32)?);
    let nonce = util::b64url_no_pad(&util::random_bytes(32)?);

    let params: Vec<(&str, &str)> = vec![
        ("issuer", AUTH_BASE),
        ("client_id", CLIENT_ID),
        ("audience", AUDIENCE),
        ("redirect_uri", REDIRECT_URI),
        ("device_id", &did),
        ("screen_hint", "login_or_signup"),
        ("max_age", "0"),
        ("login_hint", &email),
        ("scope", "openid profile email offline_access"),
        ("response_type", "code"),
        ("response_mode", "query"),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("auth0Client", AUTH0_CLIENT),
    ];
    let query = params.iter().map(|(k, v)| format!("{}={}", k, util::percent_encode(v))).collect::<Vec<_>>().join("&");
    let authorize_url = format!("{AUTH_BASE}/api/accounts/authorize?{query}");
    let az_headers = json!({
        "user-agent": ua,
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "zh-CN,zh;q=0.9",
    });
    let az = http::request("GET", &authorize_url, az_headers, None, 30_000, 4 * 1024 * 1024, Some(&mut jar), true)?;
    if !(200..400).contains(&az.status) {
        return Err(classify_login_failure("authorize", az.status, &az.body));
    }

    let sentinel1 = try_login_sentinel(&mut jar, &did, "password_verify");
    let lh = login_headers(&did, &format!("{AUTH_BASE}/email-verification"), sentinel1);
    let pw_body = json!({ "password": password });
    let (pst, pdata, praw) = http::request_json("POST", &format!("{AUTH_BASE}/api/accounts/password/verify"), lh.clone(), &pw_body, 30_000, 2 * 1024 * 1024, Some(&mut jar), false)?;
    if pst != 200 {
        return Err(classify_login_failure("password", pst, &praw));
    }

    let (mut code, mut page_type) = extract_step_code(&pdata, &state)?;
    if code.is_empty() && page_type == "mfa_challenge" {
        if totp_secret.trim().is_empty() {
            return Err(Error::http(400, "该账号开启了 2FA，需要 TOTP 密钥（2FA 列）才能完成登录").with_code("mfa_requires_totp"));
        }
        let pl = pdata.pointer("/page/payload").cloned().unwrap_or(Value::Null);
        let mut factor_id = pl.get("factor_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if factor_id.is_empty() {
            factor_id = pl.get("factors").and_then(|x| x.as_array()).and_then(|arr| arr.first()).and_then(|f| f.get("id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        }
        if factor_id.is_empty() {
            return Err(Error::http(502, "MFA 挑战缺少 factor_id").with_code("mfa_no_factor"));
        }
        let totp = totp_code(totp_secret, util::now_sec())?;
        let msent = try_login_sentinel(&mut jar, &did, "verify_mfa");
        let mh = login_headers(&did, &format!("{AUTH_BASE}/mfa-challenge/{factor_id}"), msent);
        let m_body = json!({ "id": factor_id, "type": "totp", "code": totp });
        let (mst, mdata, mraw) = http::request_json("POST", &format!("{AUTH_BASE}/api/accounts/mfa/verify"), mh, &m_body, 30_000, 2 * 1024 * 1024, Some(&mut jar), false)?;
        if mst != 200 {
            return Err(classify_login_failure("mfa", mst, &mraw));
        }
        let (c2, p2) = extract_step_code(&mdata, &state)?;
        code = c2;
        page_type = p2;
    }

    if code.is_empty() {
        let final_type = if page_type.is_empty() { "unknown_verification".to_string() } else { page_type };
        if final_type == "email_otp_verification" || final_type.contains("email") || final_type.contains("verification") {
            return Err(Error::http(403, format!("上游触发邮箱验证风控（{final_type}），密码登录无法直接完成。请更换更干净的代理出口稍后重试，或改用 Access Token / Refresh Token 导入。")).with_code("email_otp_required"));
        }
        return Err(Error::http(502, format!("登录未返回授权 code（当前步骤：{final_type}）")).with_code("no_auth_code"));
    }

    let exchange_payload = json!({
        "client_id": CLIENT_ID,
        "code_verifier": verifier,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT_URI
    });
    let th = json!({
        "accept": "*/*",
        "auth0-client": AUTH0_CLIENT,
        "content-type": "application/json",
        "origin": "https://platform.openai.com",
        "referer": "https://platform.openai.com/",
        "user-agent": ua,
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\""
    });
    let (tst, tdata, traw) = http::request_json("POST", &format!("{AUTH_BASE}/api/accounts/oauth/token"), th, &exchange_payload, 60_000, 2 * 1024 * 1024, Some(&mut jar), false)?;
    if tst != 200 {
        return Err(classify_login_failure("exchange", tst, &traw));
    }
    bundle_from_value(&tdata).ok_or_else(|| Error::http(502, "Token 响应中缺少 access_token").with_code("empty_access_token"))
}

pub fn client_id_for_token(access_token: &str) -> String {
    util::jwt_payload(access_token)
        .and_then(|p| p.get("client_id").and_then(|c| c.as_str()).map(str::to_string))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| CLIENT_ID.to_string())
}

pub fn refresh_rt(refresh_token: &str, client_id: &str) -> Result<TokenBundle> {
    let rt = refresh_token.trim();
    if rt.is_empty() {
        return Err(Error::http(400, "缺少 Refresh Token，无法续期").with_code("missing_refresh_token"));
    }
    let cid = if client_id.trim().is_empty() { CLIENT_ID } else { client_id.trim() };
    let form = util::form_encode(&[("grant_type", "refresh_token"), ("refresh_token", rt), ("client_id", cid)]);
    let headers = json!({
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": util::UA_WEB,
        "Accept": "*/*"
    });
    let reply = http::request("POST", &format!("{AUTH_BASE}/oauth/token"), headers, Some(form.as_bytes()), 30_000, 2 * 1024 * 1024, None, false).map_err(|e| {
        let m: String = e.message.chars().take(80).collect();
        Error::http(503, format!("Refresh Token 续期网络请求未完成，未判定 RT 失效：{m}")).with_code("refresh_temporarily_unavailable")
    })?;
    if !(200..300).contains(&reply.status) {
        return Err(classify_refresh_http_error(reply.status, &reply.headers, &reply.body));
    }
    let bundle = serde_json::from_slice::<Value>(&reply.body)
        .ok()
        .and_then(|v| bundle_from_value(&v));
    bundle.ok_or_else(|| Error::http(503, "Refresh Token 续期响应异常（非有效凭证 JSON），未判定 RT 失效").with_code("refresh_temporarily_unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_relogin(e: &Error) {
        let c = e.code.as_deref().unwrap_or("");
        assert!(!matches!(c, "refresh_unconfirmed" | "refresh_token_expired" | "relogin_failed" | "relogin_required"), "unexpected relogin code {c}");
    }

    #[test]
    fn rfc6238_totp_vector() {
        // RFC 6238 ASCII seed "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        assert_eq!(totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(), "287082");
        assert_eq!(totp_code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 59).unwrap(), "287082");
    }

    #[test]
    fn refresh_invalid_grant_confirmed_expired() {
        for body in [
            br#"{"error":"invalid_grant","error_description":"refresh token expired"}"#.as_slice(),
            br#"{"error":{"code":"invalid_grant","message":"expired"}}"#.as_slice(),
        ] {
            let e = classify_refresh_http_error(400, &json!({}), body);
            assert_eq!(e.status, Some(401));
            assert_eq!(e.code.as_deref(), Some("refresh_token_expired"));
        }
        let e = classify_refresh_http_error(401, &json!({ "content-type": "application/json" }), br#"{"error":"invalid_token"}"#);
        assert_eq!(e.code.as_deref(), Some("refresh_token_expired"));
    }

    #[test]
    fn refresh_cf_html_never_marks_expired() {
        let e = classify_refresh_http_error(
            400,
            &json!({ "CF-Mitigated": "challenge" }),
            br#"{"error":"invalid_grant"}"#,
        );
        assert_eq!(e.status, Some(503));
        assert_non_relogin(&e);
        assert_eq!(e.code.as_deref(), Some("refresh_transient_blocked"));

        let e2 = classify_refresh_http_error(403, &json!({ "content-type": "text/html" }), b"<html><body>Cloudflare</body></html>");
        assert_eq!(e2.status, Some(503));
        assert_eq!(e2.code.as_deref(), Some("refresh_transient_blocked"));
        assert_non_relogin(&e2);

        let e3 = classify_refresh_http_error(401, &json!({ "cf-mitigated": "none" }), b"  <!DOCTYPE html><html>cf</html>");
        assert_eq!(e3.status, Some(503));
        assert_non_relogin(&e3);
    }

    #[test]
    fn refresh_transient_and_rejected_codes_stay_503() {
        let region = classify_refresh_http_error(403, &json!({}), br#"{"error":{"code":"unsupported_country_region_territory"}}"#);
        assert_eq!((region.status, region.code.as_deref()), (Some(503), Some("refresh_transient_blocked")));

        let limited = classify_refresh_http_error(429, &json!({}), br#"{"error":"rate_limit_exceeded"}"#);
        assert_eq!((limited.status, limited.code.as_deref()), (Some(503), Some("refresh_temporarily_unavailable")));

        let client = classify_refresh_http_error(401, &json!({}), br#"{"error":"invalid_client"}"#);
        assert_eq!((client.status, client.code.as_deref()), (Some(503), Some("refresh_rejected_retryable")));

        let srv = classify_refresh_http_error(500, &json!({}), b"upstream error");
        assert_eq!((srv.status, srv.code.as_deref()), (Some(503), Some("refresh_temporarily_unavailable")));

        for e in [region, limited, client, srv] {
            assert_non_relogin(&e);
        }
    }

    #[test]
    fn login_failure_classification_matrix() {
        let cf = classify_login_failure("password", 403, b"<html><body>Attention Required! Cloudflare</body></html>");
        assert_eq!((cf.status, cf.code.as_deref()), (Some(403), Some("upstream_challenge")));

        let region = classify_login_failure("password", 403, br#"{"error":{"code":"unsupported_country_region_territory"}}"#);
        assert_eq!((region.status, region.code.as_deref()), (Some(403), Some("service_restricted")));

        let rl = classify_login_failure("password", 429, br#"{"message":"too many"}"#);
        assert_eq!((rl.status, rl.code.as_deref()), (Some(429), Some("login_rate_limited")));

        let pw = classify_login_failure("password", 401, br#"{"error":"invalid_password","message":"wrong"}"#);
        assert_eq!((pw.status, pw.code.as_deref()), (Some(400), Some("password_verify_failed")));

        let mfa = classify_login_failure("mfa", 401, br#"{"message":"bad code"}"#);
        assert_eq!((mfa.status, mfa.code.as_deref()), (Some(400), Some("totp_verify_failed")));
        assert!(mfa.code.is_some());

        let ex = classify_login_failure("exchange", 401, br#"{"error":"invalid_grant"}"#);
        assert_eq!((ex.status, ex.code.as_deref()), (Some(502), Some("token_exchange_failed")));

        let az = classify_login_failure("authorize", 401, br#"{"message":"denied"}"#);
        assert_ne!(az.status, Some(401));
        assert_eq!(az.code.as_deref(), Some("login_authorize_unavailable"));

        let deact = classify_login_failure("password", 401, br#"{"code":"account_deactivated"}"#);
        assert_eq!(deact.code.as_deref(), Some("account_deactivated"));

        let otp = classify_login_failure("password", 403, br#"{"error":"email_otp_required"}"#);
        assert_eq!((otp.status, otp.code.as_deref()), (Some(403), Some("email_otp_required")));

        for e in [cf, region, rl, pw, mfa, ex, az] {
            assert_non_relogin(&e);
        }
    }

    #[test]
    fn oauth_callback_extract_code_validates_origin_path_and_state() {
        assert_eq!(extract_code("https://platform.openai.com/auth/callback?code=abc&state=s1", "s1").unwrap(), "abc");
        assert_eq!(extract_code("https://platform.openai.com/auth/callback?code=abc%2Bdef&state=s1", "s1").unwrap(), "abc+def");
        assert_eq!(extract_code("https://auth.openai.com/api/accounts/callback?code=abc&state=s1", "s1").unwrap(), "abc");
        assert_eq!(extract_code("https://platform.openai.com/auth/callback?code=abc", "s1").unwrap(), "abc");

        for bad in [
            "https://platform.openai.com/auth/callback?code=abc&state=other",
            "https://evil.com/auth/callback?code=abc&state=s1",
            "https://platform.openai.com.evil.com/auth/callback?code=abc&state=s1",
            "https://platform.openai.com/other?code=abc&state=s1",
            "http://platform.openai.com/auth/callback?code=abc&state=s1",
            "https://platform.openai.com/auth/callback?state=s1",
        ] {
            let e = extract_code(bad, "s1").expect_err(bad);
            assert_eq!(e.status, Some(502));
            assert_eq!(e.code.as_deref(), Some("oauth_state_mismatch"));
        }

        // 回归测试：密码验证后的中间 continue_url（无 code）必须返回给 mfa_challenge / 验证分支，不得报错。
        let (c1, p1) = extract_step_code(&json!({
            "continue_url": "https://auth.openai.com/continue?foo=bar",
            "page": { "type": "mfa_challenge" }
        }), "s1").unwrap();
        assert_eq!((c1.as_str(), p1.as_str()), ("", "mfa_challenge"));
        let (c2, p2) = extract_step_code(&json!({
            "continue_url": "",
            "page": { "type": "email_otp_verification" }
        }), "s1").unwrap();
        assert_eq!((c2.as_str(), p2.as_str()), ("", "email_otp_verification"));
    }

    #[test]
    fn html_detection_ignores_leading_whitespace() {
        assert!(looks_like_html(b" \r\n\t <html>"));
        assert!(looks_like_html(b"\n<!doctype html>"));
        assert!(!looks_like_html(br#"{"error":"invalid_grant"}"#));
    }
}
