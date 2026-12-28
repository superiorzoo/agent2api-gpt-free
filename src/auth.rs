//! 登录与令牌刷新：邮箱+密码+TOTP（OpenAI OAuth，非 Codex CLI）与 Refresh Token 续期。
//! 协议参考 magpie-gptpool / chatgpt2api-dsh 的 `auth_worker.py` 与 chatgpt2api `service/account.go`（见 `licenses/THIRD_PARTY.md`）。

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

fn extract_code(body_json: &Value) -> (String, String) {
    let cu = body_json.get("continue_url").and_then(|x| x.as_str()).unwrap_or("");
    if let Some(code) = util::query_param_from_url(cu, "code") {
        if !code.is_empty() {
            return (code, String::new());
        }
    }
    let page_type = body_json
        .pointer("/page/type")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    (String::new(), page_type)
}

fn humanize_login_error(status: u16, body: &[u8]) -> Error {
    let (code, msg) = http::extract_error_detail(body);
    let raw_text = String::from_utf8_lossy(body).to_lowercase();
    if code == "account_deactivated" || raw_text.contains("account_deactivated") {
        return Error::http(401, "该 ChatGPT 账号已封禁或注销（account_deactivated）").with_code("account_deactivated");
    }
    let detail = if !msg.is_empty() { msg } else if !code.is_empty() { code } else { format!("HTTP {status}") };
    if status == 401 || status == 403 || status == 400 {
        Error::http(401, format!("密码或登录校验被拒绝：{detail}")).with_code("password_verify_failed")
    } else {
        Error::http(502, format!("登录上游请求异常（HTTP {status}）：{detail}"))
    }
}

pub fn login_password(email: &str, password: &str, totp_secret: &str) -> Result<TokenBundle> {
    let email = email.trim().to_string();
    if email.is_empty() || email.len() > 254 || password.is_empty() || password.len() > 512 {
        return Err(Error::http(400, "邮箱或密码为空/长度超限").with_code("missing_login"));
    }
    let ua = util::UA_AUTH;
    let mut jar = CookieJar::new();
    let did = util::uuid_v4()?;
    jar.set("oai-did", &did);
    jar.set("oai-did", &did); // 覆盖域 cookie 保持同一值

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
    if az.status >= 400 {
        let (_, msg) = http::extract_error_detail(&az.body);
        return Err(Error::http(502, format!("登录授权页初始化失败（HTTP {}{}）", az.status, if msg.is_empty() { String::new() } else { format!("：{msg}") })));
    }

    let sentinel1 = try_login_sentinel(&mut jar, &did, "password_verify");
    let lh = login_headers(&did, &format!("{AUTH_BASE}/email-verification"), sentinel1);
    let pw_body = json!({ "password": password });
    let (pst, pdata, praw) = http::request_json("POST", &format!("{AUTH_BASE}/api/accounts/password/verify"), lh.clone(), &pw_body, 30_000, 2 * 1024 * 1024, Some(&mut jar), false)?;
    if pst != 200 {
        return Err(humanize_login_error(pst, &praw));
    }

    let (mut code, mut page_type) = extract_code(&pdata);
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
            let e = humanize_login_error(mst, &mraw);
            return Err(Error::http(e.status.unwrap_or(401), format!("两步验证（TOTP）未通过：{}", e.message)));
        }
        let (c2, p2) = extract_code(&mdata);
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
        let (_, msg) = http::extract_error_detail(&traw);
        return Err(Error::http(502, format!("用授权码换取 Token 失败（HTTP {tst}）：{msg}")).with_code("token_exchange_failed"));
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
        return Err(Error::http(401, "缺少 Refresh Token，无法续期").with_code("refresh_token_expired"));
    }
    let cid = if client_id.trim().is_empty() { CLIENT_ID } else { client_id.trim() };
    let form = util::form_encode(&[("grant_type", "refresh_token"), ("refresh_token", rt), ("client_id", cid)]);
    let headers = json!({
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": util::UA_WEB,
        "Accept": "*/*"
    });
    let reply = http::request("POST", &format!("{AUTH_BASE}/oauth/token"), headers, Some(form.as_bytes()), 60_000, 2 * 1024 * 1024, None, false)?;
    if !(200..300).contains(&reply.status) {
        let (code, msg) = http::extract_error_detail(&reply.body);
        let detail = if !msg.is_empty() { msg } else if !code.is_empty() { code } else { format!("HTTP {}", reply.status) };
        if matches!(reply.status, 400 | 401 | 403) {
            return Err(Error::http(401, format!("Refresh Token 已失效，需要重新登录：{detail}")).with_code("refresh_token_expired"));
        }
        return Err(Error::http(502, format!("Refresh Token 续期请求未完成（HTTP {}）：{detail}", reply.status)).with_code("refresh_unconfirmed"));
    }
    let v: Value = serde_json::from_slice(&reply.body).map_err(|_| Error::http(502, "Refresh Token 响应不是有效 JSON"))?;
    bundle_from_value(&v).ok_or_else(|| Error::http(502, "Refresh Token 响应缺少新 access_token").with_code("refresh_unconfirmed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_totp_vector() {
        // RFC 6238 ASCII seed "12345678901234567890" -> Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        assert_eq!(totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(), "287082");
        assert_eq!(totp_code("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq", 59).unwrap(), "287082");
    }
}
