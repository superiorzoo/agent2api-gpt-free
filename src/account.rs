use agent2api_wasm_sdk::{self as sdk, json, AccountLock, Error, Result, Value};

use crate::txt::ParsedAccount;
use crate::{auth, txt, util, webapi};

pub fn str_of(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn jwt_claim_str(at: &str, path: &[&str]) -> String {
    let mut cur = match util::jwt_payload(at) {
        Some(v) => v,
        None => return String::new(),
    };
    for k in path {
        cur = cur.get(*k).cloned().unwrap_or(Value::Null);
    }
    cur.as_str().unwrap_or("").to_string()
}

pub fn token_exp_ms(at: &str) -> i64 {
    util::jwt_payload(at)
        .and_then(|p| p.get("exp").and_then(|e| e.as_f64()))
        .map(|s| (s * 1000.0) as i64)
        .unwrap_or(0)
}

pub fn resolve_email(at: &str, fallback: &str) -> String {
    for path in [
        &["https://api.openai.com/profile", "email"][..],
        &["email"][..],
        &["email_address"][..],
    ] {
        let claim = jwt_claim_str(at, path);
        let em = claim.trim_matches(util::is_js_whitespace).to_lowercase();
        if !em.is_empty() {
            return em;
        }
    }
    fallback.trim_matches(util::is_js_whitespace).to_lowercase()
}

pub fn resolve_user_id(at: &str) -> String {
    let sub = jwt_claim_str(at, &["sub"]);
    if !sub.trim().is_empty() {
        return sub.trim().to_string();
    }
    jwt_claim_str(at, &["https://api.openai.com/auth", "chatgpt_user_id"]).trim().to_string()
}

pub fn resolve_account_id(at: &str, hint: &str) -> String {
    if !hint.trim().is_empty() {
        return hint.trim().to_string();
    }
    jwt_claim_str(at, &["https://api.openai.com/auth", "chatgpt_account_id"]).trim().to_string()
}

pub fn view(secret: &Value) -> Value {
    let at = str_of(&secret["accessToken"]);
    let email = str_of(&secret["email"]).trim().to_string();
    let uid = {
        let u = str_of(&secret["userId"]).trim();
        if !u.is_empty() { u.to_string() } else if !email.is_empty() { email.clone() } else { format!("acct-{}", &util::sha256_hex(at.as_bytes())[..16]) }
    };
    let tail = if at.chars().count() >= 6 { at.chars().skip(at.chars().count() - 6).collect::<String>() } else { String::new() };
    let exp = exp_ms_of(secret, at);
    let name = if !email.is_empty() { email.clone() } else { "ChatGPT 免费号".to_string() };
    let mut v = json!({
        "name": name,
        "email": email,
        "uid": uid,
        "tokenTail": tail,
        "canRefresh": !str_of(&secret["refreshToken"]).is_empty(),
        "plan": "free"
    });
    if exp > 0 {
        v["expiresAt"] = json!(exp);
    }
    v
}

fn valid_identity_str(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t.len() <= 512 && !t.contains('\0') && !t.contains('\r') && !t.contains('\n')
}

fn compute_identity(secret: &Value) -> String {
    if let Some(raw) = secret.get("identity").and_then(Value::as_str) {
        if valid_identity_str(raw) {
            return raw.trim().to_string();
        }
    }
    let email = str_of(&secret["email"]).trim().to_lowercase();
    if !email.is_empty() && email.len() <= 254 && valid_identity_str(&email) {
        return email;
    }
    let uid = str_of(&secret["userId"]).trim();
    if !uid.is_empty() && uid.len() <= 128 && valid_identity_str(uid) {
        return uid.to_string();
    }
    format!("acct-{}", &util::sha256_hex(str_of(&secret["accessToken"]).as_bytes())[..32])
}

pub fn identity(secret: &Value) -> String {
    compute_identity(secret)
}

fn normalized_record(mut secret: Value) -> Value {
    let id = identity(&secret);
    secret["identity"] = json!(id);
    let public = view(&secret);
    json!({
        "identity": id,
        "public": public,
        "secret": secret,
        "desktop": false
    })
}

pub fn secret_from_bundle(bundle: &auth::TokenBundle, prev: Option<&Value>, password: &str, totp: &str, email_hint: &str, acct_id_hint: &str) -> Value {
    let prev_rt = prev.map(|p| str_of(&p["refreshToken"])).unwrap_or("");
    let prev_idt = prev.map(|p| str_of(&p["idToken"])).unwrap_or("");
    let rt = if bundle.refresh_token.is_empty() { prev_rt } else { &bundle.refresh_token };
    let idt = if bundle.id_token.is_empty() { prev_idt } else { &bundle.id_token };
    let prev_email = prev.map(|p| str_of(&p["email"]).trim()).filter(|s| !s.is_empty()).unwrap_or("");
    let fallback_email = if !prev_email.is_empty() { prev_email } else { email_hint.trim() };
    let email = resolve_email(&bundle.access_token, fallback_email);
    let mut user_id = resolve_user_id(&bundle.access_token);
    if user_id.is_empty() {
        if let Some(p) = prev {
            user_id = str_of(&p["userId"]).trim().to_string();
        }
    }
    let acct_id = resolve_account_id(&bundle.access_token, if acct_id_hint.is_empty() { prev.map(|p| str_of(&p["chatgptAccountId"])).unwrap_or("") } else { acct_id_hint });
    let exp_ms = token_exp_ms(&bundle.access_token);

    let mut s = json!({
        "accessToken": bundle.access_token,
        "refreshToken": rt,
        "idToken": idt,
        "email": email,
        "clientId": auth::client_id_for_token(&bundle.access_token)
    });
    if exp_ms > 0 {
        s["expiresAt"] = json!(exp_ms);
    }
    if !password.is_empty() {
        s["password"] = json!(password);
    } else if let Some(p) = prev {
        let old = str_of(&p["password"]);
        if !old.is_empty() { s["password"] = json!(old); }
    }
    if !totp.is_empty() {
        s["totp"] = json!(totp);
    } else if let Some(p) = prev {
        let old = str_of(&p["totp"]);
        if !old.is_empty() { s["totp"] = json!(old); }
    }
    if !acct_id.is_empty() {
        s["chatgptAccountId"] = json!(acct_id);
    }
    if !user_id.is_empty() {
        s["userId"] = json!(user_id);
    }
    if let Some(p) = prev {
        let mu = str_of(&p["mailUrl"]);
        if !mu.trim().is_empty() {
            s["mailUrl"] = json!(mu.trim());
        }
        let pi = str_of(&p["identity"]);
        if valid_identity_str(pi) {
            s["identity"] = json!(pi.trim());
        }
    }
    if !s.get("identity").is_some_and(|v| v.as_str().is_some_and(valid_identity_str)) {
        s["identity"] = json!(compute_identity(&s));
    }
    s
}

fn cas_save(expect_secret: &Value, next_secret: Value) -> Result<bool> {
    let next_public = view(&next_secret);
    let res = sdk::host("account.update", json!({ "expect": expect_secret, "secret": next_secret, "public": next_public }))?;
    Ok(res.get("updated").and_then(|v| v.as_bool()).unwrap_or(false))
}

fn exp_ms_of(secret: &Value, at: &str) -> i64 {
    let jwt_exp = token_exp_ms(at);
    if jwt_exp > 0 {
        return jwt_exp;
    }
    if let Some(v) = secret.get("expiresAt").and_then(Value::as_f64).filter(|v| v.is_finite()) {
        if v >= 1e11 {
            return v as i64;
        }
        if v > 0.0 {
            return (v * 1000.0) as i64;
        }
    }
    0
}

fn at_usable_secret_at(secret: &Value, at: &str, margin_sec: i64, now_sec: i64) -> bool {
    if at.trim().is_empty() {
        return false;
    }
    let exp_ms = exp_ms_of(secret, at);
    if exp_ms <= 0 {
        return true;
    }
    exp_ms > now_sec.saturating_add(margin_sec).saturating_mul(1000)
}

fn cas_identity_compatible(before_secret: &Value, after_secret: &Value) -> bool {
    let ub = str_of(&before_secret["userId"]).trim();
    let ua = str_of(&after_secret["userId"]).trim();
    if !ub.is_empty() && !ua.is_empty() && ub != ua {
        return false;
    }
    let eb = str_of(&before_secret["email"]).trim().to_lowercase();
    let ea = str_of(&after_secret["email"]).trim().to_lowercase();
    if !eb.is_empty() && !ea.is_empty() && eb != ea {
        return false;
    }
    true
}

fn pick_conflict_token(after_secret: &Value, prev_at: &str, after_at: &str, after_at_usable: bool, compatible: bool) -> Option<String> {
    let _ = after_secret;
    if compatible && after_at_usable && !after_at.is_empty() && after_at != prev_at {
        Some(after_at.to_string())
    } else {
        None
    }
}

fn persist_token_strict(expect_secret: &Value, next_secret: Value, prev_at: &str, token: String) -> Result<String> {
    if cas_save(expect_secret, next_secret)? {
        return Ok(token);
    }
    let after = sdk::account()?;
    let after_secret = after["secret"].clone();
    let after_at = str_of(&after_secret["accessToken"]);
    let now_sec = sdk::now() / 1000;
    let usable = at_usable_secret_at(&after_secret, after_at, 0, now_sec);
    let compatible = cas_identity_compatible(expect_secret, &after_secret);
    match pick_conflict_token(&after_secret, prev_at, after_at, usable, compatible) {
        Some(t) => Ok(t),
        None => Err(Error::http(503, "账号凭据已被并发更新且库内凭据尚不可用，请稍后重试").with_code("credential_changed")),
    }
}

fn expiring_decision(at: &str, exp_ms: i64, can_refresh: bool, now_ms: i64, lead_ms: i64) -> bool {
    if !can_refresh {
        return false;
    }
    if at.trim().is_empty() {
        return true;
    }
    if exp_ms <= 0 {
        return false;
    }
    exp_ms <= now_ms.saturating_add(lead_ms)
}

fn normalize_login_error(le: Error) -> Error {
    if le.code.is_some() {
        return le;
    }
    let s = le.status.unwrap_or(502);
    let status = if (400..600).contains(&s) && s != 401 { s } else { 502 };
    Error::http(status, le.message).with_code("login_temp_failed")
}

/// 由宿主 token.ensure / token.refresh 调用；遵守账号锁与 CAS 写回规则。
pub fn ensure_token(force: bool) -> Result<String> {
    let initial = sdk::account()?;
    let initial_secret = initial["secret"].clone();
    let initial_at = str_of(&initial_secret["accessToken"]).to_string();
    if !force && at_usable_secret_at(&initial_secret, &initial_at, 300, sdk::now() / 1000) {
        return Ok(initial_at);
    }

    let _lock = AccountLock::acquire()?;
    let current = sdk::account()?;
    let cur_secret = current["secret"].clone();
    let cur_at = str_of(&cur_secret["accessToken"]).to_string();
    let now_sec = sdk::now() / 1000;

    // 锁内双检：等待锁期间其他请求已完成刷新时直接复用，避免重复轮换 RT。
    if !force && at_usable_secret_at(&cur_secret, &cur_at, 300, now_sec) {
        return Ok(cur_at);
    }
    if force && !initial_at.is_empty() && cur_at != initial_at && at_usable_secret_at(&cur_secret, &cur_at, 0, now_sec) {
        return Ok(cur_at);
    }

    let rt = str_of(&cur_secret["refreshToken"]).to_string();
    if !rt.is_empty() {
        let cid = {
            let c = str_of(&cur_secret["clientId"]);
            if c.is_empty() { auth::client_id_for_token(&cur_at) } else { c.to_string() }
        };
        match auth::refresh_rt(&rt, &cid) {
            Ok(bundle) => {
                let next = secret_from_bundle(&bundle, Some(&cur_secret), "", "", "", "");
                let token = bundle.access_token.clone();
                return persist_token_strict(&cur_secret, next, &cur_at, token);
            }
            Err(e) if e.code.as_deref() == Some("refresh_token_expired") => {
                // 仅在 RT 明确 invalid_grant 失效时才回退密码自愈重登；代理风控/限流/5xx 直接上抛稍后重试。
                let pwd = str_of(&cur_secret["password"]);
                let email = str_of(&cur_secret["email"]);
                if !pwd.is_empty() && !email.trim().is_empty() {
                    let totp = str_of(&cur_secret["totp"]);
                    let bundle = auth::login_password(email, pwd, totp).map_err(normalize_login_error)?;
                    let next = secret_from_bundle(&bundle, Some(&cur_secret), pwd, totp, email, "");
                    let token = bundle.access_token.clone();
                    return persist_token_strict(&cur_secret, next, &cur_at, token);
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }

    // 没有 RT：仅在 force 或 AT 已不可用时尝试密码登录；其余情况返回仍可用的 AT，绝不返回已过期 AT。
    let pwd = str_of(&cur_secret["password"]);
    let email = str_of(&cur_secret["email"]);
    if (force || !at_usable_secret_at(&cur_secret, &cur_at, 0, now_sec)) && !pwd.is_empty() && !email.trim().is_empty() {
        let totp = str_of(&cur_secret["totp"]);
        let bundle = auth::login_password(email, pwd, totp).map_err(normalize_login_error)?;
        let next = secret_from_bundle(&bundle, Some(&cur_secret), pwd, totp, email, "");
        let token = bundle.access_token.clone();
        return persist_token_strict(&cur_secret, next, &cur_at, token);
    }
    if at_usable_secret_at(&cur_secret, &cur_at, 0, now_sec) {
        return Ok(cur_at);
    }
    Err(Error::http(401, "登录态已过期且没有可用的 Refresh Token 或密码续期，请重新导入 Access Token 或重新登录").with_code("relogin_required"))
}

pub fn expiring(params: &Value) -> bool {
    let acct = sdk::account().unwrap_or(Value::Null);
    let secret = acct["secret"].clone();
    let can_refresh = !str_of(&secret["refreshToken"]).trim().is_empty() || !str_of(&secret["password"]).trim().is_empty();
    let at = str_of(&secret["accessToken"]);
    let lead = sdk::expiring_lead(params, 300_000);
    expiring_decision(at, exp_ms_of(&secret, at), can_refresh, sdk::now(), lead)
}

fn probe_and_fill_email(secret: Value, acct_id: &str) -> Result<Value> {
    let at = str_of(&secret["accessToken"]);
    match webapi::fetch_me(at, acct_id) {
        Ok(me) => {
            let mut s = secret;
            if str_of(&s["userId"]).trim().is_empty() {
                if let Some(id) = me.get("id").and_then(|x| x.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                    s["userId"] = json!(id);
                }
            }
            if let Some(em) = me.get("email").and_then(|x| x.as_str()) {
                let em = em.trim_matches(util::is_js_whitespace).to_lowercase();
                if !em.is_empty() && em.len() <= 254 && valid_identity_str(&em) {
                    s["email"] = json!(em);
                    s["identity"] = json!(em);
                }
            }
            Ok(s)
        }
        Err(e) => Err(e),
    }
}

fn clean_mail_url(raw: &str) -> Option<String> {
    let t = raw.trim_matches(util::is_js_whitespace);
    if !t.is_empty() && (t.starts_with("http://") || t.starts_with("https://")) && t.encode_utf16().count() <= 8192 {
        Some(t.to_string())
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_credential(
    email: &str,
    password: &str,
    totp: &str,
    access_token: &str,
    token_state: &str,
    refresh_token: &str,
    acct_id_hint: &str,
    mail_url: &str,
) -> Result<Value> {
    let mut s = resolve_credential_inner(email, password, totp, access_token, token_state, refresh_token, acct_id_hint)?;
    if let Some(mu) = clean_mail_url(mail_url) {
        s["mailUrl"] = json!(mu);
    }
    Ok(s)
}

#[allow(clippy::too_many_arguments)]
fn resolve_credential_inner(
    email: &str,
    password: &str,
    totp: &str,
    access_token: &str,
    token_state: &str,
    refresh_token: &str,
    acct_id_hint: &str,
) -> Result<Value> {
    let at = util::strip_bearer(access_token).trim_matches(util::is_js_whitespace).to_string();
    let rt = refresh_token.trim_matches(util::is_js_whitespace).to_string();

    if !at.is_empty() {
        let expired = token_state == "expired" || (token_state != "unknown" && !at_usable_secret_at(&Value::Null, &at, 120, util::now_sec()));
        let bundle_at = auth::TokenBundle {
            access_token: at.clone(),
            refresh_token: rt.clone(),
            id_token: String::new(),
        };
        // 初始 AT 导入不写未核验的 email 列 hint，避免用错邮箱占用他人 identity；核验统一交给 /me 探活或密码登录。
        let mut base_secret = secret_from_bundle(&bundle_at, None, password, totp, "", acct_id_hint);

        if !expired {
            match probe_and_fill_email(base_secret.clone(), acct_id_hint) {
                Ok(probed) => {
                    base_secret = probed;
                    // magpie 规则：带 RT 入池时先尝试一次 RT 续期以验证 RT 并轮换新 AT/RT；失败不影响有效 AT 使用。
                    if !rt.is_empty() {
                        let cid = auth::client_id_for_token(&at);
                        if let Ok(fresh) = auth::refresh_rt(&rt, &cid) {
                            return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, "", acct_id_hint));
                        }
                    }
                    return Ok(base_secret);
                }
                Err(pe) => {
                    if !rt.is_empty() {
                        if let Ok(fresh) = auth::refresh_rt(&rt, &auth::client_id_for_token(&at)) {
                            return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, "", acct_id_hint));
                        }
                    }
                    if !password.is_empty() && !email.trim().is_empty() {
                        let bundle = auth::login_password(email, password, totp)?;
                        return Ok(secret_from_bundle(&bundle, None, password, totp, email, acct_id_hint));
                    }
                    // 网络错误时不误杀 AT；明确的 401 才报失效
                    if pe.status == Some(401) {
                        return Err(Error::http(401, "Access Token 已失效，且无法通过 Refresh Token 或密码恢复，请重新登录获取").with_code("token_invalidated"));
                    }
                    return Ok(base_secret);
                }
            }
        } else {
            // AT 已过期
            if !rt.is_empty() {
                let fresh = auth::refresh_rt(&rt, &auth::client_id_for_token(&at))?;
                return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, "", acct_id_hint));
            }
            if !password.is_empty() && !email.trim().is_empty() {
                let bundle = auth::login_password(email, password, totp)?;
                return Ok(secret_from_bundle(&bundle, None, password, totp, email, acct_id_hint));
            }
            return Err(Error::http(401, "Access Token 已过期，且未提供 Refresh Token 或密码用于续期").with_code("token_expired"));
        }
    }

    if !password.is_empty() {
        if email.trim_matches(util::is_js_whitespace).is_empty() {
            return Err(Error::http(400, "使用密码登录时必须提供邮箱").with_code("missing_email"));
        }
        let bundle = auth::login_password(email, password, totp)?;
        return Ok(secret_from_bundle(&bundle, None, password, totp, email, acct_id_hint));
    }

    if !rt.is_empty() {
        let bundle = auth::refresh_rt(&rt, auth::CLIENT_ID)?;
        let mut s = secret_from_bundle(&bundle, None, password, totp, email, acct_id_hint);
        if let Ok(probed) = probe_and_fill_email(s.clone(), acct_id_hint) {
            s = probed;
        }
        return Ok(s);
    }

    Err(Error::http(400, "请提供「邮箱 + 密码（+ 2FA）」或「Access Token / Refresh Token」进行登录或导入").with_code("missing_credential"))
}

fn import_parsed(a: &ParsedAccount) -> Result<Value> {
    let secret = resolve_credential(&a.email, &a.password, &a.totp, &a.access_token, &a.token_state, &a.refresh_token, &a.chatgpt_account_id, &a.mail_url)?;
    Ok(normalized_record(secret))
}

fn file_txt_guard(out: &txt::ParseOutput) -> Result<()> {
    if out.accounts.is_empty() {
        let first = out.errors.first().map(|e| format!("第 {} 行：{}；", e.line, e.reason)).unwrap_or_else(|| "文件内没有可识别的账号行；".into());
        return Err(Error::http(400, format!("TXT 中没有可导入的有效账号。{first}请检查分隔符（---- / --- / --）与字段顺序。本次未写入任何账号")).with_code("invalid_txt_accounts"));
    }
    if out.accounts.len() > 1 || out.duplicates > 0 || !out.errors.is_empty() {
        return Err(Error::http(400, format!(
            "这份 TXT 解析出 {} 个有效账号、{} 条重复、{} 条格式错误；单文件入口仅接受恰好 1 个干净账号以避免静默漏导，本次未写入任何账号。请改用以下任一方式：\n\
             ① 在「添加账号」弹窗里一次多选多个 .txt 文件（每个文件恰好 1 行干净账号，宿主原生逐个入库）；\n\
             ② 运行随附脚本处理单个大 TXT：node scripts/import-txt.mjs <账号.txt> --server <网关地址> --token <面板Token> [--proxy http://host:port]。",
            out.accounts.len(), out.duplicates, out.errors.len()
        )).with_code("batch_txt_use_script_or_multifile"));
    }
    Ok(())
}

fn pasted_card_guard(out: &txt::ParseOutput) -> Result<()> {
    if out.accounts.len() == 1 && out.duplicates == 0 && out.errors.is_empty() {
        return Ok(());
    }
    if out.accounts.is_empty() && !out.errors.is_empty() {
        let first = &out.errors[0];
        return Err(Error::http(400, format!("第 {} 行卡密格式错误：{}。本次未写入任何账号", first.line, first.reason)).with_code("invalid_txt_accounts"));
    }
    Err(Error::http(400, format!(
        "邮箱框粘贴内容包含多条/重复/错误卡密行（有效 {} 条、重复 {} 条、格式错误 {} 行），为避免静默漏导本次未写入任何账号；请用 TXT 批量入口或 scripts/import-txt.mjs",
        out.accounts.len(), out.duplicates, out.errors.len()
    )).with_code("multiple_lines_in_single"))
}

pub fn normalize(params: &Value) -> Result<Value> {
    let source = &params["source"];
    let kind = source["kind"].as_str().unwrap_or("");
    let payload = &source["payload"];
    let method_index = payload["methodIndex"].as_u64().or_else(|| params["methodIndex"].as_u64()).unwrap_or(0);
    let inputs = if payload.get("inputs").is_some_and(Value::is_object) { &payload["inputs"] } else { payload };

    if method_index == 1 || kind == "file_text" {
        let text = if kind == "file_text" {
            source["content"].as_str().unwrap_or("").to_string()
        } else {
            str_of(&inputs["txtFile"]).to_string()
        };
        if text.trim_matches(util::is_js_whitespace).is_empty() {
            return Err(Error::http(400, "TXT 内容为空，请选择或粘贴包含账号行的 .txt 文本").with_code("empty_txt"));
        }
        let out = txt::parse_accounts(&text).map_err(|e| Error::http(400, e))?;
        file_txt_guard(&out)?;
        let a = &out.accounts[0];
        let line_no = a.line;
        return import_parsed(a).map_err(|e| {
            let status = e.status.filter(|s| (400..600).contains(s)).unwrap_or(502);
            Error::http(status, format!("TXT 第 {line_no} 行导入失败：{}", e.message)).with_code(e.code.unwrap_or_else(|| "import_failed".into()))
        });
    }

    // 单账号方式（methodIndex == 0）
    let email = str_of(&inputs["email"]).trim_matches(util::is_js_whitespace).to_string();
    let password = str_of(&inputs["password"]).to_string();
    let totp = ["totp", "totpSecret", "totp_secret", "2fa"]
        .iter()
        .map(|k| str_of(&inputs[*k]))
        .find(|s| !s.trim().is_empty())
        .unwrap_or("")
        .to_string();
    let at_raw = {
        let a = str_of(&inputs["accessToken"]);
        if a.is_empty() { str_of(&inputs["access_token"]) } else { a }
    };
    let access_token = util::strip_bearer(at_raw).trim_matches(util::is_js_whitespace).to_string();
    let rt_raw = {
        let r = str_of(&inputs["refreshToken"]);
        if r.is_empty() { str_of(&inputs["refresh_token"]) } else { r }
    };
    let refresh_token = rt_raw.trim_matches(util::is_js_whitespace).to_string();
    let mail_url_in = str_of(&inputs["mailUrl"]);
    let mail_url = if mail_url_in.is_empty() { str_of(&inputs["mail_url"]) } else { mail_url_in };

    // 支持在邮箱框直接粘贴卡密行（含 邮箱--密码 两列单 -- 分隔）
    if password.is_empty() && email.contains("--") {
        let out = txt::parse_accounts(&email).map_err(|e| Error::http(400, e))?;
        pasted_card_guard(&out)?;
        return import_parsed(&out.accounts[0]);
    }

    let secret = resolve_credential(&email, &password, &totp, &access_token, "", &refresh_token, "", mail_url)?;
    Ok(normalized_record(secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txt::{LineError, ParseOutput};

    fn make_jwt(payload: &str) -> String {
        let h = util::b64url_no_pad(br#"{"alg":"RS256","typ":"JWT"}"#);
        let p = util::b64url_no_pad(payload.as_bytes());
        format!("{h}.{p}.sig")
    }

    fn bundle(at: &str, rt: &str) -> auth::TokenBundle {
        auth::TokenBundle { access_token: at.to_string(), refresh_token: rt.to_string(), id_token: String::new() }
    }

    fn pa(line: usize, email: &str) -> ParsedAccount {
        ParsedAccount {
            line,
            email: email.to_string(),
            password: "pw".to_string(),
            totp: String::new(),
            kind: "standard".to_string(),
            access_token: String::new(),
            token_state: String::new(),
            refresh_token: String::new(),
            mail_url: String::new(),
            chatgpt_account_id: String::new(),
        }
    }

    #[test]
    fn jwt_email_beats_unverified_hint() {
        let at = make_jwt(r#"{"exp":1999999999,"sub":"user-1","https://api.openai.com/profile":{"email":"Real@Example.com"}}"#);
        let s = secret_from_bundle(&bundle(&at, "rt1"), None, "", "", "other@example.com", "");
        assert_eq!(s["email"], "real@example.com");
        assert_eq!(s["identity"], "real@example.com");
        assert_eq!(identity(&s), "real@example.com");

        assert_eq!(resolve_email(&make_jwt(r#"{"email":"Top@Example.com"}"#), "fb@example.com"), "top@example.com");
        assert_eq!(resolve_email(&make_jwt(r#"{"email_address":"Alt@Example.com"}"#), "fb@example.com"), "alt@example.com");
        assert_eq!(resolve_email("opaque", " FB@Example.com "), "fb@example.com");
    }

    #[test]
    fn refresh_bundle_inherits_prev_fields_and_identity() {
        let at1 = make_jwt(r#"{"exp":1999999999,"sub":"user-1"}"#);
        let prev = secret_from_bundle(&bundle(&at1, "rt-old"), None, "pw-keep", "JBSWY3DPEHPK3PXP", "", "");
        let mut prev = prev;
        prev["mailUrl"] = json!("https://mail.example.com/inbox/1");
        prev["identity"] = json!("first@example.com");
        prev["userId"] = json!("user-keep");

        let at2 = make_jwt(r#"{"exp":1999999800}"#);
        let s2 = secret_from_bundle(&bundle(&at2, "rt-new"), Some(&prev), "", "", "", "");
        assert_eq!(s2["userId"], "user-keep");
        assert_eq!(s2["mailUrl"], "https://mail.example.com/inbox/1");
        assert_eq!(s2["password"], "pw-keep");
        assert_eq!(s2["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(s2["refreshToken"], "rt-new");
        assert_eq!(s2["identity"], "first@example.com");
        assert_eq!(identity(&s2), "first@example.com");

        // 再次换不同 AT（甚至新 JWT 无 exp），identity 依然不漂移
        let at3 = "opaque-token-without-jwt";
        let s3 = secret_from_bundle(&bundle(at3, ""), Some(&s2), "", "", "", "");
        assert_eq!(identity(&s3), "first@example.com");
        assert_eq!(s3["refreshToken"], "rt-new");
    }

    #[test]
    fn fallback_identity_persists_once_across_at_changes() {
        let at1 = "opaque-a";
        let s1 = secret_from_bundle(&bundle(at1, "r1"), None, "", "", "", "");
        let id1 = identity(&s1);
        assert!(id1.starts_with("acct-") && id1.len() <= 512 && !id1.contains('\0'));

        let s2 = secret_from_bundle(&bundle("opaque-b", "r2"), Some(&s1), "", "", "", "");
        assert_eq!(identity(&s2), id1);
        assert_eq!(s2["identity"], id1);
    }

    #[test]
    fn view_and_identity_consistency_and_no_secret_leak() {
        let at = make_jwt(r#"{"exp":1999999999}"#);
        let mut s = secret_from_bundle(&bundle(&at, "rt-secret"), None, "pw-secret", "TOTPSECRET", "", "");
        s["email"] = json!("  User@Example.com  ");
        s["mailUrl"] = json!("https://mail.example.com/private");
        let v = view(&s);
        assert_eq!(v["email"], "User@Example.com");
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        for k in &keys {
            assert!(matches!(*k, "name" | "email" | "uid" | "tokenTail" | "canRefresh" | "plan" | "expiresAt"), "unexpected view key {k}");
        }
        let serialized = v.to_string();
        for bad in ["mailUrl", "password", "refreshToken", "totp", "identity"] {
            assert!(!serialized.contains(bad), "view leaked {bad}");
        }

        let rec = normalized_record(s.clone());
        assert_eq!(rec["identity"], identity(&s));
        assert_eq!(rec["secret"]["identity"], rec["identity"]);
        assert!(identity(&s).len() <= 512 && !identity(&s).contains('\0'));

        // 超长 email 不进入 identity email 分支
        let long_s = json!({ "email": "x".repeat(400), "userId": "uid-9", "accessToken": "tok" });
        assert_eq!(identity(&long_s), "uid-9");
    }

    #[test]
    fn exp_ms_and_at_usable_pure_rules() {
        let at = make_jwt(r#"{"exp":1700000600}"#);
        assert_eq!(exp_ms_of(&json!({}), &at), 1_700_000_600_000);
        assert!(at_usable_secret_at(&json!({}), &at, 300, 1_700_000_000));
        assert!(!at_usable_secret_at(&json!({}), &at, 700, 1_700_000_000));
        assert!(!at_usable_secret_at(&json!({}), "   ", 0, 1_700_000_000));

        // opaque token 使用 secret.expiresAt（兼容毫秒与秒）
        assert_eq!(exp_ms_of(&json!({ "expiresAt": 1_700_000_600_000i64 }), "opaque"), 1_700_000_600_000);
        assert_eq!(exp_ms_of(&json!({ "expiresAt": 1_700_000_600i64 }), "opaque"), 1_700_000_600_000);
        assert!(!at_usable_secret_at(&json!({ "expiresAt": 1_699_999_999_000i64 }), "opaque", 0, 1_700_000_000));
        assert!(at_usable_secret_at(&json!({}), "opaque", 0, 1_700_000_000));
    }

    #[test]
    fn expiring_decision_uses_short_lead_and_refresh_capability() {
        let now = 1_700_000_000_000i64;
        let lead = 300_000i64;
        assert!(!expiring_decision(&"tok".repeat(10), now + 20 * 3_600_000, false, now, lead));
        assert!(!expiring_decision("tok", now + 20 * 3_600_000, true, now, lead));
        assert!(expiring_decision("tok", now + 120_000, true, now, lead));
        assert!(expiring_decision("", 0, true, now, lead));
        assert!(!expiring_decision("opaque", 0, true, now, lead));
    }

    #[test]
    fn cas_compatibility_and_conflict_token_rules() {
        let before = json!({ "email": "A@b.com", "userId": "u1" });
        let after_same = json!({ "email": "a@b.com", "userId": "u1", "accessToken": "new-at" });
        assert!(cas_identity_compatible(&before, &after_same));

        let other_email = json!({ "email": "c@d.com", "userId": "u1" });
        assert!(!cas_identity_compatible(&before, &other_email));
        let other_uid = json!({ "email": "a@b.com", "userId": "u2" });
        assert!(!cas_identity_compatible(&before, &other_uid));
        let partial = json!({ "accessToken": "new-at" });
        assert!(cas_identity_compatible(&before, &partial));

        assert_eq!(
            pick_conflict_token(&after_same, "old-at", "new-at", true, true),
            Some("new-at".to_string())
        );
        assert_eq!(pick_conflict_token(&after_same, "old-at", "old-at", true, true), None);
        assert_eq!(pick_conflict_token(&after_same, "old-at", "new-at", false, true), None);
        assert_eq!(pick_conflict_token(&after_same, "old-at", "new-at", true, false), None);
        assert_eq!(pick_conflict_token(&after_same, "", "", true, true), None);
    }

    #[test]
    fn guards_block_silent_partial_or_ambiguous_imports() {
        let ok_out = ParseOutput { accounts: vec![pa(1, "a@b.com")], errors: vec![], duplicates: 0 };
        assert!(file_txt_guard(&ok_out).is_ok());
        assert!(pasted_card_guard(&ok_out).is_ok());

        let empty_err = ParseOutput {
            accounts: vec![],
            errors: vec![LineError { line: 2, reason: "邮箱格式不正确".into() }],
            duplicates: 0,
        };
        let e = file_txt_guard(&empty_err).unwrap_err();
        assert_eq!((e.status, e.code.as_deref()), (Some(400), Some("invalid_txt_accounts")));
        assert!(e.message.contains("邮箱格式不正确"));
        let e2 = pasted_card_guard(&empty_err).unwrap_err();
        assert_eq!(e2.code.as_deref(), Some("invalid_txt_accounts"));

        let multi = ParseOutput { accounts: vec![pa(1, "a@b.com"), pa(2, "c@d.com")], errors: vec![], duplicates: 0 };
        assert_eq!(file_txt_guard(&multi).unwrap_err().code.as_deref(), Some("batch_txt_use_script_or_multifile"));
        assert_eq!(pasted_card_guard(&multi).unwrap_err().code.as_deref(), Some("multiple_lines_in_single"));

        let one_good_one_bad = ParseOutput {
            accounts: vec![pa(1, "a@b.com")],
            errors: vec![LineError { line: 2, reason: "密码为空或太长".into() }],
            duplicates: 0,
        };
        assert!(file_txt_guard(&one_good_one_bad).is_err());
        assert!(pasted_card_guard(&one_good_one_bad).is_err());

        let dup = ParseOutput { accounts: vec![pa(1, "a@b.com")], errors: vec![], duplicates: 1 };
        assert!(file_txt_guard(&dup).is_err());
        assert!(pasted_card_guard(&dup).is_err());

        let no_rows = ParseOutput { accounts: vec![], errors: vec![], duplicates: 0 };
        assert_eq!(file_txt_guard(&no_rows).unwrap_err().status, Some(400));
        assert_eq!(pasted_card_guard(&no_rows).unwrap_err().status, Some(400));
    }

    #[test]
    fn mail_url_validation_pure() {
        assert_eq!(clean_mail_url(" https://mail.example.com/inbox/1 ").as_deref(), Some("https://mail.example.com/inbox/1"));
        assert!(clean_mail_url("http://mail.example.com/x").is_some());
        assert!(clean_mail_url("javascript:alert(1)").is_none());
        assert!(clean_mail_url("ftp://mail.example.com").is_none());
        assert!(clean_mail_url("   ").is_none());
        assert!(clean_mail_url(&format!("https://mail.example.com/{}", "a".repeat(8200))).is_none());
    }
}
