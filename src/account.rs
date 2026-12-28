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
    if !fallback.trim().is_empty() {
        return fallback.trim().to_lowercase();
    }
    let from_jwt = jwt_claim_str(at, &["https://api.openai.com/profile", "email"]);
    if !from_jwt.is_empty() {
        return from_jwt.to_lowercase();
    }
    let e2 = jwt_claim_str(at, &["email"]);
    if !e2.is_empty() {
        return e2.to_lowercase();
    }
    jwt_claim_str(at, &["email_address"]).to_lowercase()
}

pub fn resolve_user_id(at: &str) -> String {
    let sub = jwt_claim_str(at, &["sub"]);
    if !sub.is_empty() {
        return sub;
    }
    jwt_claim_str(at, &["https://api.openai.com/auth", "chatgpt_user_id"])
}

pub fn resolve_account_id(at: &str, hint: &str) -> String {
    if !hint.trim().is_empty() {
        return hint.trim().to_string();
    }
    jwt_claim_str(at, &["https://api.openai.com/auth", "chatgpt_account_id"])
}

pub fn view(secret: &Value) -> Value {
    let at = str_of(&secret["accessToken"]);
    let email = str_of(&secret["email"]).to_string();
    let uid = {
        let u = str_of(&secret["userId"]);
        if !u.is_empty() { u.to_string() } else if !email.is_empty() { email.clone() } else { format!("acct-{}", &util::sha256_hex(at.as_bytes())[..16]) }
    };
    let tail = if at.chars().count() >= 6 { at.chars().skip(at.chars().count() - 6).collect::<String>() } else { String::new() };
    let exp = secret.get("expiresAt").and_then(|v| v.as_i64()).filter(|v| *v > 0).unwrap_or_else(|| token_exp_ms(at));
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

pub fn identity(secret: &Value) -> String {
    let email = str_of(&secret["email"]).trim().to_lowercase();
    if !email.is_empty() {
        return email;
    }
    let uid = str_of(&secret["userId"]).trim().to_string();
    if !uid.is_empty() {
        return uid;
    }
    let at = str_of(&secret["accessToken"]);
    format!("tok-{}", &util::sha256_hex(at.as_bytes())[..32])
}

fn normalized_record(secret: Value) -> Value {
    let public = view(&secret);
    let identity = identity(&secret);
    json!({
        "identity": identity,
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
    let email = resolve_email(&bundle.access_token, if email_hint.is_empty() { prev.map(|p| str_of(&p["email"])).unwrap_or("") } else { email_hint });
    let user_id = resolve_user_id(&bundle.access_token);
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
    s
}

fn cas_save(expect_secret: &Value, next_secret: Value) -> Result<bool> {
    let next_public = view(&next_secret);
    let res = sdk::host("account.update", json!({ "expect": expect_secret, "secret": next_secret, "public": next_public }))?;
    Ok(res.get("updated").and_then(|v| v.as_bool()).unwrap_or(false))
}

fn at_usable(at: &str, margin_sec: i64) -> bool {
    if at.trim().is_empty() {
        return false;
    }
    let exp = token_exp_ms(at);
    if exp == 0 {
        return true;
    }
    exp / 1000 > util::now_sec() + margin_sec
}

/// 由宿主 token.ensure / token.refresh 调用；遵守账号锁与 CAS 写回规则。
pub fn ensure_token(force: bool) -> Result<String> {
    let initial = sdk::account()?;
    let initial_secret = initial["secret"].clone();
    let initial_at = str_of(&initial_secret["accessToken"]).to_string();
    if !force && at_usable(&initial_at, 300) {
        return Ok(initial_at);
    }

    let _lock = AccountLock::acquire()?;
    let current = sdk::account()?;
    let cur_secret = current["secret"].clone();
    let cur_at = str_of(&cur_secret["accessToken"]).to_string();

    if !force && cur_secret != initial_secret && at_usable(&cur_at, 300) {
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
                if cas_save(&cur_secret, next)? {
                    return Ok(token);
                }
                let after = sdk::account()?;
                let after_at = str_of(&after["secret"]["accessToken"]);
                if !after_at.is_empty() && after_at != cur_at {
                    return Ok(after_at.to_string());
                }
                return Err(Error::http(409, "续期写回时账号凭据已变化，请重试").with_code("credential_changed"));
            }
            Err(e) if e.code.as_deref() == Some("refresh_token_expired") => {
                // 按宿主规则：RT 失效后若存有密码与 2FA 则自动重登一次，否则返回标准失效错误。
                let pwd = str_of(&cur_secret["password"]);
                if !pwd.is_empty() {
                    let email = str_of(&cur_secret["email"]);
                    let totp = str_of(&cur_secret["totp"]);
                    let bundle = auth::login_password(email, pwd, totp).map_err(|le| {
                        Error::http(le.status.unwrap_or(401), format!("Refresh Token 失效后自动重登也未成功：{}", le.message)).with_code("relogin_failed")
                    })?;
                    let next = secret_from_bundle(&bundle, Some(&cur_secret), pwd, totp, email, "");
                    let token = bundle.access_token.clone();
                    if cas_save(&cur_secret, next)? {
                        return Ok(token);
                    }
                    let after = sdk::account()?;
                    let after_at = str_of(&after["secret"]["accessToken"]);
                    if !after_at.is_empty() {
                        return Ok(after_at.to_string());
                    }
                    return Err(Error::http(409, "重登写回失败，请重试").with_code("credential_changed"));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }

    // 没有 RT 时，密码存在则重登；force 或 AT 不可用则报错。
    if !at_usable(&cur_at, 0) || force {
        let pwd = str_of(&cur_secret["password"]);
        if !pwd.is_empty() {
            let email = str_of(&cur_secret["email"]);
            let totp = str_of(&cur_secret["totp"]);
            let bundle = auth::login_password(email, pwd, totp)?;
            let next = secret_from_bundle(&bundle, Some(&cur_secret), pwd, totp, email, "");
            let token = bundle.access_token.clone();
            let _ = cas_save(&cur_secret, next);
            return Ok(token);
        }
        if cur_at.is_empty() || force {
            return Err(Error::http(401, "登录态不可用且没有可用于续期的 Refresh Token，请重新添加账号或更新凭据").with_code("refresh_token_expired"));
        }
    }
    Ok(cur_at)
}

pub fn expiring(params: &Value) -> bool {
    let at = str_of(&sdk::account().unwrap_or(Value::Null)["secret"]["accessToken"]).to_string();
    if at.is_empty() {
        return true;
    }
    let exp_ms = token_exp_ms(&at);
    if exp_ms == 0 {
        return false;
    }
    let lead = sdk::expiring_lead(params, 86_400_000);
    exp_ms <= sdk::now() + lead
}

fn probe_and_fill_email(secret: Value, acct_id: &str) -> Result<Value> {
    let at = str_of(&secret["accessToken"]);
    match webapi::fetch_me(at, acct_id) {
        Ok(me) => {
            let mut s = secret;
            if let Some(em) = me.get("email").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                s["email"] = json!(em.to_lowercase());
            }
            if str_of(&s["userId"]).is_empty() {
                if let Some(id) = me.get("id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    s["userId"] = json!(id);
                }
            }
            Ok(s)
        }
        Err(e) => Err(e),
    }
}

/// 根据 AT / RT / 密码 + 2FA 产出可落库的 secret（供 normalize 与脚本逐行导入共用）。
pub fn resolve_credential(
    email: &str,
    password: &str,
    totp: &str,
    access_token: &str,
    token_state: &str,
    refresh_token: &str,
    acct_id_hint: &str,
) -> Result<Value> {
    let at = util::strip_bearer(access_token).trim().to_string();
    let rt = refresh_token.trim().to_string();

    if !at.is_empty() {
        let expired = token_state == "expired" || (token_state != "unknown" && !at_usable(&at, 120));
        let bundle_at = auth::TokenBundle {
            access_token: at.clone(),
            refresh_token: rt.clone(),
            id_token: String::new(),
        };
        let mut base_secret = secret_from_bundle(&bundle_at, None, password, totp, email, acct_id_hint);

        if !expired {
            match probe_and_fill_email(base_secret.clone(), acct_id_hint) {
                Ok(probed) => {
                    base_secret = probed;
                    // magpie 规则：带 RT 入池时先尝试一次 RT 续期以验证 RT 并轮换新 AT/RT；失败不影响有效 AT 使用。
                    if !rt.is_empty() {
                        let cid = auth::client_id_for_token(&at);
                        if let Ok(fresh) = auth::refresh_rt(&rt, &cid) {
                            return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, &str_of(&base_secret["email"]), acct_id_hint));
                        }
                    }
                    return Ok(base_secret);
                }
                Err(pe) => {
                    if !rt.is_empty() {
                        if let Ok(fresh) = auth::refresh_rt(&rt, &auth::client_id_for_token(&at)) {
                            return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, email, acct_id_hint));
                        }
                    }
                    if !password.is_empty() {
                        let bundle = auth::login_password(email, password, totp)?;
                        return Ok(secret_from_bundle(&bundle, Some(&base_secret), password, totp, email, acct_id_hint));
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
                return Ok(secret_from_bundle(&fresh, Some(&base_secret), password, totp, email, acct_id_hint));
            }
            if !password.is_empty() {
                let bundle = auth::login_password(email, password, totp)?;
                return Ok(secret_from_bundle(&bundle, Some(&base_secret), password, totp, email, acct_id_hint));
            }
            return Err(Error::http(401, "Access Token 已过期，且未提供 Refresh Token 或密码用于续期").with_code("token_expired"));
        }
    }

    if !password.is_empty() {
        if email.trim().is_empty() {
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
    let secret = resolve_credential(&a.email, &a.password, &a.totp, &a.access_token, &a.token_state, &a.refresh_token, &a.chatgpt_account_id)?;
    Ok(normalized_record(secret))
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
        if text.trim().is_empty() {
            return Err(Error::http(400, "TXT 内容为空，请选择或粘贴包含账号行的 .txt 文本").with_code("empty_txt"));
        }
        let out = txt::parse_accounts(&text).map_err(|e| Error::http(400, e))?;
        if out.accounts.is_empty() {
            let first = out.errors.first().map(|e| format!("第 {} 行：{}；", e.line, e.reason)).unwrap_or_else(|| "文件内没有可识别的账号行".into());
            return Err(Error::http(400, format!("TXT 中没有可导入的有效账号。{first}请检查分隔符（---- / --- / --）与字段顺序")).with_code("invalid_txt_accounts"));
        }
        if out.accounts.len() > 1 {
            let mut skip_note = String::new();
            if out.errors.is_empty() {
                skip_note = String::new();
            } else {
                skip_note.push_str(&format!("另有 {} 行格式错误已标记跳过。", out.errors.len()));
            }
            if out.duplicates > 0 {
                skip_note.push_str(&format!("另有 {} 行与前面邮箱重复已去重。", out.duplicates));
            }
            return Err(Error::http(400, format!(
                "这份 TXT 解析出 {} 个有效账号。{}受 Agent2API 原生规则限制，添加账号弹窗单次提交只落库 1 个账号；为避免静默漏号，本次未写入任何账号。请使用以下任一原生方式一键全部入池：\n\
                 ① 在「添加账号」弹窗的文件选择框里【一次多选多个 .txt 文件】（每个文件 1 行，宿主原生逐个入库并自动去重汇总）；\n\
                 ② 在插件目录运行随附脚本处理单个大 TXT：node scripts/import-txt.mjs <账号.txt> --server <你的网关地址> --token <面板Token> [--proxy http://host:port]（脚本通过宿主官方 POST /api/accounts 接口逐行调用本插件登录并入库）。",
                out.accounts.len(), skip_note
            )).with_code("batch_txt_use_script_or_multifile"));
        }
        let a = &out.accounts[0];
        let line_no = a.line;
        return import_parsed(a).map_err(|e| {
            Error::http(e.status.unwrap_or(400), format!("TXT 第 {line_no} 行导入失败：{}", e.message)).with_code(e.code.unwrap_or_else(|| "import_failed".into()))
        });
    }

    // 单账号方式（methodIndex == 0）
    let email = str_of(&inputs["email"]).trim().to_string();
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
    let access_token = util::strip_bearer(at_raw).trim().to_string();
    let rt_raw = {
        let r = str_of(&inputs["refreshToken"]);
        if r.is_empty() { str_of(&inputs["refresh_token"]) } else { r }
    };
    let refresh_token = rt_raw.trim().to_string();

    // 支持在邮箱框直接粘贴一行完整 TXT 卡密
    if (email.contains("----") || email.contains("---") || (email.contains("--") && email.matches("--").count() >= 2)) && password.is_empty() {
        let out = txt::parse_accounts(&email).map_err(|e| Error::http(400, e))?;
        if out.accounts.len() == 1 {
            return import_parsed(&out.accounts[0]);
        }
        if out.accounts.len() > 1 {
            return Err(Error::http(400, "单账号入口一次只能粘贴一行账号；多行 TXT 请用「TXT 批量导入」方式的多选文件或随附脚本 scripts/import-txt.mjs").with_code("multiple_lines_in_single"));
        }
    }

    let secret = resolve_credential(&email, &password, &totp, &access_token, "", &refresh_token, "")?;
    Ok(normalized_record(secret))
}
