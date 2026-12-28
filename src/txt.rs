//! TXT / JSON 账号卡密解析：逐行对齐 magpie-gptpool `lib/credentials.mjs` 的规则。
//! 规则来源：magpie-gptpool (MIT License)，详见 `licenses/`。

use serde_json::{Map, Value};
use std::collections::HashSet;

pub const MAX_ACCOUNTS: usize = 100;
pub const MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedAccount {
    pub line: usize,
    pub email: String,
    pub password: String,
    pub totp: String,
    pub kind: String, // "standard" | "mail_link" | "access_token"
    pub access_token: String,
    pub token_state: String,
    pub refresh_token: String,
    pub mail_url: String,
    pub chatgpt_account_id: String,
}

impl ParsedAccount {
    fn base(line: usize, email: String, password: String, totp: String) -> Self {
        Self {
            line, email, password, totp,
            kind: "standard".into(),
            access_token: String::new(),
            token_state: String::new(),
            refresh_token: String::new(),
            mail_url: String::new(),
            chatgpt_account_id: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LineError {
    pub line: usize,
    pub reason: String,
}

#[derive(Debug)]
pub struct ParseOutput {
    pub accounts: Vec<ParsedAccount>,
    pub errors: Vec<LineError>,
    pub duplicates: usize,
}

fn starts_http(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

fn is_base32(s: &str) -> bool {
    // /^[A-Z2-7]+=*$/
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if !(c.is_ascii_uppercase() && (b'A'..=b'Z').contains(&c) || (b'2'..=b'7').contains(&c)) {
            break;
        }
        i += 1;
    }
    if i == 0 {
        return false;
    }
    bytes[i..].iter().all(|&c| c == b'=')
}

fn clean_seed(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase()
}

fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

fn strip_trailing_equals(s: &str) -> &str {
    s.trim_end_matches('=')
}

fn looks_like_seed(s: &str) -> bool {
    let seed = clean_seed(s);
    is_base32(&seed) && strip_trailing_equals(&seed).len() >= 16
}

fn is_valid_email(e: &str) -> bool {
    let Some((local, domain)) = e.split_once('@') else { return false; };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if local.chars().any(char::is_whitespace) || domain.chars().any(char::is_whitespace) {
        return false;
    }
    domain.char_indices().any(|(i, c)| c == '.' && i > 0 && i + 1 < domain.len())
}

fn is_jwt_shape(s: &str) -> bool {
    if s.len() > 8192 {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'))
}

fn access_token_state(token: &str) -> &'static str {
    if !is_jwt_shape(token) {
        return "invalid";
    }
    let Some(payload) = crate::util::jwt_payload(token) else { return "invalid" };
    let Some(exp_v) = payload.get("exp") else { return "unknown" };
    let Some(exp) = exp_v.as_f64() else { return "unknown" };
    if !exp.is_finite() {
        return "unknown";
    }
    let now = crate::util::now_sec();
    if exp <= (now + 120) as f64 {
        return "expired";
    }
    if let Some(nbf) = payload.get("nbf").and_then(Value::as_f64) {
        if nbf > (now + 60) as f64 {
            return "not_yet_valid";
        }
    }
    "unexpired_unverified"
}

fn token_verified_hint(token: &str) -> Option<bool> {
    let p = crate::util::jwt_payload(token)?;
    let profile = p.get("https://api.openai.com/profile")?.as_object()?;
    if profile.get("email_verified").and_then(Value::as_bool) == Some(true) {
        return Some(true);
    }
    if profile.get("phone_number_verified").and_then(Value::as_bool) == Some(true) {
        return Some(true);
    }
    if profile.get("phone_number").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false) {
        return Some(true);
    }
    Some(false)
}

fn validate_http_url(raw: &str, label: &str) -> Result<String, String> {
    if raw.len() > 8192 || raw.is_empty() {
        return Err(label.to_string());
    }
    if raw.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20) {
        return Err(label.to_string());
    }
    let lower = raw.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        &raw[8..8 + r.len()]
    } else if let Some(r) = lower.strip_prefix("http://") {
        &raw[7..7 + r.len()]
    } else {
        return Err(label.to_string());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(label.to_string());
    }
    Ok(raw.to_string())
}

fn split_hyphen_runs(line: &str, min_dashes: usize, max_splits: usize) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while fields.len() < max_splits && i < bytes.len() {
        if bytes[i] == b'-' {
            let run_start = i;
            while i < bytes.len() && bytes[i] == b'-' {
                i += 1;
            }
            if i - run_start >= min_dashes {
                fields.push(js_trim(&line[start..run_start]).to_string());
                start = i;
            }
        } else {
            i += 1;
        }
    }
    fields.push(js_trim(&line[start..]).to_string());
    fields
}

fn split_account_line(line: &str) -> Vec<String> {
    let strict = split_hyphen_runs(line, 3, 3);
    if strict.len() == 1 {
        let loose = split_hyphen_runs(line, 2, 3);
        return if loose.len() > 1 { loose } else { strict };
    }
    let loose = split_hyphen_runs(line, 2, 3);
    let third = loose.get(2).map(String::as_str).unwrap_or("");
    if loose.len() > strict.len() && (looks_like_seed(third) || starts_http(third) || third.starts_with("eyJ")) {
        return loose;
    }
    strict
}

fn has_3plus_dash(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let st = i;
            while i < bytes.len() && bytes[i] == b'-' {
                i += 1;
            }
            if i - st >= 3 {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn split_fourth(value: &str) -> Option<(String, String)> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let st = i;
            while i < bytes.len() && bytes[i] == b'-' {
                i += 1;
            }
            if i - st >= 3 {
                return Some((js_trim(&value[..st]).to_string(), js_trim(&value[i..]).to_string()));
            }
        } else {
            i += 1;
        }
    }
    // 2+ dashes immediately followed by http:// or https://
    let mut j = 0;
    while j < bytes.len() {
        if bytes[j] == b'-' {
            let st = j;
            while j < bytes.len() && bytes[j] == b'-' {
                j += 1;
            }
            if j - st >= 2 && starts_http(&value[j..]) {
                return Some((js_trim(&value[..st]).to_string(), js_trim(&value[j..]).to_string()));
            }
        } else {
            j += 1;
        }
    }
    None
}

fn has_bad_ws(s: &str) -> bool {
    s.chars().any(|c| c.is_whitespace() || c == '\0' || c == '\r' || c == '\n')
}

struct Extra {
    kind: &'static str,
    access_token: String,
    token_state: String,
    refresh_token: String,
    mail_url: String,
    error: Option<String>,
}

fn err_extra(msg: String) -> Extra {
    Extra { kind: "standard", access_token: String::new(), token_state: String::new(), refresh_token: String::new(), mail_url: String::new(), error: Some(msg) }
}

fn classify_fourth(value: &str, loose: bool) -> Extra {
    if value.is_empty() {
        return err_extra("第四字段为空".into());
    }
    if starts_http(value) {
        return match validate_http_url(value, "邮箱链接格式不正确") {
            Ok(u) => Extra { kind: "mail_link", mail_url: u, access_token: String::new(), token_state: String::new(), refresh_token: String::new(), error: None },
            Err(e) => err_extra(e),
        };
    }
    if let Some((raw_col4, raw_col5)) = split_fourth(value) {
        if raw_col4.is_empty() {
            return err_extra("第四字段为空".into());
        }
        if raw_col5.is_empty() {
            return err_extra("第五字段为空".into());
        }
        let tok4 = js_trim(crate::util::strip_bearer(&raw_col4));
        if tok4.starts_with("eyJ") {
            let state4 = access_token_state(tok4);
            if state4 == "invalid" {
                return err_extra("第四字段 JWT Token 格式不正确".into());
            }
            if starts_http(&raw_col5) {
                return match validate_http_url(&raw_col5, "第五字段邮箱链接格式不正确") {
                    Ok(u) => Extra { kind: "access_token", access_token: tok4.to_string(), token_state: state4.into(), mail_url: u, refresh_token: String::new(), error: None },
                    Err(e) => err_extra(e),
                };
            }
            if raw_col5.len() > 8192 || has_bad_ws(&raw_col5) {
                return err_extra("第五字段 Token 格式不正确".into());
            }
            return Extra { kind: "access_token", access_token: tok4.to_string(), token_state: state4.into(), refresh_token: raw_col5, mail_url: String::new(), error: None };
        }
        let tok5 = js_trim(crate::util::strip_bearer(&raw_col5));
        if tok5.starts_with("eyJ") && raw_col4.len() <= 8192 && !has_bad_ws(&raw_col4) {
            let state5 = access_token_state(tok5);
            if state5 == "invalid" {
                return err_extra("第五字段 JWT Token 格式不正确".into());
            }
            return Extra { kind: "access_token", access_token: tok5.to_string(), token_state: state5.into(), refresh_token: raw_col4, mail_url: String::new(), error: None };
        }
    }
    let token = js_trim(crate::util::strip_bearer(value));
    if token.starts_with("eyJ") {
        if loose && token.contains("--") {
            return err_extra("Token 与后面的列请用 3 个以上连字符分隔".into());
        }
        let state = access_token_state(token);
        if state == "invalid" {
            return err_extra("第四字段 JWT Token 格式不正确".into());
        }
        return Extra { kind: "access_token", access_token: token.to_string(), token_state: state.into(), refresh_token: String::new(), mail_url: String::new(), error: None };
    }
    err_extra("第四字段只能是 http(s) 邮箱链接或 JWT access_token".into())
}

pub fn parse_accounts(content: &str) -> Result<ParseOutput, String> {
    if content.len() > MAX_BYTES {
        return Err("账号文件超过 1 MiB 或不是 UTF-8 文本".into());
    }
    let cleaned = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let trimmed = js_trim(cleaned);
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_accounts(trimmed);
    }
    let mut accounts = Vec::new();
    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    let mut duplicates = 0usize;
    let normalized_lines = cleaned.replace("\r\n", "\n");
    for (i, raw) in normalized_lines.split('\n').enumerate() {
        let line_no = i + 1;
        let line = js_trim(raw);
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let cols = split_account_line(line);
        if cols.len() < 2 || cols.len() > 4 {
            errors.push(LineError { line: line_no, reason: "应为 邮箱----密码----2FA密钥[----邮箱链接/Token][----RefreshToken]（连字符写 2 个或 3 个以上都可以）".into() });
            continue;
        }
        let raw_email = cols[0].clone();
        let password = cols.get(1).cloned().unwrap_or_default();
        let mut third = cols.get(2).cloned().unwrap_or_default();
        let mut fourth = if cols.len() == 4 { Some(cols[3].clone()) } else { None };

        if starts_http(&third) {
            if let Some(f) = &fourth {
                if looks_like_seed(f) {
                    let link = third.clone();
                    third = f.clone();
                    fourth = Some(link);
                }
            }
        }
        let email = raw_email.to_lowercase();
        let totp = clean_seed(&third);
        if !is_valid_email(&email) || email.len() > 254 {
            errors.push(LineError { line: line_no, reason: "邮箱格式不正确".into() });
            continue;
        }
        if password.is_empty() || password.len() > 512 || password.contains(['\r', '\n', '\0']) {
            errors.push(LineError { line: line_no, reason: "密码为空或太长".into() });
            continue;
        }
        if !totp.is_empty() && (!is_base32(&totp) || strip_trailing_equals(&totp).len() < 16) {
            errors.push(LineError { line: line_no, reason: "2FA密钥不是合法的 Base32 TOTP Secret".into() });
            continue;
        }
        let mut acc = ParsedAccount::base(line_no, email.clone(), password, totp);
        if cols.len() == 4 {
            let f = fourth.unwrap_or_default();
            let extra = classify_fourth(&f, !has_3plus_dash(line));
            if let Some(e) = extra.error {
                errors.push(LineError { line: line_no, reason: e });
                continue;
            }
            acc.kind = extra.kind.to_string();
            acc.access_token = extra.access_token;
            acc.token_state = extra.token_state;
            acc.refresh_token = extra.refresh_token;
            acc.mail_url = extra.mail_url;
        }
        if seen.contains(&email) {
            duplicates += 1;
            continue;
        }
        seen.insert(email);
        accounts.push(acc);
        if accounts.len() > MAX_ACCOUNTS {
            return Err("单次最多导入 100 个账号；请分批执行".into());
        }
    }
    Ok(ParseOutput { accounts, errors, duplicates })
}

fn js_string(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "true".into() } else { "false".into() },
        _ => String::new(),
    }
}

fn first_non_null<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if !v.is_null() {
                return Some(v);
            }
        }
    }
    None
}

fn expand_account_objects(obj: &Value, out: &mut Vec<Value>) {
    let push_flat = |raw: &Value, list: &mut Vec<Value>| {
        let Some(obj) = raw.as_object() else { return };
        if let Some(p) = obj.get("platform").and_then(Value::as_str) {
            if !p.is_empty() && p.to_lowercase() != "openai" {
                return;
            }
        }
        let cred = obj.get("credentials").and_then(Value::as_object);
        let cred_map = cred.unwrap_or(obj);
        let extra = obj.get("extra").and_then(Value::as_object);
        let mut flat: Map<String, Value> = cred_map.clone();
        let email = first_non_null(cred_map, &["email"])
            .or_else(|| first_non_null(obj, &["email", "name"]))
            .or_else(|| extra.and_then(|e| e.get("email")))
            .cloned()
            .unwrap_or(Value::String(String::new()));
        if js_string(Some(&email)) != "" {
            flat.insert("email".into(), email);
        }
        if !flat.contains_key("password") {
            if let Some(pw) = obj.get("password").and_then(Value::as_str) {
                flat.insert("password".into(), Value::String(pw.to_string()));
            }
        }
        let has_2fa = ["2fa", "totp", "totp_secret", "totpSecret"].iter().any(|k| flat.get(*k).map(|v| !v.is_null()).unwrap_or(false));
        if !has_2fa {
            let seed = first_non_null(obj, &["2fa", "totp", "totp_secret", "totpSecret"]);
            if let Some(s) = seed {
                flat.insert("2fa".into(), s.clone());
            }
        }
        let has_acct = ["chatgpt_account_id", "chatgptAccountId"].iter().any(|k| flat.get(*k).map(|v| !v.is_null()).unwrap_or(false));
        if !has_acct {
            if let Some(aid) = first_non_null(obj, &["account_id", "accountId", "chatgpt_account_id", "chatgptAccountId"]) {
                flat.insert("chatgpt_account_id".into(), aid.clone());
            }
        }
        list.push(Value::Object(flat));
    };
    if let Some(arr) = obj.get("accounts").and_then(Value::as_array) {
        for item in arr {
            push_flat(item, out);
        }
    } else {
        push_flat(obj, out);
    }
}

fn parse_json_accounts(content: &str) -> Result<ParseOutput, String> {
    let mut items: Vec<(usize, Value)> = Vec::new();
    let mut errors = Vec::new();
    let add_obj = |obj: &Value, line: usize, items: &mut Vec<(usize, Value)>, errors: &mut Vec<LineError>| {
        if !obj.is_object() {
            errors.push(LineError { line, reason: "JSON 条目必须是对象".into() });
            return;
        }
        let mut flats = Vec::new();
        expand_account_objects(obj, &mut flats);
        for f in flats {
            items.push((line, f));
        }
    };

    if content.starts_with('[') {
        let arr: Value = serde_json::from_str(content).map_err(|_| "JSON 账号文件无法解析".to_string())?;
        let Some(arr) = arr.as_array() else { return Err("JSON 账号文件无法解析".into()) };
        for (i, obj) in arr.iter().enumerate() {
            add_obj(obj, i + 1, &mut items, &mut errors);
        }
    } else {
        let whole: Option<Value> = serde_json::from_str(content).ok();
        match whole {
            Some(w) if w.is_object() => add_obj(&w, 1, &mut items, &mut errors),
            Some(Value::Array(arr)) => {
                for (i, obj) in arr.iter().enumerate() {
                    add_obj(&obj, i + 1, &mut items, &mut errors);
                }
            }
            _ => {
                let norm = content.replace("\r\n", "\n");
                for (i, raw) in norm.split('\n').enumerate() {
                    let line = js_trim(raw);
                    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                        continue;
                    }
                    match serde_json::from_str::<Value>(line) {
                        Ok(obj) if obj.is_object() => add_obj(&obj, i + 1, &mut items, &mut errors),
                        Ok(_) => errors.push(LineError { line: i + 1, reason: "JSON 行必须是对象".into() }),
                        Err(_) => errors.push(LineError { line: i + 1, reason: "JSON 行无法解析".into() }),
                    }
                }
            }
        }
    }

    let mut accounts = Vec::new();
    let mut seen = HashSet::new();
    let mut duplicates = 0usize;
    for (line, obj) in items {
        let Some(map) = obj.as_object() else { continue };
        let email = js_trim(&js_string(map.get("email"))).to_lowercase();
        if !is_valid_email(&email) || email.len() > 254 {
            errors.push(LineError { line, reason: "邮箱格式不正确".into() });
            continue;
        }
        let password = js_string(map.get("password"));
        if password.len() > 512 || password.contains(['\r', '\n', '\0']) {
            errors.push(LineError { line, reason: "密码为空或太长".into() });
            continue;
        }
        let access_raw = js_trim(crate::util::strip_bearer(&js_string(first_non_null(map, &["access_token", "accessToken"])))).to_string();
        if password.is_empty() && access_raw.is_empty() {
            errors.push(LineError { line, reason: "密码为空或太长".into() });
            continue;
        }
        let totp_raw = js_string(first_non_null(map, &["2fa", "totp", "totp_secret", "totpSecret"]));
        let totp = clean_seed(&totp_raw);
        if !totp.is_empty() && (!is_base32(&totp) || strip_trailing_equals(&totp).len() < 16) {
            errors.push(LineError { line, reason: "2FA密钥不是合法的 Base32 TOTP Secret".into() });
            continue;
        }
        let mut acc = ParsedAccount::base(line, email.clone(), password, totp);
        if !access_raw.is_empty() {
            let st = access_token_state(&access_raw);
            if st == "invalid" {
                errors.push(LineError { line, reason: "access_token 格式不正确".into() });
                continue;
            }
            acc.kind = "access_token".into();
            acc.access_token = access_raw;
            acc.token_state = st.to_string();
        }
        let refresh_raw = js_trim(&js_string(first_non_null(map, &["refresh_token", "refreshToken"]))).to_string();
        if !refresh_raw.is_empty() && (refresh_raw.len() > 8192 || has_bad_ws(&refresh_raw)) {
            errors.push(LineError { line, reason: "refresh_token 格式不正确".into() });
            continue;
        }
        if !refresh_raw.is_empty() {
            acc.refresh_token = refresh_raw;
        }
        let acct_id = js_trim(&js_string(first_non_null(map, &["chatgpt_account_id", "chatgptAccountId", "account_id", "accountId"]))).to_string();
        if !acct_id.is_empty() {
            if acct_id.len() > 128 || !acct_id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                errors.push(LineError { line, reason: "chatgpt_account_id 格式不正确".into() });
                continue;
            }
            acc.chatgpt_account_id = acct_id;
        }
        let _verified_hint = if acc.kind == "access_token" { token_verified_hint(&acc.access_token) } else { None };
        if seen.contains(&email) {
            duplicates += 1;
            continue;
        }
        seen.insert(email);
        accounts.push(acc);
        if accounts.len() > MAX_ACCOUNTS {
            return Err("单次最多导入 100 个账号；请分批执行".into());
        }
    }
    Ok(ParseOutput { accounts, errors, duplicates })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(payload: &str) -> String {
        let b = crate::util::b64url_no_pad(payload.as_bytes());
        format!("eyJhbGciOiJSUzI1NiJ9.{b}.sig--part")
    }

    #[test]
    fn five_standard_formats_and_separators() {
        let at = make_jwt("{\"exp\":9999999999,\"sub\":\"u1\"}");
        let rt = "rt.1.ABCDEFGH";
        let txt = format!(
            "# comment\n\
             // comment 2\n\
             Alice@Example.com----pass1----JBSWY3DPEHPK3PXP\n\
             bob@test.com--pass2\n\
             c@t.com---pass3---JBSWY3DPEHPK3PXP----https://mail.example.com/inbox/1\n\
             d@t.com----pass4----JBSWY3DPEHPK3PXP----{at}----{rt}\n"
        );
        let out = parse_accounts(&txt).unwrap();
        assert_eq!(out.accounts.len(), 4, "errors: {:?}", out.errors);
        assert_eq!(out.accounts[0].email, "alice@example.com");
        assert_eq!(out.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(out.accounts[1].kind, "standard");
        assert_eq!(out.accounts[2].kind, "mail_link");
        assert_eq!(out.accounts[2].mail_url, "https://mail.example.com/inbox/1");
        assert_eq!(out.accounts[3].kind, "access_token");
        assert_eq!(out.accounts[3].access_token, at);
        assert_eq!(out.accounts[3].refresh_token, rt);
    }

    #[test]
    fn swapped_mail_link_and_2fa() {
        let txt = "u@e.com----pw----https://mail.example.com/x----JBSWY3DPEHPK3PXP";
        let out = parse_accounts(txt).unwrap();
        assert_eq!(out.accounts.len(), 1);
        assert_eq!(out.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(out.accounts[0].kind, "mail_link");
        assert_eq!(out.accounts[0].mail_url, "https://mail.example.com/x");
    }

    #[test]
    fn jwt_with_double_dash_rules() {
        let jwt = make_jwt("{\"exp\":9999999999}");
        // Using '--' separator: signature contains '--' -> must be rejected
        let bad = format!("a@b.com--pw--JBSWY3DPEHPK3PXP--{jwt}");
        let out1 = parse_accounts(&bad).unwrap();
        assert_eq!(out1.accounts.len(), 0);
        assert_eq!(out1.errors.len(), 1);
        // Using '----' separator works
        let good = format!("a@b.com----pw----JBSWY3DPEHPK3PXP----{jwt}");
        let out2 = parse_accounts(&good).unwrap();
        assert_eq!(out2.accounts.len(), 1, "{:?}", out2.errors);
        // Reversed RT----JWT also works
        let rev = format!("a@b.com----pw----JBSWY3DPEHPK3PXP----rt.1.xyz----{jwt}");
        let out3 = parse_accounts(&rev).unwrap();
        assert_eq!(out3.accounts.len(), 1, "{:?}", out3.errors);
        assert_eq!(out3.accounts[0].access_token, jwt);
        assert_eq!(out3.accounts[0].refresh_token, "rt.1.xyz");
    }

    #[test]
    fn midline_bom_trimmed_like_js() {
        let txt = "\u{FEFF}first@t.com----p----JBSWY3DPEHPK3PXP\r\n\u{FEFF}second@t.com----p----JBSWY3DPEHPK3PXP";
        let out = parse_accounts(txt).unwrap();
        assert_eq!(out.accounts.len(), 2);
        assert_eq!(out.accounts[1].email, "second@t.com");
    }

    #[test]
    fn dedup_bad_lines_and_json() {
        let txt = "a@b.com----p1----JBSWY3DPEHPK3PXP\na@b.com----p2----JBSWY3DPEHPK3PXP\nbadlineonly\nx@y.z----pw----SHORT\n";
        let out = parse_accounts(txt).unwrap();
        assert_eq!(out.accounts.len(), 1);
        assert_eq!(out.duplicates, 1);
        assert_eq!(out.errors.len(), 2);

        let j = r#"[{"email":"A@b.com","password":"pw","totpSecret":"JBSWY3DPEHPK3PXP","account_id":"acc-123"},
                     {"email":"c@d.com","credentials":{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OX0.sig"}}]"#;
        let outj = parse_accounts(j).unwrap();
        assert_eq!(outj.accounts.len(), 2, "{:?}", outj.errors);
        assert_eq!(outj.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(outj.accounts[0].chatgpt_account_id, "acc-123");
        assert_eq!(outj.accounts[1].kind, "access_token");
    }
}
