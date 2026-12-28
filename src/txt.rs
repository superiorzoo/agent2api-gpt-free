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
    s.chars().filter(|c| !crate::util::is_js_whitespace(*c) && *c != '-').collect::<String>().to_uppercase()
}

fn js_trim(s: &str) -> &str {
    s.trim_matches(crate::util::is_js_whitespace)
}

fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn strip_trailing_equals(s: &str) -> &str {
    s.trim_end_matches('=')
}

fn looks_like_seed(s: &str) -> bool {
    let seed = clean_seed(s);
    is_base32(&seed) && strip_trailing_equals(&seed).len() >= 16
}

fn is_valid_email(e: &str) -> bool {
    // /^[^\s@]+@[^\s@]+\.[^\s@]+$/（JS \s 集合）
    let Some((local, domain)) = e.split_once('@') else { return false; };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    if local.chars().any(crate::util::is_js_whitespace) || domain.chars().any(crate::util::is_js_whitespace) {
        return false;
    }
    domain.char_indices().any(|(i, c)| c == '.' && i > 0 && i + 1 < domain.len())
}

fn is_jwt_shape(s: &str) -> bool {
    if js_len(s) > 8192 {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'))
}

/// 将 JSON 文本中超出 f64 范围（JS JSON.parse 会得到 ±Infinity）的数字字面量替换为哨兵字符串。
fn replace_nonfinite_numbers_slices(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut changed = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let st = i;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E') {
                    i += 1;
                } else {
                    break;
                }
            }
            let tok = &text[st..i];
            if let Ok(f) = tok.parse::<f64>() {
                if f.is_infinite() {
                    out.push_str(&text[seg_start..st]);
                    out.push_str(if f.is_sign_positive() { "\"__js_pos_inf__\"" } else { "\"__js_neg_inf__\"" });
                    seg_start = i;
                    changed = true;
                }
            }
            continue;
        }
        i += 1;
    }
    if !changed {
        return None;
    }
    out.push_str(&text[seg_start..]);
    Some(out)
}

/// 对齐 magpie `jwtPayload`：base64url 容错解码 + JS UTF-8 替换解码 + JSON.parse（允许数字溢出为 Infinity）。
fn jwt_payload_value(token: &str) -> Option<Value> {
    let p = token.split('.').nth(1)?;
    if p.is_empty() || js_len(p) > 65536 {
        return None;
    }
    // Node `Buffer.from(raw, "base64url")` 会忽略 4k+1 个字符中最后多出的 1 个字符。
    let raw_b64 = if p.len() % 4 == 1 { &p[..p.len() - 1] } else { p };
    let bytes = crate::util::b64url_decode_padded(raw_b64)?;
    let text = String::from_utf8_lossy(&bytes);
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
        return if v.is_object() { Some(v) } else { None };
    }
    if let Some(patched) = replace_nonfinite_numbers_slices(&text) {
        if let Ok(v) = serde_json::from_str::<Value>(&patched) {
            return if v.is_object() { Some(v) } else { None };
        }
    }
    None
}

fn access_token_state_at(token: &str, now_sec: i64) -> &'static str {
    if !is_jwt_shape(token) {
        return "invalid";
    }
    let Some(payload) = jwt_payload_value(token) else { return "invalid" };
    let exp = match payload.get("exp") {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    };
    let Some(exp) = exp else { return "unknown" };
    if exp <= (now_sec + 120) as f64 {
        return "expired";
    }
    match payload.get("nbf") {
        Some(Value::String(s)) if s == "__js_pos_inf__" => return "not_yet_valid",
        Some(Value::Number(n)) => {
            if let Some(nbf) = n.as_f64() {
                if nbf.is_finite() && nbf > (now_sec + 60) as f64 {
                    return "not_yet_valid";
                }
            }
        }
        _ => {}
    }
    "unexpired_unverified"
}

fn valid_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let trimmed = port.trim_start_matches('0');
    if trimmed.is_empty() {
        return true;
    }
    trimmed.parse::<u32>().map(|n| n <= 65535).unwrap_or(false)
}

/// WHATWG IPv4 number parser（radix 10 / 16 / 8）；非数字或超 u64 返回 None。
fn parse_ipv4_number(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if s.len() >= 2 && (s.starts_with("0x") || s.starts_with("0X")) {
        let rest = &s[2..];
        if rest.is_empty() {
            return Some(0);
        }
        if !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(rest, 16).ok()
    } else if s.len() >= 2 && s.starts_with('0') {
        let rest = &s[1..];
        if !rest.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        u64::from_str_radix(rest, 8).ok()
    } else {
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    }
}

fn valid_ipv4_labels(labels: &[&str]) -> bool {
    let mut parts: Vec<&str> = labels.to_vec();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for p in &parts {
        let Some(n) = parse_ipv4_number(p) else { return false };
        nums.push(n);
    }
    for &n in &nums[..nums.len() - 1] {
        if n > 255 {
            return false;
        }
    }
    let last = nums[nums.len() - 1];
    let limit: u64 = 1u64 << (8 * (5 - parts.len())) as u32;
    last < limit
}

fn valid_domain_host(host: &str) -> bool {
    if host.contains(['[', ']']) {
        return false;
    }
    // WHATWG domain state：C0 百分号解码后再做域名检查（残留裸 '%' 属于 forbidden domain code point）。
    let bytes = host.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    decoded.push((h * 16 + l) as u8);
                    i += 3;
                }
                _ => return false,
            }
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let domain = String::from_utf8_lossy(&decoded).to_lowercase();
    for c in domain.chars() {
        let cp = c as u32;
        if cp <= 0x20 || cp == 0x7f || cp == 0x85 || cp == 0xfffd || cp == 0x2028 || cp == 0x2029 {
            return false;
        }
        if c.is_control() {
            return false;
        }
        if matches!(c,
            '%' | '<' | '>' | ':' | '@' | '[' | '\\' | ']' | '^' | '|' | '#' | '/' | '?'
            | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}')
        {
            return false;
        }
    }
    // WHATWG "ends in a number"：按 '.' 切分，去掉末尾至多一个空项后看最后一项。
    let mut labels: Vec<&str> = domain.split('.').collect();
    if labels.len() > 1 && labels.last() == Some(&"") {
        labels.pop();
    }
    if let Some(last) = labels.last() {
        if !last.is_empty()
            && (last.bytes().all(|b| b.is_ascii_digit()) || parse_ipv4_number(last).is_some())
        {
            return valid_ipv4_labels(&labels);
        }
    }
    true
}

/// 对齐 magpie `validateSafeHttpUrl`（WHATWG `new URL` + 协议/hostname/userinfo/长度检查），原样返回 `raw`。
fn validate_http_url(raw: &str, label: &str) -> Result<String, String> {
    if raw.is_empty() || js_len(raw) > 8192 {
        return Err(label.to_string());
    }
    // WHATWG 预处理：剔除所有 Tab/LF/CR，去掉首尾 C0 控制字符与空格（<= U+0020）。
    let stripped: String = raw
        .chars()
        .filter(|&c| c != '\t' && c != '\n' && c != '\r')
        .collect();
    let cleaned = stripped.trim_matches(|c: char| (c as u32) <= 0x20);

    let lower = cleaned.to_ascii_lowercase();
    let rest = if lower.starts_with("https:") {
        &cleaned[6..]
    } else if lower.starts_with("http:") {
        &cleaned[5..]
    } else {
        return Err(label.to_string());
    };
    // special authority slashes / ignore slashes：跳过冒号后所有连续的 '/' 与 '\'。
    let after_slashes = rest.trim_start_matches(['/', '\\']);
    let end = after_slashes.find(['/', '\\', '?', '#']).unwrap_or(after_slashes.len());
    let authority = &after_slashes[..end];

    // 按最后一个 '@' 切分 userinfo 与 hostport（userinfo 中多个 '@' 会编码进 username 导致非空）。
    let hostport = if let Some(at) = authority.rfind('@') {
        let userinfo = &authority[..at];
        let (u, p) = match userinfo.split_once(':') {
            Some((u, p)) => (u, p),
            None => (userinfo, ""),
        };
        if !u.is_empty() || !p.is_empty() {
            return Err(label.to_string());
        }
        &authority[at + 1..]
    } else {
        authority
    };
    if hostport.is_empty() {
        return Err(label.to_string());
    }

    if hostport.starts_with('[') {
        let Some(close) = hostport.find(']') else {
            return Err(label.to_string());
        };
        let inside = &hostport[1..close];
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(label.to_string());
        }
        let tail = &hostport[close + 1..];
        if tail.is_empty() {
            return Ok(raw.to_string());
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(label.to_string());
        };
        if !valid_port(port) {
            return Err(label.to_string());
        }
        return Ok(raw.to_string());
    }

    let (host, port) = match hostport.rfind(':') {
        Some(c) => (&hostport[..c], &hostport[c + 1..]),
        None => (hostport, ""),
    };
    if host.is_empty() || host.contains(':') || !valid_port(port) || !valid_domain_host(host) {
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
    s.chars().any(|c| c == '\0' || crate::util::is_js_whitespace(c))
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

fn classify_fourth(value: &str, loose: bool, now_sec: i64) -> Extra {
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
            let state4 = access_token_state_at(tok4, now_sec);
            if state4 == "invalid" {
                return err_extra("第四字段 JWT Token 格式不正确".into());
            }
            if starts_http(&raw_col5) {
                return match validate_http_url(&raw_col5, "第五字段邮箱链接格式不正确") {
                    Ok(u) => Extra { kind: "access_token", access_token: tok4.to_string(), token_state: state4.into(), mail_url: u, refresh_token: String::new(), error: None },
                    Err(e) => err_extra(e),
                };
            }
            if js_len(&raw_col5) > 8192 || has_bad_ws(&raw_col5) {
                return err_extra("第五字段 Token 格式不正确".into());
            }
            return Extra { kind: "access_token", access_token: tok4.to_string(), token_state: state4.into(), refresh_token: raw_col5, mail_url: String::new(), error: None };
        }
        let tok5 = js_trim(crate::util::strip_bearer(&raw_col5));
        if tok5.starts_with("eyJ") && js_len(&raw_col4) <= 8192 && !has_bad_ws(&raw_col4) {
            let state5 = access_token_state_at(tok5, now_sec);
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
        let state = access_token_state_at(token, now_sec);
        if state == "invalid" {
            return err_extra("第四字段 JWT Token 格式不正确".into());
        }
        return Extra { kind: "access_token", access_token: token.to_string(), token_state: state.into(), refresh_token: String::new(), mail_url: String::new(), error: None };
    }
    err_extra("第四字段只能是 http(s) 邮箱链接或 JWT access_token".into())
}

pub fn parse_accounts(content: &str) -> Result<ParseOutput, String> {
    parse_accounts_at(content, crate::util::now_sec())
}

fn parse_accounts_at(content: &str, now_sec: i64) -> Result<ParseOutput, String> {
    if content.len() > MAX_BYTES {
        return Err("账号文件超过 1 MiB 或不是 UTF-8 文本".into());
    }
    let cleaned = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let trimmed = js_trim(cleaned);
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_accounts(trimmed, now_sec);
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
        if !is_valid_email(&email) || js_len(&email) > 254 {
            errors.push(LineError { line: line_no, reason: "邮箱格式不正确".into() });
            continue;
        }
        if password.is_empty() || js_len(&password) > 512 || password.contains(['\r', '\n', '\0']) {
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
            let extra = classify_fourth(&f, !has_3plus_dash(line), now_sec);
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

/// 对齐 JS `String(v)`（调用方负责 `??` / `?? ""` 时的 Null 短路）。
fn js_string(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    "0".into()
                } else if f.fract() == 0.0 && f.abs() < 9e15 {
                    format!("{}", f as i64)
                } else {
                    n.to_string()
                }
            } else {
                n.to_string()
            }
        }
        Some(Value::Bool(b)) => if *b { "true".into() } else { "false".into() },
        Some(Value::Array(arr)) => arr.iter().map(|item| js_string(Some(item))).collect::<Vec<_>>().join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}

fn js_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0 && !f.is_nan()).unwrap_or(true),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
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
            .or_else(|| extra.and_then(|e| e.get("email")).filter(|v| !v.is_null()))
            .cloned()
            .unwrap_or(Value::String(String::new()));
        if js_truthy(&email) {
            flat.insert("email".into(), email);
        }
        if !flat.contains_key("password") {
            if let Some(pw) = obj.get("password").and_then(Value::as_str) {
                flat.insert("password".into(), Value::String(pw.to_string()));
            }
        }
        let has_2fa = ["2fa", "totp", "totp_secret", "totpSecret"].iter().any(|k| flat.get(*k).is_some());
        if !has_2fa {
            let seed = first_non_null(obj, &["2fa", "totp", "totp_secret", "totpSecret"]);
            if let Some(s) = seed {
                flat.insert("2fa".into(), s.clone());
            }
        }
        let has_acct = ["chatgpt_account_id", "chatgptAccountId"].iter().any(|k| flat.get(*k).is_some());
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

fn parse_json_accounts(content: &str, now_sec: i64) -> Result<ParseOutput, String> {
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
        if !is_valid_email(&email) || js_len(&email) > 254 {
            errors.push(LineError { line, reason: "邮箱格式不正确".into() });
            continue;
        }
        let password = js_string(map.get("password"));
        if js_len(&password) > 512 || password.contains(['\r', '\n', '\0']) {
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
            let st = access_token_state_at(&access_raw, now_sec);
            if st == "invalid" {
                errors.push(LineError { line, reason: "access_token 格式不正确".into() });
                continue;
            }
            acc.kind = "access_token".into();
            acc.access_token = access_raw;
            acc.token_state = st.to_string();
        }
        let refresh_raw = js_trim(&js_string(first_non_null(map, &["refresh_token", "refreshToken"]))).to_string();
        if !refresh_raw.is_empty() && (js_len(&refresh_raw) > 8192 || has_bad_ws(&refresh_raw)) {
            errors.push(LineError { line, reason: "refresh_token 格式不正确".into() });
            continue;
        }
        if !refresh_raw.is_empty() {
            acc.refresh_token = refresh_raw;
        }
        let acct_id = js_trim(&js_string(first_non_null(map, &["chatgpt_account_id", "chatgptAccountId", "account_id", "accountId"]))).to_string();
        if !acct_id.is_empty() {
            if js_len(&acct_id) > 128 || !acct_id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                errors.push(LineError { line, reason: "chatgpt_account_id 格式不正确".into() });
                continue;
            }
            acc.chatgpt_account_id = acct_id;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_NOW_SEC: i64 = 1_800_000_000;

    fn parse_test(content: &str) -> Result<ParseOutput, String> {
        parse_accounts_at(content, TEST_NOW_SEC)
    }

    fn make_jwt(payload: &str) -> String {
        let b = crate::util::b64url_no_pad(payload.as_bytes());
        format!("eyJhbGciOiJSUzI1NiJ9.{b}.sig--part")
    }

    #[test]
    fn five_standard_formats_and_separators() {
        let at = make_jwt("{\"exp\":1800864000,\"sub\":\"u1\"}");
        let rt = "rt.1.ABCDEFGH";
        let txt = format!(
            "# comment\n\
             // comment 2\n\
             Alice@Example.com----pass1----JBSWY3DPEHPK3PXP\n\
             bob@test.com--pass2\n\
             c@t.com---pass3---JBSWY3DPEHPK3PXP----https://mail.example.com/inbox/1\n\
             d@t.com----pass4----JBSWY3DPEHPK3PXP----{at}----{rt}\n"
        );
        let out = parse_test(&txt).unwrap();
        assert_eq!(out.accounts.len(), 4, "errors: {:?}", out.errors);
        assert_eq!(out.accounts[0].email, "alice@example.com");
        assert_eq!(out.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(out.accounts[1].kind, "standard");
        assert_eq!(out.accounts[2].kind, "mail_link");
        assert_eq!(out.accounts[2].mail_url, "https://mail.example.com/inbox/1");
        assert_eq!(out.accounts[3].kind, "access_token");
        assert_eq!(out.accounts[3].access_token, at);
        assert_eq!(out.accounts[3].token_state, "unexpired_unverified");
        assert_eq!(out.accounts[3].refresh_token, rt);
    }

    #[test]
    fn swapped_mail_link_and_2fa() {
        let txt = "u@e.com----pw----https://mail.example.com/x----JBSWY3DPEHPK3PXP";
        let out = parse_test(txt).unwrap();
        assert_eq!(out.accounts.len(), 1);
        assert_eq!(out.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(out.accounts[0].kind, "mail_link");
        assert_eq!(out.accounts[0].mail_url, "https://mail.example.com/x");
    }

    #[test]
    fn jwt_with_double_dash_rules() {
        let jwt = make_jwt("{\"exp\":1800864000}");
        let bad = format!("a@b.com--pw--JBSWY3DPEHPK3PXP--{jwt}");
        let out1 = parse_test(&bad).unwrap();
        assert_eq!(out1.accounts.len(), 0);
        assert_eq!(out1.errors.len(), 1);
        assert_eq!(out1.errors[0].reason, "Token 与后面的列请用 3 个以上连字符分隔");
        let good = format!("a@b.com----pw----JBSWY3DPEHPK3PXP----{jwt}");
        let out2 = parse_test(&good).unwrap();
        assert_eq!(out2.accounts.len(), 1, "{:?}", out2.errors);
        let rev = format!("a@b.com----pw----JBSWY3DPEHPK3PXP----rt.1.xyz----{jwt}");
        let out3 = parse_test(&rev).unwrap();
        assert_eq!(out3.accounts.len(), 1, "{:?}", out3.errors);
        assert_eq!(out3.accounts[0].access_token, jwt);
        assert_eq!(out3.accounts[0].refresh_token, "rt.1.xyz");
    }

    #[test]
    fn midline_bom_trimmed_like_js() {
        let txt = "\u{FEFF}first@t.com----p----JBSWY3DPEHPK3PXP\r\n\u{FEFF}second@t.com----p----JBSWY3DPEHPK3PXP";
        let out = parse_test(txt).unwrap();
        assert_eq!(out.accounts.len(), 2);
        assert_eq!(out.accounts[1].email, "second@t.com");
    }

    #[test]
    fn dedup_bad_lines_and_json() {
        let txt = "a@b.com----p1----JBSWY3DPEHPK3PXP\na@b.com----p2----JBSWY3DPEHPK3PXP\nbadlineonly\nx@y.z----pw----SHORT\n";
        let out = parse_test(txt).unwrap();
        assert_eq!(out.accounts.len(), 1);
        assert_eq!(out.duplicates, 1);
        assert_eq!(out.errors.len(), 2);

        let jwt_ok = make_jwt("{\"exp\":1800864000}");
        let j = format!(r#"[{{"email":"A@b.com","password":"pw","totpSecret":"JBSWY3DPEHPK3PXP","account_id":"acc-123"}},
                     {{"email":"c@d.com","credentials":{{"access_token":"{jwt_ok}"}}}}]"#);
        let outj = parse_test(&j).unwrap();
        assert_eq!(outj.accounts.len(), 2, "{:?}", outj.errors);
        assert_eq!(outj.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(outj.accounts[0].chatgpt_account_id, "acc-123");
        assert_eq!(outj.accounts[1].kind, "access_token");
        assert_eq!(outj.accounts[1].token_state, "unexpired_unverified");
    }

    #[test]
    fn js_string_matches_js_string_semantics() {
        assert_eq!(js_string(None), "");
        assert_eq!(js_string(Some(&json!(null))), "");
        assert_eq!(js_string(Some(&json!(true))), "true");
        assert_eq!(js_string(Some(&json!(false))), "false");
        assert_eq!(js_string(Some(&json!(1.0))), "1");
        assert_eq!(js_string(Some(&json!(12345))), "12345");
        assert_eq!(js_string(Some(&json!(-7))), "-7");
        assert_eq!(js_string(Some(&json!({}))), "[object Object]");
        assert_eq!(js_string(Some(&json!({"a": 1}))), "[object Object]");
        assert_eq!(js_string(Some(&json!(["JBSWY3DPEHPK3PXP"]))), "JBSWY3DPEHPK3PXP");
        assert_eq!(js_string(Some(&json!(["x", null, 1, true, {}]))), "x,,1,true,[object Object]");

        // 2fa 为对象 -> 报 Base32 错误；2fa 为单元素数组 -> 正常导入
        let j1 = r#"[{"email":"a@example.com","password":"pw","2fa":{}},{"email":"b@example.com","password":"pw","2fa":["JBSWY3DPEHPK3PXP"]}]"#;
        let o = parse_test(j1).unwrap();
        assert_eq!(o.accounts.len(), 1);
        assert_eq!(o.accounts[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(o.errors.len(), 1);
        assert_eq!(o.errors[0].reason, "2FA密钥不是合法的 Base32 TOTP Secret");

        // accessToken 为对象 -> 非空非 JWT，报 access_token 格式不正确
        let j2 = r#"{"email":"c@example.com","password":"pw","accessToken":{}}"#;
        let o2 = parse_test(j2).unwrap();
        assert_eq!(o2.accounts.len(), 0);
        assert_eq!(o2.errors[0].reason, "access_token 格式不正确");
    }

    #[test]
    fn js_whitespace_bom_vs_nel_rules() {
        // seed 内 U+FEFF 被剥离通过；U+0085 不被剥离导致非 Base32 拒绝
        let ok_seed = parse_test("u1@example.com----pw----JBSWY3DP\u{FEFF}EHPK3PXP").unwrap();
        assert_eq!(ok_seed.accounts.len(), 1);
        let bad_seed = parse_test("u2@example.com----pw----JBSWY3DP\u{85}EHPK3PXP").unwrap();
        assert_eq!(bad_seed.accounts.len(), 0);
        assert_eq!(bad_seed.errors[0].reason, "2FA密钥不是合法的 Base32 TOTP Secret");

        // 邮箱 local 内 U+FEFF 拒绝
        let bad_email = parse_test("u\u{FEFF}in@example.com----pw----JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(bad_email.errors[0].reason, "邮箱格式不正确");
        // 邮箱内 U+0085 不是 JS 空白，允许
        let ok_nel_email = parse_test("u\u{85}in@example.com----pw----JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(ok_nel_email.accounts.len(), 1);

        // RT 内 U+FEFF 拒绝，U+0085 允许
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE4MDA4NjQwMDB9.sig";
        let bad_rt = parse_test(&format!("r1@example.com----pw----JBSWY3DPEHPK3PXP----{jwt}----rt.1.a\u{FEFF}b")).unwrap();
        assert_eq!(bad_rt.errors[0].reason, "第五字段 Token 格式不正确");
        let ok_rt = parse_test(&format!("r2@example.com----pw----JBSWY3DPEHPK3PXP----{jwt}----rt.1.a\u{85}b")).unwrap();
        assert_eq!(ok_rt.accounts.len(), 1);

        // 行首 U+0085 不会被当作 JS 空白剥掉，因此 U+0085# 不是注释行；U+FEFF# 是注释行
        let comments = "\u{85}# not a comment\n\u{FEFF}# real comment\nreal@example.com----pw----JBSWY3DPEHPK3PXP";
        let c = parse_test(comments).unwrap();
        assert_eq!(c.accounts.len(), 1);
        assert_eq!(c.accounts[0].line, 3);
        assert_eq!(c.errors.len(), 1);
        assert_eq!(c.errors[0].line, 1);
        assert_eq!(c.errors[0].reason, "应为 邮箱----密码----2FA密钥[----邮箱链接/Token][----RefreshToken]（连字符写 2 个或 3 个以上都可以）");
    }

    #[test]
    fn json_bearer_strip_order_and_jwt_overflow() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE4MDA4NjQwMDB9.sig";
        let leading_space = format!("{{\"email\":\"b1@example.com\",\"password\":\"\",\"access_token\":\"  Bearer {jwt}\"}}");
        let o1 = parse_test(&leading_space).unwrap();
        assert_eq!(o1.accounts.len(), 0);
        assert_eq!(o1.errors[0].reason, "access_token 格式不正确");

        let tab_bearer = format!("{{\"email\":\"b2@example.com\",\"password\":\"\",\"access_token\":\"Bearer\\t{jwt}\"}}");
        let o2 = parse_test(&tab_bearer).unwrap();
        assert_eq!(o2.accounts.len(), 1, "{:?}", o2.errors);
        assert_eq!(o2.accounts[0].access_token, jwt);

        let nbsp_bearer = format!("{{\"email\":\"b3@example.com\",\"password\":\"\",\"access_token\":\"Bearer\u{00A0}{jwt}\"}}");
        let o3 = parse_test(&nbsp_bearer).unwrap();
        assert_eq!(o3.accounts.len(), 1);

        // 1e400 在 JS JSON.parse 中为 Infinity -> exp 非有限数返回 unknown（不是 invalid）
        let b_over = crate::util::b64url_no_pad(b"{\"exp\":1e400}");
        let jwt_over = format!("eyJhbGciOiJIUzI1NiJ9.{b_over}.sig");
        let o4 = parse_test(&format!("o@example.com----pw----JBSWY3DPEHPK3PXP----{jwt_over}")).unwrap();
        assert_eq!(o4.accounts.len(), 1, "{:?}", o4.errors);
        assert_eq!(o4.accounts[0].token_state, "unknown");

        let b_nbf_over = crate::util::b64url_no_pad(b"{\"exp\":1800864000,\"nbf\":1e400}");
        let jwt_nbf_over = format!("eyJhbGciOiJIUzI1NiJ9.{b_nbf_over}.sig");
        let o5 = parse_test(&format!("n@example.com----pw----JBSWY3DPEHPK3PXP----{jwt_nbf_over}")).unwrap();
        assert_eq!(o5.accounts[0].token_state, "not_yet_valid");
    }

    #[test]
    fn utf16_length_password_boundaries() {
        // 171 个汉字 = 513 UTF-8 字节，但仅 171 UTF-16 单位 -> 通过
        let pw171 = "密".repeat(171);
        assert_eq!(pw171.len(), 513);
        let ok = parse_test(&format!("p1@example.com----{pw171}----JBSWY3DPEHPK3PXP")).unwrap();
        assert_eq!(ok.accounts.len(), 1, "{:?}", ok.errors);

        // 512 UTF-16 单位通过、513 UTF-16 单位拒绝
        let ok512 = parse_test(&format!("p2@example.com----{}----JBSWY3DPEHPK3PXP", "密".repeat(512))).unwrap();
        assert_eq!(ok512.accounts.len(), 1);
        let bad513 = parse_test(&format!("p3@example.com----{}----JBSWY3DPEHPK3PXP", "密".repeat(513))).unwrap();
        assert_eq!(bad513.accounts.len(), 0);
        assert_eq!(bad513.errors[0].reason, "密码为空或太长");
        let bad_emoji = parse_test(&format!("p4@example.com----{}----JBSWY3DPEHPK3PXP", "😀".repeat(257))).unwrap();
        assert_eq!(bad_emoji.accounts.len(), 0);

        // 邮箱长度同样按 UTF-16 计算
        let ok_email = parse_test(&format!("{}@example.com----pw----JBSWY3DPEHPK3PXP", "中".repeat(236))).unwrap();
        assert_eq!(ok_email.accounts.len(), 1); // 236 + 12 = 248 UTF-16
        let long_email = format!("{}@example.com----pw", "中".repeat(250)); // 262 UTF-16
        let bad_email = parse_test(&long_email).unwrap();
        assert_eq!(bad_email.errors[0].reason, "邮箱格式不正确");
    }

    #[test]
    fn validate_http_url_whatwg_cases() {
        let label = "邮箱链接格式不正确";
        let accept = [
            "https://mail.example.com/inbox/1",
            "HTTPS://MAIL.EXAMPLE.COM/Path?Q=1#frag",
            "https://@mail.example.com/x",
            "https://:@mail.example.com/x",
            "https:////evil.example.com",
            "https:///pathonly",
            r"https://\evil.example.com/x",
            r"https://\\evil.example.com/x",
            "https://mail.example.com/\tinbox",
            "https://mail.exa\tmple.com/x",
            "https://[::1]/x",
            "https://[::1]:8080/x",
            "https://[::1]:/x",
            "http://127.0.0.1:8080/inbox",
            "http://h:0/x",
            "http://h:65535/x",
            "https://mail.example.com:/x",
            "https://localhost/x",
            "http://foo_bar/x",
            "http://%41%42.com/x",
            "http://192.168.01/",
            "http://127.1/",
            "http://例子.example.com/",
        ];
        for u in accept {
            assert_eq!(validate_http_url(u, label), Ok(u.to_string()), "should accept {u}");
        }

        let reject = [
            "",
            "https://user:pw@mail.example.com/x",
            "https://user@mail.example.com/x",
            "https://:pw@mail.example.com/x",
            "https://@@mail.example.com/x",
            "https://:8080/x",
            "https://mail.example.com:99999/x",
            "https://mail.example.com:65536/x",
            "https://mail.example.com:abc/x",
            "https://[::1/x",
            "https://[::1]x/",
            "https://[::1]:99999/x",
            "https://[fe80::1%25eth0]/",
            "http://",
            "https://",
            "http://?x=1",
            "http://#f",
            "ftp://mail.example.com/x",
            "http://1.2.3.4.5/",
            "http://999.999.999.999/",
            "http://example.123/",
            "http://foo.08/",
            "http://a<b.com/",
            "http://a|b.com/",
            "http://ex%zz.com/",
            "http://%20example.com/",
            "http://a b.com/",
        ];
        for u in reject {
            assert_eq!(validate_http_url(u, label), Err(label.to_string()), "should reject {u}");
        }

        // URL 长度按 UTF-16 计算：8192 通过、8193 拒绝
        let base = "https://mail.example.com/";
        let n_pad = 8192 - base.encode_utf16().count();
        let u8192 = format!("{base}{}", "中".repeat(n_pad));
        assert_eq!(js_len(&u8192), 8192);
        assert!(validate_http_url(&u8192, label).is_ok());
        let u8193 = format!("{u8192}中");
        assert_eq!(js_len(&u8193), 8193);
        assert!(validate_http_url(&u8193, label).is_err());
    }

    #[test]
    fn expand_account_objects_null_vs_missing() {
        let j = r#"[
          {"email":"nest@example.com","password":"pw","credentials":{"2fa":null,"password":"innerpw"},"2fa":"JBSWY3DPEHPK3PXP"},
          {"email":"nest2@example.com","credentials":{"chatgpt_account_id":null,"password":"pw"},"account_id":"outer-acct"},
          {"email":"nest3@example.com","credentials":{"chatgpt_account_id":"inner-acct","password":"pw"},"account_id":"outer-acct"}
        ]"#;
        let out = parse_test(j).unwrap();
        assert_eq!(out.accounts.len(), 3, "{:?}", out.errors);
        assert_eq!(out.accounts[0].totp, "");
        assert_eq!(out.accounts[0].password, "innerpw");
        assert_eq!(out.accounts[1].chatgpt_account_id, "");
        assert_eq!(out.accounts[2].chatgpt_account_id, "inner-acct");
    }

    #[test]
    fn multibyte_and_emoji_never_panic_across_fields() {
        let pieces = [
            "😀", "中文测试", "ééé", "\u{FEFF}", "\u{85}", "Bearer😀", "Bearer\u{00A0}", "eyJ",
            "http://", "https://@", ":", "----", "--", "---", "中中中中", "🎉🎉",
        ];
        let bases = [
            "a@example.com----pw----JBSWY3DPEHPK3PXP----TOKEN----RT",
            "a@example.com----pw----URL----SEED",
            "{\"email\":\"a@example.com\",\"password\":\"pw\"}",
        ];
        let mut count = 0usize;
        for base in bases {
            // 字符边界切片插入不同位置的 emoji / 中文 / 不可见字符
            let boundaries: Vec<usize> = base.char_indices().map(|(i, _)| i).chain(std::iter::once(base.len())).collect();
            for &pos in &boundaries {
                for p in &pieces {
                    let mut s = base.to_string();
                    s.insert_str(pos, p);
                    let r = std::panic::catch_unwind(|| parse_test(&s));
                    assert!(r.is_ok(), "panicked on {s:?}");
                    count += 1;
                    if count > 8000 {
                        return;
                    }
                }
            }
        }
        // 随机风格确定性组合再跑一批（确定性 LCG，不调用宿主随机数）
        let mut state: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..7000 {
            let mut line = String::from("user@example.com");
            for _ in 0..5 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                line.push_str(pieces[(state >> 32) as usize % pieces.len()]);
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                line.push_str(["----", "---", "--", "-"][((state >> 40) % 4) as usize]);
            }
            let r = std::panic::catch_unwind(|| parse_test(&line));
            assert!(r.is_ok(), "panicked on {line:?}");
            count += 1;
        }
        assert!(count > 8000);
    }
}
