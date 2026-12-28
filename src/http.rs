use agent2api_wasm_sdk::{http, Error, Result, Value};

use crate::util;

#[derive(Clone, Debug)]
struct CookieEntry {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    expires_at_ms: Option<i64>,
}

pub struct CookieJar {
    cookies: Vec<CookieEntry>,
}

fn clean_cookie_part(raw: &str, is_name: bool) -> Option<String> {
    let mut t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t = &t[1..t.len() - 1];
    }
    if is_name {
        if t.is_empty() || t.chars().any(|c| c.is_control() || c.is_whitespace() || c == ';' || c == '=') {
            return None;
        }
    } else if t.chars().any(|c| c == ';' || c == '\r' || c == '\n' || c == '\0') {
        return None;
    }
    Some(t.to_string())
}

fn url_host(url: &str) -> String {
    let h = util::host_of(url);
    h.split(':').next().unwrap_or("").to_ascii_lowercase()
}

fn url_path(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest.as_bytes().get(auth_end) != Some(&b'/') {
        return "/";
    }
    let p = &rest[auth_end..];
    let end = p.find(['?', '#']).unwrap_or(p.len());
    &p[..end]
}

fn url_query(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let q = rest.find('?')?;
    let after = &rest[q + 1..];
    let end = after.find('#').unwrap_or(after.len());
    Some(&after[..end])
}

fn default_cookie_path(url: &str) -> String {
    let p = url_path(url);
    match p.rfind('/') {
        Some(idx) if idx > 0 => p[..=idx].to_string(),
        _ => "/".to_string(),
    }
}

fn cookie_path_matches(cookie_path: &str, req_path: &str) -> bool {
    if cookie_path == "/" || req_path == cookie_path {
        return true;
    }
    match req_path.strip_prefix(cookie_path) {
        Some(rest) if cookie_path.ends_with('/') || rest.starts_with('/') => true,
        _ => false,
    }
}

fn parse_http_date_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    let body = match s.split_once(',') {
        Some((_, rest)) => rest.trim(),
        None => s,
    };
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let (day_s, mon_s, year, time_s) = if tokens.len() >= 4 && tokens[0].contains('-') {
        // RFC 850: 21-Oct-15 07:28:00 GMT
        let parts: Vec<&str> = tokens[0].split('-').collect();
        if parts.len() != 3 {
            return None;
        }
        let y: i64 = parts[2].parse().ok()?;
        let full_y = if parts[2].len() <= 2 {
            if y < 70 { 2000 + y } else { 1900 + y }
        } else {
            y
        };
        (parts[0], parts[1], full_y, tokens[1])
    } else if tokens.len() >= 4 {
        // RFC 1123: 21 Oct 2015 07:28:00 GMT
        (tokens[0], tokens[1], tokens[2].parse::<i64>().ok()?, tokens[3])
    } else {
        return None;
    };
    if tokens.len() >= 5 {
        let tz = tokens.last().copied().unwrap_or("");
        if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
            return None;
        }
    }
    let months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let mon_lc = mon_s.to_ascii_lowercase();
    let m = months.iter().position(|&name| name == mon_lc)? as u32 + 1;
    let d: u32 = day_s.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&d) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match m {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > dim {
        return None;
    }
    let t: Vec<&str> = time_s.split(':').collect();
    if t.len() != 3 {
        return None;
    }
    let hh: i64 = t[0].parse().ok()?;
    let mm: i64 = t[1].parse().ok()?;
    let ss: i64 = t[2].parse().ok()?;
    if !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return None;
    }
    let secs = util::days_from_civil(year, m, d)
        .checked_mul(86_400)?
        .checked_add(hh * 3600 + mm * 60 + ss)?;
    secs.checked_mul(1000)
}

impl CookieJar {
    pub fn new() -> Self {
        Self { cookies: Vec::new() }
    }

    pub fn set(&mut self, name: &str, value: &str) {
        let Some(name) = clean_cookie_part(name, true) else { return };
        let Some(value) = clean_cookie_part(value, false) else { return };
        self.upsert(CookieEntry {
            name,
            value,
            domain: "openai.com".to_string(),
            host_only: false,
            path: "/".to_string(),
            secure: true,
            expires_at_ms: None,
        });
    }

    fn upsert(&mut self, entry: CookieEntry) {
        if let Some(slot) = self
            .cookies
            .iter_mut()
            .find(|c| c.name == entry.name && c.domain == entry.domain && c.path == entry.path)
        {
            *slot = entry;
        } else {
            self.cookies.push(entry);
        }
    }

    fn remove_matching(&mut self, name: &str, domain: &str, path: &str) {
        self.cookies.retain(|c| !(c.name == name && c.domain == domain && c.path == path));
    }

    fn absorb_header_at(&mut self, origin_url: &str, set_cookie: &str, now_ms: i64) {
        self.cookies.retain(|c| c.expires_at_ms.map(|exp| exp > now_ms).unwrap_or(true));

        let host = url_host(origin_url);
        if host.is_empty() {
            return;
        }
        let mut parts = set_cookie.split(';');
        let first = parts.next().unwrap_or("").trim();
        let Some((raw_name, raw_val)) = first.split_once('=') else { return };
        let Some(name) = clean_cookie_part(raw_name, true) else { return };
        let Some(value) = clean_cookie_part(raw_val, false) else { return };

        let mut domain_attr: Option<String> = None;
        let mut path_attr: Option<String> = None;
        let mut secure = false;
        let mut max_age: Option<i64> = None;
        let mut expires_ms: Option<i64> = None;

        for seg in parts {
            let seg = seg.trim();
            if seg.is_empty() {
                continue;
            }
            let (attr_raw, val_raw) = seg.split_once('=').unwrap_or((seg, ""));
            let attr = attr_raw.trim().to_ascii_lowercase();
            let val = val_raw.trim();
            match attr.as_str() {
                "domain" => domain_attr = Some(val.to_string()),
                "path" => path_attr = Some(val.to_string()),
                "secure" => secure = true,
                "max-age" => {
                    if let Ok(age) = val.parse::<i64>() {
                        max_age = Some(age);
                    }
                }
                "expires" => {
                    if let Some(ms) = parse_http_date_ms(val) {
                        expires_ms = Some(ms);
                    }
                }
                _ => {}
            }
        }

        let (domain, host_only) = match domain_attr {
            Some(d_raw) => {
                let d = d_raw.trim().trim_start_matches('.').to_ascii_lowercase();
                if d.is_empty()
                    || !d.contains('.')
                    || d.chars().any(|c| c.is_whitespace() || c.is_control() || c == ';')
                    || !(host == d || host.ends_with(&format!(".{d}")))
                {
                    return;
                }
                (d, false)
            }
            None => (host, true),
        };
        let path = match path_attr {
            Some(p) if p.starts_with('/') => p,
            _ => default_cookie_path(origin_url),
        };

        if let Some(age) = max_age {
            if age <= 0 {
                self.remove_matching(&name, &domain, &path);
                return;
            }
        }
        let expires_at_ms = match max_age {
            Some(age) if age > 0 => Some(now_ms.saturating_add(age.saturating_mul(1000))),
            _ => expires_ms,
        };
        if let Some(exp) = expires_at_ms {
            if exp <= now_ms {
                self.remove_matching(&name, &domain, &path);
                return;
            }
        }

        self.upsert(CookieEntry {
            name,
            value,
            domain,
            host_only,
            path,
            secure,
            expires_at_ms,
        });
    }

    fn cookie_header_for_url_at(&self, url: &str, now_ms: i64) -> String {
        let host = url_host(url);
        if host.is_empty() {
            return String::new();
        }
        let req_path = url_path(url);
        let is_https = util::origin_of(url).map(|o| o.starts_with("https://")).unwrap_or(false);
        let mut matched: Vec<&CookieEntry> = self
            .cookies
            .iter()
            .filter(|c| {
                if c.expires_at_ms.map(|exp| exp <= now_ms).unwrap_or(false) {
                    return false;
                }
                if c.secure && !is_https {
                    return false;
                }
                let domain_ok = if c.host_only {
                    host == c.domain
                } else {
                    host == c.domain || host.ends_with(&format!(".{}", c.domain))
                };
                domain_ok && cookie_path_matches(&c.path, req_path)
            })
            .collect();
        matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then_with(|| a.name.cmp(&b.name)));
        matched
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Value,
    pub body: Vec<u8>,
}

fn origin_allowed(url: &str) -> bool {
    let Some(origin) = util::origin_of(url) else { return false };
    if !origin.starts_with("https://") {
        return false;
    }
    let host = util::host_of(url);
    if host.is_empty() || host.contains(':') {
        return false;
    }
    match host.as_str() {
        "chatgpt.com" | "auth.openai.com" | "platform.openai.com" | "sentinel.openai.com" | "oaiusercontent.com" => true,
        _ => host
            .strip_suffix(".oaiusercontent.com")
            .map(|prefix| !prefix.is_empty() && !prefix.contains('.'))
            .unwrap_or(false),
    }
}

fn safe_url_label(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('/') {
            Some((host, path)) => {
                let p = path.split('?').next().unwrap_or("").split('#').next().unwrap_or("");
                format!("{scheme}://{host}/{p}")
            }
            None => format!("{scheme}://{}", rest.split('?').next().unwrap_or("")),
        },
        None => url.chars().take(80).collect(),
    }
}

pub(crate) fn normalize_headers(h: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(obj) = h.as_object() {
        for pass_lowercase in [false, true] {
            for (k, v) in obj {
                if k.starts_with("__") || k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                let is_lowercase = k == &k.to_ascii_lowercase();
                if is_lowercase != pass_lowercase || !v.is_string() {
                    continue;
                }
                out.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn scheme_of_ref(s: &str) -> Option<&str> {
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '+' && c != '-' && c != '.')
        .unwrap_or(s.len());
    if end == 0 || !s.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    if s.as_bytes().get(end) == Some(&b':') {
        Some(&s[..end])
    } else {
        None
    }
}

fn normalize_dot_segments(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = format!("/{}", stack.join("/"));
    let trailing = p.ends_with('/') || p.ends_with("/.") || p.ends_with("/..");
    if trailing && out != "/" {
        out.push('/');
    }
    out
}

fn canonical_https_url(raw: &str) -> Option<String> {
    let origin = util::origin_of(raw)?;
    if !origin.starts_with("https://") {
        return None;
    }
    let path = normalize_dot_segments(url_path(raw));
    match url_query(raw) {
        Some(q) if !q.is_empty() => Some(format!("{origin}{path}?{q}")),
        _ => Some(format!("{origin}{path}")),
    }
}

fn resolve_redirect_url(cur_url: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() || loc.contains('\\') || loc.chars().any(|c| c.is_control()) {
        return None;
    }
    if let Some(scheme) = scheme_of_ref(loc) {
        if !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        return canonical_https_url(loc);
    }

    let cur_origin = util::origin_of(cur_url)?;
    if !cur_origin.starts_with("https://") {
        return None;
    }
    if loc.starts_with("//") {
        let no_frag = loc.split('#').next().unwrap_or("");
        return canonical_https_url(&format!("https:{no_frag}"));
    }

    let cur_path = url_path(cur_url);
    let loc_no_frag = loc.split('#').next().unwrap_or("");
    if loc.starts_with('#') {
        return canonical_https_url(&format!("{cur_origin}{cur_path}?{}", url_query(cur_url).unwrap_or("")));
    }
    if loc.starts_with('?') {
        let q = loc_no_frag.strip_prefix('?').unwrap_or("");
        return if q.is_empty() {
            Some(format!("{cur_origin}{cur_path}"))
        } else {
            Some(format!("{cur_origin}{cur_path}?{q}"))
        };
    }

    let (loc_path, loc_query) = match loc_no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (loc_no_frag, None),
    };
    let merged = if loc_path.starts_with('/') {
        loc_path.to_string()
    } else {
        let base_dir = match cur_path.rfind('/') {
            Some(idx) => &cur_path[..=idx],
            None => "/",
        };
        format!("{base_dir}{loc_path}")
    };
    let path = normalize_dot_segments(&merged);
    Some(match loc_query {
        Some(q) if !q.is_empty() => format!("{cur_origin}{path}?{q}"),
        _ => format!("{cur_origin}{path}"),
    })
}

fn is_auth_callback_url(url: &str) -> bool {
    util::origin_of(url).as_deref() == Some("https://platform.openai.com") && url_path(url) == "/auth/callback"
}

fn strip_cross_origin_headers(h: &mut Value) {
    const STRIP: [&str; 15] = [
        "authorization",
        "cookie",
        "proxy-authorization",
        "openai-sentinel-token",
        "openai-sentinel-chat-requirements-token",
        "openai-sentinel-proof-token",
        "openai-sentinel-turnstile-token",
        "oai-device-id",
        "oai-did",
        "oai-session-id",
        "oai-language",
        "chatgpt-account-id",
        "origin",
        "referer",
        "sec-fetch-site",
    ];
    if let Some(map) = h.as_object_mut() {
        let keys: Vec<String> = map
            .keys()
            .filter(|k| STRIP.iter().any(|s| k.eq_ignore_ascii_case(s)))
            .cloned()
            .collect();
        for k in keys {
            map.remove(&k);
        }
    }
}

fn read_reply(resp: http::Response, status: u16, headers: Value, max_resp_bytes: usize, url: &str) -> Result<Reply> {
    let body = resp.bytes(max_resp_bytes).map_err(|e| {
        let m: String = e.message.chars().take(120).collect();
        Error::http(502, format!("读取 {} 响应失败：{m}", safe_url_label(url)))
    })?;
    Ok(Reply { status, headers, body })
}

#[allow(clippy::too_many_arguments)]
pub fn request(
    method: &str,
    url: &str,
    headers: Value,
    body: Option<&[u8]>,
    timeout_ms: u64,
    max_resp_bytes: usize,
    mut jar: Option<&mut CookieJar>,
    follow_redirects: bool,
) -> Result<Reply> {
    let mut headers = normalize_headers(&headers);
    let mut cur_method = method.to_string();
    let mut cur_url = url.to_string();
    let mut cur_body = body.map(|b| b.to_vec());
    let mut last_jar_cookie: Option<String> = None;
    let mut redirects = 0usize;

    if !origin_allowed(&cur_url) {
        return Err(Error::http(502, format!("请求目标不在允许的 HTTPS 来源内：{}", safe_url_label(&cur_url))).with_code("origin_not_allowed"));
    }

    loop {
        if !origin_allowed(&cur_url) {
            return Err(Error::http(502, format!("请求目标不在允许的 HTTPS 来源内：{}", safe_url_label(&cur_url))).with_code("origin_not_allowed"));
        }
        if let Some(j) = jar.as_deref() {
            let now_ms = util::now_ms();
            let cv = j.cookie_header_for_url_at(&cur_url, now_ms);
            if let Some(map) = headers.as_object_mut() {
                if !cv.is_empty() {
                    map.insert("cookie".to_string(), Value::String(cv.clone()));
                    last_jar_cookie = Some(cv);
                } else if let Some(prev) = last_jar_cookie.take() {
                    if map.get("cookie").and_then(Value::as_str) == Some(prev.as_str()) {
                        map.remove("cookie");
                    }
                }
            }
        }

        let resp = match http::open_raw_timeout(&cur_method, &cur_url, headers.clone(), cur_body.as_deref(), timeout_ms) {
            Ok(r) => r,
            Err(e) => {
                let label = safe_url_label(&cur_url);
                let msg: String = e.message.chars().take(180).collect();
                let code = e.code.clone().unwrap_or_else(|| "network_error".to_string());
                return Err(Error::http(502, format!("请求 {label} 失败：{msg}")).with_code(code));
            }
        };

        let status = resp.status;
        let hdrs = resp.headers.clone();
        let cookies: Vec<String> = resp.header_values("set-cookie").into_iter().map(str::to_string).collect();
        let mut location = resp
            .header_values("location")
            .first()
            .map(|s| s.to_string())
            .unwrap_or_default();
        if location.is_empty() {
            location = hdrs.get("location").and_then(Value::as_str).unwrap_or("").to_string();
        }

        if let Some(j) = jar.as_deref_mut() {
            let now_ms = util::now_ms();
            for sc in &cookies {
                j.absorb_header_at(&cur_url, sc, now_ms);
            }
        }

        let followable = follow_redirects
            && matches!(status, 301 | 302 | 303 | 307 | 308)
            && status != 304
            && !location.trim().is_empty();
        if !followable {
            return read_reply(resp, status, hdrs, max_resp_bytes, &cur_url);
        }

        let Some(next) = resolve_redirect_url(&cur_url, &location) else {
            return read_reply(resp, status, hdrs, max_resp_bytes, &cur_url);
        };
        if is_auth_callback_url(&next) || !origin_allowed(&next) || !next.starts_with("https://") {
            return read_reply(resp, status, hdrs, max_resp_bytes, &cur_url);
        }
        if redirects >= 6 {
            return Err(Error::http(502, format!("重定向次数过多：{}", safe_url_label(url))).with_code("too_many_redirects"));
        }
        redirects += 1;

        let cross_origin = util::origin_of(&next) != util::origin_of(&cur_url);
        if cross_origin {
            strip_cross_origin_headers(&mut headers);
            last_jar_cookie = None;
        }
        if (status == 303 && !cur_method.eq_ignore_ascii_case("HEAD"))
            || ((status == 301 || status == 302) && !cur_method.eq_ignore_ascii_case("GET") && !cur_method.eq_ignore_ascii_case("HEAD"))
        {
            cur_method = "GET".to_string();
            cur_body = None;
            if let Some(m) = headers.as_object_mut() {
                m.remove("content-type");
                m.remove("content-length");
            }
        }
        cur_url = next;
    }
}

#[allow(clippy::too_many_arguments)]
pub fn request_json(
    method: &str,
    url: &str,
    headers: Value,
    payload: &Value,
    timeout_ms: u64,
    max_resp_bytes: usize,
    jar: Option<&mut CookieJar>,
    follow_redirects: bool,
) -> Result<(u16, Value, Vec<u8>)> {
    let mut h = normalize_headers(&headers);
    h["content-type"] = Value::String("application/json".into());
    let bytes = serde_json::to_vec(payload).map_err(|_| Error::new("JSON 请求体序列化失败"))?;
    let r = request(method, url, h, Some(&bytes), timeout_ms, max_resp_bytes, jar, follow_redirects)?;
    let v: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    Ok((r.status, v, r.body))
}

pub fn extract_error_detail(body: &[u8]) -> (String, String) {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(err) = v.get("error") {
            if let Some(e) = err.as_object() {
                let code = e
                    .get("code")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| e.get("type").and_then(Value::as_str))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let msg = e
                    .get("message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| e.get("error_description").and_then(Value::as_str))
                    .unwrap_or("");
                if !code.is_empty() || !msg.is_empty() {
                    return (code, msg.chars().take(160).collect());
                }
            } else if let Some(s) = err.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let msg = v
                    .get("error_description")
                    .and_then(Value::as_str)
                    .or_else(|| v.get("message").and_then(Value::as_str))
                    .unwrap_or("");
                return (s.to_string(), msg.chars().take(160).collect());
            }
        }
        let code = v.get("code").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let msg = v
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| v.get("error_description").and_then(Value::as_str))
            .or_else(|| v.get("detail").and_then(Value::as_str))
            .unwrap_or("");
        if !code.is_empty() || !msg.is_empty() {
            return (code, msg.chars().take(160).collect());
        }
    }

    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    if lower.contains("cloudflare") || lower.contains("attention required") || lower.contains("cf-mitigated") || lower.contains("cf-chl") {
        return ("cloudflare_challenge".into(), "上游返回验证/拦截页".into());
    }
    (String::new(), String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_700_000_000_000;

    #[test]
    fn normalize_headers_dedups_and_filters() {
        let h = json!({
            "Content-Type": "a",
            "content-type": "b",
            "__internal": "x",
            "Host": "evil.example",
            "Content-Length": "10",
            "X-Num": 42,
            "Accept": "application/json"
        });
        let out = normalize_headers(&h);
        assert_eq!(out, json!({ "content-type": "b", "accept": "application/json" }));
    }

    #[test]
    fn origin_allowed_strict_https_and_port() {
        for ok in [
            "https://chatgpt.com/",
            "https://auth.openai.com/api/accounts",
            "https://platform.openai.com/auth/callback",
            "https://sentinel.openai.com/x",
            "https://oaiusercontent.com/x",
            "https://files.oaiusercontent.com/x",
            "https://chatgpt.com:443/ok",
            "HTTPS://CHATGPT.COM/UP",
        ] {
            assert!(origin_allowed(ok), "should allow {ok}");
        }
        for bad in [
            "http://chatgpt.com/",
            "https://chatgpt.com:8443/",
            "https://chatgpt.com.evil.com/",
            "https://evilchatgpt.com/",
            "https://a.b.oaiusercontent.com/",
            "https://chatgpt.com@evil.com/",
            "https://openai.com/",
            "javascript:alert(1)",
        ] {
            assert!(!origin_allowed(bad), "should reject {bad}");
        }
    }

    #[test]
    fn extract_error_detail_json_and_html() {
        let (c, m) = extract_error_detail(br#"{"error":"invalid_grant","error_description":"bad credentials"}"#);
        assert_eq!(c, "invalid_grant");
        assert_eq!(m, "bad credentials");

        let (c, m) = extract_error_detail(br#"{"error":{"code":"invalid_grant","message":"expired"}}"#);
        assert_eq!((c.as_str(), m.as_str()), ("invalid_grant", "expired"));

        let (c, m) = extract_error_detail(br#"{"error":{"type":"invalid_request_error","message":"bad"},"code":"ignored"}"#);
        assert_eq!(c, "invalid_request_error");
        assert_eq!(m, "bad");

        let (c, m) = extract_error_detail(br#"{"code":"account_deactivated","detail":"disabled"}"#);
        assert_eq!((c.as_str(), m.as_str()), ("account_deactivated", "disabled"));

        let (c, _) = extract_error_detail(b"<html><body>404 Not Found</body></html>");
        assert_eq!(c, "");
        let (c, _) = extract_error_detail(b"<html>Attention Required! | Cloudflare</html>");
        assert_eq!(c, "cloudflare_challenge");
        let (c, _) = extract_error_detail(b"cf-chl-bypass");
        assert_eq!(c, "cloudflare_challenge");

        let long = "x".repeat(500);
        let (_, m) = extract_error_detail(format!("{{\"error\":\"e\",\"message\":\"{long}\"}}").as_bytes());
        assert_eq!(m.chars().count(), 160);
    }

    #[test]
    fn cookie_host_only_scoped_to_origin_host() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "sid=abc; Path=/; Secure; HttpOnly", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/backend-api/me", NOW), "sid=abc");
        assert_eq!(jar.cookie_header_for_url_at("https://auth.openai.com/", NOW), "");
    }

    #[test]
    fn cookie_domain_openai_shared_scope() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://auth.openai.com/", "shared=1; Domain=.openai.com; Path=/; Secure", NOW);
        assert!(jar.cookie_header_for_url_at("https://auth.openai.com/login", NOW).contains("shared=1"));
        assert!(jar.cookie_header_for_url_at("https://sentinel.openai.com/sentinel", NOW).contains("shared=1"));
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "");
    }

    #[test]
    fn cookie_max_age_zero_and_negative_delete() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "t=1; Path=/", NOW);
        jar.absorb_header_at("https://chatgpt.com/", "t=gone; Max-Age=0; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "");

        jar.absorb_header_at("https://chatgpt.com/", "t=2; Path=/", NOW);
        jar.absorb_header_at("https://chatgpt.com/", "t=gone; Max-Age=-1; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "");
    }

    #[test]
    fn cookie_max_age_leading_zero_not_substring_deleted() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "ten=ok; Max-Age=010; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW + 5_000), "ten=ok");
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW + 11_000), "");
    }

    #[test]
    fn cookie_expires_past_rejected_and_parsed() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "old=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "");
        assert_eq!(
            parse_http_date_ms("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some((util::days_from_civil(2015, 10, 21) * 86_400 + 7 * 3600 + 28 * 60) * 1000)
        );
    }

    #[test]
    fn cookie_rejects_domain_forgery() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "evil=1; Domain=evil.com; Path=/", NOW);
        jar.absorb_header_at("https://chatgpt.com/", "tld=1; Domain=com; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://evil.com/", NOW), "");
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "");
    }

    #[test]
    fn cookie_quoted_value_unwrapped() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "a=\"xy\"; Path=/", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/", NOW), "a=xy");
    }

    #[test]
    fn cookie_path_boundary_and_longest_first() {
        let mut jar = CookieJar::new();
        jar.absorb_header_at("https://chatgpt.com/", "root=1; Path=/", NOW);
        jar.absorb_header_at("https://chatgpt.com/", "api=1; Path=/api", NOW);
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/api", NOW), "api=1; root=1");
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/api/v1", NOW), "api=1; root=1");
        assert_eq!(jar.cookie_header_for_url_at("https://chatgpt.com/apixyz", NOW), "root=1");
    }

    #[test]
    fn cookie_set_method_shares_openai_parent_domain() {
        let mut jar = CookieJar::new();
        jar.set("oai-did", "device-1");
        assert_eq!(jar.cookie_header_for_url_at("https://auth.openai.com/x", NOW), "oai-did=device-1");
        assert_eq!(jar.cookie_header_for_url_at("https://sentinel.openai.com/y", NOW), "oai-did=device-1");
        assert_eq!(jar.cookie_header_for_url_at("http://auth.openai.com/x", NOW), "");
    }

    #[test]
    fn redirect_absolute_and_uppercase_https() {
        let base = "https://auth.openai.com/a/b/page?old=1#top";
        assert_eq!(resolve_redirect_url(base, "https://chatgpt.com/cb?x=1#frag").as_deref(), Some("https://chatgpt.com/cb?x=1"));
        assert_eq!(resolve_redirect_url(base, "HTTPS://CHATGPT.COM/a/../b").as_deref(), Some("https://chatgpt.com/b"));
    }

    #[test]
    fn redirect_network_path_double_slash() {
        assert_eq!(
            resolve_redirect_url("https://auth.openai.com/a", "//chatgpt.com/backend-api/me?x=1#f").as_deref(),
            Some("https://chatgpt.com/backend-api/me?x=1")
        );
    }

    #[test]
    fn redirect_relative_dotdot() {
        let base = "https://auth.openai.com/a/b/page?old=1";
        assert_eq!(resolve_redirect_url(base, "../c").as_deref(), Some("https://auth.openai.com/a/c"));
        assert_eq!(resolve_redirect_url(base, "next").as_deref(), Some("https://auth.openai.com/a/b/next"));
        assert_eq!(resolve_redirect_url(base, "../../x").as_deref(), Some("https://auth.openai.com/x"));
    }

    #[test]
    fn redirect_absolute_path_dot_segments() {
        assert_eq!(resolve_redirect_url("https://auth.openai.com/a", "/root/./x").as_deref(), Some("https://auth.openai.com/root/x"));
        assert_eq!(resolve_redirect_url("https://auth.openai.com/a", "/../../x").as_deref(), Some("https://auth.openai.com/x"));
    }

    #[test]
    fn redirect_query_only_reference() {
        assert_eq!(
            resolve_redirect_url("https://auth.openai.com/a/b/page?old=1", "?code=1").as_deref(),
            Some("https://auth.openai.com/a/b/page?code=1")
        );
    }

    #[test]
    fn redirect_fragment_only_reference() {
        assert_eq!(
            resolve_redirect_url("https://auth.openai.com/a/b/page?old=1", "#frag").as_deref(),
            Some("https://auth.openai.com/a/b/page?old=1")
        );
    }

    #[test]
    fn redirect_location_whitespace_trimmed() {
        assert_eq!(resolve_redirect_url("https://auth.openai.com/a", "  /ok  ").as_deref(), Some("https://auth.openai.com/ok"));
    }

    #[test]
    fn redirect_preserves_encoded_query() {
        assert_eq!(
            resolve_redirect_url("https://auth.openai.com/a/b/page", "sub/dir?q=a%20b").as_deref(),
            Some("https://auth.openai.com/a/b/sub/dir?q=a%20b")
        );
    }

    #[test]
    fn redirect_callback_query_preserved() {
        let loc = "https://platform.openai.com/auth/callback?code=abc&state=s";
        assert_eq!(resolve_redirect_url("https://auth.openai.com/x", loc).as_deref(), Some(loc));
    }

    #[test]
    fn redirect_rejects_non_https_schemes() {
        let base = "https://auth.openai.com/a";
        for loc in ["http://chatgpt.com/", "javascript:alert(1)", "mailto:a@b.com"] {
            assert_eq!(resolve_redirect_url(base, loc), None, "{loc}");
        }
    }

    #[test]
    fn redirect_rejects_control_chars_empty_and_backslash() {
        let base = "https://auth.openai.com/a";
        for loc in ["/a\nb", "/a\rb", "/a\0b", "", "   ", "/a\\b", "https://"] {
            assert_eq!(resolve_redirect_url(base, loc), None, "{loc:?}");
        }
    }

    #[test]
    fn auth_callback_and_cross_origin_header_strip() {
        assert!(is_auth_callback_url("https://platform.openai.com/auth/callback?code=x"));
        assert!(!is_auth_callback_url("https://platform.openai.com/auth/callback2?code=x"));
        assert!(!is_auth_callback_url("http://platform.openai.com/auth/callback"));
        assert!(!is_auth_callback_url("https://auth.openai.com/auth/callback"));

        let mut h = json!({
            "authorization": "Bearer x",
            "cookie": "a=b",
            "origin": "https://auth.openai.com",
            "referer": "https://auth.openai.com/x",
            "openai-sentinel-token": "tok",
            "openai-sentinel-proof-token": "p",
            "oai-device-id": "d",
            "chatgpt-account-id": "c",
            "sec-fetch-site": "same-origin",
            "user-agent": "UA",
            "sec-ch-ua": "\"Chromium\"",
            "accept": "*/*",
            "content-type": "application/json"
        });
        strip_cross_origin_headers(&mut h);
        assert_eq!(h, json!({ "user-agent": "UA", "sec-ch-ua": "\"Chromium\"", "accept": "*/*", "content-type": "application/json" }));
    }
}
