use agent2api_wasm_sdk::{http, Error, Result, Value};

use crate::util;

pub struct CookieJar {
    cookies: Vec<(String, String)>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self { cookies: Vec::new() }
    }

    pub fn set(&mut self, name: &str, value: &str) {
        if let Some(item) = self.cookies.iter_mut().find(|(k, _)| k == name) {
            item.1 = value.to_string();
        } else {
            self.cookies.push((name.to_string(), value.to_string()));
        }
    }

    pub fn absorb_header(&mut self, set_cookie: &str) {
        let first = set_cookie.split(';').next().unwrap_or("").trim();
        let Some((name, val)) = first.split_once('=') else { return };
        let name = name.trim();
        if name.is_empty() || name.eq_ignore_ascii_case("expires") || name.eq_ignore_ascii_case("path") {
            return;
        }
        let lc = set_cookie.to_ascii_lowercase();
        if val.trim().is_empty() || lc.contains("max-age=0") {
            self.cookies.retain(|(k, _)| k != name);
            return;
        }
        self.set(name, val.trim());
    }

    pub fn header_value(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

fn is_openai_host(url: &str) -> bool {
    let h = util::host_of(url);
    let host = h.split(':').next().unwrap_or("");
    host == "openai.com" || host.ends_with(".openai.com")
}

fn origin_allowed(url: &str) -> bool {
    let Some(origin) = util::origin_of(url) else { return false };
    let Some(host) = origin.split_once("://").map(|(_, h)| h) else { return false };
    if host == "chatgpt.com" || host == "auth.openai.com" || host == "platform.openai.com" || host == "sentinel.openai.com" {
        return true;
    }
    if host == "oaiusercontent.com" {
        return true;
    }
    if let Some(prefix) = host.strip_suffix(".oaiusercontent.com") {
        return !prefix.is_empty() && !prefix.contains('.');
    }
    false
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

fn normalize_headers(h: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(obj) = h.as_object() {
        for (k, v) in obj {
            if k.starts_with("__") {
                continue;
            }
            out.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    Value::Object(out)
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

    for _hop in 0..6 {
        if !origin_allowed(&cur_url) {
            return Err(Error::http(502, format!("请求目标不在允许的 HTTPS 来源内：{}", safe_url_label(&cur_url))).with_code("origin_not_allowed"));
        }
        if is_openai_host(&cur_url) {
            if let Some(j) = jar.as_deref() {
                let cv = j.header_value();
                if !cv.is_empty() {
                    headers["cookie"] = Value::String(cv);
                } else if let Some(map) = headers.as_object_mut() {
                    map.remove("cookie");
                }
            }
        } else if let Some(map) = headers.as_object_mut() {
            map.remove("cookie");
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
        let cookies: Vec<String> = resp.header_values("set-cookie").into_iter().map(str::to_string).collect();
        let mut location = resp
            .header_values("location")
            .first()
            .map(|s| s.to_string())
            .unwrap_or_default();
        if location.is_empty() {
            location = resp.headers.get("location").and_then(|v| v.as_str()).unwrap_or("").to_string();
        }

        if let Some(j) = jar.as_deref_mut() {
            for sc in &cookies {
                j.absorb_header(sc);
            }
        }

        if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) && !location.is_empty() {
            let next = if location.starts_with("http://") || location.starts_with("https://") {
                location.clone()
            } else if location.starts_with('/') {
                format!("{}{}", util::origin_of(&cur_url).unwrap_or_default(), location)
            } else {
                let base = safe_url_label(&cur_url);
                let dir = base.rsplit_once('/').map(|(d, _)| d).unwrap_or(&base).to_string();
                format!("{dir}/{location}")
            };
            if !origin_allowed(&next) || !next.starts_with("https://") {
                let b = resp.bytes(max_resp_bytes).unwrap_or_default();
                return Ok(Reply { status, body: b });
            }
            if status == 303 || ((status == 301 || status == 302) && cur_method != "GET" && cur_method != "HEAD") {
                cur_method = "GET".to_string();
                cur_body = None;
                if let Some(m) = headers.as_object_mut() {
                    m.remove("content-type");
                }
            }
            if let Some(map) = headers.as_object_mut() {
                map.remove("cookie");
            }
            cur_url = next;
            continue;
        }

        let bytes = resp.bytes(max_resp_bytes).map_err(|e| {
            let m: String = e.message.chars().take(120).collect();
            Error::http(502, format!("读取 {} 响应失败：{m}", safe_url_label(&cur_url)))
        })?;
        return Ok(Reply { status, body: bytes });
    }

    Err(Error::http(502, format!("重定向次数过多：{}", safe_url_label(url))))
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
        let obj = v.get("error").and_then(|e| e.as_object());
        if let Some(e) = obj {
            let code = e.get("code").or_else(|| e.get("type")).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let msg = e.get("message").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if !code.is_empty() || !msg.is_empty() {
                return (code, msg.chars().take(160).collect());
            }
        }
        let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let msg = v.get("message").or_else(|| v.get("error_description")).or_else(|| v.get("detail")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        return (code, msg.chars().take(160).collect());
    }
    let text = String::from_utf8_lossy(body).to_lowercase();
    if text.contains("cloudflare") || text.contains("cf-mitigated") || text.contains("attention required") || text.contains("<html") {
        return ("cloudflare_challenge".into(), "上游返回 Cloudflare 防护/验证页".into());
    }
    (String::new(), String::new())
}
