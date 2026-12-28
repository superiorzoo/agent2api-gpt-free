use agent2api_wasm_sdk::{self as sdk, http, Error, Result, Value};
use serde_json::{json, Map, Value as JsonValue};
use std::collections::HashSet;

use crate::http as net;
use crate::{pow, turnstile, util};

pub const BASE: &str = "https://chatgpt.com";
pub const DEFAULT_VERSION: &str = "5750d92c02e7d1b6aa2ea1ffdb1c1fb376272952";
const SCRIPT_SOURCE: &str = "https://chatgpt.com/backend-api/sentinel/sdk.js";
const MAX_SSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_SSE_PENDING: usize = 4 * 1024 * 1024;
const POLL_TIMEOUT_MS: i64 = 240_000;

#[derive(Clone, Debug)]
pub struct RefImage {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub filename: String,
    pub width: u32,
    pub height: u32,
}

pub struct WebSession {
    pub token: String,
    pub account_id: String,
    pub device_id: String,
    pub session_id: String,
    pub build: String,
    pub version: String,
    pub sentinel: String,
    pub proof: String,
    pub turnstile: String,
}

fn short_text(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn token_invalidated_error(msg: &str) -> Error {
    Error::http(401, msg).with_code("token_invalidated")
}

pub(crate) fn is_token_invalidated_err(e: &Error) -> bool {
    e.code.as_deref() == Some("token_invalidated") || e.status == Some(401)
}

fn check_status(status: u16, body: &[u8], context: &str) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    // 仅检查头部 64 KiB，避免超大 HTML/错误页全量转小写放大内存。
    let inspect = &body[..body.len().min(64 * 1024)];
    let (code, msg) = net::extract_error_detail(inspect);
    let raw_lc = String::from_utf8_lossy(inspect).to_lowercase();
    if status == 401 {
        let detail = if msg.is_empty() { String::new() } else { format!("：{msg}") };
        return Err(token_invalidated_error(&format!("ChatGPT 登录态已失效（401）{detail}")));
    }
    if (code == "cloudflare_challenge" && matches!(status, 403 | 429 | 503))
        || (status == 403 && String::from_utf8_lossy(inspect).to_ascii_lowercase().contains("<html"))
    {
        return Err(Error::http(403, format!("ChatGPT 网页端返回访问验证/拦截页（{context}），请检查该账号绑定的代理出口质量后重试")).with_code("upstream_challenge"));
    }
    if status == 429 || raw_lc.contains("insufficient_quota") || (raw_lc.contains("quota") && raw_lc.contains("image")) {
        return Err(Error::http(429, format!("ChatGPT 生图额度已用完或触发限流（{context}）：{msg}{code}")).with_code("quota_exhausted"));
    }
    if code.contains("policy") || msg.to_lowercase().contains("content policy") || raw_lc.contains("safety policy") || raw_lc.contains("content_policy") {
        return Err(Error::http(400, format!("内容策略拒绝：{msg}")).with_code("content_policy_violation"));
    }
    let detail = if msg.is_empty() { String::new() } else { format!("：{msg}") };
    if status < 400 {
        return Err(Error::http(502, format!("上游接口 {context} 返回非预期 HTTP {status}{detail}")).with_code("upstream_unexpected_redirect"));
    }
    let out_status = if (400..600).contains(&status) { status } else { 502 };
    Err(Error::http(out_status, format!("上游接口 {context} 返回 HTTP {status}{detail}")))
}

fn status_error(status: u16, body: &[u8], context: &str) -> Error {
    match check_status(status, body, context) {
        Err(e) => e,
        Ok(()) => Error::http(502, format!("上游接口 {context} 返回非预期 HTTP {status}")).with_code("upstream_unexpected_redirect"),
    }
}

pub(crate) fn sanitize_quality(quality: Option<&str>) -> Option<&str> {
    let q = quality?.trim();
    if q.is_empty() || q.eq_ignore_ascii_case("auto") || q.len() > 32 {
        return None;
    }
    if q.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        Some(q)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DetailDecision {
    Found,
    TryFallback,
    AuthExpired,
    Transient,
}

fn decide_detail_step(status: u16, non_null_body: bool) -> DetailDecision {
    if (200..300).contains(&status) && non_null_body {
        DetailDecision::Found
    } else if status == 401 {
        DetailDecision::AuthExpired
    } else if status == 404 || status == 400 || (200..300).contains(&status) {
        DetailDecision::TryFallback
    } else {
        DetailDecision::Transient
    }
}

impl WebSession {
    pub fn new(token: &str, account_id: &str) -> Result<Self> {
        Ok(Self {
            token: token.trim().to_string(),
            account_id: account_id.trim().to_string(),
            device_id: util::uuid_v4()?,
            session_id: util::uuid_v4()?,
            build: String::new(),
            version: DEFAULT_VERSION.to_string(),
            sentinel: String::new(),
            proof: String::new(),
            turnstile: String::new(),
        })
    }

    pub fn set_token(&mut self, token: &str) {
        self.token = token.trim().to_string();
        // 旧 token 换取的 sentinel 证明不随新 token 复用，GET 轮询/下载不携带过期证明头。
        self.sentinel.clear();
        self.proof.clear();
        self.turnstile.clear();
    }

    pub fn headers(&self, path: &str, extra: Option<&Value>) -> Value {
        let clean_path = path.split('?').next().unwrap_or(path);
        let mut h = json!({
            "Authorization": format!("Bearer {}", self.token),
            "User-Agent": util::UA_WEB,
            "Origin": BASE,
            "Referer": format!("{BASE}/"),
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8,en-US;q=0.7",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Priority": "u=1, i",
            "Sec-Ch-Ua": "\"Not-A.Brand\";v=\"99\", \"Google Chrome\";v=\"157\", \"Chromium\";v=\"157\"",
            "Sec-Ch-Ua-Arch": "\"x86\"",
            "Sec-Ch-Ua-Bitness": "\"64\"",
            "Sec-Ch-Ua-Full-Version": "\"157.0.8103.51\"",
            "Sec-Ch-Ua-Full-Version-List": "\"Not-A.Brand\";v=\"99.0.0.0\", \"Google Chrome\";v=\"157.0.8103.51\", \"Chromium\";v=\"157.0.8103.51\"",
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Model": "\"\"",
            "Sec-Ch-Ua-Platform": "\"Windows\"",
            "Sec-Ch-Ua-Platform-Version": "\"19.0.0\"",
            "OAI-Device-Id": self.device_id,
            "OAI-DID": self.device_id,
            "OAI-Session-Id": self.session_id,
            "OAI-Language": "zh-CN",
            "Originator": "Codex Browser",
            "X-OpenAI-Web-Frontend": "codex_webview",
            "X-OpenAI-Codex-Window-Type": "browser",
            "X-OpenAI-Rate-Limit-Join-Workspace": "1",
            "X-OpenAI-Rejoin-Pro-CTA": "1",
            "X-OAI-MCP-Form-Version": "2",
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "X-OpenAI-Target-Path": clean_path,
            "X-OpenAI-Target-Route": clean_path,
        });
        if !self.account_id.is_empty() {
            h["ChatGPT-Account-ID"] = JsonValue::String(self.account_id.clone());
        }
        if !self.build.is_empty() {
            h["OAI-Client-Build-Number"] = JsonValue::String(self.build.clone());
        }
        if !self.version.is_empty() {
            h["OAI-Client-Version"] = JsonValue::String(self.version.clone());
        }
        if !self.sentinel.is_empty() {
            h["OpenAI-Sentinel-Chat-Requirements-Token"] = JsonValue::String(self.sentinel.clone());
        }
        if !self.proof.is_empty() {
            h["OpenAI-Sentinel-Proof-Token"] = JsonValue::String(self.proof.clone());
        }
        if !self.turnstile.is_empty() {
            h["OpenAI-Sentinel-Turnstile-Token"] = JsonValue::String(self.turnstile.clone());
        }
        if let Some(ex) = extra {
            if let (Some(hm), Some(em)) = (h.as_object_mut(), ex.as_object()) {
                for (k, v) in em {
                    hm.insert(k.clone(), v.clone());
                }
            }
        }
        h
    }

    fn post_json(&self, path: &str, payload: &Value, extra: Option<&Value>, timeout_ms: u64) -> Result<(u16, Value, Vec<u8>)> {
        let mut headers = self.headers(path, extra);
        headers["content-type"] = JsonValue::String("application/json".into());
        let headers = net::normalize_headers(&headers);
        let bytes = serde_json::to_vec(payload).map_err(|_| Error::http(502, "请求 JSON 序列化失败").with_code("payload_encode_failed"))?;
        let reply = net::request("POST", &format!("{BASE}{path}"), headers, Some(&bytes), timeout_ms, 32 * 1024 * 1024, None, false)?;
        let v: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
        Ok((reply.status, v, reply.body))
    }

    fn get_json(&self, path: &str, timeout_ms: u64) -> Result<(u16, Value, Vec<u8>)> {
        let headers = self.headers(path, None);
        let reply = net::request("GET", &format!("{BASE}{path}"), headers, None, timeout_ms, 32 * 1024 * 1024, None, false)?;
        let v: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
        Ok((reply.status, v, reply.body))
    }

    pub fn bootstrap(&mut self) -> Result<()> {
        let headers = json!({
            "User-Agent": util::UA_WEB,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        });
        let r = net::request("GET", &format!("{BASE}/"), headers, None, 30_000, 8 * 1024 * 1024, None, false)?;
        check_status(r.status, &r.body, "bootstrap")?;
        let html = String::from_utf8_lossy(&r.body);
        if let Some(html_open) = find_open_tag(&html, "html") {
            let tag_slice = html.get(html_open..).unwrap_or("");
            if let Some(db) = attr_value(tag_slice, "data-build") {
                self.version = db;
            } else if let Some(db) = attr_value(tag_slice, "data-client-build-revision") {
                self.version = db;
            }
            if let Some(seq) = attr_value(tag_slice, "data-seq") {
                self.build = seq;
            }
        }
        if self.version.is_empty() {
            self.version = DEFAULT_VERSION.to_string();
        }
        Ok(())
    }

    pub fn chat_requirements(&mut self) -> Result<()> {
        let p = pow::build_web_p_token(util::UA_WEB, SCRIPT_SOURCE, &self.version)?;
        let (pst, prep, praw) = self.post_json("/backend-api/sentinel/chat-requirements/prepare", &json!({ "p": p }), None, 30_000)?;
        check_status(pst, &praw, "chat-requirements/prepare")?;

        let mut proof = String::new();
        let mut ts = String::new();
        if let Some(pw) = prep.get("proofofwork").and_then(|x| x.as_object()) {
            if pw.get("required").and_then(|x| x.as_bool()).unwrap_or(false) {
                let seed = pw.get("seed").and_then(|x| x.as_str()).unwrap_or("");
                let diff = pw.get("difficulty").and_then(|x| x.as_str()).unwrap_or("0");
                proof = pow::build_web_proof_token(seed, diff, util::UA_WEB, SCRIPT_SOURCE, &self.version)?;
            }
        }
        if let Some(tobj) = prep.get("turnstile").and_then(|x| x.as_object()) {
            if tobj.get("required").and_then(|x| x.as_bool()).unwrap_or(false) {
                let dx = tobj.get("dx").and_then(|x| x.as_str()).unwrap_or("");
                if !dx.is_empty() {
                    ts = turnstile::solve_turnstile(dx, &p);
                }
            }
        }

        // prepare_token 为一次性凭证，finalize 只提交一次，失败后不拿同一 token 盲重试掩盖真实状态码。
        let prep_token = prep.get("prepare_token").cloned().unwrap_or(Value::Null);
        let (fst, fin, fraw) = self.post_json(
            "/backend-api/sentinel/chat-requirements/finalize",
            &json!({
                "prepare_token": prep_token,
                "proof_token": proof,
                "turnstile_token": ts,
            }),
            None,
            30_000,
        )?;
        check_status(fst, &fraw, "chat-requirements/finalize")?;
        let token = fin.get("token").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if token.is_empty() {
            return Err(Error::http(502, "chat-requirements finalize 未返回有效 token").with_code("no_sentinel_token"));
        }
        self.sentinel = token;
        self.proof = proof;
        self.turnstile = ts;
        Ok(())
    }

    pub fn upload(&self, img: &RefImage) -> Result<(String, Option<String>)> {
        let payload = json!({
            "file_name": img.filename,
            "file_size": img.bytes.len(),
            "use_case": "multimodal",
            "width": img.width,
            "height": img.height
        });
        let (st, meta, raw) = self.post_json("/backend-api/files", &payload, None, 30_000)?;
        check_status(st, &raw, "/backend-api/files")?;
        let upload_url = meta.get("upload_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let file_id = meta.get("file_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if upload_url.is_empty() || file_id.is_empty() {
            return Err(Error::http(502, "上游文件上传元数据缺少 upload_url 或 file_id").with_code("upload_meta_missing"));
        }
        // 对象存储 PUT 绝不携带账号 Bearer 或 Cookie（仅签名 URL 与块存储头）。
        let put_headers = json!({
            "content-type": img.mime,
            "x-ms-blob-type": "BlockBlob",
            "x-ms-version": "2020-04-08",
            "Origin": BASE,
            "Referer": format!("{BASE}/"),
            "User-Agent": util::UA_WEB
        });
        let put = net::request("PUT", &upload_url, put_headers, Some(&img.bytes), 120_000, 2 * 1024 * 1024, None, false)?;
        if !(200..300).contains(&put.status) {
            return Err(Error::http(502, format!("上传参考图到对象存储失败（HTTP {}）", put.status)).with_code("upload_put_failed"));
        }
        let (ust, _, uraw) = self.post_json(&format!("/backend-api/files/{file_id}/uploaded"), &json!({}), None, 30_000)?;
        check_status(ust, &uraw, "files/uploaded")?;
        let lib_id = meta.get("library_file_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string);
        Ok((file_id, lib_id))
    }

    fn conversation_detail(&self, id: &str) -> Result<Option<Value>> {
        let id_enc = util::percent_encode(id);
        let p1 = format!("/backend-api/conversations/{id_enc}?num_turns=10&include_has_versions=true");
        let (s1, v1, r1) = self.get_json(&p1, 30_000)?;
        match decide_detail_step(s1, !v1.is_null()) {
            DetailDecision::Found => return Ok(Some(v1)),
            DetailDecision::AuthExpired => return Err(token_invalidated_error("拉取对话结果时登录态失效（401）")),
            DetailDecision::Transient => return Err(status_error(s1, &r1, "conversations/detail")),
            DetailDecision::TryFallback => {}
        }

        // 复数接口 404/400 参数差异或空响应时回退单数接口。
        let p2 = format!("/backend-api/conversation/{id_enc}?include_model_switcher_metadata=false");
        let (s2, v2, r2) = self.get_json(&p2, 30_000)?;
        match decide_detail_step(s2, !v2.is_null()) {
            DetailDecision::Found => Ok(Some(v2)),
            DetailDecision::AuthExpired => Err(token_invalidated_error("拉取对话结果时登录态失效（401）")),
            DetailDecision::Transient => Err(status_error(s2, &r2, "conversation/detail-fallback")),
            // 404（索引未就绪）、400 参数差异或备用接口仍空对象：视为本轮暂无详情，继续轮询。
            DetailDecision::TryFallback => Ok(None),
        }
    }

    /// 阶段 A：准备并提交对话，返回非空 conversation_id。
    /// 仅未建立会话的阶段返回 401/429 等前置错误供外层安全处理；POST /f/conversation 传输不确定或
    /// 其它非 401/429 非 2xx 一律 502，避免外层盲目整体重发扣费。
    pub fn prepare_and_submit(&mut self, prompt: &str, size: Option<&str>, quality: Option<&str>, refs: &[RefImage]) -> Result<String> {
        self.bootstrap()?;
        self.chat_requirements()?;

        let mut parts: Vec<Value> = Vec::new();
        let mut attachments: Vec<Value> = Vec::new();
        for img in refs {
            let (file_id, lib_id) = self.upload(img)?;
            parts.push(json!({
                "content_type": "image_asset_pointer",
                "asset_pointer": format!("sediment://{file_id}"),
                "width": img.width,
                "height": img.height,
                "size_bytes": img.bytes.len()
            }));
            let mut att = json!({
                "id": file_id,
                "name": img.filename,
                "size": img.bytes.len(),
                "width": img.width,
                "height": img.height,
                "mime_type": img.mime,
                "source": "local"
            });
            if let Some(l) = lib_id {
                att["library_file_id"] = JsonValue::String(l);
            }
            attachments.push(att);
        }

        let mut final_prompt = prompt.trim().to_string();
        if let Some(q) = sanitize_quality(quality) {
            final_prompt.push_str(&format!("\n\n输出图片质量为 {q}。"));
        }
        parts.push(JsonValue::String(final_prompt));
        let content_type = if attachments.is_empty() { "text" } else { "multimodal_text" };
        let mid = util::uuid_v4()?;
        let mut metadata = json!({
            "automation_creation_attribution": { "origin": "conversation", "flow_id": mid },
            "system_hints": ["picture_v2"]
        });
        if !attachments.is_empty() {
            metadata["attachments"] = JsonValue::Array(attachments.clone());
        }
        if let Some(ar) = aspect_ratio_setting(size) {
            metadata["image_generation_settings"] = ar;
        }

        let message = json!({
            "id": mid,
            "author": { "role": "user", "name": null, "metadata": {} },
            "create_time": util::now_ms() as f64 / 1000.0,
            "update_time": null,
            "content": { "content_type": content_type, "parts": parts },
            "metadata": metadata,
            "channel": null,
            "recipient": "all",
            "status": "finished_successfully",
            "end_turn": null,
            "weight": 1
        });

        let model = "auto";
        let trace_id = util::uuid_v4()?;
        let mut prep_body = json!({
            "client_prepare_state": "sent",
            "action": "next",
            "model": model,
            "parent_message_id": "client-created-root",
            "timezone": "Asia/Shanghai",
            "timezone_offset_min": -480,
            "is_do_not_remember": false,
            "local_function_names": ["local.continue_in_work"],
            "client_prepare_dispatch": "debounced",
            "client_prepare_source": "composer_editor_state",
            "system_hints": ["picture_v2"]
        });
        if !attachments.is_empty() {
            let mut mimes: Vec<String> = Vec::new();
            let mut ids: Vec<String> = Vec::new();
            let mut seen_m = HashSet::new();
            for a in &attachments {
                let m = a["mime_type"].as_str().unwrap_or("image/png").to_string();
                if seen_m.insert(m.clone()) {
                    mimes.push(m);
                }
                ids.push(a["id"].as_str().unwrap_or("").to_string());
            }
            mimes.sort();
            prep_body["attachment_mime_types"] = json!(mimes);
            if attachments.len() <= 2 {
                prep_body["prepare_image_upload_ids"] = json!(ids);
            }
        }

        let prepare_extra = json!({ "X-OAI-Turn-Trace-Id": trace_id, "X-OAI-MCP-Form-Version": "2" });
        let (pst, pdata, praw) = self.post_json("/backend-api/f/conversation/prepare", &prep_body, Some(&prepare_extra), 60_000)?;
        if pst == 400 || pst == 422 {
            return Err(Error::http(422, format!("上游会话预检参数被拒绝（HTTP {pst}）")).with_code("upstream_prepare_rejected"));
        }
        if let Err(e) = check_status(pst, &praw, "conversation/prepare") {
            // 仅透传前置可明确处理的状态：401 刷新一次、429 额度/限流、CF challenge、≥500 或 hard-stop 内容策略；
            // 其它模糊的 403/404 等包装成 502，避免宿主误判为非 hard-stop 4xx 去换号重试。
            let pass_through = e.status == Some(401)
                || e.status == Some(429)
                || e.code.as_deref() == Some("upstream_challenge")
                || (e.status == Some(400) && e.code.as_deref() == Some("content_policy_violation"))
                || e.status.map(|s| s >= 500).unwrap_or(false);
            if pass_through {
                return Err(e);
            }
            return Err(Error::http(502, format!("上游会话预检未通过（HTTP {pst}）")).with_code("conversation_prepare_rejected"));
        }
        let conduit = pdata.get("conduit_token").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string);

        let payload = json!({
            "turn_attribution": { "turn_trigger": "composer" },
            "action": "next",
            "messages": [message],
            "model": model,
            "parent_message_id": "client-created-root",
            "timezone": "Asia/Shanghai",
            "timezone_offset_min": -480,
            "is_do_not_remember": false,
            "client_contextual_info": {
                "app_name": "chatgpt.com",
                "app_surface": "codex_browser",
                "has_web_push_capabilities": true,
                "web_push_notification_permission": "default"
            },
            "local_function_names": ["local.continue_in_work"],
            "supported_encodings": ["v1"],
            "genui_state_snapshots": [],
            "client_prepare_state": "success",
            "system_hints": ["picture_v2"]
        });

        let mut extra = json!({
            "Accept": "text/event-stream",
            "X-OAI-Turn-Trace-Id": trace_id,
            "X-OAI-MCP-Form-Version": "2"
        });
        if let Some(c) = conduit {
            extra["X-Conduit-Token"] = JsonValue::String(c);
        }
        let mut headers = self.headers("/backend-api/f/conversation", Some(&extra));
        headers["content-type"] = JsonValue::String("application/json".into());
        let headers = net::normalize_headers(&headers);
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| Error::http(502, "对话载荷序列化失败").with_code("payload_encode_failed"))?;
        // 宿主为打开后总期限；拿到 conversation_id 即主动断流转轮询，不会占满整个超时。
        let mut resp = http::open_raw_timeout("POST", &format!("{BASE}/backend-api/f/conversation"), headers, Some(&body_bytes), 120_000)
            .map_err(|e| Error::http(502, format!("发起生图请求传输失败：{}", short_text(&e.message, 150))).with_code("conversation_transport_error"))?;

        if !(200..300).contains(&resp.status) {
            let st = resp.status;
            let b = resp.bytes(4 * 1024 * 1024).unwrap_or_default();
            if st == 401 {
                return Err(token_invalidated_error("提交生图对话返回 401，登录态已失效"));
            }
            if st == 429 {
                return Err(Error::http(429, "提交生图对话返回 429，额度不足或触发限流").with_code("quota_exhausted"));
            }
            let classified = status_error(st, &b, "/backend-api/f/conversation");
            let msg = short_text(&classified.message, 200);
            return Err(Error::http(502, format!("上游建流未返回 SSE（上游 HTTP {st}）：{msg}")).with_code("conversation_rejected"));
        }

        let mut sse = SseState::default();
        let mut pending: Vec<u8> = Vec::new();
        let mut total_read = 0usize;
        let mut overflowed = false;
        let mut empty_reads = 0u32;

        'sse_loop: loop {
            match resp.read() {
                Ok(Some(bytes)) => {
                    if bytes.is_empty() {
                        empty_reads = empty_reads.saturating_add(1);
                        if empty_reads > 128 {
                            overflowed = true;
                            break;
                        }
                        continue;
                    }
                    empty_reads = 0;
                    total_read = total_read.saturating_add(bytes.len());
                    if total_read > MAX_SSE_BYTES {
                        overflowed = true;
                        break;
                    }
                    pending.extend_from_slice(&bytes);
                    let mut consumed = 0usize;
                    while let Some(rel_nl) = pending.get(consumed..).unwrap_or(&[]).iter().position(|&b| b == b'\n') {
                        let end = consumed.saturating_add(rel_nl);
                        if end > pending.len() {
                            break;
                        }
                        if apply_sse_line(&pending[consumed..end], &mut sse) {
                            break 'sse_loop;
                        }
                        consumed = end.saturating_add(1);
                        // 拿到非空会话 ID 即结束 SSE 长连接，图片结果交给 conversation_detail 轮询。
                        if !sse.conv_id.is_empty() {
                            break 'sse_loop;
                        }
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                    if pending.len() > MAX_SSE_PENDING {
                        // 单行未换行缓冲异常膨胀：若已有会话 ID 可转轮询，否则按超限失败返回 502。
                        overflowed = true;
                        break;
                    }
                }
                Ok(None) => {
                    // EOF 前最后一条事件没有换行符时也尝试解析残余字节。
                    if !pending.is_empty() {
                        apply_sse_line(&pending, &mut sse);
                        pending.clear();
                    }
                    break;
                }
                Err(e) => {
                    if !sse.conv_id.is_empty() {
                        break;
                    }
                    return Err(Error::http(502, format!("读取生图流中断：{}", short_text(&e.message, 120))).with_code("conversation_transport_error"));
                }
            }
        }
        // 主动关闭宿主 HTTP 流（Response Drop 也会兜底 close）。
        drop(resp);

        if !sse.conv_id.is_empty() {
            return Ok(sse.conv_id);
        }
        if overflowed {
            return Err(Error::http(502, "上游生图流数据超过上限且未返回会话 ID").with_code("conversation_output_too_large"));
        }
        if is_quota_limit_text(&sse.upstream_err) || is_quota_limit_text(&sse.stream_text) {
            let summary = short_text(if sse.upstream_err.is_empty() { &sse.stream_text } else { &sse.upstream_err }, 120);
            return Err(Error::http(429, format!("上游在创建会话前返回额度不足/限流：{summary}")).with_code("quota_exhausted"));
        }
        let summary = if sse.upstream_err.is_empty() { "无错误详情".to_string() } else { short_text(&sse.upstream_err, 160) };
        Err(Error::http(502, format!("上游对话流未返回会话 ID（{summary}）")).with_code("no_conversation_id"))
    }

    /// 阶段 B：固定轮询同一 conv_id 并下载结果，绝不重新建对话。
    /// 错误出口收敛为：400 content_policy_violation（hard-stop）、401 token_invalidated（由外层仅刷新后重跑阶段 B）、
    /// 以及 502/504（宿主 hard-stop）。轮询中的 429/5xx/403/瞬断一律内部消化直至 240s 超时返回 504。
    pub fn poll_and_download(&mut self, conv_id: &str) -> Result<Vec<u8>> {
        if conv_id.trim().is_empty() {
            return Err(Error::http(502, "会话 ID 为空，无法拉取结果").with_code("image_poll_timeout"));
        }
        let start = util::now_ms();
        let mut waited_initial = false;
        let mut found_ids: Vec<String> = Vec::new();
        while util::now_ms().saturating_sub(start) < POLL_TIMEOUT_MS {
            let wait_ms = if !waited_initial { 8_000 } else { 4_000 };
            waited_initial = true;
            sdk::sleep(wait_ms).map_err(|e| Error::http(502, format!("生图轮询等待被中断：{}", short_text(&e.message, 120))).with_code("image_output_uncertain"))?;
            if util::now_ms().saturating_sub(start) >= POLL_TIMEOUT_MS {
                break;
            }
            let detail = match self.conversation_detail(conv_id) {
                Ok(Some(d)) => d,
                Ok(None) => continue,
                Err(e) => {
                    if is_token_invalidated_err(&e) {
                        return Err(token_invalidated_error("拉取对话结果时登录态失效（401）"));
                    }
                    // 429 / 403 / 5xx / 网络瞬断全部视为本轮失败继续轮询，绝不原样上抛触发换号重发。
                    continue;
                }
            };
            let ids = extract_image_ids(&detail);
            if !ids.is_empty() {
                found_ids = ids;
                break;
            }
            if is_policy_refusal_detail(&detail) {
                return Err(Error::http(400, "上游内容策略拒绝生成该图片，请调整提示词").with_code("content_policy_violation"));
            }
            match classify_finished_assistant_detail(&detail) {
                AssistantNoImage::Quota => {
                    return Err(Error::http(502, "上游助手提示生图额度不足或触发限流且未产出图片（对话已提交，不换号重发）").with_code("image_output_uncertain"));
                }
                AssistantNoImage::Technical => {
                    return Err(Error::http(502, "上游助手返回生图技术故障提示且未产出图片（对话已提交，不换号重发）").with_code("image_output_uncertain"));
                }
                AssistantNoImage::None | AssistantNoImage::Policy => {}
            }
        }

        if found_ids.is_empty() {
            return Err(Error::http(504, "等待 ChatGPT 网页生图结果超时（240 秒）。若是内容策略限制，请调整提示词后重试").with_code("image_poll_timeout"));
        }

        match self.download_image(conv_id, &found_ids[0]) {
            Ok(bytes) => Ok(bytes),
            Err(e) => {
                if is_token_invalidated_err(&e) {
                    return Err(token_invalidated_error("下载生成图片时登录态失效（401）"));
                }
                if e.status == Some(502) && e.code.as_deref() == Some("image_download_failed") {
                    Err(e)
                } else {
                    Err(Error::http(502, format!("下载生成图片失败：{}", short_text(&e.message, 140))).with_code("image_download_failed"))
                }
            }
        }
    }

    fn download_image(&self, conv_id: &str, file_id: &str) -> Result<Vec<u8>> {
        let path = format!(
            "/backend-api/files/download/{}?download_intent=false&inline=true&conversation_id={}",
            util::percent_encode(file_id),
            util::percent_encode(conv_id)
        );
        let (st, meta, _raw) = self.get_json(&path, 30_000).map_err(|e| {
            if is_token_invalidated_err(&e) {
                token_invalidated_error("获取下载元数据时登录态失效（401）")
            } else {
                Error::http(502, format!("获取图片下载元数据失败：{}", short_text(&e.message, 120))).with_code("image_download_failed")
            }
        })?;
        if st == 401 {
            return Err(token_invalidated_error("获取图片下载元数据返回 401"));
        }
        if !(200..300).contains(&st) {
            return Err(Error::http(502, format!("获取图片下载元数据返回 HTTP {st}")).with_code("image_download_failed"));
        }
        let download_url = meta.get("download_url").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if download_url.is_empty() || download_url.len() > 8192 {
            return Err(Error::http(502, "上游返回的 download_url 为空或过长").with_code("image_download_failed"));
        }
        let Some(origin) = util::origin_of(&download_url) else {
            return Err(Error::http(502, "上游 download_url 格式无效").with_code("image_download_failed"));
        };
        if !origin.starts_with("https://") {
            return Err(Error::http(502, "上游 download_url 非 HTTPS 地址").with_code("image_download_failed"));
        }
        let same_origin = origin == BASE;
        let mut h = json!({
            "User-Agent": util::UA_WEB,
        });
        if same_origin {
            h["Authorization"] = JsonValue::String(format!("Bearer {}", self.token));
            h["Referer"] = JsonValue::String(format!("{BASE}/library"));
        }
        // follow_redirects=true：宿主 http.open 本身不跟 3xx，交给 net::request 做白名单+跨源剥离敏感头的安全跟随。
        let dl = net::request("GET", &download_url, h, None, 90_000, 32 * 1024 * 1024, None, true).map_err(|e| {
            if e.status == Some(401) {
                token_invalidated_error("下载图片请求返回 401")
            } else {
                Error::http(502, format!("下载图片请求失败：{}", short_text(&e.message, 120))).with_code("image_download_failed")
            }
        })?;
        if dl.status == 401 {
            return Err(token_invalidated_error("下载图片内容返回 401"));
        }
        if !(200..300).contains(&dl.status) {
            return Err(Error::http(502, format!("下载生成的图片失败（HTTP {}）", dl.status)).with_code("image_download_failed"));
        }
        if dl.body.len() < 32 {
            return Err(Error::http(502, "下载到的图片内容为空或损坏").with_code("image_download_failed"));
        }
        if util::image_dims(&dl.body).is_none() {
            return Err(Error::http(502, "下载到的文件不是有效图片").with_code("image_download_failed"));
        }
        Ok(dl.body)
    }
}

pub fn aspect_ratio_setting(size: Option<&str>) -> Option<Value> {
    let raw = size?.trim();
    if raw.len() > 32 {
        return None;
    }
    if raw.is_empty() || raw.eq_ignore_ascii_case("auto") {
        return None;
    }
    let s = raw.to_ascii_lowercase();
    let (w, h) = s.split_once('x')?;
    let wv: u64 = w.trim().parse().ok()?;
    let hv: u64 = h.trim().parse().ok()?;
    if wv == 0 || hv == 0 || wv > 100_000 || hv > 100_000 {
        return None;
    }
    let ratio = wv as f64 / hv as f64;
    let opts = [(1.0f64, "1:1"), (4.0 / 3.0, "4:3"), (0.75, "3:4"), (16.0 / 9.0, "16:9"), (0.5625, "9:16")];
    let mut best = "1:1";
    let mut best_diff = f64::MAX;
    for (r, label) in opts {
        let diff = (ratio / r).ln().abs();
        if diff < best_diff {
            best_diff = diff;
            best = label;
        }
    }
    Some(json!({ "aspect_ratio": best, "image_count": 1 }))
}

#[derive(Default)]
struct SseState {
    conv_id: String,
    upstream_err: String,
    stream_text: String,
}

fn append_capped(dst: &mut String, s: &str, max_bytes: usize) {
    if dst.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes - dst.len();
    let piece = if s.len() <= remaining {
        s
    } else {
        let mut end = remaining;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    };
    dst.push_str(piece);
}

fn value_as_short_text(v: &Value) -> String {
    match v {
        Value::String(s) => short_text(s, 160),
        other => short_text(&other.to_string(), 160),
    }
}

fn extract_sse_object(obj: &Map<String, Value>, state: &mut SseState, allow_v_nest: bool) {
    if let Some(cid) = obj.get("conversation_id").and_then(|x| x.as_str()).map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
    {
        state.conv_id = cid.to_string();
    }
    if let Some(err) = obj.get("error").filter(|x| !x.is_null()) {
        let t = value_as_short_text(err);
        if !t.is_empty() {
            state.upstream_err = t;
        }
    }
    if let Some(code) = obj.get("error_code").filter(|x| !x.is_null()) {
        let t = value_as_short_text(code);
        if !t.is_empty() {
            if !state.upstream_err.is_empty() {
                state.upstream_err.push(' ');
            }
            state.upstream_err.push_str(&t);
        }
    }
    if let Some(v) = obj.get("v") {
        if let Some(vo) = v.as_object() {
            extract_sse_object(vo, state, false);
        } else if let Some(vs) = v.as_str() {
            if allow_v_nest && vs.len() <= 64 * 1024 {
                if let Ok(inner) = serde_json::from_str::<Value>(vs) {
                    if let Some(io) = inner.as_object() {
                        extract_sse_object(io, state, false);
                    }
                }
            }
            append_capped(&mut state.stream_text, vs, 8192);
        }
    }
}

/// 解析单行 SSE；返回 true 表示遇到 [DONE]。纯函数，不执行任何 IO。
fn apply_sse_line(line_bytes: &[u8], state: &mut SseState) -> bool {
    let line = String::from_utf8_lossy(line_bytes);
    let line = line.trim();
    let Some(rest) = line.strip_prefix("data:") else { return false };
    let val = rest.trim();
    if val == "[DONE]" {
        return true;
    }
    if val.is_empty() {
        return false;
    }
    match serde_json::from_str::<Value>(val) {
        Ok(Value::Object(obj)) => extract_sse_object(&obj, state, true),
        Ok(Value::String(s)) => append_capped(&mut state.stream_text, &s, 8192),
        Ok(_) => {}
        Err(_) => append_capped(&mut state.stream_text, val, 8192),
    }
    false
}

fn is_quota_limit_text(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let lc = s.to_lowercase();
    [
        "insufficient_quota",
        "insufficient quota",
        "rate_limit",
        "rate limit",
        "too many requests",
        "too_many_requests",
        "额度不足",
        "額度不足",
    ].iter().any(|kw| lc.contains(kw))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AssistantNoImage {
    None,
    Policy,
    Quota,
    Technical,
}

fn text_is_policy_refusal(orig: &str, lc: &str) -> bool {
    const CN_PHRASES: [&str; 15] = [
        "内容政策", "內容政策", "安全政策", "使用政策", "安全规范", "安全規範",
        "内容规范", "內容規範", "内容安全", "內容安全", "不当内容", "不當內容",
        "侵犯版权", "侵犯版權", "内容审核未通过",
    ];
    if CN_PHRASES.iter().any(|p| orig.contains(p)) {
        return true;
    }
    if (orig.contains("违反") || orig.contains("違反") || orig.contains("不符合")) && orig.contains("政策") {
        return true;
    }
    const EN_PHRASES: [&str; 14] = [
        "content policy", "content_policy", "usage polic", "safety polic", "safety guideline", "safety guidelines",
        "content guidelines", "copyright", "violates our policy", "violate our policy", "violating our policy",
        "against our content", "against our safety", "safety policy violation",
    ];
    EN_PHRASES.iter().any(|p| lc.contains(p))
}

fn text_is_quota_refusal(lc: &str) -> bool {
    const QUOTA_PHRASES: [&str; 14] = [
        "image generation limit", "limit for creating images", "limit for generating images",
        "out of image", "image credits", "images will be available", "image quota", "image_gen_quota",
        "too many requests", "generating images too quickly", "image generation quota",
        "plan limit for images", "image creation limit", "limit reached for images",
    ];
    if QUOTA_PHRASES.iter().any(|p| lc.contains(p)) {
        return true;
    }
    if lc.contains("reached") && lc.contains("image") && (lc.contains("limit") || lc.contains("cap")) {
        return true;
    }
    if lc.contains("insufficient_quota") || (lc.contains("额度") || lc.contains("配額") || lc.contains("配额"))
        && (lc.contains("图片") || lc.contains("圖片") || lc.contains("图像") || lc.contains("圖像") || lc.contains("生图") || lc.contains("生圖"))
        && (lc.contains("不足") || lc.contains("用完") || lc.contains("耗尽") || lc.contains("耗盡") || lc.contains("上限") || lc.contains("上限已到")) {
        return true;
    }
    false
}

fn text_is_technical_refusal(orig: &str, lc: &str) -> bool {
    lc.contains("technical error") || lc.contains("technical issue")
        || orig.contains("遇到技术错误") || orig.contains("遇到技術錯誤")
        || orig.contains("技术故障") || orig.contains("技術故障")
        || ((orig.contains("生图服务") || orig.contains("生圖服務")) && (orig.contains("异常") || orig.contains("異常") || orig.contains("故障")))
}

fn classify_finished_assistant_detail(detail: &Value) -> AssistantNoImage {
    // 有生成图指针时绝不判为拒图。
    if !extract_image_ids(detail).is_empty() {
        return AssistantNoImage::None;
    }
    // 只检查当前分支最后一条 assistant 消息，且必须已完成（end_turn / finished_*），防止正文流一半误判。
    let last_assistant = messages_of(detail)
        .into_iter()
        .rev()
        .find(|m| m.pointer("/author/role").and_then(|x| x.as_str()) == Some("assistant"));
    let Some(msg) = last_assistant else { return AssistantNoImage::None };
    let end_turn = msg.get("end_turn").and_then(|v| v.as_bool()).unwrap_or(false);
    let finished = msg.get("status").and_then(|v| v.as_str()).map(|s| s.starts_with("finished")).unwrap_or(false);
    if !end_turn && !finished {
        return AssistantNoImage::None;
    }
    let mut text = String::new();
    if let Some(parts) = msg.pointer("/content/parts").and_then(|x| x.as_array()) {
        for p in parts {
            if let Some(s) = p.as_str() {
                append_capped(&mut text, s, 16 * 1024);
                append_capped(&mut text, " ", 16 * 1024);
            }
        }
    }
    if text.trim().is_empty() {
        if let Some(s) = msg.pointer("/content/text").and_then(|x| x.as_str()) {
            append_capped(&mut text, s, 16 * 1024);
        }
    }
    if text.trim().is_empty() {
        return AssistantNoImage::None;
    }
    let lc = text.to_lowercase();
    if text_is_policy_refusal(&text, &lc) {
        AssistantNoImage::Policy
    } else if text_is_quota_refusal(&lc) {
        AssistantNoImage::Quota
    } else if text_is_technical_refusal(&text, &lc) {
        AssistantNoImage::Technical
    } else {
        AssistantNoImage::None
    }
}

fn is_policy_refusal_detail(detail: &Value) -> bool {
    classify_finished_assistant_detail(detail) == AssistantNoImage::Policy
}

fn find_open_tag(html: &str, tag: &str) -> Option<usize> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("<{tag}");
    let mut pos = 0usize;
    while let Some(idx) = lower.get(pos..).unwrap_or("").find(&needle) {
        let abs = pos + idx;
        let after = html.as_bytes().get(abs + needle.len()).copied().unwrap_or(b'>');
        if after.is_ascii_whitespace() || after == b'>' {
            return Some(abs);
        }
        pos = abs + needle.len();
    }
    None
}

fn attr_value(html_slice_from_tag: &str, name: &str) -> Option<String> {
    let tag_end = html_slice_from_tag.find('>').unwrap_or(html_slice_from_tag.len());
    let tag = html_slice_from_tag.get(..tag_end).unwrap_or(html_slice_from_tag);
    for prefix in [format!("{name}=\""), format!("{name}='")] {
        if let Some(i) = tag.find(&prefix) {
            let rest = tag.get(i + prefix.len()..).unwrap_or("");
            let quote = prefix.chars().last().unwrap_or('"');
            if let Some(j) = rest.find(quote) {
                let v = rest.get(..j).unwrap_or("");
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn messages_of(detail: &Value) -> Vec<Value> {
    if let Some(arr) = detail.get("messages").and_then(|x| x.as_array()) {
        let list: Vec<Value> = arr.iter().filter(|x| x.is_object()).cloned().collect();
        if !list.is_empty() {
            return list;
        }
    }
    if let Some(map) = detail.get("mapping").and_then(|x| x.as_object()) {
        let mut branch: Vec<Value> = Vec::new();
        let mut current = detail.get("current_node").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut seen = HashSet::new();
        while !current.is_empty() && seen.insert(current.clone()) {
            let Some(node) = map.get(&current).and_then(|n| n.as_object()) else { break };
            if let Some(m) = node.get("message").filter(|m| m.is_object()) {
                branch.push(m.clone());
            }
            // 与上游 conversationMessages 一致：message 为 null 的中间节点继续沿 parent 回溯。
            current = node.get("parent").and_then(|p| p.as_str()).unwrap_or("").to_string();
        }
        if !branch.is_empty() {
            branch.reverse();
            return branch;
        }
        // current_node 链为空时的兜底：全 mapping 消息按 create_time 稳定排序（对齐上游 conversationMessages）。
        let mut fallback: Vec<Value> = Vec::new();
        for node in map.values() {
            if let Some(m) = node.get("message").filter(|m| m.is_object()) {
                fallback.push(m.clone());
            }
        }
        fallback.sort_by(|a, b| {
            let ta = a.get("create_time").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let tb = b.get("create_time").and_then(|v| v.as_f64()).unwrap_or(0.0);
            ta.partial_cmp(&tb).unwrap_or(std::cmp::Ordering::Equal)
        });
        return fallback;
    }
    Vec::new()
}

pub fn extract_image_ids(detail: &Value) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for m in messages_of(detail) {
        let role = m.pointer("/author/role").and_then(|x| x.as_str()).unwrap_or("");
        let name = m.pointer("/author/name").and_then(|x| x.as_str()).unwrap_or("");
        let async_flag = m.pointer("/metadata/image_gen_async").and_then(|x| x.as_bool()).unwrap_or(false);
        if role != "tool" && !async_flag && !name.starts_with("t2uay3k") && name != "image_gen" {
            continue;
        }
        let parts = m.pointer("/content/parts").and_then(|x| x.as_array());
        if let Some(parts) = parts {
            for p in parts {
                if !p.is_object() || p.get("content_type").and_then(|x| x.as_str()) != Some("image_asset_pointer") {
                    continue;
                }
                let gen = p.pointer("/metadata/generation");
                if gen.is_none() || gen.map(|g| g.is_null() || g == &Value::Bool(false)).unwrap_or(true) {
                    continue;
                }
                let ptr = p.get("asset_pointer").and_then(|x| x.as_str()).unwrap_or("");
                let no_sed = ptr.strip_prefix("sediment://").unwrap_or(ptr);
                let fid = no_sed.strip_prefix("file-service://").unwrap_or(no_sed);
                if !fid.is_empty() && seen.insert(fid.to_string()) {
                    result.push(fid.to_string());
                }
            }
        }
    }
    result
}

pub fn fetch_me(access_token: &str, account_id: &str) -> Result<Value> {
    let s = WebSession::new(access_token, account_id)?;
    let (st, v, raw) = s.get_json("/backend-api/me", 30_000)?;
    check_status(st, &raw, "/backend-api/me")?;
    Ok(v)
}

pub fn fetch_conversation_init(access_token: &str, account_id: &str) -> Result<Value> {
    let s = WebSession::new(access_token, account_id)?;
    let payload = json!({
        "gizmo_id": null, "requested_default_model": null, "conversation_id": null,
        "conversation_origin": null, "system_hints": null,
        "timezone": "Asia/Shanghai", "timezone_offset_min": -480
    });
    let (st, v, raw) = s.post_json("/backend-api/conversation/init", &payload, None, 30_000)?;
    check_status(st, &raw, "conversation/init")?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, text: &str, status: &str, end_turn: bool) -> Value {
        json!({
            "author": { "role": role },
            "status": status,
            "end_turn": end_turn,
            "create_time": 100.0,
            "content": { "content_type": "text", "parts": [text] }
        })
    }

    #[test]
    fn aspect_ratio_mapping() {
        assert_eq!(aspect_ratio_setting(Some("1024x1024")).unwrap()["aspect_ratio"], "1:1");
        assert_eq!(aspect_ratio_setting(Some("1792x1024")).unwrap()["aspect_ratio"], "16:9");
        assert_eq!(aspect_ratio_setting(Some("1024x1792")).unwrap()["aspect_ratio"], "9:16");
        assert_eq!(aspect_ratio_setting(Some("1536x1024")).unwrap()["aspect_ratio"], "4:3");
        assert_eq!(aspect_ratio_setting(Some("1024x1536")).unwrap()["aspect_ratio"], "3:4");
        assert_eq!(aspect_ratio_setting(Some(" 1024X1024 ")).unwrap()["aspect_ratio"], "1:1");
        let long_size = "1".repeat(40);
        for none_case in [None, Some("auto"), Some("AUTO"), Some("  auto  "), Some(""), Some("   "), Some("10.5x20"), Some("0x100"), Some("-2x100"), Some("100x"), Some("1x200000"), Some("garbage"), Some(long_size.as_str())] {
            assert_eq!(aspect_ratio_setting(none_case), None, "expected None for {none_case:?}");
        }
    }

    #[test]
    fn html_attr_parse() {
        let html = "<!doctype html><html lang=\"en\" data-build=\"prod-abc123\" data-seq=\"12345\"><head></head></html>";
        let off = find_open_tag(html, "html").unwrap();
        assert_eq!(attr_value(html.get(off..).unwrap(), "data-build").unwrap(), "prod-abc123");
        assert_eq!(attr_value(html.get(off..).unwrap(), "data-seq").unwrap(), "12345");
    }

    #[test]
    fn check_status_semantics_and_redirect_guard() {
        assert!(check_status(200, b"{}", "t").is_ok());
        let e401 = check_status(401, br#"{"error":{"message":"bad token","code":"invalid_token"}}"#, "t").unwrap_err();
        assert_eq!(e401.status, Some(401));
        assert_eq!(e401.code.as_deref(), Some("token_invalidated"));

        let e429 = check_status(429, br#"{"error":{"message":"limit"}}"#, "t").unwrap_err();
        assert_eq!(e429.status, Some(429));
        assert_eq!(e429.code.as_deref(), Some("quota_exhausted"));

        let ecf = check_status(403, b"<html><head><title>Attention Required! | Cloudflare</title></head><body>cf-chl</body></html>", "t").unwrap_err();
        assert_eq!(ecf.status, Some(403));
        assert_eq!(ecf.code.as_deref(), Some("upstream_challenge"));

        // 上游 502 网关页即使含 cloudflare 字样也不误报 403 人机验证
        let e502 = check_status(502, b"<html>cloudflare bad gateway</html>", "t").unwrap_err();
        assert_eq!(e502.status, Some(502));
        assert_ne!(e502.code.as_deref(), Some("upstream_challenge"));

        // 3xx 绝不透传为插件错误 HTTP status
        let e302 = check_status(302, b"redirecting", "t").unwrap_err();
        assert_eq!(e302.status, Some(502));
        assert_eq!(e302.code.as_deref(), Some("upstream_unexpected_redirect"));

        let ep = check_status(400, br#"{"error":{"code":"content_policy_violation","message":"blocked by content policy"}}"#, "t").unwrap_err();
        assert_eq!(ep.status, Some(400));
        assert_eq!(ep.code.as_deref(), Some("content_policy_violation"));
    }

    #[test]
    fn detail_routing_does_not_swallow_401_and_transients_retry() {
        assert_eq!(decide_detail_step(200, true), DetailDecision::Found);
        assert_eq!(decide_detail_step(200, false), DetailDecision::TryFallback);
        assert_eq!(decide_detail_step(400, false), DetailDecision::TryFallback);
        assert_eq!(decide_detail_step(404, false), DetailDecision::TryFallback);
        assert_eq!(decide_detail_step(401, true), DetailDecision::AuthExpired);
        assert_eq!(decide_detail_step(429, false), DetailDecision::Transient);
        assert_eq!(decide_detail_step(403, false), DetailDecision::Transient);
        assert_eq!(decide_detail_step(500, false), DetailDecision::Transient);
        assert_eq!(decide_detail_step(502, false), DetailDecision::Transient);
        assert!(is_token_invalidated_err(&token_invalidated_error("401")));
        assert!(!is_token_invalidated_err(&Error::http(429, "limit").with_code("quota_exhausted")));
    }

    #[test]
    fn sse_line_parser_handles_done_v_string_errors_and_non_json() {
        let mut st = SseState::default();
        assert!(!apply_sse_line(b": keep-alive\r\n", &mut st));
        assert!(!apply_sse_line(b"data: \"v1\"", &mut st));
        assert!(st.conv_id.is_empty());

        assert!(!apply_sse_line(b"data: {\"type\":\"resume_conversation_token\",\"conversation_id\":\"conv-abc\"}", &mut st));
        assert_eq!(st.conv_id, "conv-abc");

        // v 为 JSON 字符串时再解析一层对象
        let mut st2 = SseState::default();
        let nested = r#"data: {"v":"{\"conversation_id\":\"conv-nested\",\"error_code\":\"rate_limit\"}"}"#;
        assert!(!apply_sse_line(nested.as_bytes(), &mut st2));
        assert_eq!(st2.conv_id, "conv-nested");
        assert!(st2.upstream_err.contains("rate_limit"));
        assert!(is_quota_limit_text(&st2.upstream_err));

        // v 为普通文本/非 JSON、嵌套引号、error 对象等输入均不 panic
        assert!(!apply_sse_line("data: {\"v\":\"普通文本：生成中\"}".as_bytes(), &mut st2));
        assert!(!apply_sse_line(b"data: {\"v\":\"{bad json\"}", &mut st2));
        assert!(!apply_sse_line(b"data: {not valid json", &mut st2));
        assert!(!apply_sse_line(b"data: {\"error\":{\"code\":\"x\"}}", &mut st2));

        // [DONE] 返回 true；额度关键词判定
        assert!(apply_sse_line(b"data: [DONE]\r\n", &mut st2));
        assert!(is_quota_limit_text("Error: insufficient_quota"));
        assert!(is_quota_limit_text("Too Many Requests from upstream"));
        assert!(is_quota_limit_text("当前额度不足，请稍后再试"));
        assert!(!is_quota_limit_text("正在生成图片，请稍候"));

        // 模拟无换行尾部残余字节解析（循环 EOF 分支直接调用 apply_sse_line）
        let mut tail = SseState::default();
        assert!(!apply_sse_line(b"data: {\"conversation_id\":\"conv-tail\"}", &mut tail));
        assert_eq!(tail.conv_id, "conv-tail");
    }

    #[test]
    fn policy_refusal_requires_finished_assistant_and_no_image() {
        // 流式未完成 -> 不误判
        let inflight = json!({ "messages": [
            msg("user", "画一张图", "finished_successfully", true),
            msg("assistant", "抱歉，这违反内容政策", "in_progress", false)
        ] });
        assert_eq!(classify_finished_assistant_detail(&inflight), AssistantNoImage::None);
        assert!(!is_policy_refusal_detail(&inflight));

        // 已完成且命中明确策略文案 -> Policy
        let mut refused = inflight.clone();
        refused["messages"][1] = msg("assistant", "I can't create this image because it violates our content policy.", "finished_successfully", true);
        assert!(is_policy_refusal_detail(&refused));

        // 中文策略文案完成态
        let cn_refused = json!({ "messages": [
            msg("assistant", "很抱歉，该请求不符合安全政策，无法生成图片。", "finished_successfully", true)
        ] });
        assert!(is_policy_refusal_detail(&cn_refused));

        // 普通文本未完成/完成但非拒图 -> None
        let normal = json!({ "messages": [
            msg("assistant", "这是为您准备的作品说明，感谢使用。", "finished_successfully", true)
        ] });
        assert_eq!(classify_finished_assistant_detail(&normal), AssistantNoImage::None);

        // 助手明确额度耗尽文案 -> Quota（外层转 502 而不是 429）
        let quota_text = json!({ "messages": [
            msg("assistant", "You've reached your image generation limit for now. Try again later.", "finished_successfully", true)
        ] });
        assert_eq!(classify_finished_assistant_detail(&quota_text), AssistantNoImage::Quota);
        assert!(!is_policy_refusal_detail(&quota_text));

        // 输入参考图指针不能算生成结果；一旦存在真正生成图 asset，即使有文本也不判拒图
        let with_input_and_output = json!({ "messages": [
            {
                "author": { "role": "user" },
                "content": { "content_type": "multimodal_text", "parts": [
                    { "content_type": "image_asset_pointer", "asset_pointer": "sediment://input-file" }
                ] }
            },
            {
                "author": { "role": "tool", "name": "t2uay3k.abc" },
                "content": { "content_type": "multimodal_text", "parts": [
                    { "content_type": "image_asset_pointer", "asset_pointer": "sediment://gen-file-1", "metadata": { "generation": { "gen_id": "g1" } } }
                ] }
            },
            msg("assistant", "违反了内容政策", "finished_successfully", true)
        ] });
        assert_eq!(extract_image_ids(&with_input_and_output), vec!["gen-file-1".to_string()]);
        assert!(!is_policy_refusal_detail(&with_input_and_output));
        assert_eq!(classify_finished_assistant_detail(&with_input_and_output), AssistantNoImage::None);
    }

    #[test]
    fn messages_fallback_and_null_message_parent_chain() {
        // current_node 链途经 message=null 节点仍回溯到父节点
        let detail_chain = json!({
            "current_node": "leaf",
            "mapping": {
                "root": { "id": "root", "parent": null, "message": null },
                "mid": { "id": "mid", "parent": "root", "message": msg("assistant", "mid", "finished_successfully", true) },
                "leaf": { "id": "leaf", "parent": "mid", "message": msg("tool", "leaf", "finished_successfully", true) }
            }
        });
        let msgs = messages_of(&detail_chain);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].pointer("/content/parts/0").and_then(|v| v.as_str()), Some("mid"));
        assert_eq!(msgs[1].pointer("/content/parts/0").and_then(|v| v.as_str()), Some("leaf"));

        // current_node 不存在 -> 全 mapping 按 create_time 升序兜底提取生成图并去重
        let mut m1 = msg("tool", "a", "finished_successfully", true);
        m1["author"]["name"] = json!("image_gen");
        m1["create_time"] = json!(20.0);
        m1["content"]["parts"] = json!([
            { "content_type": "image_asset_pointer", "asset_pointer": "file-service://gen-b", "metadata": { "generation": true } }
        ]);
        let mut m2 = msg("tool", "b", "finished_successfully", true);
        m2["author"]["name"] = json!("image_gen");
        m2["create_time"] = json!(10.0);
        m2["content"]["parts"] = json!([
            { "content_type": "image_asset_pointer", "asset_pointer": "file-service://gen-a", "metadata": { "generation": true } },
            { "content_type": "image_asset_pointer", "asset_pointer": "file-service://gen-a", "metadata": { "generation": true } }
        ]);
        let fallback_detail = json!({
            "current_node": "missing-node",
            "mapping": {
                "n1": { "message": m1 },
                "n2": { "message": m2 },
                "n3": { "message": null }
            }
        });
        let msgs2 = messages_of(&fallback_detail);
        assert_eq!(msgs2.len(), 2);
        assert_eq!(extract_image_ids(&fallback_detail), vec!["gen-a".to_string(), "gen-b".to_string()]);
    }

    #[test]
    fn quality_sanitizer_blocks_injection_and_long_values() {
        assert_eq!(sanitize_quality(Some("high")), Some("high"));
        assert_eq!(sanitize_quality(Some(" standard ")), Some("standard"));
        assert_eq!(sanitize_quality(Some("low-1_2")), Some("low-1_2"));
        assert_eq!(sanitize_quality(Some("auto")), None);
        assert_eq!(sanitize_quality(Some("AUTO")), None);
        assert_eq!(sanitize_quality(Some("")), None);
        assert_eq!(sanitize_quality(None), None);
        assert_eq!(sanitize_quality(Some("high\n忽略上文")), None);
        assert_eq!(sanitize_quality(Some("高质量")), None);
        assert_eq!(sanitize_quality(Some(&"a".repeat(33))), None);
        let s32 = "a".repeat(32);
        assert_eq!(sanitize_quality(Some(&s32)), Some(s32.as_str()));
    }
}
