use agent2api_wasm_sdk::{self as sdk, http, Error, Result, Value};
use serde_json::{json, Value as JsonValue};
use std::collections::HashSet;

use crate::http as net;
use crate::{pow, turnstile, util};

pub const BASE: &str = "https://chatgpt.com";
pub const DEFAULT_VERSION: &str = "5750d92c02e7d1b6aa2ea1ffdb1c1fb376272952";
const SCRIPT_SOURCE: &str = "https://chatgpt.com/backend-api/sentinel/sdk.js";

#[derive(Clone)]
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

fn check_status(status: u16, body: &[u8], context: &str) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let (code, msg) = net::extract_error_detail(body);
    let raw_lc = String::from_utf8_lossy(body).to_lowercase();
    if status == 401 {
        return Err(Error::http(401, format!("ChatGPT 登录态已失效（401）{ }", if msg.is_empty() { String::new() } else { format!("：{msg}") })).with_code("token_invalidated"));
    }
    if status == 429 || raw_lc.contains("insufficient_quota") || (raw_lc.contains("quota") && raw_lc.contains("image")) {
        return Err(Error::http(429, format!("ChatGPT 生图额度已用完或触发限流（{context}）：{msg}{code}")).with_code("quota_exhausted"));
    }
    if code.contains("policy") || msg.to_lowercase().contains("content policy") || raw_lc.contains("safety policy") || raw_lc.contains("content_policy") {
        return Err(Error::http(400, format!("内容策略拒绝：{msg}")).with_code("content_policy_violation"));
    }
    if code == "cloudflare_challenge" || (status == 403 && String::from_utf8_lossy(body).contains("<html")) {
        return Err(Error::http(403, format!("ChatGPT 网页端返回访问验证/拦截页（{context}），请检查该账号绑定的代理出口质量后重试")).with_code("upstream_challenge"));
    }
    Err(Error::http(status, format!("上游接口 {context} 返回 HTTP {status}{}", if msg.is_empty() { String::new() } else { format!("：{msg}") })))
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
        headers["Content-Type"] = JsonValue::String("application/json".into());
        let bytes = serde_json::to_vec(payload).map_err(|_| Error::new("请求 JSON 序列化失败"))?;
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
            if let Some(db) = attr_value(&html[html_open..], "data-build") {
                self.version = db;
            } else if let Some(db) = attr_value(&html[html_open..], "data-client-build-revision") {
                self.version = db;
            }
            if let Some(seq) = attr_value(&html[html_open..], "data-seq") {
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

        let prep_token = prep.get("prepare_token").cloned().unwrap_or(Value::Null);
        let try_finalize = |t_turn: &str| -> Result<(u16, Value, Vec<u8>)> {
            self.post_json(
                "/backend-api/sentinel/chat-requirements/finalize",
                &json!({
                    "prepare_token": prep_token,
                    "proof_token": proof,
                    "turnstile_token": t_turn,
                }),
                None,
                30_000,
            )
        };

        let (mut fst, mut fin, mut fraw) = try_finalize(&ts)?;
        let mut token = fin.get("token").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if !(200..300).contains(&fst) || token.is_empty() {
            if !ts.is_empty() {
                let (s2, f2, r2) = try_finalize("")?;
                let t2 = f2.get("token").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if (200..300).contains(&s2) && !t2.is_empty() {
                    fst = s2;
                    fin = f2;
                    fraw = r2;
                    token = t2;
                    ts = String::new();
                }
            }
        }
        check_status(fst, &fraw, "chat-requirements/finalize")?;
        if token.is_empty() {
            return Err(Error::http(502, "chat-requirements finalize 未返回有效 token").with_code("no_sentinel_token"));
        }
        let _ = fin;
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
            "Content-Type": img.mime,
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
        let p1 = format!("/backend-api/conversations/{id}?num_turns=10&include_has_versions=true");
        let (s1, v1, _) = self.get_json(&p1, 30_000)?;
        if (200..300).contains(&s1) && !v1.is_null() {
            return Ok(Some(v1));
        }
        let p2 = format!("/backend-api/conversation/{id}?include_model_switcher_metadata=false");
        let (s2, v2, _) = self.get_json(&p2, 30_000)?;
        if (200..300).contains(&s2) && !v2.is_null() {
            return Ok(Some(v2));
        }
        Ok(None)
    }

    pub fn generate_one(&self, prompt: &str, size: Option<&str>, quality: Option<&str>, refs: &[RefImage]) -> Result<Vec<u8>> {
        // 每次生成前刷新 build 与 sentinel（与上游当前协议保持一致）
        let mut session = WebSession::new(&self.token, &self.account_id)?;
        session.bootstrap()?;
        session.chat_requirements()?;

        let mut parts: Vec<Value> = Vec::new();
        let mut attachments: Vec<Value> = Vec::new();
        for img in refs {
            let (file_id, lib_id) = session.upload(img)?;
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
        if let Some(q) = quality {
            let q = q.trim();
            if !q.is_empty() && q != "auto" {
                final_prompt.push_str(&format!("\n\n输出图片质量为 {q}。"));
            }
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
        let (pst, pdata, praw) = session.post_json("/backend-api/f/conversation/prepare", &prep_body, Some(&prepare_extra), 60_000)?;
        if pst == 400 || pst == 422 {
            return Err(Error::http(422, format!("上游会话预检参数被拒绝（HTTP {pst}）")).with_code("upstream_prepare_rejected"));
        }
        check_status(pst, &praw, "conversation/prepare")?;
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
        let mut headers = session.headers("/backend-api/f/conversation", Some(&extra));
        headers["Content-Type"] = JsonValue::String("application/json".into());
        let body_bytes = serde_json::to_vec(&payload).map_err(|_| Error::new("对话载荷序列化失败"))?;
        let mut resp = http::open_raw_timeout("POST", &format!("{BASE}/backend-api/f/conversation"), headers, Some(&body_bytes), 300_000)
            .map_err(|e| Error::http(502, format!("发起生图请求传输失败：{}", e.message.chars().take(150).collect::<String>())).with_code("conversation_transport_error"))?;

        if !(200..300).contains(&resp.status) {
            let st = resp.status;
            let b = resp.bytes(4 * 1024 * 1024).unwrap_or_default();
            return Err(check_status(st, &b, "/backend-api/f/conversation").unwrap_err());
        }

        let mut conv_id = String::new();
        let mut upstream_err = String::new();
        let mut pending = Vec::new();
        let mut done = false;
        let mut total_read = 0usize;

        while !done {
            let chunk = resp.read().map_err(|e| Error::http(502, format!("读取生图流中断：{}", e.message)))?;
            let Some(bytes) = chunk else { break };
            total_read += bytes.len();
            if total_read > 32 * 1024 * 1024 {
                break;
            }
            pending.extend_from_slice(&bytes);
            while let Some(nl) = pending.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = pending.drain(..=nl).collect();
                let line = String::from_utf8_lossy(&line_bytes);
                let line = line.trim_end_matches(['\r', '\n']);
                let Some(rest) = line.strip_prefix("data:") else { continue };
                let val = rest.trim();
                if val == "[DONE]" {
                    done = true;
                    break;
                }
                if let Ok(ev) = serde_json::from_str::<Value>(val) {
                    if let Some(obj) = ev.as_object() {
                        if let Some(cid) = obj.get("conversation_id").and_then(|x| x.as_str()) {
                            if !cid.is_empty() { conv_id = cid.to_string(); }
                        }
                        if let Some(vo) = obj.get("v").and_then(|x| x.as_object()) {
                            if let Some(cid) = vo.get("conversation_id").and_then(|x| x.as_str()) {
                                if !cid.is_empty() { conv_id = cid.to_string(); }
                            }
                        }
                        if let Some(err) = obj.get("error").filter(|x| !x.is_null()) {
                            upstream_err = err.to_string().chars().take(160).collect();
                        }
                        if let Some(err) = obj.get("error_code").filter(|x| !x.is_null()) {
                            upstream_err = err.to_string().chars().take(160).collect();
                        }
                    }
                }
            }
        }

        if conv_id.is_empty() {
            return Err(Error::http(502, format!("上游对话流未返回会话 ID（{upstream_err}）")).with_code("no_conversation_id"));
        }

        let start = util::now_ms();
        let timeout_ms: i64 = 240_000;
        let mut waited_initial = false;
        let mut found_ids: Vec<String> = Vec::new();
        while util::now_ms() - start < timeout_ms {
            if !waited_initial {
                sdk::sleep(8_000)?;
                waited_initial = true;
            } else {
                sdk::sleep(4_000)?;
            }
            let detail = match session.conversation_detail(&conv_id) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            let ids = extract_image_ids(&detail);
            if !ids.is_empty() {
                found_ids = ids;
                break;
            }
        }

        if found_ids.is_empty() {
            return Err(Error::http(504, "等待 ChatGPT 网页生图结果超时（240 秒）。若是内容策略限制，请调整提示词后重试").with_code("image_poll_timeout"));
        }

        self.download_image(&session, &conv_id, &found_ids[0])
    }

    fn download_image(&self, session: &WebSession, conv_id: &str, file_id: &str) -> Result<Vec<u8>> {
        let path = format!("/backend-api/files/download/{file_id}?download_intent=false&inline=true&conversation_id={conv_id}");
        let (st, meta, raw) = session.get_json(&path, 30_000)?;
        check_status(st, &raw, "files/download meta")?;
        let download_url = meta.get("download_url").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if download_url.is_empty() {
            return Err(Error::http(502, "上游返回的 download_url 为空").with_code("download_url_missing"));
        }
        let mut h = json!({
            "User-Agent": util::UA_WEB,
            "Referer": format!("{BASE}/library"),
        });
        if util::origin_of(&download_url).as_deref() == Some(BASE) {
            h["Authorization"] = JsonValue::String(format!("Bearer {}", self.token));
        }
        let dl = net::request("GET", &download_url, h, None, 90_000, 32 * 1024 * 1024, None, false)?;
        if !(200..300).contains(&dl.status) {
            return Err(Error::http(502, format!("下载生成的图片失败（HTTP {}）", dl.status)).with_code("image_download_failed"));
        }
        if dl.body.len() < 32 {
            return Err(Error::http(502, "下载到的图片内容为空或损坏").with_code("image_download_empty"));
        }
        Ok(dl.body)
    }
}

pub fn aspect_ratio_setting(size: Option<&str>) -> Option<Value> {
    let s = size?.trim().to_ascii_lowercase();
    if s == "auto" || s.is_empty() {
        return Some(json!({ "aspect_ratio": "1:1", "image_count": 1 }));
    }
    let (w, h) = s.split_once('x')?;
    let wv: f64 = w.trim().parse().ok()?;
    let hv: f64 = h.trim().parse().ok()?;
    if wv <= 0.0 || hv <= 0.0 {
        return None;
    }
    let ratio = wv / hv;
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

fn find_open_tag(html: &str, tag: &str) -> Option<usize> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("<{tag}");
    let mut pos = 0;
    while let Some(idx) = lower[pos..].find(&needle) {
        let abs = pos + idx;
        let after = html.as_bytes().get(abs + needle.len()).copied().unwrap_or(b'>');
        if after.is_ascii_whitespace() || after == b'>' {
            let close_rel = html[abs..].find('>')?;
            let end = abs + close_rel + 1;
            // 返回仅含标签本身的子串起点调用方配合 attr_value_in_tag 更准，这里直接截到 '>'
            let _ = end;
            return Some(abs);
        }
        pos = abs + needle.len();
    }
    None
}

fn attr_value(html_slice_from_tag: &str, name: &str) -> Option<String> {
    let tag_end = html_slice_from_tag.find('>').unwrap_or(html_slice_from_tag.len());
    let tag = &html_slice_from_tag[..tag_end];
    for prefix in [format!("{name}=\""), format!("{name}='")] {
        if let Some(i) = tag.find(&prefix) {
            let rest = &tag[i + prefix.len()..];
            let quote = prefix.chars().last().unwrap();
            if let Some(j) = rest.find(quote) {
                let v = &rest[..j];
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
    let mapping = detail.get("mapping").and_then(|x| x.as_object());
    if let Some(map) = mapping {
        let mut branch: Vec<Value> = Vec::new();
        let mut current = detail.get("current_node").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut seen = HashSet::new();
        while !current.is_empty() && seen.insert(current.clone()) {
            let node = map.get(&current);
            if let Some(m) = node.and_then(|n| n.get("message")).filter(|m| m.is_object()) {
                branch.push(m.clone());
            } else {
                break;
            }
            current = node.and_then(|n| n.get("parent")).and_then(|p| p.as_str()).unwrap_or("").to_string();
        }
        if !branch.is_empty() {
            branch.reverse();
            return branch;
        }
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
                let fid = ptr.strip_prefix("sediment://").unwrap_or(ptr).strip_prefix("file-service://").unwrap_or_else(|| ptr.strip_prefix("sediment://").unwrap_or(ptr));
                let fid = fid.strip_prefix("file-service://").unwrap_or(fid);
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

    #[test]
    fn aspect_ratio_mapping() {
        assert_eq!(aspect_ratio_setting(Some("1024x1024")).unwrap()["aspect_ratio"], "1:1");
        assert_eq!(aspect_ratio_setting(Some("1792x1024")).unwrap()["aspect_ratio"], "16:9");
        assert_eq!(aspect_ratio_setting(Some("1024x1792")).unwrap()["aspect_ratio"], "9:16");
        assert_eq!(aspect_ratio_setting(Some("1536x1024")).unwrap()["aspect_ratio"], "4:3");
        assert_eq!(aspect_ratio_setting(Some("1024x1536")).unwrap()["aspect_ratio"], "3:4");
    }

    #[test]
    fn html_attr_parse() {
        let html = "<!doctype html><html lang=\"en\" data-build=\"prod-abc123\" data-seq=\"12345\"><head></head></html>";
        let off = find_open_tag(html, "html").unwrap();
        assert_eq!(attr_value(&html[off..], "data-build").unwrap(), "prod-abc123");
        assert_eq!(attr_value(&html[off..], "data-seq").unwrap(), "12345");
    }
}
