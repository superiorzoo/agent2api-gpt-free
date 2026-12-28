use agent2api_wasm_sdk::{images::Resource, json, Error, Result, Value};

use crate::webapi::RefImage;
use crate::{account, models, util, webapi};

fn read_public_resource(url: &str) -> Result<Vec<u8>> {
    let res = Resource::fetch_public(url).map_err(|e| {
        let short: String = e.message.chars().take(120).collect();
        Error::http(400, format!("远程参考图拉取失败（仅支持可公网直连的 HTTPS 图片，且不会携带账号凭证）：{short}"))
            .with_code("reference_fetch_failed")
    })?;
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let chunk = res.read(offset)?;
        let len = chunk.len();
        if len == 0 {
            break;
        }
        out.extend_from_slice(&chunk);
        offset += len;
        if out.len() > 20 * 1024 * 1024 || len < 64 * 1024 {
            break;
        }
    }
    let _ = res.remove();
    Ok(out)
}

fn decode_reference_url(raw: &str, index: usize) -> Result<RefImage> {
    let val = raw.trim();
    let bytes = if let Some(rest) = val.strip_prefix("data:") {
        let Some((_meta, b64)) = rest.split_once(";base64,") else {
            return Err(Error::http(400, "参考图 data URL 缺少 base64 标记").with_code("invalid_image_input"));
        };
        util::b64_decode(b64).map_err(|_| Error::http(400, "参考图 base64 内容无效").with_code("invalid_image_input"))?
    } else if val.starts_with("https://") {
        read_public_resource(val)?
    } else {
        return Err(Error::http(400, "参考图请使用 HTTPS 公网链接或内联 data URL（不要传未上传的文件路径）").with_code("invalid_image_input"));
    };

    if bytes.is_empty() || bytes.len() > 20 * 1024 * 1024 {
        return Err(Error::http(400, "参考图为空或超过 20 MiB 限制").with_code("invalid_image_input"));
    }
    let Some((w, h, mime)) = util::image_dims(&bytes) else {
        return Err(Error::http(400, format!("第 {} 张参考图格式不受支持（支持 PNG / JPEG / WebP / GIF）", index + 1)).with_code("invalid_image_input"));
    };
    let ext = match mime.as_str() {
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => "png",
    };
    Ok(RefImage {
        bytes,
        mime,
        filename: format!("reference-{}.{ext}", index + 1),
        width: w,
        height: h,
    })
}

fn collect_references(body: &Value) -> Result<Vec<RefImage>> {
    let mut raws: Vec<&str> = Vec::new();
    if let Some(arr) = body.get("images").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                raws.push(s);
            } else if let Some(s) = item.get("image_url").and_then(|u| u.as_str()) {
                raws.push(s);
            }
        }
    }
    if raws.is_empty() {
        if let Some(arr) = body.get("image").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    raws.push(s);
                } else if let Some(s) = item.get("image_url").and_then(|u| u.as_str()) {
                    raws.push(s);
                }
            }
        } else if let Some(s) = body.get("image_url").and_then(|v| v.as_str()) {
            raws.push(s);
        }
    }
    if raws.len() > 10 {
        return Err(Error::http(400, "单次改图最多支持 10 张参考图").with_code("too_many_images"));
    }
    raws.iter().enumerate().map(|(i, r)| decode_reference_url(r, i)).collect()
}

pub fn generate(params: &Value, edit: bool) -> Result<Value> {
    let body = &params["body"];
    let model = body.get("model").and_then(|v| v.as_str()).unwrap_or(models::IMAGE_MODEL);
    if !models::is_supported_model(model) {
        return Err(Error::http(400, format!("不支持的生图模型 {model}；本插件仅支持 {}（ChatGPT 免费网页生图）", models::IMAGE_MODEL)).with_code("model_not_supported"));
    }
    let prompt = body.get("prompt").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if prompt.is_empty() || prompt.chars().count() > 32_000 {
        return Err(Error::http(400, "prompt 不能为空且长度不能超过 32,000 字符").with_code("invalid_prompt"));
    }
    let n = body.get("n").and_then(|v| v.as_u64()).unwrap_or(1);
    if !(1..=4).contains(&n) {
        return Err(Error::http(400, "n 必须在 1 到 4 之间").with_code("invalid_n"));
    }
    let size = body.get("size").and_then(|v| v.as_str());
    let quality = body.get("quality").and_then(|v| v.as_str());

    let refs = collect_references(body)?;
    if edit && refs.is_empty() {
        return Err(Error::http(400, "图片编辑（images/edits）至少需要 1 张参考图").with_code("missing_reference_image"));
    }

    let mut items: Vec<Value> = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let mut token = account::ensure_token(false)?;
        let mut session = webapi::WebSession::new(&token, &account_account_id())?;
        let bytes = match session.generate_one(prompt, size, quality, &refs) {
            Ok(b) => b,
            Err(e) if e.code.as_deref() == Some("token_invalidated") || e.status == Some(401) => {
                // 宿主账号上下文内 401：先按规则强制续期一次再重试一次
                token = account::ensure_token(true)?;
                session = webapi::WebSession::new(&token, &account_account_id())?;
                session.generate_one(prompt, size, quality, &refs)?
            }
            Err(e) => return Err(e),
        };
        let Some((_, _, mime)) = util::image_dims(&bytes) else {
            return Err(Error::http(502, "上游下载的图片数据不是可识别的图片格式").with_code("invalid_image_output"));
        };
        let r = Resource::create(&mime)?;
        r.append(&bytes)?;
        let mut entry = r.image_result()?;
        entry["revised_prompt"] = json!(prompt);
        items.push(entry);
    }

    Ok(json!({
        "created": util::now_sec(),
        "data": items
    }))
}

fn account_account_id() -> String {
    agent2api_wasm_sdk::account()
        .ok()
        .map(|a| a["secret"]["chatgptAccountId"].as_str().unwrap_or("").to_string())
        .unwrap_or_default()
}
