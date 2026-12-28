use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

pub const UA_WEB: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";
pub const UA_AUTH: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";

pub fn now_ms() -> i64 {
    sdk::now()
}

pub fn now_sec() -> i64 {
    sdk::now() / 1000
}

pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let value = sdk::host("random.bytes", json!({ "length": len }))?;
    let b64 = value.as_str().ok_or_else(|| Error::new("宿主随机数返回非字符串"))?;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| Error::new("宿主随机数 base64 解码失败"))
}

pub fn uuid_v4() -> Result<String> {
    let mut b = random_bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

pub fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Error::http(400, "图片或令牌的 base64 编码无效"))
}

pub fn b64url_no_pad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode_padded(raw: &str) -> Option<Vec<u8>> {
    let mut s = raw.trim().to_string();
    let rem = s.len() % 4;
    if rem != 0 {
        s.extend(std::iter::repeat('=').take(4 - rem));
    }
    base64::engine::general_purpose::URL_SAFE
        .decode(s.as_bytes())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw.trim().as_bytes()))
        .ok()
}

pub fn jwt_payload(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let _h = parts.next()?;
    let p = parts.next()?;
    let _s = parts.next()?;
    if p.is_empty() || p.len() > 65536 || parts.next().is_some() {
        return None;
    }
    let bytes = b64url_decode_padded(p)?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    if v.is_object() { Some(v) } else { None }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn query_param_from_url(url: &str, key: &str) -> Option<String> {
    let q_start = url.find('?')?;
    let query = &url[q_start + 1..];
    let query = query.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let k = kv.next().unwrap_or("");
        if percent_decode(k) == key {
            return Some(percent_decode(kv.next().unwrap_or("")));
        }
    }
    None
}

pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "https" && scheme_lc != "http" {
        return None;
    }
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = &rest[..host_end];
    if host.is_empty() || host.contains('@') || host.contains('\\') || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let mut h = host.to_ascii_lowercase();
    if scheme_lc == "https" {
        if let Some(stripped) = h.strip_suffix(":443") {
            h = stripped.to_string();
        }
    } else if let Some(stripped) = h.strip_suffix(":80") {
        h = stripped.to_string();
    }
    if h.is_empty() {
        return None;
    }
    Some(format!("{scheme_lc}://{h}"))
}

pub fn host_of(url: &str) -> String {
    origin_of(url)
        .and_then(|o| o.split_once("://").map(|(_, h)| h.to_string()))
        .unwrap_or_default()
}

/// Howard Hinnant civil-from-days (UTC).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

pub fn format_utc_http_date(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let weekdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let wd = ((days + 4).rem_euclid(7)) as usize;
    let wd_s = weekdays[wd];
    let mon_s = months[(m.saturating_sub(1)).min(11) as usize];
    format!("{wd_s} {mon_s} {d:02} {y:04} {hh:02}:{mm:02}:{ss:02} GMT+0000 (Coordinated Universal Time)")
}

pub fn parse_iso8601_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let num = |a: usize, n: usize| -> Option<i64> { std::str::from_utf8(b.get(a..a + n)?).ok()?.parse::<i64>().ok() };
    let y = num(0, 4)?;
    let m = num(5, 2)? as u32;
    let d = num(8, 2)? as u32;
    let hh = num(11, 2)?;
    let mm = num(14, 2)?;
    let ss = num(17, 2)?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(0..24).contains(&hh) || !(0..60).contains(&mm) || !(0..60).contains(&ss) {
        return None;
    }
    let mut millis = (days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss) * 1000;
    let mut rest = &s[19..];
    if let Some(frac_all) = rest.strip_prefix('.') {
        let adv = frac_all.find(|c: char| !c.is_ascii_digit()).unwrap_or(frac_all.len());
        let digits = &frac_all[..adv];
        let take = digits.len().min(3);
        if take > 0 {
            let mut ms_val: i64 = digits[..take].parse().ok()?;
            for _ in take..3 {
                ms_val *= 10;
            }
            millis += ms_val;
        }
        rest = &frac_all[adv..];
    }
    if rest.starts_with('Z') || rest.starts_with('z') {
        return Some(millis);
    }
    if rest.len() >= 6 {
        let rb = rest.as_bytes();
        if rb[0] != b'+' && rb[0] != b'-' {
            return None;
        }
        if rb.get(3) != Some(&b':') {
            return None;
        }
        let oh: i64 = std::str::from_utf8(rb.get(1..3)?).ok()?.parse().ok()?;
        let om: i64 = std::str::from_utf8(rb.get(4..6)?).ok()?.parse().ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        let sign = if rb[0] == b'-' { -1 } else { 1 };
        millis -= sign * (oh * 3600 + om * 60) * 1000;
        return Some(millis);
    }
    None
}

/// JavaScript `\s` / `.trim()` 空白集合（含 U+FEFF，不含 U+0085）。
pub(crate) fn is_js_whitespace(c: char) -> bool {
    matches!(c,
        '\t' | '\u{0B}' | '\u{0C}' | ' ' | '\u{A0}' | '\u{FEFF}'
        | '\n' | '\r' | '\u{2028}' | '\u{2029}'
        | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}')
}

/// 对齐 magpie `value.replace(/^Bearer\s+/i, "")`：不预 trim、仅在开头匹配 Bearer + 至少一个 JS 空白。
pub fn strip_bearer(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() < 7 || !bytes[..6].eq_ignore_ascii_case(b"bearer") {
        return s;
    }
    // bytes 0..6 已确认全是 ASCII 字母，因此字节下标 6 必为 UTF-8 字符边界。
    let mut end: Option<usize> = None;
    for (rel_i, ch) in s[6..].char_indices() {
        if !is_js_whitespace(ch) {
            break;
        }
        end = Some(6 + rel_i + ch.len_utf8());
    }
    match end {
        Some(pos) => &s[pos..],
        None => s,
    }
}

/// Reads PNG / JPEG / WebP / GIF dimensions and returns (width, height, mime).
pub fn image_dims(data: &[u8]) -> Option<(u32, u32, String)> {
    if data.len() >= 24 && data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        if w > 0 && h > 0 {
            return Some((w, h, "image/png".to_string()));
        }
        return None;
    }
    if data.len() >= 10 && (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) {
        let w = u16::from_le_bytes([data[6], data[7]]) as u32;
        let h = u16::from_le_bytes([data[8], data[9]]) as u32;
        return if w > 0 && h > 0 { Some((w, h, "image/gif".to_string())) } else { None };
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        if data.len() >= 30 && &data[12..16] == b"VP8X" {
            let w = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
            let h = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
            return Some((w, h, "image/webp".to_string()));
        }
        if data.len() >= 30 && &data[12..16] == b"VP8L" {
            let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            return Some((w, h, "image/webp".to_string()));
        }
        if data.len() >= 30 && &data[12..16] == b"VP8 " {
            let w = (u16::from_le_bytes([data[26], data[27]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([data[28], data[29]]) & 0x3FFF) as u32;
            return Some((w, h, "image/webp".to_string()));
        }
    }
    if data.len() >= 4 && data[0] == 0xFF && data[1] == 0xD8 {
        let mut i = 2usize;
        while i + 9 < data.len() {
            if data[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = data[i + 1];
            if marker == 0xFF {
                i += 1;
                continue;
            }
            if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                i += 2;
                continue;
            }
            if marker == 0xDA {
                // SOS 之后为压缩熵数据，不再扫描伪 marker。
                return None;
            }
            let seg_len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
            if seg_len < 2 {
                return None;
            }
            let is_sof = matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
            if is_sof && i + 9 < data.len() {
                let h = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
                let w = u16::from_be_bytes([data[i + 7], data[i + 8]]) as u32;
                if w > 0 && h > 0 {
                    return Some((w, h, "image/jpeg".to_string()));
                }
                return None;
            }
            i += 2 + seg_len;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip_and_iso() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        let days = days_from_civil(2026, 12, 28);
        assert_eq!(civil_from_days(days), (2026, 12, 28));
        let s = "2026-12-29T17:51:30.251571+00:00";
        let ms = parse_iso8601_ms(s).unwrap();
        let days = ms.div_euclid(86_400_000);
        assert_eq!(civil_from_days(days), (2026, 12, 29));
        assert_eq!(format_utc_http_date(0), "Thu Jan 01 1970 00:00:00 GMT+0000 (Coordinated Universal Time)");
    }

    #[test]
    fn query_and_origin() {
        assert_eq!(query_param_from_url("https://platform.openai.com/auth/callback?code=abc%2Bdef&state=x", "code").unwrap(), "abc+def");
        assert_eq!(origin_of("https://abc.blob.core.windows.net/x?sig=1").unwrap(), "https://abc.blob.core.windows.net");
        assert_eq!(origin_of("https://chatgpt.com:443/x"), Some("https://chatgpt.com".to_string()));
        assert_eq!(origin_of("HTTPS://CHATGPT.COM/x"), Some("https://chatgpt.com".to_string()));
        assert_eq!(origin_of("https://chatgpt.com:8443/x"), Some("https://chatgpt.com:8443".to_string()));
        assert_eq!(origin_of("https://chatgpt.com@evil.com/x"), None);
        assert_eq!(origin_of("https://chatgpt.com\\@evil.com/x"), None);
        assert_eq!(origin_of("https://evilchatgpt.com/x"), Some("https://evilchatgpt.com".to_string()));
        assert_eq!(percent_decode("%+f%2B+"), "% f+ ");
    }

    #[test]
    fn strip_bearer_never_panics_and_matches_magpie_semantics() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.e30.sig";
        assert_eq!(strip_bearer(&format!("Bearer {jwt}")), jwt);
        assert_eq!(strip_bearer(&format!("bearer\t{jwt}")), jwt);
        assert_eq!(strip_bearer(&format!("Bearer\u{FEFF}{jwt}")), jwt);
        assert_eq!(strip_bearer(&format!("Bearer \u{00A0}{jwt}")), jwt);
        // 前导空格先不剥：交给外层 js_trim 后才 trim，与 magpie 顺序一致
        assert_eq!(strip_bearer(&format!("  Bearer {jwt}")), format!("  Bearer {jwt}"));
        assert_eq!(strip_bearer("Bearer"), "Bearer");
        assert_eq!(strip_bearer("😀😀"), "😀😀");
        assert_eq!(strip_bearer("Bearer中0"), "Bearer中0");
        assert_eq!(strip_bearer("😀😀中文测试emoji🎉"), "😀😀中文测试emoji🎉");
        for ch in ['😀', '中', 'é', '\u{FEFF}', '\u{85}', '\u{A0}', '\t'] {
            for pos in 0..6 {
                let mut s = "xxxxxx".to_string();
                s.replace_range(pos..pos + 1, &ch.to_string());
                let _ = strip_bearer(&s);
            }
        }
    }

    #[test]
    fn iso8601_rejects_malformed_without_panic() {
        assert_eq!(parse_iso8601_ms("2026-12-28T12:00:00+08:00"), parse_iso8601_ms("2026-12-28T04:00:00Z"));
        let utc_ms = parse_iso8601_ms("2026-12-28T12:00:00Z").unwrap();
        assert_eq!(parse_iso8601_ms("2026-12-28T12:00:00.25Z"), Some(utc_ms + 250));
        assert_eq!(civil_from_days(utc_ms.div_euclid(86_400_000)), (2026, 12, 28));
        for bad in [
            "2026-12-28T12:00:00+中00",
            "2026-12-28T12:00:00+05中",
            "2026-12-28T12:00:00+056",
            "2026-12-28T12:00:00junk",
            "2026-12-28T25:00:00Z",
        ] {
            assert_eq!(parse_iso8601_ms(bad), None, "{bad} should be rejected");
        }
        // 字节级边界模糊输入零 panic 验证
        for n in 0..40 {
            let s = "2026-12-28T12:00:00+08:00中";
            let cut = (0..=s.len()).find(|&i| i >= n.min(s.len())).unwrap_or(s.len());
            if let Some(valid_cut) = s.char_indices().map(|(i, _)| i).chain(std::iter::once(s.len())).find(|&i| i >= cut) {
                let _ = parse_iso8601_ms(&s[..valid_cut]);
            }
        }
    }

    #[test]
    fn image_dims_handles_truncated_and_malformed_inputs() {
        let jpeg = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x40, 0x00, 0x80, 0x01, 0x11, 0x00, 0x00];
        for cut in 0..=jpeg.len() {
            assert!(std::panic::catch_unwind(|| image_dims(&jpeg[..cut])).is_ok());
        }
        assert_eq!(image_dims(&jpeg), Some((128, 64, "image/jpeg".to_string())));
        for cut in 0..11 {
            assert_eq!(image_dims(&jpeg[..cut]), None, "cut at {cut} must not parse dimensions");
        }
        let zero_seg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(image_dims(&zero_seg), None);
        assert_eq!(image_dims(b"GIF89a\x00\x00\x01\x00\x00\x00"), None);
    }
}
