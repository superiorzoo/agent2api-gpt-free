//! ChatGPT 双 PoW 算法：
//! 1. 登录 Sentinel PoW（FNV-1a 32 十六进制前缀比较，`gAAAAAB...~S`），源自 `sentinel.py`（MIT）。
//! 2. 网页对话 Sentinel PoW（SHA3-512 字节前缀比较，`gAAAAAB...`），源自 chatgpt2api `pow.go` / magpie `web_pow.py`（MIT）。

use agent2api_wasm_sdk::{Error, Result, Value};
use serde_json::json;
use sha3::{Digest, Sha3_512};

use crate::util::{self, b64_encode};

const ERROR_PREFIX: &str = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D";
const LOGIN_SDK: &str = "https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js";

pub fn fnv1a32_hex(bytes: &[u8]) -> String {
    let mut h: u32 = 2166136261;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h ^= h >> 16;
    h = h.wrapping_mul(2246822507);
    h ^= h >> 13;
    h = h.wrapping_mul(3266489909);
    h ^= h >> 16;
    format!("{h:08x}")
}

fn random_f64_from_seed(seed_bytes: &[u8]) -> f64 {
    let mut v: u64 = 0xcbf29ce484222325;
    for &b in seed_bytes {
        v ^= b as u64;
        v = v.wrapping_mul(0x100000001b3);
    }
    ((v >> 11) & ((1u64 << 53) - 1)) as f64 / (1u64 << 53) as f64
}

struct Template {
    s1: String,
    s2: String,
    s3: String,
}

impl Template {
    fn new(config: &[Value]) -> Self {
        let head = serde_json::to_string(&Value::Array(config.get(..3).unwrap_or(&[]).to_vec())).unwrap_or_default();
        let mid = serde_json::to_string(&Value::Array(config.get(4..9).unwrap_or(&[]).to_vec())).unwrap_or_default();
        let tail = serde_json::to_string(&Value::Array(config.get(10..).unwrap_or(&[]).to_vec())).unwrap_or_default();
        let head_body = head.strip_suffix(']').unwrap_or(&head);
        let mid_body = mid.strip_prefix('[').unwrap_or(&mid).strip_suffix(']').unwrap_or_else(|| mid.strip_prefix('[').unwrap_or(&mid));
        let tail_body = tail.strip_prefix('[').unwrap_or(&tail);
        Self {
            s1: format!("{head_body},"),
            s2: format!(",{mid_body},"),
            s3: format!(",{tail_body}"),
        }
    }
}

impl Template {
    fn payload(&self, i: u64, second: u64) -> String {
        let mut s = String::with_capacity(self.s1.len() + self.s2.len() + self.s3.len() + 24);
        s.push_str(&self.s1);
        s.push_str(&i.to_string());
        s.push_str(&self.s2);
        s.push_str(&second.to_string());
        s.push_str(&self.s3);
        s
    }
}

fn login_config(ua: &str) -> Result<Vec<Value>> {
    let r = util::random_bytes(32)?;
    let now = util::now_ms();
    let perf_now = 1000.0 + random_f64_from_seed(r.get(..8).unwrap_or(&r)) * 49000.0;
    let r1 = random_f64_from_seed(r.get(8..16).unwrap_or(&r));
    let nav_props = ["vendorSub-undefined", "plugins-undefined", "mimeTypes-undefined", "hardwareConcurrency-undefined"];
    let doc_props = ["location", "implementation", "URL", "documentURI", "compatMode"];
    let obj_props = ["Object", "Function", "Array", "Number", "parseFloat", "undefined"];
    let cores = [4u32, 8, 12, 16];
    let pick = |salt: usize, len: usize| (util::sha256_hex(&[r.as_slice(), &[salt as u8]].concat()).as_bytes()[0] as usize) % len;
    Ok(vec![
        json!("1920x1080"),
        json!(util::format_utc_http_date(now)),
        json!(4294705152u64),
        json!(0.5),
        json!(ua),
        json!(LOGIN_SDK),
        Value::Null,
        Value::Null,
        json!("en-US"),
        json!(0.25 + r1 * 0.5),
        json!(nav_props[pick(1, nav_props.len())]),
        json!(doc_props[pick(2, doc_props.len())]),
        json!(obj_props[pick(3, obj_props.len())]),
        json!(perf_now),
        json!(util::uuid_v4()?),
        json!(""),
        json!(cores[pick(4, cores.len())]),
        json!(now as f64 - perf_now),
    ])
}

fn login_req_token(ua: &str) -> Result<String> {
    let mut c = login_config(ua)?;
    c[3] = json!(1);
    c[9] = json!(20);
    let raw = serde_json::to_vec(&Value::Array(c)).map_err(|_| Error::new("序列化 sentinel 配置失败"))?;
    Ok(format!("gAAAAAC{}", b64_encode(&raw)))
}

pub fn build_login_sentinel_tokens(ua: &str, _did: &str, _flow: &str, seed: Option<&str>, difficulty: Option<&str>) -> Result<String> {
    // 返回 p 字段（proof 或 requirements token）；由调用方组装完整 header。
    if let (Some(seed), Some(diff)) = (seed, difficulty) {
        if !seed.is_empty() {
            let config = login_config(ua)?;
            let tpl = Template::new(&config);
            for i in 0..500_000u64 {
                let elapsed = (i / 2000) + 5;
                let payload = tpl.payload(i, elapsed);
                let enc = b64_encode(payload.as_bytes());
                let mut input = Vec::with_capacity(seed.len() + enc.len());
                input.extend_from_slice(seed.as_bytes());
                input.extend_from_slice(enc.as_bytes());
                let hex = fnv1a32_hex(&input);
                let prefix = hex.get(..diff.len().min(hex.len())).unwrap_or(&hex);
                if diff.len() <= hex.len() && prefix <= diff {
                    return Ok(format!("gAAAAAB{enc}~S"));
                }
            }
            return Ok(format!("gAAAAAB{ERROR_PREFIX}{}", b64_encode(b"\"null\"")));
        }
    }
    login_req_token(ua)
}

pub fn build_login_req_p(ua: &str) -> Result<String> {
    login_req_token(ua)
}

const NAV_KEYS: &[&str] = &[
    "registerProtocolHandler−function registerProtocolHandler() { [native code] }", "storage−[object StorageManager]", "locks−[object LockManager]", "appCodeName−Mozilla", "permissions−[object Permissions]", "share−function share() { [native code] }", "webdriver−false", "managed−[object NavigatorManagedData]", "canShare−function canShare() { [native code] }", "vendor−Google Inc.", "mediaDevices−[object MediaDevices]", "vibrate−function vibrate() { [native code] }", "storageBuckets−[object StorageBucketManager]", "mediaCapabilities−[object MediaCapabilities]", "cookieEnabled−true", "virtualKeyboard−[object VirtualKeyboard]", "product−Gecko", "presentation−[object Presentation]", "onLine−true", "mimeTypes−[object MimeTypeArray]", "credentials−[object CredentialsContainer]", "serviceWorker−[object ServiceWorkerContainer]", "keyboard−[object Keyboard]", "gpu−[object GPU]", "doNotTrack", "serial−[object Serial]", "pdfViewerEnabled−true", "language−zh-CN", "geolocation−[object Geolocation]", "userAgentData−[object NavigatorUAData]", "getUserMedia−function getUserMedia() { [native code] }", "sendBeacon−function sendBeacon() { [native code] }", "hardwareConcurrency−32", "windowControlsOverlay−[object WindowControlsOverlay]",
];

const WINDOW_KEYS: &[&str] = &[
    "0", "window", "self", "document", "name", "location", "customElements", "history", "navigation", "innerWidth", "innerHeight", "scrollX", "scrollY", "visualViewport", "screenX", "screenY", "outerWidth", "outerHeight", "devicePixelRatio", "screen", "chrome", "navigator", "onresize", "performance", "crypto", "indexedDB", "sessionStorage", "localStorage", "scheduler", "alert", "atob", "btoa", "fetch", "matchMedia", "postMessage", "queueMicrotask", "requestAnimationFrame", "setInterval", "setTimeout", "caches", "__NEXT_DATA__", "__BUILD_MANIFEST", "__NEXT_PRELOADREADY",
];

const DOC_KEYS: &[&str] = &["__reactContainer$fzelfjyxej8", "_reactListening5dehydibo78", "location"];

fn web_config(ua: &str, script_source: &str, data_build: &str) -> Result<Vec<Value>> {
    let r = util::random_bytes(24)?;
    let now = util::now_ms();
    let est_ms = now - 5 * 3600 * 1000;
    let mut time_str = util::format_utc_http_date(est_ms);
    if let Some(idx) = time_str.find(" GMT+0000") {
        time_str.truncate(idx);
        time_str.push_str(" GMT-0500 (Eastern Standard Time)");
    }
    let pick = |offset: usize, len: usize| (r.get(offset).copied().unwrap_or(0) as usize) % len;
    let cores = [8u32, 16, 24, 32];
    let screens = [3000u32, 2340, 4000, 6000];
    let elapsed = 12345.0 + (r.get(20).copied().unwrap_or(0) as f64) * 10.0;
    Ok(vec![
        json!(screens[pick(0, screens.len())]),
        json!(time_str),
        json!(4294705152u64),
        json!(1),
        json!(ua),
        json!(script_source),
        json!(data_build),
        json!("en-US"),
        json!("en-US,es-US,en,es"),
        json!(random_f64_from_seed(r.get(..8).unwrap_or(&r))),
        json!(NAV_KEYS[pick(1, NAV_KEYS.len())]),
        json!(DOC_KEYS[pick(2, DOC_KEYS.len())]),
        json!(WINDOW_KEYS[pick(3, WINDOW_KEYS.len())]),
        json!(elapsed),
        json!(util::uuid_v4()?),
        json!(""),
        json!(cores[pick(4, cores.len())]),
        json!((now as f64) - elapsed),
        json!(0), json!(0), json!(0), json!(0), json!(0), json!(0), json!(0),
    ])
}

pub fn build_web_p_token(ua: &str, script_source: &str, data_build: &str) -> Result<String> {
    let c = web_config(ua, script_source, data_build)?;
    let raw = serde_json::to_vec(&Value::Array(c)).map_err(|_| Error::new("序列化 web sentinel 配置失败"))?;
    Ok(format!("gAAAAAC{}", b64_encode(&raw)))
}

pub fn build_web_proof_token(seed: &str, difficulty: &str, ua: &str, script_source: &str, data_build: &str) -> Result<String> {
    let target = hex_to_bytes(difficulty).ok_or_else(|| Error::http(502, "上游 PoW difficulty 格式无效").with_code("invalid_pow_difficulty"))?;
    let config = web_config(ua, script_source, data_build)?;
    let tpl = Template::new(&config);
    for nonce in 0..500_000u64 {
        let payload = tpl.payload(nonce, nonce >> 1);
        let enc = b64_encode(payload.as_bytes());
        let mut hasher = Sha3_512::new();
        hasher.update(seed.as_bytes());
        hasher.update(enc.as_bytes());
        let digest = hasher.finalize();
        let digest_bytes: &[u8] = &digest;
        if digest_bytes.get(..target.len()).map(|p| p.cmp(target.as_slice())) != Some(std::cmp::Ordering::Greater) {
            return Ok(format!("gAAAAAB{enc}"));
        }
    }
    Err(Error::http(503, "网页 PoW 在限定次数内未找到解，请重试").with_code("pow_failed"))
}

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    let t = s.trim();
    let bytes = t.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 || bytes.len() > 128 {
        return None;
    }
    // 直接按字节两两解析，绝不按字节下标切 &str（上游 difficulty 含多字节 UTF-8 时不 panic）。
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_matches_serde_json() {
        let config: Vec<Value> = (0..25).map(|i| json!(format!("v{i}"))).collect();
        let mut c2 = config.clone();
        c2[3] = json!(123);
        c2[9] = json!(45);
        let expected = serde_json::to_string(&Value::Array(c2)).unwrap();
        let tpl = Template::new(&config);
        assert_eq!(tpl.payload(123, 45), expected);
    }

    #[test]
    fn login_pow_vector_and_web_pow() {
        assert_eq!(fnv1a32_hex(b""), "ab3e7c0b");
        assert_eq!(fnv1a32_hex(b"a"), "1a80b1b3");
        // 固定配置模板验证 FNV 搜索逻辑（不依赖宿主 random.bytes）
        let mut config: Vec<Value> = (0..18).map(|i| json!(i)).collect();
        config[0] = json!("1920x1080");
        config[5] = json!(LOGIN_SDK);
        config[6] = Value::Null;
        config[7] = Value::Null;
        config[10] = json!("vendorSub-undefined");
        config[11] = json!("location");
        config[12] = json!("Object");
        config[15] = json!("");
        let tpl = Template::new(&config);
        let mut found = None;
        for i in 0..50_000u64 {
            let payload = tpl.payload(i, (i / 2000) + 5);
            let enc = b64_encode(payload.as_bytes());
            if fnv1a32_hex(format!("seed{enc}").as_bytes()).starts_with("000") {
                found = Some(format!("gAAAAAB{enc}~S"));
                break;
            }
        }
        assert!(found.is_some());
        // 纯固定配置验证 SHA3-512 模板搜索（不调用宿主 RNG）
        let mut wc: Vec<Value> = (0..25).map(|i| json!(i)).collect();
        wc[3] = json!(1);
        wc[6] = json!("build");
        let wt_tpl = Template::new(&wc);
        let mut solved = false;
        for nonce in 0..500_000u64 {
            let payload = wt_tpl.payload(nonce, nonce >> 1);
            let enc = b64_encode(payload.as_bytes());
            let digest = Sha3_512::digest(format!("s{enc}").as_bytes());
            if digest[0] < 0x10 {
                solved = true;
                break;
            }
        }
        assert!(solved);
    }

    #[test]
    fn hex_to_bytes_rejects_non_ascii_and_malformed_without_panic() {
        assert_eq!(hex_to_bytes("00ff"), Some(vec![0x00, 0xff]));
        assert_eq!(hex_to_bytes("  ABcD  "), Some(vec![0xab, 0xcd]));
        assert_eq!(hex_to_bytes("0000000000000000"), Some(vec![0u8; 8]));
        assert_eq!(hex_to_bytes(&"ab".repeat(64)).map(|v| v.len()), Some(64));
        for bad in [
            "中0", "a中", "中中", "éé", "", "   ", "abc", "0", &"ab".repeat(65), "0\n0", "gg", "0x", "-1",
        ] {
            assert_eq!(hex_to_bytes(bad), None, "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn template_short_config_does_not_panic() {
        let tpl = Template::new(&[json!(1), json!(2)]);
        assert!(!tpl.payload(1, 2).is_empty());
    }
}
