use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::{account, util, webapi};

pub fn query() -> Result<Value> {
    let token = account::ensure_token(false)?;
    let secret = sdk_account_secret();
    let acct_id = secret.get("chatgptAccountId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let v = webapi::fetch_conversation_init(&token, &acct_id)?;
    let limits = v.get("limits_progress").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    build_quota_report(&limits, util::now_ms())
}

fn parse_reset_ms(value: Option<&Value>) -> (String, Option<i64>) {
    match value {
        Some(Value::String(s)) => (s.clone(), util::parse_iso8601_ms(s)),
        Some(Value::Number(n)) => {
            if let Some(v) = n.as_i64() {
                let ms = if v.unsigned_abs() < 1_000_000_000_000 { v.saturating_mul(1000) } else { v };
                return (n.to_string(), Some(ms));
            }
            if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
                let ms = if f.abs() < 1e12 { (f * 1000.0) as i64 } else { f as i64 };
                return (n.to_string(), Some(ms));
            }
            (String::new(), None)
        }
        _ => (String::new(), None),
    }
}

fn build_quota_report(limits: &[Value], now_ms: i64) -> Result<Value> {
    let mut image_remaining: Option<i64> = None;
    let mut reset_after = String::new();
    let mut reset_ms: Option<i64> = None;
    let mut others = Vec::new();

    for row in limits {
        let name = row.get("feature_name").and_then(|x| x.as_str()).unwrap_or("");
        if name == "image_gen" {
            if image_remaining.is_none() {
                if let Some(r) = row.get("remaining").and_then(|x| x.as_i64()).filter(|r| *r >= 0) {
                    image_remaining = Some(r);
                    let (ra, ms) = parse_reset_ms(row.get("reset_after"));
                    reset_after = ra;
                    reset_ms = ms;
                }
            }
        } else if !name.is_empty() && others.len() < 8 {
            let rem = row.get("remaining").and_then(|x| x.as_i64());
            let ra = row.get("reset_after").and_then(|x| x.as_str()).unwrap_or("");
            others.push(json!({ "feature": name, "remaining": rem, "resetAfter": ra }));
        }
    }

    let Some(remaining) = image_remaining else {
        return Err(Error::http(502, "上游未返回有效图片额度（limits_progress 缺少有效 image_gen 剩余次数）")
            .with_code("upstream_quota_missing"));
    };

    let valid_reset_ms = reset_ms.filter(|ms| *ms > 0);
    let mut source = json!({
        "id": "image_gen",
        "provider": "gpt-free",
        "label": "生图额度（image_gen）",
        "unit": "次",
        "remaining": remaining,
        "unlimited": false
    });
    let mut window = json!({
        "key": "image_gen",
        "group": "额度",
        "label": "生图额度",
        "remaining": remaining,
        "unit": "次",
        "unlimited": false
    });
    if let Some(ms) = valid_reset_ms {
        source["resetsAt"] = json!(ms);
        window["resetsAt"] = json!(ms);
    }

    Ok(json!({
        "available": remaining,
        "unit": "次",
        "remaining": remaining,
        "plan": "free",
        "quotaSources": [source],
        "windows": [window],
        "imageGenResetAfter": reset_after,
        "otherLimits": others,
        "queriedAt": now_ms
    }))
}

fn sdk_account_secret() -> Value {
    agent2api_wasm_sdk::account().map(|a| a["secret"].clone()).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const RESET_ISO: &str = "2026-12-28T13:00:00Z";

    fn image_row(rem: Value, reset: Value) -> Value {
        json!({ "feature_name": "image_gen", "remaining": rem, "reset_after": reset })
    }

    #[test]
    fn quota_report_populates_resets_at_sources_and_windows() {
        let limits = vec![
            json!({ "feature_name": "text", "remaining": 50, "reset_after": RESET_ISO }),
            image_row(json!(3), json!(RESET_ISO)),
        ];
        let expected = util::parse_iso8601_ms(RESET_ISO).unwrap();
        let report = build_quota_report(&limits, NOW).unwrap();
        assert_eq!(report["available"], 3);
        assert_eq!(report["remaining"], 3);
        assert_eq!(report["unit"], "次");
        assert_eq!(report["queriedAt"], NOW);
        assert_eq!(report["quotaSources"][0]["remaining"], 3);
        assert_eq!(report["quotaSources"][0]["label"], "生图额度（image_gen）");
        assert_eq!(report["quotaSources"][0]["resetsAt"], expected);
        assert!(report["quotaSources"][0].get("resetAt").is_none());
        assert_eq!(report["windows"][0]["resetsAt"], expected);
        assert_eq!(report["windows"][0]["label"], "生图额度");
        assert_eq!(report["otherLimits"].as_array().map(|a| a.len()), Some(1));
    }

    #[test]
    fn zero_remaining_is_valid_not_error() {
        let report = build_quota_report(&[image_row(json!(0), Value::Null)], NOW).unwrap();
        assert_eq!(report["available"], 0);
        assert!(report["quotaSources"][0].get("resetsAt").is_none());
        assert!(report["windows"][0].get("resetsAt").is_none());
    }

    #[test]
    fn numeric_reset_after_supports_seconds_and_millis() {
        let secs_ms = 1_800_000_000_000i64;
        let r1 = build_quota_report(&[image_row(json!(2), json!(1_800_000_000i64))], NOW).unwrap();
        assert_eq!(r1["windows"][0]["resetsAt"], json!(secs_ms));
        let r2 = build_quota_report(&[image_row(json!(2), json!(secs_ms))], NOW).unwrap();
        assert_eq!(r2["windows"][0]["resetsAt"], json!(secs_ms));
    }

    #[test]
    fn missing_null_or_negative_image_quota_returns_502_hard_stop() {
        let cases = vec![
            vec![json!({ "feature_name": "text", "remaining": 10 })],
            vec![image_row(Value::Null, json!(RESET_ISO))],
            vec![image_row(json!(-1), json!(RESET_ISO))],
            vec![image_row(json!("3"), json!(RESET_ISO))],
            vec![],
        ];
        for limits in cases {
            let err = build_quota_report(&limits, NOW).expect_err("must fail without valid image_gen remaining");
            assert_eq!(err.status, Some(502));
            assert_eq!(err.code.as_deref(), Some("upstream_quota_missing"));
        }
    }
}
