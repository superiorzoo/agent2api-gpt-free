use agent2api_wasm_sdk::{json, Result, Value};

use crate::{account, util, webapi};

pub fn query() -> Result<Value> {
    let token = account::ensure_token(false)?;
    let secret = sdk_account_secret();
    let acct_id = secret.get("chatgptAccountId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let v = webapi::fetch_conversation_init(&token, &acct_id)?;

    let limits = v.get("limits_progress").and_then(|x| x.as_array()).cloned().unwrap_or_default();
    let mut image_remaining: Option<i64> = None;
    let mut reset_after = String::new();
    let mut others = Vec::new();

    for row in &limits {
        let name = row.get("feature_name").and_then(|x| x.as_str()).unwrap_or("");
        let rem = row.get("remaining").and_then(|x| x.as_i64());
        let ra = row.get("reset_after").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if name == "image_gen" {
            image_remaining = rem;
            reset_after = ra;
        } else if !name.is_empty() && others.len() < 8 {
            others.push(json!({ "feature": name, "remaining": rem, "resetAfter": ra }));
        }
    }

    let remaining = image_remaining.unwrap_or(0);
    let reset_ms = util::parse_iso8601_ms(&reset_after);
    let mut report = json!({
        "available": remaining,
        "unit": "次",
        "remaining": remaining,
        "plan": "free",
        "quotaSources": [{
            "id": "image_gen",
            "provider": "gpt-free",
            "label": "生图额度（image_gen）",
            "unit": "次",
            "remaining": remaining,
            "unlimited": false
        }],
        "imageGenResetAfter": reset_after,
        "otherLimits": others,
        "queriedAt": util::now_ms()
    });
    if let Some(ms) = reset_ms {
        report["resetAt"] = json!(ms);
        report["quotaSources"][0]["resetAt"] = json!(ms);
    }
    Ok(report)
}

fn sdk_account_secret() -> Value {
    agent2api_wasm_sdk::account().map(|a| a["secret"].clone()).unwrap_or(Value::Null)
}
