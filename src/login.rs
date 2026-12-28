use agent2api_wasm_sdk::{json, Value};

pub fn methods(locale: &str) -> Value {
    let en = locale.starts_with("en");
    if en {
        return json!({
            "methods": [
                {
                    "methodIndex": 0,
                    "type": "api",
                    "label": "Single account (password+2FA / Token)",
                    "instructions": "Add one ChatGPT free account via email+password(+TOTP 2FA) or import an Access Token / Refresh Token. Web credentials only (not paid API keys).",
                    "prompts": [
                        { "key": "email", "type": "text", "label": "Email", "secret": false, "optional": true, "placeholder": "you@example.com（或直接粘贴一行 TXT 卡密）" },
                        { "key": "password", "type": "text", "label": "Password", "secret": true, "optional": true },
                        { "key": "totp", "type": "text", "label": "2FA TOTP Secret (Base32)", "secret": true, "optional": true },
                        { "key": "accessToken", "type": "text", "label": "Access Token (optional, paste to import directly)", "secret": true, "optional": true },
                        { "key": "refreshToken", "type": "text", "label": "Refresh Token (rt.1..., recommended for auto-renewal)", "secret": true, "optional": true }
                    ]
                },
                {
                    "methodIndex": 1,
                    "type": "api",
                    "label": "Import TXT account card (magpie compatible)",
                    "instructions": "Supports magpie's 5 formats and ---- / --- / -- separators. Native multi-file batch: select MULTIPLE .txt files (1 account line per file) at once; host imports them one by one with native summary. For ONE multi-line .txt, use scripts/import-txt.mjs from the plugin repo to import every line into the pool in one command (calls host POST /api/accounts with this plugin).",
                    "file": { "field": "txtFile", "accept": ".txt,.json,.jsonl", "maxBytes": 262144, "binary": false },
                    "prompts": [
                        { "key": "txtFile", "type": "text", "label": "TXT / card line (1 line here, or multi-select files in file picker)", "secret": true }
                    ]
                }
            ]
        });
    }

    json!({
        "methods": [
            {
                "methodIndex": 0,
                "type": "api",
                "label": "单账号添加（密码+2FA / Token 导入）",
                "instructions": "支持邮箱+密码（+TOTP 2FA）自动登录获取三件套，或直接粘贴 Access Token / Refresh Token 导入。仅接受 ChatGPT 网页会话凭证（非收费 API Key）。",
                "prompts": [
                    { "key": "email", "type": "text", "label": "邮箱（也可直接粘贴一行完整卡密 TXT）", "secret": false, "optional": true, "placeholder": "you@example.com" },
                    { "key": "password", "type": "text", "label": "密码", "secret": true, "optional": true },
                    { "key": "totp", "type": "text", "label": "2FA 密钥（Base32 TOTP，可选）", "secret": true, "optional": true },
                    { "key": "accessToken", "type": "text", "label": "Access Token（可选，填入后直接验证导入）", "secret": true, "optional": true },
                    { "key": "refreshToken", "type": "text", "label": "Refresh Token（rt.1...，建议一并提供以便自动续期）", "secret": true, "optional": true }
                ]
            },
            {
                "methodIndex": 1,
                "type": "api",
                "label": "TXT 卡密导入（兼容 magpie 5 种格式）",
                "instructions": "全量兼容 magpie 5 种行格式与 ---- / --- / -- 分隔符。\n【原生多文件批量】：点击下方文件选择框，一次【多选多个 .txt 文件】（建议每个文件 1 行），宿主原生逐个入库并显示新增/更新/失败汇总。\n【单个多行大 TXT 一键全导】：在项目目录运行随附脚本：node scripts/import-txt.mjs 账号.txt --server <网关地址> --token <面板Token> [--proxy http://host:port]，一条命令把全部有效行通过宿主标准接口导入号池。",
                "file": { "field": "txtFile", "accept": ".txt,.json,.jsonl", "maxBytes": 262144, "binary": false },
                "prompts": [
                    { "key": "txtFile", "type": "text", "label": "TXT 内容（单行直接导入；多行请用多选文件或随附脚本）", "secret": true }
                ]
            }
        ]
    })
}
