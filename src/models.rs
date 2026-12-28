use agent2api_wasm_sdk::{json, Result, Value};

pub const IMAGE_MODEL: &str = "gpt-image-2.6";

pub fn models() -> Value {
    json!([
        {
            "id": IMAGE_MODEL,
            "name": "GPT Image 2.6（ChatGPT 免费网页生图）",
            "kind": "image",
            "output_modalities": ["image"],
            "supports_image_generation": true,
            "supports_image_editing": true,
            "supportsImages": false,
            "supportsToolCall": false,
            "supportsReasoning": false,
            "isDefault": true
        }
    ])
}

pub fn list() -> Result<Value> {
    Ok(json!({ "models": models() }))
}

pub fn is_supported_model(model: &str) -> bool {
    matches!(model.trim(), IMAGE_MODEL | "gpt-image-2" | "auto" | "")
}
