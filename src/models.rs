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
            "supportsImages": true,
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
    model.trim() == IMAGE_MODEL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_catalog_image_model_is_supported() {
        assert!(is_supported_model("gpt-image-2.6"));
        assert!(is_supported_model("  gpt-image-2.6  "));
        for bad in ["gpt-image-2", "auto", "gpt-4o", "", "gpt-image-2.6-turbo"] {
            assert!(!is_supported_model(bad), "{bad} should not be supported");
        }
    }

    #[test]
    fn model_catalog_metadata_shape() {
        let m = models();
        let arr = m.as_array().expect("models array");
        assert_eq!(arr.len(), 1);
        for item in arr {
            assert_eq!(item["id"], IMAGE_MODEL);
            assert_eq!(item["kind"], "image");
            assert_eq!(item["supportsImages"], true);
            assert_eq!(item["supports_image_generation"], true);
            assert_eq!(item["supports_image_editing"], true);
        }
        let listed = list().unwrap();
        assert_eq!(listed["models"], m);
        assert!(listed.get("meta").is_none());
    }
}
