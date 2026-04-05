use wasm_bindgen::prelude::*;

/// Convert subscription content to Clash config.
///
/// This is a minimal WASM export proving the core library compiles to wasm32.
/// The `request_json` parameter is a JSON-serialized `ConversionRequest`.
/// The `subscription_contents` is a JSON array of subscription body strings.
/// The `rule_set_entries` is a JSON array of `[{"source": ..., "content": ...}]`.
#[wasm_bindgen]
pub fn convert(
    request_json: &str,
    subscription_contents_json: &str,
    rule_set_entries_json: &str,
) -> std::result::Result<String, JsValue> {
    let request: ssconv_core::request::ConversionRequest =
        serde_json::from_str(request_json).map_err(|e| JsValue::from_str(&e.to_string()))?;

    let subscription_contents: Vec<String> = serde_json::from_str(subscription_contents_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    #[derive(serde::Deserialize)]
    struct RuleEntry {
        source: ssconv_core::model::RuleSetSource,
        content: String,
    }
    let rule_entries: Vec<RuleEntry> = serde_json::from_str(rule_set_entries_json)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let rule_set_contents: Vec<(ssconv_core::model::RuleSetSource, String)> = rule_entries
        .into_iter()
        .map(|e| (e.source, e.content))
        .collect();

    let input = ssconv_core::pipeline::PipelineInput {
        request,
        subscription_contents,
        rule_set_contents,
    };

    ssconv_core::pipeline::convert(input).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Encode a ConversionRequest JSON into a compact URL query parameter value.
#[wasm_bindgen]
pub fn encode_request(request_json: &str) -> std::result::Result<String, JsValue> {
    let request: ssconv_core::request::ConversionRequest =
        serde_json::from_str(request_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    ssconv_core::request::encode_request(&request)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Decode a compact `q` parameter value back into a ConversionRequest JSON.
#[wasm_bindgen]
pub fn decode_request(encoded: &str) -> std::result::Result<String, JsValue> {
    let request = ssconv_core::request::decode_request(encoded)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string_pretty(&request).map_err(|e| JsValue::from_str(&e.to_string()))
}
