use wasm_bindgen::prelude::*;

use ssconv_core::model::RuleSetSource;
use ssconv_core::pipeline::{Generated, PipelineInput};
use ssconv_core::request::ConversionRequest;

fn js_error(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// Convert subscription content to a config for the target the request names.
///
/// The `request_json` parameter is a JSON-serialized `ConversionRequest`.
/// The `subscription_contents_json` is a JSON array of subscription body strings.
/// The `rule_set_entries_json` is a JSON array of `[{"source": ..., "content": ...}]`, with the
/// `source` objects that `rule_sets_to_fetch` returned.
#[wasm_bindgen]
pub fn convert(
    request_json: &str,
    subscription_contents_json: &str,
    rule_set_entries_json: &str,
) -> std::result::Result<String, JsValue> {
    run(
        request_json,
        subscription_contents_json,
        rule_set_entries_json,
    )
    .map(|generated| generated.body)
}

/// Like `convert`, but returns the JSON object `{"body": "...", "warnings": ["..."]}`.
#[wasm_bindgen]
pub fn convert_with_warnings(
    request_json: &str,
    subscription_contents_json: &str,
    rule_set_entries_json: &str,
) -> std::result::Result<String, JsValue> {
    let Generated { body, warnings } = run(
        request_json,
        subscription_contents_json,
        rule_set_entries_json,
    )?;
    Ok(serde_json::json!({"body": body, "warnings": warnings}).to_string())
}

fn run(
    request_json: &str,
    subscription_contents_json: &str,
    rule_set_entries_json: &str,
) -> std::result::Result<Generated, JsValue> {
    #[derive(serde::Deserialize)]
    struct RuleEntry {
        source: RuleSetSource,
        content: String,
    }
    let rule_entries: Vec<RuleEntry> =
        serde_json::from_str(rule_set_entries_json).map_err(js_error)?;

    let input = PipelineInput {
        request: serde_json::from_str(request_json).map_err(js_error)?,
        subscription_contents: serde_json::from_str(subscription_contents_json)
            .map_err(js_error)?,
        rule_set_contents: rule_entries
            .into_iter()
            .map(|e| (e.source, e.content))
            .collect(),
    };
    ssconv_core::pipeline::convert_with_warnings(input).map_err(js_error)
}

/// The rule files to fetch before `convert`, as the JSON array `[{"source": {...}, "url": "..."}]`.
#[wasm_bindgen]
pub fn rule_sets_to_fetch(request_json: &str) -> std::result::Result<String, JsValue> {
    let request: ConversionRequest = serde_json::from_str(request_json).map_err(js_error)?;
    let list: Vec<_> = ssconv_core::rule::rule_sets_to_fetch(&request)
        .map_err(js_error)?
        .into_iter()
        .map(|fetch| serde_json::json!({"source": fetch.rule_set, "url": fetch.url}))
        .collect();
    serde_json::to_string(&list).map_err(js_error)
}

/// Encode a ConversionRequest JSON into a compact URL query parameter value.
#[wasm_bindgen]
pub fn encode_request(request_json: &str) -> std::result::Result<String, JsValue> {
    let request: ConversionRequest = serde_json::from_str(request_json).map_err(js_error)?;
    ssconv_core::request::encode_request(&request).map_err(js_error)
}

/// Decode a compact `q` parameter value back into a ConversionRequest JSON.
#[wasm_bindgen]
pub fn decode_request(encoded: &str) -> std::result::Result<String, JsValue> {
    let request = ssconv_core::request::decode_request(encoded).map_err(js_error)?;
    serde_json::to_string_pretty(&request).map_err(js_error)
}
