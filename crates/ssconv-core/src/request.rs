use crate::error::{Result, SsconvError};
use crate::model::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};

/// Maximum length of the encoded `q` parameter (base64url string): 64 KiB.
pub const MAX_ENCODED_Q_LEN: usize = 64 * 1024;

/// Maximum decompressed JSON size from a `q` parameter: 512 KiB.
pub const MAX_DECOMPRESSED_Q_LEN: usize = 512 * 1024;

// ---------------------------------------------------------------------------
// Conversion request — the full semantics of one conversion
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversionRequest {
    /// Output target format
    #[serde(default = "default_target")]
    pub target: OutputTarget,

    /// Subscription URLs to fetch and merge
    #[serde(default)]
    pub subscriptions: Vec<String>,

    /// Proxy group definitions
    #[serde(default = "default_proxy_groups")]
    pub proxy_groups: Vec<ProxyGroupConfig>,

    /// Rule sources (presets or URLs) to include
    #[serde(default)]
    pub rule_sets: Vec<RuleSetSource>,

    /// Final / fallback policy for unmatched traffic
    #[serde(default = "default_final_policy")]
    pub final_policy: String,

    /// Clash-specific generation options
    #[serde(default)]
    pub clash_options: ClashOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum OutputTarget {
    #[default]
    #[serde(alias = "mihomo")]
    Clash,
}

impl Default for ConversionRequest {
    fn default() -> Self {
        Self {
            target: OutputTarget::Clash,
            subscriptions: Vec::new(),
            proxy_groups: default_proxy_groups(),
            rule_sets: Vec::new(),
            final_policy: default_final_policy(),
            clash_options: ClashOptions::default(),
        }
    }
}

fn default_target() -> OutputTarget {
    OutputTarget::Clash
}

fn default_final_policy() -> String {
    "DIRECT".into()
}

fn default_proxy_groups() -> Vec<ProxyGroupConfig> {
    vec![
        ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        },
        ProxyGroupConfig {
            name: "Auto".into(),
            group_type: ProxyGroupType::UrlTest,
            filter: None,
            extra_proxies: Vec::new(),
            url: Some("http://www.gstatic.com/generate_204".into()),
            interval: Some(300),
            tolerance: None,
            policy_only: false,
        },
    ]
}

// ---------------------------------------------------------------------------
// URL encoding / decoding
//
// Two modes:
// 1. Simple: individual query params  (?target=clash&sub=URL1|URL2&rules=geosite:google>Proxy)
// 2. Full:   compressed JSON blob     (?q=BASE64URL(DEFLATE(JSON)))
// ---------------------------------------------------------------------------

/// Encode a ConversionRequest into a compact URL query parameter value.
/// Returns the base64url-encoded, deflate-compressed JSON.
pub fn encode_request(req: &ConversionRequest) -> Result<String> {
    let json =
        serde_json::to_string(req).map_err(|e| SsconvError::Encoding(format!("json: {e}")))?;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(json.as_bytes())
        .map_err(|e| SsconvError::Encoding(format!("deflate: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| SsconvError::Encoding(format!("deflate finish: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(&compressed))
}

/// Decode a compact `q` parameter value back into a ConversionRequest.
///
/// Enforces two size limits to prevent compression-bomb attacks:
/// 1. The encoded string must not exceed [`MAX_ENCODED_Q_LEN`] bytes.
/// 2. The decompressed JSON must not exceed [`MAX_DECOMPRESSED_Q_LEN`] bytes.
pub fn decode_request(encoded: &str) -> Result<ConversionRequest> {
    if encoded.len() > MAX_ENCODED_Q_LEN {
        return Err(SsconvError::InvalidRequest(format!(
            "encoded q parameter too large ({} bytes, max {MAX_ENCODED_Q_LEN})",
            encoded.len()
        )));
    }

    let compressed = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| SsconvError::Encoding(format!("base64url: {e}")))?;

    // Use Take to bound decompression — read at most MAX_DECOMPRESSED_Q_LEN + 1
    // bytes so we can detect overflow without unbounded allocation.
    let decoder = DeflateDecoder::new(&compressed[..]);
    let mut limited = decoder.take(MAX_DECOMPRESSED_Q_LEN as u64 + 1);
    let mut json_bytes = Vec::new();
    limited
        .read_to_end(&mut json_bytes)
        .map_err(|e| SsconvError::Encoding(format!("inflate: {e}")))?;

    if json_bytes.len() > MAX_DECOMPRESSED_Q_LEN {
        return Err(SsconvError::InvalidRequest(format!(
            "decompressed q payload too large (>{MAX_DECOMPRESSED_Q_LEN} bytes)"
        )));
    }

    let json = String::from_utf8(json_bytes)
        .map_err(|e| SsconvError::Encoding(format!("inflate produced invalid UTF-8: {e}")))?;

    serde_json::from_str(&json).map_err(|e| SsconvError::Encoding(format!("json decode: {e}")))
}

/// Parse a ConversionRequest from HTTP query parameters.
///
/// Supports two modes:
/// - If `q` parameter exists: decode the full request from it
/// - Otherwise: build from individual query params
pub fn parse_from_query(params: &BTreeMap<String, String>) -> Result<ConversionRequest> {
    // Full-mode: compressed blob
    if let Some(q) = params.get("q") {
        return decode_request(q);
    }

    // Simple mode
    let mut req = ConversionRequest::default();

    if let Some(target) = params.get("target") {
        req.target = match target.as_str() {
            "clash" | "mihomo" => OutputTarget::Clash,
            _ => {
                return Err(SsconvError::InvalidRequest(format!(
                    "unknown target: {target}"
                )));
            }
        };
    }

    // Subscriptions: pipe-separated
    if let Some(sub) = params.get("sub") {
        req.subscriptions = sub
            .split('|')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    let inline_rules = params
        .get("inline")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    let mrs_rule_providers = params
        .get("mrs")
        .or_else(|| params.get("mrs_rule_providers"))
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    if inline_rules && mrs_rule_providers {
        return Err(SsconvError::InvalidRequest(
            "inline and MRS provider modes are mutually exclusive".into(),
        ));
    }
    req.clash_options.mrs_rule_providers = mrs_rule_providers;

    if let Some(mode) = params.get("dns").or_else(|| params.get("dns_mode")) {
        let enhanced_mode = mode
            .parse::<DnsMode>()
            .map_err(SsconvError::InvalidRequest)?;
        let mut dns = req.clash_options.dns.take().unwrap_or_default();
        dns.enhanced_mode = enhanced_mode;
        req.clash_options.dns = Some(dns);
    }

    // Rules: comma-separated, format "source>policy" or "source" (uses default policy)
    if let Some(rules) = params.get("rules") {
        req.rule_sets = rules
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|entry| {
                let (source, policy) = if let Some((s, p)) = entry.split_once('>') {
                    (s.trim().to_string(), p.trim().to_string())
                } else {
                    (entry.trim().to_string(), "Proxy".to_string())
                };
                // Infer behavior from preset
                let behavior = if source.starts_with("geosite:") {
                    RuleBehavior::Domain
                } else if source.starts_with("geoip:") || source.starts_with("asn:") {
                    RuleBehavior::IpCidr
                } else {
                    RuleBehavior::Classical
                };
                RuleSetSource {
                    source,
                    policy,
                    behavior,
                    inline: inline_rules,
                }
            })
            .collect();
    }

    // Final policy
    if let Some(final_p) = params.get("final") {
        req.final_policy = final_p.clone();
    }

    // Proxy groups from simple param: "name:type,name:type"
    if let Some(groups) = params.get("groups") {
        req.proxy_groups = groups
            .split(',')
            .filter_map(|entry| {
                let (name, gtype) = entry.split_once(':')?;
                let group_type = match gtype.trim() {
                    "select" => ProxyGroupType::Select,
                    "url-test" => ProxyGroupType::UrlTest,
                    "fallback" => ProxyGroupType::Fallback,
                    "load-balance" => ProxyGroupType::LoadBalance,
                    _ => return None,
                };
                Some(ProxyGroupConfig {
                    name: name.trim().to_string(),
                    group_type: group_type.clone(),
                    filter: None,
                    extra_proxies: if matches!(group_type, ProxyGroupType::Select) {
                        vec!["DIRECT".into()]
                    } else {
                        Vec::new()
                    },
                    url: if !matches!(group_type, ProxyGroupType::Select) {
                        Some("http://www.gstatic.com/generate_204".into())
                    } else {
                        None
                    },
                    interval: if !matches!(group_type, ProxyGroupType::Select) {
                        Some(300)
                    } else {
                        None
                    },
                    tolerance: None,
                    policy_only: false,
                })
            })
            .collect();
    }

    // Clash options
    if let Some(port) = params.get("port")
        && let Ok(p) = port.parse()
    {
        req.clash_options.mixed_port = p;
    }

    Ok(req)
}

/// Parse from key-value pairs (supports repeated params). Delegates to parse_from_query.
pub fn parse_from_query_pairs(params: &[(String, String)]) -> Result<ConversionRequest> {
    let map: BTreeMap<String, String> = params.iter().cloned().collect();
    parse_from_query(&map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let req = ConversionRequest {
            target: OutputTarget::Clash,
            subscriptions: vec!["https://example.com/sub".into()],
            proxy_groups: default_proxy_groups(),
            rule_sets: vec![RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            }],
            final_policy: "Proxy".into(),
            clash_options: ClashOptions {
                mrs_rule_providers: true,
                ..Default::default()
            },
        };
        let encoded = encode_request(&req).unwrap();
        let decoded = decode_request(&encoded).unwrap();
        assert_eq!(decoded.subscriptions, req.subscriptions);
        assert_eq!(decoded.rule_sets.len(), 1);
        assert_eq!(decoded.rule_sets[0].source, "geosite:google");
        assert!(decoded.clash_options.mrs_rule_providers);
    }

    #[test]
    fn test_parse_simple_query() {
        let mut params = BTreeMap::new();
        params.insert("target".into(), "clash".into());
        params.insert("sub".into(), "https://a.com|https://b.com".into());
        params.insert(
            "rules".into(),
            "geosite:google>Proxy,geoip:cn>DIRECT".into(),
        );
        params.insert("final".into(), "Proxy".into());

        let req = parse_from_query(&params).unwrap();
        assert_eq!(req.subscriptions.len(), 2);
        assert_eq!(req.rule_sets.len(), 2);
        assert_eq!(req.rule_sets[0].source, "geosite:google");
        assert_eq!(req.rule_sets[0].policy, "Proxy");
        assert_eq!(req.rule_sets[1].source, "geoip:cn");
        assert_eq!(req.rule_sets[1].policy, "DIRECT");
        assert_eq!(req.final_policy, "Proxy");
        assert_eq!(
            req.clash_options.dns.as_ref().map(|dns| dns.enhanced_mode),
            None
        );
    }

    #[test]
    fn test_parse_dns_mode_query() {
        let mut params = BTreeMap::new();
        params.insert("dns".into(), "redir-host".into());

        let req = parse_from_query(&params).unwrap();
        assert_eq!(
            req.clash_options.dns.unwrap().enhanced_mode,
            DnsMode::RedirHost
        );
    }

    #[test]
    fn test_parse_dns_mode_query_rejects_unknown_value() {
        let mut params = BTreeMap::new();
        params.insert("dns".into(), "system".into());

        let err = parse_from_query(&params).unwrap_err().to_string();
        assert!(err.contains("expected fake-ip or redir-host"));
    }

    #[test]
    fn test_parse_mrs_provider_query() {
        let mut params = BTreeMap::new();
        params.insert("rules".into(), "geosite:cn>DIRECT".into());
        params.insert("mrs".into(), "true".into());

        let req = parse_from_query(&params).unwrap();
        assert!(req.clash_options.mrs_rule_providers);
        assert!(!req.rule_sets[0].inline);
    }

    #[test]
    fn test_simple_query_rejects_inline_and_mrs_together() {
        let mut params = BTreeMap::new();
        params.insert("rules".into(), "geosite:cn>DIRECT".into());
        params.insert("inline".into(), "true".into());
        params.insert("mrs".into(), "true".into());

        let err = parse_from_query(&params).unwrap_err().to_string();
        assert!(err.contains("mutually exclusive"));
    }
}
