use crate::error::{Result, SsconvError};
use crate::model::*;

/// Well-known preset base URL for meta-rules-dat
const META_RULES_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta/geo";

/// Expand a preset identifier (e.g. "geosite:google", "geoip:cn") to a full URL.
/// Returns `None` if the source is not a preset (i.e. already a URL).
pub fn expand_preset(source: &str) -> Option<(String, RuleBehavior)> {
    if let Some(name) = source.strip_prefix("geosite:") {
        Some((
            format!("{META_RULES_BASE}/geosite/{name}.yaml"),
            RuleBehavior::Domain,
        ))
    } else if let Some(name) = source.strip_prefix("geoip:") {
        Some((
            format!("{META_RULES_BASE}/geoip/{name}.yaml"),
            RuleBehavior::IpCidr,
        ))
    } else if let Some(name) = source.strip_prefix("asn:") {
        Some((
            format!("{META_RULES_BASE}/asn/{name}.yaml"),
            RuleBehavior::IpCidr,
        ))
    } else {
        None
    }
}

/// Resolve a rule-set source to a URL and behavior.
/// If the source is a preset, expand it. Otherwise, treat it as a URL.
pub fn resolve_rule_source(src: &RuleSetSource) -> (String, RuleBehavior) {
    if let Some((url, behavior)) = expand_preset(&src.source) {
        (url, behavior)
    } else {
        (src.source.clone(), src.behavior.clone())
    }
}

/// Parse YAML rule-set content (Clash-compatible `payload:` format).
///
/// Supports:
/// - `domain` behavior: each entry is a domain suffix
/// - `ipcidr` behavior: each entry is an IP CIDR
/// - `classical` behavior: each entry is `TYPE,value`
pub fn parse_rule_set(content: &str, behavior: &RuleBehavior, policy: &str) -> Result<Vec<CompiledRule>> {
    let yaml: serde_yaml::Value = serde_yaml::from_str(content)
        .map_err(|e| SsconvError::InvalidRule(format!("yaml parse: {e}")))?;

    let payload = yaml
        .get("payload")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| SsconvError::InvalidRule("missing 'payload' key".into()))?;

    let mut rules = Vec::with_capacity(payload.len());
    for entry in payload {
        let s = entry
            .as_str()
            .ok_or_else(|| SsconvError::InvalidRule("rule entry is not a string".into()))?;
        let rule = match behavior {
            RuleBehavior::Domain => {
                // Domain entries: treat as domain-suffix
                // Entries starting with "+" are full domain matches, "." are suffix
                let (rule_type, payload_str) = if let Some(rest) = s.strip_prefix('+') {
                    (RuleType::Domain, rest.trim_start_matches('.'))
                } else {
                    (RuleType::DomainSuffix, s.trim_start_matches('.'))
                };
                CompiledRule {
                    rule_type,
                    payload: payload_str.to_string(),
                    policy: policy.to_string(),
                }
            }
            RuleBehavior::IpCidr => {
                let rule_type = if s.contains(':') {
                    RuleType::IpCidr6
                } else {
                    RuleType::IpCidr
                };
                CompiledRule {
                    rule_type,
                    payload: s.to_string(),
                    policy: policy.to_string(),
                }
            }
            RuleBehavior::Classical => parse_classical_rule(s, policy)?,
        };
        rules.push(rule);
    }
    Ok(rules)
}

/// Parse a single classical rule string like "DOMAIN-SUFFIX,example.com"
fn parse_classical_rule(s: &str, policy: &str) -> Result<CompiledRule> {
    let parts: Vec<&str> = s.splitn(3, ',').collect();
    if parts.is_empty() {
        return Err(SsconvError::InvalidRule(format!("empty rule: {s}")));
    }

    let rule_type_str = parts[0].trim();
    let rule_type = RuleType::from_str(rule_type_str)
        .ok_or_else(|| SsconvError::InvalidRule(format!("unknown rule type: {rule_type_str}")))?;

    if rule_type == RuleType::Match {
        return Ok(CompiledRule {
            rule_type,
            payload: String::new(),
            policy: policy.to_string(),
        });
    }

    let payload_str = parts
        .get(1)
        .ok_or_else(|| SsconvError::InvalidRule(format!("missing payload in: {s}")))?
        .trim()
        .to_string();

    // If a third part exists, it's the policy from the rule content itself
    let final_policy = parts
        .get(2)
        .map(|p| p.trim().to_string())
        .unwrap_or_else(|| policy.to_string());

    Ok(CompiledRule {
        rule_type,
        payload: payload_str,
        policy: final_policy,
    })
}

/// Deduplicate rules by (rule_type, payload), keeping the first occurrence.
pub fn deduplicate_rules(rules: Vec<CompiledRule>) -> Vec<CompiledRule> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::with_capacity(rules.len());
    for rule in rules {
        let key = (
            format!("{:?}", rule.rule_type),
            rule.payload.clone(),
        );
        if seen.insert(key) {
            result.push(rule);
        }
    }
    result
}

/// Generate a sanitized name for a rule-provider from its source identifier.
pub fn rule_provider_name(source: &str) -> String {
    source
        .replace("://", "-")
        .replace(['/', '.', ':', '?', '&', '='], "-")
        .trim_matches('-')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expand_geosite_preset() {
        let (url, behavior) = expand_preset("geosite:google").unwrap();
        assert!(url.contains("/geosite/google.yaml"));
        assert_eq!(behavior, RuleBehavior::Domain);
    }

    #[test]
    fn test_expand_geoip_preset() {
        let (url, behavior) = expand_preset("geoip:cn").unwrap();
        assert!(url.contains("/geoip/cn.yaml"));
        assert_eq!(behavior, RuleBehavior::IpCidr);
    }

    #[test]
    fn test_expand_asn_preset() {
        let (url, behavior) = expand_preset("asn:13335").unwrap();
        assert!(url.contains("/asn/13335.yaml"));
        assert_eq!(behavior, RuleBehavior::IpCidr);
    }

    #[test]
    fn test_expand_url_not_preset() {
        assert!(expand_preset("https://example.com/rules.yaml").is_none());
    }

    #[test]
    fn test_parse_domain_rule_set() {
        let yaml = "payload:\n  - google.com\n  - youtube.com\n";
        let rules = parse_rule_set(yaml, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[0].payload, "google.com");
        assert_eq!(rules[0].policy, "Proxy");
    }

    #[test]
    fn test_parse_classical_rule_set() {
        let yaml = "payload:\n  - DOMAIN-SUFFIX,google.com\n  - IP-CIDR,1.1.1.1/32\n";
        let rules = parse_rule_set(yaml, &RuleBehavior::Classical, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[1].rule_type, RuleType::IpCidr);
    }

    #[test]
    fn test_deduplicate() {
        let rules = vec![
            CompiledRule {
                rule_type: RuleType::DomainSuffix,
                payload: "google.com".into(),
                policy: "Proxy".into(),
            },
            CompiledRule {
                rule_type: RuleType::DomainSuffix,
                payload: "google.com".into(),
                policy: "Auto".into(),
            },
            CompiledRule {
                rule_type: RuleType::IpCidr,
                payload: "1.1.1.1/32".into(),
                policy: "Proxy".into(),
            },
        ];
        let deduped = deduplicate_rules(rules);
        assert_eq!(deduped.len(), 2);
        // First occurrence wins
        assert_eq!(deduped[0].policy, "Proxy");
    }
}
