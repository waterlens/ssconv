use crate::error::{Result, SsconvError};
use crate::model::*;

/// Well-known preset base URLs for meta-rules-dat.
const META_RULES_REPO_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta";
const META_RULES_GEO_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta/geo";

/// Base URL template for blackmatrix7/ios_rule_script rules (via jsdelivr CDN).
const BLACKMATRIX7_BASE: &str =
    "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule";

// ---------------------------------------------------------------------------
// Source family — describes the upstream format and its capabilities
// ---------------------------------------------------------------------------

/// Identifies the upstream source family for format-aware handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFamily {
    /// meta-rules-dat geosite/geoip YAML and ASN text/MRS
    MetaRules,
    /// blackmatrix7 Clash YAML — safe for provider mode
    Clash,
    /// blackmatrix7 Surge .list — classical text rules, safe for provider mode
    Surge,
    /// blackmatrix7 Loon .list — classical text rules, provider-safe
    Loon,
    /// blackmatrix7 QuantumultX .list — classical text rules, provider-safe
    QuantumultX,
    /// blackmatrix7 Shadowrocket .list — classical text rules, provider-safe
    Shadowrocket,
    /// blackmatrix7 AdGuard .txt — distinct format, inline-only
    AdGuard,
    /// Raw URL with unknown format
    RawUrl,
}

impl SourceFamily {
    /// Whether this source family can safely be used as a Mihomo rule-provider.
    pub fn supports_provider_mode(&self) -> bool {
        !matches!(self, Self::AdGuard)
    }
}

/// Identify the source family from a rule-set source string.
pub fn source_family(source: &str) -> SourceFamily {
    if source.starts_with("geosite:") || source.starts_with("geoip:") || source.starts_with("asn:")
    {
        SourceFamily::MetaRules
    } else if source.starts_with("Clash:") {
        SourceFamily::Clash
    } else if source.starts_with("Surge:") {
        SourceFamily::Surge
    } else if source.starts_with("AdGuard:") {
        SourceFamily::AdGuard
    } else if source.starts_with("Loon:") {
        SourceFamily::Loon
    } else if source.starts_with("QuantumultX:") {
        SourceFamily::QuantumultX
    } else if source.starts_with("Shadowrocket:") {
        SourceFamily::Shadowrocket
    } else {
        SourceFamily::RawUrl
    }
}

// ---------------------------------------------------------------------------
// Preset / shorthand expansion
// ---------------------------------------------------------------------------

/// Expand a shorthand source identifier to a full URL and default behavior.
///
/// Supported forms:
/// - `geosite:<name>` → meta-rules-dat domain YAML
/// - `geoip:<name>` → meta-rules-dat ipcidr YAML
/// - `asn:<name>` → meta-rules-dat ipcidr text list
/// - `Clash:<Name>` → blackmatrix7 Clash YAML (classical)
/// - `Surge:<Name>` → blackmatrix7 Surge .list (classical)
/// - `AdGuard:<Name>` → blackmatrix7 AdGuard .txt (domain, inline-only)
/// - `Loon:<Name>` → blackmatrix7 Loon .list (classical)
/// - `QuantumultX:<Name>` → blackmatrix7 QuantumultX .list (classical)
/// - `Shadowrocket:<Name>` → blackmatrix7 Shadowrocket .list (classical)
///
/// Returns `None` if the source is already a raw URL.
pub fn expand_preset(source: &str) -> Option<(String, RuleBehavior)> {
    if let Some(name) = source.strip_prefix("geosite:") {
        Some((
            format!("{META_RULES_GEO_BASE}/geosite/{name}.yaml"),
            RuleBehavior::Domain,
        ))
    } else if let Some(name) = source.strip_prefix("geoip:") {
        Some((
            format!("{META_RULES_GEO_BASE}/geoip/{name}.yaml"),
            RuleBehavior::IpCidr,
        ))
    } else if let Some(name) = source.strip_prefix("asn:") {
        let name = name.to_ascii_uppercase();
        let name = if name.starts_with("AS") {
            name
        } else {
            format!("AS{name}")
        };
        Some((
            format!("{META_RULES_REPO_BASE}/asn/{name}.list"),
            RuleBehavior::IpCidr,
        ))
    } else if let Some(name) = source.strip_prefix("Clash:") {
        Some((
            format!("{BLACKMATRIX7_BASE}/Clash/{name}/{name}.yaml"),
            RuleBehavior::Classical,
        ))
    } else if let Some(name) = source.strip_prefix("Surge:") {
        Some((
            format!("{BLACKMATRIX7_BASE}/Surge/{name}/{name}.list"),
            RuleBehavior::Classical,
        ))
    } else if let Some(name) = source.strip_prefix("AdGuard:") {
        Some((
            format!("{BLACKMATRIX7_BASE}/AdGuard/{name}/{name}.txt"),
            RuleBehavior::Domain, // AdGuard rules are domain-oriented
        ))
    } else if let Some(name) = source.strip_prefix("Loon:") {
        Some((
            format!("{BLACKMATRIX7_BASE}/Loon/{name}/{name}.list"),
            RuleBehavior::Classical,
        ))
    } else if let Some(name) = source.strip_prefix("QuantumultX:") {
        Some((
            format!("{BLACKMATRIX7_BASE}/QuantumultX/{name}/{name}.list"),
            RuleBehavior::Classical,
        ))
    } else {
        source.strip_prefix("Shadowrocket:").map(|name| {
            (
                format!("{BLACKMATRIX7_BASE}/Shadowrocket/{name}/{name}.list"),
                RuleBehavior::Classical,
            )
        })
    }
}

/// Resolve a rule-set source to a URL and behavior.
/// If the source is a shorthand preset, expand it. Otherwise, use it as-is.
/// If the shorthand implies a default behavior, use it; otherwise respect
/// the explicitly provided behavior.
pub fn resolve_rule_source(src: &RuleSetSource) -> (String, RuleBehavior) {
    if let Some((url, behavior)) = expand_preset(&src.source) {
        (url, behavior)
    } else {
        (src.source.clone(), src.behavior.clone())
    }
}

/// Resolve a remote rule provider's URL, behavior, and Mihomo format.
///
/// In MRS provider mode, MetaCubeX presets are upgraded from their YAML
/// endpoint to the corresponding precompiled `.mrs` endpoint. Other source
/// families retain their normal format because MRS does not support classical
/// providers and arbitrary URLs do not necessarily have an MRS counterpart.
pub fn resolve_rule_provider_source(
    src: &RuleSetSource,
    prefer_mrs: bool,
) -> (String, RuleBehavior, &'static str) {
    let (url, behavior) = resolve_rule_source(src);

    if prefer_mrs
        && matches!(source_family(&src.source), SourceFamily::MetaRules)
        && !matches!(behavior, RuleBehavior::Classical)
        && let Some(base) = url
            .strip_suffix(".yaml")
            .or_else(|| url.strip_suffix(".list"))
    {
        return (format!("{base}.mrs"), behavior, "mrs");
    }

    let format = rule_format(&src.source);
    (url, behavior, format)
}

/// Validate that a rule-set source is compatible with its mode.
/// AdGuard sources require inline mode (their .txt format is converted to
/// domain rules and embedded as `type: inline` payload).
pub fn validate_rule_source(src: &RuleSetSource) -> Result<()> {
    let family = source_family(&src.source);
    if !src.inline && !family.supports_provider_mode() {
        return Err(SsconvError::InvalidRule(format!(
            "{:?} sources (e.g. '{}') require inline mode — \
             their format is incompatible with Mihomo http rule-providers",
            family, src.source
        )));
    }
    Ok(())
}

/// Determine the Mihomo rule-provider `format` field for a source.
/// - `.yaml` / `.yml` files → "yaml"
/// - `.mrs` files → "mrs"
/// - `.list` / `.txt` and other files → "text"
pub fn rule_format(source: &str) -> &'static str {
    let family = source_family(source);
    match family {
        SourceFamily::Clash => "yaml",
        SourceFamily::MetaRules if source.starts_with("asn:") => "text",
        SourceFamily::MetaRules => "yaml",
        SourceFamily::RawUrl => {
            // Infer from URL path extension (ignoring query string / fragment)
            let lower = strip_url_query_fragment(source).to_lowercase();
            if lower.ends_with(".yaml") || lower.ends_with(".yml") {
                "yaml"
            } else if lower.ends_with(".mrs") {
                "mrs"
            } else {
                "text"
            }
        }
        // Surge, Loon, QuantumultX, Shadowrocket use .list (text format)
        _ => "text",
    }
}

fn strip_url_query_fragment(s: &str) -> &str {
    let without_frag = s.split('#').next().unwrap_or(s);
    without_frag.split('?').next().unwrap_or(without_frag)
}

fn is_comment_line(line: &str) -> bool {
    line.starts_with('#') || line.starts_with("//") || line.starts_with(';')
}

// ---------------------------------------------------------------------------
// Rule parsing
// ---------------------------------------------------------------------------

/// Parse rule-set content. Auto-detects format:
/// - YAML `payload:` format (Clash-compatible)
/// - `.list` plain-text format (one entry per line, comments with `#`)
///
/// For AdGuard `.txt` content, use `parse_adguard_rule_set` instead.
///
/// Supports behaviors: `domain`, `ipcidr`, `classical`.
pub fn parse_rule_set(
    content: &str,
    behavior: &RuleBehavior,
    policy: &str,
) -> Result<Vec<CompiledRule>> {
    // Try YAML first. If the content has a `payload:` key, use YAML path.
    if let Ok(yaml) = serde_yaml::from_str::<serde_yaml::Value>(content)
        && let Some(payload) = yaml.get("payload").and_then(|v| v.as_sequence())
    {
        return parse_yaml_payload(payload, behavior, policy);
    }

    // Fall back to .list format (plain text, one entry per line).
    parse_list_rule_set(content, behavior, policy)
}

/// Parse rule-set content with source-family awareness.
/// Dispatches to the appropriate parser based on the source family.
pub fn parse_rule_set_for_source(
    content: &str,
    source: &str,
    behavior: &RuleBehavior,
    policy: &str,
) -> Result<Vec<CompiledRule>> {
    let family = source_family(source);
    match family {
        SourceFamily::AdGuard => parse_adguard_rule_set(content, policy),
        _ => parse_rule_set(content, behavior, policy),
    }
}

/// Parse YAML `payload:` sequence into compiled rules.
fn parse_yaml_payload(
    payload: &[serde_yaml::Value],
    behavior: &RuleBehavior,
    policy: &str,
) -> Result<Vec<CompiledRule>> {
    let mut rules = Vec::with_capacity(payload.len());
    for entry in payload {
        let s = entry
            .as_str()
            .ok_or_else(|| SsconvError::InvalidRule("rule entry is not a string".into()))?;
        let trimmed = s.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        match parse_single_rule_entry(trimmed, behavior, policy) {
            Ok(rule) => rules.push(rule),
            Err(_) if *behavior == RuleBehavior::Classical => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(rules)
}

/// Parse `.list` plain-text rule content.
pub fn parse_list_rule_set(
    content: &str,
    behavior: &RuleBehavior,
    policy: &str,
) -> Result<Vec<CompiledRule>> {
    let mut rules = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || is_comment_line(line) {
            continue;
        }
        match parse_single_rule_entry(line, behavior, policy) {
            Ok(rule) => rules.push(rule),
            Err(_) if *behavior == RuleBehavior::Classical => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(rules)
}

/// Parse AdGuard `.txt` rule content into Mihomo-compatible domain rules.
///
/// AdGuard format uses patterns like:
/// - `||example.com^` → block domain (maps to DOMAIN-SUFFIX)
/// - `@@||example.com^` → unblock/exception (skipped — cannot map to Mihomo)
/// - `! comment` → comment line
/// - `/regex/` → regex rules (skipped — not supported in Mihomo)
/// - `example.com` → plain domain (maps to DOMAIN-SUFFIX)
///
/// Only the safe, convertible subset is processed. Non-convertible lines
/// are silently skipped with a count warning.
pub fn parse_adguard_rule_set(content: &str, policy: &str) -> Result<Vec<CompiledRule>> {
    let mut rules = Vec::new();
    let mut skipped = 0usize;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue; // comment or section header
        }
        // Exception rules — cannot represent in Mihomo
        if line.starts_with("@@") {
            skipped += 1;
            continue;
        }
        // Regex rules — not supported
        if line.starts_with('/') && line.ends_with('/') {
            skipped += 1;
            continue;
        }
        // Element hiding / CSS rules — not applicable
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
            skipped += 1;
            continue;
        }

        // Try to extract a domain from the pattern
        if let Some(domain) = extract_adguard_domain(line) {
            if !domain.is_empty() && domain.contains('.') {
                rules.push(CompiledRule {
                    rule_type: RuleType::DomainSuffix,
                    payload: domain.to_string(),
                    policy: policy.to_string(),
                });
            } else {
                skipped += 1;
            }
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        eprintln!(
            "warning: skipped {skipped} non-convertible AdGuard rule(s) \
             (exceptions, regex, element hiding)"
        );
    }
    Ok(rules)
}

/// Extract a domain from an AdGuard filter rule line.
/// Returns the bare domain or `None` if the line is not a simple domain rule.
fn extract_adguard_domain(line: &str) -> Option<&str> {
    let mut s = line;
    // ||example.com^ pattern
    if let Some(rest) = s.strip_prefix("||") {
        s = rest;
    }
    // Strip trailing ^ and/or $ anchors
    s = s.trim_end_matches('^').trim_end_matches('$');
    // Strip leading/trailing pipes and wildcards
    s = s.trim_start_matches('|').trim_end_matches('|');
    s = s.trim();

    // If there are wildcards, modifiers ($), or path components, skip
    if s.contains('*') || s.contains('$') || s.contains('/') || s.contains('=') {
        return None;
    }
    if s.is_empty() {
        return None;
    }
    Some(s)
}

/// Interpret a single rule entry string according to behavior.
///
/// In Clash / Mihomo `domain` rule-providers:
/// - `+.example.com` or `.example.com` matches the domain and subdomains (`DOMAIN-SUFFIX`)
/// - `example.com` matches only the exact domain (`DOMAIN`)
fn parse_single_rule_entry(s: &str, behavior: &RuleBehavior, policy: &str) -> Result<CompiledRule> {
    match behavior {
        RuleBehavior::Domain => {
            let (rule_type, payload_str) = if let Some(rest) = s.strip_prefix("+.") {
                (RuleType::DomainSuffix, rest)
            } else if let Some(rest) = s.strip_prefix('.') {
                (RuleType::DomainSuffix, rest)
            } else {
                (RuleType::Domain, s)
            };
            Ok(CompiledRule {
                rule_type,
                payload: payload_str.to_string(),
                policy: policy.to_string(),
            })
        }
        RuleBehavior::IpCidr => {
            let rule_type = if s.contains(':') {
                RuleType::IpCidr6
            } else {
                RuleType::IpCidr
            };
            Ok(CompiledRule {
                rule_type,
                payload: s.to_string(),
                policy: policy.to_string(),
            })
        }
        RuleBehavior::Classical => parse_classical_rule(s, policy),
    }
}

/// Parse a single classical rule string like `"DOMAIN-SUFFIX,example.com"` or
/// `"IP-CIDR,192.168.0.0/16,no-resolve"`.
fn parse_classical_rule(s: &str, policy: &str) -> Result<CompiledRule> {
    let parts: Vec<&str> = s.splitn(4, ',').collect();
    if parts.is_empty() {
        return Err(SsconvError::InvalidRule(format!("empty rule: {s}")));
    }

    let rule_type_str = parts[0].trim();
    let rule_type = RuleType::parse_type(rule_type_str)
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

    let final_policy = match parts.get(2).map(|p| p.trim()) {
        Some(third)
            if !third.is_empty()
                && !third.eq_ignore_ascii_case("no-resolve")
                && !third.eq_ignore_ascii_case("src") =>
        {
            third.to_string()
        }
        _ => policy.to_string(),
    };

    Ok(CompiledRule {
        rule_type,
        payload: payload_str,
        policy: final_policy,
    })
}

/// Extract and normalize inline Mihomo rule-provider `payload:` entries from raw content.
///
/// - For AdGuard sources, converts convertible domain patterns to `+.domain` entries.
/// - For YAML `payload:` or plain-text `.list` sources, strips `#`, `//`, and `;` comments,
///   filters out unsupported classical rule types (e.g. `USER-AGENT`, `URL-REGEX`),
///   strips any embedded 3rd-column policy while preserving `,no-resolve`, and deduplicates.
pub fn build_inline_payload_entries(
    content: &str,
    source: &str,
    behavior: &RuleBehavior,
) -> Result<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if matches!(source_family(source), SourceFamily::AdGuard) {
        let rules = parse_adguard_rule_set(content, "placeholder")?;
        for r in rules {
            let entry = if r.rule_type == RuleType::Match {
                "MATCH".to_string()
            } else {
                format!("+.{}", r.payload)
            };
            if seen.insert(entry.clone()) {
                entries.push(entry);
            }
        }
        return Ok(entries);
    }

    let raw_lines: Vec<String> = if let Ok(yaml) =
        serde_yaml::from_str::<serde_yaml::Value>(content)
        && let Some(payload) = yaml.get("payload").and_then(|v| v.as_sequence())
    {
        payload
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .collect()
    } else {
        content.lines().map(|l| l.trim().to_string()).collect()
    };

    for line in raw_lines {
        if line.is_empty() || is_comment_line(&line) {
            continue;
        }
        let normalized = match behavior {
            RuleBehavior::Classical => {
                let Some(entry) = normalize_classical_payload_entry(&line) else {
                    continue;
                };
                entry
            }
            RuleBehavior::Domain | RuleBehavior::IpCidr => line,
        };
        if seen.insert(normalized.clone()) {
            entries.push(normalized);
        }
    }

    Ok(entries)
}

fn normalize_classical_payload_entry(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    let rule_type = RuleType::parse_type(parts.first()?)?;
    if rule_type == RuleType::Match {
        return None;
    }
    let payload = *parts.get(1)?;
    if payload.is_empty() {
        return None;
    }
    let has_no_resolve = parts[2..]
        .iter()
        .any(|p| p.eq_ignore_ascii_case("no-resolve"));
    if has_no_resolve {
        Some(format!("{},{},no-resolve", rule_type.as_str(), payload))
    } else {
        Some(format!("{},{}", rule_type.as_str(), payload))
    }
}

/// Extract a human-readable group name from a rule-set source string.
///
/// - `Clash:Apple` → `Apple`
/// - `Surge:GlobalMedia` → `GlobalMedia`
/// - `geosite:cn` → `GeoSite-CN`
/// - `geoip:cn` → `GeoIP-CN`
/// - `https://example.com/foo.yaml?token=1` → `foo`
pub fn group_name_from_source(source: &str) -> String {
    // Shorthand: "Family:Name"
    if let Some((_family, name)) = source.split_once(':')
        && !source.starts_with("http://")
        && !source.starts_with("https://")
    {
        // Capitalize for geo presets
        if source.starts_with("geosite:") {
            return format!("GeoSite-{}", name.to_uppercase());
        }
        if source.starts_with("geoip:") {
            return format!("GeoIP-{}", name.to_uppercase());
        }
        if source.starts_with("asn:") {
            return format!("ASN-{name}");
        }
        return name.to_string();
    }
    // Raw URL: strip query/fragment and trailing slashes, then extract filename stem
    let clean = strip_url_query_fragment(source).trim_end_matches('/');
    let candidate = clean
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim_end_matches(".yaml")
        .trim_end_matches(".yml")
        .trim_end_matches(".list")
        .trim_end_matches(".txt")
        .trim_end_matches(".mrs")
        .trim();
    if candidate.is_empty() {
        "Custom".to_string()
    } else {
        candidate.to_string()
    }
}

/// Deduplicate rules by (rule_type, payload), keeping the first occurrence.
pub fn deduplicate_rules(rules: Vec<CompiledRule>) -> Vec<CompiledRule> {
    let mut seen = std::collections::HashSet::new();
    let mut result = Vec::with_capacity(rules.len());
    for rule in rules {
        let key = (format!("{:?}", rule.rule_type), rule.payload.clone());
        if seen.insert(key) {
            result.push(rule);
        }
    }
    result
}

/// Generate a sanitized name for a rule-provider from its source identifier.
/// Replaces any character outside `[A-Za-z0-9_-]` with `-` (avoiding commas,
/// spaces, slashes, dots, or query delimiters that could break CSV rule syntax).
pub fn rule_provider_name(source: &str) -> String {
    let replaced = source.replace("://", "-");
    let sanitized: String = replaced
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        "rule".to_string()
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- preset expansion --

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
        assert!(url.ends_with("/asn/AS13335.list"));
        assert_eq!(behavior, RuleBehavior::IpCidr);
    }

    #[test]
    fn test_expand_clash_shorthand() {
        let (url, behavior) = expand_preset("Clash:Apple").unwrap();
        assert_eq!(
            url,
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Apple/Apple.yaml"
        );
        assert_eq!(behavior, RuleBehavior::Classical);
    }

    #[test]
    fn test_expand_surge_shorthand() {
        let (url, behavior) = expand_preset("Surge:GlobalMedia").unwrap();
        assert_eq!(
            url,
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Surge/GlobalMedia/GlobalMedia.list"
        );
        assert_eq!(behavior, RuleBehavior::Classical);
    }

    #[test]
    fn test_expand_adguard_shorthand() {
        let (url, behavior) = expand_preset("AdGuard:Advertising").unwrap();
        assert_eq!(
            url,
            "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/AdGuard/Advertising/Advertising.txt"
        );
        assert_eq!(behavior, RuleBehavior::Domain);
    }

    #[test]
    fn test_expand_loon_shorthand() {
        let (url, behavior) = expand_preset("Loon:Apple").unwrap();
        assert!(url.contains("/rule/Loon/Apple/Apple.list"));
        assert_eq!(behavior, RuleBehavior::Classical);
    }

    #[test]
    fn test_expand_quantumultx_shorthand() {
        let (url, behavior) = expand_preset("QuantumultX:OpenAI").unwrap();
        assert!(url.contains("/rule/QuantumultX/OpenAI/OpenAI.list"));
        assert_eq!(behavior, RuleBehavior::Classical);
    }

    #[test]
    fn test_expand_shadowrocket_shorthand() {
        let (url, behavior) = expand_preset("Shadowrocket:GlobalMedia").unwrap();
        assert!(url.contains("/rule/Shadowrocket/GlobalMedia/GlobalMedia.list"));
        assert_eq!(behavior, RuleBehavior::Classical);
    }

    #[test]
    fn test_expand_raw_url_not_preset() {
        assert!(expand_preset("https://example.com/rules.yaml").is_none());
    }

    // -- source family --

    #[test]
    fn test_source_family_detection() {
        assert_eq!(source_family("geosite:google"), SourceFamily::MetaRules);
        assert_eq!(source_family("Clash:Apple"), SourceFamily::Clash);
        assert_eq!(source_family("Surge:X"), SourceFamily::Surge);
        assert_eq!(source_family("AdGuard:Ads"), SourceFamily::AdGuard);
        assert_eq!(source_family("Loon:X"), SourceFamily::Loon);
        assert_eq!(source_family("QuantumultX:X"), SourceFamily::QuantumultX);
        assert_eq!(source_family("Shadowrocket:X"), SourceFamily::Shadowrocket);
        assert_eq!(
            source_family("https://example.com/r.yaml"),
            SourceFamily::RawUrl
        );
    }

    #[test]
    fn test_adguard_provider_mode_rejected() {
        let src = RuleSetSource {
            source: "AdGuard:Advertising".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: false, // provider mode
        };
        assert!(validate_rule_source(&src).is_err());
    }

    #[test]
    fn test_adguard_inline_mode_accepted() {
        let src = RuleSetSource {
            source: "AdGuard:Advertising".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: true,
        };
        assert!(validate_rule_source(&src).is_ok());
    }

    // -- rule parsing --

    #[test]
    fn test_parse_domain_rule_set() {
        let yaml = "payload:\n  - google.com\n  - +.youtube.com\n  - .gstatic.com\n";
        let rules = parse_rule_set(yaml, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].rule_type, RuleType::Domain);
        assert_eq!(rules[0].payload, "google.com");
        assert_eq!(rules[0].policy, "Proxy");
        assert_eq!(rules[1].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[1].payload, "youtube.com");
        assert_eq!(rules[2].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[2].payload, "gstatic.com");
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
    fn test_parse_list_domain() {
        let list = "# comment line\n// slash comment\n; semi comment\ngoogle.com\n.youtube.com\n\n+.suffix.com\n";
        let rules = parse_rule_set(list, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].rule_type, RuleType::Domain);
        assert_eq!(rules[0].payload, "google.com");
        assert_eq!(rules[1].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[1].payload, "youtube.com");
        assert_eq!(rules[2].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[2].payload, "suffix.com");
    }

    #[test]
    fn test_parse_list_ipcidr() {
        let list = "# CIDRs\n1.1.1.0/24\n2001:db8::/32\n";
        let rules = parse_rule_set(list, &RuleBehavior::IpCidr, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_type, RuleType::IpCidr);
        assert_eq!(rules[1].rule_type, RuleType::IpCidr6);
    }

    #[test]
    fn test_parse_list_classical() {
        let list = "DOMAIN-SUFFIX,google.com\nIP-CIDR,1.1.1.0/24\n# skip me\n";
        let rules = parse_rule_set(list, &RuleBehavior::Classical, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
    }

    // -- rule_format tests --
    #[test]
    fn test_rule_format_raw_yaml_url() {
        assert_eq!(rule_format("https://example.com/foo.yaml"), "yaml");
        assert_eq!(rule_format("https://example.com/foo.yml"), "yaml");
    }

    #[test]
    fn test_rule_format_raw_list_url() {
        assert_eq!(rule_format("https://example.com/foo.list"), "text");
        assert_eq!(rule_format("https://example.com/foo.txt"), "text");
    }

    #[test]
    fn test_rule_format_raw_mrs_url() {
        assert_eq!(rule_format("https://example.com/foo.mrs"), "mrs");
    }

    #[test]
    fn test_rule_format_shorthand() {
        assert_eq!(rule_format("Clash:Apple"), "yaml");
        assert_eq!(rule_format("Surge:Apple"), "text");
        assert_eq!(rule_format("geosite:cn"), "yaml");
        assert_eq!(rule_format("asn:13335"), "text");
    }

    #[test]
    fn test_mrs_provider_resolution_for_meta_rules() {
        let src = RuleSetSource {
            source: "geosite:cn".into(),
            policy: "DIRECT".into(),
            behavior: RuleBehavior::Domain,
            inline: false,
        };

        let (url, behavior, format) = resolve_rule_provider_source(&src, true);
        assert!(url.ends_with("/geosite/cn.mrs"));
        assert_eq!(behavior, RuleBehavior::Domain);
        assert_eq!(format, "mrs");
    }

    #[test]
    fn test_mrs_provider_resolution_for_asn() {
        let src = RuleSetSource {
            source: "asn:13335".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::IpCidr,
            inline: false,
        };

        let (url, behavior, format) = resolve_rule_provider_source(&src, true);
        assert!(url.ends_with("/asn/AS13335.mrs"));
        assert_eq!(behavior, RuleBehavior::IpCidr);
        assert_eq!(format, "mrs");
    }

    #[test]
    fn test_mrs_provider_mode_keeps_classical_provider_format() {
        let src = RuleSetSource {
            source: "Clash:Apple".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Classical,
            inline: false,
        };

        let (url, behavior, format) = resolve_rule_provider_source(&src, true);
        assert!(url.ends_with("/Clash/Apple/Apple.yaml"));
        assert_eq!(behavior, RuleBehavior::Classical);
        assert_eq!(format, "yaml");
    }

    #[test]
    fn test_yaml_still_works_when_list_support_added() {
        let yaml = "payload:\n  - google.com\n  - youtube.com\n";
        let rules = parse_rule_set(yaml, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
    }

    // -- AdGuard parsing --

    #[test]
    fn test_parse_adguard_domain_rules() {
        let content = "\
! AdGuard filter list
||ads.example.com^
||tracking.example.com^
example-plain.com
@@||exception.com^
/regex-rule/
##.banner-ad
";
        let rules = parse_adguard_rule_set(content, "REJECT").unwrap();
        // Should parse 3 domain rules: ads.example.com, tracking.example.com, example-plain.com
        // Should skip: exception, regex, element hiding
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[0].payload, "ads.example.com");
        assert_eq!(rules[0].policy, "REJECT");
        assert_eq!(rules[1].payload, "tracking.example.com");
        assert_eq!(rules[2].payload, "example-plain.com");
    }

    #[test]
    fn test_parse_adguard_skips_complex_patterns() {
        let content = "||example.com/path\n||*.wildcard.com^\n||simple.com^\n";
        let rules = parse_adguard_rule_set(content, "REJECT").unwrap();
        // /path and *.wildcard should be skipped, only simple.com survives
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].payload, "simple.com");
    }

    #[test]
    fn test_parse_adguard_source_aware() {
        let content = "||ads.example.com^\n||tracker.example.com^\n";
        let rules = parse_rule_set_for_source(
            content,
            "AdGuard:Advertising",
            &RuleBehavior::Domain,
            "REJECT",
        )
        .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
    }

    // -- dedup --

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
        assert_eq!(deduped[0].policy, "Proxy");
    }

    #[test]
    fn test_domain_behavior_plus_dot_vs_bare() {
        let content = "payload:\n  - '+.google.com'\n  - '.youtube.com'\n  - 'exact.example.com'\n";
        let rules = parse_rule_set(content, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[0].payload, "google.com");
        assert_eq!(rules[1].rule_type, RuleType::DomainSuffix);
        assert_eq!(rules[1].payload, "youtube.com");
        assert_eq!(rules[2].rule_type, RuleType::Domain);
        assert_eq!(rules[2].payload, "exact.example.com");
    }

    #[test]
    fn test_query_string_rule_format_and_name_sanitization() {
        assert_eq!(
            rule_format("https://example.com/rules.list?token=abc#frag"),
            "text"
        );
        assert_eq!(rule_format("https://example.com/rules.mrs?v=2"), "mrs");
        assert_eq!(
            group_name_from_source("https://example.com/my-rules.yaml?token=abc"),
            "my-rules"
        );
        assert_eq!(
            group_name_from_source("https://example.com/rules/"),
            "rules"
        );
        let pname = rule_provider_name("https://example.com/a,b c%20d.yaml?k=1");
        assert!(!pname.contains(','));
        assert!(!pname.contains(' '));
        assert!(!pname.contains('%'));
    }

    #[test]
    fn test_classical_no_resolve_and_inline_payload_normalization() {
        let content = "# comment\n// slash comment\n; semi comment\nIP-CIDR,1.1.1.0/24,no-resolve\nDOMAIN-SUFFIX,example.com,OldPolicy\nUSER-AGENT,Foo*\nURL-REGEX,^http://\nIP-CIDR,1.1.1.0/24,no-resolve\n";
        let parsed = parse_rule_set(content, &RuleBehavior::Classical, "DIRECT").unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].policy, "DIRECT");
        assert_eq!(parsed[0].payload, "1.1.1.0/24");
        assert_eq!(parsed[1].policy, "OldPolicy");
        assert_eq!(parsed[1].payload, "example.com");

        let inline = build_inline_payload_entries(
            content,
            "https://example.com/custom.list",
            &RuleBehavior::Classical,
        )
        .unwrap();
        assert_eq!(
            inline,
            vec![
                "IP-CIDR,1.1.1.0/24,no-resolve".to_string(),
                "DOMAIN-SUFFIX,example.com".to_string(),
            ]
        );
    }
}
