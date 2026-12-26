use crate::error::{Result, SsconvError};
use crate::model::*;

/// Well-known preset base URLs for meta-rules-dat.
const META_RULES_REPO_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta";
const META_RULES_GEO_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta/geo";

// ---------------------------------------------------------------------------
// Source family — describes the upstream format
// ---------------------------------------------------------------------------

/// Identifies the upstream source family for format-aware handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFamily {
    /// meta-rules-dat geosite/geoip YAML and ASN text, all with an MRS counterpart
    MetaRules,
    /// A rule list at any http(s) URL
    RawUrl,
}

/// Identify the source family from a rule-set source string.
pub fn source_family(source: &str) -> SourceFamily {
    if source.starts_with("geosite:") || source.starts_with("geoip:") || source.starts_with("asn:")
    {
        SourceFamily::MetaRules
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
/// - `asn:<id>` → meta-rules-dat ipcidr text list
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
    } else {
        source.strip_prefix("asn:").map(|id| {
            (
                format!("{META_RULES_REPO_BASE}/asn/AS{}.list", asn_number(id)),
                RuleBehavior::IpCidr,
            )
        })
    }
}

/// `AS13335` and `as13335` mean the same as `13335`.
fn asn_number(id: &str) -> &str {
    id.strip_prefix("AS")
        .or_else(|| id.strip_prefix("as"))
        .unwrap_or(id)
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
/// endpoint to the corresponding precompiled `.mrs` endpoint. Raw URLs keep
/// their normal format because MRS does not support classical providers and
/// arbitrary URLs do not necessarily have an MRS counterpart.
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

/// Validate that a rule-set source is a meta-rules-dat preset or an http(s) URL.
pub fn validate_rule_source(src: &RuleSetSource) -> Result<()> {
    let source = src.source.as_str();
    let (valid, problem) = if let Some(name) = source
        .strip_prefix("geosite:")
        .or_else(|| source.strip_prefix("geoip:"))
    {
        (
            is_rule_set_name(name),
            "a set name is made of letters, digits and . _ - ! @",
        )
    } else if let Some(id) = source.strip_prefix("asn:") {
        let number = asn_number(id);
        (
            (1..=10).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit()),
            "an ASN is a number, for example asn:13335",
        )
    } else if let Some(rest) = strip_http_scheme(source) {
        (
            has_host(rest) && !source.contains(char::is_whitespace),
            "a URL needs a host and must not contain spaces",
        )
    } else {
        (false, "this kind of rule source is not supported")
    };
    if valid {
        return Ok(());
    }
    Err(SsconvError::InvalidRule(format!(
        "{source:?}: {problem}; use geosite:<name>, geoip:<name>, asn:<id> or an https://... URL"
    )))
}

/// Whether `name` is safe as the file name of a meta-rules-dat set.
fn is_rule_set_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['.', '-'])
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._!@-".contains(&b))
}

fn strip_http_scheme(source: &str) -> Option<&str> {
    let (scheme, rest) = source.split_once("://")?;
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")).then_some(rest)
}

/// Checked by hand because `Url::parse` takes the host of `https:///example.com` from the path.
fn has_host(url_without_scheme: &str) -> bool {
    let authority = url_without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    let host_and_port = authority.rsplit('@').next().unwrap_or("");
    !host_and_port.is_empty() && !host_and_port.starts_with(':')
}

/// Determine the Mihomo rule-provider `format` field for a source.
/// - `.yaml` / `.yml` files → "yaml"
/// - `.mrs` files → "mrs"
/// - `.list` / `.txt` and other files → "text"
pub fn rule_format(source: &str) -> &'static str {
    match source_family(source) {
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
/// Reads YAML `payload:` or plain-text `.list` content, strips `#`, `//`, and `;` comments,
/// filters out unsupported classical rule types (e.g. `USER-AGENT`, `URL-REGEX`),
/// strips any embedded 3rd-column policy while preserving `,no-resolve`, and deduplicates.
pub fn build_inline_payload_entries(content: &str, behavior: &RuleBehavior) -> Result<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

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

/// Policy group name for a rule-set source.
///
/// The `geosite:` and `geoip:` sets of one service get the same name, so that they can share a group.
///
/// - `geosite:telegram`, `geoip:telegram` → `Telegram`
/// - `geosite:category-ads-all` → `Ads-All`
/// - `geosite:steam@cn` → `Steam@CN`
/// - `asn:13335` → `ASN-13335`
/// - `https://example.com/foo.yaml?token=1` → `foo`
pub fn group_name_from_source(source: &str) -> String {
    if let Some(name) = source.strip_prefix("geosite:") {
        return display_name(name);
    }
    if let Some(name) = source.strip_prefix("geoip:") {
        return match ambiguous_region(name) {
            Some(region) => region.to_string(),
            None => display_name(name),
        };
    }
    if let Some(id) = source.strip_prefix("asn:") {
        return format!("ASN-{}", asn_number(id));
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
        // A comma would end the name inside `RULE-SET,<provider>,<group>`.
        candidate.replace(',', "-")
    }
}

/// `category-httpdns-cn` → `HTTPDNS-CN`: drops the prefix, then spells each word its usual way.
fn display_name(set_name: &str) -> String {
    let lower = set_name.to_ascii_lowercase();
    let name = lower
        .strip_prefix("category-")
        .filter(|rest| !rest.is_empty())
        .unwrap_or(&lower);
    name.split_inclusive(|c: char| !c.is_ascii_alphanumeric())
        .map(|part| {
            let word = part.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            display_word(word) + &part[word.len()..]
        })
        .collect()
}

/// Region codes and other words of one or two letters are upper-cased, the rest are capitalized,
/// except for the names and acronyms listed here.
fn display_word(word: &str) -> String {
    let known = match word {
        "acg" => "ACG",
        "aws" => "AWS",
        "bbc" => "BBC",
        "bgp" => "BGP",
        "biliintl" => "BiliIntl",
        "cdn" => "CDN",
        "chatgpt" => "ChatGPT",
        "cloudfront" => "CloudFront",
        "cnki" => "CNKI",
        "cnn" => "CNN",
        "ddns" => "DDNS",
        "deepmind" => "DeepMind",
        "deepseek" => "DeepSeek",
        "doh" => "DoH",
        "ebay" => "eBay",
        "epicgames" => "EpicGames",
        "gfw" => "GFW",
        "github" => "GitHub",
        "gitlab" => "GitLab",
        "hbo" => "HBO",
        "hoyoverse" => "HoYoverse",
        "httpdns" => "HTTPDNS",
        "huggingface" => "HuggingFace",
        "icloud" => "iCloud",
        "jetbrains" => "JetBrains",
        "linkedin" => "LinkedIn",
        "ntp" => "NTP",
        "onedrive" => "OneDrive",
        "openai" => "OpenAI",
        "paypal" => "PayPal",
        "playstation" => "PlayStation",
        "primevideo" => "PrimeVideo",
        "sharepoint" => "SharePoint",
        "stun" => "STUN",
        "tiktok" => "TikTok",
        "tld" => "TLD",
        "voip" => "VoIP",
        "whatsapp" => "WhatsApp",
        "xai" => "xAI",
        "youtube" => "YouTube",
        _ if word.len() <= 2 => return word.to_ascii_uppercase(),
        _ => return word[..1].to_ascii_uppercase() + &word[1..],
    };
    known.to_string()
}

/// Regions whose code is also the name of an unrelated geosite set: `category-pt` is private
/// trackers, not Portugal. Written out, so that the two never end up in one group.
fn ambiguous_region(code: &str) -> Option<&'static str> {
    match code.to_ascii_lowercase().as_str() {
        "hm" => Some("Heard-Island"),
        "pt" => Some("Portugal"),
        "sb" => Some("Solomon-Islands"),
        "st" => Some("Sao-Tome"),
        _ => None,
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
    fn test_expand_asn_preset_with_prefix() {
        for source in ["asn:AS13335", "asn:as13335"] {
            assert_eq!(expand_preset(source), expand_preset("asn:13335"));
        }
    }

    #[test]
    fn test_expand_raw_url_not_preset() {
        assert!(expand_preset("https://example.com/rules.yaml").is_none());
    }

    // -- source family --

    #[test]
    fn test_source_family_detection() {
        assert_eq!(source_family("geosite:google"), SourceFamily::MetaRules);
        assert_eq!(source_family("geoip:cn"), SourceFamily::MetaRules);
        assert_eq!(source_family("asn:13335"), SourceFamily::MetaRules);
        assert_eq!(
            source_family("https://example.com/r.yaml"),
            SourceFamily::RawUrl
        );
    }

    fn validate(source: &str, inline: bool) -> Result<()> {
        validate_rule_source(&RuleSetSource {
            source: source.into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline,
        })
    }

    #[test]
    fn test_supported_rule_sources() {
        for source in [
            "geosite:google",
            "geosite:category-scholar-!cn",
            "geosite:steam@cn",
            "geosite:category-pt@!cn",
            "geosite:CN",
            "geosite:foo_bar.baz",
            "geosite:1337x",
            "geoip:cn-without-bgp",
            "asn:1",
            "asn:4294967295",
            "asn:AS13335",
            "asn:as13335",
            "https://example.com/rules.yaml",
            "http://example.com",
            "HTTPS://example.com/rules.yaml",
            "https://user:pa%20ss@example.com:8443/a,b/rules.list?token=a:b@c#top",
            "https://[2001:db8::1]/rules.yaml",
        ] {
            for inline in [false, true] {
                assert!(validate(source, inline).is_ok(), "{source}");
            }
        }
    }

    #[test]
    fn test_unsupported_rule_sources() {
        for source in [
            // Removed blackmatrix7 shorthands
            "Clash:Apple",
            "Surge:GlobalMedia",
            "Loon:Apple",
            "QuantumultX:OpenAI",
            "Shadowrocket:GlobalMedia",
            "AdGuard:Advertising",
            "clash:Apple",
            // Other schemes and plain text
            "",
            "telegram",
            "DOMAIN-SUFFIX,example.com",
            "ftp://example.com/rules.yaml",
            "file:///etc/passwd",
            "GeoSite:google",
            " geosite:google",
            // Set names that are empty or could leave the directory
            "geosite:",
            "geoip:",
            "geosite:.hidden",
            "geosite:-x",
            "geosite:..",
            "geosite:a..b",
            "geosite:../../x",
            "geoip:a/b",
            "geosite:a\\b",
            "geosite:a b",
            "geosite:a,b",
            "geosite:a%2Fb",
            "geosite:a?b",
            "geosite:中国",
            "geosite:google\n",
            // ASNs
            "asn:",
            "asn:AS",
            "asn:ASAS1",
            "asn:cloudflare",
            "asn:-1",
            "asn:12345678901",
            "asn:１３",
            // URLs
            "https:",
            "https://",
            "https:///rules.yaml",
            "https://?a",
            "https://#a",
            "https://:443/rules.yaml",
            "https://user@/rules.yaml",
            "https://example.com/my rules.yaml",
            "https://example.com/rules.yaml\n",
        ] {
            for inline in [false, true] {
                let err = validate(source, inline).expect_err(source);
                assert!(matches!(err, SsconvError::InvalidRule(_)), "{source}");
                let message = err.to_string();
                assert!(
                    message.contains(
                        "use geosite:<name>, geoip:<name>, asn:<id> or an https://... URL"
                    ),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn test_group_names() {
        for (source, name) in [
            ("geosite:telegram", "Telegram"),
            ("geoip:telegram", "Telegram"),
            ("geosite:cn", "CN"),
            ("geoip:cn", "CN"),
            ("geosite:CN", "CN"),
            ("geoip:us", "US"),
            ("geoip:gb", "GB"),
            ("geosite:category-ru", "RU"),
            ("geosite:category-pt", "PT"),
            ("geoip:pt", "Portugal"),
            ("geosite:hm", "HM"),
            ("geoip:hm", "Heard-Island"),
            ("geosite:category-ads", "Ads"),
            ("geosite:category-ads-all", "Ads-All"),
            ("geosite:category-scholar-!cn", "Scholar-!CN"),
            ("geosite:category-entertainment", "Entertainment"),
            ("geosite:category-httpdns-cn", "HTTPDNS-CN"),
            ("geosite:category-stun", "STUN"),
            ("geosite:category-ai-!cn", "AI-!CN"),
            ("geosite:category-pt@!cn", "PT@!CN"),
            ("geosite:category-", "Category-"),
            ("geosite:geolocation-!cn", "Geolocation-!CN"),
            ("geoip:cn-without-bgp", "CN-Without-BGP"),
            ("geosite:google-gemini", "Google-Gemini"),
            // Different upstream sets, so different names
            ("geosite:apple-cn", "Apple-CN"),
            ("geosite:apple@cn", "Apple@CN"),
            ("geosite:steam@cn", "Steam@CN"),
            ("geosite:openai", "OpenAI"),
            ("geosite:github", "GitHub"),
            ("geosite:github-copilot", "GitHub-Copilot"),
            ("geosite:youtube", "YouTube"),
            ("geosite:chatgpt", "ChatGPT"),
            ("geosite:icloud", "iCloud"),
            ("geosite:onedrive", "OneDrive"),
            ("geosite:playstation", "PlayStation"),
            ("geosite:tiktok", "TikTok"),
            ("geosite:bilibili", "Bilibili"),
            ("geosite:biliintl", "BiliIntl"),
            ("geosite:twitter", "Twitter"),
            ("geoip:twitter", "Twitter"),
            ("geosite:x", "X"),
            ("geosite:1337x", "1337x"),
            ("asn:13335", "ASN-13335"),
            ("asn:AS13335", "ASN-13335"),
            ("asn:as13335", "ASN-13335"),
            ("https://example.com/Apple.list", "Apple"),
            ("https://example.com/a,b.yaml", "a-b"),
            ("https://example.com/?a=b", "example.com"),
        ] {
            assert_eq!(group_name_from_source(source), name, "{source}");
        }
        // Not validated here, and must not panic.
        for source in ["", "geosite:", "geosite:é中-x", "geoip:!@", "asn:"] {
            group_name_from_source(source);
        }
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
            source: "https://example.com/Apple.yaml".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Classical,
            inline: false,
        };

        let (url, behavior, format) = resolve_rule_provider_source(&src, true);
        assert_eq!(url, "https://example.com/Apple.yaml");
        assert_eq!(behavior, RuleBehavior::Classical);
        assert_eq!(format, "yaml");
    }

    #[test]
    fn test_yaml_still_works_when_list_support_added() {
        let yaml = "payload:\n  - google.com\n  - youtube.com\n";
        let rules = parse_rule_set(yaml, &RuleBehavior::Domain, "Proxy").unwrap();
        assert_eq!(rules.len(), 2);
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

        let inline = build_inline_payload_entries(content, &RuleBehavior::Classical).unwrap();
        assert_eq!(
            inline,
            vec![
                "IP-CIDR,1.1.1.0/24,no-resolve".to_string(),
                "DOMAIN-SUFFIX,example.com".to_string(),
            ]
        );
    }
}
