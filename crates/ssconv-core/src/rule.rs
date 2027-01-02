use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::request::{ConversionRequest, OutputTarget};
use crate::yaml::{self, YamlError};
use std::net::IpAddr;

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

/// What a caller has to fetch before the conversion
#[derive(Debug, Clone, PartialEq)]
pub struct RuleSetFetch<'a> {
    pub rule_set: &'a RuleSetSource,
    pub url: String,
    /// Whether the file is one of meta-rules-dat, as opposed to one at the user's own URL
    pub preset: bool,
}

/// What to fetch for this request and its target, in `rule_sets` order.
///
/// Pass the content on in `PipelineInput::rule_set_contents`.
pub fn rule_sets_to_fetch(request: &ConversionRequest) -> Result<Vec<RuleSetFetch<'_>>> {
    if request.target == OutputTarget::SingBox {
        request.sing_box_minor()?;
    }
    let mut fetches = Vec::new();
    for (index, rule_set) in request.rule_sets.iter().enumerate() {
        validate_rule_source(rule_set)?;
        let url = fetch_url(rule_set, request.target).map_err(|problem| {
            SsconvError::InvalidRequest(format!("rule set {} cannot be used: {problem}", index + 1))
        })?;
        if let Some(url) = url {
            fetches.push(RuleSetFetch {
                rule_set,
                url,
                preset: source_family(&rule_set.source) == SourceFamily::MetaRules,
            });
        }
    }
    Ok(fetches)
}

/// The file the conversion needs for a rule set; None when the client downloads the rules itself.
/// The error does not quote the URL, which may contain a token.
pub(crate) fn fetch_url(
    src: &RuleSetSource,
    target: OutputTarget,
) -> std::result::Result<Option<String>, String> {
    let (url, _) = resolve_rule_source(src);
    if target == OutputTarget::Clash {
        return Ok(src.inline.then_some(url));
    }
    if source_family(&src.source) == SourceFamily::MetaRules {
        // The `.list` files have the same entries as the YAML ones, but are smaller and parse faster.
        let url = match url.strip_suffix(".yaml") {
            Some(base) => format!("{base}.list"),
            None => url,
        };
        return Ok((src.inline || target == OutputTarget::V2ray).then_some(url));
    }
    let (extension, owner) = match url_extension(&src.source).as_str() {
        "mrs" => (".mrs", "Clash (Mihomo)"),
        "srs" | "json" if target == OutputTarget::SingBox => return Ok(None),
        "srs" => (".srs", "sing-box"),
        "json" => (".json", "sing-box"),
        _ => return Ok(Some(url)),
    };
    Err(format!(
        "{extension} files are for {owner} only; for {} use the .yaml or .list version",
        target.label()
    ))
}

/// The lower-case file extension of a URL, or an empty string
pub(crate) fn url_extension(url: &str) -> String {
    let path = strip_url_query_fragment(url);
    let file = path.rsplit('/').next().unwrap_or("");
    file.rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default()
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
            "needs a name made of letters, digits and . _ - ! @",
        )
    } else if let Some(id) = source.strip_prefix("asn:") {
        let number = asn_number(id);
        (
            (1..=10).contains(&number.len()) && number.bytes().all(|b| b.is_ascii_digit()),
            "needs a number, for example asn:13335",
        )
    } else if let Some(rest) = strip_http_scheme(source) {
        (
            has_host(rest) && !source.contains(char::is_whitespace),
            "needs a host and must not contain spaces",
        )
    } else {
        (false, "is not supported")
    };
    if valid {
        return Ok(());
    }
    // A URL may contain a token.
    let shown = match source.split_once("://") {
        Some((scheme, _))
            if scheme.len() <= 8 && scheme.bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            format!("the {scheme}:// URL of a rule set")
        }
        Some(_) => "the URL of a rule set".to_string(),
        None if source.to_ascii_lowercase().starts_with("http") => {
            "the URL of a rule set".to_string()
        }
        None => format!("the rule source {source:?}"),
    };
    Err(SsconvError::InvalidRule(format!(
        "{shown} {problem}; use geosite:<name>, geoip:<name>, asn:<id> or an https://... URL"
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

/// Of all files that hold rules, also for clients other than the one a config is for
const RULE_FILE_EXTENSIONS: &[&str] = &["yaml", "yml", "list", "txt", "conf", "mrs", "srs", "json"];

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
    if let Some(payload) = yaml_payload(content)? {
        return parse_yaml_payload(&payload, behavior, policy);
    }

    // Fall back to .list format (plain text, one entry per line).
    parse_list_rule_set(content, behavior, policy)
}

/// The list at `payload:`, None if the content is not such a YAML file. Fails only if that is too
/// large to tell.
fn yaml_payload(content: &str) -> Result<Option<Vec<serde_yaml::Value>>> {
    let mut document = match yaml::parse(content) {
        // An error in v0.5.0 as well, and then the lines are the rules
        Ok(document) if document.has_long_number => return Ok(None),
        Ok(document) => document.value,
        Err(YamlError::Syntax) => return Ok(None),
        Err(YamlError::TooLarge) => {
            return Err(SsconvError::InvalidRule(
                "the YAML of a rule set is nested too deeply or has too many values".into(),
            ));
        }
    };
    let payload = document.get_mut("payload").map(std::mem::take);
    Ok(match payload {
        Some(serde_yaml::Value::Sequence(payload)) => Some(payload),
        _ => None,
    })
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

/// Parsed rule content for the JSON targets
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleEntries {
    pub domain: Vec<String>,
    /// The domain and its subdomains
    pub domain_suffix: Vec<String>,
    /// Subdomains only
    pub subdomain: Vec<String>,
    pub domain_keyword: Vec<String>,
    /// Anchored, in the syntax of Go's `regexp`
    pub domain_regex: Vec<String>,
    pub ip_cidr: Vec<String>,
    pub ip_cidr_no_resolve: Vec<String>,
    pub src_ip_cidr: Vec<String>,
    /// `80` or `8000-9000`
    pub dst_port: Vec<String>,
    pub src_port: Vec<String>,
    pub process_name: Vec<String>,
    /// Entries that have no equivalent or are malformed
    pub skipped: usize,
}

/// The most rule entries of one conversion to a JSON target. An entry takes many times more memory
/// than its text, because it is copied into the config, for Xray up to three times.
pub const MAX_RULE_ENTRIES: usize = 600_000;

/// How many entries a text counts as. Only unusually long ones count as more than one; without that,
/// the number of entries would say little about memory.
fn entry_weight(text: &str) -> usize {
    text.len().div_ceil(64).max(1)
}

/// Parse a YAML `payload:` or plain-text list into validated entries without duplicates.
///
/// Everything returned is safe to emit: one bad value would make the client refuse the whole config.
/// `remaining` starts at `MAX_RULE_ENTRIES` and is shared by all rule sets of the conversion.
pub fn parse_rule_entries(
    content: &str,
    behavior: &RuleBehavior,
    remaining: &mut usize,
) -> Result<RuleEntries> {
    let content = content.trim_start_matches('\u{feff}');
    let mut entries = RuleEntries::default();
    let mut add = |entries: &mut RuleEntries, line: &str| {
        let line = line.trim();
        if line.is_empty() || is_comment_line(line) {
            return Ok(());
        }
        let added = match behavior {
            RuleBehavior::Domain => entries.add_domain_pattern(line),
            RuleBehavior::IpCidr => normalize_cidr(line).map(|cidr| {
                entries.ip_cidr.push(cidr);
                1 // never long
            }),
            RuleBehavior::Classical => entries.add_classical(line),
        };
        let Some(added) = added else {
            entries.skipped += 1;
            return Ok(());
        };
        *remaining = remaining.checked_sub(added).ok_or_else(|| {
            SsconvError::InvalidRequest(format!(
                "the rule sets have more than {MAX_RULE_ENTRIES} entries together; \
                 use fewer or smaller rule sets"
            ))
        })?;
        Ok(())
    };

    // The YAML parser is slow, and plain lists can have over 100,000 lines.
    let may_be_yaml = content
        .lines()
        .map(str::trim_start)
        .any(|l| l.starts_with(['{', '"', '\'']) || l.starts_with("payload"));
    let payload = match may_be_yaml {
        true => yaml_payload(content)?,
        false => None,
    };
    if let Some(payload) = payload {
        for entry in payload {
            match entry.as_str() {
                Some(line) => add(&mut entries, line)?,
                None => entries.skipped += 1,
            }
        }
    } else {
        for line in content.lines() {
            add(&mut entries, line)?;
        }
    }

    for list in [
        &mut entries.domain,
        &mut entries.domain_suffix,
        &mut entries.subdomain,
        &mut entries.domain_keyword,
        &mut entries.domain_regex,
        &mut entries.ip_cidr,
        &mut entries.ip_cidr_no_resolve,
        &mut entries.src_ip_cidr,
        &mut entries.dst_port,
        &mut entries.src_port,
        &mut entries.process_name,
    ] {
        let mut seen = std::collections::HashSet::with_capacity(list.len());
        let is_new: Vec<bool> = list.iter().map(|e| seen.insert(e.as_str())).collect();
        let mut is_new = is_new.into_iter();
        list.retain(|_| is_new.next() == Some(true));
    }
    Ok(entries)
}

/// The methods return how many entries a line counts as, or None if it cannot be used.
impl RuleEntries {
    /// One line of a `domain` list. As in Mihomo, `+` and `*` stand for whole labels only.
    fn add_domain_pattern(&mut self, pattern: &str) -> Option<usize> {
        let (list, prefix, rest) = if let Some(rest) = pattern.strip_prefix("+.") {
            (&mut self.domain_suffix, r"(.+\.)?", rest)
        } else if let Some(rest) = pattern.strip_prefix('.') {
            (&mut self.subdomain, r".+\.", rest)
        } else {
            (&mut self.domain, "", pattern)
        };
        if !rest.contains('*') {
            return push_entry(list, normalize_domain(rest)?);
        }
        let labels = rest
            .split('.')
            .map(|label| match label {
                "*" => Some(r"[^.]+".to_string()),
                _ => normalize_domain(label),
            })
            .collect::<Option<Vec<_>>>()?;
        let regex = format!("^{prefix}{}$", labels.join(r"\."));
        push_entry(&mut self.domain_regex, regex)
    }

    /// One line of a `classical` list, such as `IP-CIDR,192.168.0.0/16,no-resolve`.
    fn add_classical(&mut self, line: &str) -> Option<usize> {
        let mut parts = line.split(',').map(str::trim);
        let kind = parts.next()?;
        let payload = parts.next().filter(|payload| !payload.is_empty())?;
        // Anything else here is a policy, which the rule set's own policy replaces.
        let (mut no_resolve, mut src) = (false, false);
        for option in parts {
            no_resolve |= option.eq_ignore_ascii_case("no-resolve");
            src |= option.eq_ignore_ascii_case("src");
        }

        if kind.eq_ignore_ascii_case("DOMAIN-WILDCARD") {
            return push_entry(&mut self.domain_regex, wildcard_regex(payload)?);
        }
        let rule_type = RuleType::parse_type(kind)?;
        match rule_type {
            RuleType::Domain => push_entry(&mut self.domain, normalize_domain(payload)?),
            RuleType::DomainSuffix => {
                push_entry(&mut self.domain_suffix, normalize_domain(payload)?)
            }
            RuleType::DomainKeyword => {
                push_entry(&mut self.domain_keyword, normalize_keyword(payload)?)
            }
            RuleType::IpCidr | RuleType::IpCidr6 => {
                let list = match (src, no_resolve) {
                    (true, _) => &mut self.src_ip_cidr,
                    (false, true) => &mut self.ip_cidr_no_resolve,
                    (false, false) => &mut self.ip_cidr,
                };
                push_entry(list, normalize_cidr(payload)?)
            }
            RuleType::SrcIpCidr => push_entry(&mut self.src_ip_cidr, normalize_cidr(payload)?),
            RuleType::SrcPort | RuleType::DstPort => {
                let ports = normalize_ports(payload)?;
                let count = ports.len();
                if rule_type == RuleType::SrcPort {
                    self.src_port.extend(ports);
                } else {
                    self.dst_port.extend(ports);
                }
                Some(count)
            }
            RuleType::ProcessName if !payload.contains(char::is_control) => {
                push_entry(&mut self.process_name, payload.to_string())
            }
            RuleType::ProcessName
            | RuleType::GeoIP
            | RuleType::GeoSite
            | RuleType::IpAsn
            | RuleType::RuleSet
            | RuleType::Match => None,
        }
    }
}

fn push_entry(list: &mut Vec<String>, entry: String) -> Option<usize> {
    let weight = entry_weight(&entry);
    list.push(entry);
    Some(weight)
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Lower-case, and in Punycode, which is what the clients compare with.
fn normalize_domain(domain: &str) -> Option<String> {
    let domain = if domain.is_ascii() {
        domain.to_ascii_lowercase()
    } else {
        match url::Host::parse(domain).ok()? {
            url::Host::Domain(domain) => domain,
            _ => return None,
        }
    };
    domain
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(is_domain_byte))
        .then_some(domain)
}

/// Like a domain, but it may start or end anywhere, e.g. `.google.`.
fn normalize_keyword(keyword: &str) -> Option<String> {
    if !keyword.is_ascii() {
        return normalize_domain(keyword);
    }
    keyword
        .bytes()
        .all(|b| is_domain_byte(b) || b == b'.')
        .then(|| keyword.to_ascii_lowercase())
}

/// In `DOMAIN-WILDCARD`, `*` is any text, dots included, and `?` is one character.
fn wildcard_regex(pattern: &str) -> Option<String> {
    let mut regex = String::from("^");
    for c in pattern.chars() {
        match c.to_ascii_lowercase() {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            '.' => regex.push_str(r"\."),
            c if u8::try_from(c).is_ok_and(is_domain_byte) => regex.push(c),
            _ => return None,
        }
    }
    regex.push('$');
    Some(regex)
}

/// Clears host bits; a bare IP gets the full prefix length.
///
/// An IPv4 address in IPv6 form becomes IPv4, which is how the clients see such a connection; Xray
/// even refuses the other form. A range that also covers other IPv6 addresses has no such equivalent.
fn normalize_cidr(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let ip: IpAddr = raw.split('/').next()?.parse().ok()?;
    let (network, prefix) = if raw.contains('/') {
        parse_cidr(raw)?
    } else {
        (ip, if ip.is_ipv4() { 32 } else { 128 })
    };
    if let IpAddr::V6(ip) = ip
        && ip.to_ipv4_mapped().is_some()
    {
        let prefix = prefix.checked_sub(96)?;
        return Some(format!("{}/{prefix}", network.to_canonical()));
    }
    Some(format!("{network}/{prefix}"))
}

/// `80`, `8000-9000`, or several of these separated by `/`
fn normalize_ports(raw: &str) -> Option<Vec<String>> {
    let port = |text: &str| {
        let text = text.trim();
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse::<u16>().ok())
            .flatten()
            .filter(|&port| port > 0)
    };
    raw.split('/')
        .map(|item| match item.split_once('-') {
            None => port(item).map(|port| port.to_string()),
            Some((first, last)) => {
                let (first, last) = (port(first)?, port(last)?);
                (first <= last).then(|| format!("{first}-{last}"))
            }
        })
        .collect()
}

/// Extract and normalize inline Mihomo rule-provider `payload:` entries from raw content.
///
/// Reads YAML `payload:` or plain-text `.list` content, strips `#`, `//`, and `;` comments,
/// filters out unsupported classical rule types (e.g. `USER-AGENT`, `URL-REGEX`),
/// strips any embedded 3rd-column policy while preserving `,no-resolve`, and deduplicates.
pub fn build_inline_payload_entries(content: &str, behavior: &RuleBehavior) -> Result<Vec<String>> {
    let mut entries: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let raw_lines: Vec<String> = if let Some(payload) = yaml_payload(content)? {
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
///
/// For a URL whose content goes into the config, see `embedded_names`.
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
    // Raw URL: take what is public, without trailing slashes, then extract filename stem
    let clean = public_url(source);
    let candidate = clean
        .trim_end_matches('/')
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

/// Generate a sanitized name for a rule-provider from its source identifier, without the parts of a
/// URL that can be secret by their nature (see `public_url`).
pub fn rule_provider_name(source: &str) -> String {
    let name = sanitize_name(&public_url(source).replace("://", "-"));
    if name.is_empty() {
        "rule".to_string()
    } else {
        name
    }
}

/// Replaces any character outside `[A-Za-z0-9_-]` with `-` (avoiding commas, spaces, slashes, dots,
/// or query delimiters that could break CSV rule syntax).
fn sanitize_name(text: &str) -> String {
    let sanitized: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    sanitized.trim_matches('-').to_string()
}

/// A URL without credentials, query and fragment; anything else unchanged
fn public_url(source: &str) -> String {
    let Some((scheme, rest)) = source.split_once("://") else {
        return source.to_string();
    };
    let (_, rest) = split_credentials(strip_url_query_fragment(rest));
    format!("{scheme}://{rest}")
}

/// `user:password` and the rest of a URL without its scheme, query and fragment
fn split_credentials(rest: &str) -> (&str, &str) {
    let host_end = rest.find(['/', '\\']).unwrap_or(rest.len());
    match rest[..host_end].rfind('@') {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => ("", rest),
    }
}

/// Names for the provider and the policy group of a rule set whose content is in the config. They do
/// not say where a custom list comes from: the directories in its URL can be secret too. Only the name
/// of a rule file is kept, unless that looks like a token.
pub(crate) fn embedded_names(source: &str) -> (String, String) {
    if source_family(source) == SourceFamily::MetaRules {
        return (rule_provider_name(source), group_name_from_source(source));
    }
    let url = public_url(source);
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once(['/', '\\']))
        .map_or("", |(_, path)| path);
    let file = path.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = file.rsplit_once('.').and_then(|(stem, extension)| {
        RULE_FILE_EXTENSIONS
            .contains(&extension.to_ascii_lowercase().as_str())
            .then_some(stem)
    });
    let Some(stem) = stem.filter(|stem| !looks_like_token(stem)) else {
        return ("rules".into(), "Custom".into());
    };
    let provider = match sanitize_name(stem) {
        name if name.is_empty() => "rules".into(),
        name => name,
    };
    (provider, group_name_from_source(file))
}

/// A short checksum of the parts of a URL that are in no name but can decide what it returns: the
/// credentials and the query. None without them.
pub(crate) fn secrets_checksum(source: &str) -> Option<String> {
    let (_, rest) = source.split_once("://")?;
    let (credentials, _) = split_credentials(strip_url_query_fragment(rest));
    let without_fragment = source.split('#').next().unwrap_or(source);
    let (_, query) = without_fragment.split_once('?').unwrap_or_default();
    let secrets = format!("{credentials}?{query}");
    (secrets.len() > 1).then(|| format!("{:08x}", fnv1a(&secrets) as u32))
}

/// Whether a file name has 10 or more letters and digits in a row that are hexadecimal, or that have a
/// digit somewhere else than in a number of up to 8 digits at the end, such as a date.
fn looks_like_token(stem: &str) -> bool {
    stem.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|run| run.len() >= 10)
        .any(|run| {
            let digits = run.len() - run.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            let word = &run[..run.len() - digits.min(8)];
            run.bytes().all(|b| b.is_ascii_hexdigit())
                || word.contains(|c: char| c.is_ascii_digit())
        })
}

/// The longest provider name that Clash can use as `./ruleset/<name>.yaml`: file systems allow 255
/// bytes per name.
pub(crate) const MAX_PROVIDER_NAME_BYTES: usize = 250;

/// The start of a provider name that is too long, and a checksum of all of it
pub(crate) fn shorten_provider_name(name: &str) -> String {
    format!("{:.100}-{:016x}", name, fnv1a(name))
}

/// FNV-1a. Unlike the hashes of `std` it never changes, and neither do the names of cached files.
fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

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
            ("https://user:SECRET@example.com/", "example.com"),
            ("https://user:SECRET@example.com?a/b.yaml", "example.com"),
        ] {
            assert_eq!(group_name_from_source(source), name, "{source}");
        }
        // Not validated here, and must not panic.
        for source in ["", "geosite:", "geosite:é中-x", "geoip:!@", "asn:"] {
            group_name_from_source(source);
        }
    }

    #[test]
    fn test_provider_names() {
        for (source, name) in [
            ("geosite:steam@cn", "geosite-steam-cn"),
            (
                "geosite:category-scholar-!cn",
                "geosite-category-scholar--cn",
            ),
            ("asn:13335", "asn-13335"),
            // As they were in v0.5.0
            (
                "https://example.com/a,b/x.yaml",
                "https-example-com-a-b-x-yaml",
            ),
            ("https://example.com/", "https-example-com"),
            (
                "https://cdn.example/gh/user/repo@main/https://x.example/a_b.list",
                "https-cdn-example-gh-user-repo-main-https-x-example-a_b-list",
            ),
            // Without what is secret by its nature
            (
                "https://user:SECRET@example.com:8443/x.yaml?token=SECRET#SECRET",
                "https-example-com-8443-x-yaml",
            ),
            ("HTTPS://SECRET@[::1]#SECRET?SECRET", "HTTPS----1"),
            (
                "https://example.com?next=https://SECRET@b/",
                "https-example-com",
            ),
            ("://", "rule"),
        ] {
            assert_eq!(rule_provider_name(source), name, "{source}");
        }
    }

    #[test]
    fn test_embedded_names() {
        for (source, provider, group) in [
            (
                "geosite:category-ads-all",
                "geosite-category-ads-all",
                "Ads-All",
            ),
            (
                "https://u:SECRET@SECRET.example/SECRET/My.Ads,2.YAML?k=SECRET.list#SECRET.list",
                "My-Ads-2",
                "My.Ads-2.YAML",
            ),
            ("https://h/SECRET/reject.conf", "reject", "reject.conf"),
            ("https://h/广告.list", "rules", "广告"),
            ("https://h/.yaml", "rules", "Custom"),
            ("https://h\\SECRET\\a.txt", "a", "a"),
            (
                "https://h/my-rules-2024.yaml",
                "my-rules-2024",
                "my-rules-2024",
            ),
            ("https://h/Apple_Domain.txt", "Apple_Domain", "Apple_Domain"),
            (
                "https://h/telegram20240131.list",
                "telegram20240131",
                "telegram20240131",
            ),
            (
                "https://h/GlobalMediaNoIP.list",
                "GlobalMediaNoIP",
                "GlobalMediaNoIP",
            ),
            (
                "https://h/1337x-decade.list",
                "1337x-decade",
                "1337x-decade",
            ),
            // Nothing that is the name of a rule file, or perhaps a token
            ("https://h/dir/8f2c1e7a90b34d6f.yaml", "rules", "Custom"),
            (
                "https://h/8f2c1e7a-90b3-4d6f-8a1b-0c9d8e7f6a5b.yaml",
                "rules",
                "Custom",
            ),
            ("https://h/rules-xK9mPq2LrT.list", "rules", "Custom"),
            ("https://h/abcdefghij1234567890.list", "rules", "Custom"),
            ("https://h/1735689600.txt", "rules", "Custom"),
            ("https://h/SECRET", "rules", "Custom"),
            ("https://h/SECRET/", "rules", "Custom"),
            ("https://h/SECRET.yaml/", "rules", "Custom"),
            ("https://h/SECRET.php?x=a.yaml", "rules", "Custom"),
            ("https://SECRET.yaml", "rules", "Custom"),
            ("https://SECRET:pw@h#/a.yaml", "rules", "Custom"),
        ] {
            let names = embedded_names(source);
            assert_eq!(names, (provider.into(), group.into()), "{source}");
        }
    }

    #[test]
    fn test_checksums_and_long_names() {
        // These must never change: clients keep files with such names.
        assert_eq!(
            secrets_checksum("https://h/x?a").as_deref(),
            Some("b4cbe53d")
        );
        assert_eq!(
            secrets_checksum("https://u:p@h/x#?a").as_deref(),
            Some("5e936e8f")
        );
        assert_eq!(
            secrets_checksum("https://u@h/x?a=1&b=2#f"),
            secrets_checksum("https://u@other/?a=1&b=2"),
        );
        let all: HashSet<_> = ["u@h", "u:p@h", "u:q@h", "h?u", "u@h?u", "h?"]
            .map(|url| secrets_checksum(&format!("https://{url}")))
            .into();
        assert_eq!(all.len(), 6);
        for none in [
            "https://h/x",
            "https://h/x?",
            "https://@h/x?#a",
            "https://h/u@x#?a",
            "geosite:steam@cn",
        ] {
            assert_eq!(secrets_checksum(none), None, "{none}");
        }
        let long = "x".repeat(300);
        assert_eq!(
            shorten_provider_name(&long),
            format!("{}-e78ddf9f1ba85555", "x".repeat(100))
        );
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

    // -- fetch lists and entries for the JSON targets --

    fn fetches(target: &str, sources: &[(&str, bool)]) -> Result<Vec<(String, bool)>> {
        let rule_sets: Vec<_> = sources
            .iter()
            .map(|(source, inline)| {
                serde_json::json!({"source": source, "policy": "Proxy", "inline": inline})
            })
            .collect();
        let request: ConversionRequest =
            serde_json::from_value(serde_json::json!({"target": target, "rule_sets": rule_sets}))
                .unwrap();
        let list = rule_sets_to_fetch(&request)?;
        Ok(list.into_iter().map(|f| (f.url, f.preset)).collect())
    }

    #[test]
    fn test_rule_sets_to_fetch() {
        let sources = [
            ("geosite:cn", false),
            ("geosite:google", true),
            ("geoip:cn", true),
            ("asn:AS13335", true),
            ("https://example.com/a.yaml?t=1", false),
            ("https://example.com/b.LIST", true),
        ];
        let geo = format!("{META_RULES_GEO_BASE}/");
        let asn = format!("{META_RULES_REPO_BASE}/asn/AS13335.list");
        let own = |url: &str| (format!("https://example.com/{url}"), false);
        assert_eq!(
            fetches("clash", &sources).unwrap(),
            [
                (format!("{geo}geosite/google.yaml"), true),
                (format!("{geo}geoip/cn.yaml"), true),
                (asn.clone(), true),
                own("b.LIST"),
            ]
        );
        let inline = [
            (format!("{geo}geosite/google.list"), true),
            (format!("{geo}geoip/cn.list"), true),
            (asn, true),
            own("a.yaml?t=1"),
            own("b.LIST"),
        ];
        assert_eq!(fetches("sing-box", &sources).unwrap(), inline);
        let all = fetches("v2ray", &sources).unwrap();
        assert_eq!(all[0], (format!("{geo}geosite/cn.list"), true));
        assert_eq!(all[1..], inline);
    }

    #[test]
    fn test_rule_sets_to_fetch_of_other_clients() {
        for (target, file, owner) in [
            ("sing-box", "x.mrs", Some("Clash (Mihomo)")),
            ("v2ray", "x.MRS", Some("Clash (Mihomo)")),
            ("v2ray", "x.srs", Some("sing-box")),
            ("v2ray", "x.json", Some("sing-box")),
            ("sing-box", "x.srs", None),
            ("sing-box", "x.json", None),
            ("clash", "x.mrs", None),
        ] {
            let url = format!("https://example.com/SECRET/{file}?token=SECRET");
            for inline in [false, true] {
                let got = fetches(target, &[("geosite:cn", false), (&url, inline)]);
                let Some(owner) = owner else {
                    let expected = target == "clash" && inline;
                    assert_eq!(got.unwrap().len(), usize::from(expected), "{target} {file}");
                    continue;
                };
                let err = got.unwrap_err();
                assert!(matches!(err, SsconvError::InvalidRequest(_)));
                let text = err.to_string();
                assert!(
                    text.contains("rule set 2") && text.contains(owner),
                    "{text}"
                );
                assert!(!text.contains("SECRET"), "{text}");
            }
        }
        let bad_url = fetches("clash", &[("https://example.com/SECRET x", false)]);
        assert!(!bad_url.unwrap_err().to_string().contains("SECRET"));
    }

    fn texts(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_domain_entries() {
        let lines = [
            "# comment",
            "+.Example.com",
            "+.example.com",
            ".sub.example",
            "a.example",
            "a.example",
            "*.x.example",
            "a.*.example",
            "+.*.y.example",
            ".*.z.example",
            "*",
            "+.中国",
            "",
            // Malformed, also in Mihomo
            "a*.example",
            "+",
            "+.",
            ".",
            "a..b",
            "a.example.",
            "a b",
            "a+b.example",
            "http://x",
            "a.example,Proxy",
            "+.+.x",
        ];
        let expected = RuleEntries {
            domain: texts(&["a.example"]),
            domain_suffix: texts(&["example.com", "xn--fiqs8s"]),
            subdomain: texts(&["sub.example"]),
            domain_regex: texts(&[
                r"^[^.]+\.x\.example$",
                r"^a\.[^.]+\.example$",
                r"^(.+\.)?[^.]+\.y\.example$",
                r"^.+\.[^.]+\.z\.example$",
                r"^[^.]+$",
            ]),
            skipped: 11,
            ..Default::default()
        };
        let list = lines.join("\r\n");
        let yaml = format!("# x\npayload:\n  - '{}'\n", lines.join("'\n  - '"));
        for content in [&list, &format!("\u{feff}{list}"), &yaml] {
            assert_eq!(entries_of(content, &RuleBehavior::Domain), expected);
        }
    }

    #[test]
    fn test_ip_entries() {
        let list = "1.2.3.4/24\n1.2.3.0/24\n1.1.1.1\n2001:DB8::1/32\n::1\n\
                    1.2.3.4/33\n1.2.3/24\n::/129\nexample.com\n1.1.1.1/+8\n";
        assert_eq!(
            entries_of(list, &RuleBehavior::IpCidr),
            RuleEntries {
                ip_cidr: texts(&["1.2.3.0/24", "1.1.1.1/32", "2001:db8::/32", "::1/128"]),
                skipped: 5,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_ipv4_in_ipv6_form() {
        let list = "IP-CIDR6,::ffff:1.2.3.0/120\nIP-CIDR6,::ffff:1.2.3.4,no-resolve\n\
            IP-CIDR,1.2.3.0/24\nIP-CIDR6,::ffff:102:304/112\nIP-CIDR6,::ffff:0:0/96\n\
            SRC-IP-CIDR,::ffff:10.0.0.1/104\nIP-CIDR6,::ffff:0:0/95\nIP-CIDR6,::ffff:1.2.3.4/0\n\
            IP-CIDR6,::1.2.3.4/120\n";
        assert_eq!(
            entries_of(list, &RuleBehavior::Classical),
            RuleEntries {
                ip_cidr: texts(&["1.2.3.0/24", "1.2.0.0/16", "0.0.0.0/0", "::102:300/120"]),
                ip_cidr_no_resolve: texts(&["1.2.3.4/32"]),
                src_ip_cidr: texts(&["10.0.0.0/8"]),
                skipped: 2,
                ..Default::default()
            }
        );
        let list = entries_of("::ffff:1.2.3.0/120\n::ffff:1.2.3.4", &RuleBehavior::IpCidr);
        assert_eq!(list.ip_cidr, ["1.2.3.0/24", "1.2.3.4/32"]);
    }

    #[test]
    fn test_classical_entries() {
        let good = "DOMAIN,A.example,DIRECT\ndomain-suffix,b.example\nDOMAIN-KEYWORD,Goo.\n\
            DOMAIN-WILDCARD,*.c?.example\nIP-CIDR,1.2.3.4/8\nIP-CIDR,1.2.3.4/16,Proxy,no-resolve\n\
            IP-CIDR6,::1/64,no-resolve\nIP-CIDR,9.9.9.9,src\nSRC-IP-CIDR,10.1.1.1/8\n\
            DST-PORT,80\nDST-PORT,1000-2000/443\nSRC-PORT,53\nPROCESS-NAME,My App.exe\n";
        let bad = "GEOIP,CN\nGEOSITE,cn\nIP-ASN,1\nRULE-SET,x\nMATCH\nMATCH,x\nUSER-AGENT,x\n\
            DOMAIN-REGEX,^(?=a)\nAND,((NETWORK,UDP),(DST-PORT,1))\nDOMAIN\nDOMAIN,\n\
            DOMAIN-SUFFIX,a b\nDOMAIN-KEYWORD,a/b\nIP-CIDR,1.2.3.4/40\nDST-PORT,0\n\
            DST-PORT,70000\nDST-PORT,20-10\nDST-PORT,80/x\nDST-PORT,\nDOMAIN-WILDCARD,(.*\njunk\n";
        assert_eq!(
            entries_of(&format!("{good}{bad}"), &RuleBehavior::Classical),
            RuleEntries {
                domain: texts(&["a.example"]),
                domain_suffix: texts(&["b.example"]),
                domain_keyword: texts(&["goo."]),
                domain_regex: texts(&[r"^.*\.c.\.example$"]),
                ip_cidr: texts(&["1.0.0.0/8"]),
                ip_cidr_no_resolve: texts(&["1.2.0.0/16", "::/64"]),
                src_ip_cidr: texts(&["9.9.9.9/32", "10.0.0.0/8"]),
                dst_port: texts(&["80", "1000-2000", "443"]),
                src_port: texts(&["53"]),
                process_name: texts(&["My App.exe"]),
                skipped: bad.lines().count(),
                ..Default::default()
            }
        );
        // YAML that is not a list of strings
        let odd = entries_of("payload: [1, null, 'DOMAIN,a']", &RuleBehavior::Classical);
        assert_eq!((odd.domain.len(), odd.skipped), (1, 2));
    }

    fn entries_of(content: &str, behavior: &RuleBehavior) -> RuleEntries {
        parse_rule_entries(content, behavior, &mut 1000).unwrap()
    }

    #[test]
    fn test_entry_limit() {
        let long = ["a".repeat(63), "b".repeat(63)].join(".");
        // (behavior, content, entries): skipped lines are free, duplicates and single ports are not.
        for (behavior, content, count) in [
            (
                RuleBehavior::Domain,
                "a.example\n+.b.example\na..b\n# c\na.example",
                3,
            ),
            (RuleBehavior::Domain, "payload: [a.example, '*.b', 1]", 2),
            // Long ones count once for every 64 bytes.
            (RuleBehavior::Domain, &long, 2),
            (RuleBehavior::IpCidr, "1.1.1.1\n::/0\nx", 2),
            (
                RuleBehavior::Classical,
                "DOMAIN,a\nDST-PORT,1/2/3-4\nMATCH\nDOMAIN-WILDCARD,*a",
                5,
            ),
        ] {
            let mut remaining = count + 1;
            parse_rule_entries(content, &behavior, &mut remaining).unwrap();
            assert_eq!(remaining, 1, "{content}");
            let mut remaining = count;
            parse_rule_entries(content, &behavior, &mut remaining).unwrap();
            let err = parse_rule_entries("a.example\n1.1.1.1\nDOMAIN,a", &behavior, &mut remaining);
            let err = err.unwrap_err();
            assert!(matches!(err, SsconvError::InvalidRequest(_)));
            assert!(
                err.to_string().contains(&MAX_RULE_ENTRIES.to_string()),
                "{err}"
            );
        }
    }

    #[test]
    fn test_source_errors_do_not_quote_urls() {
        for (source, shown) in [
            ("ftp://h/SECRET?SECRET", "ftp:// URL"),
            ("https://h/SECRET SECRET", "https:// URL"),
            ("SECRET=1://h", "the URL of a rule set"),
            ("geosite:https://h/SECRET", "the URL of a rule set"),
            ("https:/h/SECRET", "the URL of a rule set"),
            ("Clash:Apple", "\"Clash:Apple\""),
        ] {
            let err = validate(source, false).unwrap_err().to_string();
            assert!(err.contains(shown) && !err.contains("SECRET"), "{err}");
        }
    }
}
