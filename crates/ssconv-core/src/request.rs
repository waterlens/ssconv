use crate::error::{Result, SsconvError, quoted};
use crate::model::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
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

    /// User-configured Tailscale outbounds, added next to the subscription nodes
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "tailscale",
        deserialize_with = "deserialize_tailscale_outbounds"
    )]
    pub tailscale_outbounds: Vec<TailscaleOutboundConfig>,

    /// The sing-box version the config is for, e.g. "1.12"; unset means the current one.
    /// Only used for the sing-box target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sing_box_version: Option<String>,

    /// Whether the config is for someone who must not learn the URLs it is made from. Then Clash
    /// providers with embedded content get neutral names, which the JSON targets always have.
    ///
    /// Set by the server for short links, and not a part of the stored or encoded request.
    #[serde(skip)]
    pub hide_urls: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub enum OutputTarget {
    #[default]
    #[serde(rename = "clash", alias = "mihomo")]
    Clash,
    #[serde(rename = "sing-box", alias = "singbox")]
    SingBox,
    /// Xray's JSON format, which V2Ray itself no longer shares
    #[serde(rename = "v2ray", alias = "xray")]
    V2ray,
}

impl OutputTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clash => "clash",
            Self::SingBox => "sing-box",
            Self::V2ray => "v2ray",
        }
    }

    /// The name to use in messages
    pub fn label(self) -> &'static str {
        match self {
            Self::Clash => "Clash",
            Self::SingBox => "sing-box",
            Self::V2ray => "Xray",
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Clash => "text/yaml; charset=utf-8",
            Self::SingBox | Self::V2ray => "application/json; charset=utf-8",
        }
    }
}

impl std::str::FromStr for OutputTarget {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "clash" | "mihomo" => Ok(Self::Clash),
            "sing-box" | "singbox" => Ok(Self::SingBox),
            "v2ray" | "xray" => Ok(Self::V2ray),
            _ => Err(format!(
                "unknown target {}; expected clash, sing-box, or v2ray",
                quoted(value)
            )),
        }
    }
}

/// The oldest sing-box minor version whose config format ssconv writes
const MIN_SING_BOX_MINOR: u32 = 12;
/// Used when the request names no version
const CURRENT_SING_BOX_MINOR: u32 = 14;

impl Default for ConversionRequest {
    fn default() -> Self {
        Self {
            target: OutputTarget::Clash,
            subscriptions: Vec::new(),
            proxy_groups: default_proxy_groups(),
            rule_sets: Vec::new(),
            final_policy: default_final_policy(),
            clash_options: ClashOptions::default(),
            tailscale_outbounds: Vec::new(),
            sing_box_version: None,
            hide_urls: false,
        }
    }
}

impl ConversionRequest {
    /// The `x` of the sing-box 1.x version this config is for.
    pub fn sing_box_minor(&self) -> Result<u32> {
        let Some(version) = &self.sing_box_version else {
            return Ok(CURRENT_SING_BOX_MINOR);
        };
        let minor = version
            .strip_prefix("1.")
            .map(|rest| rest.split_once('.').map_or(rest, |(minor, _)| minor))
            // `u32::from_str` would also accept a leading '+'.
            .filter(|minor| minor.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|minor| minor.parse().ok());
        match minor {
            Some(minor) if minor >= MIN_SING_BOX_MINOR => Ok(minor),
            _ => Err(SsconvError::InvalidRequest(format!(
                "sing-box version {} is not supported; \
                 use 1.{MIN_SING_BOX_MINOR} or later, for example 1.{CURRENT_SING_BOX_MINOR}",
                quoted(version)
            ))),
        }
    }

    /// Check the Tailscale outbounds, including against this request's proxy groups:
    /// Mihomo keeps proxies and groups in one namespace and refuses a config with duplicates.
    pub fn validate_tailscale(&self) -> Result<()> {
        validate_tailscale_outbounds(&self.tailscale_outbounds)?;
        for outbound in &self.tailscale_outbounds {
            if self.proxy_groups.iter().any(|g| g.name == outbound.name) {
                return Err(SsconvError::InvalidRequest(format!(
                    "tailscale outbound '{}': name is already used by a proxy group",
                    outbound.name
                )));
            }
        }
        Ok(())
    }

    /// Every name that the request expects a group, node, outbound or built-in policy to have
    pub(crate) fn referenced_names(&self) -> HashSet<&str> {
        let members = self.proxy_groups.iter().flat_map(|g| &g.extra_proxies);
        let policies = self.rule_sets.iter().map(|rs| &rs.policy);
        let outbounds = self.tailscale_outbounds.iter();
        let dialers = outbounds.filter_map(|o| o.dialer_proxy.as_ref());
        // `https://1.1.1.1/dns-query#Proxy&h3=true`
        let dns = self.clash_options.dns.iter().flat_map(|dns| {
            [
                &dns.default_nameserver,
                &dns.proxy_server_nameserver,
                &dns.direct_nameserver,
                &dns.nameserver,
            ]
        });
        let detours = dns
            .flatten()
            .filter_map(|server| server.split_once('#'))
            .flat_map(|(_, options)| options.split('&'));
        members
            .chain(policies)
            .chain(dialers)
            .chain([&self.final_policy])
            .map(|name| name.trim())
            .chain(detours)
            .collect()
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
// Tailscale outbound specs
// ---------------------------------------------------------------------------

/// Keys listed when a spec uses an unknown one.
const TAILSCALE_SPEC_KEYS: &str = "name, hostname, auth-key, advertise-tags, control-url, \
    state-dir, ephemeral, udp, accept-routes, exit-node, exit-node-allow-lan-access, \
    dialer-proxy, interface-name, routing-mark, ip-version, include-in-proxy-group, cidrs, domains";

/// serde's own type errors quote the offending value, which may be an auth key, so convert
/// through `Value` and report only the outbound's position and the field.
fn deserialize_tailscale_outbounds<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<TailscaleOutboundConfig>, D::Error> {
    use serde::de::Error;

    let Value::Array(items) = Value::deserialize(deserializer)? else {
        return Err(D::Error::custom("tailscale_outbounds must be a list"));
    };
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| {
            tailscale_outbound_from_json(item).map_err(|reason| {
                D::Error::custom(format!("tailscale outbound #{}: {reason}", index + 1))
            })
        })
        .collect()
}

fn tailscale_outbound_from_json(
    value: Value,
) -> std::result::Result<TailscaleOutboundConfig, String> {
    let Value::Object(fields) = &value else {
        return Err("must be a JSON object".into());
    };
    if let Ok(outbound) = TailscaleOutboundConfig::deserialize(&value) {
        return Ok(outbound);
    }
    // Unknown keys are ignored, so a field that fails on its own has a known, printable name.
    let bad_field = fields.iter().find(|(key, value)| {
        let single = serde_json::json!({ key.as_str(): value });
        TailscaleOutboundConfig::deserialize(single).is_err()
    });
    Err(match bad_field {
        Some((key, _)) => format!("{key} has the wrong type"),
        None => "a field is set twice under different spellings".into(),
    })
}

/// Parse one spec: a JSON object `{...}` or `key=value,key=value`.
///
/// An omitted name becomes `tailscale`. Lists in the `key=value` form are separated by `|`.
pub fn parse_tailscale_spec(spec: &str) -> Result<TailscaleOutboundConfig> {
    parse_spec(spec)
        .map(|(outbound, _)| outbound)
        .map_err(|reason| SsconvError::InvalidRequest(format!("tailscale spec: {reason}")))
}

/// Parse several specs, number the ones that omitted `name`, and validate the resulting list.
pub fn parse_tailscale_specs<S: AsRef<str>>(specs: &[S]) -> Result<Vec<TailscaleOutboundConfig>> {
    let mut parsed = Vec::with_capacity(specs.len());
    for (index, spec) in specs.iter().enumerate() {
        parsed.push(parse_spec(spec.as_ref()).map_err(|reason| {
            SsconvError::InvalidRequest(format!("tailscale spec {}: {reason}", index + 1))
        })?);
    }

    // Explicit names win wherever they appear in the list.
    let explicit: HashSet<String> = parsed
        .iter()
        .filter(|(_, has_name)| *has_name)
        .map(|(outbound, _)| outbound.name.clone())
        .collect();
    let mut free_names = std::iter::once("tailscale".to_string())
        .chain((2..).map(|n: usize| format!("tailscale-{n}")))
        .filter(|name| !explicit.contains(name));

    let mut outbounds = Vec::with_capacity(parsed.len());
    for (mut outbound, has_name) in parsed {
        if !has_name && let Some(name) = free_names.next() {
            outbound.name = name;
        }
        outbounds.push(outbound);
    }
    validate_tailscale_outbounds(&outbounds)?;
    Ok(outbounds)
}

/// Parse one spec and report whether it gave a name.
///
/// Errors never quote the spec: a bare auth key may have been pasted as the whole of it.
fn parse_spec(spec: &str) -> std::result::Result<(TailscaleOutboundConfig, bool), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("must not be blank".into());
    }
    if spec.starts_with('{') {
        // Parsing to `Value` can only fail on syntax, and those messages carry no input text.
        let value: Value = serde_json::from_str(spec).map_err(|e| format!("invalid JSON: {e}"))?;
        let has_name = value.get("name").is_some();
        return Ok((tailscale_outbound_from_json(value)?, has_name));
    }

    let mut outbound = TailscaleOutboundConfig::default();
    let mut seen = HashSet::new();
    for (index, item) in spec.split(',').enumerate() {
        let position = index + 1;
        let Some((key, value)) = item.split_once('=') else {
            return Err(format!(
                "item {position} is not key=value; values containing commas need the JSON form"
            ));
        };
        let key = key.trim().to_ascii_lowercase().replace('_', "-");
        let value = value.trim();
        // An empty value means "not set".
        let text = (!value.is_empty()).then(|| value.to_string());
        let flag = || match value.to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" => Ok(Some(false)),
            _ => Err(format!("item {position}: {key} must be true or false")),
        };
        let list = || {
            value
                .split('|')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(String::from)
        };

        let mut repeatable = false;
        match key.as_str() {
            "name" => outbound.name = value.to_string(),
            "hostname" => outbound.hostname = text,
            "auth-key" => outbound.auth_key = text,
            "control-url" => outbound.control_url = text,
            "state-dir" => outbound.state_dir = text,
            "ephemeral" => outbound.ephemeral = flag()?,
            "udp" => outbound.udp = flag()?.unwrap_or(outbound.udp),
            "accept-routes" => outbound.accept_routes = flag()?,
            "exit-node" => outbound.exit_node = text,
            "exit-node-allow-lan-access" => outbound.exit_node_allow_lan_access = flag()?,
            "dialer-proxy" => outbound.dialer_proxy = text,
            "interface-name" => outbound.interface_name = text,
            "routing-mark" => {
                outbound.routing_mark = text
                    .map(|mark| mark.parse())
                    .transpose()
                    .map_err(|_| format!("item {position}: {key} must be a 32-bit integer"))?;
            }
            "ip-version" => outbound.ip_version = text,
            "include-in-proxy-group" => outbound.include_in_proxy_group = flag()?,
            "advertise-tags" => {
                outbound.advertise_tags.extend(list());
                repeatable = true;
            }
            "cidrs" | "extra-cidrs" | "subnets" => {
                outbound.cidrs.extend(list());
                repeatable = true;
            }
            "domains" | "extra-domains" => {
                outbound.domains.extend(list());
                repeatable = true;
            }
            _ => {
                return Err(format!(
                    "item {position} has an unknown key; supported keys: {TAILSCALE_SPEC_KEYS}"
                ));
            }
        }
        if !repeatable && !seen.insert(key.clone()) {
            return Err(format!("item {position} repeats {key}"));
        }
    }
    let has_name = seen.contains("name");
    Ok((outbound, has_name))
}

/// Split a `tailscale` query value into specs: one per line, except that a JSON object may
/// span several lines.
fn split_tailscale_specs(value: &str) -> Vec<&str> {
    let mut specs = Vec::new();
    let mut rest = value.trim_start();
    while !rest.is_empty() {
        let end = if rest.starts_with('{') {
            let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<Value>();
            match stream.next() {
                Some(Ok(_)) => stream.byte_offset(),
                // Broken JSON has no known end; parsing the spec will report the error.
                _ => rest.len(),
            }
        } else {
            rest.find('\n').unwrap_or(rest.len())
        };
        let (spec, tail) = rest.split_at(end);
        specs.push(spec);
        rest = tail.trim_start();
    }
    specs
}

// ---------------------------------------------------------------------------
// URL encoding / decoding
//
// Two modes:
// 1. Simple: individual query params  (?target=clash&sub=URL1|URL2&rules=geosite:google>Proxy)
//            `sub`, `rules`, `groups` and `tailscale` may be repeated
// 2. Full:   compressed JSON blob     (?q=BASE64URL(DEFLATE(JSON)))
// ---------------------------------------------------------------------------

/// Encode a ConversionRequest into a compact URL query parameter value.
/// Returns the base64url-encoded, deflate-compressed JSON.
pub fn encode_request(req: &ConversionRequest) -> Result<String> {
    fn failed(e: impl std::fmt::Display) -> SsconvError {
        SsconvError::Encoding(format!("the request cannot be encoded: {e}"))
    }
    let json = serde_json::to_string(req).map_err(failed)?;
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(json.as_bytes()).map_err(failed)?;
    let compressed = encoder.finish().map_err(failed)?;
    Ok(URL_SAFE_NO_PAD.encode(&compressed))
}

/// Decode a compact `q` parameter value back into a ConversionRequest.
///
/// Enforces two size limits to prevent compression-bomb attacks:
/// 1. The encoded string must not exceed [`MAX_ENCODED_Q_LEN`] bytes.
/// 2. The decompressed JSON must not exceed [`MAX_DECOMPRESSED_Q_LEN`] bytes.
pub fn decode_request(encoded: &str) -> Result<ConversionRequest> {
    let damaged = |problem: &str| SsconvError::Encoding(format!("the encoded request {problem}"));
    if encoded.len() > MAX_ENCODED_Q_LEN {
        return Err(SsconvError::InvalidRequest(format!(
            "the encoded request is too large ({} bytes, max {MAX_ENCODED_Q_LEN})",
            encoded.len()
        )));
    }

    let compressed = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| damaged("is not valid base64url"))?;

    // Use Take to bound decompression — read at most MAX_DECOMPRESSED_Q_LEN + 1
    // bytes so we can detect overflow without unbounded allocation.
    let decoder = DeflateDecoder::new(&compressed[..]);
    let mut limited = decoder.take(MAX_DECOMPRESSED_Q_LEN as u64 + 1);
    let mut json_bytes = Vec::new();
    limited
        .read_to_end(&mut json_bytes)
        .map_err(|_| damaged("cannot be decompressed"))?;

    if json_bytes.len() > MAX_DECOMPRESSED_Q_LEN {
        return Err(SsconvError::InvalidRequest(format!(
            "the decoded request is too large (> {MAX_DECOMPRESSED_Q_LEN} bytes)"
        )));
    }

    let json = String::from_utf8(json_bytes).map_err(|_| damaged("is not valid UTF-8"))?;

    serde_json::from_str(&json).map_err(|e| {
        // serde quotes a value of the wrong type.
        let reason = match e.to_string() {
            text if text.contains("://") => format!(
                "a field has the wrong type at line {} column {}",
                e.line(),
                e.column()
            ),
            text => text,
        };
        if e.is_data() {
            SsconvError::Encoding(reason)
        } else {
            damaged(&format!("is not valid JSON ({reason})"))
        }
    })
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
        req.target = target.parse().map_err(SsconvError::InvalidRequest)?;
    }

    req.sing_box_version = ["sing_box_version", "sing-box-version"]
        .iter()
        .filter_map(|key| params.get(*key))
        .map(|version| version.trim())
        .find(|version| !version.is_empty())
        .map(String::from);
    if req.target == OutputTarget::SingBox {
        req.sing_box_minor()?;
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

    if let Some(mode) = params.get("ipv6_mode").or_else(|| params.get("ipv6-mode")) {
        req.clash_options.ipv6_mode = mode
            .parse::<Ipv6Mode>()
            .map_err(SsconvError::InvalidRequest)?;
    }

    if let Some(value) = ["reality_mlkem", "reality-mlkem"]
        .iter()
        .filter_map(|key| params.get(*key))
        .find(|value| !value.trim().is_empty())
    {
        req.clash_options.reality_mlkem = match value.to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                return Err(SsconvError::InvalidRequest(format!(
                    "reality_mlkem is {}; expected true or false",
                    quoted(value)
                )));
            }
        };
    }

    // Proxy groups from simple param: "name:type,name:type"
    // Parsed before rules so rules without explicit `>policy` default to the primary group.
    if let Some(groups) = params.get("groups") {
        let mut parsed_groups = Vec::new();
        for entry in groups.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((name, gtype)) = entry.split_once(':') else {
                return Err(SsconvError::InvalidRequest(format!(
                    "group {} has no type; expected name:type",
                    quoted(entry)
                )));
            };
            let name = name.trim();
            if name.is_empty() {
                return Err(SsconvError::InvalidRequest(format!(
                    "empty group name in {}",
                    quoted(entry)
                )));
            }
            let group_type = match gtype.trim() {
                "select" => ProxyGroupType::Select,
                "url-test" => ProxyGroupType::UrlTest,
                "fallback" => ProxyGroupType::Fallback,
                "load-balance" => ProxyGroupType::LoadBalance,
                "relay" => ProxyGroupType::Relay,
                other => {
                    // In `https://…:select` the type starts after the scheme.
                    let other = if entry.contains("://") { entry } else { other };
                    return Err(SsconvError::InvalidRequest(format!(
                        "unknown group type {}; expected select, url-test, fallback, load-balance, or relay",
                        quoted(other)
                    )));
                }
            };
            let needs_probe = matches!(
                group_type,
                ProxyGroupType::UrlTest | ProxyGroupType::Fallback | ProxyGroupType::LoadBalance
            );
            parsed_groups.push(ProxyGroupConfig {
                name: name.to_string(),
                group_type: group_type.clone(),
                filter: None,
                extra_proxies: if matches!(group_type, ProxyGroupType::Select) {
                    vec!["DIRECT".into()]
                } else {
                    Vec::new()
                },
                url: if needs_probe {
                    Some("http://www.gstatic.com/generate_204".into())
                } else {
                    None
                },
                interval: if needs_probe { Some(300) } else { None },
                tolerance: None,
                policy_only: false,
            });
        }
        if !parsed_groups.is_empty() {
            req.proxy_groups = parsed_groups;
        }
    }

    // Tailscale outbounds, one spec per line. Checked after groups to catch name clashes.
    if let Some(tailscale) = params.get("tailscale") {
        req.tailscale_outbounds = parse_tailscale_specs(&split_tailscale_specs(tailscale))?;
        req.validate_tailscale()?;
    }

    let default_rule_policy = req
        .proxy_groups
        .iter()
        .find(|g| g.name == "Proxy")
        .or_else(|| req.proxy_groups.iter().find(|g| !g.policy_only))
        .map(|g| g.name.as_str())
        .unwrap_or("Proxy")
        .to_string();

    // Rules: comma-separated, format "source>policy" or "source" (uses default policy)
    if let Some(rules) = params.get("rules") {
        req.rule_sets = rules
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|entry| {
                let (source, policy) = if let Some((s, p)) = entry.split_once('>') {
                    (s.trim().to_string(), p.trim().to_string())
                } else {
                    (entry.trim().to_string(), default_rule_policy.clone())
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

    // Clash options
    if let Some(port) = params.get("port") {
        let p: u16 = port.parse().map_err(|_| {
            SsconvError::InvalidRequest(format!(
                "port is {}; expected a number from 1 to 65535",
                quoted(port)
            ))
        })?;
        if p == 0 {
            return Err(SsconvError::InvalidRequest(
                "port is '0'; expected a number from 1 to 65535".into(),
            ));
        }
        req.clash_options.mixed_port = p;
    }

    Ok(req)
}

/// Parse from key-value pairs (supports repeated `sub`, `rules`, `groups`, and `tailscale` params).
pub fn parse_from_query_pairs(params: &[(String, String)]) -> Result<ConversionRequest> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in params {
        match k.as_str() {
            "sub" => {
                map.entry(k.clone())
                    .and_modify(|existing| {
                        if !existing.is_empty() && !v.is_empty() {
                            existing.push('|');
                        }
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            }
            "rules" | "groups" => {
                map.entry(k.clone())
                    .and_modify(|existing| {
                        if !existing.is_empty() && !v.is_empty() {
                            existing.push(',');
                        }
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            }
            "tailscale" => {
                map.entry(k.clone())
                    .and_modify(|existing| {
                        if !existing.is_empty() && !v.is_empty() {
                            existing.push('\n');
                        }
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            }
            _ => {
                map.insert(k.clone(), v.clone());
            }
        }
    }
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
            tailscale_outbounds: Vec::new(),
            sing_box_version: None,
            hide_urls: true,
        };
        let encoded = encode_request(&req).unwrap();
        let decoded = decode_request(&encoded).unwrap();
        assert_eq!(decoded.subscriptions, req.subscriptions);
        assert_eq!(decoded.rule_sets.len(), 1);
        assert_eq!(decoded.rule_sets[0].source, "geosite:google");
        assert!(decoded.clash_options.mrs_rule_providers);
        // Only the server says for whom a config is.
        assert!(!decoded.hide_urls);
        let asked: ConversionRequest = serde_json::from_str(r#"{"hide_urls": true}"#).unwrap();
        assert!(!asked.hide_urls);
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

    fn clash_options(query: &[(&str, &str)]) -> Result<ClashOptions> {
        let pairs: Vec<_> = query
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        parse_from_query_pairs(&pairs).map(|req| req.clash_options)
    }

    #[test]
    fn test_parse_ipv6_mode_query() {
        assert_eq!(clash_options(&[]).unwrap(), ClashOptions::default());
        for mode in [
            Ipv6Mode::RuleBased,
            Ipv6Mode::StrictBlock,
            Ipv6Mode::Unrestricted,
        ] {
            for key in ["ipv6_mode", "ipv6-mode"] {
                let opts = clash_options(&[(key, mode.as_str())]).unwrap();
                assert_eq!(opts.ipv6_mode, mode);
            }
        }
        let both = [("ipv6_mode", "strict-block"), ("ipv6-mode", "unrestricted")];
        assert_eq!(
            clash_options(&both).unwrap().ipv6_mode,
            Ipv6Mode::StrictBlock
        );
        for bad in ["", " ", "strict", "Strict-Block", "strict_block"] {
            for key in ["ipv6_mode", "ipv6-mode"] {
                let err = clash_options(&[(key, bad)]).unwrap_err();
                assert!(matches!(err, SsconvError::InvalidRequest(_)), "{bad:?}");
            }
        }
    }

    #[test]
    fn test_parse_reality_mlkem_query() {
        assert!(clash_options(&[]).unwrap().reality_mlkem);
        for (value, expected) in [
            ("true", true),
            ("TRUE", true),
            ("1", true),
            ("false", false),
            ("False", false),
            ("0", false),
            ("", true),
            (" ", true),
        ] {
            for key in ["reality_mlkem", "reality-mlkem"] {
                let opts = clash_options(&[(key, value)]).unwrap();
                assert_eq!(opts.reality_mlkem, expected, "{key}={value:?}");
            }
        }
        for (query, expected) in [
            ([("reality_mlkem", "0"), ("reality-mlkem", "1")], false),
            ([("reality_mlkem", "1"), ("reality-mlkem", "0")], true),
            // Blank counts as omitted, so the other spelling is the only one given.
            ([("reality_mlkem", ""), ("reality-mlkem", "0")], false),
        ] {
            assert_eq!(clash_options(&query).unwrap().reality_mlkem, expected);
        }
        for bad in ["yes", "off", "2", "null"] {
            for key in ["reality_mlkem", "reality-mlkem"] {
                let err = clash_options(&[(key, bad)]).unwrap_err();
                assert!(matches!(err, SsconvError::InvalidRequest(_)), "{bad:?}");
            }
        }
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

    #[test]
    fn test_parse_query_pairs_joins_repeated_sub_rules_groups_and_validates() {
        let pairs = vec![
            ("sub".into(), "https://a.example.com/s1".into()),
            ("sub".into(), "https://b.example.com/s2".into()),
            ("groups".into(), "Main:select".into()),
            ("groups".into(), "Chain:relay".into()),
            ("rules".into(), "geosite:google".into()),
            ("rules".into(), "geoip:cn>DIRECT".into()),
        ];
        let req = parse_from_query_pairs(&pairs).unwrap();
        assert_eq!(req.subscriptions.len(), 2);
        assert_eq!(req.proxy_groups.len(), 2);
        assert_eq!(req.proxy_groups[1].group_type, ProxyGroupType::Relay);
        // Rule without explicit policy should default to custom primary group "Main"
        assert_eq!(req.rule_sets[0].policy, "Main");
        assert_eq!(req.rule_sets[1].policy, "DIRECT");

        // Invalid group syntax / unknown type / invalid port should error
        let mut bad_group = BTreeMap::new();
        bad_group.insert("groups".into(), "NoColon".into());
        assert!(parse_from_query(&bad_group).is_err());

        let mut bad_type = BTreeMap::new();
        bad_type.insert("groups".into(), "Main:bogus".into());
        assert!(parse_from_query(&bad_type).is_err());

        let mut bad_port = BTreeMap::new();
        bad_port.insert("port".into(), "0".into());
        assert!(parse_from_query(&bad_port).is_err());
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn names(outbounds: &[TailscaleOutboundConfig]) -> Vec<&str> {
        outbounds.iter().map(|o| o.name.as_str()).collect()
    }

    fn full_outbound() -> TailscaleOutboundConfig {
        TailscaleOutboundConfig {
            name: "home".into(),
            hostname: Some("phone".into()),
            auth_key: Some("tskey-client-x?ephemeral=false".into()),
            advertise_tags: vec!["tag:a".into(), "tag:b".into()],
            control_url: Some("https://hs.example.com".into()),
            state_dir: Some("ts/home".into()),
            ephemeral: Some(true),
            udp: false,
            accept_routes: Some(true),
            exit_node: Some("auto:any".into()),
            exit_node_allow_lan_access: Some(false),
            dialer_proxy: Some("Proxy".into()),
            interface_name: Some("en0".into()),
            routing_mark: Some(4_294_967_295),
            ip_version: Some("ipv4-prefer".into()),
            include_in_proxy_group: Some(true),
            cidrs: vec!["192.168.1.0/24".into(), "fd00::/8".into()],
            domains: vec!["home.lan".into(), "corp.example".into()],
        }
    }

    const FULL_SPEC: &str = "name=home,hostname=phone,auth-key=tskey-client-x?ephemeral=false,\
        advertise-tags=tag:a|tag:b,control-url=https://hs.example.com,state-dir=ts/home,\
        ephemeral=yes,udp=off,accept-routes=1,exit-node=auto:any,\
        exit-node-allow-lan-access=NO,dialer-proxy=Proxy,interface-name=en0,\
        routing-mark=4294967295,ip-version=ipv4-prefer,include-in-proxy-group=True,\
        cidrs=192.168.1.0/24|fd00::/8,domains=home.lan|corp.example";

    #[test]
    fn test_request_without_tailscale_does_not_mention_it() {
        let json = serde_json::to_string(&ConversionRequest::default()).unwrap();
        assert!(!json.contains("tailscale"), "{json}");
        let req: ConversionRequest = serde_json::from_str("{}").unwrap();
        assert!(req.tailscale_outbounds.is_empty());
    }

    #[test]
    fn test_request_json_accepts_both_tailscale_keys() {
        for key in ["tailscale", "tailscale_outbounds"] {
            let json = format!(r#"{{"{key}": [{{"name": "home", "auth-key": "k"}}]}}"#);
            let req: ConversionRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(req.tailscale_outbounds[0].name, "home");
            assert_eq!(req.tailscale_outbounds[0].auth_key.as_deref(), Some("k"));
        }
    }

    #[test]
    fn test_request_json_type_errors_name_the_field_but_not_the_value() {
        for (json, expected) in [
            (r#"{"tailscale": "SECRET"}"#, "must be a list"),
            (r#"{"tailscale": ["SECRET"]}"#, "#1: must be a JSON object"),
            (
                r#"{"tailscale": [{}, {"udp": "SECRET"}]}"#,
                "#2: udp has the wrong type",
            ),
            (
                r#"{"tailscale": [{"auth_key": "SECRET", "auth-key": "SECRET"}]}"#,
                "#1: a field is set twice",
            ),
        ] {
            let err = serde_json::from_str::<ConversionRequest>(json)
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{err}");
            assert!(!err.contains("SECRET"), "{err}");
        }
    }

    #[test]
    fn test_encode_decode_roundtrip_with_tailscale() {
        let req = ConversionRequest {
            tailscale_outbounds: vec![full_outbound(), TailscaleOutboundConfig::default()],
            ..Default::default()
        };
        let decoded = decode_request(&encode_request(&req).unwrap()).unwrap();
        assert_eq!(decoded.tailscale_outbounds, req.tailscale_outbounds);
    }

    #[test]
    fn test_validate_tailscale_rejects_group_name() {
        let mut req = ConversionRequest {
            tailscale_outbounds: vec![TailscaleOutboundConfig {
                name: "Auto".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = req.validate_tailscale().unwrap_err();
        assert!(matches!(err, SsconvError::InvalidRequest(_)));
        assert!(err.to_string().contains("'Auto': name is already used"));

        req.proxy_groups.retain(|g| g.name != "Auto");
        req.validate_tailscale().unwrap();
        // It also runs the checks that do not need the groups.
        req.tailscale_outbounds[0].name = "DIRECT".into();
        assert!(req.validate_tailscale().is_err());
    }

    #[test]
    fn test_parse_tailscale_spec_shorthand_equals_json() {
        assert_eq!(parse_tailscale_spec(FULL_SPEC).unwrap(), full_outbound());
        let json = serde_json::to_string_pretty(&full_outbound()).unwrap();
        assert_eq!(parse_tailscale_spec(&json).unwrap(), full_outbound());
    }

    #[test]
    fn test_parse_tailscale_spec_shorthand_details() {
        let parsed = parse_tailscale_spec(
            " NAME = home , Auth_Key = a=b , subnets=10.0.0.0/8|, extra_cidrs=fd00::/8,\
             extra-domains=a.lan,domains= b.lan | c.lan ,hostname=,udp=,routing-mark=",
        )
        .unwrap();
        assert_eq!(
            parsed,
            TailscaleOutboundConfig {
                name: "home".into(),
                auth_key: Some("a=b".into()),
                cidrs: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
                domains: vec!["a.lan".into(), "b.lan".into(), "c.lan".into()],
                ..Default::default()
            }
        );
        assert_eq!(parse_tailscale_spec("udp=1").unwrap().name, "tailscale");
        assert_eq!(parse_tailscale_spec("{}").unwrap().name, "tailscale");

        // A blank explicit name is kept, and rejected by validation.
        assert_eq!(parse_tailscale_spec("name=").unwrap().name, "");
        assert!(parse_tailscale_specs(&["name="]).is_err());
        assert!(parse_tailscale_specs(&[r#"{"name": ""}"#]).is_err());
    }

    #[test]
    fn test_parse_tailscale_spec_errors() {
        for (spec, expected) in [
            ("", "blank"),
            ("  \n", "blank"),
            ("name=a,,udp=1", "item 2 is not key=value"),
            ("name=a,cidrs=10.0.0.0/8,fd00::/8", "need the JSON form"),
            ("name=a,colour=red", "item 2 has an unknown key"),
            ("name=a,colour=", "supported keys: name, hostname"),
            ("udp=maybe", "udp must be true or false"),
            ("routing-mark=-1", "routing-mark must be"),
            ("auth-key=a,auth_key=b", "item 2 repeats auth-key"),
            ("udp=,udp=1", "item 2 repeats udp"),
            (r#"{"name": "#, "invalid JSON"),
            ("{} x", "invalid JSON"),
            (r#"{"udp": "x"}"#, "udp has the wrong type"),
        ] {
            let err = parse_tailscale_spec(spec).unwrap_err();
            assert!(matches!(err, SsconvError::InvalidRequest(_)), "{err:?}");
            assert!(err.to_string().contains(expected), "{spec}: {err}");
        }
    }

    #[test]
    fn test_parse_tailscale_spec_errors_do_not_leak_keys() {
        for spec in [
            "tskey-auth-SECRET",
            "tskey-client-SECRET?ephemeral=false",
            "name=home,tskey-auth-SECRET",
            "name=home,tskey-client-SECRET?ephemeral=false&preauthorized=true",
            "udp=tskey-auth-SECRET",
            "routing-mark=tskey-auth-SECRET",
            "auth-key=tskey-auth-SECRET,auth-key=tskey-auth-SECRET",
            "auth-key=tskey-client-SECRET",
            r#"{"udp": "tskey-auth-SECRET"}"#,
            r#"{"auth_key": "tskey-auth-SECRET""#,
            r#"{"auth_key": tskey-auth-SECRET}"#,
        ] {
            let from_list = parse_tailscale_specs(&[spec]).unwrap_err();
            let from_query = parse_from_query_pairs(&pairs(&[("tailscale", spec)])).unwrap_err();
            for err in [from_list, from_query] {
                assert!(!format!("{err} {err:?}").contains("SECRET"), "{err}");
            }
        }
    }

    #[test]
    fn test_parse_tailscale_specs_auto_numbering() {
        for (specs, expected) in [
            (vec!["udp=1"], vec!["tailscale"]),
            (
                vec!["udp=1", "{}", "udp=0"],
                vec!["tailscale", "tailscale-2", "tailscale-3"],
            ),
            (
                vec!["udp=1", "name=tailscale"],
                vec!["tailscale-2", "tailscale"],
            ),
            (
                vec!["udp=1", "name=home", "{}", r#"{"name": "tailscale-2"}"#],
                vec!["tailscale", "home", "tailscale-3", "tailscale-2"],
            ),
        ] {
            assert_eq!(names(&parse_tailscale_specs(&specs).unwrap()), expected);
        }
        assert!(parse_tailscale_specs(&["name=a", "name=a"]).is_err());
        assert!(parse_tailscale_specs::<&str>(&[]).unwrap().is_empty());

        let err = parse_tailscale_specs(&["name=a", "oops"]).unwrap_err();
        assert!(err.to_string().contains("tailscale spec 2: item 1"));
    }

    #[test]
    fn test_parse_query_repeated_tailscale() {
        let pretty = serde_json::to_string_pretty(&full_outbound()).unwrap();
        let req = parse_from_query_pairs(&pairs(&[
            ("tailscale", "hostname=one"),
            ("tailscale", &pretty),
            ("tailscale", ""),
            (
                "tailscale",
                "{\n  \"hostname\": \"a}\\nb\"\n}\r\n\nname=work,udp=0",
            ),
        ]))
        .unwrap();
        let outbounds = &req.tailscale_outbounds;
        assert_eq!(
            names(outbounds),
            ["tailscale", "home", "tailscale-2", "work"]
        );
        assert_eq!(outbounds[1], full_outbound());
        assert_eq!(outbounds[2].hostname.as_deref(), Some("a}\nb"));
        assert!(!outbounds[3].udp);

        for empty in ["", " \n "] {
            let req = parse_from_query_pairs(&pairs(&[("tailscale", empty)])).unwrap();
            assert!(req.tailscale_outbounds.is_empty());
        }
    }

    #[test]
    fn test_parse_query_tailscale_group_clash() {
        let clash = pairs(&[("tailscale", "name=Main"), ("groups", "Main:select")]);
        let err = parse_from_query_pairs(&clash).unwrap_err().to_string();
        assert!(err.contains("already used by a proxy group"), "{err}");
        assert!(parse_from_query_pairs(&pairs(&[("tailscale", "name=Main")])).is_ok());
        assert!(parse_from_query_pairs(&pairs(&[("tailscale", "name=Proxy")])).is_err());
    }

    #[test]
    fn test_parse_query_q_wins_over_tailscale() {
        // `q` is decoded without validation; the later stages validate.
        let req = ConversionRequest {
            tailscale_outbounds: vec![TailscaleOutboundConfig {
                name: "DIRECT".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let q = encode_request(&req).unwrap();
        let parsed = parse_from_query_pairs(&pairs(&[("tailscale", "oops"), ("q", &q)])).unwrap();
        assert_eq!(names(&parsed.tailscale_outbounds), ["DIRECT"]);
    }

    #[test]
    fn test_output_targets() {
        for (target, names) in [
            (OutputTarget::Clash, ["clash", "mihomo"]),
            (OutputTarget::SingBox, ["sing-box", "singbox"]),
            (OutputTarget::V2ray, ["v2ray", "xray"]),
        ] {
            assert_eq!(target.as_str(), names[0]);
            assert_eq!(serde_json::to_value(target).unwrap(), names[0]);
            for name in names {
                assert_eq!(name.parse(), Ok(target));
                let json = serde_json::json!({ "target": name });
                let req: ConversionRequest = serde_json::from_value(json).unwrap();
                assert_eq!(req.target, target);
                let req = parse_from_query_pairs(&pairs(&[("target", name)])).unwrap();
                assert_eq!(req.target, target);
                let decoded = decode_request(&encode_request(&req).unwrap()).unwrap();
                assert_eq!(decoded.target, target);
            }
        }
        let err = parse_from_query_pairs(&pairs(&[("target", "surge")])).unwrap_err();
        assert!(matches!(err, SsconvError::InvalidRequest(_)));
        assert!(err.to_string().contains("clash, sing-box, or v2ray"));
    }

    #[test]
    fn test_sing_box_version() {
        let minor = |version: &str| {
            ConversionRequest {
                sing_box_version: Some(version.into()),
                ..Default::default()
            }
            .sing_box_minor()
        };
        assert_eq!(ConversionRequest::default().sing_box_minor().unwrap(), 14);
        for (version, expected) in [
            ("1.12", 12),
            ("1.12.25", 12),
            ("1.14.13", 14),
            ("1.15.0-beta.8", 15),
        ] {
            assert_eq!(minor(version).unwrap(), expected);
        }
        for version in [
            "",
            "1",
            "1.",
            "1.11",
            "1.11.4",
            "2.0",
            "2.14",
            "1.x",
            "1.+12",
            "1.-12",
            "1.12-beta",
            "v1.12",
            " 1.12",
            "1..12",
            "1.99999999999",
        ] {
            let err = minor(version).unwrap_err();
            assert!(matches!(err, SsconvError::InvalidRequest(_)), "{version}");
        }
    }

    #[test]
    fn test_sing_box_version_query() {
        let parse = |target, key, version| {
            parse_from_query_pairs(&pairs(&[("target", target), (key, version)]))
                .map(|req| req.sing_box_version)
        };
        for key in ["sing_box_version", "sing-box-version"] {
            assert_eq!(parse("sing-box", key, "1.12").unwrap().unwrap(), "1.12");
            assert_eq!(parse("sing-box", key, " ").unwrap(), None);
            assert!(parse("sing-box", key, "1.11").is_err());
            // Without a meaning for the other targets
            assert!(parse("clash", key, "1.11").is_ok());
        }
        let json = serde_json::to_string(&ConversionRequest::default()).unwrap();
        assert!(!json.contains("sing_box"), "{json}");
    }

    #[test]
    fn test_errors_do_not_quote_pasted_urls() {
        const URL: &str = "https://h.example/SECRET?t=SECRET";
        let group = format!("{URL}:select");
        for (key, value) in [
            ("target", URL),
            ("dns", URL),
            ("ipv6_mode", URL),
            ("reality_mlkem", URL),
            ("port", URL),
            ("groups", URL),
            ("groups", &group),
            ("tailscale", URL),
            ("tailscale", &format!("name={}", URL.replace('=', "-"))),
        ] {
            let err = parse_from_query_pairs(&pairs(&[(key, value)])).unwrap_err();
            assert!(!err.to_string().contains("SECRET"), "{key}: {err}");
        }

        let mut compressed = DeflateEncoder::new(Vec::new(), Compression::best());
        compressed
            .write_all(format!(r#"{{"subscriptions": "{URL}"}}"#).as_bytes())
            .unwrap();
        let q = URL_SAFE_NO_PAD.encode(compressed.finish().unwrap());
        let err = decode_request(&q).unwrap_err().to_string();
        assert!(err.contains("wrong type at line 1"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }
}
