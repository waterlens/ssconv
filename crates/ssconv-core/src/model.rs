use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Proxy node model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyNode {
    pub name: String,
    #[serde(flatten)]
    pub protocol: ProxyProtocol,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[serde(rename = "ss")]
    Shadowsocks(ShadowsocksConfig),
    #[serde(rename = "vmess")]
    Vmess(VmessConfig),
    #[serde(rename = "trojan")]
    Trojan(TrojanConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShadowsocksConfig {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_opts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VmessConfig {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    #[serde(default, rename = "alterId")]
    pub alter_id: u32,
    #[serde(default = "default_vmess_cipher")]
    pub cipher: String,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servername: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "ws-opts")]
    pub ws_opts: Option<WsOpts>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "grpc-opts")]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrojanConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, rename = "skip-cert-verify")]
    pub skip_cert_verify: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "ws-opts")]
    pub ws_opts: Option<WsOpts>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "grpc-opts")]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WsOpts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GrpcOpts {
    #[serde(skip_serializing_if = "Option::is_none", rename = "grpc-service-name")]
    pub grpc_service_name: Option<String>,
}

fn default_vmess_cipher() -> String {
    "auto".into()
}

fn default_network() -> String {
    "tcp".into()
}

// ---------------------------------------------------------------------------
// Rule model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompiledRule {
    pub rule_type: RuleType,
    pub payload: String,
    pub policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    IpCidr,
    IpCidr6,
    GeoIP,
    GeoSite,
    SrcIpCidr,
    SrcPort,
    DstPort,
    ProcessName,
    RuleSet,
    Match,
}

impl RuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domain => "DOMAIN",
            Self::DomainSuffix => "DOMAIN-SUFFIX",
            Self::DomainKeyword => "DOMAIN-KEYWORD",
            Self::IpCidr => "IP-CIDR",
            Self::IpCidr6 => "IP-CIDR6",
            Self::GeoIP => "GEOIP",
            Self::GeoSite => "GEOSITE",
            Self::SrcIpCidr => "SRC-IP-CIDR",
            Self::SrcPort => "SRC-PORT",
            Self::DstPort => "DST-PORT",
            Self::ProcessName => "PROCESS-NAME",
            Self::RuleSet => "RULE-SET",
            Self::Match => "MATCH",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "DOMAIN" => Some(Self::Domain),
            "DOMAIN-SUFFIX" => Some(Self::DomainSuffix),
            "DOMAIN-KEYWORD" => Some(Self::DomainKeyword),
            "IP-CIDR" => Some(Self::IpCidr),
            "IP-CIDR6" => Some(Self::IpCidr6),
            "GEOIP" => Some(Self::GeoIP),
            "GEOSITE" => Some(Self::GeoSite),
            "SRC-IP-CIDR" => Some(Self::SrcIpCidr),
            "SRC-PORT" => Some(Self::SrcPort),
            "DST-PORT" => Some(Self::DstPort),
            "PROCESS-NAME" => Some(Self::ProcessName),
            "RULE-SET" => Some(Self::RuleSet),
            "MATCH" => Some(Self::Match),
            _ => None,
        }
    }
}

impl CompiledRule {
    pub fn to_clash_string(&self) -> String {
        if self.rule_type == RuleType::Match {
            format!("MATCH,{}", self.policy)
        } else {
            format!("{},{},{}", self.rule_type.as_str(), self.payload, self.policy)
        }
    }
}

// ---------------------------------------------------------------------------
// Proxy group model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyGroupConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: ProxyGroupType,
    /// Regex filter on proxy names. Empty or None means all proxies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Explicit list of proxy names or special values like "DIRECT", "REJECT"
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_proxies: Vec<String>,
    /// For url-test / fallback
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyGroupType {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Relay,
}

impl ProxyGroupType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
            Self::Relay => "relay",
        }
    }
}

// ---------------------------------------------------------------------------
// Rule source model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleSetSource {
    /// Source identifier: URL or preset like "geosite:google", "geoip:cn"
    pub source: String,
    /// Policy / proxy-group to route matched traffic to
    pub policy: String,
    /// Rule behavior: domain, ipcidr, classical
    #[serde(default = "default_behavior")]
    pub behavior: RuleBehavior,
    /// Whether to inline rules (true) or use rule-providers (false)
    #[serde(default)]
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleBehavior {
    Domain,
    #[serde(rename = "ipcidr")]
    IpCidr,
    #[default]
    Classical,
}

impl RuleBehavior {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpCidr => "ipcidr",
            Self::Classical => "classical",
        }
    }
}

fn default_behavior() -> RuleBehavior {
    RuleBehavior::Classical
}

// ---------------------------------------------------------------------------
// Clash generation options
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClashOptions {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_external_controller")]
    pub external_controller: String,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_enhanced_mode")]
    pub enhanced_mode: String,
    #[serde(default = "default_nameservers")]
    pub nameserver: Vec<String>,
}

impl Default for ClashOptions {
    fn default() -> Self {
        Self {
            mixed_port: default_mixed_port(),
            allow_lan: false,
            log_level: default_log_level(),
            external_controller: default_external_controller(),
            dns: None,
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            enhanced_mode: default_enhanced_mode(),
            nameserver: default_nameservers(),
        }
    }
}

fn default_mixed_port() -> u16 {
    7890
}
fn default_log_level() -> String {
    "info".into()
}
fn default_external_controller() -> String {
    "127.0.0.1:9090".into()
}
fn default_true() -> bool {
    true
}
fn default_enhanced_mode() -> String {
    "fake-ip".into()
}
fn default_nameservers() -> Vec<String> {
    vec![
        "https://dns.alidns.com/dns-query".into(),
        "https://doh.pub/dns-query".into(),
    ]
}
