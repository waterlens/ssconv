use crate::error::{SsconvError, quoted};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------
// Proxy node model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyNode {
    pub name: String,
    #[serde(flatten)]
    pub protocol: ProxyProtocol,
    /// Clash options of the node that `protocol` may lack: the whole mapping for a YAML node, for a
    /// link what its typed config has no field for. Only the JSON targets use it; the Clash output
    /// is written from `protocol` alone.
    #[serde(skip)]
    pub full: Option<serde_yaml::Mapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProxyProtocol {
    #[serde(rename = "direct")]
    Direct(Box<ProxyMappingConfig>),
    #[serde(rename = "reject")]
    Reject(Box<ProxyMappingConfig>),
    #[serde(rename = "reject-drop")]
    RejectDrop(Box<ProxyMappingConfig>),
    #[serde(rename = "dns")]
    Dns(Box<ProxyMappingConfig>),
    #[serde(rename = "ss")]
    Shadowsocks(ShadowsocksConfig),
    #[serde(rename = "vmess")]
    Vmess(VmessConfig),
    #[serde(rename = "trojan")]
    Trojan(TrojanConfig),
    #[serde(rename = "vless")]
    Vless(Box<VlessConfig>),
    #[serde(rename = "ssr")]
    Ssr(SsrConfig),
    #[serde(rename = "snell")]
    Snell(Box<ProxyMappingConfig>),
    #[serde(rename = "hysteria")]
    Hysteria(Box<ProxyMappingConfig>),
    #[serde(rename = "hysteria2")]
    Hysteria2(Hysteria2Config),
    #[serde(rename = "wireguard")]
    WireGuard(Box<ProxyMappingConfig>),
    #[serde(rename = "tuic")]
    Tuic(TuicConfig),
    #[serde(rename = "ssh")]
    Ssh(Box<ProxyMappingConfig>),
    #[serde(rename = "mieru")]
    Mieru(Box<ProxyMappingConfig>),
    #[serde(rename = "anytls")]
    AnyTls(Box<ProxyMappingConfig>),
    #[serde(rename = "sudoku")]
    Sudoku(Box<ProxyMappingConfig>),
    #[serde(rename = "masque")]
    Masque(Box<ProxyMappingConfig>),
    #[serde(rename = "trusttunnel")]
    TrustTunnel(Box<ProxyMappingConfig>),
    #[serde(rename = "openvpn")]
    OpenVpn(Box<ProxyMappingConfig>),
    #[serde(rename = "tailscale")]
    Tailscale(Box<ProxyMappingConfig>),
    #[serde(rename = "gost-relay")]
    GostRelay(Box<ProxyMappingConfig>),
    #[serde(rename = "socks5")]
    Socks5(Socks5Config),
    #[serde(rename = "http")]
    Http(HttpProxyConfig),
    /// A proxy entry preserved as-is from YAML input.
    ///
    /// This keeps ssconv compatible with protocols and fields that are newer
    /// than ssconv's typed share-link model.
    #[serde(rename = "raw")]
    Raw {
        #[serde(skip)]
        value: serde_yaml::Mapping,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyMappingConfig {
    #[serde(skip)]
    pub value: serde_yaml::Mapping,
}

// ---------------------------------------------------------------------------
// Shadowsocks (traditional AEAD + SIP-2022)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShadowsocksConfig {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "plugin-opts")]
    pub plugin_opts: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

/// Returns true if the cipher is a SIP-2022 / 2022-blake3-* method.
/// These methods require base64 keys rather than plain-text passwords, and may
/// use multi-key (server:user) format.
pub fn is_sip2022_cipher(cipher: &str) -> bool {
    cipher.starts_with("2022-blake3-")
}

// ---------------------------------------------------------------------------
// VMess
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Trojan
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// VLESS
//
// VLESS proxy fields:
//   type, server, port, uuid, flow, tls, servername,
//   client-fingerprint, alpn, skip-cert-verify, network,
//   reality-opts { public-key, short-id, spider-x },
//   ws-opts, grpc-opts, h2-opts, http-opts,
//   packet-encoding, udp
//
// Unsupported / intentionally skipped in this version:
//   - custom mux settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VlessConfig {
    pub server: String,
    pub port: u16,
    pub uuid: String,

    /// XTLS flow control: e.g. "xtls-rprx-vision"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,

    /// Transport: tcp, ws, grpc, h2
    #[serde(default = "default_network")]
    pub network: String,

    /// TLS enabled
    #[serde(default)]
    pub tls: bool,

    /// TLS SNI / servername
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servername: Option<String>,

    /// TLS ALPN negotiation (e.g. ["h2", "http/1.1"])
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,

    /// Client TLS fingerprint for uTLS (e.g. "chrome", "firefox", "safari")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_fingerprint: Option<String>,

    // -- Reality fields --
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reality_opts: Option<RealityOpts>,

    // -- Encrypted Client Hello --
    /// If true, emit `ech-opts: { enable: true }` in YAML output.
    /// If ech_config is also set, include it as `ech-opts.config`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_config: Option<String>,

    // -- Transport opts --
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ws_opts: Option<WsOpts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc_opts: Option<GrpcOpts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_opts: Option<H2Opts>,
    /// TCP HTTP obfuscation opts (when headerType=http in share link)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_opts: Option<HttpOpts>,

    /// Packet encoding: xudp or packetaddr
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_encoding: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RealityOpts {
    #[serde(alias = "public-key")]
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none", alias = "short-id")]
    pub short_id: Option<String>,
    /// Spider-X path for Reality camouflage
    #[serde(skip_serializing_if = "Option::is_none", alias = "spider-x")]
    pub spider_x: Option<String>,
    /// Post-quantum X25519MLKEM768 key share; None when the node does not say
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "support-x25519mlkem768",
        alias = "support_x25519mlkem768"
    )]
    pub support_x25519mlkem768: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct H2Opts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// TCP HTTP obfuscation options (headerType=http in VLESS share links).
/// Emitted under `http-opts` when `network: http`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpOpts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, Vec<String>>>,
}

// ---------------------------------------------------------------------------
// ShadowsocksR (SSR)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SsrConfig {
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    pub protocol: String,
    pub obfs: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_param: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs_param: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

// ---------------------------------------------------------------------------
// Hysteria2
//
// Hysteria2 proxy fields:
//   type, server, port, password, obfs, obfs-password,
//   sni, alpn, skip-cert-verify, fingerprint, up, down, udp
//
// Unsupported in this version:
//   - bandwidth up/down limits (rarely in share links)
//   - custom CA certificates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hysteria2Config {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

// ---------------------------------------------------------------------------
// TUIC (v5)
//
// TUIC proxy fields:
//   type, server, port, uuid, password,
//   congestion-controller, alpn, sni,
//   disable-sni, reduce-rtt, udp-relay-mode,
//   skip-cert-verify, udp
//
// Unsupported in this version:
//   - custom CA certificates
//   - heartbeat-interval (internal tuning)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TuicConfig {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_controller: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_sni: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reduce_rtt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_relay_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

// ---------------------------------------------------------------------------
// SOCKS5 / HTTP proxy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Socks5Config {
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpProxyConfig {
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_cert_verify: Option<bool>,
}

// ---------------------------------------------------------------------------
// Shared transport option structs
// ---------------------------------------------------------------------------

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
    IpAsn,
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
            Self::IpAsn => "IP-ASN",
            Self::RuleSet => "RULE-SET",
            Self::Match => "MATCH",
        }
    }

    pub fn parse_type(s: &str) -> Option<Self> {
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
            "IP-ASN" => Some(Self::IpAsn),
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
            format!(
                "{},{},{}",
                self.rule_type.as_str(),
                self.payload,
                self.policy
            )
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
    /// If true, this is an auto-created per-service group.
    /// Only `extra_proxies` are included — no proxy nodes or other groups.
    #[serde(default, skip_serializing_if = "is_false")]
    pub policy_only: bool,
}

fn is_false(v: &bool) -> bool {
    !v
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
// YAML generation options
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClashOptions {
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default)]
    pub ipv6_mode: Ipv6Mode,
    /// Turn on the X25519MLKEM768 key share for VLESS REALITY nodes that do not set it themselves
    #[serde(default = "default_true")]
    pub reality_mlkem: bool,
    /// Prefer precompiled MRS files for compatible remote rule providers.
    ///
    /// Currently this upgrades MetaCubeX geosite/geoip/asn presets. Provider
    /// families that do not publish MRS files keep their normal YAML/text
    /// format.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mrs_rule_providers: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_external_controller")]
    pub external_controller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffer: Option<SnifferConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun: Option<TunConfig>,
}

/// How the generated DNS settings and rules treat IPv6 traffic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6Mode {
    /// Resolve AAAA records and let the rules decide
    #[default]
    RuleBased,
    /// Resolve no AAAA records and reject all IPv6 but loopback and Tailscale
    StrictBlock,
    /// Also hand out IPv6 Fake-IPs
    Unrestricted,
}

impl Ipv6Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RuleBased => "rule-based",
            Self::StrictBlock => "strict-block",
            Self::Unrestricted => "unrestricted",
        }
    }
}

impl std::str::FromStr for Ipv6Mode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "rule-based" => Ok(Self::RuleBased),
            "strict-block" => Ok(Self::StrictBlock),
            "unrestricted" => Ok(Self::Unrestricted),
            _ => Err(format!(
                "unknown IPv6 mode {}; expected rule-based, strict-block, or unrestricted",
                quoted(value)
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TunConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_tun_stack")]
    pub stack: String,
    #[serde(default = "default_true")]
    pub auto_route: bool,
    #[serde(default = "default_true")]
    pub auto_detect_interface: bool,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default = "default_tun_inet6_address")]
    pub inet6_address: Vec<String>,
    #[serde(default = "default_tun_dns_hijack")]
    pub dns_hijack: Vec<String>,
}

/// IPv6 Fake-IP range for `unrestricted`: the IPv6 benchmarking prefix (RFC 5180), counterpart of
/// `198.18.0.0/15`. A `fc00::/7` range would trigger Chromium's Local Network Access prompts.
pub const DEFAULT_FAKE_IP_RANGE6: &str = "2001:2::1/64";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default)]
    pub use_hosts: bool,
    #[serde(default)]
    pub enhanced_mode: DnsMode,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ip_range6: Option<String>,
    #[serde(default = "default_default_nameservers")]
    pub default_nameserver: Vec<String>,
    #[serde(default = "default_proxy_server_nameservers")]
    pub proxy_server_nameserver: Vec<String>,
    #[serde(default = "default_direct_nameservers")]
    pub direct_nameserver: Vec<String>,
    #[serde(default = "default_nameservers")]
    pub nameserver: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    FakeIp,
    RedirHost,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FakeIp => "fake-ip",
            Self::RedirHost => "redir-host",
        }
    }
}

impl std::str::FromStr for DnsMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "fake-ip" => Ok(Self::FakeIp),
            "redir-host" => Ok(Self::RedirHost),
            _ => Err(format!(
                "unknown DNS mode {}; expected fake-ip or redir-host",
                quoted(value)
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnifferConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_true")]
    pub force_dns_mapping: bool,
    #[serde(default)]
    pub parse_pure_ip: bool,
    #[serde(default = "default_true")]
    pub override_destination: bool,
    #[serde(default = "default_sniff")]
    pub sniff: BTreeMap<String, SniffProtocolConfig>,
    #[serde(default = "default_skip_domain")]
    pub skip_domain: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SniffProtocolConfig {
    pub ports: Vec<u16>,
}

impl Default for ClashOptions {
    fn default() -> Self {
        Self {
            mixed_port: default_mixed_port(),
            allow_lan: false,
            ipv6: true,
            ipv6_mode: Ipv6Mode::default(),
            reality_mlkem: true,
            mrs_rule_providers: false,
            log_level: default_log_level(),
            external_controller: default_external_controller(),
            dns: None,
            sniffer: None,
            tun: None,
        }
    }
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: true,
            stack: default_tun_stack(),
            auto_route: true,
            auto_detect_interface: true,
            strict_route: true,
            inet6_address: default_tun_inet6_address(),
            dns_hijack: default_tun_dns_hijack(),
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: true,
            listen: default_dns_listen(),
            ipv6: true,
            use_hosts: false,
            enhanced_mode: DnsMode::default(),
            fake_ip_range: default_fake_ip_range(),
            fake_ip_range6: None,
            default_nameserver: default_default_nameservers(),
            proxy_server_nameserver: default_proxy_server_nameservers(),
            direct_nameserver: default_direct_nameservers(),
            nameserver: default_nameservers(),
        }
    }
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: true,
            force_dns_mapping: true,
            parse_pure_ip: false,
            override_destination: true,
            sniff: default_sniff(),
            skip_domain: Vec::new(),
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
fn default_dns_listen() -> String {
    "127.0.0.1:1053".into()
}
fn default_fake_ip_range() -> String {
    "198.18.0.1/16".into()
}
fn default_default_nameservers() -> Vec<String> {
    vec!["tls://223.5.5.5:853".into(), "tls://1.12.12.12:853".into()]
}
fn default_proxy_server_nameservers() -> Vec<String> {
    default_default_nameservers()
}
fn default_direct_nameservers() -> Vec<String> {
    default_default_nameservers()
}
fn default_nameservers() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query#Proxy".into(),
        "https://1.0.0.1/dns-query#Proxy".into(),
        "https://8.8.8.8/dns-query#Proxy".into(),
        "https://8.8.4.4/dns-query#Proxy".into(),
    ]
}
fn default_tun_stack() -> String {
    "mixed".into()
}
fn default_tun_inet6_address() -> Vec<String> {
    vec!["fdfe:dcba:9877::1/126".into()]
}
fn default_tun_dns_hijack() -> Vec<String> {
    vec!["any:53".into(), "tcp://any:53".into()]
}
fn default_sniff() -> BTreeMap<String, SniffProtocolConfig> {
    let mut m = BTreeMap::new();
    m.insert("TLS".into(), SniffProtocolConfig { ports: vec![443] });
    m.insert("QUIC".into(), SniffProtocolConfig { ports: vec![443] });
    m
}
fn default_skip_domain() -> Vec<String> {
    Vec::new()
}

// ---------------------------------------------------------------------------
// Tailscale outbounds
// ---------------------------------------------------------------------------

/// Names Mihomo registers itself; no outbound or group may take them.
pub const RESERVED_PROXY_NAMES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "GLOBAL",
];

/// In characters. The name is repeated in every rule and DNS entry, so a long one inflates the output.
const MAX_TAILSCALE_NAME_CHARS: usize = 64;
const MAX_TAILSCALE_TAGS: usize = 32;
const MAX_TAILSCALE_CIDRS: usize = 64;
const MAX_TAILSCALE_DOMAINS: usize = 64;
const TAILSCALE_IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];
const TAILSCALE_CIDR_HINT: &str = "must be <ip>/<prefix>, e.g. 192.168.1.0/24";
const TAILSCALE_DOMAIN_HINT: &str = "must be a domain suffix, e.g. home.lan";

/// A user-configured Mihomo `type: tailscale` outbound.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct TailscaleOutboundConfig {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(alias = "auth-key", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    #[serde(alias = "advertise-tags", skip_serializing_if = "Vec::is_empty")]
    pub advertise_tags: Vec<String>,
    #[serde(alias = "control-url", skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    /// Relative to Mihomo's home directory
    #[serde(alias = "state-dir", skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral: Option<bool>,
    /// On by default here, unlike in Mihomo
    pub udp: bool,
    #[serde(alias = "accept-routes", skip_serializing_if = "Option::is_none")]
    pub accept_routes: Option<bool>,
    #[serde(alias = "exit-node", skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    #[serde(
        alias = "exit-node-allow-lan-access",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_node_allow_lan_access: Option<bool>,
    #[serde(alias = "dialer-proxy", skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(alias = "interface-name", skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    #[serde(alias = "routing-mark", skip_serializing_if = "Option::is_none")]
    pub routing_mark: Option<u32>,
    #[serde(alias = "ip-version", skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<String>,

    // The remaining fields steer ssconv and are never emitted to YAML.
    /// Whether the primary select group offers this outbound; unset means "when it has an exit node"
    #[serde(
        alias = "include-in-proxy-group",
        skip_serializing_if = "Option::is_none"
    )]
    pub include_in_proxy_group: Option<bool>,
    /// Extra subnets routed through this outbound
    #[serde(
        alias = "extra_cidrs",
        alias = "extra-cidrs",
        alias = "subnets",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub cidrs: Vec<String>,
    /// Extra domain suffixes routed and resolved through this outbound
    #[serde(
        alias = "extra_domains",
        alias = "extra-domains",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domains: Vec<String>,
}

impl Default for TailscaleOutboundConfig {
    fn default() -> Self {
        Self {
            name: "tailscale".into(),
            hostname: None,
            auth_key: None,
            advertise_tags: Vec::new(),
            control_url: None,
            state_dir: None,
            ephemeral: None,
            udp: true,
            accept_routes: None,
            exit_node: None,
            exit_node_allow_lan_access: None,
            dialer_proxy: None,
            interface_name: None,
            routing_mark: None,
            ip_version: None,
            include_in_proxy_group: None,
            cidrs: Vec::new(),
            domains: Vec::new(),
        }
    }
}

impl TailscaleOutboundConfig {
    pub fn should_include_in_proxy_group(&self) -> bool {
        self.include_in_proxy_group.unwrap_or_else(|| {
            self.exit_node
                .as_ref()
                .is_some_and(|node| !node.trim().is_empty())
        })
    }
}

/// Check every outbound, and that they do not clash with each other.
///
/// Errors name the outbound and field but never quote a value, which could be a misplaced secret.
pub fn validate_tailscale_outbounds(
    outbounds: &[TailscaleOutboundConfig],
) -> crate::error::Result<()> {
    let mut names = HashSet::new();
    let mut state_dirs = HashSet::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        let check = || -> Result<(), String> {
            validate_tailscale_name(&outbound.name)?;
            if let Some(dir) = &outbound.state_dir {
                validate_tailscale_state_dir(dir)?;
            }
            validate_tailscale_options(outbound)
        };
        let mut result = check();
        if result.is_ok() && !names.insert(outbound.name.as_str()) {
            result = Err("name is used by more than one tailscale outbound".into());
        }
        if result.is_ok()
            && let Some(dir) = &outbound.state_dir
            && !state_dirs.insert(tailscale_state_dir_key(dir))
        {
            result = Err("state_dir is already used by another tailscale outbound".into());
        }
        result.map_err(|reason| {
            let name = &outbound.name;
            let label = if name.trim().is_empty() || is_tailscale_name_too_long(name) {
                format!("#{}", index + 1)
            } else {
                quoted(&name.escape_debug().to_string())
            };
            SsconvError::InvalidRequest(format!("tailscale outbound {label}: {reason}"))
        })?;
    }
    Ok(())
}

fn is_tailscale_name_too_long(name: &str) -> bool {
    name.chars().count() > MAX_TAILSCALE_NAME_CHARS
}

fn validate_tailscale_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("name must not be blank".into());
    }
    if is_tailscale_name_too_long(name) {
        return Err(format!(
            "name must not be longer than {MAX_TAILSCALE_NAME_CHARS} characters"
        ));
    }
    // Mihomo looks up `tailscale://<name>` by URL host, and rule lines are split on commas.
    if name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || r"/\?#@:[]%,|^{}`".contains(c))
    {
        return Err(
            r"name must not contain whitespace, control characters or any of / \ ? # @ : [ ] % , | ^ { } `"
                .into(),
        );
    }
    if RESERVED_PROXY_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        return Err("name is reserved by Mihomo".into());
    }
    Ok(())
}

/// Checked as a string rather than with `std::path`: the config may be used on another OS.
fn validate_tailscale_state_dir(dir: &str) -> Result<(), String> {
    let dir = dir.trim();
    if dir.is_empty() {
        return Err("state_dir must not be blank".into());
    }
    if dir.contains(':') || dir.chars().any(char::is_control) {
        return Err("state_dir must not contain ':' or control characters".into());
    }
    if dir.starts_with(['/', '\\']) || dir.split(['/', '\\']).any(|segment| segment == "..") {
        return Err("state_dir must be a relative path without '..'".into());
    }
    if tailscale_state_dir_key(dir).is_empty() {
        return Err("state_dir must name a directory".into());
    }
    Ok(())
}

fn validate_tailscale_options(outbound: &TailscaleOutboundConfig) -> Result<(), String> {
    if let Some(url) = &outbound.control_url {
        let url = url.trim();
        let has_host = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"))
            .is_some_and(|rest| !rest.is_empty());
        if !has_host || url.contains(char::is_whitespace) {
            return Err("control_url must be an http:// or https:// URL without whitespace".into());
        }
    }

    check_tailscale_list_len(
        "advertise_tags",
        &outbound.advertise_tags,
        MAX_TAILSCALE_TAGS,
    )?;
    if let Some(index) = outbound
        .advertise_tags
        .iter()
        .position(|tag| !is_valid_tailscale_tag(tag.trim()))
    {
        return Err(format!(
            "advertise_tags entry {} must be 'tag:' followed by a letter, then letters, digits or '-'",
            index + 1
        ));
    }
    let uses_oauth_secret = outbound
        .auth_key
        .as_ref()
        .is_some_and(|key| key.trim().starts_with("tskey-client-"));
    if uses_oauth_secret && outbound.advertise_tags.is_empty() {
        return Err("advertise_tags is required when auth_key is an OAuth client secret".into());
    }

    if let Some(version) = &outbound.ip_version
        && !TAILSCALE_IP_VERSIONS.contains(&version.trim())
    {
        return Err(format!(
            "ip_version must be one of {}",
            TAILSCALE_IP_VERSIONS.join(", ")
        ));
    }

    check_tailscale_list_len("cidrs", &outbound.cidrs, MAX_TAILSCALE_CIDRS)?;
    if let Some(index) = outbound
        .cidrs
        .iter()
        .position(|cidr| parse_tailscale_cidr(cidr).is_err())
    {
        return Err(format!("cidrs entry {} {TAILSCALE_CIDR_HINT}", index + 1));
    }

    check_tailscale_list_len("domains", &outbound.domains, MAX_TAILSCALE_DOMAINS)?;
    if let Some(index) = outbound
        .domains
        .iter()
        .position(|domain| normalize_tailscale_domain(domain).is_err())
    {
        return Err(format!(
            "domains entry {} {TAILSCALE_DOMAIN_HINT}",
            index + 1
        ));
    }
    Ok(())
}

fn check_tailscale_list_len(field: &str, list: &[String], max: usize) -> Result<(), String> {
    if list.len() > max {
        return Err(format!("{field} has {} entries, max {max}", list.len()));
    }
    Ok(())
}

/// Same rule as Tailscale's `tailcfg.CheckTag`.
fn is_valid_tailscale_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:").is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Turn `+.Home.LAN.` into `home.lan`; fails when it is not a valid domain suffix.
pub fn normalize_tailscale_domain(raw: &str) -> crate::error::Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let domain = ["+.", "*.", "."]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix))
        .unwrap_or(&lower);
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    // An empty domain is a single empty label, so the label check covers it.
    let valid = domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(SsconvError::InvalidRequest(format!(
            "tailscale domain {TAILSCALE_DOMAIN_HINT}"
        )));
    }
    Ok(domain.to_string())
}

/// Parse `<ip>/<prefix>` into its network address and prefix, clearing host bits.
pub fn parse_tailscale_cidr(raw: &str) -> crate::error::Result<(IpAddr, u8)> {
    parse_cidr(raw)
        .ok_or_else(|| SsconvError::InvalidRequest(format!("tailscale CIDR {TAILSCALE_CIDR_HINT}")))
}

/// Parse `<ip>/<prefix>` and clear the host bits.
pub(crate) fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let (ip, prefix) = raw.trim().split_once('/')?;
    // `u8::from_str` would also accept a leading '+'.
    if !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let network = match ip.parse().ok()? {
        IpAddr::V4(ip) => {
            let host_bits = 32u32.checked_sub(prefix.into())?;
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
        }
        IpAddr::V6(ip) => {
            let host_bits = 128u32.checked_sub(prefix.into())?;
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    };
    Some((network, prefix))
}

/// Comparison key for a state dir: `./TS/a/` and `ts/a` are the same directory.
pub fn tailscale_state_dir_key(dir: &str) -> String {
    dir.trim()
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty() && *segment != ".")
        .collect::<Vec<_>>()
        .join("/")
        // macOS and Windows file systems ignore case.
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_ipv6_mode_round_trip() {
        for (mode, text) in [
            (Ipv6Mode::RuleBased, "rule-based"),
            (Ipv6Mode::StrictBlock, "strict-block"),
            (Ipv6Mode::Unrestricted, "unrestricted"),
        ] {
            assert_eq!(mode.as_str(), text);
            assert_eq!(text.parse(), Ok(mode));
            assert_eq!(serde_json::to_value(mode).unwrap(), text);
            assert_eq!(
                serde_json::from_value::<Ipv6Mode>(json!(text)).unwrap(),
                mode
            );
        }
        let err = "off".parse::<Ipv6Mode>().unwrap_err();
        for text in ["'off'", "rule-based", "strict-block", "unrestricted"] {
            assert!(err.contains(text), "{err}");
        }
    }

    #[test]
    fn test_clash_options_defaults_for_old_requests() {
        let opts: ClashOptions =
            serde_json::from_value(json!({"mixed_port": 7890, "dns": {}})).unwrap();
        assert_eq!(opts.ipv6_mode, Ipv6Mode::RuleBased);
        assert!(opts.reality_mlkem);
        assert_eq!(opts.dns, Some(DnsConfig::default()));
        let dns = opts.dns.as_ref().unwrap();
        assert!(dns.ipv6);
        assert_eq!(dns.fake_ip_range6, None);

        let value = serde_json::to_value(&opts).unwrap();
        assert_eq!(value["ipv6_mode"], "rule-based");
        assert_eq!(value["reality_mlkem"], true);
        assert!(value["dns"].get("fake_ip_range6").is_none());
    }

    #[test]
    fn test_reality_opts_accept_both_spellings() {
        let expected = RealityOpts {
            public_key: "k".into(),
            short_id: Some("s".into()),
            spider_x: Some("x".into()),
            support_x25519mlkem768: Some(false),
        };
        for value in [
            serde_json::to_value(&expected).unwrap(),
            json!({"public-key": "k", "short-id": "s", "spider-x": "x", "support_x25519mlkem768": false}),
        ] {
            assert_eq!(
                serde_json::from_value::<RealityOpts>(value).unwrap(),
                expected
            );
        }
    }

    fn outbound() -> TailscaleOutboundConfig {
        TailscaleOutboundConfig::default()
    }

    fn named(name: &str) -> TailscaleOutboundConfig {
        TailscaleOutboundConfig {
            name: name.into(),
            ..outbound()
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[track_caller]
    fn assert_valid(config: TailscaleOutboundConfig) {
        validate_tailscale_outbounds(&[config]).unwrap();
    }

    #[track_caller]
    fn assert_invalid(config: TailscaleOutboundConfig, expected: &str) {
        let err = validate_tailscale_outbounds(&[config]).unwrap_err();
        assert!(matches!(err, SsconvError::InvalidRequest(_)), "{err:?}");
        assert!(err.to_string().contains(expected), "{err}");
    }

    #[test]
    fn test_tailscale_serde_defaults_and_skips() {
        let parsed: TailscaleOutboundConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, outbound());
        assert_eq!(parsed.name, "tailscale");
        assert!(parsed.udp);
        assert_eq!(
            serde_json::to_value(outbound()).unwrap(),
            json!({"name": "tailscale", "udp": true})
        );
    }

    #[test]
    fn test_tailscale_serde_aliases() {
        let snake = json!({
            "auth_key": "k", "advertise_tags": ["tag:a"], "control_url": "https://c",
            "state_dir": "s", "accept_routes": true, "exit_node": "auto:any",
            "exit_node_allow_lan_access": true, "dialer_proxy": "Proxy", "interface_name": "en0",
            "routing_mark": 7, "ip_version": "dual", "include_in_proxy_group": false,
        });
        for (key, value) in snake.as_object().unwrap() {
            let from_snake: TailscaleOutboundConfig =
                serde_json::from_value(json!({ key.as_str(): value })).unwrap();
            let from_kebab: TailscaleOutboundConfig =
                serde_json::from_value(json!({ key.replace('_', "-"): value })).unwrap();
            assert_ne!(from_snake, outbound(), "{key}");
            assert_eq!(from_snake, from_kebab, "{key}");
        }
        for key in ["cidrs", "extra_cidrs", "extra-cidrs", "subnets"] {
            let parsed: TailscaleOutboundConfig =
                serde_json::from_value(json!({ key: ["10.0.0.0/8"] })).unwrap();
            assert_eq!(parsed.cidrs, ["10.0.0.0/8"], "{key}");
        }
        for key in ["domains", "extra_domains", "extra-domains"] {
            let parsed: TailscaleOutboundConfig =
                serde_json::from_value(json!({ key: ["home.lan"] })).unwrap();
            assert_eq!(parsed.domains, ["home.lan"], "{key}");
        }
    }

    #[test]
    fn test_should_include_in_proxy_group() {
        for (include, exit_node, expected) in [
            (None, None, false),
            (None, Some("auto:any"), true),
            (None, Some("  "), false),
            (Some(true), None, true),
            (Some(true), Some("auto:any"), true),
            (Some(false), None, false),
            (Some(false), Some("auto:any"), false),
        ] {
            let config = TailscaleOutboundConfig {
                include_in_proxy_group: include,
                exit_node: exit_node.map(Into::into),
                ..outbound()
            };
            assert_eq!(
                config.should_include_in_proxy_group(),
                expected,
                "{include:?} {exit_node:?}"
            );
        }
    }

    #[test]
    fn test_validate_tailscale_name() {
        for name in ["tailscale", "家里", "home-1_a.b", "directx"] {
            assert_valid(named(name));
        }
        for name in ["", "  ", "\u{3000}"] {
            assert_invalid(named(name), "tailscale outbound #1: name must not be blank");
        }
        for c in r"/\?#@:[]%,|^{}`".chars() {
            assert_invalid(named(&format!("a{c}b")), "name must not contain");
        }
        for name in [
            "a b",
            " a",
            "a\u{3000}b",
            "a\tb",
            "a\nb",
            "a\u{7f}b",
            "a\0b",
        ] {
            assert_invalid(named(name), "name must not contain");
        }
        for name in RESERVED_PROXY_NAMES {
            assert_invalid(named(name), "reserved");
        }
        assert_invalid(named("pass-rule"), "reserved");

        // Counted in characters, not bytes.
        for c in ["a", "家"] {
            assert_valid(named(&c.repeat(64)));
            let err = validate_tailscale_outbounds(&[named("home"), named(&c.repeat(65))])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("tailscale outbound #2: name must not be longer than 64 characters"),
                "{err}"
            );
            assert!(!err.contains(&c.repeat(3)), "{err}");
        }

        // Mihomo compares names exactly.
        validate_tailscale_outbounds(&[named("home"), named("Home")]).unwrap();
        let err = validate_tailscale_outbounds(&[named("home"), named("home")]).unwrap_err();
        assert!(
            err.to_string()
                .contains("'home': name is used by more than one")
        );
    }

    #[test]
    fn test_validate_tailscale_state_dir() {
        let with_dir = |name: &str, dir: &str| TailscaleOutboundConfig {
            state_dir: Some(dir.into()),
            ..named(name)
        };
        for dir in ["ts", "./ts/a/", r"ts\a", " ts ", "a..b", "..."] {
            assert_valid(with_dir("home", dir));
        }
        for dir in [
            "", "  ", "/abs", r"\abs", "C:ts", r"C:\ts", "a\nb", "..", "../a", "a/../b", r"a\..\b",
            ".", "./", " /abs",
        ] {
            assert_invalid(with_dir("home", dir), "'home': state_dir must");
        }

        validate_tailscale_outbounds(&[with_dir("a", "ts/a"), with_dir("b", "ts/b")]).unwrap();
        for same in ["ts/a", r"TS\a", ".//ts/./a"] {
            let err =
                validate_tailscale_outbounds(&[with_dir("a", "./TS/a/"), with_dir("b", same)])
                    .unwrap_err();
            assert!(err.to_string().contains("'b': state_dir is already used"));
        }
        // Unset directories are assigned later, so they never clash here.
        validate_tailscale_outbounds(&[named("a"), named("b")]).unwrap();
    }

    #[test]
    fn test_tailscale_state_dir_key() {
        assert_eq!(tailscale_state_dir_key("./TS/a/"), "ts/a");
        assert_eq!(tailscale_state_dir_key("ts/a"), "ts/a");
        assert_eq!(tailscale_state_dir_key(r" ts\\a\. "), "ts/a");
    }

    #[test]
    fn test_validate_tailscale_control_url() {
        let with_url = |url: &str| TailscaleOutboundConfig {
            control_url: Some(url.into()),
            ..outbound()
        };
        for url in [
            "https://hs.example.com",
            "http://10.0.0.1:8080/x",
            " https://a ",
        ] {
            assert_valid(with_url(url));
        }
        for url in [
            "",
            "https://",
            "http://",
            "hs.example.com",
            "ftp://a",
            "https://a b",
        ] {
            assert_invalid(with_url(url), "control_url");
        }
    }

    #[test]
    fn test_validate_tailscale_tags() {
        let with_tags = |auth_key: Option<&str>, tags: Vec<String>| TailscaleOutboundConfig {
            auth_key: auth_key.map(Into::into),
            advertise_tags: tags,
            ..outbound()
        };
        assert_valid(with_tags(None, strings(&["tag:a", " tag:Web-1 "])));
        assert_valid(with_tags(None, vec!["tag:a".into(); 32]));
        assert_invalid(with_tags(None, vec!["tag:a".into(); 33]), "max 32");
        for tag in [
            "", "a", "tag:", "tag:1a", "tag:-a", "tag:a_b", "tag:a b", "tag:é", "Tag:a",
        ] {
            assert_invalid(
                with_tags(None, strings(&["tag:ok", tag])),
                "advertise_tags entry 2",
            );
        }

        assert_valid(with_tags(Some("tskey-auth-x"), Vec::new()));
        assert_valid(with_tags(Some("tskey-client-x"), strings(&["tag:a"])));
        let err =
            validate_tailscale_outbounds(&[with_tags(Some(" tskey-client-SECRET"), Vec::new())])
                .unwrap_err()
                .to_string();
        assert!(err.contains("advertise_tags is required"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }

    #[test]
    fn test_validate_tailscale_ip_version() {
        let with_version = |version: &str| TailscaleOutboundConfig {
            ip_version: Some(version.into()),
            ..outbound()
        };
        for version in TAILSCALE_IP_VERSIONS {
            assert_valid(with_version(version));
        }
        for version in ["", "v4", "IPv4"] {
            assert_invalid(with_version(version), "ip_version must be one of dual");
        }
    }

    #[test]
    fn test_validate_tailscale_cidrs_and_domains() {
        let with_cidrs = |cidrs: Vec<String>| TailscaleOutboundConfig {
            cidrs,
            ..outbound()
        };
        assert_valid(with_cidrs(vec!["10.0.0.0/8".into(); 64]));
        assert_invalid(with_cidrs(vec!["10.0.0.0/8".into(); 65]), "cidrs has 65");
        assert_invalid(
            with_cidrs(strings(&["10.0.0.0/8", "10.0.0.1"])),
            "cidrs entry 2",
        );

        let with_domains = |domains: Vec<String>| TailscaleOutboundConfig {
            domains,
            ..outbound()
        };
        assert_valid(with_domains(vec!["+.home.lan".into(); 64]));
        assert_invalid(with_domains(vec!["home.lan".into(); 65]), "domains has 65");
        assert_invalid(
            with_domains(strings(&["home.lan", "a b"])),
            "domains entry 2",
        );
    }

    #[test]
    fn test_parse_tailscale_cidr() {
        for (raw, expected) in [
            ("192.168.1.5/24", "192.168.1.0/24"),
            (" 10.1.2.3/32 ", "10.1.2.3/32"),
            ("10.1.2.3/0", "0.0.0.0/0"),
            ("fd00:1:2:3::9/48", "fd00:1:2::/48"),
            ("::1/128", "::1/128"),
            ("fd00::1/0", "::/0"),
        ] {
            let (ip, prefix) = parse_tailscale_cidr(raw).unwrap();
            assert_eq!(format!("{ip}/{prefix}"), expected);
        }
        for raw in [
            "",
            "10.0.0.1",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "10.0.0.0/256",
            "::/129",
            "10.0.0/8",
            "home/8",
            "/8",
        ] {
            assert!(parse_tailscale_cidr(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn test_normalize_tailscale_domain() {
        for (raw, expected) in [
            ("+.Home.LAN.", "home.lan"),
            (" *.home.lan ", "home.lan"),
            (".lan", "lan"),
            ("tail_1-2.ts.net", "tail_1-2.ts.net"),
        ] {
            assert_eq!(normalize_tailscale_domain(raw).unwrap(), expected);
        }
        let label = "a".repeat(63);
        assert!(normalize_tailscale_domain(&label).is_ok());
        assert!(normalize_tailscale_domain(&format!("{label}a")).is_err());
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(normalize_tailscale_domain(&longest).is_ok());
        assert!(normalize_tailscale_domain(&format!("{longest}a")).is_err());
        for raw in [
            "",
            ".",
            "+.",
            "+.+.a",
            "a..b",
            "a b",
            "a/b",
            "a,b",
            "a:1",
            "a*.b",
            "家里.lan",
            "a..",
        ] {
            assert!(normalize_tailscale_domain(raw).is_err(), "{raw}");
        }
    }
}
