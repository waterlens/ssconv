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
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
    /// Spider-X path for Reality camouflage
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub use_hosts: bool,
    #[serde(default)]
    pub enhanced_mode: DnsMode,
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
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
                "unknown DNS mode '{value}'; expected fake-ip or redir-host"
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
            ipv6: false,
            use_hosts: false,
            enhanced_mode: DnsMode::default(),
            fake_ip_range: default_fake_ip_range(),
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
