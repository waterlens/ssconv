use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::yaml::{self, YamlError};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserializer;
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Spellings of the REALITY key share switch, in Clash YAML and in `vless://` links
pub(crate) const REALITY_MLKEM_KEYS: [&str; 2] =
    ["support-x25519mlkem768", "support_x25519mlkem768"];

/// Parse subscription content into a list of proxy nodes.
///
/// Attempts detection in order:
/// 1. Clash YAML config (has `proxies` key)
/// 2. Base64-encoded link list
/// 3. Plain-text link list (one per line)
pub fn parse_subscription(content: &str) -> Result<Vec<ProxyNode>> {
    parse_subscription_as(content, false)
}

/// Like `parse_subscription`, but reads YAML as loosely as Mihomo does: also nodes with a quoted port,
/// an unquoted number as name or options from a merge key, and text that looks like a number.
///
/// Only for the JSON targets, because the Clash output must not change.
pub(crate) fn parse_subscription_loosely(content: &str) -> Result<Vec<ProxyNode>> {
    parse_subscription_as(content, true)
}

fn parse_subscription_as(content: &str, loosely: bool) -> Result<Vec<ProxyNode>> {
    let trimmed = content.trim();

    // Try Clash YAML config first.
    let too_large = match try_parse_proxy_yaml(trimmed, loosely) {
        Ok(Some(nodes)) => return Ok(nodes),
        Ok(None) => None,
        Err(e) => Some(e),
    };
    parse_links(trimmed).map_err(|e| too_large.unwrap_or(e))
}

fn parse_links(trimmed: &str) -> Result<Vec<ProxyNode>> {
    // Try base64 decode (supports standard, unpadded, and URL-safe base64)
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(text) = decode_base64_flexible(&compact)
        && text.contains("://")
    {
        return parse_link_list(&text);
    }

    // Plain text links
    if trimmed.contains("://") {
        return parse_link_list(trimmed);
    }

    Err(SsconvError::InvalidSubscription(
        "unrecognized subscription format".into(),
    ))
}

/// None if this is no YAML with nodes. Fails only if it is too large to tell.
fn try_parse_proxy_yaml(content: &str, loosely: bool) -> Result<Option<Vec<ProxyNode>>> {
    let document = match yaml::parse(content) {
        Ok(document) => document,
        Err(YamlError::Syntax) => return Ok(None),
        Err(YamlError::TooLarge) => {
            return Err(SsconvError::InvalidSubscription(
                "the YAML of a subscription is nested too deeply or has too many values".into(),
            ));
        }
    };
    let mut value = document.value;
    if let Some(map) = value.as_mapping_mut() {
        map.retain(|key, _| key == "proxies");
    }
    // A file with a long number was an error in Clash output too, so there is nothing to keep.
    if (loosely || document.has_long_number) && has_reformatted_text(&value) {
        // Restores what comes before an error, if there is one.
        let _ = RestoreText(&mut value).deserialize(serde_yaml::Deserializer::from_str(content));
    }
    let Some(proxies) = value.get_mut("proxies").and_then(|p| p.as_sequence_mut()) else {
        return Ok(None);
    };
    if loosely {
        proxies.iter_mut().for_each(normalize_yaml_proxy);
    }
    let nodes: Vec<ProxyNode> = proxies.iter().filter_map(parse_yaml_proxy).collect();
    Ok((!nodes.is_empty()).then_some(nodes))
}

/// What a node dials through, whatever way the option is written
pub(crate) fn dialer_proxy(options: &serde_yaml::Mapping) -> Option<&str> {
    let is_dialer = |key: &serde_yaml::Value| {
        key.as_str()
            .is_some_and(|key| option_name(key) == "dialer-proxy")
    };
    let (_, dialer) = options.iter().find(|(key, _)| is_dialer(key))?;
    dialer.as_str().filter(|dialer| !dialer.trim().is_empty())
}

/// Merge keys and quoted ports, see `parse_subscription_loosely`
fn normalize_yaml_proxy(proxy: &mut serde_yaml::Value) {
    // A bad merge key leaves the node as it is.
    let _ = proxy.apply_merge();
    if let Some(port) = proxy.get_mut("port")
        && let Some(number) = port.as_str().and_then(|p| p.trim().parse::<u16>().ok())
    {
        *port = number.into();
    }
}

fn parse_yaml_proxy(value: &serde_yaml::Value) -> Option<ProxyNode> {
    let map = value.as_mapping()?;
    let name = yaml_str(map, "name")?.to_string();
    let proxy_type = yaml_str(map, "type")?;
    if map.contains_key(serde_yaml::Value::String("port".into()))
        && yaml_port(map, "port").is_none()
    {
        return None;
    }
    let protocol = parse_typed_yaml_proxy(proxy_type, map)
        .unwrap_or_else(|| parse_known_proxy_protocol(proxy_type, map));

    Some(ProxyNode {
        name,
        protocol,
        full: Some(map.clone()),
    })
}

/// Options that are text, whatever they look like
const YAML_TEXT_KEYS: &[&str] = &[
    "auth",
    "auth-str",
    "encryption",
    "fingerprint",
    "grpc-service-name",
    "name",
    "obfs-param",
    "obfs-password",
    "password",
    "pre-shared-key",
    "private-key",
    "protocol-param",
    "psk",
    "public-key",
    "short-id",
    "token",
    "username",
    "uuid",
];

fn is_yaml_text_key(key: &serde_yaml::Value) -> bool {
    key.as_str()
        .is_some_and(|key| YAML_TEXT_KEYS.contains(&&*option_name(key)))
}

/// What Mihomo calls an option: it ignores case, and takes `skip_cert_verify` for `skip-cert-verify`.
pub(crate) fn option_name(key: &str) -> Cow<'_, str> {
    // The only name with a capital letter
    if key.eq_ignore_ascii_case("alterId") {
        return "alterId".into();
    }
    if key.contains(|c: char| c == '_' || c.is_ascii_uppercase()) {
        return key.to_ascii_lowercase().replace('_', "-").into();
    }
    key.into()
}

/// Whether this was text in the file, but was read as another type: the unquoted short ID `12e4`
/// becomes `120000.0`.
fn is_reformatted(key: &serde_yaml::Value, value: &serde_yaml::Value) -> bool {
    is_yaml_text_key(key) && (value.is_number() || value.is_bool())
}

fn has_reformatted_text(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Mapping(map) => map
            .iter()
            .any(|(key, value)| is_reformatted(key, value) || has_reformatted_text(value)),
        serde_yaml::Value::Sequence(items) => items.iter().any(has_reformatted_text),
        _ => false,
    }
}

/// Reads a file again, next to the value it was parsed to, and puts the text at each
/// `YAML_TEXT_KEYS` scalar back as it is written. Skips everything that the value does not have.
struct RestoreText<'a>(&'a mut serde_yaml::Value);

impl<'de> DeserializeSeed<'de> for RestoreText<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> std::result::Result<(), D::Error> {
        match self.0 {
            serde_yaml::Value::Mapping(_) => input.deserialize_map(self),
            serde_yaml::Value::Sequence(_) => input.deserialize_seq(self),
            _ => input.deserialize_ignored_any(IgnoredAny).map(drop),
        }
    }
}

impl<'de> Visitor<'de> for RestoreText<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("the same YAML value as before")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> std::result::Result<(), A::Error> {
        while let Some(key) = entries.next_key::<serde_yaml::Value>()? {
            match self.0.get_mut(&key) {
                // Asked for a string, the YAML parser returns a scalar as it is written.
                Some(value) if is_reformatted(&key, value) => {
                    *value = entries.next_value::<String>()?.into();
                }
                Some(value) => entries.next_value_seed(RestoreText(value))?,
                None => {
                    entries.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> std::result::Result<(), A::Error> {
        for value in self.0.as_sequence_mut().into_iter().flatten() {
            items.next_element_seed(RestoreText(value))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Clash YAML helpers
// ---------------------------------------------------------------------------

fn yaml_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(serde_yaml::Value::String(key.into()))?.as_str()
}

fn parse_known_proxy_protocol(proxy_type: &str, map: &serde_yaml::Mapping) -> ProxyProtocol {
    let config = || Box::new(ProxyMappingConfig { value: map.clone() });

    match proxy_type {
        "direct" => ProxyProtocol::Direct(config()),
        "reject" => ProxyProtocol::Reject(config()),
        "reject-drop" => ProxyProtocol::RejectDrop(config()),
        "dns" => ProxyProtocol::Dns(config()),
        "snell" => ProxyProtocol::Snell(config()),
        "hysteria" => ProxyProtocol::Hysteria(config()),
        "wireguard" => ProxyProtocol::WireGuard(config()),
        "ssh" => ProxyProtocol::Ssh(config()),
        "mieru" => ProxyProtocol::Mieru(config()),
        "anytls" => ProxyProtocol::AnyTls(config()),
        "sudoku" => ProxyProtocol::Sudoku(config()),
        "masque" => ProxyProtocol::Masque(config()),
        "trusttunnel" | "trust-tunnel" => ProxyProtocol::TrustTunnel(config()),
        "openvpn" | "open-vpn" => ProxyProtocol::OpenVpn(config()),
        "tailscale" => ProxyProtocol::Tailscale(config()),
        "gost-relay" | "gostrelay" => ProxyProtocol::GostRelay(config()),
        _ => ProxyProtocol::Raw { value: map.clone() },
    }
}

fn parse_typed_yaml_proxy(proxy_type: &str, map: &serde_yaml::Mapping) -> Option<ProxyProtocol> {
    let server = yaml_str(map, "server")?.to_string();
    let port = yaml_port(map, "port")?;

    let get_str = |key: &str| yaml_str(map, key).map(|s| s.to_string());
    let get_bool = |key: &str| yaml_bool(map, key);

    let ws_opts = parse_yaml_ws_opts(map);
    let grpc_opts = parse_yaml_grpc_opts(map);

    match proxy_type {
        "ss" => Some(ProxyProtocol::Shadowsocks(ShadowsocksConfig {
            server,
            port,
            cipher: get_str("cipher").unwrap_or_else(|| "aes-256-gcm".into()),
            password: get_str("password")?,
            plugin: get_str("plugin"),
            plugin_opts: parse_yaml_plugin_opts(map),
            udp: get_bool("udp").or(Some(true)),
        })),
        "vmess" => Some(ProxyProtocol::Vmess(VmessConfig {
            server,
            port,
            uuid: get_str("uuid")?,
            alter_id: yaml_u64(map, "alterId")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            cipher: get_str("cipher").unwrap_or_else(|| "auto".into()),
            network: get_str("network").unwrap_or_else(|| "tcp".into()),
            tls: get_bool("tls").unwrap_or(false),
            sni: get_str("sni"),
            servername: get_str("servername"),
            ws_opts,
            grpc_opts,
            skip_cert_verify: get_bool("skip-cert-verify"),
            udp: get_bool("udp").or(Some(true)),
        })),
        "trojan" => Some(ProxyProtocol::Trojan(TrojanConfig {
            server,
            port,
            password: get_str("password")?,
            sni: get_str("sni"),
            skip_cert_verify: get_bool("skip-cert-verify").unwrap_or(false),
            network: get_str("network"),
            ws_opts,
            grpc_opts,
            udp: get_bool("udp").or(Some(true)),
        })),
        "vless" => {
            let reality_opts = map
                .get(serde_yaml::Value::String("reality-opts".into()))
                .and_then(|v| {
                    let m = v.as_mapping()?;
                    let pk = yaml_str(m, "public-key")?.to_string();
                    let sid = yaml_str(m, "short-id").map(|s| s.to_string());
                    let spx = yaml_str(m, "spider-x").map(|s| s.to_string());
                    Some(RealityOpts {
                        public_key: pk,
                        short_id: sid,
                        spider_x: spx,
                        support_x25519mlkem768: REALITY_MLKEM_KEYS
                            .iter()
                            .find_map(|key| yaml_bool_or_int(m, key)),
                    })
                });
            let h2_opts = parse_yaml_h2_opts(map);
            let http_opts = parse_yaml_http_opts(map);
            let alpn = parse_yaml_string_seq(map, "alpn");
            let ech = map
                .get(serde_yaml::Value::String("ech-opts".into()))
                .and_then(|v| {
                    let m = v.as_mapping()?;
                    yaml_bool(m, "enable")
                });
            let ech_config = map
                .get(serde_yaml::Value::String("ech-opts".into()))
                .and_then(|v| {
                    let m = v.as_mapping()?;
                    yaml_str(m, "config").map(|s| s.to_string())
                });
            Some(ProxyProtocol::Vless(Box::new(VlessConfig {
                server,
                port,
                uuid: get_str("uuid")?,
                flow: get_str("flow"),
                network: get_str("network").unwrap_or_else(|| "tcp".into()),
                tls: get_bool("tls").unwrap_or(false),
                servername: get_str("servername"),
                alpn,
                skip_cert_verify: get_bool("skip-cert-verify"),
                client_fingerprint: get_str("client-fingerprint"),
                reality_opts,
                ech,
                ech_config,
                ws_opts,
                grpc_opts,
                h2_opts,
                http_opts,
                packet_encoding: get_str("packet-encoding"),
                udp: get_bool("udp").or(Some(true)),
            })))
        }
        "ssr" => Some(ProxyProtocol::Ssr(SsrConfig {
            server,
            port,
            cipher: get_str("cipher")?,
            password: get_str("password")?,
            protocol: get_str("protocol")?,
            obfs: get_str("obfs")?,
            protocol_param: get_str("protocol-param"),
            obfs_param: get_str("obfs-param"),
            udp: get_bool("udp").or(Some(true)),
        })),
        "tuic" => {
            let alpn = parse_yaml_string_seq(map, "alpn");
            Some(ProxyProtocol::Tuic(TuicConfig {
                server,
                port,
                uuid: get_str("uuid")?,
                password: get_str("password")?,
                congestion_controller: get_str("congestion-controller"),
                alpn,
                sni: get_str("sni"),
                disable_sni: get_bool("disable-sni"),
                reduce_rtt: get_bool("reduce-rtt"),
                udp_relay_mode: get_str("udp-relay-mode"),
                skip_cert_verify: get_bool("skip-cert-verify"),
                udp: get_bool("udp").or(Some(true)),
            }))
        }
        "socks5" => Some(ProxyProtocol::Socks5(Socks5Config {
            server,
            port,
            username: get_str("username"),
            password: get_str("password"),
            tls: get_bool("tls").unwrap_or(false),
            sni: get_str("sni"),
            skip_cert_verify: get_bool("skip-cert-verify"),
            udp: get_bool("udp").or(Some(true)),
        })),
        "http" => Some(ProxyProtocol::Http(HttpProxyConfig {
            server,
            port,
            username: get_str("username"),
            password: get_str("password"),
            tls: get_bool("tls").unwrap_or(false),
            sni: get_str("sni"),
            skip_cert_verify: get_bool("skip-cert-verify"),
        })),
        _ => None,
    }
}

fn yaml_bool(map: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    map.get(serde_yaml::Value::String(key.into()))?.as_bool()
}

/// For values that must not get lost: Mihomo reads integers as booleans too, so `0` is an explicit `false`.
fn yaml_bool_or_int(map: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    let value = map.get(serde_yaml::Value::String(key.into()))?;
    value.as_bool().or_else(|| value.as_i64().map(|n| n != 0))
}

fn yaml_u64(map: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    map.get(serde_yaml::Value::String(key.into()))?.as_u64()
}

fn yaml_port(map: &serde_yaml::Mapping, key: &str) -> Option<u16> {
    yaml_u64(map, key)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
}

fn parse_yaml_plugin_opts(
    map: &serde_yaml::Mapping,
) -> Option<BTreeMap<String, serde_json::Value>> {
    let v = map.get(serde_yaml::Value::String("plugin-opts".into()))?;
    if let Some(m) = v.as_mapping() {
        let mut opts = BTreeMap::new();
        for (k, val) in m {
            if let Some(k) = k.as_str()
                && let Ok(json_val) = serde_json::to_value(val)
            {
                opts.insert(k.to_string(), json_val);
            }
        }
        return if opts.is_empty() { None } else { Some(opts) };
    }
    if let Some(s) = v.as_str() {
        return parse_semicolon_plugin_opts(s, false);
    }
    None
}

fn parse_yaml_ws_opts(map: &serde_yaml::Mapping) -> Option<WsOpts> {
    let v = map.get(serde_yaml::Value::String("ws-opts".into()))?;
    let m = v.as_mapping()?;
    let path = yaml_str(m, "path").map(|s| s.to_string());
    let headers = m
        .get(serde_yaml::Value::String("headers".into()))
        .and_then(|v| {
            let hm = v.as_mapping()?;
            let mut headers = BTreeMap::new();
            for (k, v) in hm.iter() {
                if let (Some(k), Some(v)) = (k.as_str(), v.as_str()) {
                    headers.insert(k.to_string(), v.to_string());
                }
            }
            if headers.is_empty() {
                None
            } else {
                Some(headers)
            }
        });
    Some(WsOpts { path, headers })
}

fn parse_yaml_grpc_opts(map: &serde_yaml::Mapping) -> Option<GrpcOpts> {
    let v = map.get(serde_yaml::Value::String("grpc-opts".into()))?;
    let m = v.as_mapping()?;
    let service_name = yaml_str(m, "grpc-service-name").map(|s| s.to_string());
    Some(GrpcOpts {
        grpc_service_name: service_name,
    })
}

fn parse_yaml_h2_opts(map: &serde_yaml::Mapping) -> Option<H2Opts> {
    let v = map.get(serde_yaml::Value::String("h2-opts".into()))?;
    let m = v.as_mapping()?;
    let host = parse_yaml_string_seq(m, "host");
    let path = yaml_str(m, "path").map(|s| s.to_string());
    Some(H2Opts { host, path })
}

fn parse_yaml_http_opts(map: &serde_yaml::Mapping) -> Option<HttpOpts> {
    let v = map.get(serde_yaml::Value::String("http-opts".into()))?;
    let m = v.as_mapping()?;
    let method = yaml_str(m, "method").map(|s| s.to_string());
    let path = parse_yaml_string_seq(m, "path");
    let headers = m
        .get(serde_yaml::Value::String("headers".into()))
        .and_then(|v| {
            let hm = v.as_mapping()?;
            let mut headers = BTreeMap::new();
            for (k, v) in hm.iter() {
                if let Some(k) = k.as_str() {
                    if let Some(seq) = v.as_sequence() {
                        let vals: Vec<String> = seq
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                        if !vals.is_empty() {
                            headers.insert(k.to_string(), vals);
                        }
                    } else if let Some(s) = v.as_str() {
                        headers.insert(k.to_string(), vec![s.to_string()]);
                    }
                }
            }
            if headers.is_empty() {
                None
            } else {
                Some(headers)
            }
        });
    Some(HttpOpts {
        method,
        path,
        headers,
    })
}

fn parse_yaml_string_seq(map: &serde_yaml::Mapping, key: &str) -> Option<Vec<String>> {
    let v = map.get(serde_yaml::Value::String(key.into()))?;
    let seq = v.as_sequence()?;
    let items: Vec<String> = seq
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

// ---------------------------------------------------------------------------
// Link list parsing
// ---------------------------------------------------------------------------

fn parse_link_list(content: &str) -> Result<Vec<ProxyNode>> {
    let mut nodes = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_proxy_link(line) {
            Ok(node) => nodes.push(node),
            Err(_) => continue, // skip unparseable links
        }
    }
    if nodes.is_empty() {
        return Err(SsconvError::InvalidSubscription(
            "no valid proxy links found".into(),
        ));
    }
    Ok(nodes)
}

/// Parse a single proxy share link.
pub fn parse_proxy_link(link: &str) -> Result<ProxyNode> {
    let link = link.trim();
    if link.starts_with("ss://") {
        parse_ss_link(link)
    } else if link.starts_with("vmess://") {
        parse_vmess_link(link)
    } else if link.starts_with("trojan://") {
        parse_trojan_link(link)
    } else if link.starts_with("vless://") {
        parse_vless_link(link)
    } else if link.starts_with("ssr://") {
        parse_ssr_link(link)
    } else if link.starts_with("anytls://") {
        parse_anytls_link(link)
    } else if link.starts_with("hysteria://") || link.starts_with("hy://") {
        parse_hysteria_link(link)
    } else if link.starts_with("hysteria2://") || link.starts_with("hy2://") {
        parse_hysteria2_link(link)
    } else if link.starts_with("tuic://") {
        parse_tuic_link(link)
    } else if link.starts_with("socks5://") || link.starts_with("socks://") {
        parse_socks5_link(link)
    } else if is_http_proxy_link(link) {
        // Only treat http(s):// as a proxy link if the authority has userinfo
        // (auth@host:port) with no subscription path or query string.
        parse_http_proxy_link(link)
    } else {
        // The errors in this file never quote the link, which contains passwords.
        Err(SsconvError::InvalidProxyLink(
            "unsupported or missing protocol".into(),
        ))
    }
}

fn is_http_proxy_link(link: &str) -> bool {
    let rest = if let Some(r) = link.strip_prefix("http://") {
        r
    } else if let Some(r) = link.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let (main, _fragment) = split_fragment(rest);
    let (host_and_path, query) = split_query(main);
    if !query.is_empty() {
        return false;
    }
    let (authority, path) = match host_and_path.find('/') {
        Some(pos) => (&host_and_path[..pos], &host_and_path[pos..]),
        None => (host_and_path, ""),
    };
    authority.contains('@') && (path.is_empty() || path == "/")
}

// ===========================================================================
// Shadowsocks (traditional AEAD + SIP-2022)
//
// SIP002:  ss://BASE64(method:password)@host:port#name
// SIP002 with SIP-2022: same format but method is 2022-blake3-* and
//   password is base64-encoded key (may contain ':' for multi-user server:user)
// Legacy:  ss://BASE64(method:password@host:port)#name
// ===========================================================================

fn parse_ss_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[5..]; // strip "ss://"

    // Split fragment (name), then query before searching for '@'
    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);

    // SIP002 format: base64(method:password)@host:port[/][?plugin=...]
    // Legacy format: base64(method:password@host:port)
    if let Some((userinfo, server_part)) = authority_and_path.rsplit_once('@') {
        let host_port = strip_uri_path(server_part);

        let decoded = decode_base64_flexible(userinfo)
            .map_err(|e| SsconvError::InvalidProxyLink(format!("ss base64 decode: {e}")))?;

        // For SIP-2022, the password part may contain ':' (server-key:user-key).
        // We split on the FIRST ':' to get method, then the rest is the full password.
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss: no method:password".into()))?;

        let (server, port) = parse_host_port(host_port)?;

        // Parse plugin and plugin-opts from SIP002 query params if present
        let params = parse_query_params(query);
        let (plugin, plugin_opts) = parse_ss_plugin(&params);

        Ok(ProxyNode {
            name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
            protocol: ProxyProtocol::Shadowsocks(ShadowsocksConfig {
                server,
                port,
                cipher: method.to_string(),
                password: password.to_string(),
                plugin,
                plugin_opts,
                udp: Some(true),
            }),
            full: ss_link_extras(&params),
        })
    } else {
        // Legacy format: base64(method:password@host:port)
        let decoded = decode_base64_flexible(authority_and_path)
            .map_err(|e| SsconvError::InvalidProxyLink(format!("ss legacy base64: {e}")))?;
        let (method_pass, server_port) = decoded
            .rsplit_once('@')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss legacy: no @".into()))?;
        let (method, password) = method_pass
            .split_once(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss legacy: no method:password".into()))?;
        let (server, port) = parse_host_port(strip_uri_path(server_port))?;

        Ok(ProxyNode {
            name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
            protocol: ProxyProtocol::Shadowsocks(ShadowsocksConfig {
                server,
                port,
                cipher: method.to_string(),
                password: password.to_string(),
                plugin: None,
                plugin_opts: None,
                udp: Some(true),
            }),
            full: None,
        })
    }
}

fn parse_ss_plugin(
    params: &BTreeMap<String, String>,
) -> (Option<String>, Option<BTreeMap<String, serde_json::Value>>) {
    let Some(raw_plugin) = params.get("plugin").filter(|s| !s.is_empty()) else {
        return (None, None);
    };

    let (raw_name, inline_opts) = match raw_plugin.split_once(';') {
        Some((name, rest)) => (name.trim(), Some(rest)),
        None => (raw_plugin.trim(), None),
    };
    if raw_name.is_empty() {
        return (None, None);
    }

    let is_simple_obfs = matches!(raw_name, "obfs-local" | "simple-obfs");
    let plugin_name = if is_simple_obfs {
        "obfs".to_string()
    } else {
        raw_name.to_string()
    };

    let opts = inline_opts
        .and_then(|s| parse_semicolon_plugin_opts(s, is_simple_obfs))
        .or_else(|| {
            params
                .get("plugin-opts")
                .and_then(|s| parse_semicolon_plugin_opts(s, is_simple_obfs))
        });

    (Some(plugin_name), opts)
}

fn parse_semicolon_plugin_opts(
    raw: &str,
    normalize_obfs: bool,
) -> Option<BTreeMap<String, serde_json::Value>> {
    let mut opts = BTreeMap::new();
    for item in raw.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if let Some((k, v)) = item.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() {
                continue;
            }
            let key = if normalize_obfs {
                match k {
                    "obfs" => "mode",
                    "obfs-host" => "host",
                    other => other,
                }
            } else {
                k
            };
            let val = match v {
                "true" => serde_json::Value::Bool(true),
                "false" => serde_json::Value::Bool(false),
                _ => serde_json::Value::String(v.to_string()),
            };
            opts.insert(key.to_string(), val);
        } else {
            opts.insert(item.to_string(), serde_json::Value::Bool(true));
        }
    }
    if opts.is_empty() { None } else { Some(opts) }
}

// ===========================================================================
// VMess
// ===========================================================================

fn parse_vmess_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[8..]; // strip "vmess://"
    let decoded = decode_base64_flexible(rest)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("vmess base64: {e}")))?;
    let json: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("vmess json: {e}")))?;

    let get = |key: &str| {
        json.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    let get_or = |key: &str, def: &str| get(key).unwrap_or_else(|| def.to_string());

    let server = get("add").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no add".into()))?;
    let port: u16 = parse_json_port(&json, "port")?;
    let uuid = get("id").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no id".into()))?;
    let name = get("ps").unwrap_or_else(|| format!("{server}:{port}"));

    let alter_id: u32 = match json.get("aid") {
        Some(serde_json::Value::Number(n)) => {
            n.as_u64().and_then(|v| u32::try_from(v).ok()).unwrap_or(0)
        }
        Some(serde_json::Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    };

    let network = get_or("net", "tcp");
    let tls = get("tls").map(|s| s == "tls").unwrap_or(false);

    let ws_opts = if network == "ws" {
        let path = get("path");
        let host = get("host");
        let headers = host.map(|h| {
            let mut m = BTreeMap::new();
            m.insert("Host".to_string(), h);
            m
        });
        if path.is_none() && headers.is_none() {
            None
        } else {
            Some(WsOpts { path, headers })
        }
    } else {
        None
    };

    let grpc_opts = if network == "grpc" {
        Some(GrpcOpts {
            grpc_service_name: get("path"),
        })
    } else {
        None
    };

    let servername = get("sni").or_else(|| get("host"));

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Vmess(VmessConfig {
            server,
            port,
            uuid,
            alter_id,
            cipher: get_or("scy", "auto"),
            network,
            tls,
            sni: None,
            servername: if tls { servername } else { None },
            ws_opts,
            grpc_opts,
            skip_cert_verify: None,
            udp: Some(true),
        }),
        full: Some(link_extras(&vmess_params(&json))),
    })
}

// ===========================================================================
// Trojan
// ===========================================================================

fn parse_trojan_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[9..]; // strip "trojan://"
    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);

    let (userinfo, server_part) = authority_and_path
        .rsplit_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("trojan: no @".into()))?;

    let password = url_decode(userinfo);
    let host_port = strip_uri_path(server_part);
    let (server, port) = parse_host_port(host_port)?;

    let params = parse_query_params(query);
    let sni = params.get("sni").or_else(|| params.get("peer")).cloned();
    let network_type = params.get("type").cloned();
    let skip_cert_verify = param_is_true(&params, "allowInsecure");

    let ws_opts = if network_type.as_deref() == Some("ws") {
        build_ws_opts(&params)
    } else {
        None
    };

    let grpc_opts = if network_type.as_deref() == Some("grpc") {
        Some(GrpcOpts {
            grpc_service_name: params.get("serviceName").cloned(),
        })
    } else {
        None
    };

    let mut extras = link_extras(&params);
    // trojan-go: `ss;aes-128-gcm:password`
    if let Some(ss) = params.get("encryption").and_then(|e| e.strip_prefix("ss;"))
        && let Some((method, password)) = ss.split_once(':')
    {
        let mut options = serde_yaml::Mapping::new();
        insert_yaml_bool(&mut options, "enabled", true);
        insert_yaml_str(&mut options, "method", method);
        insert_yaml_str(&mut options, "password", password);
        extras.insert("ss-opts".into(), options.into());
    }

    Ok(ProxyNode {
        name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
        protocol: ProxyProtocol::Trojan(TrojanConfig {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            network: network_type,
            ws_opts,
            grpc_opts,
            udp: Some(true),
        }),
        full: Some(extras),
    })
}

// ===========================================================================
// VLESS
//
// Share link format:
//   vless://uuid@host:port?type=ws&security=tls&sni=...&fp=...&pbk=...&sid=...&path=...#name
//
// Supported query parameters:
//   encryption, flow, security, sni, serverName, fp (client-fingerprint),
//   alpn, allowInsecure, type (transport), host, path, serviceName,
//   authority, mode, pbk (Reality public-key), sid (Reality short-id),
//   spx (Reality spider-x), support-x25519mlkem768 / support_x25519mlkem768
//   (Reality post-quantum key share), packetEncoding / packetencoding,
//   headerType (TCP HTTP obfuscation), ech (Encrypted Client Hello)
//
// Transport types: tcp, ws, grpc, h2/http, quic
// ===========================================================================

fn parse_vless_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[8..]; // strip "vless://"
    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);

    let (uuid, server_part) = authority_and_path
        .rsplit_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("vless: no @".into()))?;
    let uuid = url_decode(uuid);

    let host_port = strip_uri_path(server_part);
    let (server, port) = parse_host_port(host_port)?;

    let params = parse_query_params(query);

    // Security: tls, reality, or none
    let security = params.get("security").cloned().unwrap_or_default();
    let tls = security == "tls" || security == "reality";

    // SNI: prefer sni, fall back to serverName, then host
    let sni = params
        .get("sni")
        .or_else(|| params.get("serverName"))
        .cloned();
    let servername = sni.clone();

    // Client fingerprint (uTLS)
    let client_fingerprint = params.get("fp").cloned();

    // ALPN
    let alpn = params.get("alpn").map(|a| {
        a.split(',')
            .map(|s| s.trim().to_string())
            .collect::<Vec<_>>()
    });

    let skip_cert_verify = if params.contains_key("allowInsecure") {
        Some(param_is_true(&params, "allowInsecure"))
    } else {
        None
    };

    // Flow (XTLS)
    let flow = params.get("flow").cloned().filter(|f| !f.is_empty());

    // Transport type
    let transport = params.get("type").cloned().unwrap_or_else(|| "tcp".into());
    let header_type = params.get("headerType").cloned();

    // Build transport-specific opts
    let ws_opts = if transport == "ws" {
        build_ws_opts(&params)
    } else {
        None
    };

    let grpc_opts = if transport == "grpc" {
        let service_name = params
            .get("serviceName")
            .or_else(|| params.get("authority"))
            .cloned();
        Some(GrpcOpts {
            grpc_service_name: service_name,
        })
    } else {
        None
    };

    let h2_opts =
        if transport == "h2" || (transport == "http" && header_type.as_deref() != Some("http")) {
            let host_val = params.get("host").cloned();
            let path = params.get("path").cloned();
            Some(H2Opts {
                host: host_val.map(|h| h.split(',').map(|s| s.trim().to_string()).collect()),
                path,
            })
        } else {
            None
        };

    // TCP HTTP obfuscation (headerType=http): Mihomo models this as
    // network: http + http-opts rather than network: tcp.
    let http_opts = if transport == "tcp" && header_type.as_deref() == Some("http") {
        let path = params.get("path").cloned();
        let host = params.get("host").cloned();
        let mut headers = BTreeMap::new();
        if let Some(h) = host {
            headers.insert(
                "Host".to_string(),
                h.split(',').map(|s| s.trim().to_string()).collect(),
            );
        }
        Some(HttpOpts {
            method: Some("GET".to_string()),
            path: path.map(|p| p.split(',').map(|s| s.trim().to_string()).collect()),
            headers: if headers.is_empty() {
                None
            } else {
                Some(headers)
            },
        })
    } else {
        None
    };

    // Reality
    let reality_opts = if security == "reality" {
        let pbk = params.get("pbk").cloned().unwrap_or_default();
        if pbk.is_empty() {
            None
        } else {
            Some(RealityOpts {
                public_key: pbk,
                short_id: params.get("sid").cloned(),
                spider_x: params.get("spx").cloned(),
                support_x25519mlkem768: REALITY_MLKEM_KEYS
                    .iter()
                    .find_map(|key| parse_explicit_bool(params.get(*key)?)),
            })
        }
    } else {
        None
    };

    // Packet encoding
    let packet_encoding = params
        .get("packetEncoding")
        .or_else(|| params.get("packetencoding"))
        .cloned();

    // ECH (Encrypted Client Hello)
    let mut ech_config = params.get("ech-config").filter(|s| !s.is_empty()).cloned();
    let ech = if let Some(val) = params.get("ech") {
        match val.as_str() {
            "1" | "true" => Some(true),
            "0" | "false" | "" => Some(false),
            other => {
                if ech_config.is_none() {
                    ech_config = Some(other.to_string());
                }
                Some(true)
            }
        }
    } else {
        None
    };

    // Map transport to Mihomo network name.
    // - "http" as transport type means H2; but if headerType=http on TCP,
    //   Mihomo uses network "http" with http-opts for TCP obfuscation.
    // - "quic" maps directly.
    let network = if transport == "tcp" && header_type.as_deref() == Some("http") {
        "http".to_string()
    } else {
        match transport.as_str() {
            "http" => "h2".to_string(),
            other => other.to_string(),
        }
    };

    let mut extras = link_extras(&params);
    if let Some(encryption) = given(&params, "encryption") {
        insert_yaml_str(&mut extras, "encryption", encryption);
    }

    Ok(ProxyNode {
        name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
        protocol: ProxyProtocol::Vless(Box::new(VlessConfig {
            server,
            port,
            uuid,
            flow,
            network,
            tls,
            servername,
            alpn,
            skip_cert_verify,
            client_fingerprint,
            reality_opts,
            ech,
            ech_config,
            ws_opts,
            grpc_opts,
            h2_opts,
            http_opts,
            packet_encoding,
            udp: Some(true),
        })),
        full: Some(extras),
    })
}

// ===========================================================================
// ShadowsocksR (SSR)
//
// Share link format:
//   ssr://BASE64(server:port:protocol:method:obfs:BASE64(password)/?params)
// Query params (all base64-encoded):
//   obfsparam, protoparam, remarks, group
// ===========================================================================

fn parse_ssr_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[6..]; // strip "ssr://"
    let decoded = decode_base64_flexible(rest)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("ssr base64: {e}")))?;

    // Split main part and query params
    let (main, query_part) = match decoded.find("/?") {
        Some(pos) => (&decoded[..pos], Some(&decoded[pos + 2..])),
        None => match decoded.find('?') {
            Some(pos) => (&decoded[..pos], Some(&decoded[pos + 1..])),
            None => (decoded.as_str(), None),
        },
    };

    // Parse: server:port:protocol:method:obfs:password_b64
    let parts: Vec<&str> = main.rsplitn(6, ':').collect();
    if parts.len() < 6 {
        return Err(SsconvError::InvalidProxyLink(format!(
            "ssr: expected 6 colon-separated fields, got {}",
            parts.len()
        )));
    }
    // rsplitn reverses order
    let password_b64 = parts[0];
    let obfs = parts[1];
    let method = parts[2];
    let protocol = parts[3];
    let port_str = parts[4];
    let server = parts[5];

    let password = decode_base64_flexible(password_b64)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("ssr password base64: {e}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SsconvError::InvalidProxyLink("ssr: bad port".into()))?;

    // Parse optional query params
    let mut name = format!("{server}:{port}");
    let mut obfs_param = None;
    let mut protocol_param = None;

    if let Some(qp) = query_part {
        let params = parse_query_params(qp);
        if let Some(remarks_b64) = params.get("remarks")
            && let Ok(decoded) = decode_base64_flexible(remarks_b64)
        {
            name = decoded;
        }
        if let Some(op) = params.get("obfsparam")
            && let Ok(decoded) = decode_base64_flexible(op)
        {
            obfs_param = Some(decoded);
        }
        if let Some(pp) = params.get("protoparam")
            && let Ok(decoded) = decode_base64_flexible(pp)
        {
            protocol_param = Some(decoded);
        }
    }

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Ssr(SsrConfig {
            server: server.to_string(),
            port,
            cipher: method.to_string(),
            password,
            protocol: protocol.to_string(),
            obfs: obfs.to_string(),
            protocol_param,
            obfs_param,
            udp: Some(true),
        }),
        full: None,
    })
}

// ===========================================================================
// AnyTLS
//
// URI format:
//   anytls://password@host:port/?sni=...&insecure=1#name
// ===========================================================================

fn parse_anytls_link(link: &str) -> Result<ProxyNode> {
    let rest = link
        .strip_prefix("anytls://")
        .ok_or_else(|| SsconvError::InvalidProxyLink("anytls: bad scheme".into()))?;
    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);
    let (userinfo, server_part) = authority_and_path
        .rsplit_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("anytls: no @".into()))?;
    let password = url_decode(userinfo);
    let host_port = strip_uri_path(server_part);
    let (server, port) = parse_host_port_default(host_port, 443)?;
    let params = parse_query_params(query);
    let name = fragment.unwrap_or_else(|| format!("{server}:{port}"));

    let mut map = base_proxy_link_map(&name, "anytls", &server, port);
    copy_query_params_to_yaml(&mut map, &params);
    insert_yaml_str(&mut map, "password", &password);
    if let Some(v) = params.get("insecure") {
        insert_yaml_bool(&mut map, "skip-cert-verify", parse_bool_literal(v));
        map.remove(serde_yaml::Value::String("insecure".into()));
    }

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::AnyTls(Box::new(ProxyMappingConfig { value: map })),
        full: Some(tls_extras(&params)),
    })
}

// ===========================================================================
// Hysteria v1 / hy
//
// URI format:
//   hysteria://host:port?protocol=udp&auth=...&peer=sni&insecure=1&upmbps=100&downmbps=100#name
// ===========================================================================

fn parse_hysteria_link(link: &str) -> Result<ProxyNode> {
    let rest = if let Some(r) = link.strip_prefix("hysteria://") {
        r
    } else if let Some(r) = link.strip_prefix("hy://") {
        r
    } else {
        return Err(SsconvError::InvalidProxyLink("hysteria: bad scheme".into()));
    };
    let (main, fragment) = split_fragment(rest);
    let (host_part, query) = split_query(main);
    let host_port = strip_uri_path(host_part);
    let (server, port) = parse_host_port_default(host_port, 443)?;
    let params = parse_query_params(query);
    let name = fragment.unwrap_or_else(|| format!("{server}:{port}"));

    let mut map = base_proxy_link_map(&name, "hysteria", &server, port);
    copy_query_params_to_yaml(&mut map, &params);
    if let Some(v) = params.get("peer") {
        insert_yaml_str(&mut map, "sni", v);
        map.remove(serde_yaml::Value::String("peer".into()));
    }
    if let Some(v) = params.get("insecure") {
        insert_yaml_bool(&mut map, "skip-cert-verify", parse_bool_literal(v));
        map.remove(serde_yaml::Value::String("insecure".into()));
    }
    if let Some(v) = params.get("upmbps") {
        if let Ok(n) = v.parse::<u64>() {
            insert_yaml_number(&mut map, "up-speed", n);
        }
        map.remove(serde_yaml::Value::String("upmbps".into()));
    }
    if let Some(v) = params.get("downmbps") {
        if let Ok(n) = v.parse::<u64>() {
            insert_yaml_number(&mut map, "down-speed", n);
        }
        map.remove(serde_yaml::Value::String("downmbps".into()));
    }
    if params.contains_key("obfs") && params.contains_key("obfsParam") {
        if let Some(v) = params.get("obfs") {
            insert_yaml_str(&mut map, "obfs-protocol", v);
        }
        map.remove(serde_yaml::Value::String("obfs".into()));
    }
    if let Some(v) = params.get("obfsParam") {
        insert_yaml_str(&mut map, "obfs", v);
        map.remove(serde_yaml::Value::String("obfsParam".into()));
    }

    let mut extras = hysteria_extras(&params);
    if let Some(auth) = given(&params, "auth") {
        insert_yaml_str(&mut extras, "auth-str", auth);
    }

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Hysteria(Box::new(ProxyMappingConfig { value: map })),
        full: Some(extras),
    })
}

// ===========================================================================
// Hysteria2 / hy2
//
// Share link format:
//   hysteria2://password@host:port?sni=...&alpn=...&obfs=salamander&obfs-password=...#name
//   hy2://password@host:port?...#name
//   hysteria2://[password@]host[:port-or-ports]/?password=...&key=value#name
// ===========================================================================

fn parse_hysteria2_link(link: &str) -> Result<ProxyNode> {
    let rest = if let Some(r) = link.strip_prefix("hysteria2://") {
        r
    } else if let Some(r) = link.strip_prefix("hy2://") {
        r
    } else {
        return Err(SsconvError::InvalidProxyLink("hy2: bad scheme".into()));
    };

    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);

    let (userinfo, host_part) =
        if let Some((userinfo, server_part)) = authority_and_path.rsplit_once('@') {
            (Some(url_decode(userinfo)), server_part)
        } else {
            (None, authority_and_path)
        };
    let host_port = strip_uri_path(host_part);
    let (server, port, ports) = parse_hysteria2_host_ports(host_port)?;
    let params = parse_query_params(query);

    let password = userinfo
        .or_else(|| params.get("password").cloned())
        .or_else(|| params.get("auth").cloned())
        .ok_or_else(|| SsconvError::InvalidProxyLink("hy2: missing password".into()))?;

    let name = fragment.unwrap_or_else(|| {
        ports
            .as_ref()
            .map(|p| format!("{server}:{p}"))
            .unwrap_or_else(|| format!("{server}:{port}"))
    });

    let mut map = base_proxy_link_map(&name, "hysteria2", &server, port);
    copy_hysteria2_query_params_to_yaml(&mut map, &params);
    if let Some(ports) = ports {
        insert_yaml_str(&mut map, "ports", &ports);
    }
    insert_yaml_str(&mut map, "password", &password);

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Raw { value: map },
        full: Some(hysteria_extras(&params)),
    })
}

// ===========================================================================
// TUIC (v5)
//
// Share link format:
//   tuic://uuid:password@host:port?sni=...&alpn=...&congestion_control=bbr#name
// ===========================================================================

fn parse_tuic_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[7..]; // strip "tuic://"
    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, query) = split_query(main);

    let (userinfo, server_part) = authority_and_path
        .rsplit_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("tuic: no @".into()))?;

    // userinfo = uuid:password
    let (uuid, password) = userinfo
        .split_once(':')
        .ok_or_else(|| SsconvError::InvalidProxyLink("tuic: no uuid:password".into()))?;
    let uuid = url_decode(uuid);
    let password = url_decode(password);

    let host_port = strip_uri_path(server_part);
    let (server, port) = parse_host_port(host_port)?;

    let params = parse_query_params(query);

    let sni = params.get("sni").cloned();
    let alpn = params.get("alpn").map(|a| {
        a.split(',')
            .map(|s| s.trim().to_string())
            .collect::<Vec<_>>()
    });
    let congestion_controller = params
        .get("congestion_control")
        .or_else(|| params.get("congestion-control"))
        .cloned();
    let udp_relay_mode = params
        .get("udp_relay_mode")
        .or_else(|| params.get("udp-relay-mode"))
        .cloned();
    let disable_sni = if params.contains_key("disable_sni") {
        Some(param_is_true(&params, "disable_sni"))
    } else {
        None
    };
    let reduce_rtt = if params.contains_key("reduce_rtt") {
        Some(param_is_true(&params, "reduce_rtt"))
    } else {
        None
    };
    let skip_cert_verify =
        if params.contains_key("allowInsecure") || params.contains_key("insecure") {
            Some(param_is_true(&params, "allowInsecure") || param_is_true(&params, "insecure"))
        } else {
            None
        };

    let mut extras = tls_extras(&params);
    for key in ["disable-sni", "reduce-rtt"] {
        if let Some(value) = given(&params, key) {
            insert_yaml_bool(&mut extras, key, parse_bool_literal(value));
        }
    }

    Ok(ProxyNode {
        name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
        protocol: ProxyProtocol::Tuic(TuicConfig {
            server,
            port,
            uuid,
            password,
            congestion_controller,
            alpn,
            sni,
            disable_sni,
            reduce_rtt,
            udp_relay_mode,
            skip_cert_verify,
            udp: Some(true),
        }),
        full: Some(extras),
    })
}

// ===========================================================================
// SOCKS5 proxy link
//   socks5://user:pass@host:port#name
//   socks://user:pass@host:port#name
// ===========================================================================

fn parse_socks5_link(link: &str) -> Result<ProxyNode> {
    let rest = if let Some(r) = link.strip_prefix("socks5://") {
        r
    } else if let Some(r) = link.strip_prefix("socks://") {
        r
    } else {
        return Err(SsconvError::InvalidProxyLink("socks5: bad scheme".into()));
    };

    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, _query) = split_query(main);
    let (username, password, host_part) =
        if let Some((userinfo, hp)) = authority_and_path.rsplit_once('@') {
            let (u, p) = if let Some((u, p)) = userinfo.split_once(':') {
                (Some(url_decode(u)), Some(url_decode(p)))
            } else {
                (Some(url_decode(userinfo)), None)
            };
            (u, p, hp)
        } else {
            (None, None, authority_and_path)
        };

    let host_port = strip_uri_path(host_part);
    let (server, port) = parse_host_port(host_port)?;

    // v2rayN writes `socks://BASE64(user:pass)@host:port`.
    let extras = match (&username, &password) {
        (Some(encoded), None) => decode_base64_flexible(encoded).ok(),
        _ => None,
    }
    .and_then(|login| {
        let (username, password) = login.split_once(':')?;
        let mut extras = serde_yaml::Mapping::new();
        insert_yaml_str(&mut extras, "username", username);
        insert_yaml_str(&mut extras, "password", password);
        Some(extras)
    });

    Ok(ProxyNode {
        name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
        protocol: ProxyProtocol::Socks5(Socks5Config {
            server,
            port,
            username,
            password,
            tls: false,
            sni: None,
            skip_cert_verify: None,
            udp: Some(true),
        }),
        full: extras,
    })
}

// ===========================================================================
// HTTP proxy link
//   http://user:pass@host:port#name
//   https://user:pass@host:port#name
// ===========================================================================

fn parse_http_proxy_link(link: &str) -> Result<ProxyNode> {
    let tls = link.starts_with("https://");
    let rest = if tls {
        &link[8..] // strip "https://"
    } else {
        &link[7..] // strip "http://"
    };

    let (main, fragment) = split_fragment(rest);
    let (authority_and_path, _query) = split_query(main);
    let (username, password, host_part) =
        if let Some((userinfo, hp)) = authority_and_path.rsplit_once('@') {
            let (u, p) = if let Some((u, p)) = userinfo.split_once(':') {
                (Some(url_decode(u)), Some(url_decode(p)))
            } else {
                (Some(url_decode(userinfo)), None)
            };
            (u, p, hp)
        } else {
            (None, None, authority_and_path)
        };

    let host_port = strip_uri_path(host_part);
    let (server, port) = parse_host_port(host_port)?;

    Ok(ProxyNode {
        name: fragment.unwrap_or_else(|| format!("{server}:{port}")),
        protocol: ProxyProtocol::Http(HttpProxyConfig {
            server,
            port,
            username,
            password,
            tls,
            sni: None,
            skip_cert_verify: None,
        }),
        full: None,
    })
}

// ===========================================================================
// Link options the typed configs have no field for, under their Clash names (`ProxyNode::full`)
// ===========================================================================

/// A parameter that is there and not empty
fn given<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn yaml_list(text: &str) -> serde_yaml::Value {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .into()
}

/// Options that mean the same in the links of all protocols
fn tls_extras(params: &BTreeMap<String, String>) -> serde_yaml::Mapping {
    let mut map = serde_yaml::Mapping::new();
    if let Some(value) = given(params, "fp") {
        insert_yaml_str(&mut map, "client-fingerprint", value);
    }
    if let Some(pin) = ["pcs", "pinSHA256", "hpkp"]
        .iter()
        .find_map(|key| given(params, key))
    {
        insert_yaml_str(&mut map, "fingerprint", pin);
    }
    // The name to check the certificate against, if it is not the SNI
    if let Some(value) = given(params, "vcn") {
        insert_yaml_str(&mut map, "name-cert-verify", value);
    }
    if let Some(value) = given(params, "alpn") {
        map.insert("alpn".into(), yaml_list(value));
    }
    let insecure: Vec<bool> = [
        "insecure",
        "allowInsecure",
        "allow_insecure",
        "skip-cert-verify",
    ]
    .iter()
    .filter_map(|key| given(params, key))
    .map(parse_bool_literal)
    .collect();
    if !insecure.is_empty() {
        insert_yaml_bool(&mut map, "skip-cert-verify", insecure.contains(&true));
    }
    map
}

fn hysteria_extras(params: &BTreeMap<String, String>) -> serde_yaml::Mapping {
    let mut map = tls_extras(params);
    if let Some(ports) = given(params, "ports") {
        insert_yaml_str(&mut map, "ports", ports);
    }
    for (key, name) in [
        ("peer", "sni"),
        ("upmbps", "up"),
        ("downmbps", "down"),
        ("mport", "ports"),
    ] {
        if given(params, name).is_none()
            && let Some(value) = given(params, key)
        {
            insert_yaml_str(&mut map, name, value);
        }
    }
    map
}

fn ss_link_extras(params: &BTreeMap<String, String>) -> Option<serde_yaml::Mapping> {
    let udp_over_tcp = ["udp-over-tcp", "uot"]
        .iter()
        .any(|key| given(params, key).is_some_and(parse_bool_literal));
    udp_over_tcp.then(|| {
        let mut map = serde_yaml::Mapping::new();
        insert_yaml_bool(&mut map, "udp-over-tcp", true);
        map
    })
}

/// The JSON of a `vmess://` link with the parameter names of the other links
fn vmess_params(json: &serde_json::Value) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    for (key, value) in json.as_object().into_iter().flatten() {
        let value = match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Number(number) => number.to_string(),
            serde_json::Value::Bool(flag) => flag.to_string(),
            serde_json::Value::Array(items) => {
                let items: Vec<&str> = items.iter().filter_map(|item| item.as_str()).collect();
                items.join(",")
            }
            // `extra` of xhttp
            serde_json::Value::Object(_) => value.to_string(),
            serde_json::Value::Null => continue,
        };
        let key = match key.as_str() {
            "net" => "type",
            "type" => "headerType",
            "tls" => "security",
            key => key,
        };
        params.insert(key.to_string(), value);
    }
    if given(&params, "type") == Some("grpc")
        && let Some(path) = params.remove("path")
    {
        params.insert("serviceName".into(), path);
    }
    params
}

/// TLS, REALITY and transport options of VLESS, VMess and Trojan links
fn link_extras(params: &BTreeMap<String, String>) -> serde_yaml::Mapping {
    let mut map = tls_extras(params);

    if given(params, "security") == Some("reality")
        && let Some(key) = given(params, "pbk")
    {
        let mut reality = serde_yaml::Mapping::new();
        insert_yaml_str(&mut reality, "public-key", key);
        for (key, name) in [("sid", "short-id"), ("spx", "spider-x")] {
            if let Some(value) = given(params, key) {
                insert_yaml_str(&mut reality, name, value);
            }
        }
        if let Some(mlkem) = REALITY_MLKEM_KEYS
            .iter()
            .find_map(|key| parse_explicit_bool(given(params, key)?))
        {
            insert_yaml_bool(&mut reality, REALITY_MLKEM_KEYS[0], mlkem);
        }
        map.insert("reality-opts".into(), reality.into());
        insert_yaml_bool(&mut map, "tls", true);
        if let Some(name) = given(params, "sni") {
            insert_yaml_str(&mut map, "servername", name);
        }
    }

    let network = given(params, "type").unwrap_or("tcp").to_ascii_lowercase();
    let header = given(params, "headerType");
    let host = given(params, "host");
    let path = given(params, "path");
    let mut options = serde_yaml::Mapping::new();
    let network = match network.as_str() {
        "tcp" | "raw" if header == Some("http") => {
            insert_yaml_str(&mut options, "method", "GET");
            if let Some(path) = path {
                options.insert("path".into(), yaml_list(path));
            }
            if let Some(host) = host {
                let mut headers = serde_yaml::Mapping::new();
                headers.insert("Host".into(), yaml_list(host));
                options.insert("headers".into(), headers.into());
            }
            "http"
        }
        "raw" => "tcp",
        "h2" | "http" => {
            if let Some(host) = host {
                options.insert("host".into(), yaml_list(host));
            }
            if let Some(path) = path {
                insert_yaml_str(&mut options, "path", path);
            }
            "h2"
        }
        "ws" | "httpupgrade" => {
            if let Some(path) = path {
                insert_yaml_str(&mut options, "path", path);
            }
            if let Some(host) = host {
                let mut headers = serde_yaml::Mapping::new();
                insert_yaml_str(&mut headers, "Host", host);
                options.insert("headers".into(), headers.into());
            }
            let early_data = given(params, "ed").and_then(|size| size.parse().ok());
            if network == "httpupgrade" {
                insert_yaml_bool(&mut options, "v2ray-http-upgrade", true);
                if early_data.is_some() {
                    insert_yaml_bool(&mut options, "v2ray-http-upgrade-fast-open", true);
                }
            } else if let Some(size) = early_data {
                insert_yaml_number(&mut options, "max-early-data", size);
                let name = given(params, "eh").unwrap_or("Sec-WebSocket-Protocol");
                insert_yaml_str(&mut options, "early-data-header-name", name);
            }
            "ws"
        }
        "grpc" => {
            if let Some(service) = given(params, "serviceName") {
                insert_yaml_str(&mut options, "grpc-service-name", service);
            }
            "grpc"
        }
        "xhttp" | "splithttp" => {
            if let Some(extra) = given(params, "extra")
                && let Ok(extra) = serde_json::from_str(extra)
            {
                options = xhttp_extra(&extra);
            }
            // VMess links have the mode where others have the header type.
            let mode = given(params, "mode").or(header.filter(|mode| *mode != "none"));
            for (name, value) in [("path", path), ("host", host), ("mode", mode)] {
                if let Some(value) = value {
                    insert_yaml_str(&mut options, name, value);
                }
            }
            "xhttp"
        }
        // Without a counterpart in Clash, or with no options
        _ => return map,
    };
    insert_yaml_str(&mut map, "network", network);
    // Also when empty: the path of xhttp then is the default one.
    if !options.is_empty() || network == "xhttp" {
        map.insert(format!("{network}-opts").into(), options.into());
    }
    map
}

/// Copy the fields of `json` that are not empty, renamed.
fn copy_json_fields(
    map: &mut serde_yaml::Mapping,
    json: &serde_json::Value,
    names: &[(&str, &str)],
) {
    for (key, name) in names {
        let value = match json.get(key) {
            None | Some(serde_json::Value::Null) => continue,
            Some(serde_json::Value::String(text)) if text.is_empty() => continue,
            Some(value) => value,
        };
        if !map.contains_key(name)
            && let Ok(value) = serde_yaml::to_value(value)
        {
            map.insert((*name).into(), value);
        }
    }
}

/// Xray's `extra` object as `xhttp-opts`, with the names Mihomo gives the fields
fn xhttp_extra(extra: &serde_json::Value) -> serde_yaml::Mapping {
    let reuse_settings = |map: &mut serde_yaml::Mapping, xmux: Option<&serde_json::Value>| {
        let mut reuse = serde_yaml::Mapping::new();
        copy_json_fields(
            &mut reuse,
            xmux.unwrap_or(&serde_json::Value::Null),
            &[
                ("maxConnections", "max-connections"),
                ("maxConcurrency", "max-concurrency"),
                ("cMaxReuseTimes", "c-max-reuse-times"),
                ("hMaxRequestTimes", "h-max-request-times"),
                ("hMaxReusableSecs", "h-max-reusable-secs"),
                ("hKeepAlivePeriod", "h-keep-alive-period"),
            ],
        );
        if !reuse.is_empty() {
            map.insert("reuse-settings".into(), reuse.into());
        }
    };

    let mut options = serde_yaml::Mapping::new();
    copy_json_fields(
        &mut options,
        extra,
        &[
            ("headers", "headers"),
            ("noGRPCHeader", "no-grpc-header"),
            ("xPaddingBytes", "x-padding-bytes"),
            ("xPaddingObfsMode", "x-padding-obfs-mode"),
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("uplinkHTTPMethod", "uplink-http-method"),
            ("sessionIDPlacement", "session-placement"),
            ("sessionPlacement", "session-placement"),
            ("sessionIDKey", "session-key"),
            ("sessionKey", "session-key"),
            ("sessionIDTable", "session-table"),
            ("sessionIDLength", "session-length"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
            ("uplinkChunkSize", "uplink-chunk-size"),
            ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
            ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
        ],
    );
    reuse_settings(&mut options, extra.get("xmux"));

    if let Some(download) = extra.get("downloadSettings").filter(|d| d.is_object()) {
        let mut settings = serde_yaml::Mapping::new();
        let part = |key: &str| download.get(key).unwrap_or(&serde_json::Value::Null);
        copy_json_fields(
            &mut settings,
            download,
            &[("address", "server"), ("port", "port")],
        );
        let security = part("security").as_str().unwrap_or_default();
        if matches!(security, "tls" | "reality") {
            insert_yaml_bool(&mut settings, "tls", true);
            let tls = part(&format!("{security}Settings"));
            copy_json_fields(
                &mut settings,
                tls,
                &[
                    ("serverName", "servername"),
                    ("fingerprint", "client-fingerprint"),
                    ("alpn", "alpn"),
                    ("allowInsecure", "skip-cert-verify"),
                ],
            );
            let mut reality = serde_yaml::Mapping::new();
            copy_json_fields(
                &mut reality,
                part("realitySettings"),
                &[("publicKey", "public-key"), ("shortId", "short-id")],
            );
            if !reality.is_empty() {
                settings.insert("reality-opts".into(), reality.into());
            }
        }
        let xhttp = part("xhttpSettings");
        copy_json_fields(
            &mut settings,
            xhttp,
            &[("path", "path"), ("host", "host"), ("headers", "headers")],
        );
        reuse_settings(&mut settings, xhttp.pointer("/extra/xmux"));
        options.insert("download-settings".into(), settings.into());
    }
    options
}

// ===========================================================================
// Shared helpers
// ===========================================================================

fn base_proxy_link_map(
    name: &str,
    proxy_type: &str,
    server: &str,
    port: u16,
) -> serde_yaml::Mapping {
    let mut map = serde_yaml::Mapping::new();
    insert_yaml_str(&mut map, "name", name);
    insert_yaml_str(&mut map, "type", proxy_type);
    insert_yaml_str(&mut map, "server", server);
    insert_yaml_number(&mut map, "port", port as u64);
    map
}

fn insert_yaml_str(map: &mut serde_yaml::Mapping, key: &str, value: &str) {
    map.insert(
        serde_yaml::Value::String(key.into()),
        serde_yaml::Value::String(value.to_string()),
    );
}

fn insert_yaml_bool(map: &mut serde_yaml::Mapping, key: &str, value: bool) {
    map.insert(
        serde_yaml::Value::String(key.into()),
        serde_yaml::Value::Bool(value),
    );
}

fn insert_yaml_number(map: &mut serde_yaml::Mapping, key: &str, value: u64) {
    map.insert(
        serde_yaml::Value::String(key.into()),
        serde_yaml::Value::Number(value.into()),
    );
}

fn copy_query_params_to_yaml(map: &mut serde_yaml::Mapping, params: &BTreeMap<String, String>) {
    for (key, value) in params {
        if matches!(key.as_str(), "name" | "type" | "server" | "port") {
            continue;
        }
        let yaml_value = query_param_to_yaml_value(key, value);
        map.insert(serde_yaml::Value::String(key.clone()), yaml_value);
    }
}

fn copy_hysteria2_query_params_to_yaml(
    map: &mut serde_yaml::Mapping,
    params: &BTreeMap<String, String>,
) {
    for (key, value) in params {
        match key.as_str() {
            "name" | "type" | "server" | "port" | "ports" => continue,
            "insecure" | "allowInsecure" | "skip-cert-verify" => {
                insert_yaml_bool(map, "skip-cert-verify", parse_bool_literal(value));
            }
            "alpn" => {
                let items: Vec<serde_yaml::Value> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| serde_yaml::Value::String(s.to_string()))
                    .collect();
                if !items.is_empty() {
                    map.insert(
                        serde_yaml::Value::String("alpn".into()),
                        serde_yaml::Value::Sequence(items),
                    );
                }
            }
            "password" | "auth" | "obfs" | "obfs-password" | "sni" | "pinSHA256"
            | "fingerprint" | "up" | "down" | "ca" | "ca-str" => {
                insert_yaml_str(map, key, value);
            }
            _ => {
                let yaml_value = dynamic_query_param_to_yaml_value(value);
                map.insert(serde_yaml::Value::String(key.clone()), yaml_value);
            }
        }
    }
}

fn dynamic_query_param_to_yaml_value(value: &str) -> serde_yaml::Value {
    match value {
        "true" => return serde_yaml::Value::Bool(true),
        "false" => return serde_yaml::Value::Bool(false),
        _ => {}
    }

    if let Ok(n) = value.parse::<u64>() {
        return serde_yaml::Value::Number(n.into());
    }

    serde_yaml::Value::String(value.to_string())
}

fn query_param_to_yaml_value(key: &str, value: &str) -> serde_yaml::Value {
    if key == "alpn"
        || (matches!(
            key,
            "dns" | "network" | "stun-servers" | "allowed-ips" | "host"
        ) && value.contains(','))
    {
        return serde_yaml::Value::Sequence(
            value
                .split(',')
                .map(|s| serde_yaml::Value::String(s.trim().to_string()))
                .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                .collect(),
        );
    }
    if matches!(
        key,
        "udp"
            | "tfo"
            | "mptcp"
            | "tls"
            | "mux"
            | "forward"
            | "quic"
            | "health-check"
            | "skip-cert-verify"
            | "remote-dns-resolve"
            | "disable-sni"
            | "reduce-rtt"
    ) {
        return serde_yaml::Value::Bool(parse_bool_literal(value));
    }
    if matches!(
        key,
        "port"
            | "version"
            | "mtu"
            | "workers"
            | "up-speed"
            | "down-speed"
            | "cwnd"
            | "max-connections"
            | "min-streams"
            | "max-streams"
            | "idle-session-check-interval"
            | "idle-session-timeout"
            | "min-idle-session"
    ) && let Ok(n) = value.parse::<u64>()
    {
        return serde_yaml::Value::Number(n.into());
    }
    serde_yaml::Value::String(value.to_string())
}

fn parse_bool_literal(value: &str) -> bool {
    matches!(value, "1" | "true" | "yes" | "on")
}

/// Unlike `parse_bool_literal`, tells an explicit `false` from a value that means nothing.
fn parse_explicit_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

fn strip_uri_path(s: &str) -> &str {
    s.split('/').next().unwrap_or(s)
}

fn parse_hysteria2_host_ports(s: &str) -> Result<(String, u16, Option<String>)> {
    let s = s.trim();
    if s.is_empty() {
        return Err(SsconvError::InvalidProxyLink("hy2: empty host".into()));
    }

    if s.starts_with('[')
        && let Some(bracket_end) = s.find(']')
    {
        let host = &s[1..bracket_end];
        let rest = &s[bracket_end + 1..];
        if rest.is_empty() {
            return Ok((host.to_string(), 443, None));
        }
        let port_spec = rest
            .strip_prefix(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("hy2: bad host or port".into()))?;
        let (port, ports) = parse_hysteria2_port_spec(port_spec)?;
        return Ok((host.to_string(), port, ports));
    }

    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), 443, None));
    }

    if let Some((host, port_spec)) = s.rsplit_once(':') {
        if host.is_empty() {
            return Err(SsconvError::InvalidProxyLink("hy2: empty host".into()));
        }
        let (port, ports) = parse_hysteria2_port_spec(port_spec)?;
        return Ok((host.to_string(), port, ports));
    }

    Ok((s.to_string(), 443, None))
}

fn parse_hysteria2_port_spec(port_spec: &str) -> Result<(u16, Option<String>)> {
    let port_spec = port_spec.trim();
    if port_spec.is_empty() {
        return Err(SsconvError::InvalidProxyLink("hy2: empty port".into()));
    }

    let mut first_port = None;
    let mut uses_hopping = false;
    for part in port_spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(SsconvError::InvalidProxyLink("hy2: bad port list".into()));
        }
        let port = if let Some((start, end)) = part.split_once('-') {
            uses_hopping = true;
            let start = parse_u16_port(start)?;
            let end = parse_u16_port(end)?;
            if start > end {
                return Err(SsconvError::InvalidProxyLink("hy2: bad port range".into()));
            }
            start
        } else {
            parse_u16_port(part)?
        };
        first_port.get_or_insert(port);
    }

    if port_spec.contains(',') {
        uses_hopping = true;
    }

    Ok((
        first_port.unwrap_or(443),
        uses_hopping.then(|| port_spec.to_string()),
    ))
}

fn parse_u16_port(s: &str) -> Result<u16> {
    let port: u16 = s.parse().map_err(|_| {
        SsconvError::InvalidProxyLink("port is not a number from 1 to 65535".into())
    })?;
    if port == 0 {
        return Err(SsconvError::InvalidProxyLink("port must not be 0".into()));
    }
    Ok(port)
}

fn split_fragment(s: &str) -> (&str, Option<String>) {
    match s.rfind('#') {
        Some(pos) => (&s[..pos], Some(url_decode(&s[pos + 1..]))),
        None => (s, None),
    }
}

fn split_query(s: &str) -> (&str, &str) {
    match s.find('?') {
        Some(pos) => (&s[..pos], &s[pos + 1..]),
        None => (s, ""),
    }
}

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    // Handle IPv6: [host]:port
    if s.starts_with('[')
        && let Some(bracket_end) = s.find(']')
    {
        let host = &s[1..bracket_end];
        let port_str = &s[bracket_end + 1..];
        let port_str = port_str.strip_prefix(':').unwrap_or(port_str);
        let port = parse_u16_port(port_str)?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| SsconvError::InvalidProxyLink("no port".into()))?;
    if host.is_empty() {
        return Err(SsconvError::InvalidProxyLink("empty host".into()));
    }
    let port = parse_u16_port(port_str)?;
    Ok((host.to_string(), port))
}

fn parse_host_port_default(s: &str, default_port: u16) -> Result<(String, u16)> {
    if s.starts_with('[')
        && let Some(bracket_end) = s.find(']')
    {
        let host = &s[1..bracket_end];
        let port_str = &s[bracket_end + 1..];
        if let Some(port_str) = port_str.strip_prefix(':') {
            let port = parse_u16_port(port_str)?;
            return Ok((host.to_string(), port));
        }
        return Ok((host.to_string(), default_port));
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        let port = parse_u16_port(port_str)?;
        Ok((host.to_string(), port))
    } else {
        Ok((s.to_string(), default_port))
    }
}

fn decode_base64_flexible(input: &str) -> std::result::Result<String, String> {
    let input = input.trim();
    // Try standard base64
    if let Ok(bytes) = STANDARD.decode(input)
        && let Ok(s) = String::from_utf8(bytes)
    {
        return Ok(s);
    }
    // Try URL-safe base64
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(input)
        && let Ok(s) = String::from_utf8(bytes)
    {
        return Ok(s);
    }
    // Try with padding stripped/added
    let padded = match input.len() % 4 {
        2 => format!("{input}=="),
        3 => format!("{input}="),
        _ => input.to_string(),
    };
    if let Ok(bytes) = STANDARD.decode(&padded)
        && let Ok(s) = String::from_utf8(bytes)
    {
        return Ok(s);
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(&padded)
        && let Ok(s) = String::from_utf8(bytes)
    {
        return Ok(s);
    }
    Err("not valid base64 text".into())
}

fn url_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn param_is_true(params: &BTreeMap<String, String>, key: &str) -> bool {
    params
        .get(key)
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false)
}

fn build_ws_opts(params: &BTreeMap<String, String>) -> Option<WsOpts> {
    let path = params.get("path").filter(|s| !s.is_empty()).cloned();
    let host = params.get("host").filter(|s| !s.is_empty()).cloned();
    let headers = host.map(|h| {
        let mut m = BTreeMap::new();
        m.insert("Host".to_string(), h);
        m
    });
    if path.is_none() && headers.is_none() {
        return None;
    }
    Some(WsOpts { path, headers })
}

fn parse_json_port(json: &serde_json::Value, key: &str) -> Result<u16> {
    let val = json
        .get(key)
        .ok_or_else(|| SsconvError::InvalidProxyLink(format!("missing {key}")))?;
    match val {
        serde_json::Value::Number(n) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| SsconvError::InvalidProxyLink(format!("bad {key}"))),
        serde_json::Value::String(s) => parse_u16_port(s.trim()),
        _ => Err(SsconvError::InvalidProxyLink(format!("bad {key} type"))),
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // -- SS tests --

    #[test]
    fn test_parse_ss_sip002() {
        let link = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server.example.com:8388#MyServer";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "MyServer");
        match &node.protocol {
            ProxyProtocol::Shadowsocks(ss) => {
                assert_eq!(ss.server, "server.example.com");
                assert_eq!(ss.port, 8388);
                assert_eq!(ss.cipher, "aes-256-gcm");
                assert_eq!(ss.password, "password");
            }
            _ => panic!("expected shadowsocks"),
        }
    }

    #[test]
    fn test_parse_ss_sip2022() {
        // SIP-2022: 2022-blake3-aes-256-gcm with base64 key
        // userinfo = base64("2022-blake3-aes-256-gcm:YWJjZGVmZzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=")
        let method_password = "2022-blake3-aes-256-gcm:YWJjZGVmZzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=";
        let encoded = STANDARD.encode(method_password.as_bytes());
        let link = format!("ss://{encoded}@server.example.com:8388#SIP2022-Server");
        let node = parse_proxy_link(&link).unwrap();
        assert_eq!(node.name, "SIP2022-Server");
        match &node.protocol {
            ProxyProtocol::Shadowsocks(ss) => {
                assert_eq!(ss.cipher, "2022-blake3-aes-256-gcm");
                assert_eq!(ss.password, "YWJjZGVmZzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=");
                assert!(is_sip2022_cipher(&ss.cipher));
            }
            _ => panic!("expected shadowsocks"),
        }
    }

    #[test]
    fn test_parse_ss_sip2022_multikey() {
        // SIP-2022 multi-user: server-key:user-key
        let method_password = "2022-blake3-aes-128-gcm:c2VydmVya2V5MTIzNDU2:dXNlcmtleTEyMzQ1Njc4";
        let encoded = STANDARD.encode(method_password.as_bytes());
        let link = format!("ss://{encoded}@server.example.com:8388#SIP2022-Multi");
        let node = parse_proxy_link(&link).unwrap();
        match &node.protocol {
            ProxyProtocol::Shadowsocks(ss) => {
                assert_eq!(ss.cipher, "2022-blake3-aes-128-gcm");
                // Password contains the full "server-key:user-key"
                assert_eq!(ss.password, "c2VydmVya2V5MTIzNDU2:dXNlcmtleTEyMzQ1Njc4");
                assert!(is_sip2022_cipher(&ss.cipher));
            }
            _ => panic!("expected shadowsocks"),
        }
    }

    // -- VMess test --

    #[test]
    fn test_parse_vmess() {
        let json = serde_json::json!({
            "v": "2",
            "ps": "test-vmess",
            "add": "server.example.com",
            "port": "443",
            "id": "uuid-1234",
            "aid": "0",
            "net": "ws",
            "type": "none",
            "host": "example.com",
            "path": "/ws",
            "tls": "tls"
        });
        let encoded = STANDARD.encode(json.to_string().as_bytes());
        let link = format!("vmess://{encoded}");
        let node = parse_proxy_link(&link).unwrap();
        assert_eq!(node.name, "test-vmess");
        match &node.protocol {
            ProxyProtocol::Vmess(v) => {
                assert_eq!(v.server, "server.example.com");
                assert_eq!(v.port, 443);
                assert_eq!(v.uuid, "uuid-1234");
                assert_eq!(v.network, "ws");
                assert!(v.tls);
                assert!(v.ws_opts.is_some());
            }
            _ => panic!("expected vmess"),
        }
    }

    // -- Trojan test --

    #[test]
    fn test_parse_trojan() {
        let link = "trojan://mypassword@server.example.com:443?sni=example.com&type=ws&path=%2Fws#MyTrojan";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "MyTrojan");
        match &node.protocol {
            ProxyProtocol::Trojan(t) => {
                assert_eq!(t.server, "server.example.com");
                assert_eq!(t.port, 443);
                assert_eq!(t.password, "mypassword");
                assert_eq!(t.sni.as_deref(), Some("example.com"));
                assert!(t.ws_opts.is_some());
            }
            _ => panic!("expected trojan"),
        }
    }

    // -- VLESS tests --

    #[test]
    fn test_parse_vless_basic_tcp_tls() {
        let link = "vless://uuid-1234@server.example.com:443?security=tls&sni=example.com&type=tcp&fp=chrome#VLESS-TCP";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-TCP");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.server, "server.example.com");
                assert_eq!(v.port, 443);
                assert_eq!(v.uuid, "uuid-1234");
                assert!(v.tls);
                assert_eq!(v.network, "tcp");
                assert_eq!(v.servername.as_deref(), Some("example.com"));
                assert_eq!(v.client_fingerprint.as_deref(), Some("chrome"));
                assert!(v.reality_opts.is_none());
                assert!(v.ws_opts.is_none());
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_ws_tls() {
        let link = "vless://uuid-5678@ws.example.com:443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fvless-ws&fp=firefox&alpn=h2,http/1.1#VLESS-WS";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-WS");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.network, "ws");
                assert!(v.tls);
                assert_eq!(v.client_fingerprint.as_deref(), Some("firefox"));
                let alpn = v.alpn.as_ref().unwrap();
                assert_eq!(alpn, &["h2", "http/1.1"]);
                let ws = v.ws_opts.as_ref().unwrap();
                assert_eq!(ws.path.as_deref(), Some("/vless-ws"));
                let headers = ws.headers.as_ref().unwrap();
                assert_eq!(headers.get("Host").unwrap(), "ws.example.com");
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_grpc() {
        let link = "vless://uuid-grpc@grpc.example.com:443?security=tls&sni=grpc.example.com&type=grpc&serviceName=mygrpc&fp=chrome#VLESS-gRPC";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-gRPC");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.network, "grpc");
                assert!(v.tls);
                let grpc = v.grpc_opts.as_ref().unwrap();
                assert_eq!(grpc.grpc_service_name.as_deref(), Some("mygrpc"));
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_reality() {
        let link = "vless://uuid-real@reality.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAABBBCCC&sid=abcd1234&type=tcp&flow=xtls-rprx-vision&spx=%2F#VLESS-Reality";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-Reality");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert!(v.tls);
                assert_eq!(v.flow.as_deref(), Some("xtls-rprx-vision"));
                assert_eq!(v.client_fingerprint.as_deref(), Some("chrome"));
                let reality = v.reality_opts.as_ref().unwrap();
                assert_eq!(reality.public_key, "AAABBBCCC");
                assert_eq!(reality.short_id.as_deref(), Some("abcd1234"));
                assert_eq!(reality.spider_x.as_deref(), Some("/"));
            }
            _ => panic!("expected vless"),
        }
    }

    fn reality_mlkem(node: &ProxyNode) -> Option<bool> {
        let ProxyProtocol::Vless(v) = &node.protocol else {
            panic!("expected vless");
        };
        v.reality_opts.as_ref().unwrap().support_x25519mlkem768
    }

    #[test]
    fn test_parse_vless_reality_mlkem_link() {
        for (query, expected) in [
            ("", None),
            ("&support-x25519mlkem768=1", Some(true)),
            ("&support-x25519mlkem768=TRUE", Some(true)),
            ("&support_x25519mlkem768=true", Some(true)),
            ("&support-x25519mlkem768=0", Some(false)),
            ("&support_x25519mlkem768=False", Some(false)),
            ("&support-x25519mlkem768=", None),
            ("&support-x25519mlkem768=yes", None),
            // Xray's ML-DSA verification key, not a switch for the key share
            ("&pqv=true", None),
            ("&pqv=1&support-x25519mlkem768=0", Some(false)),
        ] {
            let link = format!("vless://u@example.com:443?security=reality&pbk=KEY{query}#R");
            let node = parse_proxy_link(&link).unwrap();
            assert_eq!(reality_mlkem(&node), expected, "{query}");
        }
    }

    #[test]
    fn test_parse_vless_reality_mlkem_yaml() {
        for (line, expected) in [
            ("", None),
            (", support-x25519mlkem768: true", Some(true)),
            (", support-x25519mlkem768: false", Some(false)),
            (", support-x25519mlkem768: 1", Some(true)),
            (", support-x25519mlkem768: 0", Some(false)),
            (", support_x25519mlkem768: false", Some(false)),
            (", support-x25519mlkem768: ", None),
        ] {
            let yaml = format!(
                "proxies:\n  - {{name: R, type: vless, server: example.com, port: 443, uuid: u, \
                 tls: true, reality-opts: {{public-key: KEY{line}}}}}\n"
            );
            let nodes = parse_subscription(&yaml).unwrap();
            assert_eq!(reality_mlkem(&nodes[0]), expected, "{line}");
        }
    }

    #[test]
    fn test_parse_vless_h2() {
        let link = "vless://uuid-h2@h2.example.com:443?security=tls&sni=h2.example.com&type=h2&host=h2.example.com&path=%2Fh2path#VLESS-H2";
        let node = parse_proxy_link(link).unwrap();
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.network, "h2");
                let h2 = v.h2_opts.as_ref().unwrap();
                assert_eq!(h2.path.as_deref(), Some("/h2path"));
                assert!(
                    h2.host
                        .as_ref()
                        .unwrap()
                        .contains(&"h2.example.com".to_string())
                );
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_packet_encoding() {
        let link = "vless://uuid-pe@server.example.com:443?security=tls&type=tcp&packetEncoding=xudp#VLESS-PE";
        let node = parse_proxy_link(link).unwrap();
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.packet_encoding.as_deref(), Some("xudp"));
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_quic() {
        let link = "vless://uuid-quic@quic.example.com:443?security=tls&type=quic&sni=quic.example.com#VLESS-QUIC";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-QUIC");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.network, "quic");
                assert!(v.tls);
                assert_eq!(v.servername.as_deref(), Some("quic.example.com"));
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_ech() {
        let link = "vless://uuid-ech@ech.example.com:443?security=tls&type=tcp&ech=true#VLESS-ECH";
        let node = parse_proxy_link(link).unwrap();
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                assert_eq!(v.ech, Some(true));
            }
            _ => panic!("expected vless"),
        }
    }

    #[test]
    fn test_parse_vless_header_type_http() {
        let link = "vless://uuid-ht@ht.example.com:80?type=tcp&headerType=http&host=example.com&path=%2F#VLESS-HeaderType";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "VLESS-HeaderType");
        match &node.protocol {
            ProxyProtocol::Vless(v) => {
                // headerType=http on TCP maps to network "http" in Mihomo
                assert_eq!(v.network, "http");
                let http = v.http_opts.as_ref().unwrap();
                assert_eq!(http.method.as_deref(), Some("GET"));
                assert_eq!(http.path.as_ref().unwrap(), &["/".to_string()]);
                let headers = http.headers.as_ref().unwrap();
                assert!(headers.contains_key("Host"));
            }
            _ => panic!("expected vless"),
        }
    }

    // -- SSR test --

    #[test]
    fn test_parse_ssr() {
        // server:port:protocol:method:obfs:password_b64
        let raw = "server.example.com:8388:auth_aes128_md5:chacha20:tls1.2_ticket_auth:cGFzc3dvcmQ/?remarks=TVlTU1I&obfsparam=b2Jmc3BhcmFt";
        let encoded = STANDARD.encode(raw.as_bytes());
        let link = format!("ssr://{encoded}");
        let node = parse_proxy_link(&link).unwrap();
        assert_eq!(node.name, "MYSSR");
        match &node.protocol {
            ProxyProtocol::Ssr(ssr) => {
                assert_eq!(ssr.server, "server.example.com");
                assert_eq!(ssr.port, 8388);
                assert_eq!(ssr.cipher, "chacha20");
                assert_eq!(ssr.password, "password");
                assert_eq!(ssr.protocol, "auth_aes128_md5");
                assert_eq!(ssr.obfs, "tls1.2_ticket_auth");
                assert_eq!(ssr.obfs_param.as_deref(), Some("obfsparam"));
            }
            _ => panic!("expected ssr"),
        }
    }

    // -- Hysteria2 tests --

    #[test]
    fn test_parse_hysteria2() {
        let link = "hysteria2://mypassword@hy2.example.com:443?sni=hy2.example.com&alpn=h3&obfs=salamander&obfs-password=obfspass#HY2-Server";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "HY2-Server");
        match &node.protocol {
            ProxyProtocol::Raw { value } => {
                assert_eq!(yaml_str(value, "type"), Some("hysteria2"));
                assert_eq!(yaml_str(value, "server"), Some("hy2.example.com"));
                assert_eq!(yaml_u64(value, "port"), Some(443));
                assert_eq!(yaml_str(value, "password"), Some("mypassword"));
                assert_eq!(yaml_str(value, "sni"), Some("hy2.example.com"));
                assert_eq!(yaml_str(value, "obfs"), Some("salamander"));
                assert_eq!(yaml_str(value, "obfs-password"), Some("obfspass"));
                assert_eq!(
                    parse_yaml_string_seq(value, "alpn"),
                    Some(vec!["h3".to_string()])
                );
            }
            _ => panic!("expected raw hysteria2 mapping"),
        }
    }

    #[test]
    fn test_parse_hy2_short_scheme() {
        let link = "hy2://pass@server.example.com:443#HY2-Short";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "HY2-Short");
        match &node.protocol {
            ProxyProtocol::Raw { value } => {
                assert_eq!(yaml_str(value, "type"), Some("hysteria2"));
                assert_eq!(yaml_str(value, "password"), Some("pass"));
                assert_eq!(yaml_str(value, "server"), Some("server.example.com"));
            }
            _ => panic!("expected raw hysteria2 mapping"),
        }
    }

    #[test]
    fn test_parse_hysteria2_query_password_port_hopping_and_future_keys() {
        let link = "hysteria2://hy2.example.com:20000-50000/?hop-interval=30&password=secret&future-key=future-value#HY2-Hop";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "HY2-Hop");
        match &node.protocol {
            ProxyProtocol::Raw { value } => {
                assert_eq!(yaml_str(value, "type"), Some("hysteria2"));
                assert_eq!(yaml_str(value, "server"), Some("hy2.example.com"));
                assert_eq!(yaml_u64(value, "port"), Some(20000));
                assert_eq!(yaml_str(value, "ports"), Some("20000-50000"));
                assert_eq!(yaml_u64(value, "hop-interval"), Some(30));
                assert_eq!(yaml_str(value, "password"), Some("secret"));
                assert_eq!(yaml_str(value, "future-key"), Some("future-value"));
            }
            _ => panic!("expected raw hysteria2 mapping"),
        }
    }

    #[test]
    fn test_parse_hysteria2_without_explicit_port_defaults_to_443() {
        let link = "hysteria2://pass@hy2.example.com/?custom=true";
        let node = parse_proxy_link(link).unwrap();
        match &node.protocol {
            ProxyProtocol::Raw { value } => {
                assert_eq!(yaml_str(value, "server"), Some("hy2.example.com"));
                assert_eq!(yaml_u64(value, "port"), Some(443));
                assert_eq!(yaml_str(value, "password"), Some("pass"));
                assert_eq!(yaml_bool(value, "custom"), Some(true));
            }
            _ => panic!("expected raw hysteria2 mapping"),
        }
    }

    // -- TUIC test --

    #[test]
    fn test_parse_tuic() {
        let link = "tuic://uuid-tuic:password123@tuic.example.com:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native#TUIC-Server";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "TUIC-Server");
        match &node.protocol {
            ProxyProtocol::Tuic(t) => {
                assert_eq!(t.server, "tuic.example.com");
                assert_eq!(t.port, 443);
                assert_eq!(t.uuid, "uuid-tuic");
                assert_eq!(t.password, "password123");
                assert_eq!(t.congestion_controller.as_deref(), Some("bbr"));
                assert_eq!(t.alpn.as_ref().unwrap(), &["h3"]);
                assert_eq!(t.udp_relay_mode.as_deref(), Some("native"));
            }
            _ => panic!("expected tuic"),
        }
    }

    // -- SOCKS5 / HTTP tests --

    #[test]
    fn test_parse_socks5() {
        let link = "socks5://user:pass@socks.example.com:1080#MySocks";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "MySocks");
        match &node.protocol {
            ProxyProtocol::Socks5(s) => {
                assert_eq!(s.server, "socks.example.com");
                assert_eq!(s.port, 1080);
                assert_eq!(s.username.as_deref(), Some("user"));
                assert_eq!(s.password.as_deref(), Some("pass"));
            }
            _ => panic!("expected socks5"),
        }
    }

    #[test]
    fn test_parse_http_proxy() {
        let link = "http://user:pass@http.example.com:8080#MyHTTP";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "MyHTTP");
        match &node.protocol {
            ProxyProtocol::Http(h) => {
                assert_eq!(h.server, "http.example.com");
                assert_eq!(h.port, 8080);
                assert!(!h.tls);
            }
            _ => panic!("expected http"),
        }
    }

    // -- Subscription format tests --

    #[test]
    fn test_parse_base64_subscription() {
        let links = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.com:8388#S1\nss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server2.com:8388#S2\n";
        let encoded = STANDARD.encode(links.as_bytes());
        let nodes = parse_subscription(&encoded).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "S1");
        assert_eq!(nodes[1].name, "S2");
    }

    #[test]
    fn test_decode_base64_flexible_utf8_no_panic() {
        // Multi-byte UTF-8 characters spanning byte offset 32 must not panic when decoding fails.
        let multibyte = "你好世界".repeat(12); // 144 bytes, 3 bytes per char; byte 32 is mid-char
        let err = decode_base64_flexible(&multibyte).unwrap_err();
        assert!(err.contains("base64"), "unexpected error: {err}");
    }

    #[test]
    fn test_parse_unpadded_and_urlsafe_base64_subscription() {
        let links = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.com:8388#S1\n";
        let unpadded = URL_SAFE_NO_PAD.encode(links.as_bytes());
        let wrapped = format!("{}\n{}", &unpadded[..10], &unpadded[10..]);
        let nodes = parse_subscription(&wrapped).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "S1");
    }

    #[test]
    fn test_trailing_slash_across_uri_parsers() {
        assert!(parse_proxy_link("ss://YWVzLTI1Ni1nY206cGFzcw@s.example.com:8388/#SS").is_ok());
        assert!(
            parse_proxy_link("trojan://p@ss@t.example.com:443/?sni=t.example.com#Trojan").is_ok()
        );
        assert!(parse_proxy_link("vless://uuid-1@v.example.com:443/?security=tls#VLESS").is_ok());
        assert!(parse_proxy_link("tuic://uuid-1:p@ss@tu.example.com:443/?alpn=h3#TUIC").is_ok());
        assert!(parse_proxy_link("socks5://u:p@sk.example.com:1080/#SOCKS").is_ok());
        assert!(parse_proxy_link("http://u:p@h.example.com:8080/#HTTP").is_ok());
    }

    #[test]
    fn test_http_subscription_urls_not_misclassified_as_http_proxy() {
        assert!(
            parse_proxy_link("https://user:pass@sub.example.com/api/v1/sub?token=abc").is_err()
        );
        assert!(parse_proxy_link("http://user:pass@sub.example.com/sub").is_err());
        assert!(parse_proxy_link("https://user:pass@sub.example.com/?token=123").is_err());
    }

    #[test]
    fn test_hysteria2_query_at_sign_insecure_obfs_password_and_reserved_keys() {
        let link = "hysteria2://pass@hy2.example.com:443/?insecure=1&obfs=salamander&obfs-password=123456&alpn=h3,h2&type=direct&server=evil.com&port=1&name=evil&note=foo@bar#HY2";
        let node = parse_proxy_link(link).unwrap();
        assert_eq!(node.name, "HY2");
        let ProxyProtocol::Raw { value } = &node.protocol else {
            panic!("expected hysteria2 raw mapping");
        };
        assert_eq!(
            value.get("type").and_then(|v| v.as_str()),
            Some("hysteria2")
        );
        assert_eq!(
            value.get("server").and_then(|v| v.as_str()),
            Some("hy2.example.com")
        );
        assert_eq!(value.get("port").and_then(|v| v.as_u64()), Some(443));
        assert_eq!(
            value.get("skip-cert-verify").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(value.get("insecure").is_none());
        // Numeric obfs-password must stay a string, not integer
        assert_eq!(
            value.get("obfs-password").and_then(|v| v.as_str()),
            Some("123456")
        );
        // alpn must be a YAML sequence
        let alpn = value.get("alpn").and_then(|v| v.as_sequence()).unwrap();
        assert_eq!(alpn.len(), 2);
        assert_eq!(alpn[0].as_str(), Some("h3"));
        assert_eq!(alpn[1].as_str(), Some("h2"));
        assert_eq!(value.get("note").and_then(|v| v.as_str()), Some("foo@bar"));
    }

    #[test]
    fn test_ss_sip002_plugin_and_yaml_plugin_opts() {
        let link = "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Obfs";
        let node = parse_proxy_link(link).unwrap();
        let ProxyProtocol::Shadowsocks(ss) = &node.protocol else {
            panic!("expected ss");
        };
        assert_eq!(ss.plugin.as_deref(), Some("obfs"));
        let opts = ss.plugin_opts.as_ref().unwrap();
        assert_eq!(opts.get("mode").and_then(|v| v.as_str()), Some("http"));
        assert_eq!(
            opts.get("host").and_then(|v| v.as_str()),
            Some("cdn.example.com")
        );

        let yaml = r#"
proxies:
  - name: "yaml-ss-plugin"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: tls
      host: example.com
"#;
        let nodes = parse_subscription(yaml).unwrap();
        let ProxyProtocol::Shadowsocks(ss_yaml) = &nodes[0].protocol else {
            panic!("expected ss");
        };
        assert_eq!(ss_yaml.plugin.as_deref(), Some("obfs"));
        assert_eq!(
            ss_yaml
                .plugin_opts
                .as_ref()
                .unwrap()
                .get("mode")
                .and_then(|v| v.as_str()),
            Some("tls")
        );
    }

    #[test]
    fn test_vmess_uses_servername_and_omits_empty_fields() {
        let json = serde_json::json!({
            "v": "2",
            "ps": "VMess-Clean",
            "add": "vm.example.com",
            "port": 443,
            "id": "uuid-1234",
            "aid": 0,
            "net": "ws",
            "host": "",
            "path": "",
            "tls": "tls",
            "sni": "sni.example.com"
        });
        let encoded = STANDARD.encode(json.to_string().as_bytes());
        let node = parse_proxy_link(&format!("vmess://{encoded}")).unwrap();
        let ProxyProtocol::Vmess(v) = &node.protocol else {
            panic!("expected vmess");
        };
        assert!(v.sni.is_none());
        assert_eq!(v.servername.as_deref(), Some("sni.example.com"));
        assert!(v.ws_opts.is_none());
    }

    #[test]
    fn test_invalid_ports_rejected_without_truncation() {
        assert!(parse_proxy_link("ss://YWVzLTI1Ni1nY206cGFzcw@s.example.com:0#Zero").is_err());
        assert!(parse_proxy_link("trojan://pw@t.example.com:70000#Overflow").is_err());

        let vmess_bad = STANDARD.encode(
            serde_json::json!({
                "add": "vm.example.com",
                "port": 70000,
                "id": "uuid-1"
            })
            .to_string()
            .as_bytes(),
        );
        assert!(parse_proxy_link(&format!("vmess://{vmess_bad}")).is_err());

        let yaml_bad = r#"
proxies:
  - name: "bad-port"
    type: ss
    server: ss.example.com
    port: 70000
    cipher: aes-256-gcm
    password: secret
"#;
        assert!(parse_subscription(yaml_bad).is_err());
    }

    #[test]
    fn test_vless_ech_base64_and_unbracketed_ipv6() {
        let link = "vless://uuid-ech@ech.example.com:443?security=tls&ech=AEX%2BBQB%3D#ECH";
        let node = parse_proxy_link(link).unwrap();
        let ProxyProtocol::Vless(v) = &node.protocol else {
            panic!("expected vless");
        };
        assert_eq!(v.ech, Some(true));
        assert_eq!(v.ech_config.as_deref(), Some("AEX+BQB="));

        let hy2_ipv6 = "hysteria2://pw@2001:db8::1#V6";
        let node = parse_proxy_link(hy2_ipv6).unwrap();
        let ProxyProtocol::Raw { value } = &node.protocol else {
            panic!("expected hysteria2 raw mapping");
        };
        assert_eq!(
            value.get("server").and_then(|v| v.as_str()),
            Some("2001:db8::1")
        );
        assert_eq!(value.get("port").and_then(|v| v.as_u64()), Some(443));
    }

    #[test]
    fn test_link_errors_do_not_quote_the_link() {
        let base64 = |text: &str| URL_SAFE_NO_PAD.encode(text);
        for link in [
            "SECRET".to_string(),
            "SECRET://x".into(),
            "ss://SECRET".into(),
            "ss://SECRET!@h:1".into(),
            "trojan://SECRET".into(),
            "trojan://SECRET@SECRET".into(),
            "trojan://SECRET@h:SECRET".into(),
            "trojan://SECRET@:443".into(),
            "vless://SECRET@SECRET?x=SECRET".into(),
            "tuic://SECRET@h:1".into(),
            "hy2://SECRET@h:SECRET".into(),
            "hy2://SECRET@h:1-SECRET".into(),
            "hy2://SECRET@h:9-8,SECRET".into(),
            "hy2://SECRET@h:1,,2".into(),
            "hy2://SECRET@[::1]SECRET".into(),
            "anytls://SECRET".into(),
            "vmess://SECRET".into(),
            format!(
                "vmess://{}",
                base64("{\"add\": \"h\", \"port\": \"SECRET\"}")
            ),
            format!("vmess://{}", base64("{\"add\": \"h\", SECRET")),
            "ssr://SECRET".into(),
            format!("ssr://{}", base64("h:SECRET:p:m:o:cHc")),
            format!("ssr://{}", base64("h:1:p:m:o:SECRET!")),
        ] {
            let err = parse_proxy_link(&link).expect_err(&link).to_string();
            assert!(!err.contains("SECRET"), "{link}: {err}");
        }
    }

    /// Lists and maps at `YAML_TEXT_KEYS`, in other parts of the config and in a broken node, do not
    /// keep the other nodes from getting their text back.
    #[test]
    fn test_unquoted_text_in_a_full_config() {
        let config = r#"
mixed-port: 7890
authentication: ["user:12345"]
1: an odd key
auth: {token: [1e3]}
dns:
  enable: true
  nameserver: [https://1.1.1.1/dns-query]
  fallback-filter: {geoip: true, ipcidr: [240.0.0.0/4]}
listeners:
  - {name: in, type: hysteria2, port: 1, password: [a, b], users: {a: 12e4}}
  - {name: tuic-in, type: tuic, token: [TOKEN], uuid: {id: 1}}
proxy-providers:
  sub: {type: http, header: {Authorization: [token 1e3]}, override: {password: {a: 1}}}
proxies:
  - &base {name: 1e3, type: trojan, server: a.example, port: 443, password: 0123e4}
  - not a node
  - {name: broken, type: trojan, server: b.example, port: 1, password: {a: 12e4}, uuid: [1]}
  - name: reality
    type: vless
    server: c.example
    port: '443'
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    reality-opts: {public-key: 0x10, short-id: 12e4}
  - {<<: *base, name: merged}
  - name: wg
    type: wireguard
    server: d.example
    port: 51820
    private-key: ~
    peers: [{server: e.example, port: 1, pre-shared-key: 1_0.0}, {token: true}]
proxy-groups:
  - {name: Proxy, type: select, proxies: [1e3]}
rules: [MATCH,Proxy]
"#;
        let nodes = parse_subscription_loosely(config).unwrap();
        let names: Vec<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["1e3", "broken", "reality", "merged", "wg"]);
        let full = |index: usize| nodes[index].full.as_ref().unwrap();
        assert_eq!(full(0)["password"], "0123e4");
        assert_eq!(full(2)["reality-opts"]["short-id"], "12e4");
        assert_eq!(full(2)["reality-opts"]["public-key"], "0x10");
        assert_eq!(full(2)["port"], 443);
        assert_eq!(full(3)["password"], "0123e4");
        assert_eq!(full(4)["peers"][0]["pre-shared-key"], "1_0.0");
        assert_eq!(full(4)["peers"][1]["token"], "true");
        assert_eq!(full(4)["peers"][0]["port"], 1);
        assert!(full(4)["private-key"].is_null());
        // The node that is broken stays as it is.
        assert_eq!(full(1)["uuid"][0], 1);
    }

    /// `serde_yaml` has no value for it, so one in any place made the whole file unreadable.
    #[test]
    fn test_numbers_above_64_bits() {
        let config = "rule: 99999999999999999999\nproxies:\n\
            - {name: a, type: trojan, server: h, port: 1, password: 20240101123456789012}\n\
            - {name: b, type: trojan, server: h, port: 1, password: 0x1234567890abcdef12}\n\
            - {name: -20240101123456789012, type: ss, server: h, port: 1, cipher: c, password: p}\n\
            - {name: c, type: trojan, server: h, port: 99999999999999999999, password: p}\n";
        for parse in [parse_subscription, parse_subscription_loosely] {
            let nodes = parse(config).unwrap();
            let names: Vec<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
            assert_eq!(names, ["a", "b", "-20240101123456789012"]);
            let passwords: Vec<&str> = nodes
                .iter()
                .filter_map(|node| match &node.protocol {
                    ProxyProtocol::Trojan(trojan) => Some(trojan.password.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(passwords, ["20240101123456789012", "0x1234567890abcdef12"]);
        }
    }

    #[test]
    fn test_yaml_that_is_too_large() {
        let node = "proxies:\n- {name: a, type: trojan, server: h, port: 1, password: p}\n";
        let deep = format!("{node}x: {}{}", "[".repeat(200_000), "]".repeat(200_000));
        let list = |item: &str| vec![item; 2_000].join(",");
        let aliases = format!("x: &x [{}]\ny: [{}]\n{node}", list("1"), list("*x"));
        for text in [deep, aliases] {
            let err = parse_subscription(&text).unwrap_err().to_string();
            assert!(err.contains("nested too deeply"), "{err}");
        }
        // What is no YAML can still be a list of links.
        let links = format!("{}\ntrojan://pw@a.example:443#a", "[".repeat(200));
        assert_eq!(parse_subscription(&links).unwrap().len(), 1);
    }
}
