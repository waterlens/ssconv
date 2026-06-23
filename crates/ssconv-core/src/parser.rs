use crate::error::{Result, SsconvError};
use crate::model::*;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use std::collections::BTreeMap;

/// Parse subscription content into a list of proxy nodes.
///
/// Attempts detection in order:
/// 1. Clash YAML config (has `proxies` key)
/// 2. Base64-encoded link list
/// 3. Plain-text link list (one per line)
pub fn parse_subscription(content: &str) -> Result<Vec<ProxyNode>> {
    let trimmed = content.trim();

    // Try Clash YAML config first.
    if let Some(nodes) = try_parse_proxy_yaml(trimmed) {
        return Ok(nodes);
    }

    // Try base64 decode
    if let Ok(decoded) = STANDARD.decode(trimmed.replace(['\n', '\r'], "").as_bytes())
        && let Ok(text) = String::from_utf8(decoded)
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

fn try_parse_proxy_yaml(content: &str) -> Option<Vec<ProxyNode>> {
    let value: serde_yaml::Value = serde_yaml::from_str(content).ok()?;
    let proxies = value.get("proxies")?.as_sequence()?;
    let mut nodes = Vec::new();
    for proxy in proxies {
        if let Some(node) = parse_yaml_proxy(proxy) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return None;
    }
    Some(nodes)
}

fn parse_yaml_proxy(value: &serde_yaml::Value) -> Option<ProxyNode> {
    let map = value.as_mapping()?;
    let name = yaml_str(map, "name")?.to_string();
    let proxy_type = yaml_str(map, "type")?;
    let protocol = parse_typed_yaml_proxy(proxy_type, map)
        .unwrap_or_else(|| parse_known_proxy_protocol(proxy_type, map));

    Some(ProxyNode { name, protocol })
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
    let port = yaml_u64(map, "port")? as u16;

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
            plugin_opts: get_str("plugin-opts"),
            udp: get_bool("udp"),
        })),
        "vmess" => Some(ProxyProtocol::Vmess(VmessConfig {
            server,
            port,
            uuid: get_str("uuid")?,
            alter_id: yaml_u64(map, "alterId").unwrap_or(0) as u32,
            cipher: get_str("cipher").unwrap_or_else(|| "auto".into()),
            network: get_str("network").unwrap_or_else(|| "tcp".into()),
            tls: get_bool("tls").unwrap_or(false),
            sni: get_str("sni"),
            servername: get_str("servername"),
            ws_opts,
            grpc_opts,
            skip_cert_verify: get_bool("skip-cert-verify"),
            udp: get_bool("udp"),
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
            udp: get_bool("udp"),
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
                udp: get_bool("udp"),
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
            udp: get_bool("udp"),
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
                udp: get_bool("udp"),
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
            udp: get_bool("udp"),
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

fn yaml_u64(map: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    map.get(serde_yaml::Value::String(key.into()))?.as_u64()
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
    } else if link.starts_with("http://") && link.contains('@') {
        // Only treat http:// as proxy link if it has userinfo (auth@host pattern),
        // otherwise it's probably a regular URL inside a subscription
        parse_http_proxy_link(link)
    } else if link.starts_with("https://") && link.contains('@') {
        parse_http_proxy_link(link)
    } else {
        Err(SsconvError::InvalidProxyLink(format!(
            "unsupported protocol: {}",
            link.split("://").next().unwrap_or("unknown")
        )))
    }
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

    // Split fragment (name)
    let (main, fragment) = split_fragment(rest);

    // SIP002 format: base64(method:password)@host:port
    // Legacy format: base64(method:password@host:port)
    if let Some(at_pos) = main.rfind('@') {
        // SIP002 format
        let userinfo = &main[..at_pos];
        let server_part = &main[at_pos + 1..];

        // Strip query params if present (plugin info)
        let (server_part, query) = split_query(server_part);

        let decoded = decode_base64_flexible(userinfo)
            .map_err(|e| SsconvError::InvalidProxyLink(format!("ss base64 decode: {e}")))?;

        // For SIP-2022, the password part may contain ':' (server-key:user-key).
        // We split on the FIRST ':' to get method, then the rest is the full password.
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss: no method:password".into()))?;

        let (server, port) = parse_host_port(server_part)?;

        // Parse plugin from query params if present
        let params = parse_query_params(query);
        let plugin = params.get("plugin").cloned();
        let plugin_opts = params.get("plugin-opts").cloned();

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
        })
    } else {
        // Legacy format: base64(method:password@host:port)
        let decoded = decode_base64_flexible(main)
            .map_err(|e| SsconvError::InvalidProxyLink(format!("ss legacy base64: {e}")))?;
        let (method_pass, server_port) = decoded
            .rsplit_once('@')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss legacy: no @".into()))?;
        let (method, password) = method_pass
            .split_once(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss legacy: no method:password".into()))?;
        let (server, port) = parse_host_port(server_port)?;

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
        })
    }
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
            .map(|s| s.to_string())
    };
    let get_or = |key: &str, def: &str| {
        json.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or(def)
            .to_string()
    };

    let server = get("add").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no add".into()))?;
    let port: u16 = parse_json_port(&json, "port")?;
    let uuid = get("id").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no id".into()))?;
    let name = get("ps").unwrap_or_else(|| format!("{server}:{port}"));

    let alter_id: u32 = match json.get("aid") {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) as u32,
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
        Some(WsOpts { path, headers })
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

    let sni = get("sni").or_else(|| get("host"));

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
            sni: if tls { sni } else { None },
            servername: None,
            ws_opts,
            grpc_opts,
            skip_cert_verify: None,
            udp: Some(true),
        }),
    })
}

// ===========================================================================
// Trojan
// ===========================================================================

fn parse_trojan_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[9..]; // strip "trojan://"
    let (main, fragment) = split_fragment(rest);

    let (userinfo, server_part) = main
        .split_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("trojan: no @".into()))?;

    let password = url_decode(userinfo);
    let (host_port, query) = split_query(server_part);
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
//   spx (Reality spider-x), packetEncoding / packetencoding,
//   headerType (TCP HTTP obfuscation), ech (Encrypted Client Hello)
//
// Transport types: tcp, ws, grpc, h2/http, quic
// ===========================================================================

fn parse_vless_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[8..]; // strip "vless://"
    let (main, fragment) = split_fragment(rest);

    let (uuid, server_part) = main
        .split_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("vless: no @".into()))?;
    let uuid = url_decode(uuid);

    let (host_port, query) = split_query(server_part);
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
    let ech = if params.contains_key("ech") {
        Some(param_is_true(&params, "ech"))
    } else {
        None
    };
    let ech_config = params.get("ech-config").cloned();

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
        .map_err(|_| SsconvError::InvalidProxyLink(format!("ssr: bad port: {port_str}")))?;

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
    let (userinfo, server_part) = main
        .split_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("anytls: no @".into()))?;
    let password = url_decode(userinfo);
    let (host_part, query) = split_query(server_part);
    let host_port = strip_uri_path(host_part);
    let (server, port) = parse_host_port_default(host_port, 443)?;
    let params = parse_query_params(query);
    let name = fragment.unwrap_or_else(|| format!("{server}:{port}"));

    let mut map = base_proxy_link_map(&name, "anytls", &server, port);
    insert_yaml_str(&mut map, "password", &password);
    copy_query_params_to_yaml(&mut map, &params);
    if let Some(v) = params.get("insecure") {
        insert_yaml_bool(&mut map, "skip-cert-verify", parse_bool_literal(v));
        map.remove(serde_yaml::Value::String("insecure".into()));
    }

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::AnyTls(Box::new(ProxyMappingConfig { value: map })),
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

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Hysteria(Box::new(ProxyMappingConfig { value: map })),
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

    let (userinfo, server_part) = if let Some((userinfo, server_part)) = main.split_once('@') {
        (Some(url_decode(userinfo)), server_part)
    } else {
        (None, main)
    };
    let (host_part, query) = split_query(server_part);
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
    copy_query_params_to_yaml_dynamic(&mut map, &params);
    if let Some(ports) = ports {
        insert_yaml_str(&mut map, "ports", &ports);
    }
    insert_yaml_str(&mut map, "password", &password);

    Ok(ProxyNode {
        name,
        protocol: ProxyProtocol::Raw { value: map },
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

    let (userinfo, server_part) = main
        .split_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("tuic: no @".into()))?;

    // userinfo = uuid:password
    let (uuid, password) = userinfo
        .split_once(':')
        .ok_or_else(|| SsconvError::InvalidProxyLink("tuic: no uuid:password".into()))?;
    let uuid = url_decode(uuid);
    let password = url_decode(password);

    let (host_port, query) = split_query(server_part);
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
    let (username, password, host_port) = if let Some((userinfo, hp)) = main.split_once('@') {
        let (u, p) = if let Some((u, p)) = userinfo.split_once(':') {
            (Some(url_decode(u)), Some(url_decode(p)))
        } else {
            (Some(url_decode(userinfo)), None)
        };
        (u, p, hp)
    } else {
        (None, None, main)
    };

    let (host_port, _query) = split_query(host_port);
    let (server, port) = parse_host_port(host_port)?;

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
    let (username, password, host_port) = if let Some((userinfo, hp)) = main.split_once('@') {
        let (u, p) = if let Some((u, p)) = userinfo.split_once(':') {
            (Some(url_decode(u)), Some(url_decode(p)))
        } else {
            (Some(url_decode(userinfo)), None)
        };
        (u, p, hp)
    } else {
        (None, None, main)
    };

    let (host_port, _query) = split_query(host_port);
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
    })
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
        let yaml_value = query_param_to_yaml_value(key, value);
        map.insert(serde_yaml::Value::String(key.clone()), yaml_value);
    }
}

fn copy_query_params_to_yaml_dynamic(
    map: &mut serde_yaml::Mapping,
    params: &BTreeMap<String, String>,
) {
    for (key, value) in params {
        let yaml_value = dynamic_query_param_to_yaml_value(value);
        map.insert(serde_yaml::Value::String(key.clone()), yaml_value);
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
    if matches!(
        key,
        "alpn" | "dns" | "network" | "stun-servers" | "allowed-ips" | "host"
    ) && value.contains(',')
    {
        return serde_yaml::Value::Sequence(
            value
                .split(',')
                .map(|s| serde_yaml::Value::String(s.trim().to_string()))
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
            .ok_or_else(|| SsconvError::InvalidProxyLink(format!("bad host/port in: {s}")))?;
        let (port, ports) = parse_hysteria2_port_spec(port_spec)?;
        return Ok((host.to_string(), port, ports));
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
            return Err(SsconvError::InvalidProxyLink(format!(
                "bad hy2 ports: {port_spec}"
            )));
        }
        let port = if let Some((start, end)) = part.split_once('-') {
            uses_hopping = true;
            let start = parse_u16_port(start)?;
            let end = parse_u16_port(end)?;
            if start > end {
                return Err(SsconvError::InvalidProxyLink(format!(
                    "bad hy2 port range: {part}"
                )));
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
    s.parse()
        .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {s}")))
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
        let port: u16 = port_str
            .parse()
            .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| SsconvError::InvalidProxyLink(format!("no port in: {s}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
    Ok((host.to_string(), port))
}

fn parse_host_port_default(s: &str, default_port: u16) -> Result<(String, u16)> {
    if s.starts_with('[')
        && let Some(bracket_end) = s.find(']')
    {
        let host = &s[1..bracket_end];
        let port_str = &s[bracket_end + 1..];
        if let Some(port_str) = port_str.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
            return Ok((host.to_string(), port));
        }
        return Ok((host.to_string(), default_port));
    }
    if let Some((host, port_str)) = s.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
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
    Err(format!(
        "failed to decode base64: {}",
        &input[..input.len().min(32)]
    ))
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
    let path = params.get("path").cloned();
    let host = params.get("host").cloned();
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
        serde_json::Value::Number(n) => Ok(n.as_u64().unwrap_or(0) as u16),
        serde_json::Value::String(s) => s
            .parse()
            .map_err(|_| SsconvError::InvalidProxyLink(format!("bad {key}: {s}"))),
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
                assert_eq!(yaml_str(value, "alpn"), Some("h3"));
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
}
