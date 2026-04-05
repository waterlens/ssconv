use crate::error::{Result, SsconvError};
use crate::model::*;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use std::collections::BTreeMap;

/// Parse subscription content into a list of proxy nodes.
///
/// Attempts detection in order:
/// 1. Clash YAML (has `proxies` key)
/// 2. Base64-encoded link list
/// 3. Plain-text link list (one per line)
pub fn parse_subscription(content: &str) -> Result<Vec<ProxyNode>> {
    let trimmed = content.trim();

    // Try Clash YAML first
    if let Some(nodes) = try_parse_clash_yaml(trimmed) {
        return Ok(nodes);
    }

    // Try base64 decode
    if let Ok(decoded) = STANDARD.decode(trimmed.replace('\n', "").replace('\r', "").as_bytes()) {
        if let Ok(text) = String::from_utf8(decoded) {
            if text.contains("://") {
                return parse_link_list(&text);
            }
        }
    }

    // Plain text links
    if trimmed.contains("://") {
        return parse_link_list(trimmed);
    }

    Err(SsconvError::InvalidSubscription(
        "unrecognized subscription format".into(),
    ))
}

fn try_parse_clash_yaml(content: &str) -> Option<Vec<ProxyNode>> {
    let value: serde_yaml::Value = serde_yaml::from_str(content).ok()?;
    let proxies = value.get("proxies")?.as_sequence()?;
    let mut nodes = Vec::new();
    for proxy in proxies {
        if let Some(node) = parse_clash_proxy(proxy) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return None;
    }
    Some(nodes)
}

fn parse_clash_proxy(value: &serde_yaml::Value) -> Option<ProxyNode> {
    let map = value.as_mapping()?;
    let name = map
        .get(&serde_yaml::Value::String("name".into()))?
        .as_str()?
        .to_string();
    let proxy_type = map
        .get(&serde_yaml::Value::String("type".into()))?
        .as_str()?;
    let server = map
        .get(&serde_yaml::Value::String("server".into()))?
        .as_str()?
        .to_string();
    let port = map
        .get(&serde_yaml::Value::String("port".into()))?
        .as_u64()? as u16;

    let get_str = |key: &str| -> Option<String> {
        map.get(&serde_yaml::Value::String(key.into()))?
            .as_str()
            .map(|s| s.to_string())
    };
    let get_bool = |key: &str| -> Option<bool> {
        map.get(&serde_yaml::Value::String(key.into()))?
            .as_bool()
    };

    let ws_opts = map
        .get(&serde_yaml::Value::String("ws-opts".into()))
        .and_then(|v| {
            let m = v.as_mapping()?;
            let path = m
                .get(&serde_yaml::Value::String("path".into()))
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            let headers = m
                .get(&serde_yaml::Value::String("headers".into()))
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
        });

    let grpc_opts = map
        .get(&serde_yaml::Value::String("grpc-opts".into()))
        .and_then(|v| {
            let m = v.as_mapping()?;
            let service_name = m
                .get(&serde_yaml::Value::String("grpc-service-name".into()))
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            Some(GrpcOpts {
                grpc_service_name: service_name,
            })
        });

    let protocol = match proxy_type {
        "ss" => ProxyProtocol::Shadowsocks(ShadowsocksConfig {
            server,
            port,
            cipher: get_str("cipher").unwrap_or_else(|| "aes-256-gcm".into()),
            password: get_str("password")?,
            plugin: get_str("plugin"),
            plugin_opts: get_str("plugin-opts"),
            udp: get_bool("udp"),
        }),
        "vmess" => ProxyProtocol::Vmess(VmessConfig {
            server,
            port,
            uuid: get_str("uuid")?,
            alter_id: map
                .get(&serde_yaml::Value::String("alterId".into()))
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            cipher: get_str("cipher").unwrap_or_else(|| "auto".into()),
            network: get_str("network").unwrap_or_else(|| "tcp".into()),
            tls: get_bool("tls").unwrap_or(false),
            sni: get_str("sni"),
            servername: get_str("servername"),
            ws_opts,
            grpc_opts,
            skip_cert_verify: get_bool("skip-cert-verify"),
            udp: get_bool("udp"),
        }),
        "trojan" => ProxyProtocol::Trojan(TrojanConfig {
            server,
            port,
            password: get_str("password")?,
            sni: get_str("sni"),
            skip_cert_verify: get_bool("skip-cert-verify").unwrap_or(false),
            network: get_str("network"),
            ws_opts,
            grpc_opts,
            udp: get_bool("udp"),
        }),
        _ => return None, // unsupported type, skip
    };

    Some(ProxyNode { name, protocol })
}

fn parse_link_list(content: &str) -> Result<Vec<ProxyNode>> {
    let mut nodes = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_proxy_link(line) {
            Ok(node) => nodes.push(node),
            Err(_) => {
                // Skip unparseable links
                continue;
            }
        }
    }
    if nodes.is_empty() {
        return Err(SsconvError::InvalidSubscription(
            "no valid proxy links found".into(),
        ));
    }
    Ok(nodes)
}

/// Parse a single proxy link (ss://, vmess://, trojan://)
pub fn parse_proxy_link(link: &str) -> Result<ProxyNode> {
    let link = link.trim();
    if link.starts_with("ss://") {
        parse_ss_link(link)
    } else if link.starts_with("vmess://") {
        parse_vmess_link(link)
    } else if link.starts_with("trojan://") {
        parse_trojan_link(link)
    } else {
        Err(SsconvError::InvalidProxyLink(format!(
            "unsupported protocol: {}",
            link.split("://").next().unwrap_or("unknown")
        )))
    }
}

/// Parse SIP002 or legacy SS link
fn parse_ss_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[5..]; // strip "ss://"

    // Split fragment (name)
    let (main, fragment) = match rest.rfind('#') {
        Some(pos) => (&rest[..pos], Some(url_decode(&rest[pos + 1..]))),
        None => (rest, None),
    };

    // SIP002 format: base64(method:password)@host:port
    // Legacy format: base64(method:password@host:port)
    if let Some(at_pos) = main.rfind('@') {
        // SIP002 format
        let userinfo = &main[..at_pos];
        let server_part = &main[at_pos + 1..];

        // Strip query params if present
        let (server_part, _query) = match server_part.find('?') {
            Some(pos) => (&server_part[..pos], Some(&server_part[pos + 1..])),
            None => (server_part, None),
        };

        let decoded = decode_base64_flexible(userinfo)
            .map_err(|e| SsconvError::InvalidProxyLink(format!("ss base64 decode: {e}")))?;

        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| SsconvError::InvalidProxyLink("ss: no method:password".into()))?;

        let (server, port) = parse_host_port(server_part)?;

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

/// Parse VMess link: vmess://base64(json)
fn parse_vmess_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[8..]; // strip "vmess://"
    let decoded = decode_base64_flexible(rest)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("vmess base64: {e}")))?;
    let json: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|e| SsconvError::InvalidProxyLink(format!("vmess json: {e}")))?;

    let get = |key: &str| json.get(key).and_then(|v| v.as_str()).map(|s| s.to_string());
    let get_or =
        |key: &str, def: &str| json.get(key).and_then(|v| v.as_str()).unwrap_or(def).to_string();

    let server = get("add").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no add".into()))?;
    let port_val = json
        .get("port")
        .ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no port".into()))?;
    let port: u16 = match port_val {
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(0) as u16,
        serde_json::Value::String(s) => s
            .parse()
            .map_err(|_| SsconvError::InvalidProxyLink("vmess: bad port".into()))?,
        _ => return Err(SsconvError::InvalidProxyLink("vmess: bad port type".into())),
    };
    let uuid =
        get("id").ok_or_else(|| SsconvError::InvalidProxyLink("vmess: no id".into()))?;
    let name = get("ps").unwrap_or_else(|| format!("{server}:{port}"));

    let aid_val = json.get("aid");
    let alter_id: u32 = match aid_val {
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
            alter_id: alter_id,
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

/// Parse Trojan link: trojan://password@host:port?params#name
fn parse_trojan_link(link: &str) -> Result<ProxyNode> {
    let rest = &link[9..]; // strip "trojan://"

    // Split fragment
    let (main, fragment) = match rest.rfind('#') {
        Some(pos) => (&rest[..pos], Some(url_decode(&rest[pos + 1..]))),
        None => (rest, None),
    };

    let (userinfo, server_part) = main
        .split_once('@')
        .ok_or_else(|| SsconvError::InvalidProxyLink("trojan: no @".into()))?;

    let password = url_decode(userinfo);

    // Split query params
    let (host_port, query) = match server_part.find('?') {
        Some(pos) => (&server_part[..pos], Some(&server_part[pos + 1..])),
        None => (server_part, None),
    };

    let (server, port) = parse_host_port(host_port)?;

    let params = parse_query_params(query.unwrap_or(""));
    let sni = params.get("sni").or_else(|| params.get("peer")).cloned();
    let network_type = params.get("type").cloned();
    let skip_cert_verify = params
        .get("allowInsecure")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let ws_opts = if network_type.as_deref() == Some("ws") {
        let path = params.get("path").cloned();
        let host = params.get("host").cloned();
        let headers = host.map(|h| {
            let mut m = BTreeMap::new();
            m.insert("Host".to_string(), h);
            m
        });
        Some(WsOpts { path, headers })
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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_host_port(s: &str) -> Result<(String, u16)> {
    // Handle IPv6: [host]:port
    if s.starts_with('[') {
        if let Some(bracket_end) = s.find(']') {
            let host = &s[1..bracket_end];
            let port_str = &s[bracket_end + 1..];
            let port_str = port_str.strip_prefix(':').unwrap_or(port_str);
            let port: u16 = port_str
                .parse()
                .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
            return Ok((host.to_string(), port));
        }
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| SsconvError::InvalidProxyLink(format!("no port in: {s}")))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| SsconvError::InvalidProxyLink(format!("bad port: {port_str}")))?;
    Ok((host.to_string(), port))
}

fn decode_base64_flexible(input: &str) -> std::result::Result<String, String> {
    let input = input.trim();
    // Try standard base64
    if let Ok(bytes) = STANDARD.decode(input) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Ok(s);
        }
    }
    // Try URL-safe base64
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(input) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Ok(s);
        }
    }
    // Try with padding stripped/added
    let padded = match input.len() % 4 {
        2 => format!("{input}=="),
        3 => format!("{input}="),
        _ => input.to_string(),
    };
    if let Ok(bytes) = STANDARD.decode(&padded) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Ok(s);
        }
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(&padded) {
        if let Ok(s) = String::from_utf8(bytes) {
            return Ok(s);
        }
    }
    Err(format!("failed to decode base64: {}", &input[..input.len().min(32)]))
}

fn url_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

fn parse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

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
