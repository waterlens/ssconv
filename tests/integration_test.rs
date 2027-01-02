use ssconv_core::error::SsconvError;
use ssconv_core::model::*;
use ssconv_core::pipeline::{PipelineInput, convert};
use ssconv_core::request::{
    ConversionRequest, MAX_DECOMPRESSED_Q_LEN, MAX_ENCODED_Q_LEN, OutputTarget, decode_request,
    encode_request,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn simple_request() -> ConversionRequest {
    ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    }
}

fn convert_sub(content: &str) -> String {
    let input = PipelineInput {
        request: simple_request(),
        subscription_contents: vec![content.to_string()],
        rule_set_contents: vec![],
    };
    convert(input).unwrap()
}

fn get_first_proxy(yaml_str: &str) -> serde_yaml::Value {
    let yaml: serde_yaml::Value = serde_yaml::from_str(yaml_str).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert!(!proxies.is_empty(), "expected at least one proxy");
    proxies[0].clone()
}

fn sample_subscription() -> String {
    r#"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.example.com:8388#SS-Server
trojan://mypassword@server2.example.com:443?sni=example.com#Trojan-Server"#
        .to_string()
}

fn sample_rule_set() -> String {
    r#"payload:
  - google.com
  - youtube.com
  - gmail.com"#
        .to_string()
}

// ---------------------------------------------------------------------------
// Existing tests (must not regress)
// ---------------------------------------------------------------------------

#[test]
fn test_end_to_end_clash_generation() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![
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
        ],
        rule_sets: vec![RuleSetSource {
            source: "geosite:google".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: true,
        }],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![(
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: true,
            },
            sample_rule_set(),
        )],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(&output).expect("output should be valid YAML");

    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 2);
    assert_eq!(
        proxies[0].get("name").unwrap().as_str().unwrap(),
        "SS-Server"
    );
    assert_eq!(proxies[0].get("type").unwrap().as_str().unwrap(), "ss");
    assert_eq!(
        proxies[1].get("name").unwrap().as_str().unwrap(),
        "Trojan-Server"
    );
    assert_eq!(proxies[1].get("type").unwrap().as_str().unwrap(), "trojan");

    let groups = yaml.get("proxy-groups").unwrap().as_sequence().unwrap();
    assert!(groups.len() >= 2);

    let rules = yaml.get("rules").unwrap().as_sequence().unwrap();
    // Inline rules are now in rule-provider payload, rules section has RULE-SET + MATCH
    assert!(rules.len() >= 2);
    assert_eq!(rules.last().unwrap().as_str().unwrap(), "MATCH,Proxy");
    assert_eq!(yaml.get("mixed-port").unwrap().as_u64().unwrap(), 7890);
}

#[test]
fn test_rule_providers_mode() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "geoip:cn".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::IpCidr,
                inline: false,
            },
        ],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    let providers = yaml.get("rule-providers").unwrap().as_mapping().unwrap();
    assert_eq!(providers.len(), 2);
    let rules = yaml.get("rules").unwrap().as_sequence().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r.as_str().unwrap().starts_with("RULE-SET,"))
    );
}

#[test]
fn test_mrs_rule_provider_mode_with_classical_fallback() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:cn".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "geoip:cn".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::IpCidr,
                inline: false,
            },
            RuleSetSource {
                source: "https://example.com/Apple.yaml".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Classical,
                inline: false,
            },
        ],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions {
            mrs_rule_providers: true,
            ..Default::default()
        },
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let providers = yaml.get("rule-providers").unwrap();

    for name in ["geosite-cn", "geoip-cn"] {
        let provider = providers.get(name).unwrap();
        assert_eq!(provider.get("format").unwrap().as_str(), Some("mrs"));
        assert!(
            provider
                .get("url")
                .unwrap()
                .as_str()
                .unwrap()
                .ends_with(".mrs")
        );
        assert!(
            provider
                .get("path")
                .unwrap()
                .as_str()
                .unwrap()
                .ends_with(".mrs")
        );
    }

    let classical = providers.get("https-example-com-Apple-yaml").unwrap();
    assert_eq!(classical.get("format").unwrap().as_str(), Some("yaml"));
    assert!(
        classical
            .get("url")
            .unwrap()
            .as_str()
            .unwrap()
            .ends_with(".yaml")
    );
}

#[test]
fn test_request_url_encoding_roundtrip() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec![
            "https://example.com/sub1".into(),
            "https://example.com/sub2".into(),
        ],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "geoip:cn".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::IpCidr,
                inline: false,
            },
        ],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions {
            mixed_port: 7891,
            allow_lan: true,
            ..Default::default()
        },
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let encoded = encode_request(&request).unwrap();
    assert!(!encoded.contains(' '));
    assert!(!encoded.contains('&'));
    assert!(!encoded.contains('?'));

    let decoded = decode_request(&encoded).unwrap();
    assert_eq!(decoded.subscriptions, request.subscriptions);
    assert_eq!(decoded.rule_sets.len(), 2);
    assert_eq!(decoded.final_policy, "Proxy");
    assert_eq!(decoded.clash_options.mixed_port, 7891);
    assert!(decoded.clash_options.allow_lan);
}

#[test]
fn test_empty_subscription_still_generates_config() {
    let input = PipelineInput {
        request: ConversionRequest {
            rule_sets: vec![],
            final_policy: "DIRECT".into(),
            ..simple_request()
        },
        subscription_contents: vec![],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    assert!(yaml.get("proxies").is_some());
    assert!(yaml.get("rules").is_some());
}

#[test]
fn test_vmess_subscription_parsing() {
    let vmess_json = serde_json::json!({
        "v": "2", "ps": "VMess-WS", "add": "vmess.example.com",
        "port": "443", "id": "a3482e88-686a-4a58-8126-99c9df64b7bf",
        "aid": "0", "net": "ws", "type": "none",
        "host": "vmess.example.com", "path": "/ws", "tls": "tls"
    });
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_json.to_string().as_bytes(),
    );

    let output = convert_sub(&format!("vmess://{encoded}"));
    let proxy = get_first_proxy(&output);
    assert_eq!(proxy.get("type").unwrap().as_str().unwrap(), "vmess");
    assert_eq!(
        proxy.get("uuid").unwrap().as_str().unwrap(),
        "a3482e88-686a-4a58-8126-99c9df64b7bf"
    );
    assert_eq!(proxy.get("network").unwrap().as_str().unwrap(), "ws");
    assert!(proxy.get("ws-opts").is_some());
}

#[test]
fn test_proxy_yaml_subscription_parsing() {
    let proxy_yaml = r#"
proxies:
  - name: "yaml-ss"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: test123
  - name: "yaml-trojan"
    type: trojan
    server: trojan.example.com
    port: 443
    password: trojanpass
    sni: trojan.example.com
"#;

    let output = convert_sub(proxy_yaml);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0].get("name").unwrap().as_str().unwrap(), "yaml-ss");
    assert_eq!(
        proxies[1].get("name").unwrap().as_str().unwrap(),
        "yaml-trojan"
    );
}

// ---------------------------------------------------------------------------
// New protocol tests — VLESS
// ---------------------------------------------------------------------------

#[test]
fn test_vless_tcp_tls_yaml() {
    let link = "vless://uuid-1234@server.example.com:443?security=tls&sni=example.com&type=tcp&fp=chrome#VLESS-TCP";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "vless");
    assert_eq!(p.get("uuid").unwrap().as_str().unwrap(), "uuid-1234");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "server.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 443);
    assert!(p.get("tls").unwrap().as_bool().unwrap());
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "tcp");
    assert_eq!(
        p.get("servername").unwrap().as_str().unwrap(),
        "example.com"
    );
    assert_eq!(
        p.get("client-fingerprint").unwrap().as_str().unwrap(),
        "chrome"
    );
}

#[test]
fn test_vless_ws_tls_yaml() {
    let link = "vless://uuid-ws@ws.example.com:443?security=tls&sni=ws.example.com&type=ws&host=ws.example.com&path=%2Fvless&fp=firefox&alpn=h2,http/1.1#VLESS-WS";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "vless");
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "ws");
    assert!(p.get("tls").unwrap().as_bool().unwrap());

    // Check ws-opts
    let ws = p.get("ws-opts").expect("should have ws-opts");
    assert_eq!(ws.get("path").unwrap().as_str().unwrap(), "/vless");
    let headers = ws.get("headers").unwrap().as_mapping().unwrap();
    assert!(
        headers
            .get(serde_yaml::Value::String("Host".into()))
            .is_some()
    );

    // Check ALPN
    let alpn = p.get("alpn").unwrap().as_sequence().unwrap();
    assert_eq!(alpn.len(), 2);
    assert_eq!(alpn[0].as_str().unwrap(), "h2");
}

#[test]
fn test_vless_grpc_yaml() {
    let link = "vless://uuid-grpc@grpc.example.com:443?security=tls&type=grpc&serviceName=mygrpc&sni=grpc.example.com#VLESS-gRPC";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "grpc");
    let grpc = p.get("grpc-opts").expect("should have grpc-opts");
    assert_eq!(
        grpc.get("grpc-service-name").unwrap().as_str().unwrap(),
        "mygrpc"
    );
}

#[test]
fn test_vless_reality_yaml() {
    let link = "vless://uuid-real@reality.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEY123&sid=abcd1234&type=tcp&flow=xtls-rprx-vision#VLESS-Reality";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "vless");
    assert!(p.get("tls").unwrap().as_bool().unwrap());
    assert_eq!(p.get("flow").unwrap().as_str().unwrap(), "xtls-rprx-vision");
    assert_eq!(
        p.get("client-fingerprint").unwrap().as_str().unwrap(),
        "chrome"
    );

    let reality = p.get("reality-opts").expect("should have reality-opts");
    assert_eq!(
        reality.get("public-key").unwrap().as_str().unwrap(),
        "PUBLICKEY123"
    );
    assert_eq!(
        reality.get("short-id").unwrap().as_str().unwrap(),
        "abcd1234"
    );
    assert_eq!(
        reality.get("support-x25519mlkem768").unwrap().as_bool(),
        Some(true)
    );
}

#[test]
fn test_vless_h2_yaml() {
    let link = "vless://uuid-h2@h2.example.com:443?security=tls&type=h2&host=h2.example.com&path=%2Fh2path#VLESS-H2";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "h2");
    let h2 = p.get("h2-opts").expect("should have h2-opts");
    assert_eq!(h2.get("path").unwrap().as_str().unwrap(), "/h2path");
    let hosts = h2.get("host").unwrap().as_sequence().unwrap();
    assert_eq!(hosts[0].as_str().unwrap(), "h2.example.com");
}

#[test]
fn test_vless_packet_encoding_yaml() {
    let link =
        "vless://uuid-pe@server.example.com:443?security=tls&type=tcp&packetEncoding=xudp#VLESS-PE";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("packet-encoding").unwrap().as_str().unwrap(), "xudp");
}

#[test]
fn test_vless_spx_yaml() {
    let link = "vless://uuid-spx@reality.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12&spx=%2Findex.html&type=tcp&flow=xtls-rprx-vision#VLESS-SPX";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    let reality = p.get("reality-opts").expect("should have reality-opts");
    assert_eq!(
        reality.get("public-key").unwrap().as_str().unwrap(),
        "PUBKEY"
    );
    assert_eq!(
        reality.get("spider-x").unwrap().as_str().unwrap(),
        "/index.html"
    );
}

#[test]
fn test_vless_quic_yaml() {
    let link = "vless://uuid-quic@quic.example.com:443?security=tls&type=quic&sni=quic.example.com#VLESS-QUIC";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "vless");
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "quic");
}

#[test]
fn test_vless_ech_yaml() {
    let link = "vless://uuid-ech@ech.example.com:443?security=tls&type=tcp&ech=true#VLESS-ECH";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    let ech = p.get("ech-opts").expect("should have ech-opts");
    assert!(ech.get("enable").unwrap().as_bool().unwrap());
}

#[test]
fn test_vless_header_type_http_yaml() {
    let link = "vless://uuid-ht@ht.example.com:80?type=tcp&headerType=http&host=example.com&path=%2F#VLESS-HT";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "vless");
    // TCP+headerType=http becomes network "http" in output YAML.
    assert_eq!(p.get("network").unwrap().as_str().unwrap(), "http");
    let http = p.get("http-opts").expect("should have http-opts");
    assert_eq!(http.get("method").unwrap().as_str().unwrap(), "GET");
    let paths = http.get("path").unwrap().as_sequence().unwrap();
    assert_eq!(paths[0].as_str().unwrap(), "/");
    let headers = http.get("headers").unwrap().as_mapping().unwrap();
    assert!(
        headers
            .get(serde_yaml::Value::String("Host".into()))
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// New protocol tests — SSR
// ---------------------------------------------------------------------------

#[test]
fn test_ssr_yaml() {
    let raw = "server.example.com:8388:auth_aes128_md5:chacha20:tls1.2_ticket_auth:cGFzc3dvcmQ/?remarks=TVlTU1I";
    let encoded =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw.as_bytes());
    let output = convert_sub(&format!("ssr://{encoded}"));
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "ssr");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "server.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 8388);
    assert_eq!(p.get("cipher").unwrap().as_str().unwrap(), "chacha20");
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "password");
    assert_eq!(
        p.get("protocol").unwrap().as_str().unwrap(),
        "auth_aes128_md5"
    );
    assert_eq!(
        p.get("obfs").unwrap().as_str().unwrap(),
        "tls1.2_ticket_auth"
    );
}

// ---------------------------------------------------------------------------
// New protocol tests — Hysteria2
// ---------------------------------------------------------------------------

#[test]
fn test_hysteria2_yaml() {
    let link = "hysteria2://mypassword@hy2.example.com:443?sni=hy2.example.com&alpn=h3&obfs=salamander&obfs-password=obfspass#HY2-Server";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "hysteria2");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "hy2.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 443);
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "mypassword");
    assert_eq!(p.get("sni").unwrap().as_str().unwrap(), "hy2.example.com");
    assert_eq!(p.get("obfs").unwrap().as_str().unwrap(), "salamander");
    assert_eq!(
        p.get("obfs-password").unwrap().as_str().unwrap(),
        "obfspass"
    );
    let alpn = p.get("alpn").unwrap().as_sequence().unwrap();
    assert_eq!(alpn.len(), 1);
    assert_eq!(alpn[0].as_str().unwrap(), "h3");
}

#[test]
fn test_hysteria2_query_password_port_hopping_yaml() {
    let link = "hysteria2://hy2.elesios.com:20000-50000/?hop-interval=30&password=SEkyvQVsSR7ozBkY3aMlwoNl&future-key=future-value#HY2-Hop";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "hysteria2");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "hy2.elesios.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 20000);
    assert_eq!(p.get("ports").unwrap().as_str().unwrap(), "20000-50000");
    assert_eq!(p.get("hop-interval").unwrap().as_u64().unwrap(), 30);
    assert_eq!(
        p.get("password").unwrap().as_str().unwrap(),
        "SEkyvQVsSR7ozBkY3aMlwoNl"
    );
    assert_eq!(
        p.get("future-key").unwrap().as_str().unwrap(),
        "future-value"
    );
}

// ---------------------------------------------------------------------------
// New protocol tests — TUIC
// ---------------------------------------------------------------------------

#[test]
fn test_tuic_yaml() {
    let link = "tuic://uuid-tuic:password123@tuic.example.com:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native#TUIC-Server";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "tuic");
    assert_eq!(p.get("uuid").unwrap().as_str().unwrap(), "uuid-tuic");
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "password123");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "tuic.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 443);
    assert_eq!(
        p.get("congestion-controller").unwrap().as_str().unwrap(),
        "bbr"
    );
    assert_eq!(p.get("udp-relay-mode").unwrap().as_str().unwrap(), "native");
    let alpn = p.get("alpn").unwrap().as_sequence().unwrap();
    assert_eq!(alpn[0].as_str().unwrap(), "h3");
}

// ---------------------------------------------------------------------------
// New protocol tests — SS SIP-2022
// ---------------------------------------------------------------------------

#[test]
fn test_ss_sip2022_yaml() {
    let method_password = "2022-blake3-aes-256-gcm:YWJjZGVmZzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=";
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        method_password.as_bytes(),
    );
    let link = format!("ss://{encoded}@server.example.com:8388#SIP2022");
    let output = convert_sub(&link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "ss");
    assert_eq!(
        p.get("cipher").unwrap().as_str().unwrap(),
        "2022-blake3-aes-256-gcm"
    );
    assert_eq!(
        p.get("password").unwrap().as_str().unwrap(),
        "YWJjZGVmZzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="
    );
}

#[test]
fn test_ss_traditional_still_works() {
    let link = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server.example.com:8388#Traditional";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "ss");
    assert_eq!(p.get("cipher").unwrap().as_str().unwrap(), "aes-256-gcm");
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "password");
}

// ---------------------------------------------------------------------------
// New protocol tests — SOCKS5 / HTTP
// ---------------------------------------------------------------------------

#[test]
fn test_socks5_yaml() {
    let link = "socks5://user:pass@socks.example.com:1080#MySocks";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "socks5");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "socks.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 1080);
    assert_eq!(p.get("username").unwrap().as_str().unwrap(), "user");
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "pass");
}

#[test]
fn test_http_proxy_yaml() {
    let link = "http://user:pass@http.example.com:8080#MyHTTP";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "http");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "http.example.com"
    );
    assert_eq!(p.get("port").unwrap().as_u64().unwrap(), 8080);
}

// ---------------------------------------------------------------------------
// Mixed-protocol subscription test
// ---------------------------------------------------------------------------

#[test]
fn test_mixed_protocol_subscription() {
    // All supported link types in one subscription
    let vmess_json = serde_json::json!({
        "v": "2", "ps": "vmess-node", "add": "vmess.example.com",
        "port": "443", "id": "uuid", "aid": "0", "net": "tcp", "tls": ""
    });
    let vmess_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_json.to_string().as_bytes(),
    );
    let ssr_raw = "ssr.example.com:8388:origin:aes-256-cfb:plain:cGFzcw";
    let ssr_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        ssr_raw.as_bytes(),
    );

    let sub_content = format!(
        r#"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388#SS
vmess://{vmess_b64}
trojan://pass@trojan.example.com:443#Trojan
vless://uuid@vless.example.com:443?security=tls&type=tcp#VLESS
ssr://{ssr_b64}
hysteria2://pass@hy2.example.com:443#HY2
tuic://uuid:pass@tuic.example.com:443#TUIC
socks5://u:p@socks.example.com:1080#SOCKS5"#
    );

    let output = convert_sub(&sub_content);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();

    // Should have parsed all 8 protocols
    assert_eq!(proxies.len(), 8);

    let types: Vec<&str> = proxies
        .iter()
        .map(|p| p.get("type").unwrap().as_str().unwrap())
        .collect();
    assert!(types.contains(&"ss"));
    assert!(types.contains(&"vmess"));
    assert!(types.contains(&"trojan"));
    assert!(types.contains(&"vless"));
    assert!(types.contains(&"ssr"));
    assert!(types.contains(&"hysteria2"));
    assert!(types.contains(&"tuic"));
    assert!(types.contains(&"socks5"));
}

// ---------------------------------------------------------------------------
// YAML subscription with new types
// ---------------------------------------------------------------------------

#[test]
fn test_proxy_yaml_with_new_protocol_types() {
    let proxy_yaml = r#"
proxies:
  - name: "yaml-vless"
    type: vless
    server: vless.example.com
    port: 443
    uuid: my-uuid
    network: ws
    tls: true
    servername: vless.example.com
    ws-opts:
      path: /vless
  - name: "yaml-hy2"
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: hypass
    sni: hy2.example.com
    future-hy2-key: future-value
  - name: "yaml-tuic"
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: tuic-uuid
    password: tuicpass
    congestion-controller: bbr
"#;

    let output = convert_sub(proxy_yaml);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 3);
    assert_eq!(proxies[0].get("type").unwrap().as_str().unwrap(), "vless");
    assert_eq!(proxies[0].get("uuid").unwrap().as_str().unwrap(), "my-uuid");
    assert_eq!(
        proxies[1].get("type").unwrap().as_str().unwrap(),
        "hysteria2"
    );
    assert_eq!(
        proxies[1].get("future-hy2-key").unwrap().as_str().unwrap(),
        "future-value"
    );
    assert_eq!(proxies[2].get("type").unwrap().as_str().unwrap(), "tuic");
    assert_eq!(
        proxies[2]
            .get("congestion-controller")
            .unwrap()
            .as_str()
            .unwrap(),
        "bbr"
    );
}

#[test]
fn test_proxy_yaml_preserves_known_proxy_type_fields() {
    let proxy_yaml = r#"
proxies:
  - name: "anytls-node"
    type: anytls
    server: anytls.example.com
    port: 443
    password: secret
    client-fingerprint: chrome
    idle-session-check-interval: 30
    idle-session-timeout: 30
    min-idle-session: 0
    alpn:
      - h2
    sni: example.com
    skip-cert-verify: true
    udp: true
    tfo: false
  - name: "wireguard-node"
    type: wireguard
    ip: 172.16.0.2
    private-key: client-key
    server: wg.example.com
    port: 51820
    public-key: server-key
    reserved:
      - 1
      - 2
      - 3
  - name: "reject-node"
    type: reject
"#;

    let output = convert_sub(proxy_yaml);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 3);

    let anytls = &proxies[0];
    assert_eq!(anytls.get("type").unwrap().as_str().unwrap(), "anytls");
    assert_eq!(
        anytls.get("client-fingerprint").unwrap().as_str().unwrap(),
        "chrome"
    );
    assert_eq!(
        anytls
            .get("idle-session-timeout")
            .unwrap()
            .as_u64()
            .unwrap(),
        30
    );
    assert!(!anytls.get("tfo").unwrap().as_bool().unwrap());

    let wireguard = &proxies[1];
    assert_eq!(
        wireguard.get("type").unwrap().as_str().unwrap(),
        "wireguard"
    );
    assert!(wireguard.get("reserved").unwrap().as_sequence().is_some());

    let reject = &proxies[2];
    assert_eq!(reject.get("type").unwrap().as_str().unwrap(), "reject");
    assert!(reject.get("server").is_none());
}

#[test]
fn test_proxy_yaml_preserves_all_known_outbound_proxy_types() {
    let proxy_yaml = r#"
proxies:
  - { name: "direct-node", type: direct }
  - { name: "reject-node", type: reject }
  - { name: "reject-drop-node", type: reject-drop }
  - { name: "dns-node", type: dns }
  - { name: "snell-node", type: snell, server: snell.example.com, port: 443, psk: secret }
  - { name: "hysteria-node", type: hysteria, server: hy.example.com, port: 443, auth-str: secret, up: "30 Mbps", down: "200 Mbps" }
  - { name: "wireguard-node", type: wireguard, ip: 172.16.0.2, private-key: client-key, server: wg.example.com, port: 51820, public-key: server-key }
  - { name: "ssh-node", type: ssh, server: ssh.example.com, port: 22, username: user, password: pass }
  - { name: "mieru-node", type: mieru, server: mieru.example.com, port: 2999, transport: TCP, username: user, password: pass }
  - { name: "anytls-node", type: anytls, server: anytls.example.com, port: 443, password: pass }
  - { name: "sudoku-node", type: sudoku, server: sudoku.example.com, port: 443, password: pass }
  - { name: "masque-node", type: masque, server: masque.example.com, port: 443, private-key: private, public-key: public, ip: 172.16.0.2 }
  - { name: "trusttunnel-node", type: trusttunnel, server: trust.example.com, port: 443, username: user, password: pass }
  - { name: "openvpn-node", type: openvpn, server: ovpn.example.com, port: 1194, ca: ca, tls-crypt: tls }
  - { name: "tailscale-node", type: tailscale }
  - { name: "gost-relay-node", type: gost-relay, server: gost.example.com, port: 443 }
"#;

    let output = convert_sub(proxy_yaml);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    let types: Vec<&str> = proxies
        .iter()
        .map(|p| p.get("type").unwrap().as_str().unwrap())
        .collect();

    assert_eq!(
        types,
        vec![
            "direct",
            "reject",
            "reject-drop",
            "dns",
            "snell",
            "hysteria",
            "wireguard",
            "ssh",
            "mieru",
            "anytls",
            "sudoku",
            "masque",
            "trusttunnel",
            "openvpn",
            "tailscale",
            "gost-relay"
        ]
    );
}

#[test]
fn test_anytls_link_yaml() {
    let link = "anytls://secret@anytls.example.com:443/?sni=real.example.com&insecure=1&alpn=h2,http/1.1&udp=1&idle-session-timeout=30#AnyTLS";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);

    assert_eq!(p.get("name").unwrap().as_str().unwrap(), "AnyTLS");
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "anytls");
    assert_eq!(
        p.get("server").unwrap().as_str().unwrap(),
        "anytls.example.com"
    );
    assert_eq!(p.get("password").unwrap().as_str().unwrap(), "secret");
    assert_eq!(p.get("sni").unwrap().as_str().unwrap(), "real.example.com");
    assert!(p.get("skip-cert-verify").unwrap().as_bool().unwrap());
    assert!(p.get("udp").unwrap().as_bool().unwrap());
    assert_eq!(p.get("idle-session-timeout").unwrap().as_u64().unwrap(), 30);
    assert_eq!(p.get("alpn").unwrap().as_sequence().unwrap().len(), 2);
}

#[test]
fn test_hysteria_link_yaml() {
    let link = "hysteria://hy.example.com:443?protocol=udp&auth=token&peer=sni.example.com&insecure=1&upmbps=100&downmbps=200&obfs=xplus&obfsParam=obfspass#HY";
    let output = convert_sub(link);
    let p = get_first_proxy(&output);

    assert_eq!(p.get("name").unwrap().as_str().unwrap(), "HY");
    assert_eq!(p.get("type").unwrap().as_str().unwrap(), "hysteria");
    assert_eq!(p.get("auth").unwrap().as_str().unwrap(), "token");
    assert_eq!(p.get("sni").unwrap().as_str().unwrap(), "sni.example.com");
    assert!(p.get("skip-cert-verify").unwrap().as_bool().unwrap());
    assert_eq!(p.get("up-speed").unwrap().as_u64().unwrap(), 100);
    assert_eq!(p.get("down-speed").unwrap().as_u64().unwrap(), 200);
    assert_eq!(p.get("obfs").unwrap().as_str().unwrap(), "obfspass");
    assert_eq!(p.get("obfs-protocol").unwrap().as_str().unwrap(), "xplus");
}

// ---------------------------------------------------------------------------
// .list rule file support — end-to-end through pipeline
// ---------------------------------------------------------------------------

#[test]
fn test_list_rule_set_through_pipeline() {
    let sub_content = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server.example.com:8388#SS";
    let list_content = "# Google domains\ngoogle.com\nyoutube.com\n";

    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![RuleSetSource {
            source: "https://example.com/rules.list".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: true,
        }],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sub_content.to_string()],
        rule_set_contents: vec![(
            RuleSetSource {
                source: "https://example.com/rules.list".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: true,
            },
            list_content.to_string(),
        )],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    // Inline content now becomes a type:inline rule-provider with payload
    let providers = yaml
        .get("rule-providers")
        .expect("should have rule-providers");
    let providers = providers.as_mapping().unwrap();
    assert!(!providers.is_empty());
    // Check one provider has type: inline with a payload containing google.com
    let has_inline = providers.iter().any(|(_, v)| {
        v.get("type").and_then(|t| t.as_str()) == Some("inline")
            && v.get("payload")
                .and_then(|p| p.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .any(|e| e.as_str().is_some_and(|s| s.contains("google.com")))
                })
                .unwrap_or(false)
    });
    assert!(
        has_inline,
        "expected an inline provider with google.com in payload"
    );
    // Rules section should have RULE-SET references, not raw domain rules
    let rules = yaml.get("rules").unwrap().as_sequence().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r.as_str().unwrap().starts_with("RULE-SET,"))
    );
}

// ---------------------------------------------------------------------------
// Cache and rule-file-size tests
// ---------------------------------------------------------------------------
// Cache eviction and size-limit enforcement are tested as unit tests in
// src/cache.rs (the cache module is internal to the binary crate).
// The 2 MiB rule-file-size limit is enforced in the service layer at fetch
// time, also tested there. Here we verify the core pipeline handles content
// correctly regardless.

#[test]
fn test_large_rule_set_parses_fine_in_core() {
    let large_yaml = format!("payload:\n{}", "  - example.com\n".repeat(200));
    let rules =
        ssconv_core::rule::parse_rule_set(&large_yaml, &RuleBehavior::Domain, "Proxy").unwrap();
    assert_eq!(rules.len(), 200);
}

// ---------------------------------------------------------------------------
// Default sniffer and DNS config tests
// ---------------------------------------------------------------------------

#[test]
fn test_generated_config_includes_sniffer_defaults() {
    let input = PipelineInput {
        request: simple_request(),
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    // Sniffer section
    let sniffer = yaml.get("sniffer").expect("should have sniffer section");
    assert!(sniffer.get("enable").unwrap().as_bool().unwrap());
    assert!(sniffer.get("force-dns-mapping").unwrap().as_bool().unwrap());
    assert!(!sniffer.get("parse-pure-ip").unwrap().as_bool().unwrap());
    assert!(
        sniffer
            .get("override-destination")
            .unwrap()
            .as_bool()
            .unwrap()
    );

    // sniff.TLS.ports & sniff.QUIC.ports
    let sniff = sniffer.get("sniff").unwrap();
    let tls = sniff.get("TLS").unwrap();
    let tls_ports = tls.get("ports").unwrap().as_sequence().unwrap();
    assert_eq!(tls_ports[0].as_u64().unwrap(), 443);
    let quic = sniff.get("QUIC").unwrap();
    let quic_ports = quic.get("ports").unwrap().as_sequence().unwrap();
    assert_eq!(quic_ports[0].as_u64().unwrap(), 443);

    // skip-domain is omitted when empty
    assert!(sniffer.get("skip-domain").is_none());
}

#[test]
fn test_generated_config_includes_dns_defaults() {
    let input = PipelineInput {
        request: simple_request(),
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    assert!(yaml.get("ipv6").unwrap().as_bool().unwrap());

    let tun = yaml.get("tun").expect("should have tun section");
    assert!(tun.get("enable").unwrap().as_bool().unwrap());
    assert_eq!(tun.get("stack").unwrap().as_str().unwrap(), "mixed");
    assert!(tun.get("auto-route").unwrap().as_bool().unwrap());
    assert!(tun.get("auto-detect-interface").unwrap().as_bool().unwrap());
    assert!(tun.get("strict-route").unwrap().as_bool().unwrap());
    assert_eq!(
        tun.get("inet6-address")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["fdfe:dcba:9877::1/126"]
    );
    assert_eq!(
        tun.get("dns-hijack")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["any:53", "tcp://any:53"]
    );

    let dns = yaml.get("dns").expect("should have dns section");
    assert!(dns.get("enable").unwrap().as_bool().unwrap());
    assert_eq!(
        dns.get("listen").unwrap().as_str().unwrap(),
        "127.0.0.1:1053"
    );
    assert!(dns.get("ipv6").unwrap().as_bool().unwrap());
    assert!(dns.get("fake-ip-range6").is_none());
    assert!(!dns.get("use-hosts").unwrap().as_bool().unwrap());
    assert_eq!(
        dns.get("enhanced-mode").unwrap().as_str().unwrap(),
        "fake-ip"
    );
    assert_eq!(
        dns.get("fake-ip-range").unwrap().as_str().unwrap(),
        "198.18.0.1/16"
    );
    assert_eq!(
        dns.get("fake-ip-filter-mode").unwrap().as_str().unwrap(),
        "rule"
    );

    let default_ns = dns
        .get("default-nameserver")
        .unwrap()
        .as_sequence()
        .unwrap();
    assert_eq!(default_ns.len(), 2);
    assert_eq!(default_ns[0].as_str().unwrap(), "tls://223.5.5.5:853");

    for key in ["proxy-server-nameserver", "direct-nameserver"] {
        let servers = dns.get(key).unwrap().as_sequence().unwrap();
        assert_eq!(servers, default_ns);
    }

    let ns = dns.get("nameserver").unwrap().as_sequence().unwrap();
    assert_eq!(ns.len(), 4);
    assert!(ns.iter().any(|v| v.as_str().unwrap().contains("1.1.1.1")));
    assert!(ns.iter().any(|v| v.as_str().unwrap().contains("8.8.8.8")));
    assert!(ns.iter().all(|v| v.as_str().unwrap().ends_with("#Proxy")));

    let filter = dns.get("fake-ip-filter").unwrap().as_sequence().unwrap();
    assert!(
        filter
            .iter()
            .any(|v| v.as_str() == Some("DOMAIN-SUFFIX,lan,real-ip"))
    );
    assert_eq!(filter.last().unwrap().as_str(), Some("MATCH,real-ip"));
}

#[test]
fn test_fake_ip_filter_follows_domain_rule_policies() {
    let mut request = simple_request();
    request.rule_sets = vec![
        RuleSetSource {
            source: "geosite:google".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: false,
        },
        RuleSetSource {
            source: "geosite:cn".into(),
            policy: "DIRECT".into(),
            behavior: RuleBehavior::Domain,
            inline: false,
        },
        RuleSetSource {
            source: "geoip:cn".into(),
            policy: "DIRECT".into(),
            behavior: RuleBehavior::IpCidr,
            inline: false,
        },
        RuleSetSource {
            source: "https://example.com/ads.yaml".into(),
            policy: "REJECT".into(),
            behavior: RuleBehavior::Classical,
            inline: false,
        },
    ];
    request.final_policy = "Proxy".into();

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let filter: Vec<&str> = yaml["dns"]["fake-ip-filter"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();

    assert!(filter.contains(&"RULE-SET,geosite-google,fake-ip"));
    assert!(filter.contains(&"RULE-SET,geosite-cn,real-ip"));
    assert!(filter.contains(&"RULE-SET,https-example-com-ads-yaml,fake-ip"));
    assert!(
        !filter.iter().any(|rule| rule.contains("geoip-cn")),
        "IP-CIDR providers cannot classify DNS questions"
    );
    assert_eq!(filter.last().copied(), Some("MATCH,fake-ip"));
}

#[test]
fn test_default_anti_leak_rules_and_yaml_udp_defaults() {
    let mut request = simple_request();
    request.rule_sets = vec![
        RuleSetSource {
            source: "geosite:cn".into(),
            policy: "DIRECT".into(),
            behavior: RuleBehavior::Domain,
            inline: false,
        },
        RuleSetSource {
            source: "geosite:google".into(),
            policy: "Proxy".into(),
            behavior: RuleBehavior::Domain,
            inline: false,
        },
    ];
    request.final_policy = "DIRECT".into();

    let yaml_sub = r#"
proxies:
  - name: "yaml-ss-default-udp"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: "yaml-trojan-no-udp"
    type: trojan
    server: trojan.example.com
    port: 443
    password: secret
    udp: false
"#;

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![yaml_sub.to_string()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    // YAML proxies default missing udp to true, while preserving explicit udp: false
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies[0].get("udp").unwrap().as_bool(), Some(true));
    assert_eq!(proxies[1].get("udp").unwrap().as_bool(), Some(false));

    // Built-in STUN policy group defaults to Proxy, offers REJECT-DROP and DIRECT,
    // and is not referenced back by Proxy (avoiding circular group references).
    let groups = yaml.get("proxy-groups").unwrap().as_sequence().unwrap();
    let stun_group = groups
        .iter()
        .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("STUN"))
        .expect("should emit built-in STUN policy group");
    assert_eq!(stun_group.get("type").unwrap().as_str(), Some("select"));
    let stun_proxies: Vec<&str> = stun_group
        .get("proxies")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(stun_proxies, vec!["Proxy", "REJECT-DROP", "DIRECT"]);

    let proxy_group = groups
        .iter()
        .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("Proxy"))
        .unwrap();
    let proxy_members: Vec<&str> = proxy_group
        .get("proxies")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!proxy_members.contains(&"STUN"));

    // fake-ip-filter pins STUN domains to fake-ip
    let filter: Vec<&str> = yaml["dns"]["fake-ip-filter"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(filter.contains(&"DOMAIN-KEYWORD,stun,fake-ip"));

    let rules: Vec<&str> = yaml
        .get("rules")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    assert_eq!(
        &rules[..11],
        &[
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "DST-PORT,3478,STUN",
            "DST-PORT,5349,STUN",
            "AND,((NETWORK,UDP),(DST-PORT,19302)),STUN",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),STUN",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,turn)),STUN",
            "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT-DROP",
            "AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT-DROP",
            "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT-DROP",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),REJECT-DROP",
            "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,turn)),REJECT-DROP",
        ]
    );
    assert_eq!(rules[11], "RULE-SET,geosite-cn,CN");
    assert_eq!(rules[12], "RULE-SET,geosite-google,Google");
    assert_eq!(rules[13], "NETWORK,UDP,REJECT-DROP");
    assert_eq!(rules[14], "MATCH,DIRECT");

    // Backwards-compatible deserialization of requests omitting ipv6 and tun
    let legacy: ConversionRequest = serde_json::from_str(r#"{"clash_options":{}}"#).unwrap();
    assert!(legacy.clash_options.ipv6);
    assert!(legacy.clash_options.tun.is_none());
}

#[test]
fn test_explicit_stun_rule_set_reuses_single_stun_group() {
    let mut request = simple_request();
    request.rule_sets = vec![RuleSetSource {
        source: "geosite:category-stun".into(),
        policy: "REJECT".into(),
        behavior: RuleBehavior::Domain,
        inline: false,
    }];

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let groups = yaml.get("proxy-groups").unwrap().as_sequence().unwrap();

    let stun_groups: Vec<_> = groups
        .iter()
        .filter(|g| {
            g.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.starts_with("STUN"))
        })
        .collect();
    assert_eq!(stun_groups.len(), 1, "should not create duplicate STUN-2");

    let stun_proxies: Vec<&str> = stun_groups[0]
        .get("proxies")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(stun_proxies[0], "REJECT");
    assert!(stun_proxies.contains(&"Proxy"));
    assert!(stun_proxies.contains(&"REJECT-DROP"));
    assert!(stun_proxies.contains(&"DIRECT"));
}

#[test]
fn test_redir_host_mode_omits_fake_ip_configuration() {
    let mut request = simple_request();
    request.clash_options.dns = Some(DnsConfig {
        enhanced_mode: DnsMode::RedirHost,
        ..Default::default()
    });

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let dns = &yaml["dns"];

    assert_eq!(dns["enhanced-mode"].as_str(), Some("redir-host"));
    assert!(dns.get("fake-ip-range").is_none());
    assert!(dns.get("fake-ip-range6").is_none());
    assert!(dns.get("fake-ip-filter-mode").is_none());
    assert!(dns.get("fake-ip-filter").is_none());
    assert!(dns.get("proxy-server-nameserver").is_some());
    assert!(dns.get("direct-nameserver").is_some());
}

// ---------------------------------------------------------------------------
// Security / resource-exhaustion tests
// ---------------------------------------------------------------------------

#[test]
fn test_decode_rejects_oversized_encoded_q() {
    let oversized = "A".repeat(MAX_ENCODED_Q_LEN + 1);
    let result = decode_request(&oversized);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("too large"),
        "error should mention size limit: {err}"
    );
}

#[test]
fn test_decode_rejects_decompression_bomb() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    // Build a JSON payload larger than MAX_DECOMPRESSED_Q_LEN.
    // Use a long repeated subscription URL so the JSON itself is large but
    // compresses very well (fitting within MAX_ENCODED_Q_LEN).
    let padding = "x".repeat(MAX_DECOMPRESSED_Q_LEN);
    let big_json = format!(
        r#"{{"target":"clash","subscriptions":["{}"],"rule_sets":[],"final_policy":"DIRECT","proxy_groups":[],"clash_options":{{}}}}"#,
        padding
    );
    assert!(big_json.len() > MAX_DECOMPRESSED_Q_LEN);

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(big_json.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    let encoded = base64::Engine::encode(&URL_SAFE_NO_PAD, &compressed);

    // The compressed form should be small enough to pass the encoded-length check
    assert!(
        encoded.len() <= MAX_ENCODED_Q_LEN,
        "test setup: compressed payload should fit within encoded limit"
    );

    let result = decode_request(&encoded);
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("too large"),
        "error should mention decompressed size limit: {err}"
    );
}

#[test]
fn test_decode_normal_request_still_works() {
    // Sanity check: a normal-sized request must still decode fine
    let req = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            };
            50
        ],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };
    let encoded = encode_request(&req).unwrap();
    let decoded = decode_request(&encoded).unwrap();
    assert_eq!(decoded.rule_sets.len(), 50);
}

// ---------------------------------------------------------------------------
// Regression tests for generator, pipeline, collisions, custom groups
// ---------------------------------------------------------------------------

#[test]
fn test_custom_proxy_group_without_proxy_name_updates_dns_fake_ip_and_service_groups() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Main".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Main".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "geosite:cn".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "geosite:apple".into(),
                policy: "GROUP".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
        ],
        final_policy: "Main".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    // DNS nameservers must reference #Main, never non-existent #Proxy
    let dns = yaml.get("dns").unwrap();
    let nameserver = dns.get("nameserver").unwrap().as_sequence().unwrap();
    for entry in nameserver {
        let s = entry.as_str().unwrap();
        assert!(!s.contains("#Proxy"), "unexpected hardcoded #Proxy in {s}");
        assert!(s.ends_with("#Main"), "expected #Main in {s}");
    }

    // fake-ip-filter must route geosite-google (policy "Main") to fake-ip and geosite-cn to real-ip
    let filter = dns.get("fake-ip-filter").unwrap().as_sequence().unwrap();
    assert!(
        filter
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,geosite-google,fake-ip"))
    );
    assert!(
        filter
            .iter()
            .any(|v| v.as_str() == Some("RULE-SET,geosite-cn,real-ip"))
    );
    assert!(filter.iter().any(|v| v.as_str() == Some("MATCH,fake-ip")));

    // Auto-created Apple service group must reference Main, not non-existent Proxy
    let groups = yaml.get("proxy-groups").unwrap().as_sequence().unwrap();
    let apple = groups
        .iter()
        .find(|g| g.get("name").and_then(|v| v.as_str()) == Some("Apple"))
        .unwrap();
    let apple_proxies: Vec<&str> = apple
        .get("proxies")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(apple_proxies.contains(&"Main"));
    assert!(!apple_proxies.contains(&"Proxy"));
}

#[test]
fn test_empty_proxy_group_falls_back_to_direct() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Japan".into(),
            group_type: ProxyGroupType::UrlTest,
            filter: Some("^JP-".into()),
            extra_proxies: vec![],
            url: Some("http://www.gstatic.com/generate_204".into()),
            interval: Some(300),
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let groups = yaml.get("proxy-groups").unwrap().as_sequence().unwrap();
    let japan_proxies = groups[0].get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(japan_proxies.len(), 1);
    assert_eq!(japan_proxies[0].as_str(), Some("DIRECT"));
}

#[test]
fn test_provider_and_group_name_collisions_are_disambiguated() {
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec!["https://example.com/sub".into()],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
            policy_only: false,
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:apple".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "https://example.com/Apple.list".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::Classical,
                inline: false,
            },
            RuleSetSource {
                source: "https://example.com/a/rules.yaml".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
            RuleSetSource {
                source: "https://example.com/b/rules.yaml".into(),
                policy: "DIRECT".into(),
                behavior: RuleBehavior::Domain,
                inline: false,
            },
        ],
        final_policy: "Proxy".into(),
        clash_options: ClashOptions::default(),
        tailscale_outbounds: Vec::new(),
        ..Default::default()
    };

    let output = convert(PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![],
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    // Both URL providers should coexist without overwriting each other
    let providers = yaml.get("rule-providers").unwrap().as_mapping().unwrap();
    assert_eq!(providers.len(), 4);

    // Same names with different policies should produce distinct proxy-groups
    let group_names: Vec<&str> = yaml
        .get("proxy-groups")
        .unwrap()
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(|g| g.get("name").and_then(|v| v.as_str()))
        .collect();
    for name in ["Apple", "Apple-2", "rules", "rules-2"] {
        assert!(group_names.contains(&name), "{name} not in {group_names:?}");
    }
}

#[test]
fn test_all_invalid_subscriptions_returns_error() {
    let input = PipelineInput {
        request: simple_request(),
        subscription_contents: vec!["not a valid subscription at all!!!".into()],
        rule_set_contents: vec![],
    };
    assert!(convert(input).is_err());
}

#[test]
fn test_missing_inline_content_falls_back_to_http_provider() {
    let mut req = simple_request();
    req.rule_sets = vec![RuleSetSource {
        source: "geosite:category-ads".into(),
        policy: "REJECT".into(),
        behavior: RuleBehavior::Domain,
        inline: true,
    }];
    let output = convert(PipelineInput {
        request: req,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![], // intentionally missing
    })
    .unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let provider = &yaml["rule-providers"]["geosite-category-ads"];
    assert_eq!(provider["type"].as_str(), Some("http"));
    assert_eq!(provider["format"].as_str(), Some("yaml"));
    assert!(
        provider["url"]
            .as_str()
            .unwrap()
            .ends_with("/geosite/category-ads.yaml")
    );
}

#[test]
fn test_removed_rule_shorthands_are_rejected() {
    for source in [
        "Clash:Apple",
        "Surge:GlobalMedia",
        "Loon:Apple",
        "QuantumultX:OpenAI",
        "Shadowrocket:GlobalMedia",
        "AdGuard:Advertising",
    ] {
        for inline in [false, true] {
            let mut request = simple_request();
            request.rule_sets.push(RuleSetSource {
                source: source.into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Classical,
                inline,
            });
            let err = convert(PipelineInput {
                request,
                // Rules are checked first, so the unreadable subscription is not what fails.
                subscription_contents: vec!["not a valid subscription at all!!!".into()],
                rule_set_contents: vec![],
            })
            .unwrap_err();
            assert!(
                matches!(err, SsconvError::InvalidRule(_)),
                "{source}: {err}"
            );
            let message = err.to_string();
            for hint in [
                source,
                "geosite:<name>",
                "geoip:<name>",
                "asn:<id>",
                "https://",
            ] {
                assert!(message.contains(hint), "{hint} not in {message}");
            }
        }
    }
}

#[test]
fn test_vmess_and_ss_plugin_yaml_output() {
    let vmess_json = serde_json::json!({
        "v": "2", "ps": "VMess-SNI", "add": "vm.example.com",
        "port": 443, "id": "a3482e88-686a-4a58-8126-99c9df64b7bf",
        "aid": 0, "net": "ws", "host": "", "path": "/ws", "tls": "tls",
        "sni": "tls.example.com"
    });
    let vmess_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_json.to_string().as_bytes(),
    );
    let sub = format!(
        "vmess://{vmess_b64}\nss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Plugin\n"
    );
    let output = convert_sub(&sub);
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();

    // VMess emits servername (not sni) and omits empty Host header
    let vmess = &proxies[0];
    assert!(vmess.get("sni").is_none());
    assert_eq!(
        vmess.get("servername").and_then(|v| v.as_str()),
        Some("tls.example.com")
    );
    let ws = vmess.get("ws-opts").unwrap();
    assert!(ws.get("headers").is_none());

    // SS emits plugin: obfs and plugin-opts as YAML mapping
    let ss = &proxies[1];
    assert_eq!(ss.get("plugin").and_then(|v| v.as_str()), Some("obfs"));
    let opts = ss.get("plugin-opts").unwrap().as_mapping().unwrap();
    assert_eq!(
        opts.get(serde_yaml::Value::String("mode".into()))
            .and_then(|v| v.as_str()),
        Some("http")
    );
    assert_eq!(
        opts.get(serde_yaml::Value::String("host".into()))
            .and_then(|v| v.as_str()),
        Some("cdn.example.com")
    );
}
