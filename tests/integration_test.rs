use ssconv_core::model::*;
use ssconv_core::pipeline::{PipelineInput, convert};
use ssconv_core::request::{ConversionRequest, OutputTarget, decode_request, encode_request};

/// Build a sample subscription content with SS and Trojan links.
fn sample_subscription() -> String {
    r#"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.example.com:8388#SS-Server
trojan://mypassword@server2.example.com:443?sni=example.com#Trojan-Server"#
        .to_string()
}

/// Build a sample domain rule-set in YAML format.
fn sample_rule_set() -> String {
    r#"payload:
  - google.com
  - youtube.com
  - gmail.com"#
        .to_string()
}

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
            },
            ProxyGroupConfig {
                name: "Auto".into(),
                group_type: ProxyGroupType::UrlTest,
                filter: None,
                extra_proxies: Vec::new(),
                url: Some("http://www.gstatic.com/generate_204".into()),
                interval: Some(300),
                tolerance: None,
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

    // Verify it's valid YAML
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).expect("output should be valid YAML");

    // Verify proxies section
    let proxies = yaml.get("proxies").expect("should have proxies");
    let proxies = proxies.as_sequence().unwrap();
    assert_eq!(proxies.len(), 2);

    let first = &proxies[0];
    assert_eq!(first.get("name").unwrap().as_str().unwrap(), "SS-Server");
    assert_eq!(first.get("type").unwrap().as_str().unwrap(), "ss");

    let second = &proxies[1];
    assert_eq!(second.get("name").unwrap().as_str().unwrap(), "Trojan-Server");
    assert_eq!(second.get("type").unwrap().as_str().unwrap(), "trojan");

    // Verify proxy-groups
    let groups = yaml.get("proxy-groups").expect("should have proxy-groups");
    let groups = groups.as_sequence().unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].get("name").unwrap().as_str().unwrap(), "Proxy");
    assert_eq!(groups[1].get("name").unwrap().as_str().unwrap(), "Auto");

    // Verify rules (inline rules + MATCH)
    let rules = yaml.get("rules").expect("should have rules");
    let rules = rules.as_sequence().unwrap();
    assert!(rules.len() >= 4); // 3 domain rules + MATCH
    let last = rules.last().unwrap().as_str().unwrap();
    assert_eq!(last, "MATCH,Proxy");

    // Verify basic settings
    assert_eq!(yaml.get("mixed-port").unwrap().as_u64().unwrap(), 7890);
    assert_eq!(yaml.get("mode").unwrap().as_str().unwrap(), "rule");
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
        }],
        rule_sets: vec![
            RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: false, // rule-provider mode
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
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sample_subscription()],
        rule_set_contents: vec![], // no inline content needed
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();

    // Should have rule-providers section
    let providers = yaml.get("rule-providers").expect("should have rule-providers");
    let providers = providers.as_mapping().unwrap();
    assert_eq!(providers.len(), 2);

    // Should have RULE-SET entries in rules
    let rules = yaml.get("rules").unwrap().as_sequence().unwrap();
    assert!(rules.iter().any(|r| r.as_str().unwrap().starts_with("RULE-SET,")));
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
    };

    let encoded = encode_request(&request).unwrap();

    // The encoded value should be a single string that fits in a URL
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
    // Even with no proxy nodes, should generate a valid config
    let request = ConversionRequest {
        target: OutputTarget::Clash,
        subscriptions: vec![],
        proxy_groups: vec![ProxyGroupConfig {
            name: "Proxy".into(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: vec!["DIRECT".into()],
            url: None,
            interval: None,
            tolerance: None,
        }],
        rule_sets: vec![],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
    };

    let input = PipelineInput {
        request,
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
        "v": "2",
        "ps": "VMess-WS",
        "add": "vmess.example.com",
        "port": "443",
        "id": "a3482e88-686a-4a58-8126-99c9df64b7bf",
        "aid": "0",
        "net": "ws",
        "type": "none",
        "host": "vmess.example.com",
        "path": "/ws",
        "tls": "tls"
    });
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vmess_json.to_string().as_bytes(),
    );
    let sub_content = format!("vmess://{encoded}");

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
        }],
        rule_sets: vec![],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![sub_content],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 1);
    let proxy = &proxies[0];
    assert_eq!(proxy.get("type").unwrap().as_str().unwrap(), "vmess");
    assert_eq!(proxy.get("uuid").unwrap().as_str().unwrap(), "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!(proxy.get("network").unwrap().as_str().unwrap(), "ws");
    assert!(proxy.get("ws-opts").is_some());
}

#[test]
fn test_clash_yaml_subscription_parsing() {
    let clash_sub = r#"
proxies:
  - name: "clash-ss"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: test123
  - name: "clash-trojan"
    type: trojan
    server: trojan.example.com
    port: 443
    password: trojanpass
    sni: trojan.example.com
"#;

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
        }],
        rule_sets: vec![],
        final_policy: "DIRECT".into(),
        clash_options: ClashOptions::default(),
    };

    let input = PipelineInput {
        request,
        subscription_contents: vec![clash_sub.to_string()],
        rule_set_contents: vec![],
    };

    let output = convert(input).unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&output).unwrap();
    let proxies = yaml.get("proxies").unwrap().as_sequence().unwrap();
    assert_eq!(proxies.len(), 2);
    assert_eq!(proxies[0].get("name").unwrap().as_str().unwrap(), "clash-ss");
    assert_eq!(proxies[1].get("name").unwrap().as_str().unwrap(), "clash-trojan");
}
