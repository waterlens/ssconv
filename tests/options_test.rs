//! End-to-end tests for `ipv6_mode` and `reality_mlkem`, written from the feature spec rather than
//! from the implementation.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use serde_yaml::{Mapping, Value};
use ssconv_core::error::SsconvError;
use ssconv_core::model::*;
use ssconv_core::pipeline::{PipelineInput, convert};
use ssconv_core::request::{
    ConversionRequest, decode_request, encode_request, parse_from_query_pairs,
};
use std::io::Write;
use std::process::{Command, Output};

const SS_LINK: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.example.com:8388#SS-Server";
const REALITY_LINK: &str = "vless://uuid@reality.example.com:443?security=reality&sni=example.org&fp=chrome&pbk=PUBKEY&sid=ab12&spx=%2Fx&type=tcp#Reality";

const IPV6_REJECT: &str = "IP-CIDR6,::/0,REJECT,no-resolve";
const MLKEM_KEY: &str = "support-x25519mlkem768";

const MODES: [Ipv6Mode; 3] = [
    Ipv6Mode::RuleBased,
    Ipv6Mode::StrictBlock,
    Ipv6Mode::Unrestricted,
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A request as an API client would write it, so that omitted fields get their serde defaults.
fn request(clash_options: serde_json::Value) -> ConversionRequest {
    serde_json::from_value(json!({
        "subscriptions": [SS_LINK],
        "clash_options": clash_options,
    }))
    .unwrap()
}

#[track_caller]
fn convert_text(request: ConversionRequest, subscription: &str) -> String {
    convert(PipelineInput {
        request,
        subscription_contents: vec![subscription.to_string()],
        rule_set_contents: vec![],
    })
    .unwrap()
}

#[track_caller]
fn generate(request: ConversionRequest, subscription: &str) -> Value {
    serde_yaml::from_str(&convert_text(request, subscription)).unwrap()
}

fn rules(config: &Value) -> Vec<&str> {
    config["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|rule| rule.as_str().unwrap())
        .collect()
}

fn keys(mapping: &Mapping) -> Vec<&str> {
    mapping.keys().map(|key| key.as_str().unwrap()).collect()
}

/// Run the built binary; `args` never need the network.
fn ssconv(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ssconv"))
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

/// `ssconv convert` for one subscription, with a private cache directory.
fn cli_convert(subscription: &str, args: &[&str]) -> Output {
    let cache = tempfile::tempdir().unwrap();
    let cache = cache.path().to_str().unwrap();
    let mut all = vec!["convert", "--sub", subscription, "--cache-dir", cache];
    all.extend(args);
    ssconv(&all)
}

fn query(options: &[(&str, &str)]) -> Vec<(String, String)> {
    [("sub", REALITY_LINK)]
        .iter()
        .chain(options)
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// IPv6 modes
// ---------------------------------------------------------------------------

/// What the mode decides, taken out of a config; the rest must not depend on the mode.
#[track_caller]
fn without_ipv6_mode(mut config: Value) -> String {
    let dns = config["dns"].as_mapping_mut().unwrap();
    assert!(dns.shift_remove("ipv6").is_some());
    dns.shift_remove("fake-ip-range6");
    config["rules"]
        .as_sequence_mut()
        .unwrap()
        .retain(|rule| rule.as_str() != Some(IPV6_REJECT));
    // As text, so that the order counts too.
    serde_yaml::to_string(&config).unwrap()
}

#[test]
fn test_dns_for_every_mode_and_request() {
    assert_eq!(DEFAULT_FAKE_IP_RANGE6, "2001:2::1/64");

    let tailscale = [
        json!([]),
        json!([{"name": "home", "cidrs": ["fd00:1::/64"]}]),
    ];
    // (requested value, value after trimming, with a blank one counting as not set)
    let ranges = [
        (None, None),
        (Some("  "), None),
        (Some(" 2001:db8::1/96 "), Some("2001:db8::1/96")),
    ];
    for enhanced_mode in ["fake-ip", "redir-host"] {
        for outbounds in &tailscale {
            for top_ipv6 in [None, Some(true), Some(false)] {
                for dns_ipv6 in [None, Some(true), Some(false)] {
                    for (range, set_range) in ranges {
                        let mut dns = json!({"enhanced_mode": enhanced_mode});
                        if let Some(ipv6) = dns_ipv6 {
                            dns["ipv6"] = json!(ipv6);
                        }
                        if let Some(range) = range {
                            dns["fake_ip_range6"] = json!(range);
                        }
                        let mut options = json!({"dns": dns});
                        if let Some(ipv6) = top_ipv6 {
                            options["ipv6"] = json!(ipv6);
                        }

                        let mut rest = Vec::new();
                        for mode in MODES {
                            options["ipv6_mode"] = json!(mode.as_str());
                            let case = format!("{options}, tailscale {outbounds}");
                            let (expected_ipv6, expected_range) = match mode {
                                Ipv6Mode::RuleBased => (dns_ipv6 != Some(false), set_range),
                                Ipv6Mode::StrictBlock => (false, None),
                                Ipv6Mode::Unrestricted => (
                                    top_ipv6 != Some(false),
                                    Some(set_range.unwrap_or("2001:2::1/64")),
                                ),
                            };
                            let expected_range =
                                expected_range.filter(|_| enhanced_mode == "fake-ip");

                            let mut request = request(options.clone());
                            request.tailscale_outbounds =
                                serde_json::from_value(outbounds.clone()).unwrap();
                            let config = generate(request, SS_LINK);

                            let dns = config["dns"].as_mapping().unwrap();
                            assert_eq!(dns["ipv6"].as_bool(), Some(expected_ipv6), "{case}");
                            assert_eq!(
                                dns.get("fake-ip-range6").map(|v| v.as_str().unwrap()),
                                expected_range,
                                "{case}"
                            );
                            if expected_range.is_some() {
                                let keys = keys(dns);
                                let at = keys.iter().position(|k| *k == "fake-ip-range").unwrap();
                                assert_eq!(keys[at + 1], "fake-ip-range6", "{case}");
                            }
                            assert_eq!(
                                config["ipv6"].as_bool(),
                                Some(top_ipv6 != Some(false)),
                                "{case}"
                            );
                            assert_eq!(
                                config["tun"]["inet6-address"],
                                Value::from(vec!["fdfe:dcba:9877::1/126"]),
                                "{case}"
                            );
                            rest.push((case, without_ipv6_mode(config)));
                        }
                        for (case, other) in &rest[1..] {
                            assert_eq!(other, &rest[0].1, "{case}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn test_full_rule_list_for_every_mode() {
    const STUN_RULES: [&str; 10] = [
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
    ];
    const TAILSCALE_RULES: [&str; 5] = [
        "DOMAIN-SUFFIX,home.lan,Tailscale",
        "IP-CIDR6,fd00:1::/64,Tailscale,no-resolve",
        "DOMAIN-SUFFIX,ts.net,Tailscale",
        "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
        "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
    ];

    for mode in MODES {
        for dns_mode in ["fake-ip", "redir-host"] {
            for with_tailscale in [false, true] {
                let mut request = request(json!({
                    "ipv6_mode": mode.as_str(),
                    "dns": {"enhanced_mode": dns_mode},
                }));
                request.rule_sets = serde_json::from_value(json!([
                    {"source": "geosite:google", "policy": "Proxy", "behavior": "domain"},
                    {"source": "geoip:cn", "policy": "DIRECT", "behavior": "ipcidr"},
                ]))
                .unwrap();
                request.final_policy = "Proxy".into();
                if with_tailscale {
                    request.tailscale_outbounds = serde_json::from_value(json!([
                        {"name": "home", "domains": ["home.lan"], "cidrs": ["fd00:1::/64"]},
                    ]))
                    .unwrap();
                }

                let mut expected = vec!["IP-CIDR6,::1/128,DIRECT,no-resolve"];
                if with_tailscale {
                    expected.extend(TAILSCALE_RULES);
                }
                if mode == Ipv6Mode::StrictBlock {
                    expected.push(IPV6_REJECT);
                }
                expected.extend(STUN_RULES);
                expected.extend([
                    "RULE-SET,geosite-google,Google",
                    "RULE-SET,geoip-cn,CN",
                    "NETWORK,UDP,REJECT-DROP",
                    "MATCH,Proxy",
                ]);
                assert_eq!(
                    rules(&generate(request, SS_LINK)),
                    expected,
                    "{mode:?}, {dns_mode}, tailscale {with_tailscale}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// REALITY
// ---------------------------------------------------------------------------

fn clash_yaml_node(reality_opts: &str) -> String {
    format!(
        "proxies: [{{name: Reality, type: vless, server: reality.example.com, port: 443, uuid: u, \
         network: tcp, tls: true, reality-opts: {{public-key: PUBKEY, short-id: ab12, \
         spider-x: /x{reality_opts}}}}}]"
    )
}

fn link_with(parameters: &str) -> String {
    REALITY_LINK.replace("&type=tcp", &format!("&type=tcp{parameters}"))
}

#[test]
fn test_reality_key_follows_the_node_then_the_option() {
    // (subscription, the node's explicit value)
    let mut cases = vec![
        (clash_yaml_node(""), None),
        (
            clash_yaml_node(", support-x25519mlkem768: true"),
            Some(true),
        ),
        (
            clash_yaml_node(", support-x25519mlkem768: false"),
            Some(false),
        ),
        (link_with(""), None),
        // Xray's ML-DSA verification key is another feature.
        (link_with("&pqv=1"), None),
        (link_with("&pqv=false"), None),
        (link_with("&pqv=AbCd&support-x25519mlkem768=0"), Some(false)),
    ];
    for name in ["support-x25519mlkem768", "support_x25519mlkem768"] {
        for (value, explicit) in [
            ("1", Some(true)),
            ("true", Some(true)),
            ("TRUE", Some(true)),
            ("0", Some(false)),
            ("false", Some(false)),
            ("False", Some(false)),
            ("", None),
            ("yes", None),
            ("2", None),
        ] {
            cases.push((link_with(&format!("&{name}={value}")), explicit));
        }
    }

    for (subscription, explicit) in cases {
        for reality_mlkem in [None, Some(true), Some(false)] {
            let options = match reality_mlkem {
                Some(value) => json!({"reality_mlkem": value}),
                None => json!({}),
            };
            let case = format!("{options}: {subscription}");
            let config = generate(request(options), &subscription);

            let mut expected = vec![
                ("public-key", Value::from("PUBKEY")),
                ("short-id", Value::from("ab12")),
                ("spider-x", Value::from("/x")),
            ];
            let value = explicit.or((reality_mlkem != Some(false)).then_some(true));
            expected.extend(value.map(|value| (MLKEM_KEY, Value::from(value))));
            let actual: Vec<(&str, Value)> = config["proxies"][0]["reality-opts"]
                .as_mapping()
                .unwrap()
                .iter()
                .map(|(key, value)| (key.as_str().unwrap(), value.clone()))
                .collect();
            assert_eq!(actual, expected, "{case}");
        }
    }
}

#[test]
fn test_only_reality_nodes_get_the_key() {
    let links = [
        SS_LINK,
        "trojan://pass@trojan.example.com:443?sni=example.com#Trojan",
        "hysteria2://pass@hy2.example.com:443#HY2",
        "tuic://uuid:pass@tuic.example.com:443#TUIC",
        "vless://uuid@plain.example.com:80?type=tcp#VLESS-Plain",
        // An explicit value has nowhere to go without REALITY.
        "vless://uuid@tls.example.com:443?security=tls&type=ws&support-x25519mlkem768=1#VLESS-TLS",
    ]
    .join("\n");
    let yaml = "
proxies:
  - {name: a, type: vless, server: a.example.com, port: 443, uuid: u, network: tcp, tls: true}
  - {name: b, type: vmess, server: b.example.com, port: 443, uuid: u, alterId: 0, cipher: auto, tls: true}
  - {name: c, type: trojan, server: c.example.com, port: 443, password: p, sni: example.com}
  - {name: d, type: anytls, server: d.example.com, port: 443, password: p}
";
    for (subscription, count) in [(links.as_str(), 6), (yaml, 4)] {
        let with = convert_text(request(json!({"reality_mlkem": true})), subscription);
        assert!(!with.contains("x25519mlkem768"), "{with}");
        assert!(!with.contains("reality-opts"), "{with}");
        let config: Value = serde_yaml::from_str(&with).unwrap();
        assert_eq!(config["proxies"].as_sequence().unwrap().len(), count);
        let without = convert_text(request(json!({"reality_mlkem": false})), subscription);
        assert_eq!(with, without);
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

#[test]
fn test_mode_names() {
    for (mode, name) in MODES
        .into_iter()
        .zip(["rule-based", "strict-block", "unrestricted"])
    {
        assert_eq!(mode.as_str(), name);
        assert_eq!(name.parse(), Ok(mode));
        assert_eq!(serde_json::to_value(mode).unwrap(), json!(name));
    }
    let defaults = ClashOptions::default();
    assert_eq!(defaults.ipv6_mode, Ipv6Mode::RuleBased);
    assert!(defaults.reality_mlkem);
    assert_eq!(request(json!({})).clash_options, defaults);
}

#[test]
fn test_every_entry_point_gives_the_same_config() {
    struct Case {
        query: &'static [(&'static str, &'static str)],
        cli: &'static [&'static str],
        expected: (Ipv6Mode, bool, DnsMode),
    }
    let cases = [
        Case {
            query: &[],
            cli: &[],
            expected: (Ipv6Mode::RuleBased, true, DnsMode::FakeIp),
        },
        // The defaults, written out
        Case {
            query: &[
                ("ipv6_mode", "rule-based"),
                ("reality_mlkem", "true"),
                ("dns", "fake-ip"),
            ],
            cli: &[
                "--ipv6-mode",
                "rule-based",
                "--reality-mlkem",
                "true",
                "--dns-mode",
                "fake-ip",
            ],
            expected: (Ipv6Mode::RuleBased, true, DnsMode::FakeIp),
        },
        Case {
            query: &[("ipv6_mode", "strict-block"), ("reality_mlkem", "false")],
            cli: &["--ipv6-mode", "strict-block", "--reality-mlkem", "false"],
            expected: (Ipv6Mode::StrictBlock, false, DnsMode::FakeIp),
        },
        Case {
            query: &[("ipv6-mode", "unrestricted"), ("reality-mlkem", "0")],
            cli: &["--ipv6-mode=unrestricted", "--reality-mlkem=false"],
            expected: (Ipv6Mode::Unrestricted, false, DnsMode::FakeIp),
        },
        Case {
            query: &[("ipv6_mode", "unrestricted"), ("dns", "redir-host")],
            cli: &["--ipv6-mode", "unrestricted", "--dns-mode", "redir-host"],
            expected: (Ipv6Mode::Unrestricted, true, DnsMode::RedirHost),
        },
    ];
    for Case {
        query: options,
        cli,
        expected: (ipv6_mode, reality_mlkem, enhanced_mode),
    } in cases
    {
        let canonical = ConversionRequest {
            subscriptions: vec![REALITY_LINK.into()],
            clash_options: ClashOptions {
                ipv6_mode,
                reality_mlkem,
                dns: Some(DnsConfig {
                    enhanced_mode,
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let q = encode_request(&canonical).unwrap();
        let expected = convert_text(canonical, REALITY_LINK);

        let from_query = parse_from_query_pairs(&query(options)).unwrap();
        assert_eq!(from_query.clash_options.ipv6_mode, ipv6_mode, "{options:?}");
        assert_eq!(
            from_query.clash_options.reality_mlkem, reality_mlkem,
            "{options:?}"
        );
        assert_eq!(
            convert_text(from_query, REALITY_LINK),
            expected,
            "{options:?}"
        );

        let from_q = parse_from_query_pairs(&[("q".into(), q)]).unwrap();
        assert_eq!(convert_text(from_q, REALITY_LINK), expected, "{options:?}");

        let output = cli_convert(REALITY_LINK, cli);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{cli:?}: {stderr}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected,
            "{cli:?}"
        );
    }
}

#[test]
fn test_query_values() {
    let parse = |options: &[(&str, &str)]| {
        parse_from_query_pairs(&query(options)).map(|request| request.clash_options)
    };

    for (value, expected) in [
        ("true", true),
        ("1", true),
        ("TRUE", true),
        ("false", false),
        ("0", false),
        ("False", false),
        // Blank counts as omitted
        ("", true),
        (" ", true),
    ] {
        for key in ["reality_mlkem", "reality-mlkem"] {
            let options = parse(&[(key, value)]).unwrap();
            assert_eq!(options.reality_mlkem, expected, "{key}={value:?}");
        }
    }

    // The spelling with underscores wins, wherever it stands.
    let mut both = [
        ("ipv6_mode", "strict-block"),
        ("ipv6-mode", "unrestricted"),
        ("reality_mlkem", "false"),
        ("reality-mlkem", "true"),
    ];
    for _ in 0..2 {
        let options = parse(&both).unwrap();
        assert_eq!(options.ipv6_mode, Ipv6Mode::StrictBlock, "{both:?}");
        assert!(!options.reality_mlkem, "{both:?}");
        both.reverse();
    }

    let invalid_modes = ["foo", "", " ", "Strict-Block", "strict_block", "true"]
        .map(|value| (["ipv6_mode", "ipv6-mode"], value));
    let invalid_flags =
        ["maybe", "yes", "2", "null"].map(|value| (["reality_mlkem", "reality-mlkem"], value));
    for (spellings, value) in invalid_modes.into_iter().chain(invalid_flags) {
        for key in spellings {
            match parse(&[(key, value)]) {
                Err(SsconvError::InvalidRequest(message)) => {
                    if key.starts_with("ipv6") {
                        for mode in MODES {
                            assert!(message.contains(mode.as_str()), "{key}={value}: {message}");
                        }
                    }
                }
                other => panic!("{key}={value:?}: expected InvalidRequest, got {other:?}"),
            }
        }
    }
}

#[test]
fn test_encoded_request_keeps_the_options() {
    for ipv6_mode in MODES {
        for reality_mlkem in [true, false] {
            for fake_ip_range6 in [None, Some("2001:db8::1/64".to_string())] {
                let options = ClashOptions {
                    ipv6_mode,
                    reality_mlkem,
                    dns: Some(DnsConfig {
                        fake_ip_range6,
                        ..Default::default()
                    }),
                    ..Default::default()
                };
                // Always written, so that a token does not depend on the defaults of its reader.
                let json = serde_json::to_value(&options).unwrap();
                assert_eq!(json["ipv6_mode"], json!(ipv6_mode.as_str()));
                assert_eq!(json["reality_mlkem"], json!(reality_mlkem));

                let request = ConversionRequest {
                    clash_options: options.clone(),
                    ..Default::default()
                };
                let decoded = decode_request(&encode_request(&request).unwrap()).unwrap();
                assert_eq!(decoded.clash_options, options);
            }
        }
    }
}

/// `q` as v0.4.0 and other clients write it, without the new fields.
#[test]
fn test_old_encoded_request_gets_the_defaults() {
    let encode = |payload: serde_json::Value| {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(payload.to_string().as_bytes()).unwrap();
        URL_SAFE_NO_PAD.encode(encoder.finish().unwrap())
    };
    let old_options = json!({
        "mixed_port": 7890,
        "allow_lan": false,
        "ipv6": true,
        "log_level": "info",
        "external_controller": "127.0.0.1:9090",
    });
    let decoded = decode_request(&encode(json!({
        "target": "clash",
        "subscriptions": [REALITY_LINK],
        "final_policy": "DIRECT",
        "clash_options": old_options,
    })))
    .unwrap();
    assert_eq!(decoded.clash_options, ClashOptions::default());
    assert_eq!(
        convert_text(decoded, REALITY_LINK),
        convert_text(request(json!({})), REALITY_LINK)
    );

    let unknown_mode = encode(json!({"clash_options": {"ipv6_mode": "foo"}}));
    assert!(decode_request(&unknown_mode).is_err());
}

#[test]
fn test_cli_rejects_invalid_values() {
    for (args, expected) in [
        (["--ipv6-mode", "foo"], "strict-block"),
        (["--ipv6-mode", ""], "strict-block"),
        (["--reality-mlkem", "maybe"], "--reality-mlkem"),
    ] {
        let output = cli_convert(SS_LINK, &args);
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Not just an unknown flag
        assert!(stderr.contains("invalid value") || stderr.contains("a value is required"));
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}
