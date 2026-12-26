//! End-to-end tests for Tailscale outbounds, written from the feature spec rather than from the
//! implementation. Every generated config goes through `assert_consistent`, which mirrors what
//! Mihomo checks when it loads one.

use serde_yaml::{Mapping, Value};
use ssconv_core::error::SsconvError;
use ssconv_core::model::*;
use ssconv_core::pipeline::{PipelineInput, convert};
use ssconv_core::request::{
    ConversionRequest, decode_request, encode_request, parse_from_query_pairs,
};
use std::collections::{HashMap, HashSet};
use std::process::{Command, Output};

const SS_LINK: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.example.com:8388#SS-Server";
const TROJAN_LINK: &str =
    "trojan://mypassword@server2.example.com:443?sni=example.com#Trojan-Server";

/// The first built-in rule after the Tailscale rules, unless IPv6 is blocked.
const FIRST_STUN_RULE: &str = "DST-PORT,3478,STUN";
/// With `ipv6_mode: strict-block`, the built-in rule that must directly follow the Tailscale rules.
const IPV6_REJECT: &str = "IP-CIDR6,::/0,REJECT,no-resolve";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn outbound(name: &str) -> TailscaleOutboundConfig {
    TailscaleOutboundConfig {
        name: name.into(),
        ..Default::default()
    }
}

fn routed(name: &str, domains: &[&str], cidrs: &[&str]) -> TailscaleOutboundConfig {
    TailscaleOutboundConfig {
        domains: strings(domains),
        cidrs: strings(cidrs),
        ..outbound(name)
    }
}

fn with_state_dir(name: &str, dir: &str) -> TailscaleOutboundConfig {
    TailscaleOutboundConfig {
        state_dir: Some(dir.into()),
        ..outbound(name)
    }
}

/// The default `Proxy` + `Auto` groups plus the given outbounds.
fn request(outbounds: Vec<TailscaleOutboundConfig>) -> ConversionRequest {
    ConversionRequest {
        subscriptions: vec!["https://example.com/sub".into()],
        final_policy: "Proxy".into(),
        tailscale_outbounds: outbounds,
        ..Default::default()
    }
}

fn proxy_group(name: &str, group_type: ProxyGroupType, extras: &[&str]) -> ProxyGroupConfig {
    ProxyGroupConfig {
        name: name.into(),
        group_type,
        filter: None,
        extra_proxies: strings(extras),
        url: None,
        interval: None,
        tolerance: None,
        policy_only: false,
    }
}

fn rule_set(source: &str, policy: &str, behavior: RuleBehavior) -> RuleSetSource {
    RuleSetSource {
        source: source.into(),
        policy: policy.into(),
        behavior,
        inline: false,
    }
}

fn convert_with(request: ConversionRequest, links: &[&str]) -> Result<String, SsconvError> {
    convert(PipelineInput {
        request,
        subscription_contents: vec![links.join("\n")],
        rule_set_contents: vec![],
    })
}

/// Convert with two subscription nodes and check the result the way Mihomo would.
#[track_caller]
fn generate(request: ConversionRequest) -> Config {
    generate_from(request, &[SS_LINK, TROJAN_LINK])
}

#[track_caller]
fn generate_from(request: ConversionRequest, links: &[&str]) -> Config {
    let config = Config::parse(&convert_with(request, links).unwrap());
    config.assert_consistent();
    config
}

struct Config(Value);

impl Config {
    #[track_caller]
    fn parse(yaml: &str) -> Self {
        Self(serde_yaml::from_str(yaml).unwrap())
    }

    fn items(&self, section: &str) -> &[Value] {
        self.0[section].as_sequence().unwrap()
    }

    fn names(&self, section: &str) -> Vec<String> {
        self.items(section)
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[track_caller]
    fn named(&self, section: &str, name: &str) -> &Value {
        self.items(section)
            .iter()
            .find(|item| item["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("no '{name}' in {section}: {:?}", self.names(section)))
    }

    #[track_caller]
    fn proxy(&self, name: &str) -> &Value {
        self.named("proxies", name)
    }

    #[track_caller]
    fn members(&self, group: &str) -> Vec<String> {
        string_list(&self.named("proxy-groups", group)["proxies"])
    }

    fn rules(&self) -> Vec<String> {
        string_list(&self.0["rules"])
    }

    /// The rules generated for Tailscale: everything between the loopback and the first STUN rule.
    #[track_caller]
    fn tailscale_rules(&self) -> Vec<String> {
        let rules = self.rules();
        assert_eq!(rules[0], "IP-CIDR6,::1/128,DIRECT,no-resolve");
        let end = rules.iter().position(|r| r == FIRST_STUN_RULE).unwrap();
        rules[1..end].to_vec()
    }

    /// `nameserver-policy` as `(key, value)` pairs, in order.
    #[track_caller]
    fn dns_policy(&self) -> Vec<(String, String)> {
        self.0["dns"]["nameserver-policy"]
            .as_mapping()
            .expect("dns.nameserver-policy should be a mapping")
            .iter()
            .map(|(k, v)| (k.as_str().unwrap().into(), v.as_str().unwrap().into()))
            .collect()
    }

    fn fake_ip_filter(&self) -> Vec<String> {
        string_list(&self.0["dns"]["fake-ip-filter"])
    }

    /// The outbound a host goes to by the first matching domain rule; a group counts as its
    /// default choice.
    #[track_caller]
    fn outbound_by_rule(&self, host: &str) -> String {
        let rules = self.tailscale_rules();
        let rule = rules
            .iter()
            .find(|rule| {
                rule.strip_prefix("DOMAIN-SUFFIX,")
                    .and_then(|rest| rest.split(',').next())
                    .is_some_and(|suffix| is_under(host, suffix))
            })
            .unwrap_or_else(|| panic!("no rule for {host}: {rules:?}"));
        let target = rule_target(rule);
        if self.names("proxy-groups").iter().any(|g| g == target) {
            self.members(target)[0].clone()
        } else {
            target.to_string()
        }
    }

    /// The outbound that resolves a host: the most specific `nameserver-policy` suffix.
    #[track_caller]
    fn outbound_by_dns(&self, host: &str) -> String {
        let (_, server) = self
            .dns_policy()
            .into_iter()
            .filter(|(key, _)| is_under(host, key.strip_prefix("+.").unwrap()))
            .max_by_key(|(key, _)| key.len())
            .unwrap_or_else(|| panic!("no DNS policy for {host}"));
        server.strip_prefix("tailscale://").unwrap().to_string()
    }

    fn state_dirs(&self, names: &[&str]) -> Vec<String> {
        names
            .iter()
            .map(|name| {
                self.proxy(name)["state-dir"]
                    .as_str()
                    .unwrap_or_else(|| panic!("'{name}' has no state-dir"))
                    .to_string()
            })
            .collect()
    }

    /// Mihomo refuses a config with duplicate names, dangling references or a group loop.
    #[track_caller]
    fn assert_consistent(&self) {
        let proxies = self.names("proxies");
        let groups = self.names("proxy-groups");
        let mut known: HashSet<&str> = RESERVED_PROXY_NAMES.iter().copied().collect();
        for name in proxies.iter().chain(&groups) {
            assert!(known.insert(name), "name '{name}' is not unique");
        }

        for group in &groups {
            let members = self.members(group);
            assert!(!members.is_empty(), "group '{group}' is empty");
            for member in &members {
                assert!(
                    known.contains(member.as_str()),
                    "group '{group}' lists unknown '{member}'"
                );
            }
        }

        for rule in self.rules() {
            let target = rule_target(&rule);
            assert!(known.contains(target), "rule '{rule}' has unknown target");
        }

        if self.0["dns"].get("nameserver-policy").is_some() {
            for (key, server) in self.dns_policy() {
                let name = server.strip_prefix("tailscale://").unwrap();
                let is_tailscale = proxies.iter().any(|proxy| proxy == name)
                    && self.proxy(name)["type"].as_str() == Some("tailscale");
                assert!(is_tailscale, "DNS policy {key} uses unknown '{name}'");
            }
        }

        // Repeatedly drop groups whose members are all resolved; whatever is left is in a loop.
        let mut unresolved: HashMap<&str, Vec<String>> = groups
            .iter()
            .map(|group| (group.as_str(), self.members(group)))
            .collect();
        loop {
            let resolved: Vec<&str> = unresolved
                .iter()
                .filter(|(_, members)| !members.iter().any(|m| unresolved.contains_key(&**m)))
                .map(|(group, _)| *group)
                .collect();
            if resolved.is_empty() {
                break;
            }
            unresolved.retain(|group, _| !resolved.contains(group));
        }
        assert!(unresolved.is_empty(), "group loop among {unresolved:?}");
    }
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_sequence()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect()
}

fn rule_target(rule: &str) -> &str {
    let rule = rule.strip_suffix(",no-resolve").unwrap_or(rule);
    rule.rsplit(',').next().unwrap()
}

fn is_under(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn keys(mapping: &Mapping) -> Vec<&str> {
    mapping.keys().map(|key| key.as_str().unwrap()).collect()
}

fn policy(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// One outbound: proxies and groups
// ---------------------------------------------------------------------------

#[test]
fn test_no_outbounds_leaves_no_trace() {
    let yaml = convert_with(request(vec![]), &[SS_LINK, TROJAN_LINK]).unwrap();
    assert!(!yaml.to_lowercase().contains("tailscale"));
    assert!(!yaml.contains("nameserver-policy"));
    assert!(!yaml.contains("follow-policy"));
    assert!(!yaml.contains("ts.net"));
    Config::parse(&yaml).assert_consistent();
}

#[test]
fn test_all_fields_are_emitted_in_kebab_case() {
    let config = generate(request(vec![TailscaleOutboundConfig {
        name: "home".into(),
        hostname: Some("iphone".into()),
        auth_key: Some("tskey-client-abc".into()),
        advertise_tags: strings(&["tag:mihomo", "tag:phone"]),
        control_url: Some("https://headscale.example.com".into()),
        state_dir: Some("ts/home".into()),
        ephemeral: Some(true),
        udp: true,
        accept_routes: Some(true),
        exit_node: Some("auto:any".into()),
        exit_node_allow_lan_access: Some(false),
        dialer_proxy: Some("SS-Server".into()),
        interface_name: Some("en0".into()),
        routing_mark: Some(6666),
        ip_version: Some("ipv4-prefer".into()),
        include_in_proxy_group: Some(false),
        cidrs: strings(&["192.168.1.0/24"]),
        domains: strings(&["home.lan"]),
    }]));

    let expected: Mapping = serde_yaml::from_str(
        "
name: home
type: tailscale
hostname: iphone
auth-key: tskey-client-abc
advertise-tags: ['tag:mihomo', 'tag:phone']
control-url: https://headscale.example.com
state-dir: ts/home
ephemeral: true
udp: true
accept-routes: true
exit-node: auto:any
exit-node-allow-lan-access: false
dialer-proxy: SS-Server
interface-name: en0
routing-mark: 6666
ip-version: ipv4-prefer
",
    )
    .unwrap();
    let actual = config.proxy("home").as_mapping().unwrap();
    assert_eq!(actual, &expected);
    assert_eq!(keys(actual), keys(&expected));
    assert_eq!(
        config.names("proxies"),
        ["SS-Server", "Trojan-Server", "home"]
    );
}

#[test]
fn test_minimal_outbound_and_udp() {
    for udp in [true, false] {
        let config = generate(request(vec![TailscaleOutboundConfig {
            udp,
            ..Default::default()
        }]));
        let expected: Value =
            serde_yaml::from_str(&format!("{{name: tailscale, type: tailscale, udp: {udp}}}"))
                .unwrap();
        assert_eq!(config.proxy("tailscale"), &expected);
    }
}

#[test]
fn test_strings_are_trimmed_and_blank_ones_left_out() {
    let config = generate(request(vec![TailscaleOutboundConfig {
        hostname: Some("  ".into()),
        auth_key: Some(" tskey-auth-x\n".into()),
        advertise_tags: strings(&[" tag:a "]),
        control_url: Some(" https://hs.example.com ".into()),
        state_dir: Some(" ts ".into()),
        exit_node: Some(String::new()),
        dialer_proxy: Some(" ".into()),
        interface_name: Some(String::new()),
        ip_version: Some(" ipv4 ".into()),
        ..outbound("home")
    }]));
    let expected: Value = serde_yaml::from_str(
        "{name: home, type: tailscale, auth-key: tskey-auth-x, advertise-tags: ['tag:a'], \
         control-url: 'https://hs.example.com', state-dir: ts, udp: true, ip-version: ipv4}",
    )
    .unwrap();
    assert_eq!(config.proxy("home"), &expected);
    assert!(!config.members("Proxy").contains(&"home".to_string()));
}

#[test]
fn test_tailscale_group() {
    let config = generate(request(vec![outbound("home")]));
    let group = config.named("proxy-groups", "Tailscale");
    assert_eq!(group["type"].as_str(), Some("select"));
    assert_eq!(config.members("Tailscale"), ["home", "DIRECT", "REJECT"]);
    assert_eq!(
        config.members("Proxy"),
        ["SS-Server", "Trojan-Server", "Auto", "DIRECT"]
    );
    assert_eq!(config.members("Auto"), ["SS-Server", "Trojan-Server"]);
}

#[test]
fn test_proxy_group_membership() {
    for (exit_node, include, expected) in [
        (None, None, false),
        (None, Some(true), true),
        (None, Some(false), false),
        (Some("100.64.0.1"), None, true),
        (Some("100.64.0.1"), Some(true), true),
        (Some("100.64.0.1"), Some(false), false),
    ] {
        let mut req = request(vec![TailscaleOutboundConfig {
            exit_node: exit_node.map(String::from),
            include_in_proxy_group: include,
            ..outbound("home")
        }]);
        req.proxy_groups
            .push(proxy_group("Backup", ProxyGroupType::Fallback, &[]));
        req.proxy_groups
            .push(proxy_group("Balance", ProxyGroupType::LoadBalance, &[]));
        let config = generate(req);

        let case = format!("exit_node {exit_node:?}, include_in_proxy_group {include:?}");
        let mut proxy = vec!["SS-Server", "Trojan-Server", "Auto", "Backup", "Balance"];
        proxy.extend(expected.then_some("home"));
        proxy.push("DIRECT");
        assert_eq!(config.members("Proxy"), proxy, "{case}");
        for probe in ["Auto", "Backup", "Balance"] {
            assert_eq!(
                config.members(probe),
                ["SS-Server", "Trojan-Server"],
                "{probe}: {case}"
            );
        }
        assert_eq!(
            config.members("Tailscale"),
            ["home", "DIRECT", "REJECT"],
            "{case}"
        );
    }
}

#[test]
fn test_membership_without_a_proxy_group() {
    let exit = TailscaleOutboundConfig {
        exit_node: Some("auto:any".into()),
        ..outbound("home")
    };
    let mut service = proxy_group("Service", ProxyGroupType::Select, &["DIRECT"]);
    service.policy_only = true;
    let mut req = request(vec![exit]);
    req.final_policy = "Main".into();
    req.proxy_groups = vec![
        service,
        proxy_group("Auto", ProxyGroupType::UrlTest, &[]),
        // No DIRECT here, so the outbound goes to the end.
        proxy_group("Main", ProxyGroupType::Select, &["REJECT"]),
    ];
    let config = generate(req.clone());
    assert_eq!(config.members("Service"), ["DIRECT"]);
    assert_eq!(
        config.members("Main"),
        ["SS-Server", "Trojan-Server", "Auto", "REJECT", "home"]
    );

    // Two ordinary select groups list each other even without Tailscale, so this config cannot
    // pass the loop check; only the membership matters here.
    req.proxy_groups
        .push(proxy_group("Second", ProxyGroupType::Select, &["DIRECT"]));
    let config = Config::parse(&convert_with(req, &[SS_LINK]).unwrap());
    assert!(config.members("Main").contains(&"home".to_string()));
    assert!(!config.members("Second").contains(&"home".to_string()));
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// Rule sets that would capture tailnet or LAN traffic if they came first.
fn capturing_rule_sets() -> Vec<RuleSetSource> {
    vec![
        rule_set("geoip:private", "DIRECT", RuleBehavior::IpCidr),
        rule_set("geosite:google", "Proxy", RuleBehavior::Domain),
        rule_set(
            "https://example.com/Apple.yaml",
            "Proxy",
            RuleBehavior::Classical,
        ),
    ]
}

#[test]
fn test_rules_for_one_outbound() {
    check_rules_for_one_outbound(Ipv6Mode::default(), FIRST_STUN_RULE);
}

/// A tailnet's IPv6 addresses must stay reachable when all other IPv6 is rejected.
#[test]
fn test_tailscale_rules_come_before_the_ipv6_reject() {
    check_rules_for_one_outbound(Ipv6Mode::StrictBlock, IPV6_REJECT);
}

#[track_caller]
fn check_rules_for_one_outbound(ipv6_mode: Ipv6Mode, next_rule: &str) {
    let mut without = request(vec![]);
    without.clash_options.ipv6_mode = ipv6_mode;
    without.rule_sets = capturing_rule_sets();
    let mut with = without.clone();
    with.tailscale_outbounds = vec![routed(
        "home",
        // Normalized, and repeated in another spelling.
        &["+.Home.LAN", "corp.example", "*.home.lan"],
        &[
            "192.168.1.5/24",
            "fd00:1234::1/64",
            "192.168.1.0/24",
            "FD00:1234::/64",
        ],
    )];

    let rules = generate(with).rules();
    let expected_start = [
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,home.lan,Tailscale",
        "DOMAIN-SUFFIX,corp.example,Tailscale",
        "IP-CIDR,192.168.1.0/24,Tailscale,no-resolve",
        "IP-CIDR6,fd00:1234::/64,Tailscale,no-resolve",
        "DOMAIN-SUFFIX,ts.net,Tailscale",
        "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
        "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
        next_rule,
    ];
    assert_eq!(rules[..expected_start.len()], expected_start);

    // Everything after the Tailscale rules is what the same request produces without Tailscale.
    let plain = generate(without).rules();
    assert_eq!(plain[1], next_rule);
    assert_eq!(rules[expected_start.len() - 1..], plain[1..]);

    let tail = &rules[rules.len() - 5..];
    assert!(tail[..3].iter().all(|r| r.starts_with("RULE-SET,")));
    assert_eq!(tail[3..], ["NETWORK,UDP,REJECT-DROP", "MATCH,Proxy"]);
}

#[test]
fn test_defaults_listed_explicitly_are_emitted_once() {
    let config = generate(request(vec![routed(
        "home",
        &["ts.net"],
        &["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
    )]));
    assert_eq!(
        config.tailscale_rules(),
        [
            "DOMAIN-SUFFIX,ts.net,Tailscale",
            "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
        ]
    );
    assert_eq!(
        config.dns_policy(),
        policy(&[("+.ts.net", "tailscale://home")])
    );
}

#[test]
fn test_one_outbound_keeps_the_listed_order_when_entries_overlap() {
    let config = generate(request(vec![routed(
        "home",
        &["lan", "home.lan"],
        &["10.0.0.0/8", "10.20.0.0/16"],
    )]));
    assert_eq!(
        config.tailscale_rules()[..4],
        [
            "DOMAIN-SUFFIX,lan,Tailscale",
            "DOMAIN-SUFFIX,home.lan,Tailscale",
            "IP-CIDR,10.0.0.0/8,Tailscale,no-resolve",
            "IP-CIDR,10.20.0.0/16,Tailscale,no-resolve",
        ]
    );
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[test]
fn test_dns_in_both_modes() {
    for mode in [DnsMode::FakeIp, DnsMode::RedirHost] {
        let mut without = request(vec![]);
        without.rule_sets = capturing_rule_sets();
        without.clash_options.dns = Some(DnsConfig {
            enhanced_mode: mode,
            ..Default::default()
        });
        let mut with = without.clone();
        with.tailscale_outbounds = vec![routed(
            "home",
            &["Corp.Example.", "lan", "home.arpa", "+.corp.example"],
            &["192.168.1.0/24"],
        )];
        let config = generate(with);
        let plain = generate(without);

        assert_eq!(
            config.dns_policy(),
            policy(&[
                ("+.ts.net", "tailscale://home"),
                ("+.corp.example", "tailscale://home"),
                ("+.lan", "tailscale://home"),
                ("+.home.arpa", "tailscale://home"),
            ]),
            "{mode:?}"
        );
        let dns = config.0["dns"].as_mapping().unwrap();
        let dns_keys = keys(dns);
        let nameserver = dns_keys.iter().position(|k| *k == "nameserver").unwrap();
        assert_eq!(
            dns_keys[nameserver + 1..nameserver + 3],
            ["nameserver-policy", "direct-nameserver-follow-policy"],
            "{mode:?}"
        );
        // Tailnet names must still resolve with the group switched to DIRECT.
        assert_eq!(
            dns["direct-nameserver-follow-policy"].as_bool(),
            Some(true),
            "{mode:?}"
        );

        // Apart from the Tailscale additions the section is unchanged.
        let strip = |dns: &Mapping| {
            let mut dns = dns.clone();
            dns.remove("nameserver-policy");
            dns.remove("direct-nameserver-follow-policy");
            dns.remove("fake-ip-filter");
            dns
        };
        let plain_dns = plain.0["dns"].as_mapping().unwrap();
        assert!(!plain_dns.contains_key("nameserver-policy"), "{mode:?}");
        assert_eq!(strip(dns), strip(plain_dns), "{mode:?}");

        if mode == DnsMode::RedirHost {
            assert!(!dns.contains_key("fake-ip-filter"));
            continue;
        }
        let mut expected = plain.fake_ip_filter();
        let stun = expected
            .iter()
            .position(|r| r == "DOMAIN-KEYWORD,stun,fake-ip")
            .unwrap();
        expected.splice(
            stun..stun,
            strings(&[
                "DOMAIN-SUFFIX,ts.net,real-ip",
                "DOMAIN-SUFFIX,corp.example,real-ip",
            ]),
        );
        assert_eq!(config.fake_ip_filter(), expected);
    }
}

// ---------------------------------------------------------------------------
// Several outbounds
// ---------------------------------------------------------------------------

#[test]
fn test_state_dirs_are_distinct_and_survive_reordering() {
    let names = ["tailscale", "tailscale-2", "home", "Office", "lab", "taken"];
    let mut outbounds = vec![
        outbound("tailscale"),
        outbound("tailscale-2"),
        outbound("home"),
        outbound("Office"),
        with_state_dir("lab", "my/lab"),
        // Occupies the directory `home` would get, in another spelling.
        with_state_dir("taken", "./Tailscale-Home/"),
    ];
    let expected = [
        "tailscale",
        "tailscale-2",
        "tailscale-home-2",
        "tailscale-office",
        "my/lab",
        "./Tailscale-Home/",
    ];
    assert_eq!(
        generate(request(outbounds.clone())).state_dirs(&names),
        expected
    );
    outbounds.reverse();
    assert_eq!(generate(request(outbounds)).state_dirs(&names), expected);
}

#[test]
fn test_state_dirs_for_names_with_similar_slugs() {
    let names = ["home", "Home", "a.b", "a-b", "家里", "公司", "..", "&"];
    let mut outbounds: Vec<_> = names.iter().map(|name| outbound(name)).collect();
    let dirs = generate(request(outbounds.clone())).state_dirs(&names);
    outbounds.reverse();
    assert_eq!(generate(request(outbounds)).state_dirs(&names), dirs);
    let distinct: HashSet<String> = dirs.iter().map(|d| tailscale_state_dir_key(d)).collect();
    assert_eq!(distinct.len(), names.len(), "{dirs:?}");
    for dir in &dirs {
        assert!(
            dir.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{dir}"
        );
    }
}

#[test]
fn test_several_outbounds_route_separately_and_share_defaults() {
    let config = generate(request(vec![
        routed("home", &["home.lan"], &["192.168.1.0/24"]),
        routed(
            "office",
            &["corp.example"],
            &["172.16.0.0/12", "fd00:1::/64"],
        ),
    ]));
    assert_eq!(
        config.names("proxies"),
        ["SS-Server", "Trojan-Server", "home", "office"]
    );
    assert_eq!(
        config.members("Tailscale"),
        ["home", "office", "DIRECT", "REJECT"]
    );
    assert_eq!(
        config.tailscale_rules(),
        [
            "DOMAIN-SUFFIX,home.lan,home",
            "IP-CIDR,192.168.1.0/24,home,no-resolve",
            "DOMAIN-SUFFIX,corp.example,office",
            "IP-CIDR,172.16.0.0/12,office,no-resolve",
            "IP-CIDR6,fd00:1::/64,office,no-resolve",
            "DOMAIN-SUFFIX,ts.net,Tailscale",
            "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
        ]
    );
    assert_eq!(
        config.dns_policy(),
        policy(&[
            ("+.ts.net", "tailscale://home"),
            ("+.home.lan", "tailscale://home"),
            ("+.corp.example", "tailscale://office"),
        ])
    );
}

#[test]
fn test_several_outbounds_join_the_proxy_group_in_order() {
    let exit = |name: &str| TailscaleOutboundConfig {
        exit_node: Some("auto:any".into()),
        ..outbound(name)
    };
    let config = generate(request(vec![exit("b"), outbound("skipped"), exit("a")]));
    assert_eq!(
        config.members("Proxy"),
        ["SS-Server", "Trojan-Server", "Auto", "b", "a", "DIRECT"]
    );
    assert_eq!(config.members("Auto"), ["SS-Server", "Trojan-Server"]);
}

#[test]
fn test_more_specific_routes_come_first() {
    let config = generate(request(vec![
        routed("wide", &["ts.net"], &["10.0.0.0/8"]),
        routed("narrow", &["tail5678.ts.net"], &["10.20.0.0/16"]),
    ]));
    assert_eq!(
        config.tailscale_rules(),
        [
            "DOMAIN-SUFFIX,tail5678.ts.net,narrow",
            "DOMAIN-SUFFIX,ts.net,wide",
            "IP-CIDR,10.20.0.0/16,narrow,no-resolve",
            "IP-CIDR,10.0.0.0/8,wide,no-resolve",
            "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
        ]
    );
    // DNS picks the most specific suffix, so this sends each name where its rule does.
    assert_eq!(
        config.dns_policy(),
        policy(&[
            ("+.ts.net", "tailscale://wide"),
            ("+.tail5678.ts.net", "tailscale://narrow"),
        ])
    );
}

#[test]
fn test_built_in_routes_come_before_wider_custom_ones() {
    let config = generate(request(vec![
        routed("home", &["home.lan"], &["192.168.1.0/24"]),
        routed("wide", &["net", "tail5678.ts.net"], &["0.0.0.0/0", "::/0"]),
    ]));
    assert_eq!(
        config.tailscale_rules(),
        [
            "DOMAIN-SUFFIX,home.lan,home",
            "IP-CIDR,192.168.1.0/24,home,no-resolve",
            "DOMAIN-SUFFIX,tail5678.ts.net,wide",
            "DOMAIN-SUFFIX,ts.net,Tailscale",
            "DOMAIN-SUFFIX,net,wide",
            "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            "IP-CIDR,0.0.0.0/0,wide,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
            "IP-CIDR6,::/0,wide,no-resolve",
        ]
    );
    for (host, owner) in [
        ("nas.tail1234.ts.net", "home"),
        ("nas.tail5678.ts.net", "wide"),
        ("example.net", "wide"),
        ("nas.home.lan", "home"),
    ] {
        assert_eq!(config.outbound_by_rule(host), owner, "{host}");
        assert_eq!(config.outbound_by_dns(host), owner, "{host}");
    }

    // One outbound: listed order, then the built-in routes, as everything goes to the group.
    let config = generate(request(vec![routed("home", &["net"], &["0.0.0.0/0"])]));
    assert_eq!(
        config.tailscale_rules(),
        [
            "DOMAIN-SUFFIX,net,Tailscale",
            "IP-CIDR,0.0.0.0/0,Tailscale,no-resolve",
            "DOMAIN-SUFFIX,ts.net,Tailscale",
            "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
        ]
    );
}

#[test]
fn test_ts_net_belongs_to_the_outbound_that_lists_it() {
    let config = generate(request(vec![
        outbound("first"),
        routed("second", &["ts.net"], &[]),
    ]));
    assert_eq!(config.tailscale_rules()[0], "DOMAIN-SUFFIX,ts.net,second");
    assert_eq!(
        config.dns_policy(),
        policy(&[("+.ts.net", "tailscale://second")])
    );
}

#[test]
fn test_first_outbound_wins_the_same_entry() {
    let config = generate(request(vec![
        routed("first", &["home.lan"], &["10.0.0.0/8"]),
        routed("second", &["+.HOME.lan"], &["10.1.2.3/8"]),
    ]));
    assert_eq!(
        config.tailscale_rules()[..3],
        [
            "DOMAIN-SUFFIX,home.lan,first",
            "IP-CIDR,10.0.0.0/8,first,no-resolve",
            "DOMAIN-SUFFIX,ts.net,Tailscale",
        ]
    );
    assert_eq!(
        config.dns_policy(),
        policy(&[
            ("+.ts.net", "tailscale://first"),
            ("+.home.lan", "tailscale://first"),
        ])
    );
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

#[test]
fn test_policy_group_avoids_proxy_names() {
    // Taken by the outbound itself.
    let config = generate(request(vec![routed("Tailscale", &["home.lan"], &[])]));
    assert!(!config.names("proxy-groups").contains(&"Tailscale".into()));
    assert_eq!(
        config.members("Tailscale-2"),
        ["Tailscale", "DIRECT", "REJECT"]
    );
    for rule in config.tailscale_rules() {
        assert_eq!(rule_target(&rule), "Tailscale-2", "{rule}");
    }
    assert_eq!(
        config.dns_policy(),
        policy(&[
            ("+.ts.net", "tailscale://Tailscale"),
            ("+.home.lan", "tailscale://Tailscale"),
        ])
    );

    // Taken by a subscription node.
    let node = SS_LINK.replace("SS-Server", "Tailscale");
    let config = generate_from(request(vec![outbound("home")]), &[&node]);
    assert_eq!(config.members("Tailscale-2"), ["home", "DIRECT", "REJECT"]);
    for rule in config.tailscale_rules() {
        assert_eq!(rule_target(&rule), "Tailscale-2", "{rule}");
    }
}

#[test]
fn test_outbound_replaces_a_node_with_the_same_name() {
    let config = generate(request(vec![outbound("SS-Server")]));
    assert_eq!(config.names("proxies"), ["Trojan-Server", "SS-Server"]);
    assert_eq!(
        config.proxy("SS-Server")["type"].as_str(),
        Some("tailscale")
    );
    assert_eq!(config.members("Auto"), ["Trojan-Server"]);
    assert_eq!(config.members("Proxy"), ["Trojan-Server", "Auto", "DIRECT"]);

    let config = generate_from(request(vec![outbound("SS-Server")]), &[SS_LINK]);
    assert_eq!(config.names("proxies"), ["SS-Server"]);
    assert_eq!(
        config.proxy("SS-Server")["type"].as_str(),
        Some("tailscale")
    );
    assert!(!config.members("Auto").contains(&"SS-Server".into()));
}

#[test]
fn test_user_supplied_tailscale_group_is_adopted() {
    let exit = TailscaleOutboundConfig {
        exit_node: Some("auto:any".into()),
        ..outbound("office")
    };
    let mut req = request(vec![outbound("home"), exit.clone()]);
    req.proxy_groups.push(proxy_group(
        "Tailscale",
        ProxyGroupType::Select,
        &["home", "DIRECT"],
    ));
    let config = generate(req);
    assert_eq!(
        config.names("proxy-groups"),
        ["Proxy", "Auto", "Tailscale", "STUN"]
    );
    assert_eq!(
        config.members("Tailscale"),
        [
            "SS-Server",
            "Trojan-Server",
            "Proxy",
            "Auto",
            "home",
            "DIRECT",
            "office"
        ]
    );
    // Not offered by `Proxy`: the two groups would include each other.
    assert_eq!(
        config.members("Proxy"),
        ["SS-Server", "Trojan-Server", "Auto", "office", "DIRECT"]
    );
    assert_eq!(
        config.tailscale_rules()[0],
        "DOMAIN-SUFFIX,ts.net,Tailscale"
    );

    // Listed first and without a `Proxy` group, it still is not the main select group.
    let mut req = request(vec![exit]);
    req.final_policy = "Main".into();
    req.proxy_groups = vec![
        proxy_group("Tailscale", ProxyGroupType::Select, &["DIRECT"]),
        proxy_group("Main", ProxyGroupType::Select, &["DIRECT"]),
    ];
    let config = generate(req);
    assert_eq!(
        config.members("Main"),
        ["SS-Server", "Trojan-Server", "office", "DIRECT"]
    );
}

#[test]
fn test_only_a_select_group_is_adopted() {
    for group_type in [
        ProxyGroupType::UrlTest,
        ProxyGroupType::Fallback,
        ProxyGroupType::LoadBalance,
    ] {
        let mut without = request(vec![]);
        without
            .proxy_groups
            .push(proxy_group("Tailscale", group_type, &["DIRECT"]));
        let mut with = without.clone();
        with.tailscale_outbounds = vec![outbound("home")];
        let plain = generate(without);
        let config = generate(with);

        // The user's group is exactly what it is without outbounds.
        assert_eq!(
            config.named("proxy-groups", "Tailscale"),
            plain.named("proxy-groups", "Tailscale")
        );
        assert_eq!(
            config.named("proxy-groups", "Tailscale-2")["type"].as_str(),
            Some("select")
        );
        assert_eq!(config.members("Tailscale-2"), ["home", "DIRECT", "REJECT"]);
        for rule in config.tailscale_rules() {
            assert_eq!(rule_target(&rule), "Tailscale-2", "{rule}");
        }
    }
}

#[test]
fn test_proxy_group_may_list_the_tailscale_group_itself() {
    let mut generated = request(vec![outbound("home")]);
    generated.proxy_groups[0].extra_proxies = strings(&["Tailscale", "DIRECT"]);
    let mut adopted = generated.clone();
    adopted
        .proxy_groups
        .push(proxy_group("Tailscale", ProxyGroupType::Select, &[]));
    // What the user wrote stays, and `generate` checks that it does not close a loop.
    for req in [generated, adopted] {
        assert_eq!(
            generate(req).members("Proxy"),
            ["SS-Server", "Trojan-Server", "Auto", "Tailscale", "DIRECT"]
        );
    }
}

#[test]
fn test_rule_sets_can_target_the_tailscale_group() {
    let mut req = request(vec![outbound("home")]);
    req.rule_sets = vec![
        rule_set("geosite:tailscale", "Tailscale", RuleBehavior::Domain),
        rule_set("geosite:apple", "Tailscale", RuleBehavior::Domain),
    ];
    let config = generate(req);
    assert!(!config.names("proxy-groups").contains(&"Tailscale-2".into()));
    assert_eq!(config.members("Tailscale"), ["home", "DIRECT", "REJECT"]);
    assert_eq!(config.members("Apple")[0], "Tailscale");
    let targets: Vec<String> = config
        .rules()
        .iter()
        .filter(|rule| rule.starts_with("RULE-SET,"))
        .map(|rule| rule_target(rule).to_string())
        .collect();
    assert_eq!(targets, ["Tailscale", "Apple"]);
}

#[test]
fn test_stun_rules_target_a_group() {
    let node = SS_LINK.replace("SS-Server", "STUN");
    let from_node = generate_from(request(vec![outbound("home")]), &[&node, TROJAN_LINK]);
    let from_outbound = generate(request(vec![outbound("STUN")]));
    let plain = generate(request(vec![]));
    for config in [from_node, from_outbound] {
        assert_eq!(
            config.members("STUN-2"),
            plain.members("STUN"),
            "the renamed group offers the same choices"
        );
        // Same built-in rules, with only the group renamed.
        let expected: Vec<String> = plain.rules()[1..]
            .iter()
            .map(|rule| match rule.strip_suffix(",STUN") {
                Some(rest) => format!("{rest},STUN-2"),
                None => rule.clone(),
            })
            .collect();
        let rules = config.rules();
        assert_eq!(rules[rules.len() - expected.len()..], expected);
    }
}

#[test]
fn test_service_groups_avoid_proxy_names() {
    let mut req = request(vec![outbound("Apple")]);
    req.rule_sets = vec![rule_set("geosite:apple", "Proxy", RuleBehavior::Domain)];
    let config = generate(req);
    assert_eq!(config.members("Apple-2")[0], "Proxy");
    let rules = config.rules();
    let rule = rules.iter().find(|r| r.starts_with("RULE-SET,")).unwrap();
    assert_eq!(rule_target(rule), "Apple-2");
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[test]
fn test_invalid_outbounds_are_rejected() {
    let cidrs = |count: usize| {
        let cidrs: Vec<String> = (0..count).map(|i| format!("10.{i}.0.0/16")).collect();
        TailscaleOutboundConfig {
            cidrs,
            ..outbound("home")
        }
    };
    let tagged = |key: Option<&str>, tags: &[&str]| TailscaleOutboundConfig {
        auth_key: key.map(String::from),
        advertise_tags: strings(tags),
        ..outbound("home")
    };

    let mut cases: Vec<(String, Vec<TailscaleOutboundConfig>)> = vec![
        (
            "duplicate name".into(),
            vec![outbound("home"), outbound("home")],
        ),
        (
            "duplicate state_dir".into(),
            vec![with_state_dir("a", "./TS/a/"), with_state_dir("b", "ts/a")],
        ),
        (
            "OAuth secret without tags".into(),
            vec![tagged(Some("tskey-client-SECRET"), &[])],
        ),
        ("65 CIDRs".into(), vec![cidrs(65)]),
    ];
    for name in [
        "",
        " ",
        "my home",
        "a:b",
        "a/b",
        "a,b",
        "a|b",
        "DIRECT",
        "Reject",
        "reject-Drop",
        "pass",
        "Pass-Rule",
        "Compatible",
        "global",
        "Proxy",
        "Auto",
    ] {
        cases.push((format!("name {name:?}"), vec![outbound(name)]));
    }
    for dir in ["", "../foo", "a/../b", r"a\..\b", "/abs/path", r"C:\x", "."] {
        cases.push((
            format!("state_dir {dir:?}"),
            vec![with_state_dir("home", dir)],
        ));
    }
    for cidr in [
        "",
        "192.168.1.0",
        "192.168.1.0/33",
        "fd00::/129",
        "10.0.0/8",
        "home/24",
        "10.0.0.0/",
    ] {
        cases.push((format!("cidr {cidr:?}"), vec![routed("home", &[], &[cidr])]));
    }
    for domain in ["", "+.", "home lan", "home/lan", "a,b", "a:b"] {
        cases.push((
            format!("domain {domain:?}"),
            vec![routed("home", &[domain], &[])],
        ));
    }
    for tag in ["", "mihomo", "tag:", "tag:my phone"] {
        cases.push((format!("tag {tag:?}"), vec![tagged(None, &[tag])]));
    }
    for url in [
        "",
        "headscale.example.com",
        "ftp://example.com",
        "https://a b",
    ] {
        cases.push((
            format!("control_url {url:?}"),
            vec![TailscaleOutboundConfig {
                control_url: Some(url.into()),
                ..outbound("home")
            }],
        ));
    }
    for version in ["", "ipv5", "IPv4 only"] {
        cases.push((
            format!("ip_version {version:?}"),
            vec![TailscaleOutboundConfig {
                ip_version: Some(version.into()),
                ..outbound("home")
            }],
        ));
    }

    for (case, outbounds) in cases {
        match convert_with(request(outbounds), &[SS_LINK]) {
            Err(SsconvError::InvalidRequest(message)) => {
                assert!(!message.contains("SECRET"), "{case}: {message}");
            }
            other => panic!("{case}: expected InvalidRequest, got {other:?}"),
        }
    }

    // The nearest valid neighbours, so the table does not pass for an unrelated reason.
    for valid in [
        cidrs(64),
        tagged(Some("tskey-client-SECRET"), &["tag:a"]),
        with_state_dir("家里", "ts/a"),
    ] {
        generate(request(vec![valid]));
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

#[test]
fn test_query_pairs_to_yaml() {
    let pairs = [
        ("sub", "https://example.com/sub"),
        (
            "tailscale",
            "name=home,auth-key=tskey-auth-x,cidrs=192.168.1.0/24|10.0.0.0/8,domains=home.lan,\
             accept-routes=true,UDP=false",
        ),
        (
            "tailscale",
            r#"{"exit_node": "auto:any", "domains": ["corp.example"]}"#,
        ),
    ]
    .map(|(key, value)| (key.to_string(), value.to_string()));
    let mut req = parse_from_query_pairs(&pairs).unwrap();
    req.final_policy = "Proxy".into();
    let config = generate(req);

    let home: Value = serde_yaml::from_str(
        "{name: home, type: tailscale, auth-key: tskey-auth-x, state-dir: tailscale-home, \
         udp: false, accept-routes: true}",
    )
    .unwrap();
    let unnamed: Value = serde_yaml::from_str(
        "{name: tailscale, type: tailscale, state-dir: tailscale, udp: true, \
         exit-node: 'auto:any'}",
    )
    .unwrap();
    assert_eq!(config.items("proxies")[2..], [home, unnamed]);
    assert_eq!(
        config.tailscale_rules()[..4],
        [
            "DOMAIN-SUFFIX,home.lan,home",
            "IP-CIDR,192.168.1.0/24,home,no-resolve",
            "IP-CIDR,10.0.0.0/8,home,no-resolve",
            "DOMAIN-SUFFIX,corp.example,tailscale",
        ]
    );
    assert!(config.members("Proxy").contains(&"tailscale".to_string()));
}

#[test]
fn test_encoded_request_round_trip() {
    let outbounds = vec![
        TailscaleOutboundConfig {
            auth_key: Some("tskey-auth-x".into()),
            udp: false,
            routing_mark: Some(1),
            include_in_proxy_group: Some(false),
            ..routed("家里", &["home.lan"], &["10.0.0.0/8"])
        },
        outbound("office"),
    ];
    let encoded = encode_request(&request(outbounds.clone())).unwrap();
    let decoded = decode_request(&encoded).unwrap();
    assert_eq!(decoded.tailscale_outbounds, outbounds);

    let plain = serde_json::to_string(&request(vec![])).unwrap();
    assert!(!plain.contains("tailscale"), "{plain}");
}

/// Run the built binary with a private cache directory; `args` never need the network.
fn ssconv(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ssconv"))
        .args(args)
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[track_caller]
fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn test_cli_convert() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("cache");
    let file = dir.path().join("config.yaml");
    let output = ssconv(&[
        "convert",
        "--sub",
        SS_LINK,
        "--cache-dir",
        cache.to_str().unwrap(),
        "--output",
        file.to_str().unwrap(),
        "--tailscale",
        "cidrs=192.168.1.0/24",
        "--tailscale",
        r#"{"exit_node": "auto:any"}"#,
        // Listed last, but its explicit name is still off limits for the unnamed ones.
        "--tailscale",
        "name=tailscale-2,udp=false",
    ]);
    assert_success(&output);

    let config = Config::parse(&std::fs::read_to_string(&file).unwrap());
    config.assert_consistent();
    assert_eq!(
        config.names("proxies"),
        ["SS-Server", "tailscale", "tailscale-3", "tailscale-2"]
    );
    assert_eq!(
        config.proxy("tailscale-3")["exit-node"].as_str(),
        Some("auto:any")
    );
    assert_eq!(config.proxy("tailscale-2")["udp"].as_bool(), Some(false));
    assert_eq!(
        config.tailscale_rules()[0],
        "IP-CIDR,192.168.1.0/24,tailscale,no-resolve"
    );
}

#[test]
fn test_cli_requires_a_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().to_str().unwrap();
    let output = ssconv(&["convert", "--cache-dir", cache, "--tailscale", "name=home"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--sub"), "{stderr}");
}

#[test]
fn test_cli_errors_do_not_print_the_auth_key() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().to_str().unwrap();
    for spec in [
        "name=home,auth-key=tskey-auth-SECRET,state-dir=../foo",
        "name=home,auth-key=tskey-client-SECRET",
        "name=Proxy,auth-key=tskey-auth-SECRET",
        "auth-key=tskey-auth-SECRET,unknown=1",
        "tskey-auth-SECRET",
        r#"{"auth_key": "tskey-auth-SECRET", "cidrs": ["nope"]}"#,
        r#"{"auth_key": "tskey-auth-SECRET", "udp": "tskey-auth-SECRET"}"#,
        r#"{"auth_key": "tskey-auth-SECRET""#,
    ] {
        let output = ssconv(&[
            "convert",
            "--sub",
            SS_LINK,
            "--cache-dir",
            cache,
            "--tailscale",
            spec,
        ]);
        assert!(!output.status.success(), "{spec}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Without this an unknown `--tailscale` flag would count as a rejected spec.
        assert!(stderr.contains("tailscale outbound") || stderr.contains("tailscale spec"));
        assert!(!stderr.contains("SECRET"), "{spec}: {stderr}");
        assert!(!stdout(&output).contains("SECRET"), "{spec}");
    }
}

#[test]
fn test_cli_encode_and_decode_keep_outbounds() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("request.json");
    let outbounds = vec![
        TailscaleOutboundConfig {
            udp: false,
            ..routed("home", &["home.lan"], &["192.168.1.0/24"])
        },
        with_state_dir("office", "ts/office"),
    ];
    let json = serde_json::to_string(&request(outbounds.clone())).unwrap();
    std::fs::write(&input, json).unwrap();

    let encoded = ssconv(&["encode", "-i", input.to_str().unwrap()]);
    assert_success(&encoded);
    // `--` because a base64url value may start with a dash.
    let decoded = ssconv(&["decode", "--", stdout(&encoded).trim()]);
    assert_success(&decoded);
    let decoded: ConversionRequest = serde_json::from_str(&stdout(&decoded)).unwrap();
    assert_eq!(decoded.tailscale_outbounds, outbounds);
}
