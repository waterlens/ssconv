//! End-to-end tests of the three targets, through the command line and a real server on loopback.
//!
//! Most of them ask what a config *does* with a connection or a DNS query, using the small
//! evaluators below, and not how it is written.

mod common;

use common::{Reply, Server, Upstream, request, ssconv};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssconv_core::request::{ConversionRequest, encode_request};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::Output;
use std::time::SystemTime;
use tempfile::TempDir;

const TARGETS: [&str; 3] = ["clash", "sing-box", "v2ray"];
const JSON_TARGETS: [&str; 2] = ["sing-box", "v2ray"];
const IPV6_MODES: [&str; 3] = ["rule-based", "strict-block", "unrestricted"];

const HK: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@hk.example.com:8388#HK%201";
const JP: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@jp.example.com:8388#JP%201";
const US: &str = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@us.example.com:8388#US%201";
/// `ssr`: neither sing-box nor Xray can use it. Base64 of
/// `old.example.com:8388:origin:aes-256-cfb:plain:cGFzc3dvcmQ/?remarks=T2xkIDE`
const SSR: &str = "ssr://b2xkLmV4YW1wbGUuY29tOjgzODg6b3JpZ2luOmFlcy0yNTYtY2ZiOnBsYWluOmNHRnpjM2R2Y21RLz9yZW1hcmtzPVQyeGtJREU";

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const KEY32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const REALITY_KEY: &str = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw";

// ---------------------------------------------------------------------------
// Running ssconv
// ---------------------------------------------------------------------------

fn convert(home: &TempDir, target: &str, subs: &[&str], args: &[&str]) -> Output {
    let mut command = ssconv(home.path());
    command.args(["convert", "--target", target]);
    for sub in subs {
        command.args(["--sub", sub]);
    }
    command.args(args).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The config, and the warnings on stderr.
#[track_caller]
fn config(home: &TempDir, target: &str, subs: &[&str], args: &[&str]) -> (Value, Vec<String>) {
    let output = convert(home, target, subs, args);
    let stderr = stderr(&output);
    assert!(output.status.success(), "{target} {args:?}: {stderr}");
    let warnings = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("warning: "))
        .map(String::from)
        .collect();
    let text = String::from_utf8(output.stdout).unwrap();
    (parse(target, &text), warnings)
}

#[track_caller]
fn parse(target: &str, text: &str) -> Value {
    if target == "clash" {
        serde_yaml::from_str(text).unwrap()
    } else {
        serde_json::from_str(text).unwrap_or_else(|e| panic!("{target}: {e}: {text}"))
    }
}

/// The error of a conversion that has to fail without writing anything.
#[track_caller]
fn failure(home: &TempDir, target: &str, subs: &[&str], args: &[&str]) -> String {
    let output = convert(home, target, subs, args);
    assert!(!output.status.success(), "{target} {args:?}");
    assert_eq!(output.stdout, b"", "{target} {args:?}");
    stderr(&output)
}

fn serve(home: &TempDir) -> Server {
    Server::start(|| {
        let mut command = ssconv(home.path());
        command.args(["serve", "--allow-private-ips"]);
        command
    })
}

fn get(server: &Server, path: &str, query: &[(&str, &str)]) -> Reply {
    get_as(server, path, query, "test")
}

fn get_as(server: &Server, path: &str, query: &[(&str, &str)], user_agent: &str) -> Reply {
    let url = reqwest::Url::parse_with_params(&format!("{}{path}", server.base), query).unwrap();
    request("GET", url.as_str(), &[("User-Agent", user_agent)], None)
}

/// `/convert?q=` for a request written as JSON.
fn get_q(server: &Server, request: Value) -> Reply {
    let request: ConversionRequest = serde_json::from_value(request).unwrap();
    let q = encode_request(&request).unwrap();
    get(server, "/convert", &[("q", &q)])
}

#[track_caller]
fn config_q(server: &Server, request: Value) -> (Value, Vec<String>) {
    let target = request["target"].as_str().unwrap().to_string();
    let reply = get_q(server, request);
    assert_eq!(reply.status, 200, "{target}: {}", reply.body);
    let warnings = header_warnings(&reply);
    (parse(&target, &reply.body), warnings)
}

fn header_warnings(reply: &Reply) -> Vec<String> {
    reply
        .header("x-ssconv-warnings")
        .map(|value| serde_json::from_str(value).unwrap())
        .unwrap_or_default()
}

const PRESET_BASE: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/refs/heads/meta";

/// Presets come from GitHub, so they are put into the rule cache, as an earlier run would have.
fn cache_presets(home: &TempDir) {
    for (path, entries) in PRESETS {
        let list = entries.join("\n");
        let yaml = format!("payload:\n  - '{}'\n", entries.join("'\n  - '"));
        for (extension, content) in [("list", list), ("yaml", yaml)] {
            cache(
                home.path(),
                &format!("{PRESET_BASE}/{path}.{extension}"),
                &content,
            );
        }
    }
}

fn cache(home: &Path, url: &str, content: &str) {
    let dir = home.join(".cache/ssconv");
    std::fs::create_dir_all(&dir).unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let name = &hex::encode(Sha256::digest(url))[..32];
    std::fs::write(dir.join(format!("{name}.dat")), content).unwrap();
    std::fs::write(
        dir.join(format!("{name}.meta")),
        format!("cached_at={now}\nurl={url}\n"),
    )
    .unwrap();
}

/// What the presets in these tests contain: path below the base URL, entries.
const PRESETS: &[(&str, &[&str])] = &[
    (
        "geo/geosite/google",
        &["+.google.example", "www.gstatic.example"],
    ),
    ("geo/geosite/cn", &["+.cn.example", "+.google.example"]),
    ("geo/geoip/cn", &["198.51.100.0/24", "2001:db8:5::/48"]),
    ("asn/AS13335", &["203.0.113.0/24"]),
];

fn preset_entries(path: &str) -> &'static [&'static str] {
    PRESETS
        .iter()
        .find(|(name, _)| *name == path)
        .unwrap_or_else(|| panic!("unknown preset file {path}"))
        .1
}

// ---------------------------------------------------------------------------
// Evaluators: where does a connection go, and who answers a DNS query?
// ---------------------------------------------------------------------------

/// Written as `tcp www.example.com:443`, with options `ip=` (what the name resolves to),
/// `from=` (source address) and `process=`.
struct Flow<'a> {
    network: &'a str,
    /// None when the destination is an address
    name: Option<&'a str>,
    ip: Option<IpAddr>,
    port: u16,
    source: Option<IpAddr>,
    process: Option<&'a str>,
}

impl<'a> Flow<'a> {
    fn parse(text: &'a str) -> Self {
        let mut words = text.split(' ');
        let network = words.next().unwrap();
        let (host, port) = words.next().unwrap().rsplit_once(':').unwrap();
        let literal = host.trim_matches(['[', ']']).parse().ok();
        let mut flow = Self {
            network,
            name: literal.is_none().then_some(host),
            ip: literal,
            port: port.parse().unwrap(),
            source: None,
            process: None,
        };
        for word in words {
            match word.split_once('=').unwrap() {
                ("ip", value) => flow.ip = Some(value.parse().unwrap()),
                ("from", value) => flow.source = Some(value.parse().unwrap()),
                ("process", value) => flow.process = Some(value),
                _ => panic!("{word}"),
            }
        }
        flow
    }

    /// The address as far as the rules know it: that of a name only after a lookup.
    fn known_ip(&self, resolved: bool) -> Option<IpAddr> {
        self.ip.filter(|_| resolved || self.name.is_none())
    }
}

fn under(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let (network, bits) = cidr.split_once('/').unwrap();
    let bits: u32 = bits.parse().unwrap();
    match (ip, network.parse().unwrap()) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            ip.to_bits() & mask == network.to_bits() & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            ip.to_bits() & mask == network.to_bits() & mask
        }
        _ => false,
    }
}

fn in_range(port: u16, range: &str, separator: char) -> bool {
    let (from, to) = range.split_once(separator).unwrap_or((range, range));
    (from.parse().unwrap()..=to.parse().unwrap()).contains(&port)
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn texts(value: &Value) -> Vec<&str> {
    list(value).map(|item| item.as_str().unwrap()).collect()
}

fn tagged<'a>(items: &'a Value, key: &str, tag: &str) -> Option<&'a Value> {
    list(items).find(|item| item[key] == tag)
}

/// The node or built-in policy a connection ends at, when every group is at its default.
#[track_caller]
fn route(target: &str, config: &Value, flow: &str) -> String {
    let flow = Flow::parse(flow);
    match target {
        "clash" => route_clash(config, &flow),
        "sing-box" => route_sing_box(config, &flow),
        _ => route_xray(config, &flow),
    }
}

fn route_clash(config: &Value, flow: &Flow) -> String {
    // Mihomo's DNS hijacking is part of `tun`, not of the rules.
    if flow.port == 53 {
        return "DNS".into();
    }
    let mut resolved = false;
    for rule in texts(&config["rules"]) {
        if let Some(rest) = rule.strip_prefix("AND,((") {
            let (conditions, policy) = rest.split_once(")),").unwrap();
            if conditions
                .split("),(")
                .all(|condition| clash_rule_matches(condition, flow, &mut resolved))
            {
                match clash_outcome(config, policy).as_str() {
                    "PASS" => {}
                    outcome => return outcome.into(),
                }
            }
            continue;
        }
        let parts: Vec<&str> = rule.split(',').collect();
        let (matches, policy) = match parts[0] {
            "MATCH" => (true, parts[1]),
            "RULE-SET" => (
                clash_set_matches(&config["rule-providers"][parts[1]], flow, &mut resolved),
                parts[2],
            ),
            _ => {
                let mut condition = format!("{},{}", parts[0], parts[1]);
                if parts.contains(&"no-resolve") {
                    condition += ",no-resolve";
                }
                (
                    clash_rule_matches(&condition, flow, &mut resolved),
                    parts[2],
                )
            }
        };
        if matches {
            match clash_outcome(config, policy).as_str() {
                "PASS" => {}
                outcome => return outcome.into(),
            }
        }
    }
    // Only after a final policy that passes
    "DIRECT".into()
}

fn clash_set_matches(provider: &Value, flow: &Flow, resolved: &mut bool) -> bool {
    let entries: Vec<String> = match provider["type"].as_str().unwrap() {
        "inline" => texts(&provider["payload"])
            .into_iter()
            .map(String::from)
            .collect(),
        _ => {
            let url = provider["url"].as_str().unwrap();
            let path = url.strip_prefix(PRESET_BASE).unwrap();
            let path = path[1..].rsplit_once('.').unwrap().0;
            preset_entries(path).iter().map(|e| e.to_string()).collect()
        }
    };
    let kind = match provider["behavior"].as_str().unwrap() {
        "domain" => "DOMAIN",
        "ipcidr" => "IP-CIDR",
        _ => "",
    };
    entries.iter().any(|entry| {
        let rule = match (kind, entry.strip_prefix("+.")) {
            ("", _) => entry.clone(),
            (_, Some(suffix)) => format!("DOMAIN-SUFFIX,{suffix}"),
            _ => format!("{kind},{entry}"),
        };
        clash_rule_matches(&rule, flow, resolved)
    })
}

fn clash_rule_matches(rule: &str, flow: &Flow, resolved: &mut bool) -> bool {
    let parts: Vec<&str> = rule.split(',').collect();
    let value = parts[1];
    match parts[0] {
        "DOMAIN" => flow.name == Some(value),
        "DOMAIN-SUFFIX" => flow.name.is_some_and(|name| under(name, value)),
        "DOMAIN-KEYWORD" => flow.name.is_some_and(|name| name.contains(value)),
        "IP-CIDR" | "IP-CIDR6" => {
            *resolved |= !parts.contains(&"no-resolve");
            flow.known_ip(*resolved)
                .is_some_and(|ip| in_cidr(ip, value))
        }
        "SRC-IP-CIDR" => flow.source.is_some_and(|ip| in_cidr(ip, value)),
        "DST-PORT" => in_range(flow.port, value, '-'),
        "NETWORK" => flow.network.eq_ignore_ascii_case(value),
        "PROCESS-NAME" => flow.process == Some(value),
        other => panic!("rule type {other}"),
    }
}

fn clash_outcome(config: &Value, policy: &str) -> String {
    match tagged(&config["proxy-groups"], "name", policy) {
        Some(group) => clash_outcome(config, group["proxies"][0].as_str().unwrap()),
        None if policy == "REJECT-DROP" => "REJECT".into(),
        None => policy.into(),
    }
}

fn route_sing_box(config: &Value, flow: &Flow) -> String {
    let route = &config["route"];
    let mut resolved = false;
    for rule in list(&route["rules"]) {
        if !sing_box_matches(route, rule, flow, resolved, None) {
            continue;
        }
        match rule["action"].as_str().unwrap_or("route") {
            "sniff" => {}
            "resolve" => resolved = true,
            "hijack-dns" => return "DNS".into(),
            "reject" => return "REJECT".into(),
            "route" => return sing_box_outcome(config, rule["outbound"].as_str().unwrap()),
            other => panic!("action {other}"),
        }
    }
    sing_box_outcome(config, route["final"].as_str().unwrap())
}

fn sing_box_outcome(config: &Value, tag: &str) -> String {
    let outbound = tagged(&config["outbounds"], "tag", tag)
        .or_else(|| tagged(&config["endpoints"], "tag", tag))
        .unwrap_or_else(|| panic!("no outbound {tag}"));
    match outbound["outbounds"].get(0) {
        Some(first) => {
            let default = outbound.get("default").unwrap_or(first);
            sing_box_outcome(config, default.as_str().unwrap())
        }
        None => tag.into(),
    }
}

/// `query`: the type of a DNS query, when this is a DNS rule.
fn sing_box_matches(
    route: &Value,
    rule: &Value,
    flow: &Flow,
    resolved: bool,
    query: Option<&str>,
) -> bool {
    let matches = |rule: &Value| sing_box_matches(route, rule, flow, resolved, query);
    if rule["type"] == "logical" {
        let mut rules = list(&rule["rules"]);
        return match rule["mode"].as_str().unwrap() {
            "or" => rules.any(matches),
            _ => rules.all(matches),
        };
    }
    // All kinds of conditions have to match, but these belong together: one is enough.
    let (mut destination, mut port) = (None, None);
    let any = |group: &mut Option<bool>, matches: bool| {
        *group = Some(group.unwrap_or(false) || matches);
    };
    for (key, value) in rule.as_object().unwrap() {
        let name_is = |test: &dyn Fn(&str, &str) -> bool| {
            flow.name
                .is_some_and(|name| texts(value).iter().any(|entry| test(name, entry)))
        };
        let required = match key.as_str() {
            "action" | "outbound" | "method" | "strategy" | "server" | "rcode" | "no_drop" => true,
            "domain" => {
                any(&mut destination, name_is(&|name, entry| name == entry));
                true
            }
            "domain_suffix" => {
                any(&mut destination, name_is(&under));
                true
            }
            "domain_keyword" => {
                any(
                    &mut destination,
                    name_is(&|name, entry| name.contains(entry)),
                );
                true
            }
            "ip_cidr" => {
                let ip = flow.known_ip(resolved);
                any(
                    &mut destination,
                    ip.is_some_and(|ip| texts(value).iter().any(|cidr| in_cidr(ip, cidr))),
                );
                true
            }
            "rule_set" => {
                let matched = texts(value).iter().any(|tag| {
                    let set = tagged(&route["rule_set"], "tag", tag)
                        .unwrap_or_else(|| panic!("no rule set {tag}"));
                    list(&sing_box_rules(set)).any(matches)
                });
                any(&mut destination, matched);
                true
            }
            "port" => {
                any(&mut port, list(value).any(|entry| *entry == flow.port));
                true
            }
            "port_range" => {
                let ranges = texts(value);
                any(
                    &mut port,
                    ranges.iter().any(|range| in_range(flow.port, range, ':')),
                );
                true
            }
            "protocol" => query.is_some() || (*value == json!(["dns"]) && flow.port == 53),
            "query_type" => texts(value).contains(&query.unwrap()),
            "network" => texts(value).contains(&flow.network),
            "source_ip_cidr" => flow
                .source
                .is_some_and(|ip| texts(value).iter().any(|cidr| in_cidr(ip, cidr))),
            "process_name" => flow
                .process
                .is_some_and(|name| texts(value).contains(&name)),
            other => panic!("condition {other}"),
        };
        if !required {
            return false;
        }
    }
    destination.unwrap_or(true) && port.unwrap_or(true)
}

/// The rules of a rule set. A remote one has to be a preset at its real address.
fn sing_box_rules(set: &Value) -> Value {
    if set["type"] == "inline" {
        return set["rules"].clone();
    }
    assert_eq!(set["type"], "remote");
    assert_eq!(set["format"], "binary");
    let path = set["url"]
        .as_str()
        .unwrap()
        .strip_prefix("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/")
        .and_then(|path| path.strip_suffix(".srs"))
        .unwrap();
    let entries = preset_entries(path);
    if !path.contains("geosite") {
        return json!([{"ip_cidr": entries}]);
    }
    let (suffixes, names): (Vec<&str>, Vec<&str>) =
        entries.iter().partition(|entry| entry.starts_with("+."));
    let suffixes: Vec<&str> = suffixes.iter().map(|entry| &entry[2..]).collect();
    json!([{"domain": names, "domain_suffix": suffixes}])
}

fn route_xray(config: &Value, flow: &Flow) -> String {
    assert_eq!(config["routing"]["domainStrategy"], "IPOnDemand");
    let mut resolved = false;
    let rule = list(&config["routing"]["rules"])
        .find(|rule| {
            !rule.as_object().unwrap().contains_key("inboundTag")
                && xray_matches(rule, flow, &mut resolved)
        })
        // Without a match Xray takes the first outbound.
        .unwrap_or_else(|| panic!("no rule matches"));
    xray_outcome(config, rule)
}

fn xray_matches(rule: &Value, flow: &Flow, resolved: &mut bool) -> bool {
    // Xray checks the address last, and looks a name up only when it gets there.
    let conditions = rule.as_object().unwrap();
    let others = conditions.iter().filter(|(key, _)| *key != "ip");
    for (key, value) in others {
        let matches = match key.as_str() {
            "type" | "outboundTag" | "balancerTag" | "ruleTag" => true,
            "domain" => flow.name.is_some_and(|name| {
                texts(value)
                    .iter()
                    .any(|entry| xray_domain_matches(entry, name))
            }),
            "port" => value
                .as_str()
                .unwrap()
                .split(',')
                .any(|range| in_range(flow.port, range, '-')),
            "network" => value
                .as_str()
                .unwrap()
                .split(',')
                .any(|n| n == flow.network),
            "source" => flow
                .source
                .is_some_and(|ip| texts(value).iter().any(|cidr| in_cidr(ip, cidr))),
            "process" => flow
                .process
                .is_some_and(|name| texts(value).contains(&name)),
            other => panic!("condition {other}"),
        };
        if !matches {
            return false;
        }
    }
    let Some(cidrs) = conditions.get("ip") else {
        return true;
    };
    *resolved = true;
    flow.ip
        .is_some_and(|ip| texts(cidrs).iter().any(|cidr| in_cidr(ip, cidr)))
}

fn xray_domain_matches(entry: &str, name: &str) -> bool {
    match entry.split_once(':').unwrap() {
        ("full", value) => name == value,
        ("domain", value) => under(name, value),
        ("keyword", value) => name.contains(value),
        ("regexp", ".") => true,
        _ => panic!("domain entry {entry}"),
    }
}

fn xray_outcome(config: &Value, rule: &Value) -> String {
    let tag = match rule["balancerTag"].as_str() {
        // The node it uses before the first measurement
        Some(tag) => tagged(&config["routing"]["balancers"], "tag", tag).unwrap()["fallbackTag"]
            .as_str()
            .unwrap(),
        None => rule["outboundTag"].as_str().unwrap(),
    };
    let outbound = tagged(&config["outbounds"], "tag", tag).unwrap();
    match outbound["protocol"].as_str().unwrap() {
        "dns" => "DNS".into(),
        "blackhole" => "REJECT".into(),
        _ => tag.into(),
    }
}

/// Who answers an app's DNS query in sing-box: `fake-ip`, `empty`, `direct`, `proxied`, `local` or
/// `tailscale <outbound>`.
#[track_caller]
fn sing_box_dns(config: &Value, name: &str, query: &str) -> String {
    let dns = &config["dns"];
    if query == "AAAA" && dns["strategy"] == "ipv4_only" {
        return "empty".into();
    }
    let flow = format!("udp {name}:53");
    let flow = Flow::parse(&flow);
    let rule = list(&dns["rules"])
        .find(|rule| sing_box_matches(&config["route"], rule, &flow, false, Some(query)));
    let server = match rule {
        Some(rule) if rule["action"] == "predefined" => return "empty".into(),
        Some(rule) => &rule["server"],
        None => &dns["final"],
    };
    let server = tagged(&dns["servers"], "tag", server.as_str().unwrap()).unwrap();
    match server["type"].as_str().unwrap() {
        "fakeip" => {
            let range = if query == "A" {
                "inet4_range"
            } else {
                "inet6_range"
            };
            assert!(server[range].is_string(), "{name} {query}: {server}");
            "fake-ip".into()
        }
        "local" => "local".into(),
        "tailscale" => format!("tailscale {}", server["endpoint"].as_str().unwrap()),
        _ if server["detour"].is_string() => "proxied".into(),
        _ => "direct".into(),
    }
}

/// The node or `DIRECT` that Xray's own query for a name goes through.
#[track_caller]
fn xray_dns(config: &Value, name: &str) -> String {
    let server = list(&config["dns"]["servers"])
        .find(|server| {
            texts(&server["domains"])
                .iter()
                .any(|entry| xray_domain_matches(entry, name))
        })
        .or_else(|| list(&config["dns"]["servers"]).find(|server| server["domains"].is_null()))
        .unwrap();
    let tag = server["tag"].as_str().unwrap();
    let rule = list(&config["routing"]["rules"])
        .find(|rule| texts(&rule["inboundTag"]).contains(&tag))
        .unwrap();
    xray_outcome(config, rule)
}

/// All nodes by name, with their type and, where there is one, server and port.
fn nodes(target: &str, config: &Value) -> HashMap<String, (String, Option<(String, u64)>)> {
    let (lists, name, kind) = match target {
        "clash" => (vec![&config["proxies"]], "name", "type"),
        "sing-box" => (
            vec![&config["outbounds"], &config["endpoints"]],
            "tag",
            "type",
        ),
        _ => (vec![&config["outbounds"]], "tag", "protocol"),
    };
    lists
        .into_iter()
        .flat_map(list)
        .map(|node| {
            let (address, port) = match node["type"].as_str() {
                Some("wireguard") if target == "sing-box" => {
                    (&node["peers"][0]["address"], &node["peers"][0]["port"])
                }
                _ if target == "clash" => (&node["server"], &node["port"]),
                _ if target == "sing-box" => (&node["server"], &node["server_port"]),
                _ => (&node["settings"]["address"], &node["settings"]["port"]),
            };
            let server = address.as_str().map(|a| (a.into(), port.as_u64().unwrap()));
            let kind = node[kind].as_str().unwrap().to_string();
            (node[name].as_str().unwrap().to_string(), (kind, server))
        })
        .collect()
}

/// The members of a group, as the target writes them.
fn members(target: &str, config: &Value, group: &str) -> Vec<String> {
    let (list, name, members) = match target {
        "clash" => (&config["proxy-groups"], "name", "proxies"),
        "sing-box" => (&config["outbounds"], "tag", "outbounds"),
        _ => (&config["routing"]["balancers"], "tag", "selector"),
    };
    let group = tagged(list, name, group).unwrap_or_else(|| panic!("{target}: no group {group}"));
    texts(&group[members])
        .into_iter()
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------
// Targets and entry points
// ---------------------------------------------------------------------------

#[test]
fn every_entry_point_and_alias_gives_the_same_config() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    for (target, aliases, content_type) in [
        ("clash", ["clash", "mihomo"], "text/yaml; charset=utf-8"),
        (
            "sing-box",
            ["sing-box", "singbox"],
            "application/json; charset=utf-8",
        ),
        (
            "v2ray",
            ["v2ray", "xray"],
            "application/json; charset=utf-8",
        ),
    ] {
        let args = ["--final-policy", "Proxy"];
        let expected = convert(&home, target, &[HK, JP], &args);
        assert!(expected.status.success());
        let expected = String::from_utf8(expected.stdout).unwrap();
        assert!(!nodes(target, &parse(target, &expected)).is_empty());

        for name in aliases {
            let output = convert(&home, name, &[HK, JP], &args);
            assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);

            let query = [
                ("target", name),
                ("sub", HK),
                ("sub", JP),
                ("final", "Proxy"),
            ];
            let encoded = get(&server, "/encode", &query).json();
            assert_eq!(encoded["request"]["target"], target);
            let q = encoded["encoded"].as_str().unwrap();
            let request = json!({"target": name, "subscriptions": [HK, JP], "final_policy": "Proxy",
                "clash_options": {}});
            for reply in [
                get(&server, "/convert", &query),
                get(&server, "/convert", &[("q", q)]),
                get_q(&server, request),
            ] {
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.header("content-type"), Some(content_type));
                assert_eq!(reply.body, expected, "{name}");
            }
        }

        let file = home.path().join("config");
        let output = convert(
            &home,
            target,
            &[HK, JP],
            &["--final-policy", "Proxy", "-o", file.to_str().unwrap()],
        );
        assert!(output.status.success());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), expected);
    }

    // No target means Clash.
    let default = get(&server, "/convert", &[("sub", HK)]);
    let clash = get(&server, "/convert", &[("sub", HK), ("target", "clash")]);
    assert_eq!(default.body, clash.body);
}

#[test]
fn unknown_targets_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    for name in ["surge", "sing_box", "v2"] {
        let reply = get(&server, "/convert", &[("sub", HK), ("target", name)]);
        assert_eq!(reply.status, 400, "{name}");
        for message in [reply.body, failure(&home, name, &[HK], &[])] {
            for target in TARGETS {
                assert!(message.contains(target), "{message}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

/// Node name, source (a link, or the fields of a Clash node), a secret that has to arrive, and the
/// type in sing-box and Xray; None where the node has to be skipped.
type NodeCase = (
    &'static str,
    String,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

fn b64(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

fn link_cases() -> Vec<NodeCase> {
    let at = "n.example.com:1001";
    let vmess = json!({"v": "2", "ps": "VMess", "add": "n.example.com", "port": "1001", "id": UUID,
        "aid": "0", "net": "ws", "path": "/ws", "tls": "tls"});
    let ssr = format!(
        "{at}:origin:aes-256-cfb:plain:{}/?remarks={}",
        b64("secret"),
        b64("SSR")
    );
    let ss = Some("shadowsocks");
    vec![
        (
            "SS",
            format!("ss://{}@{at}#SS", b64("aes-128-gcm:secret")),
            "secret",
            ss,
            ss,
        ),
        (
            "SS 2022",
            format!(
                "ss://{}@{at}#SS%202022",
                b64("2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==")
            ),
            "AAECAwQFBgcICQoLDA0ODw==",
            ss,
            ss,
        ),
        (
            "VMess",
            format!("vmess://{}", b64(&vmess.to_string())),
            UUID,
            Some("vmess"),
            Some("vmess"),
        ),
        (
            "Trojan",
            format!("trojan://secret@{at}?sni=a.example.com#Trojan"),
            "secret",
            Some("trojan"),
            Some("trojan"),
        ),
        (
            "VLESS",
            format!("vless://{UUID}@{at}?security=tls&type=ws&path=%2Fws#VLESS"),
            UUID,
            Some("vless"),
            Some("vless"),
        ),
        (
            "REALITY",
            format!(
                "vless://{UUID}@{at}?security=reality&sni=a.example.com&fp=chrome&pbk={REALITY_KEY}\
                 &sid=ab12&type=tcp&flow=xtls-rprx-vision#REALITY"
            ),
            REALITY_KEY,
            Some("vless"),
            Some("vless"),
        ),
        ("SSR", format!("ssr://{}", b64(&ssr)), "secret", None, None),
        (
            "AnyTLS",
            format!("anytls://secret@{at}#AnyTLS"),
            "secret",
            Some("anytls"),
            None,
        ),
        (
            "Hysteria",
            format!(
                "hysteria://{at}?auth=secret&upmbps=10&downmbps=50&peer=a.example.com#Hysteria"
            ),
            "secret",
            Some("hysteria"),
            None,
        ),
        (
            "Hysteria 2",
            format!("hysteria2://secret@{at}#Hysteria%202"),
            "secret",
            Some("hysteria2"),
            None,
        ),
        (
            "Hy2",
            format!("hy2://secret@{at}#Hy2"),
            "secret",
            Some("hysteria2"),
            None,
        ),
        (
            "TUIC",
            format!("tuic://{UUID}:secret@{at}#TUIC"),
            UUID,
            Some("tuic"),
            None,
        ),
        (
            "SOCKS",
            format!("socks5://user:secret@{at}#SOCKS"),
            "secret",
            Some("socks"),
            Some("socks"),
        ),
        (
            "HTTP",
            format!("http://user:secret@{at}#HTTP"),
            "secret",
            Some("http"),
            Some("http"),
        ),
        (
            "HTTPS",
            format!("https://user:secret@{at}#HTTPS"),
            "secret",
            Some("http"),
            Some("http"),
        ),
    ]
}

fn yaml_cases() -> Vec<NodeCase> {
    let ss = Some("shadowsocks");
    let mut cases: Vec<NodeCase> = vec![
        (
            "SS",
            "type: ss, cipher: aes-128-gcm, password: secret".into(),
            "secret",
            ss,
            ss,
        ),
        (
            "VMess",
            format!("type: vmess, uuid: {UUID}, alterId: 0, cipher: auto, tls: true"),
            UUID,
            Some("vmess"),
            Some("vmess"),
        ),
        (
            "VLESS",
            format!("type: vless, uuid: {UUID}, tls: true"),
            UUID,
            Some("vless"),
            Some("vless"),
        ),
        (
            "REALITY",
            format!(
                "type: vless, uuid: {UUID}, tls: true, servername: a.example.com, client-fingerprint: \
                 chrome, reality-opts: {{public-key: {REALITY_KEY}, short-id: ab12}}"
            ),
            REALITY_KEY,
            Some("vless"),
            Some("vless"),
        ),
        (
            "Trojan",
            "type: trojan, password: secret".into(),
            "secret",
            Some("trojan"),
            Some("trojan"),
        ),
        (
            "SOCKS",
            "type: socks5, username: user, password: secret".into(),
            "secret",
            Some("socks"),
            Some("socks"),
        ),
        (
            "HTTP",
            "type: http, username: user, password: secret".into(),
            "secret",
            Some("http"),
            Some("http"),
        ),
        (
            "Hysteria",
            "type: hysteria, auth-str: secret, up: 10, down: 50".into(),
            "secret",
            Some("hysteria"),
            None,
        ),
        (
            "Hysteria 2",
            "type: hysteria2, password: secret".into(),
            "secret",
            Some("hysteria2"),
            None,
        ),
        (
            "TUIC",
            format!("type: tuic, uuid: {UUID}, password: secret"),
            UUID,
            Some("tuic"),
            None,
        ),
        (
            "AnyTLS",
            "type: anytls, password: secret".into(),
            "secret",
            Some("anytls"),
            None,
        ),
        (
            "SSH",
            "type: ssh, username: user, password: secret".into(),
            "secret",
            Some("ssh"),
            None,
        ),
        (
            "WireGuard",
            format!("type: wireguard, ip: 10.0.0.2, private-key: {KEY32}, public-key: {KEY32}"),
            KEY32,
            Some("wireguard"),
            None,
        ),
        (
            "SSR",
            "type: ssr, cipher: aes-256-cfb, password: secret, protocol: origin, obfs: plain"
                .into(),
            "secret",
            None,
            None,
        ),
        // Both could be used, but not as the node says.
        (
            "Cipher",
            "type: ss, cipher: no-such-cipher, password: secret".into(),
            "secret",
            None,
            None,
        ),
        (
            "UUID",
            "type: vless, uuid: 'secret, not a UUID', tls: true, reality-opts: {public-key: short}"
                .into(),
            "secret",
            None,
            None,
        ),
    ];
    for kind in [
        "snell",
        "mieru",
        "sudoku",
        "masque",
        "trusttunnel",
        "openvpn",
        "gost-relay",
        "tailscale",
        "a-future-type",
    ] {
        cases.push((
            kind,
            format!("type: {kind}, psk: secret"),
            "secret",
            None,
            None,
        ));
    }
    cases
}

/// Every protocol is in the config with its server and its secret, or skipped with a warning.
#[track_caller]
fn check_nodes(subscription: &str, cases: &[NodeCase]) {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&[("/all", subscription)]);
    for target in TARGETS {
        let (config, warnings) = config(&home, target, &[&upstream.url("/all")], &[]);
        let nodes = nodes(target, &config);
        let in_proxy = members(target, &config, "Proxy");
        for (name, source, secret, sing_box, xray) in cases {
            let context = format!("{target}: {name} ({source})");
            let expected = match target {
                "sing-box" => *sing_box,
                "v2ray" => *xray,
                // Clash gets every node, also those of unknown types.
                _ => Some(""),
            };
            assert_eq!(
                in_proxy.iter().any(|member| member == name),
                expected.is_some(),
                "{context}"
            );
            let Some(expected) = expected else {
                assert!(!nodes.contains_key(*name), "{context}");
                continue;
            };
            let (kind, server) = &nodes[*name];
            if target != "clash" {
                assert_eq!(kind, expected, "{context}");
            }
            assert_eq!(
                *server,
                Some(("n.example.com".to_string(), 1001)),
                "{context}"
            );
            let lists = ["proxies", "outbounds", "endpoints"];
            let node = lists
                .iter()
                .flat_map(|key| list(&config[*key]))
                .find(|node| node["tag"] == *name || node["name"] == *name)
                .unwrap();
            assert!(node.to_string().contains(secret), "{context}: {node}");
        }

        let skipped = cases
            .iter()
            .filter(|(_, _, _, sing_box, xray)| match target {
                "sing-box" => sing_box.is_none(),
                "v2ray" => xray.is_none(),
                _ => false,
            });
        let skipped: Vec<&str> = skipped.map(|case| case.0).collect();
        assert_eq!(
            warnings.is_empty(),
            skipped.is_empty(),
            "{target}: {warnings:?}"
        );
        if !skipped.is_empty() {
            let warning = warnings
                .iter()
                .find(|w| w.starts_with(&format!("Skipped {} node", skipped.len())))
                .unwrap_or_else(|| panic!("{target}: {skipped:?}: {warnings:?}"));
            // At most five are named.
            let named = skipped.iter().filter(|name| warning.contains(**name));
            assert!(named.count() >= skipped.len().min(5), "{target}: {warning}");
        }
        // A warning may name a node, but nothing else of it.
        for warning in &warnings {
            for private in ["secret", UUID, "n.example.com"] {
                assert!(!warning.contains(private), "{warning}");
            }
        }
    }
}

#[test]
fn every_protocol_from_links() {
    let cases = link_cases();
    let links: Vec<&str> = cases.iter().map(|case| case.1.as_str()).collect();
    check_nodes(&links.join("\n"), &cases);
    check_nodes(&b64(&links.join("\n")), &cases);
}

#[test]
fn every_protocol_from_clash_yaml() {
    let cases = yaml_cases();
    let mut yaml = String::from("proxies:\n");
    for (name, fields, ..) in &cases {
        yaml += &format!("  - {{name: {name}, server: n.example.com, port: 1001, {fields}}}\n");
    }
    check_nodes(&yaml, &cases);
}

#[test]
fn a_subscription_without_usable_nodes_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    for target in JSON_TARGETS {
        let reply = get(&server, "/convert", &[("sub", SSR), ("target", target)]);
        assert_eq!(reply.status, 400, "{}", reply.body);
        for message in [reply.body, failure(&home, target, &[SSR], &[])] {
            assert!(message.contains("Old 1"), "{message}");
            assert!(message.contains("ssr"), "{message}");
            assert!(!message.contains("old.example.com"), "{message}");
        }
    }
    let (clash, _) = config(&home, "clash", &[SSR], &[]);
    assert!(nodes("clash", &clash).contains_key("Old 1"));
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// Overlapping lists, so that the order shows.
const LISTS: [(&str, &str); 4] = [
    (
        "/block.list",
        "DOMAIN-SUFFIX,ads.example\nDOMAIN,tracker.shop.example\n",
    ),
    (
        "/shop.txt",
        "# comment\nDOMAIN-SUFFIX,shop.example\n\nIP-CIDR,203.0.113.0/24,no-resolve\n",
    ),
    (
        "/direct.yaml",
        "payload:\n  - DOMAIN-SUFFIX,cn.example\n  - DOMAIN-SUFFIX,ads.example\n  \
         - IP-CIDR,198.51.100.0/24\n  - IP-CIDR6,2001:db8:5::/48\n",
    ),
    (
        "/media.list",
        "DOMAIN-KEYWORD,video\nPROCESS-NAME,player\nDST-PORT,8000-8100\n\
         SRC-IP-CIDR,192.168.9.0/24\n",
    ),
];

#[test]
fn rules_send_traffic_to_the_same_place_in_every_target() {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&LISTS);
    let rules = [
        format!("{}>REJECT", upstream.url("/block.list")),
        format!("{}>JP 1", upstream.url("/shop.txt")),
        format!("{}>DIRECT", upstream.url("/direct.yaml")),
        format!("{}>US 1", upstream.url("/media.list")),
    ];
    // Connection, where it goes, and where it goes in `strict-block` if that differs
    let cases = [
        ("tcp ads.example:443", "REJECT", None),
        ("tcp a.b.ads.example:443", "REJECT", None),
        ("tcp tracker.shop.example:443", "REJECT", None),
        ("tcp x.tracker.shop.example:443", "JP 1", None),
        ("tcp shop.example:443", "JP 1", None),
        ("tcp 203.0.113.9:443", "JP 1", None),
        ("tcp notshop.example:443", "HK 1", None),
        ("tcp cn.example:443", "DIRECT", None),
        ("tcp video.cn.example:443", "DIRECT", None),
        ("tcp 198.51.100.7:443", "DIRECT", None),
        ("tcp other.example:443 ip=198.51.100.7", "DIRECT", None),
        // A domain rule further up wins over the address.
        ("tcp shop.example:443 ip=198.51.100.7", "JP 1", None),
        ("tcp video.example:443 ip=198.51.100.7", "DIRECT", None),
        ("tcp video.example:443 ip=192.0.2.1", "US 1", None),
        ("tcp 192.0.2.1:8000", "US 1", None),
        ("tcp 192.0.2.1:8100", "US 1", None),
        ("tcp 192.0.2.1:8101", "HK 1", None),
        ("tcp 192.0.2.1:443 from=192.168.9.4", "US 1", None),
        ("tcp 192.0.2.1:443 from=192.168.8.4", "HK 1", None),
        ("tcp 192.0.2.1:443 process=player", "US 1", None),
        ("tcp other.example:443 ip=192.0.2.1", "HK 1", None),
        // UDP: what the rules know goes their way, the rest is dropped.
        ("udp shop.example:443", "JP 1", None),
        ("udp cn.example:443", "DIRECT", None),
        ("udp other.example:443 ip=192.0.2.1", "REJECT", None),
        ("udp 192.0.2.1:443", "REJECT", None),
        // STUN and TURN come before the rule sets.
        ("udp 192.0.2.1:3478", "HK 1", None),
        ("tcp 198.51.100.7:5349", "HK 1", None),
        ("udp cn.example:3478", "HK 1", None),
        ("udp stun.cn.example:10000", "HK 1", None),
        ("udp turn.cn.example:10000", "HK 1", None),
        ("udp 198.51.100.7:19302", "HK 1", None),
        ("tcp 198.51.100.7:19302", "DIRECT", None),
        ("udp 192.0.2.1:53", "DNS", None),
        // IPv6
        ("tcp [::1]:8000", "DIRECT", None),
        ("tcp [2001:db8:5::1]:443", "DIRECT", Some("REJECT")),
        ("tcp [2001:db8:6::1]:443", "HK 1", Some("REJECT")),
        ("udp [2001:db8:6::1]:443", "REJECT", None),
        ("udp [2001:db8:6::1]:3478", "HK 1", Some("REJECT")),
    ];
    for target in TARGETS {
        for mode in IPV6_MODES {
            let mut args = vec!["--inline-rules", "--final-policy", "Proxy"];
            args.extend(["--ipv6-mode", mode]);
            for rule in &rules {
                args.extend(["--rule", rule]);
            }
            let (config, warnings) = config(&home, target, &[HK, JP, US], &args);
            // Xray cannot keep names out of an address rule, and says so for the list that has one.
            if target == "v2ray" {
                assert_eq!(warnings.len(), 1, "{warnings:?}");
                assert!(warnings[0].contains("no-resolve"), "{warnings:?}");
                assert!(warnings[0].ends_with(": rule set 2."), "{warnings:?}");
            } else {
                assert!(warnings.is_empty(), "{target}: {warnings:?}");
            }
            for (flow, expected, strict) in cases {
                let expected = match strict {
                    Some(strict) if mode == "strict-block" => strict,
                    _ => expected,
                };
                assert_eq!(
                    route(target, &config, flow),
                    expected,
                    "{target}, {mode}: {flow}"
                );
            }
        }
    }
}

#[test]
fn presets_work_downloaded_by_the_client_and_inline() {
    let home = tempfile::tempdir().unwrap();
    cache_presets(&home);
    let cases = [
        ("tcp www.google.example:443", "HK 1"),
        ("tcp www.gstatic.example:443", "HK 1"),
        ("tcp a.www.gstatic.example:443 ip=192.0.2.1", "DIRECT"),
        ("tcp cn.example:443", "JP 1"),
        ("tcp 203.0.113.9:443", "HK 1"),
        ("tcp other.example:443 ip=203.0.113.9", "HK 1"),
        ("tcp other.example:443 ip=198.51.100.9", "JP 1"),
        ("tcp 192.0.2.1:443", "DIRECT"),
    ];
    for target in TARGETS {
        for mode in [&[][..], &["--inline-rules"], &["--mrs-rules"]] {
            let mut args = vec![
                "-r",
                "geosite:google>Proxy",
                "-r",
                "geosite:cn>JP 1",
                "-r",
                "asn:13335>Proxy",
                "-r",
                "geoip:cn>JP 1",
            ];
            args.extend(mode);
            let (config, _) = config(&home, target, &[HK, JP], &args);
            for (flow, expected) in cases {
                assert_eq!(
                    route(target, &config, flow),
                    expected,
                    "{target} {mode:?}: {flow}"
                );
            }
            if target == "sing-box" {
                let inline = mode == ["--inline-rules"];
                for set in list(&config["route"]["rule_set"]) {
                    assert_eq!(set["type"] == "inline", inline, "{mode:?}: {set}");
                }
            }
        }
    }
    // Only Xray needs the files in any case.
    let home = tempfile::tempdir().unwrap();
    for target in TARGETS {
        let args = ["-r", "geosite:google>Proxy"];
        if target != "v2ray" {
            config(&home, target, &[HK], &args);
            continue;
        }
        let error = failure(&home, target, &[HK], &args);
        assert!(error.contains("geosite:google"), "{error}");
        assert!(!error.contains("githubusercontent"), "{error}");
    }
}

#[test]
fn custom_rule_files_by_format() {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&[
        (
            "/private/a.list",
            "DOMAIN-SUFFIX,a.example\nnonsense\nDOMAIN\nIP-CIDR,999.1.1.1/8\nDOMAIN,b.example\n",
        ),
        ("/private/a.yaml", "payload:\n  - DOMAIN-SUFFIX,a.example\n"),
        ("/private/a.txt", "DOMAIN-SUFFIX,a.example\n"),
        ("/private/none", "DOMAIN-SUFFIX,a.example\n"),
    ]);
    let rule = |file: &str| format!("{}?token=hidden>Proxy", upstream.url(file));
    for target in JSON_TARGETS {
        for file in ["a.list", "a.yaml", "a.txt", "none"] {
            let args = ["-r", &rule(&format!("/private/{file}"))];
            let (config, warnings) = config(&home, target, &[HK], &args);
            let text = config.to_string();
            assert!(
                !text.contains("private") && !text.contains("hidden"),
                "{text}"
            );
            if target == "sing-box" {
                let (tag, group) = match file {
                    "none" => ("rules", "Custom"),
                    _ => ("a", "a"),
                };
                assert_eq!(config["route"]["rule_set"][0]["tag"], tag);
                assert_eq!(members(target, &config, group), ["Proxy", "DIRECT"]);
            }
            assert_eq!(
                route(target, &config, "tcp www.a.example:443"),
                "HK 1",
                "{file}"
            );
            // Three bad lines are reported, and the good one after them still counts.
            if file == "a.list" {
                assert_eq!(route(target, &config, "tcp b.example:443"), "HK 1");
                assert!(
                    warnings.iter().any(|w| w.contains('3')) && warnings.len() == 1,
                    "{warnings:?}"
                );
                assert!(!warnings[0].contains("private") && !warnings[0].contains("hidden"));
            } else {
                assert!(warnings.is_empty(), "{file}: {warnings:?}");
            }
        }
    }

    // sing-box downloads its own formats itself.
    let before = upstream.requests().len();
    for (file, format) in [("a.srs", "binary"), ("a.json", "source")] {
        let args = ["-r", &rule(&format!("/private/{file}"))];
        let (config, _) = config(&home, "sing-box", &[HK], &args);
        let sets = &config["route"]["rule_set"];
        assert_eq!(sets.as_array().unwrap().len(), 1);
        assert_eq!(sets[0]["type"], "remote");
        assert_eq!(sets[0]["format"], format);
        let url = upstream.url(&format!("/private/{file}?token=hidden"));
        assert_eq!(sets[0]["url"], *url);
        let used = list(&config["route"]["rules"])
            .find(|rule| texts(&rule["rule_set"]) == [sets[0]["tag"].as_str().unwrap()])
            .unwrap();
        let outbound = used["outbound"].as_str().unwrap();
        assert_eq!(sing_box_outcome(&config, outbound), "HK 1");
    }

    let server = serve(&home);
    for (target, file, client) in [
        ("sing-box", "a.mrs", "Clash"),
        ("v2ray", "a.mrs", "Clash"),
        ("v2ray", "a.srs", "sing-box"),
        ("v2ray", "a.json", "sing-box"),
    ] {
        let rule = rule(&format!("/private/{file}"));
        let query = [("sub", HK), ("target", target), ("rules", &rule)];
        let reply = get(&server, "/convert", &query);
        assert_eq!(reply.status, 400, "{target} {file}");
        for message in [reply.body, failure(&home, target, &[HK], &["-r", &rule])] {
            assert!(message.contains(client), "{message}");
            assert!(!message.contains("hidden"), "{message}");
            assert!(!message.contains("private"), "{message}");
        }
    }
    assert_eq!(upstream.requests().len(), before, "nothing was fetched");
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[test]
fn sing_box_dns_follows_the_rules_and_modes() {
    let home = tempfile::tempdir().unwrap();
    cache_presets(&home);
    for rules in [&[][..], &["--inline-rules"]] {
        for dns_mode in ["fake-ip", "redir-host"] {
            for ipv6_mode in IPV6_MODES {
                for final_policy in ["Proxy", "DIRECT"] {
                    let mut args = vec![
                        "-r",
                        "geosite:google>Proxy",
                        "-r",
                        "geosite:cn>DIRECT",
                        "-r",
                        "geoip:cn>DIRECT",
                    ];
                    args.extend(["--dns-mode", dns_mode, "--ipv6-mode", ipv6_mode]);
                    args.extend(["--final-policy", final_policy]);
                    args.extend(rules);
                    let (config, _) = config(&home, "sing-box", &[HK], &args);
                    let check = |name: &str, query: &str, expected: &str| {
                        let answer = sing_box_dns(&config, name, query);
                        assert_eq!(answer, expected, "{name} {query}: {args:?}");
                    };
                    let strict = ipv6_mode == "strict-block";

                    let proxied = match dns_mode {
                        "fake-ip" => "fake-ip",
                        _ => "proxied",
                    };
                    let proxied_v6 = match (dns_mode, ipv6_mode) {
                        (_, "strict-block") | ("fake-ip", "rule-based") => "empty",
                        _ => proxied,
                    };
                    check("www.google.example", "A", proxied);
                    check("www.google.example", "AAAA", proxied_v6);
                    check("www.cn.example", "A", "direct");
                    let direct_v6 = if strict { "empty" } else { "direct" };
                    check("www.cn.example", "AAAA", direct_v6);
                    if final_policy == "Proxy" {
                        check("other.example", "A", proxied);
                        check("other.example", "AAAA", proxied_v6);
                    } else {
                        check("other.example", "A", "direct");
                        check("other.example", "AAAA", direct_v6);
                    }
                    check("printer.lan", "A", "local");
                }
            }
        }
    }
}

#[test]
fn xray_dns_follows_the_rules_and_modes() {
    let home = tempfile::tempdir().unwrap();
    cache_presets(&home);
    for dns_mode in ["fake-ip", "redir-host"] {
        for ipv6_mode in IPV6_MODES {
            for (final_policy, other) in [("Proxy", "HK 1"), ("DIRECT", "DIRECT")] {
                let args = [
                    "-r",
                    "geosite:google>Proxy",
                    "-r",
                    "geosite:cn>DIRECT",
                    "--dns-mode",
                    dns_mode,
                    "--ipv6-mode",
                    ipv6_mode,
                    "--final-policy",
                    final_policy,
                ];
                let (config, _) = config(&home, "v2ray", &[HK], &args);
                for (name, expected) in [
                    ("www.google.example", "HK 1"),
                    ("www.cn.example", "DIRECT"),
                    ("other.example", other),
                    // The way to the node cannot go through the node.
                    ("hk.example.com", "DIRECT"),
                ] {
                    assert_eq!(xray_dns(&config, name), expected, "{name}: {args:?}");
                }
                let strict = ipv6_mode == "strict-block";
                assert_eq!(config["dns"]["queryStrategy"] == "UseIPv4", strict);
                let direct = tagged(&config["outbounds"], "tag", "DIRECT").unwrap();
                let strategy = direct["streamSettings"]["sockopt"]["domainStrategy"]
                    .as_str()
                    .unwrap();
                assert_eq!(strategy.ends_with("IPv4"), strict, "{strategy}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Groups and policies
// ---------------------------------------------------------------------------

fn group(name: &str, kind: &str, filter: Option<&str>, extra: &[&str]) -> Value {
    let mut group = json!({"name": name, "type": kind, "extra_proxies": extra});
    if let Some(filter) = filter {
        group["filter"] = json!(filter);
    }
    group
}

fn policy_group(name: &str, members: &[&str]) -> Value {
    let mut group = group(name, "select", None, members);
    group["policy_only"] = json!(true);
    group
}

/// A rule set of the test's upstream with one domain: `<name>.example`.
fn rule(upstream: &Upstream, name: &str, policy: &str) -> Value {
    json!({"source": upstream.url(&format!("/{name}.list")), "policy": policy,
        "behavior": "classical", "inline": true})
}

fn one_domain_lists() -> Upstream {
    Upstream::start(&[
        ("/a.list", "DOMAIN-SUFFIX,a.example\n"),
        ("/b.list", "DOMAIN-SUFFIX,b.example\n"),
        ("/c.list", "DOMAIN-SUFFIX,c.example\n"),
        ("/d.list", "DOMAIN-SUFFIX,d.example\n"),
    ])
}

#[test]
fn groups_and_policies_keep_their_names() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in TARGETS {
        let request = json!({
            "target": target,
            "subscriptions": [HK, JP, US],
            "proxy_groups": [
                group("Main", "select", None, &["DIRECT"]),
                group("Asia", "url-test", Some("HK"), &["JP 1"]),
                group("Spread", "load-balance", Some("JP"), &["US 1"]),
                group("Backup", "fallback", Some("US"), &["JP 1"]),
            ],
            "rule_sets": [
                rule(&lists, "a", "Asia"),
                rule(&lists, "b", "Spread"),
                rule(&lists, "c", "US 1"),
                rule(&lists, "d", "Backup"),
            ],
            "final_policy": "Main",
        });
        let (config, _) = config_q(&server, request);
        for (flow, expected) in [
            ("tcp a.example:443", "HK 1"),
            ("tcp b.example:443", "JP 1"),
            ("tcp c.example:443", "US 1"),
            ("tcp d.example:443", "US 1"),
            ("tcp other.example:443", "HK 1"),
        ] {
            assert_eq!(route(target, &config, flow), expected, "{target}: {flow}");
        }
        assert_eq!(members(target, &config, "Asia"), ["HK 1", "JP 1"]);
        assert_eq!(members(target, &config, "Spread"), ["JP 1", "US 1"]);
        assert_eq!(members(target, &config, "Backup"), ["US 1", "JP 1"]);
        let kinds = match target {
            "sing-box" => ["Main", "Asia", "Spread", "Backup"].map(|name| {
                tagged(&config["outbounds"], "tag", name).unwrap()["type"]
                    .as_str()
                    .unwrap()
            }),
            "v2ray" => ["Main", "Asia", "Spread", "Backup"].map(|name| {
                tagged(&config["routing"]["balancers"], "tag", name).unwrap()["strategy"]["type"]
                    .as_str()
                    .unwrap()
            }),
            _ => continue,
        };
        match target {
            "sing-box" => assert_eq!(kinds, ["selector", "urltest", "urltest", "urltest"]),
            _ => assert_eq!(kinds, ["leastPing", "leastPing", "random", "leastPing"]),
        }
    }
}

/// An Xray balancer matches tags by prefix, so `HK` must not catch `HK 2`.
#[test]
fn a_group_gets_only_its_own_nodes() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let node =
        |name: &str| format!("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@{name}.example.com:8388#HK{name}");
    let (hk, other) = (
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@hk.example.com:8388#HK",
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@jp.example.com:8388#JP",
    );
    let subscription = [hk, other, &node("2"), &node("3")].join("\n");
    let upstream = Upstream::start(&[("/sub", &subscription)]);
    for target in TARGETS {
        let (config, _) = config_q(
            &server,
            json!({
                "target": target,
                "subscriptions": [upstream.url("/sub")],
                "proxy_groups": [
                    group("Proxy", "select", None, &[]),
                    group("Short", "url-test", Some("JP"), &["HK"]),
                ],
                "final_policy": "Short",
            }),
        );
        let members = members(target, &config, "Short");
        let all = nodes(target, &config);
        let mut chosen: Vec<&str> = all
            .iter()
            .filter(|(tag, _)| match target {
                "v2ray" => members.iter().any(|prefix| tag.starts_with(prefix)),
                _ => members.contains(tag),
            })
            .filter_map(|(_, (_, server))| Some(server.as_ref()?.0.as_str()))
            .collect();
        chosen.sort();
        assert_eq!(chosen, ["hk.example.com", "jp.example.com"], "{target}");
    }
}

#[test]
fn policies_of_skipped_nodes_never_go_direct() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in JSON_TARGETS {
        let request = json!({
            "target": target,
            "subscriptions": [SSR, HK],
            "proxy_groups": [
                group("Proxy", "select", None, &["DIRECT"]),
                group("Old", "url-test", Some("Old"), &[]),
                group("Pick", "select", Some("Old"), &["DIRECT"]),
            ],
            "rule_sets": [
                rule(&lists, "a", "Old 1"),
                rule(&lists, "b", "Old"),
                rule(&lists, "c", "DIRECT"),
                rule(&lists, "d", "Pick"),
            ],
            "final_policy": "Old 1",
        });
        let (config, warnings) = config_q(&server, request);
        for (flow, expected) in [
            ("tcp a.example:443", "HK 1"),
            ("tcp b.example:443", "HK 1"),
            ("tcp c.example:443", "DIRECT"),
            ("tcp d.example:443", "HK 1"),
            ("tcp other.example:443", "HK 1"),
        ] {
            assert_eq!(route(target, &config, flow), expected, "{target}: {flow}");
        }
        assert!(!config.to_string().contains("Old 1"), "{target}");
        // One for the node, one for its policies, one for the groups.
        for named in ["Old 1 (ssr)", "Old 1 uses Proxy", "no usable members"] {
            assert!(
                warnings.iter().any(|w| w.contains(named)),
                "{target}: {named}: {warnings:?}"
            );
        }
    }
}

/// The JSON clients refuse two things with one name. The name means the group then, as in Clash, and
/// the node gets another one.
#[test]
fn nodes_with_the_name_of_something_else_are_kept() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let node =
        |name: &str, host: &str| format!("trojan://pw@{host}.example.com:443?sni=x.example#{name}");
    let other = "tcp other.example:443";
    for target in JSON_TARGETS {
        for name in ["Proxy", "Auto", "DIRECT", "REJECT"] {
            let args = ["--final-policy", "Proxy"];
            let (config, warnings) = config(&home, target, &[&node(name, "a")], &args);
            let renamed = format!("{name}-2");
            assert_eq!(route(target, &config, other), renamed, "{target}");
            assert_eq!(warnings.len(), 1, "{target}: {warnings:?}");
            assert!(
                warnings[0].contains(&format!("{name} (now {renamed})")),
                "{warnings:?}"
            );
        }

        // The filter still finds the node, and the names in the request mean the groups.
        let lists = one_domain_lists();
        let (config, _) = config_q(
            &server,
            json!({
                "target": target,
                "subscriptions": [node("HK", "hk"), node("US", "us")],
                "proxy_groups": [
                    group("Proxy", "select", None, &["DIRECT"]),
                    group("HK", "url-test", Some("HK"), &[]),
                    policy_group("US", &["DIRECT", "HK"]),
                ],
                "rule_sets": [rule(&lists, "a", "US")],
                "final_policy": "HK",
            }),
        );
        assert_eq!(route(target, &config, other), "HK-2", "{target}");
        assert_eq!(route(target, &config, "tcp a.example:443"), "DIRECT");
        let servers = nodes(target, &config);
        for (name, host) in [("HK-2", "hk.example.com"), ("US-2", "us.example.com")] {
            let server = servers[name].1.as_ref();
            assert_eq!(
                server.map(|(host, _)| host.as_str()),
                Some(host),
                "{target}"
            );
        }

        // The Tailscale outbound keeps its name, and a client without Tailscale has the node left.
        let (config, warnings) = config_q(
            &server,
            json!({
                "target": target,
                "subscriptions": [node("home", "home")],
                "tailscale_outbounds": [{"name": "home"}],
                "final_policy": "Proxy",
            }),
        );
        assert_eq!(route(target, &config, other), "home-2", "{target}");
        assert!(
            warnings.iter().any(|w| w.contains("home (now home-2)")),
            "{warnings:?}"
        );
    }
}

/// Also when `Proxy`, which usually takes the place of a skipped node, goes direct itself
#[test]
fn skipped_nodes_never_go_direct_with_the_main_group() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in JSON_TARGETS {
        let (config, _) = config_q(
            &server,
            json!({
                "target": target,
                "subscriptions": [SSR, HK],
                "proxy_groups": [policy_group("Proxy", &["DIRECT", "HK 1"])],
                "rule_sets": [rule(&lists, "a", "Old 1"), rule(&lists, "b", "Proxy")],
                "final_policy": "Old 1",
            }),
        );
        for (flow, expected) in [
            ("tcp a.example:443", "HK 1"),
            ("tcp b.example:443", "DIRECT"),
            ("tcp other.example:443", "HK 1"),
        ] {
            assert_eq!(route(target, &config, flow), expected, "{target}: {flow}");
        }
    }
}

/// A direct node is no proxy, and one that rejects blocks: they are other names for DIRECT and REJECT.
#[test]
fn direct_and_reject_nodes_mean_the_built_in_policies() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    let ssr = "  - {name: HK, type: ssr, server: hk.example.com, port: 1, cipher: aes-256-cfb, \
               password: p, protocol: origin, obfs: plain}\n";
    let direct = "  - {name: direct node, type: direct}\n";
    let reject = "  - {name: no ads, type: reject}\n";
    let us = "  - {name: US, type: trojan, server: us.example.com, port: 443, password: p}\n";
    let chained = "  - {name: chained, type: trojan, server: c.example.com, port: 443, password: p, \
                   dialer-proxy: direct node}\n";
    let yaml = |nodes: &[&str]| format!("proxies:\n{}", nodes.concat());
    let upstream = Upstream::start(&[
        ("/gone", &yaml(&[ssr, direct, reject])),
        ("/one-left", &yaml(&[ssr, direct, us, reject])),
        ("/none-gone", &yaml(&[direct, us, reject, chained])),
        ("/only-direct", &yaml(&[direct])),
    ]);
    let other = "tcp other.example:443";
    for target in JSON_TARGETS {
        let request = |file: &str| {
            json!({
                "target": target,
                "subscriptions": [upstream.url(file)],
                "rule_sets": [
                    rule(&lists, "a", "no ads"),
                    rule(&lists, "b", "direct node"),
                    rule(&lists, "c", "Blocked"),
                ],
                "proxy_groups": [
                    group("Proxy", "select", None, &["DIRECT"]),
                    group("Auto", "url-test", None, &[]),
                    policy_group("Blocked", &["no ads", "Proxy"]),
                ],
                "final_policy": "Proxy",
            })
        };
        // The only proxy is unusable.
        let reply = get_q(&server, request("/gone"));
        assert_eq!(reply.status, 400, "{target}: {}", reply.body);
        assert!(reply.body.contains("HK (ssr)"), "{}", reply.body);

        // The next proxy takes its place. Also if nothing is skipped, the nodes that are no proxies
        // come last.
        for (file, expected) in [
            ("/one-left", "US"),
            ("/none-gone", "US"),
            ("/only-direct", "DIRECT"),
        ] {
            let mut request = request(file);
            if file == "/only-direct" {
                request["rule_sets"] = json!([]);
                request["proxy_groups"] = json!([group("Proxy", "select", None, &[])]);
            }
            let (config, _) = config_q(&server, request);
            assert_eq!(route(target, &config, other), expected, "{target} {file}");
            let text = config.to_string();
            assert!(
                !text.contains("direct node") && !text.contains("no ads"),
                "{text}"
            );
            if file == "/only-direct" {
                continue;
            }
            for (flow, expected) in [
                ("tcp a.example:443", "REJECT"),
                ("tcp b.example:443", "DIRECT"),
                ("tcp c.example:443", "REJECT"),
            ] {
                assert_eq!(route(target, &config, flow), expected, "{target}: {flow}");
            }
        }
        let (config, _) = config_q(&server, request("/none-gone"));
        assert!(nodes(target, &config).contains_key("chained"), "{target}");
    }
}

/// A group that tests its members picks DIRECT by itself if that is one of them.
#[test]
fn what_replaces_a_skipped_node_cannot_go_direct_by_itself() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in JSON_TARGETS {
        for kind in ["url-test", "fallback", "load-balance"] {
            let (config, warnings) = config_q(
                &server,
                json!({
                    "target": target,
                    "subscriptions": [SSR, US, JP],
                    "proxy_groups": [
                        group("Main", kind, None, &["DIRECT"]),
                        policy_group("Pick", &["Old 1", "Main", "DIRECT"]),
                    ],
                    "rule_sets": [rule(&lists, "a", "Old 1"), rule(&lists, "b", "Pick")],
                    "clash_options": {"dns": {"nameserver": ["https://9.9.9.9/dns-query#Old 1"]}},
                    "final_policy": "Old 1",
                }),
            );
            for flow in [
                "tcp a.example:443",
                "tcp b.example:443",
                "tcp other.example:443",
            ] {
                assert_eq!(
                    route(target, &config, flow),
                    "US 1",
                    "{target} {kind}: {flow}"
                );
            }
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains("Old 1 uses US 1 instead")),
                "{warnings:?}"
            );
        }
    }
}

/// They pass over members that block or pass, in Clash as well.
#[test]
fn groups_that_test_their_members_do_not_go_direct_without_a_skipped_node() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let nodes = "proxies:\n  - {name: block, type: reject}\n  \
        - {name: HK, type: ssr, server: h, port: 1, cipher: aes-256-cfb, password: p, \
           protocol: origin, obfs: plain}\n  \
        - {name: direct node, type: direct}\n  \
        - {name: US, type: trojan, server: us.example.com, port: 443, password: p}\n";
    let upstream = Upstream::start(&[("/sub", nodes)]);
    let own = |kind: &str, members: &[&str]| {
        let mut group = group("Main", kind, None, members);
        group["policy_only"] = json!(true);
        json!([group])
    };
    for target in JSON_TARGETS {
        for groups in [
            json!([group("Main", "fallback", None, &[])]),
            json!([group("Main", "load-balance", None, &[])]),
            own("fallback", &["REJECT", "HK", "DIRECT"]),
            own("fallback", &["PASS", "HK", "DIRECT", "US"]),
            own("fallback", &["block", "HK", "direct node", "US"]),
            own("url-test", &["REJECT", "HK", "DIRECT"]),
            json!([
                group("Main", "fallback", Some("HK"), &["Inner"]),
                group("Inner", "url-test", None, &["DIRECT"]),
            ]),
        ] {
            let request = json!({"target": target, "subscriptions": [upstream.url("/sub")],
                "proxy_groups": groups, "final_policy": "Main"});
            let (config, _) = config_q(&server, request);
            let found = route(target, &config, "tcp other.example:443");
            assert_eq!(found, "US", "{target}: {groups}");
        }
        // Here Clash goes direct, or blocks.
        for (members, expected) in [
            (&["REJECT", "DIRECT", "HK", "US"], "DIRECT"),
            (&["REJECT", "PASS", "block", "REJECT-DROP"], "REJECT"),
        ] {
            let request = json!({"target": target, "subscriptions": [upstream.url("/sub")],
                "proxy_groups": own("fallback", members), "final_policy": "Main"});
            let (config, _) = config_q(&server, request);
            let found = route(target, &config, "tcp other.example:443");
            assert_eq!(found, expected, "{target}: {members:?}");
        }
    }
}

#[test]
fn reject_and_pass_policies() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in JSON_TARGETS {
        let request = json!({
            "target": target,
            "subscriptions": [HK, JP],
            "proxy_groups": [
                group("Proxy", "select", None, &["DIRECT", "REJECT"]),
                policy_group("Nothing", &["REJECT", "REJECT-DROP"]),
            ],
            "rule_sets": [
                rule(&lists, "a", "REJECT-DROP"),
                rule(&lists, "b", "Nothing"),
                rule(&lists, "c", "PASS"),
                rule(&lists, "d", "REJECT"),
            ],
            "final_policy": "Proxy",
        });
        let (config, _) = config_q(&server, request.clone());
        for (flow, expected) in [
            ("tcp a.example:443", "REJECT"),
            ("tcp b.example:443", "REJECT"),
            // As if the rule were not there
            ("tcp c.example:443", "HK 1"),
            ("tcp d.example:443", "REJECT"),
            ("tcp other.example:443", "HK 1"),
        ] {
            assert_eq!(route(target, &config, flow), expected, "{target}: {flow}");
        }
        let members = members(target, &config, "Proxy");
        assert!(!members.iter().any(|m| m.contains("REJECT")), "{members:?}");

        for (final_policy, expected) in [
            ("REJECT", "REJECT"),
            ("REJECT-DROP", "REJECT"),
            ("DIRECT", "DIRECT"),
            ("JP 1", "JP 1"),
        ] {
            let mut request = request.clone();
            request["final_policy"] = json!(final_policy);
            let (config, _) = config_q(&server, request);
            let outcome = route(target, &config, "tcp other.example:443");
            assert_eq!(outcome, expected, "{target}: {final_policy}");
        }
    }
}

/// What such a group blocks by default must not get out because the client cannot switch it.
#[test]
fn a_group_that_rejects_by_default_still_rejects() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in TARGETS {
        let request = json!({
            "target": target,
            "subscriptions": [HK],
            "proxy_groups": [
                group("Proxy", "select", None, &["DIRECT"]),
                policy_group("Ads", &["REJECT", "DIRECT", "Proxy"]),
                policy_group("Trackers", &["Ads", "DIRECT"]),
            ],
            "rule_sets": [rule(&lists, "a", "Ads"), rule(&lists, "b", "Trackers")],
            "final_policy": "Proxy",
        });
        let (config, _) = config_q(&server, request);
        for flow in ["tcp a.example:443", "tcp b.example:443"] {
            assert_eq!(route(target, &config, flow), "REJECT", "{target}: {flow}");
        }
    }
}

/// The default of a group is what traffic does until somebody switches it. It must not change
/// because a target lacks a node, a kind of group or a policy.
#[test]
fn groups_keep_the_default_they_have_in_clash() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    let proxy = || group("Proxy", "select", None, &["DIRECT"]);
    let auto = || group("Auto", "url-test", None, &[]);
    let us = || group("US", "select", Some("US"), &[]);
    let emptied = || group("Gone", "url-test", Some("Old"), &[]);
    let ours = |members: &[&str]| policy_group("Ours", members);
    // Groups, a policy, and where it leads in Clash and in the JSON targets. None: Clash output has
    // a loop or a name that Mihomo refuses.
    let cases = [
        // No node matches `US`, which leaves it the other groups.
        (json!([auto(), us()]), "US", Some("HK 1"), "HK 1"),
        (json!([proxy(), auto(), us()]), "US", None, "HK 1"),
        // Skipped members further down do not matter,
        (
            json!([proxy(), ours(&["REJECT", "Old 1"])]),
            "Ours",
            Some("REJECT"),
            "REJECT",
        ),
        (
            json!([proxy(), ours(&["REJECT-DROP", "Old 1"])]),
            "Ours",
            Some("REJECT"),
            "REJECT",
        ),
        (
            json!([proxy(), emptied(), ours(&["REJECT", "Gone"])]),
            "Ours",
            Some("REJECT"),
            "REJECT",
        ),
        (
            json!([proxy(), ours(&["DIRECT", "Old 1"])]),
            "Ours",
            Some("DIRECT"),
            "DIRECT",
        ),
        (
            json!([proxy(), ours(&["PASS", "Old 1"])]),
            "Ours",
            Some("HK 1"),
            "HK 1",
        ),
        // and a skipped default is replaced by another node, not by what comes next.
        (
            json!([proxy(), ours(&["Old 1", "REJECT", "DIRECT"])]),
            "Ours",
            Some("Old 1"),
            "HK 1",
        ),
        (
            json!([proxy(), ours(&["Gone", "DIRECT", "JP 1"]), emptied()]),
            "Ours",
            Some("Old 1"),
            "JP 1",
        ),
        (
            json!([
                proxy(),
                policy_group("Media", &["Old 1", "REJECT"]),
                group(
                    "Svc",
                    "fallback",
                    Some("no such node"),
                    &["DIRECT", "REJECT-DROP"]
                ),
                ours(&["Media", "Svc", "DIRECT"])
            ]),
            "Ours",
            Some("Old 1"),
            "HK 1",
        ),
        // PASS: as if the rule were not there
        (
            json!([proxy(), ours(&["PASS", "DIRECT"])]),
            "Ours",
            Some("HK 1"),
            "HK 1",
        ),
        (
            json!([
                proxy(),
                policy_group("Inner", &["PASS", "REJECT"]),
                ours(&["Inner", "DIRECT"])
            ]),
            "Ours",
            Some("HK 1"),
            "HK 1",
        ),
        // Built-in policies in any spelling
        (json!([proxy()]), "direct", None, "DIRECT"),
        (json!([proxy()]), "Reject", None, "REJECT"),
        (
            json!([proxy(), ours(&["direct", "DIRECT", "JP 1"])]),
            "Ours",
            None,
            "DIRECT",
        ),
    ];
    for (groups, policy, clash, json_targets) in cases {
        for target in TARGETS {
            let expected = match target {
                "clash" => clash,
                _ => Some(json_targets),
            };
            let Some(expected) = expected else { continue };
            let final_policy = groups[0]["name"].clone();
            let request = json!({
                "target": target,
                "subscriptions": [HK, JP, SSR],
                "proxy_groups": groups,
                "rule_sets": [rule(&lists, "a", policy)],
                "final_policy": final_policy,
            });
            let (config, _) = config_q(&server, request);
            let outcome = route(target, &config, "tcp a.example:443");
            assert_eq!(outcome, expected, "{target}: {policy} in {groups}");
            if target == "sing-box" {
                for outbound in list(&config["outbounds"]) {
                    let members = texts(&outbound["outbounds"]);
                    let unique: std::collections::HashSet<_> = members.iter().collect();
                    assert_eq!(unique.len(), members.len(), "{outbound}");
                }
            }
        }
    }

    // A group can still be reached from one that comes after it.
    let (config, _) = config_q(
        &server,
        json!({"target": "sing-box", "subscriptions": [HK], "proxy_groups": [auto(), proxy()]}),
    );
    let members = members("sing-box", &config, "Proxy");
    assert!(members.contains(&"Auto".to_string()), "{members:?}");
}

/// PASS says nothing about a name but that it gets a real address, from the usual name server.
#[test]
fn names_in_passing_lists_are_not_asked_at_the_direct_resolver() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for dns_mode in ["fake-ip", "redir-host"] {
        // Final policy; who answers for the lists, in sing-box and in Xray; the same for other names
        for (final_policy, sing_box, xray, other) in [
            ("Proxy", "proxied", "HK 1", "HK 1"),
            ("PASS", "proxied", "HK 1", "DIRECT"),
        ] {
            for target in JSON_TARGETS {
                let request = json!({
                    "target": target,
                    "subscriptions": [HK],
                    "proxy_groups": [
                        group("Proxy", "select", None, &["DIRECT"]),
                        policy_group("Maybe", &["PASS", "DIRECT"]),
                    ],
                    "rule_sets": [rule(&lists, "a", "PASS"), rule(&lists, "b", "Maybe"),
                        rule(&lists, "c", "DIRECT")],
                    "final_policy": final_policy,
                    "clash_options": {"dns": {"enhanced_mode": dns_mode}},
                });
                let (config, _) = config_q(&server, request);
                let context = format!("{target}, {dns_mode}, final {final_policy}");
                for (name, passes) in [
                    ("a.example", true),
                    ("b.example", true),
                    ("c.example", false),
                ] {
                    let (answer, expected) = match target {
                        "sing-box" => (sing_box_dns(&config, name, "A"), sing_box),
                        _ => (xray_dns(&config, name), xray),
                    };
                    let direct = if target == "sing-box" {
                        "direct"
                    } else {
                        "DIRECT"
                    };
                    let expected = if passes { expected } else { direct };
                    assert_eq!(answer, expected, "{context}: {name}");
                }
                for name in ["a.example", "other.example"] {
                    let outcome = route(target, &config, &format!("tcp {name}:443"));
                    assert_eq!(outcome, other, "{context}: {name}");
                }
            }
        }
    }
}

#[test]
fn without_ipv6_no_name_gets_an_ipv6_address() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for mode in IPV6_MODES {
        for target in JSON_TARGETS {
            let request = json!({
                "target": target,
                "subscriptions": [HK],
                "rule_sets": [rule(&lists, "a", "DIRECT")],
                "final_policy": "Proxy",
                "clash_options": {"ipv6": false, "ipv6_mode": mode},
            });
            let (config, _) = config_q(&server, request);
            if target == "sing-box" {
                for name in ["a.example", "other.example"] {
                    assert_eq!(
                        sing_box_dns(&config, name, "AAAA"),
                        "empty",
                        "{mode}: {name}"
                    );
                }
            } else {
                assert_eq!(config["dns"]["queryStrategy"], "UseIPv4", "{mode}");
                let direct = tagged(&config["outbounds"], "tag", "DIRECT").unwrap();
                let strategy = &direct["streamSettings"]["sockopt"]["domainStrategy"];
                assert_eq!(strategy, "ForceIPv4", "{mode}");
            }
            // An address the app knows itself is a matter of the IPv6 mode.
            let expected = if mode == "strict-block" {
                "REJECT"
            } else {
                "HK 1"
            };
            let outcome = route(target, &config, "tcp [2001:db8:6::1]:443");
            assert_eq!(outcome, expected, "{target}, {mode}");
        }
    }
}

/// An entry of the conversion costs memory many times its size, so their number is limited.
#[test]
fn the_json_targets_take_600_000_rule_entries() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    // Repeated entries count, and keep the config small.
    let full = "a.b\n".repeat(600_000);
    let upstream = Upstream::start(&[("/full.list", &full), ("/a.list", "DOMAIN,a.example\n")]);
    let mut full = rule(&upstream, "full", "Proxy");
    full["behavior"] = json!("domain");
    for target in JSON_TARGETS {
        let request = |rule_sets: Value| json!({"target": target, "subscriptions": [HK], "rule_sets": rule_sets});
        let (config, _) = config_q(&server, request(json!([full])));
        assert_eq!(route(target, &config, "tcp a.b:443"), "HK 1");
        // All rule sets count together.
        let one_more = request(json!([full, rule(&upstream, "a", "Proxy")]));
        let reply = get_q(&server, one_more);
        assert_eq!(reply.status, 400, "{target}");
        assert!(reply.body.contains("600000"), "{}", reply.body);
    }
}

#[test]
fn policies_and_groups_the_json_targets_cannot_have() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let lists = one_domain_lists();
    for target in JSON_TARGETS {
        for (part, value, named) in [
            ("final_policy", json!("Nowhere"), "Nowhere"),
            (
                "rule_sets",
                json!([rule(&lists, "a", "Nowhere")]),
                "Nowhere",
            ),
            (
                "proxy_groups",
                json!([
                    group("Proxy", "select", None, &[]),
                    group("Chain", "relay", None, &[])
                ]),
                "relay",
            ),
        ] {
            let mut request = json!({"target": target, "subscriptions": [HK]});
            request[part] = value;
            let reply = get_q(&server, request);
            assert_eq!(reply.status, 400, "{target} {part}");
            assert!(reply.body.contains(named), "{}", reply.body);
        }
    }
}

/// At most one prefix, which says whose mistake it is, and then one sentence. The command line has
/// the same sentence after `error: `.
#[test]
fn error_texts_are_one_sentence() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let upstream = Upstream::start(&[("/junk", "nothing here")]);
    let (junk, missing) = (upstream.url("/junk"), upstream.url("/missing?token=hidden"));
    let missing_rules = format!("{}>Proxy", upstream.url("/hidden/missing.list"));
    const USE: &str = "use geosite:<name>, geoip:<name>, asn:<id> or an https://... URL";

    // (path, query, status, body); `sub` is a good node unless it is given
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, u16, String);
    let bad = |problem: &str| format!("invalid request: {problem}");
    let cases: Vec<Case> = vec![
        (
            "/encode",
            vec![("ipv6_mode", "foo")],
            400,
            bad("unknown IPv6 mode 'foo'; expected rule-based, strict-block, or unrestricted"),
        ),
        (
            "/encode",
            vec![("reality_mlkem", "foo")],
            400,
            bad("reality_mlkem is 'foo'; expected true or false"),
        ),
        (
            "/encode",
            vec![("port", "foo")],
            400,
            bad("port is 'foo'; expected a number from 1 to 65535"),
        ),
        (
            "/encode",
            vec![("groups", "foo")],
            400,
            bad("group 'foo' has no type; expected name:type"),
        ),
        (
            "/encode",
            vec![("q", "!")],
            400,
            bad("the encoded request is not valid base64url"),
        ),
        (
            "/encode",
            vec![("q", "____")],
            400,
            bad("the encoded request cannot be decompressed"),
        ),
        (
            "/encode",
            vec![("rules", "Clash:Apple")],
            400,
            bad(&format!(
                "the rule source \"Clash:Apple\" is not supported; {USE}"
            )),
        ),
        (
            "/encode",
            vec![("rules", "geosite:a/b")],
            400,
            bad(&format!(
                "the rule source \"geosite:a/b\" needs a name made of letters, digits \
                and . _ - ! @; {USE}"
            )),
        ),
        (
            "/convert",
            vec![("rules", "ftp://x.example/hidden")],
            400,
            bad(&format!(
                "the ftp:// URL of a rule set is not supported; {USE}"
            )),
        ),
        (
            "/convert",
            vec![("target", "v2ray"), ("rules", "https://x.example/a.mrs")],
            400,
            bad(
                "rule set 1 cannot be used: .mrs files are for Clash (Mihomo) only; for Xray use \
                the .yaml or .list version",
            ),
        ),
        (
            "/convert",
            vec![("target", "sing-box"), ("final", "Nowhere")],
            400,
            bad("policy 'Nowhere' is not a group, a node or a built-in policy"),
        ),
        (
            "/convert",
            vec![("target", "sing-box"), ("sub", SSR)],
            400,
            bad("no node that sing-box can use: Old 1 (ssr)"),
        ),
        (
            "/convert",
            vec![("sub", &junk)],
            400,
            bad("unrecognized subscription format"),
        ),
        (
            "/convert",
            vec![("sub", "nonsense")],
            400,
            bad("subscription 1 cannot be fetched: it is not a valid http or https URL"),
        ),
        (
            "/convert",
            vec![("sub", &missing)],
            502,
            "subscription 1 cannot be fetched: upstream returned HTTP 404 Not Found".into(),
        ),
        (
            "/convert",
            vec![("target", "sing-box"), ("rules", &missing_rules)],
            502,
            "rule set from 127.0.0.1 cannot be fetched: upstream returned HTTP 404 Not Found"
                .into(),
        ),
    ];
    for (path, mut query, status, expected) in cases {
        let value = |name: &str| query.iter().find(|(key, _)| *key == name).map(|(_, v)| *v);
        let (target, sub) = (
            value("target").unwrap_or("clash"),
            value("sub").unwrap_or(HK),
        );
        let args = match (value("rules"), value("final")) {
            (Some(rule), _) => Some(vec!["--rule", rule]),
            (_, Some(policy)) => Some(vec!["--final-policy", policy]),
            _ => value("sub").map(|_| vec![]),
        };
        if value("sub").is_none() {
            query.push(("sub", HK));
        }
        let reply = get(&server, path, &query);
        assert_eq!((reply.status, reply.body), (status, expected.clone()));
        if let Some(args) = args {
            let problem = expected.trim_start_matches("invalid request: ");
            let error = failure(&home, target, &[sub], &args);
            let error = error.lines().last().unwrap();
            assert_eq!(error, format!("error: {problem}"));
        }
    }

    let error = failure(&home, "clash", &[HK], &["--tailscale", "nonsense"]);
    assert!(error.starts_with("error: tailscale spec"), "{error}");
    for version in ["1.11", "nonsense"] {
        let expected = format!("sing-box version '{version}' is not supported");
        let error = failure(&home, "sing-box", &[HK], &["--sing-box-version", version]);
        assert!(error.starts_with(&format!("error: {expected}")), "{error}");
        let query = [
            ("sub", HK),
            ("target", "sing-box"),
            ("sing_box_version", version),
        ];
        let reply = get(&server, "/convert", &query);
        assert!(reply.body.starts_with(&bad(&expected)), "{}", reply.body);
    }
    let query = [("sub", HK), ("target", "sing-box")];
    let reply = get_as(&server, "/convert", &query, "sing-box 1.11.0");
    assert!(
        reply
            .body
            .starts_with("invalid request: sing-box version '1.11.0'"),
        "{}",
        reply.body
    );
    let query = [("sub", SSR), ("target", "v2ray")];
    let reply = get(&server, "/convert", &query);
    assert!(
        reply.body.starts_with("invalid request: no node "),
        "{}",
        reply.body
    );
    assert!(
        reply.body.ends_with("Xray: Old 1 (ssr)") || reply.body.ends_with("can use: Old 1 (ssr)"),
        "{}",
        reply.body
    );
}

// ---------------------------------------------------------------------------
// Tailscale
// ---------------------------------------------------------------------------

#[test]
fn tailscale_in_every_target() {
    let home = tempfile::tempdir().unwrap();
    let spec = "name=home,auth-key=tskey-auth-hidden,cidrs=192.168.1.0/24,domains=home.lan";
    let tailnet = [
        "tcp nas.tail1234.ts.net:443 ip=100.100.1.2",
        "tcp nas.home.lan:443 ip=192.168.1.5",
        "tcp 100.100.1.2:22",
        "tcp 192.168.1.5:22",
        "tcp [fd7a:115c:a1e0::5]:22",
    ];
    for target in TARGETS {
        for mode in IPV6_MODES {
            let args = [
                "--tailscale",
                spec,
                "--ipv6-mode",
                mode,
                "--final-policy",
                "Proxy",
            ];
            let (config, warnings) = config(&home, target, &[HK], &args);
            assert_eq!(
                route(target, &config, "tcp other.example:443 ip=192.0.2.1"),
                "HK 1"
            );
            assert!(!warnings.iter().any(|w| w.contains("tskey")));
            if target == "v2ray" {
                assert!(
                    warnings
                        .iter()
                        .any(|w| w.contains("home") && w.to_lowercase().contains("tailscale")),
                    "{warnings:?}"
                );
                let text = config.to_string();
                for trace in ["tskey", "Tailscale", "ts.net", "100.64.0.0/10"] {
                    assert!(!text.contains(trace), "{trace}");
                }
                continue;
            }
            assert!(warnings.is_empty(), "{target}: {warnings:?}");
            for flow in tailnet {
                assert_eq!(
                    route(target, &config, flow),
                    "home",
                    "{target}, {mode}: {flow}"
                );
            }
            if target == "sing-box" {
                let endpoint = tagged(&config["endpoints"], "tag", "home").unwrap();
                assert_eq!(endpoint["type"], "tailscale");
                assert_eq!(endpoint["auth_key"], "tskey-auth-hidden");
                for name in ["nas.tail1234.ts.net", "nas.home.lan"] {
                    assert_eq!(sing_box_dns(&config, name, "A"), "tailscale home");
                }
            }
        }

        // A rule for an outbound that Xray does not have goes to the proxy.
        let args = ["--tailscale", spec, "--final-policy", "home"];
        let (config, _) = config(&home, target, &[HK], &args);
        let expected = if target == "v2ray" { "HK 1" } else { "home" };
        let outcome = route(target, &config, "tcp other.example:443 ip=192.0.2.1");
        assert_eq!(outcome, expected, "{target}");
    }
}

#[test]
fn a_narrower_tailnet_domain_wins() {
    let home = tempfile::tempdir().unwrap();
    let args = [
        "--tailscale",
        "name=home,domains=corp.example",
        "--tailscale",
        "name=work,domains=x.corp.example|tail-b.ts.net",
    ];
    for target in ["clash", "sing-box"] {
        let (config, _) = config(&home, target, &[HK], &args);
        for (name, expected) in [
            ("nas.corp.example", "home"),
            ("nas.x.corp.example", "work"),
            ("nas.tail-b.ts.net", "work"),
            ("nas.tail-a.ts.net", "home"),
        ] {
            let flow = format!("tcp {name}:443 ip=100.100.1.2");
            assert_eq!(route(target, &config, &flow), expected, "{target}: {name}");
            if target == "sing-box" {
                let expected = format!("tailscale {expected}");
                assert_eq!(sing_box_dns(&config, name, "A"), expected, "{name}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// sing-box versions
// ---------------------------------------------------------------------------

/// 1.12 and 1.13 refuse `http_clients`, later versions want it instead of `download_detour`.
#[track_caller]
fn assert_written_for(config: &str, old: bool, context: &str) {
    assert_eq!(config.contains("download_detour"), old, "{context}");
    assert_eq!(config.contains("http_client"), !old, "{context}");
}

#[test]
fn the_sing_box_version_decides_how_rule_sets_are_downloaded() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let rule = "geosite:google>Proxy";
    let base = [("sub", HK), ("rules", rule), ("target", "sing-box")];

    for (version, old) in [
        ("1.12", true),
        ("1.13.21", true),
        ("1.14", false),
        ("1.15.0", false),
    ] {
        let args = ["-r", rule, "--sing-box-version", version];
        let output = convert(&home, "sing-box", &[HK], &args);
        assert_written_for(&String::from_utf8_lossy(&output.stdout), old, version);

        for key in ["sing_box_version", "sing-box-version"] {
            let mut query = base.to_vec();
            query.push((key, version));
            // What the request says counts more than who asks.
            let reply = get_as(&server, "/convert", &query, "sing-box 1.14.0");
            assert_written_for(&reply.body, old, version);
            let reply = get_as(&server, "/convert", &query, "sing-box 1.12.0");
            assert_written_for(&reply.body, old, version);
        }
        for agent in [
            format!("SFA/{version} (588; sing-box {version}; language en)"),
            format!("sing-box {version}"),
            format!("sing-box/{version}"),
        ] {
            let reply = get_as(&server, "/convert", &base, &agent);
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_written_for(&reply.body, old, &agent);
        }
    }
    let output = convert(&home, "sing-box", &[HK], &["-r", rule]);
    assert_written_for(&String::from_utf8_lossy(&output.stdout), false, "none");
    for agent in ["curl/8.0", "SFA", "sing-box"] {
        let reply = get_as(&server, "/convert", &base, agent);
        assert_written_for(&reply.body, false, agent);
    }

    for version in ["1.11.4", "0.9", "latest"] {
        let error = failure(&home, "sing-box", &[HK], &["--sing-box-version", version]);
        assert!(error.contains("1.12"), "{error}");
        let mut query = base.to_vec();
        query.push(("sing_box_version", version));
        assert_eq!(get(&server, "/convert", &query).status, 400, "{version}");
    }
    let old = "SFA/1.11.4 (500; sing-box 1.11.4)";
    let reply = get_as(&server, "/convert", &base, old);
    assert_eq!(reply.status, 400);
    assert!(reply.body.contains("1.12"), "{}", reply.body);
    // The other targets do not care.
    let reply = get_as(&server, "/convert", &[("sub", HK)], old);
    assert_eq!(reply.status, 200);
}

// ---------------------------------------------------------------------------
// Output channels
// ---------------------------------------------------------------------------

#[test]
fn stdout_has_only_the_config() {
    let home = tempfile::tempdir().unwrap();
    let upstream = Upstream::start(&[("/sub", HK), ("/a.list", "DOMAIN,a.example\nbad\n")]);
    for target in TARGETS {
        let output = ssconv(home.path())
            .env("RUST_LOG", "trace")
            .args(["convert", "-t", target, "-s", &upstream.url("/sub")])
            .args(["-s", SSR, "--inline-rules"])
            .args(["-r", &format!("{}>Proxy", upstream.url("/a.list"))])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout.clone()).unwrap();
        assert!(nodes(target, &parse(target, &text)).contains_key("HK 1"));
        assert!(text.ends_with('\n'));
        let log = stderr(&output);
        assert!(log.contains("fetching"), "{log}");
        assert_eq!(log.contains("warning: "), target != "clash", "{log}");
        if target != "clash" {
            assert!(text.starts_with("{\n  \""), "{text}");
        }
    }
}

#[test]
fn warnings_are_in_a_header() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let ssr = |name: &str| {
        let tail = format!("?remarks={}", b64(name));
        let head = "old.example.com:8388:origin:aes-256-cfb:plain:cGFzc3dvcmQ/";
        format!("ssr://{}", b64(&format!("{head}{tail}")))
    };
    let get = |target: &str, name: &str| {
        let query = [("target", target), ("sub", HK), ("sub", &ssr(name))];
        let reply = get(&server, "/convert", &query);
        assert_eq!(reply.status, 200, "{}", reply.body);
        reply
    };
    for target in JSON_TARGETS {
        let reply = get(target, "🇭🇰 香港 \"1\"");
        let value = reply.header("x-ssconv-warnings").unwrap();
        assert!(value.bytes().all(|b| (b' '..=b'~').contains(&b)), "{value}");
        assert!(value.contains("\\u"), "{value}");
        let warnings = header_warnings(&reply);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("🇭🇰 香港 \"1\" (ssr)"), "{warnings:?}");

        // Too long for a header: whole warnings are left out, and that is said.
        let reply = get(target, &"香".repeat(1000));
        assert!(reply.header("x-ssconv-warnings").unwrap().len() <= 4096);
        assert_eq!(header_warnings(&reply), ["and 1 more"]);
    }
    assert_eq!(get("clash", "Old").header("x-ssconv-warnings"), None);
    for target in TARGETS {
        let query = [("target", target), ("sub", HK)];
        let reply = self::get(&server, "/convert", &query);
        assert_eq!(reply.header("x-ssconv-warnings"), None, "{target}");
    }
}

#[test]
fn subscription_headers_reach_every_client() {
    let home = tempfile::tempdir().unwrap();
    let server = serve(&home);
    let upstream = Upstream::start(&[("/sub", HK)]);
    for target in TARGETS {
        let sub = upstream.url("/sub");
        let reply = get(&server, "/convert", &[("target", target), ("sub", &sub)]);
        assert_eq!(reply.status, 200);
        assert_eq!(
            reply.header("subscription-userinfo"),
            Some("upload=1; download=2; total=3")
        );
        assert_eq!(reply.header("profile-update-interval"), Some("12"));

        let missing = upstream.url("/secret-path?token=hidden");
        let reply = get(
            &server,
            "/convert",
            &[("target", target), ("sub", &missing)],
        );
        assert_eq!(reply.status, 502, "{}", reply.body);
        assert!(reply.body.contains("404"), "{}", reply.body);
        for private in ["secret-path", "hidden"] {
            assert!(!reply.body.contains(private), "{}", reply.body);
        }
    }
}
