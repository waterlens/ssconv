use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::parser::{REALITY_MLKEM_KEYS, option_name};
use crate::pipeline::PipelineOutput;
use crate::plan::{LOCAL_REAL_IP_DNS_RULES, Plan, PlannedGroup, TailscaleRoute, built_in_aliases};
use crate::rule;
use serde_yaml::{Mapping, Value};
use std::collections::HashSet;
use std::net::IpAddr;

const DEFAULT_PRE_ANTI_LEAK_RULES: &[&str] = &[
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "DST-PORT,3478,STUN",
    "DST-PORT,5349,STUN",
    "AND,((NETWORK,UDP),(DST-PORT,19302)),STUN",
    "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),STUN",
    "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,turn)),STUN",
    // Fallback when STUN points to a proxy node without UDP support: catch
    // skipped UDP rules immediately so STUN/TURN never falls through to DIRECT.
    "AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT-DROP",
    "AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT-DROP",
    "AND,((NETWORK,UDP),(DST-PORT,19302)),REJECT-DROP",
    "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,stun)),REJECT-DROP",
    "AND,((NETWORK,UDP),(DOMAIN-KEYWORD,turn)),REJECT-DROP",
];

/// Only in `strict-block`
const IPV6_REJECT_RULE: &str = "IP-CIDR6,::/0,REJECT,no-resolve";

const DEFAULT_FALLBACK_UDP_REJECT_RULE: &str = "NETWORK,UDP,REJECT-DROP";

/// Generate a complete Clash / Mihomo YAML config from pipeline output.
pub fn generate_clash(output: &PipelineOutput) -> Result<String> {
    let plan = Plan::build(output, &HashSet::new())?;
    let mut config = Mapping::new();
    let opts = &plan.request.clash_options;

    // Basic settings
    config.insert(
        Value::String("mixed-port".into()),
        Value::Number(opts.mixed_port.into()),
    );
    insert_bool(&mut config, "allow-lan", opts.allow_lan);
    insert_bool(&mut config, "ipv6", opts.ipv6);
    insert_str_val(&mut config, "mode", "rule");
    insert_str_val(&mut config, "log-level", &opts.log_level);
    insert_str_val(
        &mut config,
        "external-controller",
        &opts.external_controller,
    );

    // TUN (always emitted with anti-leak defaults)
    {
        let tun = opts.tun.as_ref().cloned().unwrap_or_default();
        let mut tun_map = Mapping::new();
        insert_bool(&mut tun_map, "enable", tun.enable);
        insert_str_val(&mut tun_map, "stack", &tun.stack);
        insert_bool(&mut tun_map, "auto-route", tun.auto_route);
        insert_bool(
            &mut tun_map,
            "auto-detect-interface",
            tun.auto_detect_interface,
        );
        insert_bool(&mut tun_map, "strict-route", tun.strict_route);
        if !tun.inet6_address.is_empty() {
            insert_string_seq(&mut tun_map, "inet6-address", &tun.inet6_address);
        }
        if !tun.dns_hijack.is_empty() {
            insert_string_seq(&mut tun_map, "dns-hijack", &tun.dns_hijack);
        }
        config.insert(Value::String("tun".into()), Value::Mapping(tun_map));
    }

    // Sniffer (always emitted with defaults)
    {
        let sniffer = opts.sniffer.as_ref().cloned().unwrap_or_default();
        let mut sniffer_map = Mapping::new();
        insert_bool(&mut sniffer_map, "enable", sniffer.enable);
        insert_bool(
            &mut sniffer_map,
            "force-dns-mapping",
            sniffer.force_dns_mapping,
        );
        insert_bool(&mut sniffer_map, "parse-pure-ip", sniffer.parse_pure_ip);
        insert_bool(
            &mut sniffer_map,
            "override-destination",
            sniffer.override_destination,
        );

        let mut sniff_map = Mapping::new();
        for (proto, cfg) in &sniffer.sniff {
            let mut proto_map = Mapping::new();
            let ports: Vec<Value> = cfg.ports.iter().map(|&p| Value::Number(p.into())).collect();
            proto_map.insert(Value::String("ports".into()), Value::Sequence(ports));
            sniff_map.insert(Value::String(proto.clone()), Value::Mapping(proto_map));
        }
        sniffer_map.insert(Value::String("sniff".into()), Value::Mapping(sniff_map));

        if !sniffer.skip_domain.is_empty() {
            let skip: Vec<Value> = sniffer
                .skip_domain
                .iter()
                .map(|s| Value::String(s.clone()))
                .collect();
            sniffer_map.insert(Value::String("skip-domain".into()), Value::Sequence(skip));
        }

        config.insert(Value::String("sniffer".into()), Value::Mapping(sniffer_map));
    }

    // DNS (always emitted with defaults)
    {
        let dns = &plan.dns;
        let mut dns_map = Mapping::new();
        insert_bool(&mut dns_map, "enable", dns.enable);
        insert_str_val(&mut dns_map, "listen", &dns.listen);
        insert_bool(&mut dns_map, "ipv6", plan.dns_ipv6);
        insert_bool(&mut dns_map, "use-hosts", dns.use_hosts);
        insert_str_val(&mut dns_map, "enhanced-mode", dns.enhanced_mode.as_str());
        insert_string_seq(&mut dns_map, "default-nameserver", &dns.default_nameserver);
        insert_string_seq(
            &mut dns_map,
            "proxy-server-nameserver",
            &dns.proxy_server_nameserver,
        );
        insert_string_seq(&mut dns_map, "direct-nameserver", &dns.direct_nameserver);
        insert_string_seq(&mut dns_map, "nameserver", &dns.nameserver);
        if !plan.tailscale.is_empty() {
            let mut policy = Mapping::new();
            for (domain, outbound) in &plan.tailscale_domains {
                insert_str_val(
                    &mut policy,
                    &format!("+.{domain}"),
                    &format!("tailscale://{outbound}"),
                );
            }
            dns_map.insert(
                Value::String("nameserver-policy".into()),
                Value::Mapping(policy),
            );
            // DIRECT looks host names up again through `direct-nameserver`. Without this, tailnet names
            // fail, and leak to public DNS, once the Tailscale group is switched to DIRECT.
            insert_bool(&mut dns_map, "direct-nameserver-follow-policy", true);
        }

        if dns.enhanced_mode == DnsMode::FakeIp {
            insert_str_val(&mut dns_map, "fake-ip-range", &dns.fake_ip_range);
            insert_non_blank(
                &mut dns_map,
                "fake-ip-range6",
                plan.fake_ip_range6.as_deref(),
            );
            insert_str_val(&mut dns_map, "fake-ip-filter-mode", "rule");
            dns_map.insert(
                Value::String("fake-ip-filter".into()),
                Value::Sequence(build_fake_ip_filter(&plan)),
            );
        }

        config.insert(Value::String("dns".into()), Value::Mapping(dns_map));
    }

    // Proxies
    let mut proxies: Vec<Value> = output
        .nodes
        .iter()
        .map(|node| Value::Mapping(proxy_to_mapping(node, opts.reality_mlkem)))
        .collect();
    proxies.extend(
        plan.tailscale
            .iter()
            .map(|outbound| tailscale_to_value(outbound.config, outbound.state_dir.as_deref())),
    );
    config.insert(Value::String("proxies".into()), Value::Sequence(proxies));

    let groups: Vec<Value> = plan.groups.iter().map(group_to_value).collect();
    config.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(groups),
    );

    // Rule providers: http for remote, inline (with payload) for inlined content
    let mut rule_providers = Mapping::new();
    let mut rules: Vec<Value> = DEFAULT_PRE_ANTI_LEAK_RULES
        .iter()
        .map(|rule| {
            Value::String(match rule.strip_suffix(",STUN") {
                Some(condition) => format!("{condition},{}", plan.stun_group),
                None => (*rule).to_string(),
            })
        })
        .collect();
    // Both go after the loopback rule, and tailnet IPv6 has to match before `::/0` is rejected.
    if opts.ipv6_mode == Ipv6Mode::StrictBlock {
        rules.insert(1, Value::String(IPV6_REJECT_RULE.to_string()));
    }
    let tailscale_rules = plan
        .tailscale_routes
        .iter()
        .map(|(route, target)| Value::String(tailscale_rule(route, target)));
    rules.splice(1..1, tailscale_rules);

    for entry in &plan.rule_sets {
        let mut provider = Mapping::new();
        insert_str_val(&mut provider, "behavior", entry.behavior.as_str());

        if let Some(content) = entry.content {
            insert_str_val(&mut provider, "type", "inline");
            let payload = build_inline_payload(content, &entry.behavior)?;
            provider.insert(Value::String("payload".into()), payload);
        } else {
            // Remote provider, also for inline content that wasn't fetched
            insert_str_val(&mut provider, "type", "http");
            insert_str_val(&mut provider, "format", entry.format);
            insert_str_val(&mut provider, "url", &entry.url);
            insert_str_val(
                &mut provider,
                "path",
                &format!("./ruleset/{}.{}", entry.provider_name, entry.format),
            );
            provider.insert(
                Value::String("interval".into()),
                Value::Number(86400i64.into()),
            );
        }

        rule_providers.insert(
            Value::String(entry.provider_name.clone()),
            Value::Mapping(provider),
        );
        rules.push(Value::String(format!(
            "RULE-SET,{},{}",
            entry.provider_name, entry.target_group
        )));
    }

    // Catch unmatched UDP and any UDP skipped by nodes without UDP support before MATCH.
    rules.push(Value::String(DEFAULT_FALLBACK_UDP_REJECT_RULE.to_string()));

    // Final / MATCH rule
    rules.push(Value::String(format!("MATCH,{}", plan.final_policy)));

    if !rule_providers.is_empty() {
        config.insert(
            Value::String("rule-providers".into()),
            Value::Mapping(rule_providers),
        );
    }
    config.insert(Value::String("rules".into()), Value::Sequence(rules));

    serde_yaml::to_string(&Value::Mapping(config))
        .map_err(|e| SsconvError::Generator(format!("yaml serialize: {e}")))
}

fn is_real_ip_policy(policy: &str) -> bool {
    matches!(policy.to_ascii_uppercase().as_str(), "DIRECT" | "PASS")
}

fn build_fake_ip_filter(plan: &Plan) -> Vec<Value> {
    let mut filters: Vec<Value> = LOCAL_REAL_IP_DNS_RULES
        .iter()
        .map(|rule| Value::String((*rule).to_string()))
        .collect();
    // MagicDNS answers are only reachable by their real tailnet address.
    for (domain, _) in &plan.tailscale_domains {
        let filter = Value::String(format!("DOMAIN-SUFFIX,{domain},real-ip"));
        if !filters.contains(&filter) {
            filters.push(filter);
        }
    }
    filters.push(Value::String("DOMAIN-KEYWORD,stun,fake-ip".to_string()));

    // DNS rules can inspect domain and classical providers. IP-CIDR providers
    // cannot classify a DNS question before the real address is known, so
    // those remain connection-stage routing rules.
    for entry in &plan.rule_sets {
        if entry.behavior == RuleBehavior::IpCidr {
            continue;
        }
        let action = if is_real_ip_policy(&entry.policy) {
            "real-ip"
        } else {
            "fake-ip"
        };
        filters.push(Value::String(format!(
            "RULE-SET,{},{action}",
            entry.provider_name
        )));
    }

    let final_action = if is_real_ip_policy(&plan.final_policy) {
        "real-ip"
    } else {
        "fake-ip"
    };
    filters.push(Value::String(format!("MATCH,{final_action}")));
    filters
}

// ---------------------------------------------------------------------------
// Tailscale outbounds
// ---------------------------------------------------------------------------

fn tailscale_rule(route: &TailscaleRoute, target: &str) -> String {
    match route {
        TailscaleRoute::Domain(domain) => format!("DOMAIN-SUFFIX,{domain},{target}"),
        TailscaleRoute::Cidr(network @ IpAddr::V4(_), prefix) => {
            format!("IP-CIDR,{network}/{prefix},{target},no-resolve")
        }
        TailscaleRoute::Cidr(network @ IpAddr::V6(_), prefix) => {
            format!("IP-CIDR6,{network}/{prefix},{target},no-resolve")
        }
    }
}

fn tailscale_to_value(outbound: &TailscaleOutboundConfig, state_dir: Option<&str>) -> Value {
    let mut map = Mapping::new();
    insert_str_val(&mut map, "name", &outbound.name);
    insert_str_val(&mut map, "type", "tailscale");
    insert_non_blank(&mut map, "hostname", outbound.hostname.as_deref());
    insert_non_blank(&mut map, "auth-key", outbound.auth_key.as_deref());
    if !outbound.advertise_tags.is_empty() {
        let tags: Vec<String> = outbound
            .advertise_tags
            .iter()
            .map(|tag| tag.trim().to_string())
            .collect();
        insert_string_seq(&mut map, "advertise-tags", &tags);
    }
    insert_non_blank(&mut map, "control-url", outbound.control_url.as_deref());
    insert_non_blank(&mut map, "state-dir", state_dir);
    insert_opt_bool(&mut map, "ephemeral", &outbound.ephemeral);
    // Always written: Mihomo's own default is false.
    insert_bool(&mut map, "udp", outbound.udp);
    insert_opt_bool(&mut map, "accept-routes", &outbound.accept_routes);
    insert_non_blank(&mut map, "exit-node", outbound.exit_node.as_deref());
    insert_opt_bool(
        &mut map,
        "exit-node-allow-lan-access",
        &outbound.exit_node_allow_lan_access,
    );
    insert_non_blank(&mut map, "dialer-proxy", outbound.dialer_proxy.as_deref());
    insert_non_blank(
        &mut map,
        "interface-name",
        outbound.interface_name.as_deref(),
    );
    if let Some(mark) = outbound.routing_mark {
        insert_number(&mut map, "routing-mark", mark.into());
    }
    insert_non_blank(&mut map, "ip-version", outbound.ip_version.as_deref());
    Value::Mapping(map)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn insert_str_val(map: &mut Mapping, key: &str, val: &str) {
    map.insert(Value::String(key.into()), Value::String(val.to_string()));
}

fn insert_bool(map: &mut Mapping, key: &str, val: bool) {
    map.insert(Value::String(key.into()), Value::Bool(val));
}

fn insert_number(map: &mut Mapping, key: &str, val: u64) {
    map.insert(Value::String(key.into()), Value::Number(val.into()));
}

fn insert_string_seq(map: &mut Mapping, key: &str, items: &[String]) {
    let seq = items
        .iter()
        .map(|item| Value::String(item.clone()))
        .collect();
    map.insert(Value::String(key.into()), Value::Sequence(seq));
}

fn insert_opt_str(map: &mut Mapping, key: &str, val: &Option<String>) {
    if let Some(v) = val {
        insert_str_val(map, key, v);
    }
}

fn insert_non_blank(map: &mut Mapping, key: &str, val: Option<&str>) {
    if let Some(v) = val.map(str::trim).filter(|v| !v.is_empty()) {
        insert_str_val(map, key, v);
    }
}

fn insert_opt_bool(map: &mut Mapping, key: &str, val: &Option<bool>) {
    if let Some(v) = val {
        insert_bool(map, key, *v);
    }
}

fn insert_opt_string_seq(map: &mut Mapping, key: &str, val: &Option<Vec<String>>) {
    if let Some(items) = val {
        let seq: Vec<Value> = items.iter().map(|s| Value::String(s.clone())).collect();
        map.insert(Value::String(key.into()), Value::Sequence(seq));
    }
}

fn emit_ws_opts(map: &mut Mapping, ws: &WsOpts) {
    let mut ws_map = Mapping::new();
    if let Some(path) = &ws.path {
        insert_str_val(&mut ws_map, "path", path);
    }
    if let Some(headers) = &ws.headers {
        let mut h_map = Mapping::new();
        for (k, v) in headers {
            insert_str_val(&mut h_map, k, v);
        }
        ws_map.insert(Value::String("headers".into()), Value::Mapping(h_map));
    }
    map.insert(Value::String("ws-opts".into()), Value::Mapping(ws_map));
}

fn emit_grpc_opts(map: &mut Mapping, grpc: &GrpcOpts) {
    let mut grpc_map = Mapping::new();
    if let Some(sn) = &grpc.grpc_service_name {
        insert_str_val(&mut grpc_map, "grpc-service-name", sn);
    }
    map.insert(Value::String("grpc-opts".into()), Value::Mapping(grpc_map));
}

fn emit_http_opts(map: &mut Mapping, http: &HttpOpts) {
    let mut http_map = Mapping::new();
    if let Some(method) = &http.method {
        insert_str_val(&mut http_map, "method", method);
    }
    if let Some(paths) = &http.path {
        let seq: Vec<Value> = paths.iter().map(|s| Value::String(s.clone())).collect();
        http_map.insert(Value::String("path".into()), Value::Sequence(seq));
    }
    if let Some(headers) = &http.headers {
        let mut h_map = Mapping::new();
        for (k, vals) in headers {
            let seq: Vec<Value> = vals.iter().map(|s| Value::String(s.clone())).collect();
            h_map.insert(Value::String(k.clone()), Value::Sequence(seq));
        }
        http_map.insert(Value::String("headers".into()), Value::Mapping(h_map));
    }
    map.insert(Value::String("http-opts".into()), Value::Mapping(http_map));
}

fn emit_h2_opts(map: &mut Mapping, h2: &H2Opts) {
    let mut h2_map = Mapping::new();
    if let Some(host) = &h2.host {
        let seq: Vec<Value> = host.iter().map(|s| Value::String(s.clone())).collect();
        h2_map.insert(Value::String("host".into()), Value::Sequence(seq));
    }
    if let Some(path) = &h2.path {
        insert_str_val(&mut h2_map, "path", path);
    }
    map.insert(Value::String("h2-opts".into()), Value::Mapping(h2_map));
}

// ---------------------------------------------------------------------------
// Proxy → YAML Value
// ---------------------------------------------------------------------------

/// Every subscription node as a Clash proxy mapping: the one input format for the other generators.
/// Without the nodes that stand for a built-in policy, which the plan replaces by that.
///
/// Unlike the Clash output, this has all the options the subscription gave, each under the name Mihomo
/// has for it. The name of the node can differ from the one in the subscription.
pub(crate) fn clash_proxies(output: &PipelineOutput) -> Vec<(String, Mapping)> {
    let reality_mlkem = output.request.clash_options.reality_mlkem;
    let aliases = built_in_aliases(output);
    output
        .nodes
        .iter()
        .filter(|node| !aliases.contains_key(&node.name))
        .map(|node| {
            let mut typed = proxy_to_mapping(node, reality_mlkem);
            // Some of them are as in the subscription too.
            rename_options(&mut typed);
            let mut proxy = match &node.full {
                Some(full) => {
                    let mut full = full.clone();
                    rename_options(&mut full);
                    fill_missing(&mut full, typed);
                    full
                }
                None => typed,
            };
            // The typed config covers only VLESS.
            if reality_mlkem
                && let Some(Value::Mapping(reality)) = proxy.get_mut("reality-opts")
                && !reality.is_empty()
                && !reality.contains_key(REALITY_MLKEM_KEYS[0])
            {
                insert_bool(reality, REALITY_MLKEM_KEYS[0], true);
            }
            insert_str_val(&mut proxy, "name", &node.name);
            (node.name.clone(), proxy)
        })
        .collect()
}

/// Give the options, also those inside options, the names of `option_name`. Of several spellings Mihomo
/// takes the exact one, or else any; here that is the first.
fn rename_options(options: &mut Mapping) {
    let is_exact = |key: &Value| key.as_str().is_none_or(|key| option_name(key) == key);
    if !options.keys().all(is_exact) {
        for (key, value) in std::mem::take(options) {
            let name = match key.as_str() {
                Some(name) if !is_exact(&key) => Value::from(option_name(name)),
                _ => key.clone(),
            };
            if is_exact(&key) || !options.contains_key(&name) {
                options.insert(name, value);
            }
        }
    }
    for (key, value) in options {
        match value {
            // These have names that are not options.
            _ if key == "headers" => {}
            Value::Mapping(inner) => rename_options(inner),
            Value::Sequence(items) => items
                .iter_mut()
                .filter_map(Value::as_mapping_mut)
                .for_each(rename_options),
            _ => {}
        }
    }
}

/// Add what `full` does not have, or has as null or in a form that only ssconv reads, such as
/// `plugin-opts` as one string.
fn fill_missing(full: &mut Mapping, typed: Mapping) {
    for (key, value) in typed {
        match (full.get_mut(&key), value) {
            (Some(Value::Mapping(existing)), Value::Mapping(value)) => {
                fill_missing(existing, value)
            }
            (Some(existing), value) if existing.is_null() || value.is_mapping() => {
                *existing = value;
            }
            (Some(_), _) => {}
            (None, value) => {
                full.insert(key, value);
            }
        }
    }
}

fn proxy_to_mapping(node: &ProxyNode, reality_mlkem: bool) -> Mapping {
    if let Some(value) = proxy_mapping_value(&node.protocol) {
        return value.clone();
    }

    let mut map = Mapping::new();
    map.insert(
        Value::String("name".into()),
        Value::String(node.name.clone()),
    );

    match &node.protocol {
        ProxyProtocol::Shadowsocks(ss) => emit_ss(&mut map, ss),
        ProxyProtocol::Vmess(v) => emit_vmess(&mut map, v),
        ProxyProtocol::Trojan(t) => emit_trojan(&mut map, t),
        ProxyProtocol::Vless(v) => emit_vless(&mut map, v, reality_mlkem),
        ProxyProtocol::Ssr(s) => emit_ssr(&mut map, s),
        ProxyProtocol::Hysteria2(h) => emit_hysteria2(&mut map, h),
        ProxyProtocol::Tuic(t) => emit_tuic(&mut map, t),
        ProxyProtocol::Socks5(s) => emit_socks5(&mut map, s),
        ProxyProtocol::Http(h) => emit_http(&mut map, h),
        ProxyProtocol::Direct(_)
        | ProxyProtocol::Reject(_)
        | ProxyProtocol::RejectDrop(_)
        | ProxyProtocol::Dns(_)
        | ProxyProtocol::Snell(_)
        | ProxyProtocol::Hysteria(_)
        | ProxyProtocol::WireGuard(_)
        | ProxyProtocol::Ssh(_)
        | ProxyProtocol::Mieru(_)
        | ProxyProtocol::AnyTls(_)
        | ProxyProtocol::Sudoku(_)
        | ProxyProtocol::Masque(_)
        | ProxyProtocol::TrustTunnel(_)
        | ProxyProtocol::OpenVpn(_)
        | ProxyProtocol::Tailscale(_)
        | ProxyProtocol::GostRelay(_)
        | ProxyProtocol::Raw { .. } => {
            unreachable!("preserved proxies are returned before typed emission")
        }
    }

    map
}

fn proxy_mapping_value(protocol: &ProxyProtocol) -> Option<&Mapping> {
    match protocol {
        ProxyProtocol::Direct(p)
        | ProxyProtocol::Reject(p)
        | ProxyProtocol::RejectDrop(p)
        | ProxyProtocol::Dns(p)
        | ProxyProtocol::Snell(p)
        | ProxyProtocol::Hysteria(p)
        | ProxyProtocol::WireGuard(p)
        | ProxyProtocol::Ssh(p)
        | ProxyProtocol::Mieru(p)
        | ProxyProtocol::AnyTls(p)
        | ProxyProtocol::Sudoku(p)
        | ProxyProtocol::Masque(p)
        | ProxyProtocol::TrustTunnel(p)
        | ProxyProtocol::OpenVpn(p)
        | ProxyProtocol::Tailscale(p)
        | ProxyProtocol::GostRelay(p) => Some(&p.value),
        ProxyProtocol::Raw { value } => Some(value),
        _ => None,
    }
}

fn emit_ss(map: &mut Mapping, ss: &ShadowsocksConfig) {
    insert_str_val(map, "type", "ss");
    insert_str_val(map, "server", &ss.server);
    insert_number(map, "port", ss.port as u64);
    insert_str_val(map, "cipher", &ss.cipher);
    insert_str_val(map, "password", &ss.password);
    insert_opt_str(map, "plugin", &ss.plugin);
    if let Some(opts) = &ss.plugin_opts
        && !opts.is_empty()
    {
        let mut opts_map = Mapping::new();
        for (k, v) in opts {
            // Nested keys are written in sorted order, whatever the subscription has.
            let mut v = v.clone();
            v.sort_all_objects();
            if let Ok(yaml_v) = serde_yaml::to_value(v) {
                opts_map.insert(Value::String(k.clone()), yaml_v);
            }
        }
        if !opts_map.is_empty() {
            map.insert(
                Value::String("plugin-opts".into()),
                Value::Mapping(opts_map),
            );
        }
    }
    insert_opt_bool(map, "udp", &ss.udp);
}

fn emit_vmess(map: &mut Mapping, v: &VmessConfig) {
    insert_str_val(map, "type", "vmess");
    insert_str_val(map, "server", &v.server);
    insert_number(map, "port", v.port as u64);
    insert_str_val(map, "uuid", &v.uuid);
    insert_number(map, "alterId", v.alter_id as u64);
    insert_str_val(map, "cipher", &v.cipher);
    insert_str_val(map, "network", &v.network);
    insert_bool(map, "tls", v.tls);
    let servername = v
        .servername
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| v.sni.as_deref().filter(|s| !s.is_empty()));
    if let Some(sn) = servername {
        insert_str_val(map, "servername", sn);
    }
    if let Some(ws) = &v.ws_opts {
        emit_ws_opts(map, ws);
    }
    if let Some(grpc) = &v.grpc_opts {
        emit_grpc_opts(map, grpc);
    }
    insert_opt_bool(map, "skip-cert-verify", &v.skip_cert_verify);
    insert_opt_bool(map, "udp", &v.udp);
}

fn emit_trojan(map: &mut Mapping, t: &TrojanConfig) {
    insert_str_val(map, "type", "trojan");
    insert_str_val(map, "server", &t.server);
    insert_number(map, "port", t.port as u64);
    insert_str_val(map, "password", &t.password);
    insert_opt_str(map, "sni", &t.sni);
    insert_bool(map, "skip-cert-verify", t.skip_cert_verify);
    insert_opt_str(map, "network", &t.network);
    if let Some(ws) = &t.ws_opts {
        emit_ws_opts(map, ws);
    }
    if let Some(grpc) = &t.grpc_opts {
        emit_grpc_opts(map, grpc);
    }
    insert_opt_bool(map, "udp", &t.udp);
}

fn emit_vless(map: &mut Mapping, v: &VlessConfig, reality_mlkem: bool) {
    insert_str_val(map, "type", "vless");
    insert_str_val(map, "server", &v.server);
    insert_number(map, "port", v.port as u64);
    insert_str_val(map, "uuid", &v.uuid);
    insert_opt_str(map, "flow", &v.flow);
    insert_str_val(map, "network", &v.network);
    insert_bool(map, "tls", v.tls);
    insert_opt_str(map, "servername", &v.servername);
    insert_opt_string_seq(map, "alpn", &v.alpn);
    insert_opt_bool(map, "skip-cert-verify", &v.skip_cert_verify);
    insert_opt_str(map, "client-fingerprint", &v.client_fingerprint);

    // Reality opts
    if let Some(reality) = &v.reality_opts {
        let mut r_map = Mapping::new();
        insert_str_val(&mut r_map, "public-key", &reality.public_key);
        if let Some(sid) = &reality.short_id {
            insert_str_val(&mut r_map, "short-id", sid);
        }
        if let Some(spx) = &reality.spider_x {
            insert_str_val(&mut r_map, "spider-x", spx);
        }
        // The node's own value wins, also an explicit `false`.
        let mlkem = reality
            .support_x25519mlkem768
            .or(reality_mlkem.then_some(true));
        insert_opt_bool(&mut r_map, "support-x25519mlkem768", &mlkem);
        map.insert(Value::String("reality-opts".into()), Value::Mapping(r_map));
    }

    // ECH opts
    if let Some(true) = v.ech {
        let mut ech_map = Mapping::new();
        insert_bool(&mut ech_map, "enable", true);
        if let Some(cfg) = &v.ech_config {
            insert_str_val(&mut ech_map, "config", cfg);
        }
        map.insert(Value::String("ech-opts".into()), Value::Mapping(ech_map));
    }

    // Transport opts
    if let Some(ws) = &v.ws_opts {
        emit_ws_opts(map, ws);
    }
    if let Some(grpc) = &v.grpc_opts {
        emit_grpc_opts(map, grpc);
    }
    if let Some(h2) = &v.h2_opts {
        emit_h2_opts(map, h2);
    }
    if let Some(http) = &v.http_opts {
        emit_http_opts(map, http);
    }

    insert_opt_str(map, "packet-encoding", &v.packet_encoding);
    insert_opt_bool(map, "udp", &v.udp);
}

fn emit_ssr(map: &mut Mapping, s: &SsrConfig) {
    insert_str_val(map, "type", "ssr");
    insert_str_val(map, "server", &s.server);
    insert_number(map, "port", s.port as u64);
    insert_str_val(map, "cipher", &s.cipher);
    insert_str_val(map, "password", &s.password);
    insert_str_val(map, "protocol", &s.protocol);
    insert_str_val(map, "obfs", &s.obfs);
    insert_opt_str(map, "protocol-param", &s.protocol_param);
    insert_opt_str(map, "obfs-param", &s.obfs_param);
    insert_opt_bool(map, "udp", &s.udp);
}

fn emit_hysteria2(map: &mut Mapping, h: &Hysteria2Config) {
    insert_str_val(map, "type", "hysteria2");
    insert_str_val(map, "server", &h.server);
    insert_number(map, "port", h.port as u64);
    insert_str_val(map, "password", &h.password);
    insert_opt_str(map, "obfs", &h.obfs);
    insert_opt_str(map, "obfs-password", &h.obfs_password);
    insert_opt_str(map, "sni", &h.sni);
    insert_opt_string_seq(map, "alpn", &h.alpn);
    insert_opt_bool(map, "skip-cert-verify", &h.skip_cert_verify);
    insert_opt_str(map, "fingerprint", &h.fingerprint);
    insert_opt_bool(map, "udp", &h.udp);
}

fn emit_tuic(map: &mut Mapping, t: &TuicConfig) {
    insert_str_val(map, "type", "tuic");
    insert_str_val(map, "server", &t.server);
    insert_number(map, "port", t.port as u64);
    insert_str_val(map, "uuid", &t.uuid);
    insert_str_val(map, "password", &t.password);
    insert_opt_str(map, "congestion-controller", &t.congestion_controller);
    insert_opt_string_seq(map, "alpn", &t.alpn);
    insert_opt_str(map, "sni", &t.sni);
    insert_opt_bool(map, "disable-sni", &t.disable_sni);
    insert_opt_bool(map, "reduce-rtt", &t.reduce_rtt);
    insert_opt_str(map, "udp-relay-mode", &t.udp_relay_mode);
    insert_opt_bool(map, "skip-cert-verify", &t.skip_cert_verify);
    insert_opt_bool(map, "udp", &t.udp);
}

fn emit_socks5(map: &mut Mapping, s: &Socks5Config) {
    insert_str_val(map, "type", "socks5");
    insert_str_val(map, "server", &s.server);
    insert_number(map, "port", s.port as u64);
    insert_opt_str(map, "username", &s.username);
    insert_opt_str(map, "password", &s.password);
    if s.tls {
        insert_bool(map, "tls", true);
    }
    insert_opt_str(map, "sni", &s.sni);
    insert_opt_bool(map, "skip-cert-verify", &s.skip_cert_verify);
    insert_opt_bool(map, "udp", &s.udp);
}

fn emit_http(map: &mut Mapping, h: &HttpProxyConfig) {
    insert_str_val(map, "type", "http");
    insert_str_val(map, "server", &h.server);
    insert_number(map, "port", h.port as u64);
    insert_opt_str(map, "username", &h.username);
    insert_opt_str(map, "password", &h.password);
    if h.tls {
        insert_bool(map, "tls", true);
    }
    insert_opt_str(map, "sni", &h.sni);
    insert_opt_bool(map, "skip-cert-verify", &h.skip_cert_verify);
}

// ---------------------------------------------------------------------------
// Inline payload builder
// ---------------------------------------------------------------------------

/// Build a YAML payload sequence from fetched inline content.
fn build_inline_payload(content: &str, behavior: &RuleBehavior) -> Result<Value> {
    let entries = rule::build_inline_payload_entries(content, behavior)?;
    let seq: Vec<Value> = entries.into_iter().map(Value::String).collect();
    Ok(Value::Sequence(seq))
}

// ---------------------------------------------------------------------------
// Proxy group → YAML Value
// ---------------------------------------------------------------------------

fn group_to_value(group: &PlannedGroup) -> Value {
    let mut map = Mapping::new();
    insert_str_val(&mut map, "name", &group.name);
    insert_str_val(&mut map, "type", group.group_type.as_str());
    insert_string_seq(&mut map, "proxies", &group.members);

    if let Some(url) = &group.url {
        insert_str_val(&mut map, "url", url);
    }
    if let Some(interval) = group.interval {
        insert_number(&mut map, "interval", interval);
    }
    if let Some(tolerance) = group.tolerance {
        insert_number(&mut map, "tolerance", tolerance);
    }

    Value::Mapping(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_subscription;
    use crate::request::ConversionRequest;
    use serde_json::json;

    fn node(name: &str, protocol: &str) -> ProxyNode {
        let yaml = format!("{{name: {name}, type: {protocol}}}");
        let config = Box::new(ProxyMappingConfig {
            value: serde_yaml::from_str(&yaml).unwrap(),
        });
        ProxyNode {
            name: name.into(),
            protocol: match protocol {
                "tailscale" => ProxyProtocol::Tailscale(config),
                _ => ProxyProtocol::Snell(config),
            },
            full: None,
        }
    }

    fn generate(request: serde_json::Value, nodes: Vec<ProxyNode>) -> Value {
        let request: ConversionRequest = serde_json::from_value(request).unwrap();
        let yaml = generate_clash(&PipelineOutput {
            request,
            nodes,
            compiled_rules: vec![],
            rule_set_contents: vec![],
            warnings: vec![],
        })
        .unwrap();
        serde_yaml::from_str(&yaml).unwrap()
    }

    fn strings(value: &Value) -> Vec<&str> {
        let items = value.as_sequence().unwrap();
        items.iter().map(|v| v.as_str().unwrap()).collect()
    }

    fn group_members<'a>(config: &'a Value, name: &str) -> Vec<&'a str> {
        let groups = config["proxy-groups"].as_sequence().unwrap();
        let group = groups
            .iter()
            .find(|g| g["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("no group {name}"));
        strings(&group["proxies"])
    }

    #[test]
    fn test_tailscale_single_outbound_rules_prefix() {
        let config = generate(
            json!({"tailscale_outbounds": [{
                "domains": ["+.Home.LAN", "nas.home.lan"],
                "cidrs": ["192.168.1.5/24", "fd12::1/64"],
            }]}),
            vec![node("n1", "snell")],
        );
        assert_eq!(
            strings(&config["rules"])[..9],
            [
                "IP-CIDR6,::1/128,DIRECT,no-resolve",
                "DOMAIN-SUFFIX,home.lan,Tailscale",
                "DOMAIN-SUFFIX,nas.home.lan,Tailscale",
                "IP-CIDR,192.168.1.0/24,Tailscale,no-resolve",
                "IP-CIDR6,fd12::/64,Tailscale,no-resolve",
                "DOMAIN-SUFFIX,ts.net,Tailscale",
                "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
                "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
                "DST-PORT,3478,STUN",
            ]
        );
    }

    #[test]
    fn test_ipv6_modes_dns() {
        const RANGE6: &str = "fake-ip-range6";
        let default = Some(DEFAULT_FAKE_IP_RANGE6);
        let custom = Some("2001:db8::1/64");
        // (mode, clash_options.dns, dns.ipv6, fake-ip-range6)
        for (mode, dns, ipv6, range6) in [
            ("rule-based", json!(null), true, None),
            ("rule-based", json!({}), true, None),
            ("rule-based", json!({"ipv6": false}), false, None),
            (
                "rule-based",
                json!({"fake_ip_range6": " 2001:db8::1/64 "}),
                true,
                custom,
            ),
            ("rule-based", json!({"fake_ip_range6": " "}), true, None),
            ("unrestricted", json!(null), true, default),
            ("unrestricted", json!({"ipv6": false}), true, default),
            (
                "unrestricted",
                json!({"fake_ip_range6": " 2001:db8::1/64 "}),
                true,
                custom,
            ),
            (
                "unrestricted",
                json!({"fake_ip_range6": " "}),
                true,
                default,
            ),
            ("strict-block", json!(null), false, None),
            (
                "strict-block",
                json!({"ipv6": true, "fake_ip_range6": "2001:db8::1/64"}),
                false,
                None,
            ),
        ] {
            let request = json!({"clash_options": {"ipv6_mode": mode, "dns": dns}});
            let config = generate(request.clone(), vec![]);
            assert_eq!(config["dns"]["ipv6"], Value::Bool(ipv6), "{request}");
            assert_eq!(config["dns"].get(RANGE6).and_then(Value::as_str), range6);
            assert_eq!(config["ipv6"], Value::Bool(true));
            assert_eq!(
                strings(&config["tun"]["inet6-address"]),
                ["fdfe:dcba:9877::1/126"]
            );
            if range6.is_some() {
                let keys: Vec<_> = config["dns"].as_mapping().unwrap().keys().collect();
                let at = keys.iter().position(|k| *k == "fake-ip-range").unwrap();
                assert_eq!(keys[at + 1], RANGE6);
            }

            let mut redir = request;
            if redir["clash_options"]["dns"].is_null() {
                redir["clash_options"]["dns"] = json!({});
            }
            redir["clash_options"]["dns"]["enhanced_mode"] = json!("redir-host");
            let config = generate(redir, vec![]);
            assert_eq!(config["dns"]["ipv6"], Value::Bool(ipv6));
            assert!(config["dns"].get(RANGE6).is_none());
        }
    }

    #[test]
    fn test_ipv6_modes_with_top_level_ipv6_off() {
        for (mode, dns_ipv6) in [
            ("rule-based", true),
            ("unrestricted", false),
            ("strict-block", false),
        ] {
            let config = generate(
                json!({"clash_options": {"ipv6": false, "ipv6_mode": mode, "dns": {"ipv6": true}}}),
                vec![],
            );
            assert_eq!(config["ipv6"], Value::Bool(false));
            assert_eq!(config["dns"]["ipv6"], Value::Bool(dns_ipv6), "{mode}");
        }
    }

    #[test]
    fn test_ipv6_modes_rule_order() {
        for mode in ["rule-based", "unrestricted", "strict-block"] {
            for outbounds in [json!([]), json!([{"name": "home"}])] {
                let config = generate(
                    json!({
                        "clash_options": {"ipv6_mode": mode},
                        "tailscale_outbounds": outbounds,
                        "rule_sets": [{"source": "geosite:google", "policy": "Proxy"}],
                        "final_policy": "Proxy",
                    }),
                    vec![],
                );
                let mut expected = vec!["IP-CIDR6,::1/128,DIRECT,no-resolve"];
                if outbounds != json!([]) {
                    expected.extend([
                        "DOMAIN-SUFFIX,ts.net,Tailscale",
                        "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
                        "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
                    ]);
                }
                if mode == "strict-block" {
                    expected.push("IP-CIDR6,::/0,REJECT,no-resolve");
                }
                expected.extend(&DEFAULT_PRE_ANTI_LEAK_RULES[1..]);
                let rules = strings(&config["rules"]);
                assert_eq!(rules[..expected.len()], expected, "{mode}");
                let rest = &rules[expected.len()..];
                assert_eq!(rest.len(), 3);
                assert!(rest[0].starts_with("RULE-SET,"));
                assert_eq!(rest[1..], ["NETWORK,UDP,REJECT-DROP", "MATCH,Proxy"]);
            }
        }
        assert_eq!(DEFAULT_PRE_ANTI_LEAK_RULES.len(), 11);
    }

    #[test]
    fn test_reality_mlkem() {
        let links = [
            ("", None),
            ("&pqv=true", None),
            ("&support-x25519mlkem768=1", Some(true)),
            ("&support_x25519mlkem768=0", Some(false)),
        ]
        .map(|(query, explicit)| {
            let link = format!("vless://u@example.com:443?security=reality&pbk=K&spx=x{query}#R");
            (link, explicit)
        });
        let yaml = [
            ("", None),
            (", support-x25519mlkem768: true", Some(true)),
            (", support-x25519mlkem768: false", Some(false)),
        ]
        .map(|(extra, explicit)| {
            let yaml = format!(
                "proxies: [{{name: R, type: vless, server: example.com, port: 443, uuid: u, \
                 reality-opts: {{public-key: K, spider-x: x{extra}}}}}]"
            );
            (yaml, explicit)
        });

        for (subscription, explicit) in links.into_iter().chain(yaml) {
            for (enabled, fallback) in [(true, Some(true)), (false, None)] {
                let config = generate(
                    json!({"clash_options": {"reality_mlkem": enabled}}),
                    parse_subscription(&subscription).unwrap(),
                );
                let reality = config["proxies"][0]["reality-opts"].as_mapping().unwrap();
                let mut expected = Mapping::new();
                insert_str_val(&mut expected, "public-key", "K");
                insert_str_val(&mut expected, "spider-x", "x");
                insert_opt_bool(
                    &mut expected,
                    "support-x25519mlkem768",
                    &explicit.or(fallback),
                );
                // As sequences, because the key order matters here.
                assert!(
                    reality.iter().eq(expected.iter()),
                    "{subscription} {enabled}: {reality:?}"
                );
            }
        }
    }

    #[test]
    fn test_reality_mlkem_leaves_other_nodes_alone() {
        let nodes = parse_subscription(
            "vless://u@example.com:443?security=tls#V\ntrojan://pw@example.com:443#T",
        )
        .unwrap();
        let config = generate(json!({}), nodes);
        for proxy in config["proxies"].as_sequence().unwrap() {
            assert!(proxy.get("reality-opts").is_none());
            assert!(proxy.get("support-x25519mlkem768").is_none());
        }
    }

    #[test]
    fn test_adopted_tailscale_group_does_not_loop() {
        let request = |proxy_extras: &[&str]| {
            json!({
                "proxy_groups": [
                    {"name": "Tailscale", "type": "select", "extra_proxies": ["DIRECT"]},
                    {"name": "Main", "type": "select", "extra_proxies": proxy_extras},
                ],
                "tailscale_outbounds": [{"name": "home", "exit_node": "auto:any"}],
                "rule_sets": [{"source": "geosite:tailscale", "policy": "Tailscale"}],
            })
        };

        let config = generate(request(&["DIRECT"]), vec![node("n1", "snell")]);
        assert_eq!(
            group_members(&config, "Tailscale"),
            ["n1", "Main", "DIRECT", "home"]
        );
        assert_eq!(group_members(&config, "Main"), ["n1", "home", "DIRECT"]);
        // The Tailscale group comes first, but is not the primary group.
        assert_eq!(
            group_members(&config, "STUN"),
            ["Main", "REJECT-DROP", "DIRECT"]
        );
        // The rule set uses the adopted group instead of adding a second one.
        assert_eq!(config["proxy-groups"].as_sequence().unwrap().len(), 3);

        // The user's own entry stays, so the automatic one in the other direction goes.
        let config = generate(request(&["Tailscale"]), vec![node("n1", "snell")]);
        assert_eq!(
            group_members(&config, "Tailscale"),
            ["n1", "DIRECT", "home"]
        );
        assert_eq!(group_members(&config, "Main"), ["n1", "Tailscale", "home"]);
    }

    #[test]
    fn test_stun_rules_avoid_node_named_stun() {
        let stun_target = |config: &Value| {
            let rules = strings(&config["rules"]);
            let targets: HashSet<String> = rules
                .iter()
                .filter_map(|rule| rule.rsplit_once(','))
                .filter(|(_, target)| target.starts_with("STUN"))
                .map(|(_, target)| target.to_string())
                .collect();
            assert_eq!(targets.len(), 1, "{targets:?}");
            targets.into_iter().next().unwrap()
        };
        let nodes = vec![node("STUN", "snell")];

        let config = generate(json!({"tailscale_outbounds": [{}]}), nodes.clone());
        assert_eq!(stun_target(&config), "STUN-2");
        assert_eq!(
            group_members(&config, "STUN-2"),
            ["Proxy", "REJECT-DROP", "DIRECT"]
        );

        // A rule set's STUN group is used rather than adding another one next to it.
        let config = generate(
            json!({
                "tailscale_outbounds": [{}],
                "rule_sets": [{"source": "geosite:category-stun", "policy": "DIRECT"}],
            }),
            nodes.clone(),
        );
        assert_eq!(stun_target(&config), "STUN-2");
        assert_eq!(
            group_members(&config, "STUN-2"),
            ["DIRECT", "Proxy", "REJECT", "REJECT-DROP"]
        );

        // The same without outbounds.
        let config = generate(json!({}), nodes);
        assert_eq!(stun_target(&config), "STUN-2");
    }

    /// The groups made for rule sets, as `(name, first choice)`, and the target of each rule set.
    fn service_groups(config: &Value) -> (Vec<(String, String)>, Vec<String>) {
        let groups = config["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|g| {
                let name = g["name"].as_str().unwrap().to_string();
                let first = group_members(config, &name)[0].to_string();
                (name, first)
            })
            .filter(|(name, _)| name != "Proxy" && !name.starts_with("STUN"))
            .collect();
        let targets = strings(&config["rules"])
            .iter()
            .filter(|rule| rule.starts_with("RULE-SET,"))
            .map(|rule| rule.rsplit_once(',').unwrap().1.to_string())
            .collect();
        (groups, targets)
    }

    /// `geosite:cn>DIRECT` and so on, next to a `Proxy` group.
    fn rules_request(rules: &[&str]) -> serde_json::Value {
        let rule_sets: Vec<_> = rules
            .iter()
            .map(|rule| {
                let (source, policy) = rule.split_once('>').unwrap();
                json!({"source": source, "policy": policy})
            })
            .collect();
        json!({
            "proxy_groups": [{"name": "Proxy", "type": "select", "extra_proxies": ["DIRECT"]}],
            "rule_sets": rule_sets,
        })
    }

    #[test]
    fn test_rule_sets_of_one_service_share_a_group() {
        // (rules, groups with their first choice, target of each rule)
        type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a [&'a str]);
        let cases: &[Case] = &[
            (
                &["geosite:telegram>Proxy", "geoip:telegram>Proxy"],
                &[("Telegram", "Proxy")],
                &["Telegram", "Telegram"],
            ),
            (
                // Not next to each other: the page lists all domain rules first.
                &[
                    "geosite:cn>DIRECT",
                    "geosite:twitter>Proxy",
                    "geoip:twitter>Proxy",
                    "geoip:cn>DIRECT",
                ],
                &[("CN", "DIRECT"), ("Twitter", "Proxy")],
                &["CN", "Twitter", "Twitter", "CN"],
            ),
            (
                &["geosite:category-ru>Proxy", "geoip:ru>Proxy"],
                &[("RU", "Proxy")],
                &["RU", "RU"],
            ),
            (
                &["asn:13335>Proxy", "asn:AS13335>Proxy"],
                &[("ASN-13335", "Proxy")],
                &["ASN-13335", "ASN-13335"],
            ),
            (
                // A different policy needs its own group, which later rules share again.
                &[
                    "geosite:cloudflare>Proxy",
                    "geoip:cloudflare>REJECT",
                    "asn:13335>Proxy",
                    "https://example.com/Cloudflare.yaml>REJECT",
                ],
                &[
                    ("Cloudflare", "Proxy"),
                    ("Cloudflare-2", "REJECT"),
                    ("ASN-13335", "Proxy"),
                ],
                &["Cloudflare", "Cloudflare-2", "ASN-13335", "Cloudflare-2"],
            ),
            (
                // Private trackers and Portugal only share an abbreviation.
                &["geosite:category-pt>DIRECT", "geoip:pt>DIRECT"],
                &[("PT", "DIRECT"), ("Portugal", "DIRECT")],
                &["PT", "Portugal"],
            ),
        ];
        for (rules, groups, targets) in cases {
            let config = generate(rules_request(rules), vec![node("n1", "snell")]);
            let (got_groups, got_targets) = service_groups(&config);
            let got_groups: Vec<(&str, &str)> = got_groups
                .iter()
                .map(|(name, first)| (name.as_str(), first.as_str()))
                .collect();
            assert_eq!(got_groups, *groups, "{rules:?}");
            assert_eq!(got_targets, *targets, "{rules:?}");
            // Each rule keeps its own provider.
            assert_eq!(
                config["rule-providers"].as_mapping().unwrap().len(),
                rules.len()
            );
        }
    }

    #[test]
    fn test_rule_sets_share_the_stun_group() {
        let config = generate(
            rules_request(&[
                "geosite:category-stun>DIRECT",
                "https://example.com/STUN.list>DIRECT",
            ]),
            vec![node("n1", "snell")],
        );
        assert_eq!(service_groups(&config).1, ["STUN", "STUN"]);
        assert_eq!(
            group_members(&config, "STUN"),
            ["DIRECT", "Proxy", "REJECT", "REJECT-DROP"]
        );
        let rules = strings(&config["rules"]);
        assert!(rules.contains(&"DST-PORT,3478,STUN"));
    }

    #[test]
    fn test_service_groups_avoid_node_and_reserved_names() {
        // Without Tailscale outbounds: the names of nodes and built-in proxies are always taken.
        let config = generate(
            rules_request(&["geosite:cn>DIRECT", "geoip:cn>DIRECT", "geoip:hk>HK"]),
            vec![node("CN", "snell"), node("HK", "snell")],
        );
        let (groups, targets) = service_groups(&config);
        assert_eq!(targets, ["CN-2", "CN-2", "HK-2"]);
        assert_eq!(
            groups,
            [
                ("CN-2".to_string(), "DIRECT".to_string()),
                ("HK-2".to_string(), "HK".to_string())
            ]
        );

        for name in RESERVED_PROXY_NAMES {
            let rule = format!("https://example.com/{name}.yaml>Proxy");
            let config = generate(rules_request(&[&rule]), vec![node("n1", "snell")]);
            assert_eq!(service_groups(&config).1, [format!("{name}-2")]);
        }
    }

    #[test]
    fn test_user_group_with_the_name_of_a_service() {
        let mut request = rules_request(&[
            "geosite:telegram>Telegram",
            "geoip:telegram>Telegram",
            "geosite:netflix>Proxy",
            "geoip:netflix>Proxy",
        ]);
        for name in ["Telegram", "Netflix"] {
            request["proxy_groups"]
                .as_array_mut()
                .unwrap()
                .push(json!({"name": name, "type": "select", "extra_proxies": ["REJECT"]}));
        }
        let config = generate(request, vec![node("n1", "snell")]);
        // Naming the group as the policy routes straight to it; otherwise it is left alone.
        assert_eq!(
            service_groups(&config).1,
            ["Telegram", "Telegram", "Netflix-2", "Netflix-2"]
        );
        assert_eq!(config["proxy-groups"].as_sequence().unwrap().len(), 5);
        assert_eq!(group_members(&config, "Netflix-2")[0], "Proxy");
    }

    #[test]
    fn test_nested_plugin_options_are_sorted() {
        let nodes = parse_subscription(
            "proxies: [{name: n, type: ss, server: h, port: 1, cipher: aes-128-gcm, password: p, \
             plugin: v2ray-plugin, plugin-opts: {mode: websocket, headers: {z: 1, b: {d: 1, c: 2}}}}]",
        )
        .unwrap();
        let config = generate(json!({}), nodes);
        let text = serde_yaml::to_string(&config["proxies"][0]["plugin-opts"]).unwrap();
        assert_eq!(
            text,
            "headers:\n  b:\n    c: 2\n    d: 1\n  z: 1\nmode: websocket\n"
        );
    }

    /// The first node as `clash_proxies` returns it, and as it is in the Clash output
    fn both_forms(subscription: &str) -> (Value, Value) {
        let compile = |target: &str| {
            crate::pipeline::compile(crate::pipeline::PipelineInput {
                request: serde_json::from_value(json!({ "target": target })).unwrap(),
                subscription_contents: vec![subscription.into()],
                rule_set_contents: vec![],
            })
            .unwrap()
        };
        let (name, full) = clash_proxies(&compile("sing-box")).remove(0);
        assert_eq!(full["name"], name.as_str());
        let clash = generate_clash(&compile("clash")).unwrap();
        let clash: Value = serde_yaml::from_str(&clash).unwrap();
        (Value::Mapping(full), clash["proxies"][0].clone())
    }

    fn yaml(value: serde_json::Value) -> Value {
        serde_yaml::to_value(value).unwrap()
    }

    #[test]
    fn test_yaml_options_outside_the_typed_config() {
        let reality = json!({"public-key": "K", "short-id": "ab"});
        for (kind, key, value) in [
            (
                "vless",
                "encryption",
                json!("mlkem768x25519plus.native.0rtt.K"),
            ),
            (
                "vless",
                "xhttp-opts",
                json!({"path": "/x", "mode": "auto", "headers": {"A": "b"}}),
            ),
            ("vless", "dialer-proxy", json!("Other")),
            ("vless", "fingerprint", json!("aabb")),
            (
                "vless",
                "ech-opts",
                json!({"enable": true, "query-server-name": "e.example"}),
            ),
            (
                "vless",
                "smux",
                json!({"enabled": true, "protocol": "h2mux"}),
            ),
            (
                "vless",
                "ws-opts",
                json!({"path": "/", "headers": {"n": 1},
                "max-early-data": 2048, "early-data-header-name": "E"}),
            ),
            (
                "vless",
                "ws-opts",
                json!({"path": "/", "v2ray-http-upgrade": true}),
            ),
            ("vmess", "client-fingerprint", json!("chrome")),
            ("vmess", "fingerprint", json!("aabb")),
            ("vmess", "h2-opts", json!({"path": "/", "host": ["h"]})),
            ("vmess", "http-opts", json!({"path": ["/"]})),
            ("vmess", "alpn", json!(["h2"])),
            ("trojan", "client-fingerprint", json!("chrome")),
            (
                "trojan",
                "ss-opts",
                json!({"enabled": true, "method": "aes-128-gcm"}),
            ),
            ("trojan", "alpn", json!(["h2"])),
            ("ss", "udp-over-tcp", json!(true)),
            ("ss", "smux", json!({"enabled": true})),
            ("tuic", "heartbeat-interval", json!(10000)),
            ("tuic", "ip", json!("192.0.2.1")),
            ("socks5", "fingerprint", json!("aabb")),
            ("http", "headers", json!({"A": "b"})),
        ] {
            let node = |with: bool| {
                let mut node = json!({"name": "n", "type": kind, "server": "h", "port": 1,
                    "uuid": "u", "password": "p"});
                // What the typed config has of a transport does not differ.
                if with {
                    node[key] = value.clone();
                }
                both_forms(&json!({"proxies": [node]}).to_string())
            };
            let (full, clash) = node(true);
            assert_eq!(full[key], yaml(value.clone()), "{kind} {key}");
            assert_eq!(full["server"], "h");
            if !matches!(key, "ws-opts" | "ech-opts") {
                assert_eq!(clash, node(false).1, "{kind} {key}");
            }
        }

        // The missing defaults are filled in, also inside options and for a null.
        for kind in ["vmess", "trojan", "vless"] {
            let node = json!({"name": "n", "type": kind, "server": "h", "port": 1, "uuid": "u",
                "password": "p", "udp": null, "reality-opts": reality});
            let (full, clash) = both_forms(&json!({"proxies": [node]}).to_string());
            let mut expected = reality.clone();
            expected["support-x25519mlkem768"] = json!(true);
            assert_eq!(full["reality-opts"], yaml(expected), "{kind}");
            assert_eq!(full["udp"], true);
            assert_eq!(clash.get("reality-opts").is_some(), kind == "vless");
        }
        let (full, _) = both_forms(
            "proxies: [{name: n, type: ss, server: h, port: 1, password: p, \
             plugin: obfs, plugin-opts: mode=http;host=a}]",
        );
        assert_eq!(full["cipher"], "aes-256-gcm");
        assert_eq!(
            full["plugin-opts"],
            yaml(json!({"mode": "http", "host": "a"}))
        );
    }

    /// Mihomo ignores the case of an option and takes `_` for `-`.
    #[test]
    fn test_spelling_of_yaml_options() {
        let base = |kind: &str| json!({"name": "n", "type": kind, "server": "h", "port": 1, "uuid": "u", "password": "p"});
        for (kind, written, want) in [
            (
                "trojan",
                json!({"skip_cert_verify": true, "Client_Fingerprint": "chrome", "SNI": "s"}),
                json!({"skip-cert-verify": true, "client-fingerprint": "chrome", "sni": "s"}),
            ),
            (
                "vmess",
                json!({"alterid": 4, "Network": "ws", "ws_opts": {"Path": "/a", "max_early_data": 1,
                    "Headers": {"X_Y": "1", "Host": "h"}}}),
                json!({"alterId": 4, "network": "ws", "ws-opts": {"path": "/a", "max-early-data": 1,
                    "headers": {"X_Y": "1", "Host": "h"}}}),
            ),
            (
                "vless",
                json!({"Reality_Opts": {"public_key": "K", "Short-Id": "ab"}}),
                json!({"reality-opts": {"public-key": "K", "short-id": "ab", "support-x25519mlkem768": true}}),
            ),
            (
                "vless",
                json!({"reality-opts": {"public-key": "K", "support_x25519mlkem768": false}}),
                json!({"reality-opts": {"public-key": "K", "support-x25519mlkem768": false}}),
            ),
            (
                "hysteria",
                json!({"auth_str": "a", "up_speed": 30, "UP": "1"}),
                json!({"auth-str": "a", "up-speed": 30, "up": "1"}),
            ),
            (
                "wireguard",
                json!({"peers": [{"Public_Key": "K", "allowed_ips": ["::/0"]}]}),
                json!({"peers": [{"public-key": "K", "allowed-ips": ["::/0"]}]}),
            ),
            (
                "ss",
                json!({"plugin": "shadow-tls", "Plugin_Opts": {"Host": "h", "skip_cert_verify": true}}),
                json!({"plugin": "shadow-tls", "plugin-opts": {"host": "h", "skip-cert-verify": true}}),
            ),
            // The exact spelling counts, wherever it is and even if it has no value.
            (
                "trojan",
                json!({"skip_cert_verify": true, "skip-cert-verify": false, "Skip-Cert-Verify": true}),
                json!({"skip-cert-verify": false}),
            ),
            (
                "trojan",
                json!({"skip-cert-verify": null, "skip_cert_verify": true}),
                json!({"skip-cert-verify": false}),
            ),
            (
                "anytls",
                json!({"client_fingerprint": "a", "Client-Fingerprint": "b"}),
                json!({"client-fingerprint": "a"}),
            ),
        ] {
            let mut node = base(kind);
            let fields = written.as_object().unwrap().clone();
            node.as_object_mut().unwrap().extend(fields);
            let (full, _) = both_forms(&json!({"proxies": [node]}).to_string());
            for (key, value) in want.as_object().unwrap() {
                assert_eq!(full[key.as_str()], yaml(value.clone()), "{written}");
            }
            for key in written.as_object().unwrap().keys() {
                let is_exact = want.get(key).is_some() || key == "plugin";
                assert_eq!(full.get(key).is_some(), is_exact, "{key} in {written}");
            }
        }

        // Also what is text whatever it looks like. The Clash output keeps the spelling, and the number.
        let (full, clash) = both_forms(
            "proxies: [{name: n, type: hysteria, server: h, port: 1, Auth_Str: 12e4, up: 1, down: 1}]",
        );
        assert_eq!(full["auth-str"], "12e4");
        assert_eq!(clash["Auth_Str"], 120000.0);
        assert!(clash.get("auth-str").is_none());
    }

    #[test]
    fn test_hysteria2_yaml_is_complete_in_both_forms() {
        let (full, clash) = both_forms(
            "proxies: [{name: n, type: hysteria2, server: h, port: 1, password: p, ports: 2-9, \
             hop-interval: 15-30, obfs: salamander, obfs-password: o, up: 10 Mbps}]",
        );
        assert_eq!(full, clash);
        assert_eq!(full["hop-interval"], "15-30");
    }

    #[test]
    fn test_unquoted_yaml_text() {
        for text in [
            "12345678",
            "0123",
            "00",
            "12e4",
            "1234e567",
            "1_000",
            "0x10",
            "0o17",
            "+12",
            "1.10",
            "true",
            "12345678901234567890",
        ] {
            // The second node comes after one that is left out.
            let subscription = format!(
                "proxies:\n- {{name: no port, type: vless, server: h, port: x, uuid: u}}\n\
                 - name: n\n  type: vless\n  server: h\n  port: 1\n  uuid: u\n  tls: true\n  \
                 password: {text}\n  reality-opts:\n    public-key: K\n    short-id: {text}\n"
            );
            let (full, _) = both_forms(&subscription);
            assert_eq!(full["reality-opts"]["short-id"], text);
            assert_eq!(full["password"], text);
            assert_eq!(full["port"], 1);
            assert_eq!(full["tls"], true);
        }
        let (full, _) = both_forms(
            "proxies: [{name: n, type: trojan, server: h, port: 1, password: 12e4, sni: ~}]",
        );
        assert_eq!(full["password"], "12e4");
    }

    #[test]
    fn test_yaml_nodes_that_only_the_json_targets_get() {
        let subscription = "proxies:\n\
            - &a {name: ok, type: ss, server: h, port: 1, cipher: c, password: p, dialer-proxy: d}\n\
            - {name: quoted, type: ss, server: h, port: '443', cipher: c, password: p}\n\
            - {name: 0x10, type: ss, server: h, port: 1, cipher: c, password: p}\n\
            - {<<: *a, name: merged}\n\
            - {name: bad, type: ss, server: h, port: '70000', cipher: c, password: p}\n";
        let names = |nodes: Vec<ProxyNode>| -> Vec<String> {
            nodes.into_iter().map(|node| node.name).collect()
        };
        assert_eq!(names(parse_subscription(subscription).unwrap()), ["ok"]);
        let nodes = crate::parser::parse_subscription_loosely(subscription).unwrap();
        let merged = nodes[3].full.as_ref().unwrap();
        assert_eq!(merged["dialer-proxy"], "d");
        assert!(!merged.contains_key("<<"));
        assert_eq!(nodes[1].full.as_ref().unwrap()["port"], 443);
        assert_eq!(names(nodes), ["ok", "quoted", "0x10", "merged"]);
    }

    #[test]
    fn test_link_options_outside_the_typed_config() {
        let ws = |more: serde_json::Value| {
            let mut options = json!({"path": "/p", "headers": {"Host": "h.example"}});
            for (key, value) in more.as_object().unwrap() {
                options[key] = value.clone();
            }
            json!({"network": "ws", "ws-opts": options})
        };
        let tls = json!({"client-fingerprint": "chrome", "fingerprint": "aabb",
            "alpn": ["h2", "http/1.1"], "name-cert-verify": "v.example", "skip-cert-verify": true});
        const TLS: &str = "fp=chrome&pcs=aabb&alpn=h2,http%2F1.1&vcn=v.example&insecure=1";
        let reality = json!({"reality-opts": {"public-key": "K", "short-id": "ab",
            "spider-x": "/", "support-x25519mlkem768": true}});
        const REALITY: &str = "security=reality&pbk=K&sid=ab&spx=%2F";
        let extra = json!({"headers": {"A": "b"}, "xPaddingBytes": "1-2", "noGRPCHeader": false,
            "scMaxEachPostBytes": 5, "sessionKey": "", "xmux": {"maxConcurrency": "1-2"},
            "downloadSettings": {"address": "d.example", "port": 444, "security": "reality",
                "realitySettings": {"publicKey": "D", "serverName": "s.example"},
                "xhttpSettings": {"path": "/d"}}});
        let extra = percent_encode(&extra.to_string());
        for (query, expected) in [
            (
                "encryption=mlkem768x25519plus.native.0rtt.K",
                json!({"encryption": "mlkem768x25519plus.native.0rtt.K"}),
            ),
            (TLS, tls.clone()),
            (REALITY, reality.clone()),
            ("type=raw", json!({"network": "tcp"})),
            (
                "type=raw&headerType=http&host=h.example&path=%2Fp",
                json!({"network": "http", "http-opts": {"method": "GET", "path": ["/p"],
                    "headers": {"Host": ["h.example"]}}}),
            ),
            (
                "type=ws&path=%2Fp&host=h.example&ed=2048",
                ws(json!({"max-early-data": 2048,
                    "early-data-header-name": "Sec-WebSocket-Protocol"})),
            ),
            (
                "type=httpupgrade&path=%2Fp&host=h.example",
                ws(json!({"v2ray-http-upgrade": true})),
            ),
            ("type=xhttp", json!({"network": "xhttp", "xhttp-opts": {}})),
            (
                "type=splithttp&path=%2Fp&host=h.example&mode=packet-up",
                json!({"network": "xhttp",
                    "xhttp-opts": {"path": "/p", "host": "h.example", "mode": "packet-up"}}),
            ),
            (
                &format!("type=xhttp&path=%2Fp&extra={extra}"),
                json!({"xhttp-opts": {"path": "/p", "headers": {"A": "b"},
                    "no-grpc-header": false, "x-padding-bytes": "1-2",
                    "sc-max-each-post-bytes": 5, "reuse-settings": {"max-concurrency": "1-2"},
                    "download-settings": {"server": "d.example", "port": 444, "tls": true,
                        "servername": "s.example", "reality-opts": {"public-key": "D"},
                        "path": "/d"}}}),
            ),
            // Unknown parameters stay out.
            (
                "type=kcp&seed=x&what=y",
                json!({"network": "kcp", "seed": null, "what": null}),
            ),
        ] {
            let (full, _) = both_forms(&format!("vless://u@h:1?{query}#n"));
            assert_fields(&full, &expected, query);
            // These never reach the Clash output.
            let (_, clash) = both_forms(&format!("vless://u@h:1?{query}#n"));
            for key in [
                "encryption",
                "fingerprint",
                "xhttp-opts",
                "name-cert-verify",
            ] {
                assert!(clash.get(key).is_none(), "{query}");
            }
        }

        let vmess = |more: serde_json::Value| {
            let mut link = json!({"add": "h", "port": "1", "id": "u", "ps": "n"});
            for (key, value) in more.as_object().unwrap() {
                link[key] = value.clone();
            }
            use base64::Engine;
            let text = base64::engine::general_purpose::STANDARD.encode(link.to_string());
            format!("vmess://{text}")
        };
        for (link, expected) in [
            (format!("trojan://p@h:1?{TLS}#n"), tls.clone()),
            (format!("trojan://p@h:1?{REALITY}#n"), reality.clone()),
            (
                "trojan://p@h:1?type=httpupgrade&path=%2Fp&host=h.example#n".into(),
                ws(json!({"v2ray-http-upgrade": true})),
            ),
            (
                "trojan://p@h:1?encryption=ss%3Baes-128-gcm%3Ax%3Ay#n".into(),
                json!({"ss-opts": {"enabled": true, "method": "aes-128-gcm", "password": "x:y"}}),
            ),
            (
                vmess(
                    json!({"tls": "tls", "fp": "chrome", "pcs": "aabb", "alpn": "h2,http/1.1",
                "vcn": "v.example", "insecure": 1}),
                ),
                tls.clone(),
            ),
            (
                vmess(json!({"tls": "reality", "sni": "s.example", "pbk": "K", "sid": "ab"})),
                json!({"tls": true, "servername": "s.example", "reality-opts":
                    {"public-key": "K", "short-id": "ab", "support-x25519mlkem768": true}}),
            ),
            (
                vmess(json!({"net": "h2", "host": "h.example", "path": "/p"})),
                json!({"network": "h2", "h2-opts": {"host": ["h.example"], "path": "/p"}}),
            ),
            (
                vmess(json!({"net": "tcp", "type": "http", "host": "h.example", "path": "/p"})),
                json!({"network": "http", "http-opts": {"method": "GET", "path": ["/p"],
                    "headers": {"Host": ["h.example"]}}}),
            ),
            (
                vmess(json!({"net": "httpupgrade", "host": "h.example", "path": "/p"})),
                ws(json!({"v2ray-http-upgrade": true})),
            ),
            (
                vmess(json!({"net": "xhttp", "type": "stream-up", "path": "/p"})),
                json!({"network": "xhttp", "xhttp-opts": {"path": "/p", "mode": "stream-up"}}),
            ),
            (
                vmess(json!({"net": "grpc", "type": "gun", "path": "svc"})),
                json!({"network": "grpc", "grpc-opts": {"grpc-service-name": "svc"}}),
            ),
            (
                "ss://YWVzLTEyOC1nY206cA@h:1?uot=1#n".into(),
                json!({"udp-over-tcp": true}),
            ),
            (
                "anytls://p@h:1?fp=chrome&hpkp=aabb&allowInsecure=1#n".into(),
                json!({"client-fingerprint": "chrome", "fingerprint": "aabb",
                    "skip-cert-verify": true}),
            ),
            (
                "hysteria://h:1?auth=a&upmbps=10&downmbps=50&mport=2-9&peer=s.example#n".into(),
                json!({"auth-str": "a", "up": "10", "down": "50", "ports": "2-9",
                    "sni": "s.example"}),
            ),
            (
                "hy2://p@h:1?mport=2-9&pinSHA256=aabb&upmbps=10#n".into(),
                json!({"ports": "2-9", "fingerprint": "aabb", "up": "10"}),
            ),
            ("hy2://p@h:1?ports=3-4#n".into(), json!({"ports": "3-4"})),
            (
                "tuic://u:p@h:1?allow_insecure=1&reduce-rtt=1#n".into(),
                json!({"skip-cert-verify": true, "reduce-rtt": true}),
            ),
            (
                "socks://dTpwOnc@h:1#n".into(),
                json!({"username": "u", "password": "p:w"}),
            ),
            (
                "socks5://user@h:1#n".into(),
                json!({"username": "user", "password": null}),
            ),
        ] {
            assert_fields(&both_forms(&link).0, &expected, &link);
        }
    }

    /// Null stands for a field that must not be there.
    #[track_caller]
    fn assert_fields(full: &Value, expected: &serde_json::Value, input: &str) {
        for (key, value) in expected.as_object().unwrap() {
            let got = full.get(key.as_str()).cloned().unwrap_or(Value::Null);
            assert_eq!(got, yaml(value.clone()), "{key} of {input}");
        }
    }

    fn percent_encode(text: &str) -> String {
        percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
    }
}
