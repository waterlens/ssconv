use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::pipeline::PipelineOutput;
use crate::rule;
use serde_yaml::{Mapping, Value};

const LOCAL_REAL_IP_DNS_RULES: &[&str] = &[
    "DOMAIN,localhost,real-ip",
    "DOMAIN-SUFFIX,localhost,real-ip",
    "DOMAIN-SUFFIX,localdomain,real-ip",
    "DOMAIN-SUFFIX,local,real-ip",
    "DOMAIN-SUFFIX,lan,real-ip",
    "DOMAIN-SUFFIX,home.arpa,real-ip",
];

const STUN_GROUP_NAME: &str = "STUN";

const DEFAULT_PRE_ANTI_LEAK_RULES: &[&str] = &[
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,::/0,REJECT,no-resolve",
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

const DEFAULT_FALLBACK_UDP_REJECT_RULE: &str = "NETWORK,UDP,REJECT-DROP";

/// Generate a complete Clash / Mihomo YAML config from pipeline output.
pub fn generate_clash(output: &PipelineOutput) -> Result<String> {
    let mut config = Mapping::new();
    let opts = &output.request.clash_options;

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

    // Identify the primary proxy group so DNS nameservers and auto-created
    // service groups never reference a non-existent hardcoded "Proxy" group.
    let has_proxy_group = output
        .request
        .proxy_groups
        .iter()
        .any(|g| g.name == "Proxy");
    let primary_proxy_group: Option<&str> = if has_proxy_group {
        Some("Proxy")
    } else {
        output
            .request
            .proxy_groups
            .iter()
            .find(|g| !g.policy_only)
            .map(|g| g.name.as_str())
    };

    // Pre-resolve rule sets, disambiguating provider names and per-service group
    // names upfront so DNS fake-ip-filter, proxy-groups, rule-providers, and
    // rules always agree on exact identifiers.
    let existing_group_names: std::collections::HashSet<String> = output
        .request
        .proxy_groups
        .iter()
        .map(|g| g.name.clone())
        .collect();
    let mut all_groups = output.request.proxy_groups.clone();
    let mut seen_group_names: std::collections::HashSet<String> = existing_group_names.clone();
    let mut used_provider_names: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut resolved_rules: Vec<ResolvedRuleEntry> =
        Vec::with_capacity(output.request.rule_sets.len());

    for rs in &output.request.rule_sets {
        rule::validate_rule_source(rs)?;
        let prefer_mrs = opts.mrs_rule_providers && !rs.inline;
        let (url, behavior, format) = rule::resolve_rule_provider_source(rs, prefer_mrs);
        let provider_name = unique_name(
            rule::rule_provider_name(&rs.source),
            &mut used_provider_names,
        );

        let base_group = rule::group_name_from_source(&rs.source);
        let target_group = if existing_group_names.contains(&base_group) && base_group == rs.policy
        {
            base_group
        } else {
            let group_name = unique_name(base_group, &mut seen_group_names);
            let mut extras = vec![rs.policy.clone()];
            if let Some(primary) = primary_proxy_group
                && primary != rs.policy.as_str()
            {
                extras.push(primary.to_string());
            }
            for opt in &["DIRECT", "REJECT"] {
                if !extras.iter().any(|e| e == opt) {
                    extras.push((*opt).to_string());
                }
            }
            if group_name == STUN_GROUP_NAME && !extras.iter().any(|e| e == "REJECT-DROP") {
                extras.push("REJECT-DROP".to_string());
            }
            all_groups.push(ProxyGroupConfig {
                name: group_name.clone(),
                group_type: ProxyGroupType::Select,
                filter: None,
                extra_proxies: extras,
                url: None,
                interval: None,
                tolerance: None,
                policy_only: true,
            });
            group_name
        };

        resolved_rules.push(ResolvedRuleEntry {
            source: rs.source.clone(),
            requested_policy: rs.policy.clone(),
            target_group,
            provider_name,
            url,
            behavior,
            format,
            inline: rs.inline,
        });
    }

    // Ensure the built-in STUN policy group exists unless the user already
    // supplied one via proxy_groups or a rule set (e.g. Clash:STUN).
    if seen_group_names.insert(STUN_GROUP_NAME.to_string()) {
        let mut extras = Vec::new();
        if let Some(primary) = primary_proxy_group {
            extras.push(primary.to_string());
        }
        extras.push("REJECT-DROP".to_string());
        extras.push("DIRECT".to_string());
        all_groups.push(ProxyGroupConfig {
            name: STUN_GROUP_NAME.to_string(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: extras,
            url: None,
            interval: None,
            tolerance: None,
            policy_only: true,
        });
    }

    // DNS (always emitted with defaults)
    {
        let mut dns = opts.dns.as_ref().cloned().unwrap_or_default();
        if !has_proxy_group && dns.nameserver == DnsConfig::default().nameserver {
            dns.nameserver = dns
                .nameserver
                .into_iter()
                .map(|ns| rewrite_default_dns_policy(&ns, primary_proxy_group))
                .collect();
        }
        let mut dns_map = Mapping::new();
        insert_bool(&mut dns_map, "enable", dns.enable);
        insert_str_val(&mut dns_map, "listen", &dns.listen);
        insert_bool(&mut dns_map, "ipv6", dns.ipv6);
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

        if dns.enhanced_mode == DnsMode::FakeIp {
            insert_str_val(&mut dns_map, "fake-ip-range", &dns.fake_ip_range);
            insert_str_val(&mut dns_map, "fake-ip-filter-mode", "rule");
            dns_map.insert(
                Value::String("fake-ip-filter".into()),
                Value::Sequence(build_fake_ip_filter(output, &resolved_rules)),
            );
        }

        config.insert(Value::String("dns".into()), Value::Mapping(dns_map));
    }

    // Proxies
    let proxies: Vec<Value> = output.nodes.iter().map(proxy_to_value).collect();
    config.insert(Value::String("proxies".into()), Value::Sequence(proxies));

    // Proxy groups
    let node_names: Vec<String> = output.nodes.iter().map(|n| n.name.clone()).collect();
    let groups: Vec<Value> = all_groups
        .iter()
        .map(|g| group_to_value(g, &node_names, &all_groups))
        .collect();
    config.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(groups),
    );

    // Rule providers: http for remote, inline (with payload) for inlined content
    let mut rule_providers = Mapping::new();
    let mut rules: Vec<Value> = DEFAULT_PRE_ANTI_LEAK_RULES
        .iter()
        .map(|r| Value::String((*r).to_string()))
        .collect();

    // Build a map of inline contents keyed by source (preserving order for duplicates)
    let mut inline_content: std::collections::HashMap<&str, std::collections::VecDeque<&str>> =
        std::collections::HashMap::new();
    for (rs, content) in &output.rule_set_contents {
        inline_content
            .entry(rs.source.as_str())
            .or_default()
            .push_back(content.as_str());
    }

    for entry in &resolved_rules {
        let mut provider = Mapping::new();
        insert_str_val(&mut provider, "behavior", entry.behavior.as_str());

        if entry.inline {
            let fetched = inline_content.get_mut(entry.source.as_str()).and_then(|q| {
                if q.len() > 1 {
                    q.pop_front()
                } else {
                    q.front().copied()
                }
            });
            if let Some(content) = fetched {
                insert_str_val(&mut provider, "type", "inline");
                let payload = build_inline_payload(content, &entry.source, &entry.behavior)?;
                provider.insert(Value::String("payload".into()), payload);
            } else if !rule::source_family(&entry.source).supports_provider_mode() {
                return Err(SsconvError::InvalidRule(format!(
                    "inline rule content missing for '{}', which cannot fall back to http rule-provider",
                    entry.source
                )));
            } else {
                // Fallback to http if content wasn't fetched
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
        } else {
            // Remote provider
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
    rules.push(Value::String(format!(
        "MATCH,{}",
        output.request.final_policy
    )));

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

struct ResolvedRuleEntry {
    source: String,
    requested_policy: String,
    target_group: String,
    provider_name: String,
    url: String,
    behavior: RuleBehavior,
    format: &'static str,
    inline: bool,
}

fn unique_name(base: String, seen: &mut std::collections::HashSet<String>) -> String {
    if seen.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn rewrite_default_dns_policy(nameserver: &str, primary_proxy_group: Option<&str>) -> String {
    if let Some(base) = nameserver.strip_suffix("#Proxy") {
        match primary_proxy_group {
            Some(group) => format!("{base}#{group}"),
            None => base.to_string(),
        }
    } else {
        nameserver.to_string()
    }
}

fn is_real_ip_policy(policy: &str) -> bool {
    matches!(policy.to_ascii_uppercase().as_str(), "DIRECT" | "PASS")
}

fn build_fake_ip_filter(output: &PipelineOutput, resolved: &[ResolvedRuleEntry]) -> Vec<Value> {
    let mut filters: Vec<Value> = LOCAL_REAL_IP_DNS_RULES
        .iter()
        .map(|rule| Value::String((*rule).to_string()))
        .collect();
    filters.push(Value::String("DOMAIN-KEYWORD,stun,fake-ip".to_string()));

    // DNS rules can inspect domain and classical providers. IP-CIDR providers
    // cannot classify a DNS question before the real address is known, so
    // those remain connection-stage routing rules.
    for entry in resolved {
        if entry.behavior == RuleBehavior::IpCidr {
            continue;
        }
        let action = if is_real_ip_policy(&entry.requested_policy) {
            "real-ip"
        } else {
            "fake-ip"
        };
        filters.push(Value::String(format!(
            "RULE-SET,{},{action}",
            entry.provider_name
        )));
    }

    let final_action = if is_real_ip_policy(&output.request.final_policy) {
        "real-ip"
    } else {
        "fake-ip"
    };
    filters.push(Value::String(format!("MATCH,{final_action}")));
    filters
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

fn proxy_to_value(node: &ProxyNode) -> Value {
    if let Some(value) = proxy_mapping_value(&node.protocol) {
        return Value::Mapping(value.clone());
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
        ProxyProtocol::Vless(v) => emit_vless(&mut map, v),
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

    Value::Mapping(map)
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

fn emit_vless(map: &mut Mapping, v: &VlessConfig) {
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
fn build_inline_payload(content: &str, source: &str, behavior: &RuleBehavior) -> Result<Value> {
    let entries = rule::build_inline_payload_entries(content, source, behavior)?;
    let seq: Vec<Value> = entries.into_iter().map(Value::String).collect();
    Ok(Value::Sequence(seq))
}

// ---------------------------------------------------------------------------
// Proxy group → YAML Value
// ---------------------------------------------------------------------------

fn group_to_value(
    group: &ProxyGroupConfig,
    node_names: &[String],
    all_groups: &[ProxyGroupConfig],
) -> Value {
    let mut map = Mapping::new();
    insert_str_val(&mut map, "name", &group.name);
    insert_str_val(&mut map, "type", group.group_type.as_str());

    let mut proxies: Vec<String> = Vec::new();

    // Policy-only groups skip node inclusion — only use extras (Proxy/DIRECT/REJECT).
    if !group.policy_only {
        let matched_nodes: Vec<&String> = if let Some(ref filter) = group.filter {
            if filter.is_empty() || filter == ".*" {
                node_names.iter().collect()
            } else {
                node_names
                    .iter()
                    .filter(|n| n.contains(filter.as_str()))
                    .collect()
            }
        } else {
            node_names.iter().collect()
        };

        for name in &matched_nodes {
            proxies.push((*name).clone());
        }

        if matches!(group.group_type, ProxyGroupType::Select) {
            for other in all_groups {
                // Skip self and policy_only service groups to avoid circular refs
                if other.name != group.name && !other.policy_only {
                    proxies.push(other.name.clone());
                }
            }
        }
    }

    for extra in &group.extra_proxies {
        if !proxies.contains(extra) {
            proxies.push(extra.clone());
        }
    }

    // Mihomo rejects proxy groups with an empty `proxies` list.
    if proxies.is_empty() {
        proxies.push("DIRECT".to_string());
    }

    let proxy_values: Vec<Value> = proxies.into_iter().map(Value::String).collect();
    map.insert(
        Value::String("proxies".into()),
        Value::Sequence(proxy_values),
    );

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
