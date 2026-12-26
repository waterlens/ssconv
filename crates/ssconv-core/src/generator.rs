use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::pipeline::PipelineOutput;
use crate::rule;
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

const LOCAL_REAL_IP_DNS_RULES: &[&str] = &[
    "DOMAIN,localhost,real-ip",
    "DOMAIN-SUFFIX,localhost,real-ip",
    "DOMAIN-SUFFIX,localdomain,real-ip",
    "DOMAIN-SUFFIX,local,real-ip",
    "DOMAIN-SUFFIX,lan,real-ip",
    "DOMAIN-SUFFIX,home.arpa,real-ip",
];

const STUN_GROUP_NAME: &str = "STUN";

const TAILSCALE_GROUP_NAME: &str = "Tailscale";
/// Where Mihomo keeps tsnet state when `state-dir` is left out
const TAILSCALE_DEFAULT_STATE_DIR: &str = "tailscale";
const TAILSCALE_MAGIC_DNS_SUFFIX: &str = "ts.net";
/// Address ranges every tailnet uses
const TAILSCALE_DEFAULT_CIDRS: &[&str] = &["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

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
    output.request.validate_tailscale()?;

    let mut config = Mapping::new();
    let opts = &output.request.clash_options;
    let tailscale_outbounds = output.request.tailscale_outbounds.as_slice();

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

    let mut all_groups = output.request.proxy_groups.clone();
    // Mihomo keeps proxies and groups in one namespace.
    let mut seen_group_names: HashSet<String> = all_groups
        .iter()
        .map(|g| g.name.clone())
        .chain(output.nodes.iter().map(|n| n.name.clone()))
        .chain(tailscale_outbounds.iter().map(|o| o.name.clone()))
        .chain(RESERVED_PROXY_NAMES.iter().map(|n| (*n).to_string()))
        .collect();

    // Resolved before the rule sets, so that one such as `geosite:tailscale` cannot take the name.
    let tailscale_group =
        resolve_tailscale_group(tailscale_outbounds, &mut all_groups, &mut seen_group_names);
    let tailscale_group = tailscale_group.as_deref();
    add_tailscale_to_main_group(tailscale_outbounds, &mut all_groups, tailscale_group);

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
            .find(|g| !g.policy_only && Some(g.name.as_str()) != tailscale_group)
            .map(|g| g.name.as_str())
    };

    // Pre-resolve rule sets, disambiguating provider names and per-service group
    // names upfront so DNS fake-ip-filter, proxy-groups, rule-providers, and
    // rules always agree on exact identifiers.
    let existing_group_names: HashSet<String> = all_groups.iter().map(|g| g.name.clone()).collect();
    // The group the built-in STUN rules point to: the user's own, else the first
    // one a rule set (e.g. geosite:category-stun) creates, else a default one added below.
    let mut stun_group: Option<String> = existing_group_names.get(STUN_GROUP_NAME).cloned();
    // Groups created below, by wanted name and policy: the geosite and geoip sets of one service
    // share a group, unless they were given different policies.
    let mut service_groups: HashMap<(String, String), String> = HashMap::new();
    let mut used_provider_names: HashSet<String> = HashSet::new();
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
        } else if let Some(shared) = service_groups.get(&(base_group.clone(), rs.policy.clone())) {
            shared.clone()
        } else {
            let is_stun_group = stun_group.is_none() && base_group == STUN_GROUP_NAME;
            let group_name = unique_name(base_group.clone(), &mut seen_group_names);
            service_groups.insert((base_group, rs.policy.clone()), group_name.clone());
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
            if is_stun_group {
                if !extras.iter().any(|e| e == "REJECT-DROP") {
                    extras.push("REJECT-DROP".to_string());
                }
                stun_group = Some(group_name.clone());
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
    // supplied one via proxy_groups or a rule set (e.g. geosite:category-stun).
    let stun_group = stun_group.unwrap_or_else(|| {
        let name = unique_name(STUN_GROUP_NAME.to_string(), &mut seen_group_names);
        let mut extras = Vec::new();
        if let Some(primary) = primary_proxy_group {
            extras.push(primary.to_string());
        }
        extras.push("REJECT-DROP".to_string());
        extras.push("DIRECT".to_string());
        all_groups.push(ProxyGroupConfig {
            name: name.clone(),
            group_type: ProxyGroupType::Select,
            filter: None,
            extra_proxies: extras,
            url: None,
            interval: None,
            tolerance: None,
            policy_only: true,
        });
        name
    });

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
        let dns_ipv6 = match opts.ipv6_mode {
            Ipv6Mode::RuleBased => dns.ipv6,
            Ipv6Mode::StrictBlock => false,
            Ipv6Mode::Unrestricted => opts.ipv6,
        };
        insert_bool(&mut dns_map, "ipv6", dns_ipv6);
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
        if !tailscale_outbounds.is_empty() {
            dns_map.insert(
                Value::String("nameserver-policy".into()),
                Value::Mapping(tailscale_dns_policy(tailscale_outbounds)?),
            );
            // DIRECT looks host names up again through `direct-nameserver`. Without this, tailnet names
            // fail, and leak to public DNS, once the Tailscale group is switched to DIRECT.
            insert_bool(&mut dns_map, "direct-nameserver-follow-policy", true);
        }

        if dns.enhanced_mode == DnsMode::FakeIp {
            insert_str_val(&mut dns_map, "fake-ip-range", &dns.fake_ip_range);
            let custom_range6 = dns
                .fake_ip_range6
                .as_deref()
                .filter(|range| !range.trim().is_empty());
            let fake_ip_range6 = match opts.ipv6_mode {
                // Without a range, proxied domains get IPv4 Fake-IPs only, while `real-ip` ones
                // still resolve their AAAA records.
                Ipv6Mode::RuleBased => custom_range6,
                Ipv6Mode::StrictBlock => None,
                Ipv6Mode::Unrestricted => custom_range6.or(Some(DEFAULT_FAKE_IP_RANGE6)),
            };
            insert_non_blank(&mut dns_map, "fake-ip-range6", fake_ip_range6);
            insert_str_val(&mut dns_map, "fake-ip-filter-mode", "rule");
            dns_map.insert(
                Value::String("fake-ip-filter".into()),
                Value::Sequence(build_fake_ip_filter(output, &resolved_rules)?),
            );
        }

        config.insert(Value::String("dns".into()), Value::Mapping(dns_map));
    }

    // Proxies
    let mut proxies: Vec<Value> = output
        .nodes
        .iter()
        .map(|node| proxy_to_value(node, opts.reality_mlkem))
        .collect();
    let state_dirs = tailscale_state_dirs(tailscale_outbounds, &output.nodes);
    proxies.extend(
        tailscale_outbounds
            .iter()
            .zip(&state_dirs)
            .map(|(outbound, dir)| tailscale_to_value(outbound, dir.as_deref())),
    );
    config.insert(Value::String("proxies".into()), Value::Sequence(proxies));

    // Proxy groups. Tailscale outbounds are left out of `node_names`, so url-test groups never probe them.
    let node_names: Vec<String> = output.nodes.iter().map(|n| n.name.clone()).collect();
    let groups: Vec<Value> = all_groups
        .iter()
        .map(|g| group_to_value(g, &node_names, &all_groups, tailscale_group))
        .collect();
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
                Some(condition) => format!("{condition},{stun_group}"),
                None => (*rule).to_string(),
            })
        })
        .collect();
    // Both go after the loopback rule, and tailnet IPv6 has to match before `::/0` is rejected.
    if opts.ipv6_mode == Ipv6Mode::StrictBlock {
        rules.insert(1, Value::String(IPV6_REJECT_RULE.to_string()));
    }
    if let Some(group) = tailscale_group {
        let tailscale_rules = tailscale_rules(tailscale_outbounds, group)?;
        rules.splice(1..1, tailscale_rules.into_iter().map(Value::String));
    }

    // Build a map of inline contents keyed by source (preserving order for duplicates)
    let mut inline_content: HashMap<&str, VecDeque<&str>> = HashMap::new();
    for (rs, content) in &output.rule_set_contents {
        inline_content
            .entry(rs.source.as_str())
            .or_default()
            .push_back(content.as_str());
    }

    for entry in &resolved_rules {
        let mut provider = Mapping::new();
        insert_str_val(&mut provider, "behavior", entry.behavior.as_str());

        let fetched = inline_content
            .get_mut(entry.source.as_str())
            .filter(|_| entry.inline)
            .and_then(|q| {
                if q.len() > 1 {
                    q.pop_front()
                } else {
                    q.front().copied()
                }
            });
        if let Some(content) = fetched {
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

fn unique_name(base: String, seen: &mut HashSet<String>) -> String {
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

fn build_fake_ip_filter(
    output: &PipelineOutput,
    resolved: &[ResolvedRuleEntry],
) -> Result<Vec<Value>> {
    let mut filters: Vec<Value> = LOCAL_REAL_IP_DNS_RULES
        .iter()
        .map(|rule| Value::String((*rule).to_string()))
        .collect();
    // MagicDNS answers are only reachable by their real tailnet address.
    for (domain, _) in tailscale_dns_domains(&output.request.tailscale_outbounds)? {
        let filter = Value::String(format!("DOMAIN-SUFFIX,{domain},real-ip"));
        if !filters.contains(&filter) {
            filters.push(filter);
        }
    }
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
    Ok(filters)
}

// ---------------------------------------------------------------------------
// Tailscale outbounds
// ---------------------------------------------------------------------------

/// Adopt the user's `Tailscale` select group or create one; returns its name, or None without outbounds.
fn resolve_tailscale_group(
    outbounds: &[TailscaleOutboundConfig],
    groups: &mut Vec<ProxyGroupConfig>,
    seen_group_names: &mut HashSet<String>,
) -> Option<String> {
    if outbounds.is_empty() {
        return None;
    }
    let names = outbounds.iter().map(|o| o.name.clone());

    // Only a select group: the other types would probe the outbounds and pick one by themselves.
    if let Some(group) = groups
        .iter_mut()
        .find(|g| g.name == TAILSCALE_GROUP_NAME && matches!(g.group_type, ProxyGroupType::Select))
    {
        for name in names {
            if !group.extra_proxies.contains(&name) {
                group.extra_proxies.push(name);
            }
        }
        return Some(group.name.clone());
    }

    let group_name = unique_name(TAILSCALE_GROUP_NAME.to_string(), seen_group_names);
    groups.push(ProxyGroupConfig {
        name: group_name.clone(),
        group_type: ProxyGroupType::Select,
        filter: None,
        extra_proxies: names
            .chain(["DIRECT".to_string(), "REJECT".to_string()])
            .collect(),
        url: None,
        interval: None,
        tolerance: None,
        policy_only: true,
    });
    Some(group_name)
}

/// Offer the outbounds that ask for it (e.g. exit nodes) in the main select group.
fn add_tailscale_to_main_group(
    outbounds: &[TailscaleOutboundConfig],
    groups: &mut [ProxyGroupConfig],
    tailscale_group: Option<&str>,
) {
    let is_select = |g: &ProxyGroupConfig| matches!(g.group_type, ProxyGroupType::Select);
    let main_group = groups
        .iter()
        .position(|g| g.name == "Proxy" && is_select(g))
        .or_else(|| {
            groups.iter().position(|g| {
                is_select(g) && !g.policy_only && Some(g.name.as_str()) != tailscale_group
            })
        });
    let Some(main_group) = main_group else {
        return;
    };

    let members = &mut groups[main_group].extra_proxies;
    for outbound in outbounds {
        if outbound.should_include_in_proxy_group() && !members.contains(&outbound.name) {
            let index = members
                .iter()
                .position(|m| m == "DIRECT")
                .unwrap_or(members.len());
            members.insert(index, outbound.name.clone());
        }
    }
}

/// The `state-dir` to write for each outbound; None leaves Mihomo's default.
///
/// Two tsnet instances sharing a directory would corrupt each other's identity.
fn tailscale_state_dirs(
    outbounds: &[TailscaleOutboundConfig],
    nodes: &[ProxyNode],
) -> Vec<Option<String>> {
    let mut used: HashSet<String> = nodes
        .iter()
        .filter_map(|node| match &node.protocol {
            ProxyProtocol::Tailscale(config) => Some(
                config
                    .value
                    .get("state-dir")
                    .and_then(Value::as_str)
                    .filter(|dir| !dir.trim().is_empty())
                    .unwrap_or(TAILSCALE_DEFAULT_STATE_DIR),
            ),
            _ => None,
        })
        .map(tailscale_state_dir_key)
        .collect();

    let mut dirs: Vec<Option<String>> = outbounds
        .iter()
        .map(|o| o.state_dir.as_ref().map(|dir| dir.trim().to_string()))
        .collect();
    if outbounds.len() == 1 && !used.contains(TAILSCALE_DEFAULT_STATE_DIR) {
        return dirs;
    }
    used.extend(
        dirs.iter()
            .flatten()
            .map(|dir| tailscale_state_dir_key(dir)),
    );

    // Go by name, not list position: reordering the outbounds must not swap their identities
    // when two names produce the same slug.
    let mut unassigned: Vec<usize> = (0..dirs.len()).filter(|&i| dirs[i].is_none()).collect();
    unassigned.sort_by_key(|&i| &outbounds[i].name);
    for i in unassigned {
        let base = tailscale_state_dir_base(&outbounds[i].name);
        dirs[i] = Some(unique_name(base, &mut used));
    }
    dirs
}

/// `My.Lab` becomes `tailscale-my-lab`. The result is its own `tailscale_state_dir_key`.
fn tailscale_state_dir_base(name: &str) -> String {
    let mut slug = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            slug.push(c);
        } else if c.is_ascii() {
            slug.push('-');
        } else {
            slug.push_str(&format!("{:x}", c as u32));
        }
    }
    // Only long non-ASCII names get here; file systems allow 255 bytes per name.
    slug.truncate(200);
    let slug = match slug.trim_matches('-') {
        "" => "outbound",
        slug => slug,
    };
    if slug == TAILSCALE_DEFAULT_STATE_DIR || slug.starts_with("tailscale-") {
        slug.to_string()
    } else {
        format!("tailscale-{slug}")
    }
}

/// Domain suffixes resolved through a tailnet, each with the outbound that resolves it.
fn tailscale_dns_domains(
    outbounds: &[TailscaleOutboundConfig],
) -> Result<Vec<(String, &TailscaleOutboundConfig)>> {
    let mut domains: Vec<(String, &TailscaleOutboundConfig)> = Vec::new();
    for outbound in outbounds {
        for domain in &outbound.domains {
            let domain = normalize_tailscale_domain(domain)?;
            if !domains.iter().any(|(seen, _)| *seen == domain) {
                domains.push((domain, outbound));
            }
        }
    }

    // MagicDNS comes first, and belongs to the first outbound unless one claims it.
    let magic_dns = match domains
        .iter()
        .position(|(domain, _)| domain == TAILSCALE_MAGIC_DNS_SUFFIX)
    {
        Some(index) => Some(domains.remove(index)),
        None => outbounds
            .first()
            .map(|outbound| (TAILSCALE_MAGIC_DNS_SUFFIX.to_string(), outbound)),
    };
    Ok(magic_dns.into_iter().chain(domains).collect())
}

fn tailscale_dns_policy(outbounds: &[TailscaleOutboundConfig]) -> Result<Mapping> {
    let mut policy = Mapping::new();
    for (domain, outbound) in tailscale_dns_domains(outbounds)? {
        insert_str_val(
            &mut policy,
            &format!("+.{domain}"),
            &format!("tailscale://{}", outbound.name),
        );
    }
    Ok(policy)
}

#[derive(PartialEq)]
enum TailscaleRoute {
    Domain(String),
    Cidr(IpAddr, u8),
}

impl TailscaleRoute {
    fn cidr(raw: &str) -> Result<Self> {
        let (network, prefix) = parse_tailscale_cidr(raw)?;
        Ok(Self::Cidr(network, prefix))
    }

    /// Whether everything `other` matches is matched by `self` too.
    fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Domain(parent), Self::Domain(child)) => child
                .strip_suffix(parent.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
            (Self::Cidr(network, prefix), Self::Cidr(other_network, other_prefix)) => {
                prefix <= other_prefix
                    // Widening `other` to our prefix gives our network; this fails across families.
                    && parse_tailscale_cidr(&format!("{other_network}/{prefix}"))
                        .is_ok_and(|(widened, _)| widened == *network)
            }
            _ => false,
        }
    }

    fn to_rule(&self, target: &str) -> String {
        match self {
            Self::Domain(domain) => format!("DOMAIN-SUFFIX,{domain},{target}"),
            Self::Cidr(network @ IpAddr::V4(_), prefix) => {
                format!("IP-CIDR,{network}/{prefix},{target},no-resolve")
            }
            Self::Cidr(network @ IpAddr::V6(_), prefix) => {
                format!("IP-CIDR6,{network}/{prefix},{target},no-resolve")
            }
        }
    }
}

/// Rules sending each outbound's own domains and subnets, then the common tailnet ranges, to Tailscale.
fn tailscale_rules(outbounds: &[TailscaleOutboundConfig], group: &str) -> Result<Vec<String>> {
    let single = outbounds.len() == 1;
    let mut candidates: Vec<(TailscaleRoute, &str)> = Vec::new();
    for outbound in outbounds {
        // One outbound: go through the group, so switching it to DIRECT at home covers the
        // subnets too. Several: each tailnet needs its own routes at the same time.
        let target = if single { group } else { &outbound.name };
        let domains = outbound
            .domains
            .iter()
            .map(|domain| normalize_tailscale_domain(domain).map(TailscaleRoute::Domain));
        let cidrs = outbound.cidrs.iter().map(|cidr| TailscaleRoute::cidr(cidr));
        for route in domains.chain(cidrs) {
            candidates.push((route?, target));
        }
    }
    candidates.push((
        TailscaleRoute::Domain(TAILSCALE_MAGIC_DNS_SUFFIX.into()),
        group,
    ));
    for cidr in TAILSCALE_DEFAULT_CIDRS {
        candidates.push((TailscaleRoute::cidr(cidr)?, group));
    }

    let mut routes: Vec<(TailscaleRoute, &str)> = Vec::new();
    for (route, target) in candidates {
        if routes.iter().any(|(seen, _)| *seen == route) {
            continue;
        }
        // Rules are first match wins but the DNS policy prefers the most specific suffix,
        // so a narrower route has to come before a wider one of another outbound.
        let index = routes
            .iter()
            .position(|(seen, _)| !single && seen.contains(&route))
            .unwrap_or(routes.len());
        routes.insert(index, (route, target));
    }

    Ok(routes
        .iter()
        .map(|(route, target)| route.to_rule(target))
        .collect())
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

fn proxy_to_value(node: &ProxyNode, reality_mlkem: bool) -> Value {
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

fn group_to_value(
    group: &ProxyGroupConfig,
    node_names: &[String],
    all_groups: &[ProxyGroupConfig],
    tailscale_group: Option<&str>,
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
            let is_tailscale_group =
                |g: &ProxyGroupConfig| Some(g.name.as_str()) == tailscale_group;
            for other in all_groups {
                // An adopted Tailscale group must not list a group whose own entries point back at it.
                let loops_back =
                    is_tailscale_group(group) && other.extra_proxies.contains(&group.name);
                // Skip self, policy_only service groups and the Tailscale group to avoid circular refs
                if other.name != group.name
                    && !other.policy_only
                    && !is_tailscale_group(other)
                    && !loops_back
                {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_subscription;
    use crate::request::ConversionRequest;
    use serde_json::json;

    fn outbounds(items: serde_json::Value) -> Vec<TailscaleOutboundConfig> {
        serde_json::from_value(items).unwrap()
    }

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
        }
    }

    fn generate(request: serde_json::Value, nodes: Vec<ProxyNode>) -> Value {
        let request: ConversionRequest = serde_json::from_value(request).unwrap();
        let yaml = generate_clash(&PipelineOutput {
            request,
            nodes,
            compiled_rules: vec![],
            rule_set_contents: vec![],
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

    /// (name, state dir) pairs, sorted by name
    fn state_dirs(items: serde_json::Value, nodes: &[ProxyNode]) -> Vec<(String, Option<String>)> {
        let outbounds = outbounds(items);
        let dirs = tailscale_state_dirs(&outbounds, nodes);
        let mut pairs: Vec<_> = outbounds.into_iter().map(|o| o.name).zip(dirs).collect();
        pairs.sort();
        pairs
    }

    fn dirs_only(items: serde_json::Value, nodes: &[ProxyNode]) -> Vec<Option<String>> {
        tailscale_state_dirs(&outbounds(items), nodes)
    }

    fn some(items: &[&str]) -> Vec<Option<String>> {
        items.iter().map(|s| Some(s.to_string())).collect()
    }

    #[test]
    fn test_tailscale_state_dirs_single() {
        assert_eq!(dirs_only(json!([{"name": "home"}]), &[]), [None]);
        assert_eq!(
            dirs_only(json!([{"name": "home", "state_dir": " ts/a "}]), &[]),
            some(&["ts/a"])
        );
    }

    #[test]
    fn test_tailscale_state_dirs_several() {
        assert_eq!(
            dirs_only(
                json!([{"name": "tailscale"}, {"name": "tailscale-2"}, {"name": "My.Lab"},
                       {"name": "家里"}, {"name": "公司"}, {"name": "+"}]),
                &[]
            ),
            some(&[
                "tailscale",
                "tailscale-2",
                "tailscale-my-lab",
                "tailscale-5bb691cc",
                "tailscale-516c53f8",
                "tailscale-outbound",
            ])
        );
        // An explicit directory keeps its value wherever it is in the list.
        assert_eq!(
            dirs_only(
                json!([{"name": "home"}, {"name": "x", "state_dir": "./Tailscale-Home/"}]),
                &[]
            ),
            some(&["tailscale-home-2", "./Tailscale-Home/"])
        );
    }

    #[test]
    fn test_tailscale_state_dirs_fit_file_name_limits() {
        // 64 characters, the longest name allowed
        let same_start = "家".repeat(63);
        let dirs = dirs_only(
            json!([{"name": format!("{same_start}里")}, {"name": format!("{same_start}外")}]),
            &[],
        );
        assert!(dirs.iter().flatten().all(|dir| dir.len() <= 255));
        assert_ne!(dirs[0], dirs[1]);
    }

    #[test]
    fn test_tailscale_state_dirs_survive_reordering() {
        let forward = json!([{"name": "a.b"}, {"name": "a-b"}, {"name": "a-b-2"}]);
        let backward = json!([{"name": "a-b-2"}, {"name": "a-b"}, {"name": "a.b"}]);
        let dirs = state_dirs(forward, &[]);
        assert_eq!(dirs, state_dirs(backward, &[]));
        let distinct: HashSet<_> = dirs.iter().map(|(_, dir)| dir).collect();
        assert_eq!(distinct.len(), 3);
    }

    #[test]
    fn test_tailscale_state_dirs_avoid_upstream_nodes() {
        let mut upstream = node("up", "tailscale");
        assert_eq!(
            dirs_only(json!([{"name": "tailscale"}]), &[upstream.clone()]),
            some(&["tailscale-2"])
        );
        assert_eq!(
            dirs_only(json!([{"name": "home"}]), &[upstream.clone()]),
            some(&["tailscale-home"])
        );

        let ProxyProtocol::Tailscale(config) = &mut upstream.protocol else {
            unreachable!()
        };
        insert_str_val(&mut config.value, "state-dir", "elsewhere");
        assert_eq!(dirs_only(json!([{"name": "home"}]), &[upstream]), [None]);
    }

    #[test]
    fn test_tailscale_rules_put_specific_routes_first() {
        let outbounds = outbounds(json!([
            {"name": "a", "domains": ["ts.net"], "cidrs": ["10.0.0.0/8", "fd00::/8"]},
            {"name": "b", "domains": ["x.tail.ts.net", "nots.net"], "cidrs": ["10.1.2.0/24"]},
            {"name": "c", "domains": ["tail.ts.net", "ts.net"], "cidrs": ["10.1.0.0/16", "10.9.9.9/8"]},
        ]));
        assert_eq!(
            tailscale_rules(&outbounds, "Tailscale").unwrap(),
            [
                "DOMAIN-SUFFIX,x.tail.ts.net,b",
                "DOMAIN-SUFFIX,tail.ts.net,c",
                "DOMAIN-SUFFIX,ts.net,a",
                "IP-CIDR,10.1.2.0/24,b,no-resolve",
                "IP-CIDR,10.1.0.0/16,c,no-resolve",
                "IP-CIDR,10.0.0.0/8,a,no-resolve",
                "IP-CIDR6,fd7a:115c:a1e0::/48,Tailscale,no-resolve",
                "IP-CIDR6,fd00::/8,a,no-resolve",
                "DOMAIN-SUFFIX,nots.net,b",
                "IP-CIDR,100.64.0.0/10,Tailscale,no-resolve",
            ]
        );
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
    fn test_tailscale_dns_owner_of_shared_domains() {
        let outbounds = outbounds(json!([
            {"name": "a", "domains": ["corp.example"]},
            {"name": "b", "domains": ["corp.example", "*.TS.net"]},
        ]));
        let policy = tailscale_dns_policy(&outbounds).unwrap();
        let entries: Vec<_> = policy
            .iter()
            .map(|(k, v)| (k.as_str().unwrap(), v.as_str().unwrap()))
            .collect();
        assert_eq!(
            entries,
            [
                ("+.ts.net", "tailscale://b"),
                ("+.corp.example", "tailscale://a")
            ]
        );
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
}
