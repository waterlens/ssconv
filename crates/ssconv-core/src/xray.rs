//! Xray JSON (target `v2ray`), for Xray 26.3 and later.
//!
//! Xray has neither selectable groups nor remote rule lists, so both are resolved here: a group becomes a
//! balancer, a single node or a built-in outbound, and the fetched rule sets become routing and DNS rules.

use crate::error::{Result, SsconvError};
use crate::generator::clash_proxies;
use crate::json;
use crate::model::*;
use crate::pipeline::{Generated, PipelineOutput};
use crate::plan::{Plan, PlannedGroup, Policy, name_list};
use crate::rule::{MAX_RULE_ENTRIES, RuleEntries, parse_rule_entries};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::{Engine, alphabet};
use serde_json::{Map, Value, json};
use serde_yaml::{Mapping, Value as Yaml};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

const DIRECT: &str = "DIRECT";
const REJECT: &str = "REJECT";
const DNS_OUT: &str = "dns-out";
const BUILT_IN: [&str; 3] = [DIRECT, REJECT, DNS_OUT];

/// Matches every destination that is a name, and none that is an address
const ANY_DOMAIN: &str = "regexp:.";

const PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const PROBE_INTERVAL: u64 = 300;

/// Where to ask for the ECH keys of a node that does not bring them
const ECH_DNS: &str = "https://223.5.5.5/dns-query";

pub(crate) fn generate(output: &PipelineOutput) -> Result<Generated> {
    let mut nodes = Vec::new();
    // (name, reason)
    let mut skipped: Vec<(String, String)> = Vec::new();
    for (name, proxy) in clash_proxies(output) {
        match translate(&proxy) {
            Ok(node) => nodes.push(Node { name, ..node }),
            Err(reason) => skipped.push((name, reason)),
        }
    }
    let tailscale = &output.request.tailscale_outbounds;
    skipped.extend(
        tailscale
            .iter()
            .map(|o| (o.name.clone(), "tailscale".into())),
    );

    // A node is also unusable if the one it dials through is, and that depends on the groups.
    let (plan, dialers) = loop {
        if nodes.is_empty() && !skipped.is_empty() {
            return Err(SsconvError::InvalidSubscription(format!(
                "no node that Xray can use: {}",
                describe_skipped(&skipped)
            )));
        }
        let names = skipped.iter().map(|(name, _)| name.clone()).collect();
        let plan = Plan::build(output, &names)?;
        let dialers = resolve_dialers(&plan, &nodes);
        if !dialers.contains(&Dialer::Unusable) {
            break (plan, dialers);
        }
        let mut dialers = dialers.iter();
        nodes.retain(|node| {
            let usable = dialers.next() != Some(&Dialer::Unusable);
            if !usable {
                skipped.push((node.name.clone(), "dialer-proxy".into()));
            }
            usable
        });
    };

    let mut warnings = plan.warnings.clone();
    if !skipped.is_empty() {
        warnings.push(format!(
            "Skipped {} that Xray cannot use: {}.",
            count(skipped.len(), "node"),
            describe_skipped(&skipped)
        ));
    }
    let named = |wanted: fn(&Node) -> bool| -> Vec<&str> {
        let nodes = nodes.iter().filter(|node| wanted(node));
        nodes.map(|node| node.name.as_str()).collect()
    };
    let unverified = named(|node| node.unverified);
    if !unverified.is_empty() {
        warnings.push(format!(
            "Xray cannot skip certificate checks, so these nodes need a valid certificate: {}.",
            name_list(&unverified)
        ));
    }
    let old_vmess = named(|node| node.old_vmess);
    if !old_vmess.is_empty() {
        warnings.push(format!(
            "Xray has no VMess with alterId above 0, so old servers may not answer: {}.",
            name_list(&old_vmess)
        ));
    }

    let resolver = Resolver::new(&plan, &nodes);
    let rule_sets = load_rule_sets(&plan, &resolver, &mut warnings)?;
    let stun = resolver.target(&plan.stun_group)?;
    // Clash sends what no rule takes to DIRECT, also after PASS.
    let last = match resolver.target(&plan.final_policy)? {
        Target::Pass => Target::Direct,
        target => target,
    };
    let reaching_names = reaching_names(&rule_sets, last);
    if !reaching_names.is_empty() {
        warnings.push(format!(
            "Xray may also apply the no-resolve address rules of these lists to domain names, \
             so some sites may take another route than in Clash: {}.",
            name_list(&reaching_names)
        ));
    }
    let dns = Dns::build(
        &plan,
        &resolver,
        (&nodes, &dialers),
        &rule_sets,
        last,
        &mut warnings,
    )?;

    let mut balancers = Vec::new();
    let targets = rule_sets.iter().map(|set| set.target);
    for target in targets
        .chain([stun, last])
        .chain(dns.routes.iter().map(|r| r.1))
    {
        if let Target::Balancer(group) = target
            && !balancers.contains(&group)
        {
            balancers.push(group);
        }
    }
    let tags = assign_tags(&resolver, &balancers);
    let names = Names {
        groups: &plan.groups,
        tags: &tags,
    };

    let options = &plan.request.clash_options;
    let strict_block = options.ipv6_mode == Ipv6Mode::StrictBlock;
    let ipv4_only = strict_block || !options.ipv6;
    let mut rules = Rules::default();
    for (tag, target) in &dns.routes {
        rules.push(json!({"inboundTag": [tag]}), names.target(*target));
    }
    // With its DNS off, Clash answers no queries, so they are traffic like any other.
    if plan.dns.enable {
        rules.push(json!({"port": "53"}), Some(("outboundTag", DNS_OUT)));
    }
    rules.push_address_only(json!({"ip": ["::1/128"]}), names.target(Target::Direct));
    if strict_block {
        rules.push_address_only(json!({"ip": ["::/0"]}), names.target(Target::Reject));
    }
    // The Clash rules end with REJECT-DROP copies of these for UDP, because Clash goes on to the next rule
    // when a node cannot do UDP. Xray never does that, so only a group that passes needs them.
    let (stun_ports, stun) = match stun {
        Target::Pass => (
            json!({"network": "udp", "port": "3478,5349"}),
            Target::Reject,
        ),
        _ => (json!({"port": "3478,5349"}), stun),
    };
    let stun = names.target(stun);
    rules.push_any(stun_ports, stun);
    rules.push_any(json!({"network": "udp", "port": "19302"}), stun);
    rules.push(
        json!({"network": "udp", "domain": ["keyword:stun", "keyword:turn"]}),
        stun,
    );
    for set in rule_sets {
        let target = names.target(set.target);
        rules.push_set(set, target);
    }
    rules.push_any(json!({"network": "udp"}), names.target(Target::Reject));
    rules.push_any(json!({"network": "tcp,udp"}), names.target(last));
    rules.flush();

    // `UseIP` falls back to the system's resolver, which may know local names but also IPv6 addresses.
    let strategy = if ipv4_only { "ForceIPv4" } else { "UseIP" };
    let mut outbounds: Vec<Value> = Vec::new();
    for ((node, tag), dialer) in nodes.iter().zip(&tags).zip(&dialers) {
        let dialer_tag = match dialer {
            Dialer::Node(index) => Some(tags[*index].as_str()),
            _ => None,
        };
        outbounds.push(node_outbound(node, tag, dialer_tag, strategy));
    }
    outbounds.extend(builtin_outbounds(strategy));

    // `dns.ipv6` belongs to the DNS of Clash, so it means nothing when that is off.
    let dns_ipv6 = plan.dns_ipv6 || !plan.dns.enable;

    let mut config = json!({
        "log": {"loglevel": match options.log_level.as_str() {
            "silent" => "none",
            level => level,
        }},
        "dns": {
            "queryStrategy": if dns_ipv6 && !ipv4_only { "UseIP" } else { "UseIPv4" },
            "servers": null,
        },
        "inbounds": [{
            "tag": "mixed-in",
            "listen": if options.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
            "port": options.mixed_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true},
            "sniffing": {
                "enabled": options.sniffer.as_ref().is_none_or(|sniffer| sniffer.enable),
                "destOverride": ["http", "tls", "quic"],
            },
        }],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "IPOnDemand", "rules": null},
    });
    // Moved in, because `json!` would copy them with all the long lists.
    config["dns"]["servers"] = dns.servers.into();
    config["routing"]["rules"] = rules.done.into();
    if !balancers.is_empty() {
        let (balancers, observatory) = build_balancers(&resolver, &balancers, &tags);
        config["routing"]["balancers"] = balancers;
        config["observatory"] = observatory;
    }
    Ok(Generated {
        body: json::to_pretty(&config)?,
        warnings,
    })
}

fn count(number: usize, noun: &str) -> String {
    format!("{number} {noun}{}", if number == 1 { "" } else { "s" })
}

fn describe_skipped(skipped: &[(String, String)]) -> String {
    let items: Vec<String> = skipped
        .iter()
        .map(|(name, reason)| format!("{name} ({reason})"))
        .collect();
    name_list(&items)
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Target {
    Direct,
    Reject,
    /// No rule at all
    Pass,
    /// Index into the nodes
    Node(usize),
    /// Index into the groups
    Balancer(usize),
}

/// Works out where a policy leads, because nobody can switch groups in Xray.
struct Resolver<'a> {
    plan: &'a Plan<'a>,
    nodes: HashMap<&'a str, usize>,
    groups: HashMap<&'a str, usize>,
    node_names: Vec<&'a str>,
    /// What is known about the groups so far. They can list each other many times over.
    known: RefCell<HashMap<usize, Target>>,
}

impl<'a> Resolver<'a> {
    fn new(plan: &'a Plan<'a>, nodes: &'a [Node]) -> Self {
        let node_names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        Self {
            plan,
            nodes: node_names.iter().copied().zip(0..).collect(),
            groups: plan
                .groups
                .iter()
                .map(|g| g.name.as_str())
                .zip(0..)
                .collect(),
            node_names,
            known: RefCell::default(),
        }
    }

    fn target(&self, name: &str) -> Result<Target> {
        let name = match self.plan.policy(name)? {
            Policy::Direct => return Ok(Target::Direct),
            Policy::Reject | Policy::RejectDrop => return Ok(Target::Reject),
            Policy::Pass => return Ok(Target::Pass),
            Policy::Named(name) => name,
        };
        if let Some(&node) = self.nodes.get(name.as_str()) {
            return Ok(Target::Node(node));
        }
        let Some(&index) = self.groups.get(name.as_str()) else {
            return Err(SsconvError::Generator(format!("no outbound for {name}")));
        };
        if let Some(known) = self.known.borrow().get(&index) {
            return Ok(*known);
        }
        // The plan has no loops. If one got through, it ends here and blocks.
        self.known.borrow_mut().insert(index, Target::Reject);
        let target = self.group_target(index)?;
        self.known.borrow_mut().insert(index, target);
        Ok(target)
    }

    fn group_target(&self, index: usize) -> Result<Target> {
        let group = &self.plan.groups[index];
        let is_select = group.group_type == ProxyGroupType::Select;
        // The first member is the default of a select group. The other types test their members, and one
        // that blocks fails the test.
        let mut default = self.target(&group.members[0])?;
        for member in &group.members[1..] {
            if is_select || !matches!(default, Target::Reject | Target::Pass) {
                break;
            }
            match self.target(member)? {
                Target::Reject | Target::Pass => {}
                target => default = target,
            }
        }

        let uses_nodes = match group.group_type {
            ProxyGroupType::Select => self.nodes.contains_key(group.members[0].as_str()),
            // The first one that works, and a direct connection always does
            ProxyGroupType::Fallback => default != Target::Direct,
            _ => true,
        };
        Ok(match self.members(index)[..] {
            [node] if uses_nodes => Target::Node(node),
            [_, _, ..] if uses_nodes => Target::Balancer(index),
            _ => default,
        })
    }

    /// The nodes that a group lists itself
    fn members(&self, group: usize) -> Vec<usize> {
        let members = self.plan.groups[group].members.iter();
        members
            .filter_map(|name| self.nodes.get(name.as_str()).copied())
            .collect()
    }
}

/// What to write into a rule for a target
struct Names<'a> {
    groups: &'a [PlannedGroup],
    tags: &'a [String],
}

impl<'a> Names<'a> {
    fn target(&self, target: Target) -> Option<(&'static str, &'a str)> {
        Some(match target {
            Target::Direct => ("outboundTag", DIRECT),
            Target::Reject => ("outboundTag", REJECT),
            Target::Pass => return None,
            Target::Node(node) => ("outboundTag", self.tags[node].as_str()),
            Target::Balancer(group) => ("balancerTag", self.groups[group].name.as_str()),
        })
    }
}

/// The outbound tags of the nodes: their names, except where that would not work.
///
/// Balancers match tags by prefix, so `HK` also picks `HK 2`. If that one is not in the group,
/// `HK` is tagged `HK ·`.
fn assign_tags(resolver: &Resolver, balancers: &[usize]) -> Vec<String> {
    let names = &resolver.node_names;
    let mut seen: HashSet<&str> = BUILT_IN.into();
    let mut used: HashSet<String> = names
        .iter()
        .chain(&BUILT_IN)
        .map(|s| s.to_string())
        .collect();
    let mut tags: Vec<String> = Vec::new();
    for name in names {
        let mut tag = name.to_string();
        if name.is_empty() || !seen.insert(name) {
            let base = if name.is_empty() { "node" } else { name };
            let mut suffix = 2;
            tag = base.to_string();
            while !used.insert(tag.clone()) {
                tag = format!("{base}-{suffix}");
                suffix += 1;
            }
        }
        tags.push(tag);
    }

    // Sorted, a tag stands right before all those that start with it.
    let nodes = tags.iter().map(String::as_str).zip((0..).map(Some));
    let mut sorted: Vec<(&str, Option<usize>)> = nodes.chain(BUILT_IN.map(|t| (t, None))).collect();
    sorted.sort_unstable();
    let mut catches_other = vec![false; tags.len()];
    for &balancer in balancers {
        let members: HashSet<usize> = resolver.members(balancer).into_iter().collect();
        // The next tag outside the group. If it does not start with this one, no later one does.
        let mut outsider = "";
        for &(tag, node) in sorted.iter().rev() {
            match node.filter(|node| members.contains(node)) {
                Some(node) => catches_other[node] |= outsider.starts_with(tag),
                None => outsider = tag,
            }
        }
    }

    // The sign is in no tag, so a tag that gets it is not the start of any other. The start of `HK ·` is
    // also the start of `HK`, except for `HK ` itself, so no space if there are tags like that.
    let characters: HashSet<char> = tags.iter().flat_map(|tag| tag.chars()).collect();
    let mut signs = "·•".chars().chain('◦'..=char::MAX);
    let sign = signs.find(|sign| !characters.contains(sign)).unwrap_or('·');
    let space = if tags.iter().any(|tag| tag.ends_with(' ')) {
        ""
    } else {
        " "
    };
    for (tag, _) in tags
        .iter_mut()
        .zip(catches_other)
        .filter(|(_, catches)| *catches)
    {
        *tag = format!("{tag}{space}{sign}");
    }
    tags
}

/// The `balancers` list and the `observatory` that measures their nodes.
fn build_balancers(resolver: &Resolver, used: &[usize], tags: &[String]) -> (Value, Value) {
    let mut balancers = Vec::new();
    let mut observed: Vec<&str> = Vec::new();
    let mut seen = HashSet::new();
    for &index in used {
        let group = &resolver.plan.groups[index];
        let members: Vec<&str> = resolver
            .members(index)
            .into_iter()
            .map(|node| tags[node].as_str())
            .collect();
        observed.extend(members.iter().filter(|tag| seen.insert(**tag)));
        let strategy = match group.group_type {
            ProxyGroupType::LoadBalance => "random",
            _ => "leastPing",
        };
        balancers.push(json!({
            "tag": group.name,
            "selector": members,
            "strategy": {"type": strategy},
            // Also used until the first measurements are in
            "fallbackTag": members[0],
        }));
    }
    let groups = || used.iter().map(|&index| &resolver.plan.groups[index]);
    let url = groups().find_map(|group| group.url.as_deref());
    let interval = groups().find_map(|group| group.interval.filter(|seconds| *seconds > 0));
    let observatory = json!({
        "subjectSelector": observed,
        "probeURL": url.unwrap_or(PROBE_URL),
        "probeInterval": format!("{}s", interval.unwrap_or(PROBE_INTERVAL)),
        "enableConcurrency": true,
    });
    (balancers.into(), observatory)
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

struct RuleSet {
    /// What to call it in a message
    label: String,
    target: Target,
    entries: RuleEntries,
    /// The domain entries in Xray's syntax
    domains: Vec<String>,
}

fn load_rule_sets(
    plan: &Plan,
    resolver: &Resolver,
    warnings: &mut Vec<String>,
) -> Result<Vec<RuleSet>> {
    let mut sets = Vec::new();
    let mut left_out = 0;
    let mut incomplete: Vec<String> = Vec::new();
    let mut remaining = MAX_RULE_ENTRIES;
    for (index, planned) in plan.rule_sets.iter().enumerate() {
        // The name of the provider would contain the path of the user's own URL.
        let label = match planned.source.contains("://") {
            true => format!("rule set {}", index + 1),
            false => planned.source.to_string(),
        };
        let content = planned
            .content
            .ok_or_else(|| SsconvError::Generator(format!("{label} was not fetched")))?;
        let mut entries = parse_rule_entries(content, &planned.behavior, &mut remaining)?;
        if entries.skipped > 0 {
            left_out += entries.skipped;
            incomplete.push(label.clone());
        }
        sets.push(RuleSet {
            label,
            target: resolver.target(&planned.target_group)?,
            domains: domain_conditions(&mut entries),
            entries,
        });
    }
    if left_out > 0 {
        warnings.push(format!(
            "Left out {} that Xray cannot use, from: {}.",
            count(left_out, "rule"),
            name_list(&incomplete)
        ));
    }
    Ok(sets)
}

/// The rule sets whose `no-resolve` entries can send a name elsewhere than Clash would.
///
/// A later IP rule makes Xray look the name up, but the `no-resolve` rules have to stand before that one
/// for the sake of plain addresses, so the name is compared with them as well.
fn reaching_names(sets: &[RuleSet], last: Target) -> Vec<&str> {
    let Some(first_lookup) = sets.iter().position(|set| !set.entries.ip_cidr.is_empty()) else {
        return Vec::new();
    };
    let goes_elsewhere = |target: Target| {
        let later = sets[first_lookup..].iter().map(|set| set.target);
        later
            .chain([last])
            .any(|other| other != Target::Pass && other != target)
    };
    sets[..=first_lookup]
        .iter()
        .filter(|set| !set.entries.ip_cidr_no_resolve.is_empty())
        .filter(|set| set.target != Target::Pass && goes_elsewhere(set.target))
        .map(|set| set.label.as_str())
        .collect()
}

/// Moves the domain entries out, because a big list is needed twice and need not be kept a third time.
fn domain_conditions(entries: &mut RuleEntries) -> Vec<String> {
    let prefixed = |prefix: &'static str, list: &mut Vec<String>| {
        std::mem::take(list)
            .into_iter()
            .map(move |entry| format!("{prefix}{entry}"))
    };
    let subdomains = std::mem::take(&mut entries.subdomain)
        .into_iter()
        .map(|domain| format!("regexp:\\.{}$", domain.replace('.', "\\.")));
    prefixed("full:", &mut entries.domain)
        .chain(prefixed("domain:", &mut entries.domain_suffix))
        .chain(subdomains)
        .chain(prefixed("keyword:", &mut entries.domain_keyword))
        .chain(prefixed("regexp:", &mut entries.domain_regex))
        .collect()
}

type RuleTarget<'a> = Option<(&'static str, &'a str)>;

/// The routing rules in order.
///
/// Xray looks a name up as soon as it meets an IP rule, and has no `no-resolve`. Rules that must not cause
/// that wait in `held` until the first rule that may. Until then every rule that could also match an
/// address is written twice: now for names, and in `held` for addresses, which keeps the order for both.
#[derive(Default)]
struct Rules {
    done: Vec<Value>,
    held: Vec<Value>,
    resolving: bool,
}

impl Rules {
    /// A rule that only names can match, or that comes before all held ones.
    fn push(&mut self, condition: Value, target: RuleTarget) {
        self.done.extend(finish_rule(condition, target));
    }

    /// A rule about ports, networks, sources or processes.
    fn push_any(&mut self, mut condition: Value, target: RuleTarget) {
        if !self.held.is_empty() {
            self.held.extend(finish_rule(condition.clone(), target));
            condition["domain"] = json!([ANY_DOMAIN]);
        }
        self.push(condition, target);
    }

    /// An IP rule with `no-resolve`.
    fn push_address_only(&mut self, condition: Value, target: RuleTarget) {
        if self.resolving {
            self.push(condition, target);
        } else {
            self.held.extend(finish_rule(condition, target));
        }
    }

    /// An IP rule that also applies to names, by their address.
    fn push_resolving(&mut self, condition: Value, target: RuleTarget) {
        // Clash looks the name up even if the policy is PASS, and then the `no-resolve` rules apply too.
        self.flush();
        self.resolving = true;
        self.push(condition, target);
    }

    fn push_set(&mut self, set: RuleSet, target: RuleTarget) {
        // Moves the long lists; `json!` would copy them.
        let list = |key: &str, items: Vec<String>| {
            Value::from(Map::from_iter([(key.to_string(), items.into())]))
        };
        let entries = set.entries;
        if !set.domains.is_empty() {
            self.push(list("domain", set.domains), target);
        }
        if !entries.dst_port.is_empty() {
            self.push_any(json!({"port": entries.dst_port.join(",")}), target);
        }
        if !entries.src_port.is_empty() {
            self.push_any(json!({"sourcePort": entries.src_port.join(",")}), target);
        }
        if !entries.src_ip_cidr.is_empty() {
            self.push_any(json!({"source": entries.src_ip_cidr}), target);
        }
        if !entries.process_name.is_empty() {
            self.push_any(json!({"process": entries.process_name}), target);
        }
        if !entries.ip_cidr_no_resolve.is_empty() {
            self.push_address_only(list("ip", entries.ip_cidr_no_resolve), target);
        }
        if !entries.ip_cidr.is_empty() {
            self.push_resolving(list("ip", entries.ip_cidr), target);
        }
    }

    fn flush(&mut self) {
        self.done.append(&mut self.held);
    }
}

fn finish_rule(mut condition: Value, target: RuleTarget) -> Option<Value> {
    let (key, name) = target?;
    condition[key] = name.into();
    Some(condition)
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct DnsServer {
    address: String,
    port: Option<u16>,
    /// The name of the server, if it has to be looked up itself
    host: Option<String>,
    target: Target,
}

struct Dns {
    servers: Vec<Value>,
    /// The tag of each group of servers, and where their own traffic goes
    routes: Vec<(String, Target)>,
}

impl Dns {
    fn build(
        plan: &Plan,
        resolver: &Resolver,
        (nodes, dialers): (&[Node], &[Dialer]),
        rule_sets: &[RuleSet],
        last: Target,
        warnings: &mut Vec<String>,
    ) -> Result<Dns> {
        let local = DnsServer {
            address: "localhost".into(),
            port: None,
            host: None,
            target: Target::Direct,
        };
        let mut dns = Dns {
            servers: Vec::new(),
            routes: Vec::new(),
        };
        // With its DNS off, Clash leaves all lookups to the system.
        if !plan.dns.enable {
            let entry = dns.entry(&local, plan);
            dns.servers.push(entry.into());
            return Ok(dns);
        }
        let mut parser = DnsParser::default();
        let mut with_policy = |list: &[String]| {
            parser.parse(list, |name| {
                match (plan.policy(name), &plan.primary_group) {
                    // `RULES`, an interface or a mistake: not without the proxy.
                    (Err(_), Some(primary)) => resolver.target(primary),
                    _ => resolver.target(name),
                }
            })
        };
        let config = &plan.dns;
        let mut proxied = with_policy(&config.nameserver)?;
        let mut direct = with_policy(&config.direct_nameserver)?;
        // These two find the nodes, so they cannot go through one.
        let mut for_nodes =
            parser.parse(&config.proxy_server_nameserver, |_| Ok(Target::Direct))?;
        let mut bootstrap = parser.parse(&config.default_nameserver, |_| Ok(Target::Direct))?;
        parser.warn(warnings);

        bootstrap.retain(|server| server.host.is_none());
        if bootstrap.is_empty() {
            bootstrap.push(local.clone());
        }
        if proxied.is_empty() {
            proxied.clone_from(&direct);
        }
        if proxied.is_empty() {
            proxied.push(local.clone());
        }
        // Like Mihomo, which then uses `nameserver`
        if direct.is_empty() {
            direct.clone_from(&proxied);
        }
        if for_nodes.is_empty() {
            for_nodes = direct
                .iter()
                .filter(|s| s.target == Target::Direct)
                .cloned()
                .collect();
        }
        if for_nodes.is_empty() {
            for_nodes.push(local);
        }

        let mut seen = HashSet::new();
        let mut full = |hosts: &mut dyn Iterator<Item = &String>| -> Vec<String> {
            hosts
                .filter(|host| seen.insert(host.to_ascii_lowercase()))
                .map(|host| format!("full:{}", host.to_ascii_lowercase()))
                .collect()
        };
        let servers = [&proxied, &direct, &for_nodes].into_iter().flatten();
        let direct_servers = servers.filter(|server| server.target == Target::Direct);
        let server_hosts = full(&mut direct_servers.filter_map(|server| server.host.as_ref()));
        // A node with a dialer gets its name resolved at the other end.
        let node_hosts = full(
            &mut nodes
                .iter()
                .zip(dialers)
                .filter(|(node, dialer)| {
                    **dialer == Dialer::None && node.server.parse::<IpAddr>().is_err()
                })
                .map(|(node, _)| &node.server),
        );
        dns.push_for(&bootstrap, 2, &server_hosts, plan);
        dns.push_for(&for_nodes, 2, &node_hosts, plan);

        // Names in a PASS set go on to the next rules, and most of them end up proxied.
        let is_direct = |target| target == Target::Direct;
        // Neighbouring sets with the same resolver share an entry.
        let mut runs: Vec<(bool, Vec<&String>)> = Vec::new();
        for set in rule_sets.iter().filter(|set| !set.domains.is_empty()) {
            let direct = is_direct(set.target);
            match runs.last_mut() {
                Some((same, domains)) if *same == direct => domains.extend(&set.domains),
                _ => runs.push((direct, set.domains.iter().collect())),
            }
        }
        let default_direct = is_direct(last);
        if runs.last().is_some_and(|run| run.0 == default_direct) {
            runs.pop();
        }
        for (is_direct, domains) in &runs {
            // Each server repeats the list, and `geosite:cn` alone has over 100,000 entries.
            let (servers, limit) = if *is_direct {
                (&direct, 1)
            } else {
                (&proxied, 2)
            };
            dns.push_for(servers, limit, domains, plan);
        }
        for server in if default_direct { &direct } else { &proxied } {
            let entry = dns.entry(server, plan);
            dns.servers.push(entry.into());
        }
        Ok(dns)
    }

    /// The first `limit` servers, only for these domains.
    /// `finalQuery` keeps a failed lookup from going on to servers meant for other domains.
    fn push_for(
        &mut self,
        servers: &[DnsServer],
        limit: usize,
        domains: &[impl serde::Serialize],
        plan: &Plan,
    ) {
        if domains.is_empty() {
            return;
        }
        let servers = &servers[..servers.len().min(limit)];
        for (index, server) in servers.iter().enumerate() {
            let mut entry = self.entry(server, plan);
            entry.insert("domains".into(), json!(domains));
            entry.insert("skipFallback".into(), true.into());
            if index + 1 == servers.len() {
                entry.insert("finalQuery".into(), true.into());
            }
            self.servers.push(entry.into());
        }
    }

    fn entry(&mut self, server: &DnsServer, plan: &Plan) -> Map<String, Value> {
        let mut entry = Map::new();
        entry.insert("address".into(), server.address.as_str().into());
        if let Some(port) = server.port {
            entry.insert("port".into(), port.into());
        }
        // The system resolver sends nothing through Xray.
        if server.address != "localhost" {
            let tag = match self.routes.iter().find(|route| route.1 == server.target) {
                Some((tag, _)) => tag.clone(),
                None => {
                    let tag = match server.target {
                        Target::Direct | Target::Pass => format!("dns-{DIRECT}"),
                        Target::Reject => format!("dns-{REJECT}"),
                        Target::Balancer(group) => format!("dns-{}", plan.groups[group].name),
                        // Not `dns-node-1`, which could also be a group called `node-1`
                        Target::Node(index) => format!("node-dns-{}", index + 1),
                    };
                    self.routes.push((tag.clone(), server.target));
                    tag
                }
            };
            entry.insert("tag".into(), tag.into());
        }
        entry
    }
}

/// Reads Mihomo's name server syntax, and counts what has no equivalent.
#[derive(Default)]
struct DnsParser {
    converted: HashSet<String>,
    left_out: HashSet<String>,
}

impl DnsParser {
    fn parse(
        &mut self,
        list: &[String],
        policy: impl Fn(&str) -> Result<Target>,
    ) -> Result<Vec<DnsServer>> {
        let mut servers = Vec::new();
        for raw in list {
            let (url, parameters) = raw.split_once('#').unwrap_or((raw.as_str(), ""));
            let name = parameters
                .split('&')
                .rfind(|part| !part.is_empty() && !part.contains('='));
            let target = match name {
                Some(name) => match policy(name)? {
                    // Mihomo refuses a connection through PASS.
                    Target::Pass => Target::Reject,
                    target => target,
                },
                None => Target::Direct,
            };
            match self.address(url.trim()) {
                Some((address, port, host)) => servers.push(DnsServer {
                    address,
                    port,
                    host: host.filter(|_| target == Target::Direct),
                    target,
                }),
                None => {
                    self.left_out.insert(raw.clone());
                }
            }
        }
        Ok(servers)
    }

    /// Address, port and host name as Xray wants them
    fn address(&mut self, raw: &str) -> Option<(String, Option<u16>, Option<String>)> {
        if matches!(raw, "system" | "system://" | "localhost") {
            return Some(("localhost".into(), None, None));
        }
        if let Ok(address) = raw.parse::<IpAddr>() {
            return Some((address.to_string(), Some(53), None));
        }
        let with_scheme = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("udp://{raw}")
        };
        let url = url::Url::parse(&with_scheme).ok()?;
        let bracketed = url.host_str().filter(|host| !host.is_empty())?;
        let host = bracketed.trim_start_matches('[').trim_end_matches(']');
        let name = host.parse::<IpAddr>().is_err().then(|| host.to_string());
        match url.scheme() {
            "udp" => Some((host.to_string(), Some(url.port().unwrap_or(53)), name)),
            "tcp" => {
                let port = url.port().unwrap_or(53);
                Some((format!("tcp://{bracketed}:{port}"), None, name))
            }
            "https" => Some((with_scheme, None, name)),
            // Their port is for the other protocol. ssconv's default servers are known to answer HTTPS.
            "tls" | "quic" => {
                let defaults = DnsConfig::default();
                let known = [&defaults.default_nameserver, &defaults.direct_nameserver];
                if !known
                    .iter()
                    .any(|list| list.iter().any(|known| known == raw))
                {
                    self.converted.insert(raw.to_string());
                }
                Some((format!("https://{bracketed}/dns-query"), None, name))
            }
            _ => None,
        }
    }

    fn warn(&self, warnings: &mut Vec<String>) {
        if !self.converted.is_empty() {
            warnings.push(format!(
                "Xray has no DNS over TLS or QUIC, so {} will be asked over HTTPS instead.",
                count(self.converted.len(), "DNS server")
            ));
        }
        if !self.left_out.is_empty() {
            warnings.push(format!(
                "Left out {} of a kind that Xray does not have.",
                count(self.left_out.len(), "DNS server")
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Outbounds
// ---------------------------------------------------------------------------

struct Node {
    name: String,
    protocol: &'static str,
    settings: Value,
    stream: Map<String, Value>,
    server: String,
    /// The policy it dials through
    dialer: Option<String>,
    /// Wanted `skip-cert-verify`, which Xray no longer has
    unverified: bool,
    /// VMess with an `alterId`, the authentication from before AEAD
    old_vmess: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Dialer {
    None,
    Node(usize),
    Unusable,
}

/// Xray can only dial through one outbound, so a group stands for its first node.
fn resolve_dialers(plan: &Plan, nodes: &[Node]) -> Vec<Dialer> {
    let resolver = Resolver::new(plan, nodes);
    // Kept, because all nodes may dial through a group of all nodes.
    let mut first_of_group: HashMap<usize, Dialer> = HashMap::new();
    let mut dialers: Vec<Dialer> = nodes
        .iter()
        .map(|node| {
            let Some(name) = &node.dialer else {
                return Dialer::None;
            };
            match resolver.target(name) {
                Ok(Target::Direct) => Dialer::None,
                Ok(Target::Node(index)) => Dialer::Node(index),
                // The group may contain this node too, or others that dial through the group.
                Ok(Target::Balancer(group)) => *first_of_group.entry(group).or_insert_with(|| {
                    let mut members = resolver.members(group).into_iter();
                    members
                        .find(|&index| nodes[index].dialer.is_none())
                        .map_or(Dialer::Unusable, Dialer::Node)
                }),
                // Mihomo refuses a connection through PASS too.
                Ok(Target::Reject | Target::Pass) | Err(_) => Dialer::Unusable,
            }
        })
        .collect();
    // The first of the nodes that lead each other into a loop has to go. The ones after it wait for that,
    // because a group in the loop may turn to another node then.
    for (index, first) in firsts_in_loops(&dialers).into_iter().enumerate() {
        if first == Some(index) {
            dialers[index] = Dialer::Unusable;
        }
    }

    // Pass it on along the names, or a long chain would need a new plan for each of its nodes. Who dials
    // through a group is left alone, because the group may turn to another node.
    let mut dialing: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, node) in nodes.iter().enumerate() {
        if let Some(name) = &node.dialer {
            dialing.entry(name).or_default().push(index);
        }
    }
    let unusable = |index: &usize| dialers[*index] == Dialer::Unusable;
    let mut pending: Vec<usize> = (0..nodes.len()).filter(unusable).collect();
    while let Some(index) = pending.pop() {
        for &next in dialing
            .get(nodes[index].name.as_str())
            .into_iter()
            .flatten()
        {
            if dialers[next] == Dialer::Node(index) {
                dialers[next] = Dialer::Unusable;
                pending.push(next);
            }
        }
    }
    dialers
}

/// For each node that leads into a loop: the first node, in their order, of itself and all it leads to.
/// Goes over each node once, because a subscription can chain many thousands.
fn firsts_in_loops(dialers: &[Dialer]) -> Vec<Option<usize>> {
    let mut firsts = vec![None; dialers.len()];
    let mut visited = vec![false; dialers.len()];
    for start in 0..dialers.len() {
        let mut path = Vec::new();
        let mut at = start;
        while let Dialer::Node(next) = dialers[at]
            && !visited[at]
        {
            visited[at] = true;
            path.push(at);
            at = next;
        }
        // Back on this path, this is a new loop. Else it is the end, or known from an earlier path.
        let mut first = match path.iter().position(|&index| index == at) {
            Some(from) => path[from..].iter().min().copied(),
            None => firsts[at],
        };
        for &index in path.iter().rev() {
            first = first.map(|first| index.min(first));
            firsts[index] = first;
        }
    }
    firsts
}

fn node_outbound(node: &Node, tag: &str, dialer: Option<&str>, strategy: &str) -> Value {
    let mut stream = node.stream.clone();
    if let Some(dialer) = dialer {
        stream.insert("sockopt".into(), json!({"dialerProxy": dialer}));
    } else if node.server.parse::<IpAddr>().is_err() {
        // Look the server up with our own DNS servers, not with those of the system.
        stream.insert("sockopt".into(), dual_stack(strategy));
    }
    let mut outbound = json!({
        "tag": tag,
        "protocol": node.protocol,
        "settings": node.settings,
    });
    if !stream.is_empty() {
        outbound["streamSettings"] = stream.into();
    }
    outbound
}

fn builtin_outbounds(strategy: &str) -> [Value; 3] {
    [
        json!({
            "tag": DIRECT,
            "protocol": "freedom",
            "streamSettings": {"sockopt": dual_stack(strategy)},
        }),
        json!({"tag": REJECT, "protocol": "blackhole"}),
        json!({"tag": DNS_OUT, "protocol": "dns"}),
    ]
}

/// Without `happyEyeballs` Xray picks one of the addresses at random, also an IPv6 one on a network without.
fn dual_stack(strategy: &str) -> Value {
    json!({"domainStrategy": strategy, "happyEyeballs": {"tryDelayMs": 300}})
}

// ---------------------------------------------------------------------------
// Clash proxy → outbound
// ---------------------------------------------------------------------------

/// Everything that would make Xray refuse the whole config has to be caught here. The error is the reason
/// shown to the user.
type Translated<T> = std::result::Result<T, String>;

/// A value from the node for the reason: only if it looks like a word, because a password or a URL
/// can end up in the wrong field.
fn shown(value: &str) -> &str {
    let is_word = value.len() <= 30
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if is_word { value } else { "unknown" }
}

fn translate(proxy: &Mapping) -> Translated<Node> {
    let kind = text(proxy, "type").unwrap_or_else(|| "no type".into());
    if !matches!(
        kind.as_str(),
        "vless" | "vmess" | "trojan" | "ss" | "socks5" | "http"
    ) {
        return Err(shown(&kind).into());
    }
    let server = text(proxy, "server").ok_or("no server")?;
    // Xray ignores space around it too.
    let server = server.trim_matches(|c: char| c.is_whitespace() || "[]".contains(c));
    let server = server.to_string();
    let port = number(proxy, "port")
        .filter(|port| (1..=65535).contains(port))
        .ok_or("invalid port")?;
    if server.is_empty() {
        return Err("no server".into());
    }
    // The server expects these, and Xray cannot give them.
    for (key, reason) in [
        ("shadow-tls-opts", "ShadowTLS"),
        ("restls-opts", "Restls"),
        ("jls-opts", "JLS"),
    ] {
        if mapping(proxy, key).is_some_and(|options| !options.is_empty()) {
            return Err(reason.into());
        }
    }
    if text(proxy, "private-key").is_some() {
        return Err("client certificate".into());
    }
    let mut settings = json!({"address": server, "port": port});
    let mut stream = Map::new();
    let mut unverified = false;

    let protocol = match kind.as_str() {
        "vless" | "vmess" | "trojan" => {
            let network = transport(proxy, &mut stream)?;
            let tls = kind == "trojan" || flag(proxy, "tls");
            if tls {
                unverified = security(proxy, &kind, network, &mut stream)?;
            }
            match kind.as_str() {
                "vless" => vless_settings(proxy, network, tls, &server, &mut settings)?,
                "vmess" => {
                    settings["id"] = user_id(proxy)?.into();
                    // Anything Xray does not know it treats as `auto`.
                    settings["security"] = text(proxy, "cipher").unwrap_or("auto".into()).into();
                }
                _ => {
                    if mapping(proxy, "ss-opts").is_some_and(|opts| flag(opts, "enabled")) {
                        return Err("trojan with ss-opts".into());
                    }
                    settings["password"] = text(proxy, "password").ok_or("no password")?.into();
                }
            }
            match kind.as_str() {
                "vless" => "vless",
                "vmess" => "vmess",
                _ => "trojan",
            }
        }
        "ss" => {
            if let Some(plugin) = text(proxy, "plugin") {
                return Err(format!("{} plugin", shown(&plugin)));
            }
            let (method, password) = shadowsocks_key(proxy)?;
            settings["method"] = method.into();
            settings["password"] = password.into();
            "shadowsocks"
        }
        _ => {
            if let Some(username) = text(proxy, "username") {
                settings["user"] = username.into();
                settings["pass"] = text(proxy, "password").unwrap_or_default().into();
            }
            if flag(proxy, "tls") {
                unverified = security(proxy, &kind, "raw", &mut stream)?;
            }
            if kind == "http" { "http" } else { "socks" }
        }
    };

    if let Some(reason) = crashes_when_dialled(protocol, &settings, &stream) {
        return Err(reason.into());
    }

    Ok(Node {
        name: String::new(),
        protocol,
        settings,
        stream,
        server,
        dialer: text(proxy, "dialer-proxy"),
        unverified,
        old_vmess: kind == "vmess" && number(proxy, "alterId").is_some_and(|id| id > 0),
    })
}

/// What makes Xray crash as soon as it dials the node, for all other nodes too. Its config test does not
/// see any of this.
///
/// 26.3 makes a URL of the host and the query of XHTTP, and of the server of gRPC, and goes on without
/// one if that fails. It cannot look up a name of more than 254 bytes either. Both versions expect that
/// an XHTTP request can be written, and that SOCKS credentials fit into a buffer. Over 255 bytes those do
/// not work in any case.
fn crashes_when_dialled(
    protocol: &str,
    settings: &Value,
    stream: &Map<String, Value>,
) -> Option<&'static str> {
    let option = |part: &str, key: &str| stream.get(part).and_then(|part| part[key].as_str());
    let server = settings["address"].as_str().unwrap_or_default();
    if server.len() > 254 {
        return Some("invalid server");
    }
    let is_long = |key: &str| settings[key].as_str().is_some_and(|text| text.len() > 255);
    if protocol == "socks" && (is_long("user") || is_long("pass")) {
        return Some("credentials too long");
    }
    if stream.contains_key("grpcSettings") && (has_control(server) || !is_escaped(server)) {
        return Some("invalid server");
    }
    if stream.contains_key("xhttpSettings") {
        let host = option("xhttpSettings", "host")
            .or_else(|| option("tlsSettings", "serverName"))
            .or_else(|| option("realitySettings", "serverName"));
        match host {
            Some(host) if !is_url_host(host) => return Some("invalid host"),
            None if server.parse::<IpAddr>().is_err() && !is_url_host(server) => {
                return Some("invalid server");
            }
            _ => {}
        }
        let path = option("xhttpSettings", "path").unwrap_or_default();
        let (_, query) = path.split_once('?').unwrap_or_default();
        let (query, fragment) = query.split_once('#').unwrap_or((query, ""));
        if has_control(query) || !is_escaped(fragment) {
            return Some("invalid path");
        }
    }
    None
}

fn has_control(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_control())
}

/// Whether two hexadecimal digits follow each `%`
fn is_escaped(text: &str) -> bool {
    let mut escapes = text.split('%').skip(1).map(str::as_bytes);
    escapes.all(|rest| rest.len() >= 2 && rest[..2].iter().all(u8::is_ascii_hexdigit))
}

/// Whether Go takes this for the host of a URL, perhaps with a port. It is generous: the host need not
/// look like a name, and a node that has an odd one may work.
fn is_url_host(host: &str) -> bool {
    if has_control(host) || host.contains([' ', '/', '?', '#', '@', '\\', '^', '`', '{', '|', '}'])
    {
        return false;
    }
    let is_port = |text: &str| {
        let digits = text.strip_prefix(':').unwrap_or("x");
        text.is_empty() || digits.bytes().all(|b| b.is_ascii_digit())
    };
    match host.rfind('[') {
        None => {
            let (name, port) = host.split_at(host.find(':').unwrap_or(host.len()));
            // Go decodes these labels when it converts the others, and not in a name all in ASCII.
            let mut encoded = name.split('.').filter(|label| label.starts_with("xn--"));
            is_port(port)
                && (name.is_ascii() || encoded.all(|label| url::Host::parse(label).is_ok()))
        }
        Some(0) => host.rfind(']').is_some_and(|end| {
            let (address, zone) = host[1..end].split_once('%').unwrap_or((&host[1..end], "0"));
            address.parse::<Ipv6Addr>().is_ok()
                && !zone.is_empty()
                && zone.is_ascii()
                && is_port(&host[end + 1..])
        }),
        Some(_) => false,
    }
}

fn vless_settings(
    proxy: &Mapping,
    network: &str,
    tls: bool,
    server: &str,
    settings: &mut Value,
) -> Translated<()> {
    let encryption = text(proxy, "encryption").unwrap_or_else(|| "none".into());
    let encrypted = encryption != "none";
    if encrypted && !valid_vless_encryption(&encryption) {
        return Err("invalid VLESS encryption".into());
    }
    if !tls && !encrypted && !is_private(server) {
        return Err("plain VLESS".into());
    }
    settings["id"] = user_id(proxy)?.into();
    settings["encryption"] = encryption.into();
    if let Some(flow) = text(proxy, "flow") {
        if !matches!(
            flow.as_str(),
            "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
        ) {
            return Err(format!("flow {}", shown(&flow)));
        }
        // Mihomo ignores it on other transports; Xray would fail on every connection.
        if (tls && network == "raw") || encrypted {
            settings["flow"] = flow.into();
        }
    }
    Ok(())
}

/// `mlkem768x25519plus.<mode>.<rtt>.[<padding>.]<key>[.<key>]`, by the rules of both Xray versions
fn valid_vless_encryption(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    let [
        "mlkem768x25519plus",
        "native" | "xorpub" | "random",
        "0rtt" | "1rtt",
        rest @ ..,
    ] = &parts[..]
    else {
        return false;
    };
    // Xray takes everything before the first long part for padding.
    let Some(first_key) = rest.iter().position(|part| part.len() >= 20) else {
        return false;
    };
    let (padding, keys) = rest.split_at(first_key);
    valid_padding(padding)
        && keys.iter().all(|key| {
            decode_base64(&BASE64_URL, key).is_some_and(|key| match key.len() {
                32 => true,
                1184 => valid_mlkem_key(&key),
                _ => false,
            })
        })
}

/// `<probability>-<from>-<to>`, in turn for the length of a piece and for the pause after it
fn valid_padding(padding: &[&str]) -> bool {
    if matches!(padding, [] | [""]) {
        return true;
    }
    let mut total = 0i64;
    for (index, part) in padding.iter().enumerate() {
        let mut numbers = part.split('-').map(|number| number.parse::<i64>().ok());
        // Xray ignores what comes after the third number.
        let (Some(Some(probability)), Some(Some(from)), Some(Some(to))) =
            (numbers.next(), numbers.next(), numbers.next())
        else {
            return false;
        };
        if index == 0 && (probability < 100 || from < 35 || to < 35) {
            return false;
        }
        if index % 2 == 0 {
            total = total.saturating_add(from.max(to));
        }
    }
    total <= 18 + 65535
}

/// An ML-KEM-768 key is 768 numbers of 12 bits and a seed. Xray does not start if one is out of range.
fn valid_mlkem_key(key: &[u8]) -> bool {
    key[..1152].as_chunks::<3>().0.iter().all(|bytes| {
        let [a, b, c] = bytes.map(u16::from);
        a | (b & 15) << 8 < 3329 && b >> 4 | c << 4 < 3329
    })
}

/// Whether Xray allows unencrypted VLESS to this server
fn is_private(server: &str) -> bool {
    match server.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
        Err(_) => {
            let server = server.trim_end_matches('.').to_ascii_lowercase();
            [
                "lan",
                "local",
                "localdomain",
                "localhost",
                "internal",
                "home.arpa",
            ]
            .iter()
            .any(|zone| {
                server
                    .strip_suffix(zone)
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
        }
    }
}

/// Xray takes a UUID, or any other text of up to 30 bytes, which it hashes like Mihomo does.
fn user_id(proxy: &Mapping) -> Translated<String> {
    let id = text(proxy, "uuid").ok_or("no uuid")?;
    let dashes: Vec<usize> = id.match_indices('-').map(|(at, _)| at).collect();
    let digits = id.bytes().filter(u8::is_ascii_hexdigit).count();
    let is_uuid = digits == 32
        && digits + dashes.len() == id.len()
        && (dashes.is_empty() || dashes == [8, 13, 18, 23]);
    if is_uuid || (id.len() <= 30 && !id.contains(':')) {
        Ok(id)
    } else {
        Err("invalid uuid".into())
    }
}

fn shadowsocks_key(proxy: &Mapping) -> Translated<(String, String)> {
    let method = text(proxy, "cipher")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let password = text(proxy, "password").ok_or("no password")?;
    let key_length = match method.as_str() {
        "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-poly1305"
        | "chacha20-ietf-poly1305"
        | "xchacha20-poly1305"
        | "xchacha20-ietf-poly1305" => return Ok((method, password)),
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return Err(format!("cipher {}", shown(&method))),
    };
    let several = password.contains(':') && method.ends_with("chacha20-poly1305");
    let valid = password
        .split(':')
        .all(|key| decode_base64(&BASE64, key).is_some_and(|key| key.len() == key_length));
    if several || !valid {
        return Err("invalid key".into());
    }
    Ok((method, password))
}

/// Write the transport into `stream` and return its Xray name.
fn transport(proxy: &Mapping, stream: &mut Map<String, Value>) -> Translated<&'static str> {
    let empty = Mapping::new();
    let options = |key| mapping(proxy, key).unwrap_or(&empty);
    let network = text(proxy, "network").unwrap_or_else(|| "tcp".into());
    let (name, key, settings) = match network.as_str() {
        "tcp" | "raw" => return Ok("raw"),
        "http" => {
            let header = json!({"type": "http", "request": http_request(options("http-opts"))});
            ("raw", "rawSettings", json!({"header": header}))
        }
        "ws" => {
            let options = options("ws-opts");
            let (host, headers) = split_host(options);
            let mut path = text(options, "path").unwrap_or_else(|| "/".into());
            let upgrade = flag(options, "v2ray-http-upgrade");
            // Xray can only send early data in this header.
            let early_data = number(options, "max-early-data").filter(|size| {
                *size > 0
                    && text(options, "early-data-header-name")
                        .is_some_and(|name| name.eq_ignore_ascii_case("Sec-WebSocket-Protocol"))
            });
            if let Some(size) = early_data
                && !upgrade
                && !path.contains("?ed=")
                && !path.contains("&ed=")
            {
                path += if path.contains('?') { "&" } else { "?" };
                path += &format!("ed={size}");
            }
            let mut settings = json!({"path": path});
            insert_present(&mut settings, "host", host);
            if !headers.is_empty() {
                settings["headers"] = headers.into();
            }
            if upgrade {
                ("httpupgrade", "httpupgradeSettings", settings)
            } else {
                ("ws", "wsSettings", settings)
            }
        }
        "grpc" => {
            let service = text(options("grpc-opts"), "grpc-service-name").unwrap_or_default();
            ("grpc", "grpcSettings", json!({"serviceName": service}))
        }
        // Without options the path was lost on the way here, and a guess would only give a dead node.
        "xhttp" => match mapping(proxy, "xhttp-opts") {
            Some(options) => ("xhttp", "xhttpSettings", xhttp_settings(options)?),
            None => return Err("xhttp without xhttp-opts".into()),
        },
        _ => return Err(format!("{} transport", shown(&network))),
    };
    stream.insert("network".into(), name.into());
    stream.insert(key.into(), settings);
    Ok(name)
}

/// The fake HTTP request of `network: http`
fn http_request(options: &Mapping) -> Value {
    let mut request = Map::new();
    if let Some(method) = text(options, "method") {
        request.insert("method".into(), method.into());
    }
    let paths = texts(options, "path");
    if !paths.is_empty() {
        request.insert("path".into(), json!(paths));
    }
    let mut headers = Map::new();
    for (name, _) in mapping(options, "headers").into_iter().flatten() {
        if let Some(name) = scalar(name) {
            let values = texts(mapping(options, "headers").unwrap_or(options), &name);
            if !values.is_empty() {
                headers.insert(name, json!(values));
            }
        }
    }
    if !headers.is_empty() {
        request.insert("headers".into(), headers.into());
    }
    request.into()
}

/// `host` (or the `Host` header) and the other headers: Xray wants them apart.
fn split_host(options: &Mapping) -> (Option<String>, Map<String, Value>) {
    let mut host = text(options, "host");
    let mut headers = Map::new();
    for (name, value) in mapping(options, "headers").into_iter().flatten() {
        let (Some(name), Some(value)) = (scalar(name), scalar(value)) else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            host.get_or_insert(value);
        } else {
            headers.insert(name, value.into());
        }
    }
    (host, headers)
}

fn xhttp_settings(options: &Mapping) -> Translated<Value> {
    let (host, headers) = split_host(options);
    let mut settings = json!({"path": text(options, "path").unwrap_or_else(|| "/".into())});
    insert_present(&mut settings, "host", host);
    if !headers.is_empty() {
        settings["headers"] = headers.into();
    }
    for (key, value) in options {
        let Some(key) = scalar(key) else { continue };
        let name = match key.as_str() {
            "path" | "host" | "headers" => continue,
            "mode" => {
                let mode = scalar(value).unwrap_or_else(|| "auto".into());
                if !matches!(
                    mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one"
                ) {
                    return Err(format!("xhttp mode {}", shown(&mode)));
                }
                settings["mode"] = mode.into();
                continue;
            }
            "no-grpc-header" => {
                settings["noGRPCHeader"] = flag(options, &key).into();
                continue;
            }
            "reuse-settings" => {
                if let Some(reuse) = value.as_mapping() {
                    settings["xmux"] = xmux_settings(reuse)?;
                }
                continue;
            }
            "x-padding-bytes" => "xPaddingBytes",
            "sc-max-each-post-bytes" => "scMaxEachPostBytes",
            "sc-min-posts-interval-ms" => "scMinPostsIntervalMs",
            // The other options change what the server expects. Leaving one out would give a dead node, and
            // the two supported Xray versions do not even agree on their names.
            _ if scalar(value).is_some_and(|v| v != "false") || value.is_mapping() => {
                return Err(format!("xhttp {}", shown(&key)));
            }
            _ => continue,
        };
        if let Some(value) = scalar(value) {
            let least = if name == "scMinPostsIntervalMs" { 0 } else { 1 };
            settings[name] = range(&value, least).ok_or_else(|| format!("xhttp {key}"))?;
        }
    }
    Ok(settings)
}

fn xmux_settings(reuse: &Mapping) -> Translated<Value> {
    let mut xmux = json!({});
    for (key, name) in [
        ("max-concurrency", "maxConcurrency"),
        ("max-connections", "maxConnections"),
        ("c-max-reuse-times", "cMaxReuseTimes"),
        ("h-max-request-times", "hMaxRequestTimes"),
        ("h-max-reusable-secs", "hMaxReusableSecs"),
    ] {
        if let Some(value) = text(reuse, key).filter(|value| value != "0") {
            xmux[name] = range(&value, 0).ok_or_else(|| format!("xhttp {key}"))?;
        }
    }
    if let Some(period) = reuse.get("h-keep-alive-period").and_then(Yaml::as_i64) {
        xmux["hKeepAlivePeriod"] = period.into();
    }
    // Xray refuses both together.
    if xmux.get("maxConnections").is_some() && xmux.get("maxConcurrency").is_some() {
        return Err("xhttp reuse-settings".into());
    }
    Ok(xmux)
}

/// `5` or `5-10`, as text
fn range(value: &str, least: i32) -> Option<Value> {
    let (from, to) = value.split_once('-').unwrap_or((value, value));
    let from: i32 = from.trim().parse().ok()?;
    let to: i32 = to.trim().parse().ok()?;
    (least <= from && from <= to).then(|| format!("{from}-{to}").into())
}

/// Write TLS or REALITY into `stream`. True means the node wanted an unchecked certificate.
fn security(
    proxy: &Mapping,
    kind: &str,
    network: &str,
    stream: &mut Map<String, Value>,
) -> Translated<bool> {
    let server_name = text(proxy, "servername").or_else(|| text(proxy, "sni"));
    let fingerprint = text(proxy, "client-fingerprint")
        .map(|name| name.to_ascii_lowercase())
        .filter(|name| {
            matches!(
                name.as_str(),
                "chrome"
                    | "firefox"
                    | "safari"
                    | "ios"
                    | "android"
                    | "edge"
                    | "360"
                    | "qq"
                    | "random"
                    | "randomized"
            )
        });

    if let Some(options) = mapping(proxy, "reality-opts").filter(|options| !options.is_empty()) {
        if !matches!(network, "raw" | "grpc" | "xhttp") {
            return Err(format!("REALITY over {network}"));
        }
        let key = text(options, "public-key").unwrap_or_default();
        // Xray refuses the padding.
        let key = key.trim_end_matches('=');
        if decode_base64(&BASE64_URL, key).is_none_or(|key| key.len() != 32) {
            return Err("invalid REALITY key".into());
        }
        let short_id = text(options, "short-id").unwrap_or_default();
        if short_id.len() > 16
            || !short_id.len().is_multiple_of(2)
            || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid REALITY short ID".into());
        }
        let mut reality = json!({
            // It decides about X25519MLKEM768 too, there is no separate switch.
            "fingerprint": fingerprint.unwrap_or_else(|| "chrome".into()),
            "publicKey": key,
            "shortId": short_id,
        });
        insert_present(&mut reality, "serverName", server_name);
        // Xray crashes on one that is not a URL.
        let spider = text(options, "spider-x").filter(|path| {
            path.starts_with('/')
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.?=&~".contains(&b))
        });
        insert_present(&mut reality, "spiderX", spider);
        stream.insert("security".into(), "reality".into());
        stream.insert("realitySettings".into(), reality);
        return Ok(false);
    }

    let mut tls = json!({});
    // Mihomo's order for VMess and VLESS
    let server_name = server_name.or_else(|| {
        let options = mapping(proxy, "ws-opts").filter(|_| matches!(network, "ws" | "httpupgrade"));
        options
            .filter(|_| matches!(kind, "vmess" | "vless"))
            .and_then(|options| split_host(options).0)
    });
    insert_present(&mut tls, "serverName", server_name);
    let alpn: Vec<String> = texts(proxy, "alpn")
        .into_iter()
        .filter(|name| matches!(name.as_str(), "h3" | "h2" | "http/1.1"))
        .collect();
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }
    insert_present(&mut tls, "fingerprint", fingerprint);
    let pin = text(proxy, "fingerprint")
        .map(|pin| pin.replace(':', "").to_ascii_lowercase())
        .filter(|pin| pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
    let unverified = flag(proxy, "skip-cert-verify") && pin.is_none();
    insert_present(&mut tls, "pinnedPeerCertSha256", pin);
    insert_present(
        &mut tls,
        "verifyPeerCertByName",
        text(proxy, "name-cert-verify"),
    );
    if let Some(options) = mapping(proxy, "ech-opts").filter(|options| flag(options, "enable")) {
        tls["echConfigList"] = ech_source(options)?.into();
    }
    stream.insert("security".into(), "tls".into());
    stream.insert("tlsSettings".into(), tls);
    Ok(unverified)
}

/// The ECH keys themselves, or `[name+]<DNS server>` to look them up
fn ech_source(options: &Mapping) -> Translated<String> {
    if let Some(config) = text(options, "config") {
        // Share links made for Xray may contain the lookup form.
        let is_lookup = config.contains("https://") || config.contains("udp://");
        if is_lookup || decode_base64(&BASE64, &config).is_some() {
            return Ok(config);
        }
        return Err("invalid ECH config".into());
    }
    Ok(match text(options, "query-server-name") {
        Some(name) => format!("{name}+{ECH_DNS}"),
        None => ECH_DNS.into(),
    })
}

const LENIENT: GeneralPurposeConfig =
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
const BASE64: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
const BASE64_URL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    LENIENT.with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Decodes what Go does, in Xray and in Mihomo: line breaks and the unused last bits do not matter.
fn decode_base64(engine: &GeneralPurpose, text: &str) -> Option<Vec<u8>> {
    engine.decode(text.replace(['\r', '\n'], "")).ok()
}

// ---------------------------------------------------------------------------
// YAML access. Subscriptions are not strict about types: `password: 123456` is common.
// ---------------------------------------------------------------------------

fn scalar(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(text) => Some(text.clone()),
        Yaml::Number(number) => Some(number.to_string()),
        Yaml::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
    .filter(|text| !text.is_empty())
}

fn text(map: &Mapping, key: &str) -> Option<String> {
    map.get(key).and_then(scalar)
}

/// A list, or a single value as a list of one
fn texts(map: &Mapping, key: &str) -> Vec<String> {
    match map.get(key) {
        Some(Yaml::Sequence(items)) => items.iter().filter_map(scalar).collect(),
        Some(value) => scalar(value).into_iter().collect(),
        None => Vec::new(),
    }
}

fn number(map: &Mapping, key: &str) -> Option<u64> {
    text(map, key)?.trim().parse().ok()
}

/// Like Mihomo, which also takes numbers for booleans
fn flag(map: &Mapping, key: &str) -> bool {
    match map.get(key) {
        Some(Yaml::Number(number)) => number.as_f64() != Some(0.0),
        value => value.and_then(scalar).is_some_and(|text| text == "true"),
    }
}

fn mapping<'a>(map: &'a Mapping, key: &str) -> Option<&'a Mapping> {
    map.get(key).and_then(Yaml::as_mapping)
}

fn insert_present(object: &mut Value, key: &str, value: Option<String>) {
    if let Some(value) = value {
        object[key] = value.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ConversionRequest;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const KEY: &str = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw";

    fn ss(name: &str) -> Value {
        json!({"name": name, "type": "ss", "server": "192.0.2.1", "port": 1,
               "cipher": "aes-128-gcm", "password": "p"})
    }

    fn vless(extra: Value) -> Value {
        let mut node = json!({"name": "v", "type": "vless", "server": "192.0.2.1", "port": 443,
                              "uuid": UUID, "tls": true});
        for (key, value) in extra.as_object().unwrap() {
            node[key] = value.clone();
        }
        node
    }

    fn yaml(value: &Value) -> Mapping {
        serde_yaml::from_value(serde_yaml::to_value(value).unwrap()).unwrap()
    }

    /// `rules`: (policy, content of a classical list)
    fn convert(mut request: Value, nodes: &[Value], rules: &[(&str, &str)]) -> Result<Generated> {
        request["target"] = "v2ray".into();
        if request.get("proxy_groups").is_none() {
            request["proxy_groups"] = json!([{"name": "Proxy", "type": "select"}]);
        }
        if request.get("final_policy").is_none() {
            request["final_policy"] = "Proxy".into();
        }
        let sources = rules.iter().enumerate().map(|(index, (policy, _))| {
            json!({"source": format!("https://example.com/r{index}.list"), "policy": policy,
                   "behavior": "classical"})
        });
        request["rule_sets"] = sources.collect();
        let request: ConversionRequest = serde_json::from_value(request).unwrap();
        let contents = rules.iter().map(|(_, content)| content.to_string());
        let rule_set_contents = request.rule_sets.iter().cloned().zip(contents).collect();
        generate(&PipelineOutput {
            request,
            nodes: nodes
                .iter()
                .map(|node| ProxyNode {
                    name: node["name"].as_str().unwrap().into(),
                    protocol: ProxyProtocol::Raw { value: yaml(node) },
                    full: None,
                })
                .collect(),
            compiled_rules: vec![],
            rule_set_contents,
            warnings: vec![],
        })
    }

    fn config(request: Value, nodes: &[Value], rules: &[(&str, &str)]) -> Value {
        serde_json::from_str(&convert(request, nodes, rules).unwrap().body).unwrap()
    }

    /// The rules after the one for port 53, as `condition => target`
    fn routes(config: &Value) -> Vec<String> {
        let rules = config["routing"]["rules"].as_array().unwrap();
        let start = rules.iter().position(|r| r["port"] == "53").unwrap() + 1;
        rules[start..].iter().map(route).collect()
    }

    fn route(rule: &Value) -> String {
        let mut conditions = Vec::new();
        let mut target = "";
        for (key, value) in rule.as_object().unwrap() {
            match key.as_str() {
                "outboundTag" | "balancerTag" => target = value.as_str().unwrap(),
                _ => conditions.push(format!("{key}={value}").replace('"', "")),
            }
        }
        format!("{} => {target}", conditions.join(" "))
    }

    fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
        let outbounds = config["outbounds"].as_array().unwrap();
        outbounds.iter().find(|o| o["tag"] == tag).unwrap()
    }

    /// `address [domains]` with `!` for `finalQuery`
    fn dns_servers(config: &Value) -> Vec<String> {
        let servers = config["dns"]["servers"].as_array().unwrap().iter();
        servers
            .map(|server| {
                let last = if server["finalQuery"] == true {
                    "!"
                } else {
                    ""
                };
                let domains = match server.get("domains") {
                    Some(domains) => format!(" {domains}{last}").replace('"', ""),
                    None => String::new(),
                };
                assert_eq!(server["skipFallback"] == true, !domains.is_empty());
                format!("{}{domains}", server["address"].as_str().unwrap())
            })
            .collect()
    }

    const STUN_NAMES: &str = "network=udp domain=[keyword:stun,keyword:turn] => A";

    #[test]
    fn test_rules_without_ip_entries_never_resolve() {
        let rules = [("DIRECT", "DOMAIN,a.com"), ("REJECT", "DST-PORT,80")];
        let config = config(json!({}), &[ss("A")], &rules);
        assert_eq!(
            routes(&config),
            [
                // Names
                "port=3478,5349 domain=[regexp:.] => A",
                "network=udp port=19302 domain=[regexp:.] => A",
                STUN_NAMES,
                "domain=[full:a.com] => DIRECT",
                "port=80 domain=[regexp:.] => REJECT",
                "network=udp domain=[regexp:.] => REJECT",
                "network=tcp,udp domain=[regexp:.] => A",
                // Addresses
                "ip=[::1/128] => DIRECT",
                "port=3478,5349 => A",
                "network=udp port=19302 => A",
                "port=80 => REJECT",
                "network=udp => REJECT",
                "network=tcp,udp => A",
            ]
        );
    }

    #[test]
    fn test_rule_order_in_ipv6_modes() {
        let rules = [
            (
                "Proxy",
                "DOMAIN-SUFFIX,p.com\nIP-CIDR,198.51.100.0/24,no-resolve",
            ),
            ("PASS", "IP-CIDR,203.0.113.0/24"),
            (
                "DIRECT",
                "DOMAIN-KEYWORD,kw\nIP-CIDR,10.0.0.0/8\nSRC-IP-CIDR,10.1.0.0/16",
            ),
            (
                "REJECT",
                "PROCESS-NAME,curl\nSRC-PORT,7\nIP-CIDR,172.16.0.0/12,no-resolve",
            ),
        ];
        for mode in ["rule-based", "strict-block", "unrestricted"] {
            let request = json!({"clash_options": {"ipv6_mode": mode}});
            let config = config(request, &[ss("A")], &rules);
            let strict = mode == "strict-block";
            let mut expected = vec![
                "port=3478,5349 domain=[regexp:.] => A",
                "network=udp port=19302 domain=[regexp:.] => A",
                STUN_NAMES,
                "domain=[domain:p.com] => A",
                "ip=[::1/128] => DIRECT",
                "ip=[::/0] => REJECT",
                "port=3478,5349 => A",
                "network=udp port=19302 => A",
                "ip=[198.51.100.0/24] => A",
                // The PASS rule is here, and names have been looked up by now.
                "domain=[keyword:kw] => DIRECT",
                "source=[10.1.0.0/16] => DIRECT",
                "ip=[10.0.0.0/8] => DIRECT",
                "sourcePort=7 => REJECT",
                "process=[curl] => REJECT",
                "ip=[172.16.0.0/12] => REJECT",
                "network=udp => REJECT",
                "network=tcp,udp => A",
            ];
            expected.retain(|rule| strict || !rule.starts_with("ip=[::/0]"));
            assert_eq!(routes(&config), expected, "{mode}");

            let query = if strict { "UseIPv4" } else { "UseIP" };
            assert_eq!(config["dns"]["queryStrategy"], query);
            let sockopt = &outbound(&config, DIRECT)["streamSettings"]["sockopt"];
            let strategy = if strict { "ForceIPv4" } else { "UseIP" };
            assert_eq!(sockopt["domainStrategy"], strategy);
        }
        let request = json!({"clash_options": {"dns": {"ipv6": false}}});
        let config = config(request, &[ss("A")], &[]);
        assert_eq!(config["dns"]["queryStrategy"], "UseIPv4");
    }

    #[test]
    fn test_warning_for_no_resolve_rules_that_reach_names() {
        const NO_RESOLVE: &str = "IP-CIDR,198.51.100.0/24,no-resolve";
        const LOOKUP: &str = "IP-CIDR,10.0.0.0/8";
        let both = format!("{NO_RESOLVE}\n{LOOKUP}");
        for (rules, last, affected) in [
            (
                vec![("DIRECT", NO_RESOLVE), ("Proxy", LOOKUP)],
                "Proxy",
                "rule set 1",
            ),
            (
                vec![("Proxy", NO_RESOLVE), ("DIRECT", LOOKUP)],
                "Proxy",
                "rule set 1",
            ),
            (
                vec![
                    ("DIRECT", NO_RESOLVE),
                    ("REJECT", NO_RESOLVE),
                    ("DIRECT", LOOKUP),
                ],
                "DIRECT",
                "rule set 2",
            ),
            (vec![("DIRECT", both.as_str())], "Proxy", "rule set 1"),
            // A PASS rule forces the lookup too.
            (
                vec![("DIRECT", NO_RESOLVE), ("PASS", LOOKUP)],
                "Proxy",
                "rule set 1",
            ),
            // The same target everywhere
            (vec![("Proxy", NO_RESOLVE), ("Proxy", LOOKUP)], "Proxy", ""),
            (vec![("DIRECT", both.as_str())], "DIRECT", ""),
            // No lookup, or one that Clash does before as well
            (vec![("DIRECT", NO_RESOLVE)], "Proxy", ""),
            (
                vec![("DIRECT", LOOKUP), ("REJECT", NO_RESOLVE)],
                "Proxy",
                "",
            ),
            // No rule at all
            (vec![("PASS", NO_RESOLVE), ("DIRECT", LOOKUP)], "Proxy", ""),
            // Only the built-in rules
            (vec![("DIRECT", LOOKUP)], "Proxy", ""),
        ] {
            // `strict-block` has one more built-in rule with `no-resolve`.
            let request = json!({"final_policy": last,
                                 "clash_options": {"ipv6_mode": "strict-block"}});
            let warnings = convert(request, &[ss("A")], &rules).unwrap().warnings;
            let expected = format!(
                "Xray may also apply the no-resolve address rules of these lists to domain names, \
                 so some sites may take another route than in Clash: {affected}."
            );
            let expected = (!affected.is_empty()).then_some(expected);
            assert_eq!(warnings, Vec::from_iter(expected), "{rules:?} {last}");
        }
    }

    #[test]
    fn test_rules_before_the_first_lookup_are_written_twice() {
        let rules = [
            ("Proxy", "DST-PORT,80\nIP-CIDR,198.51.100.0/24,no-resolve"),
            ("DIRECT", "SRC-PORT,7\nDOMAIN,a.com\nIP-CIDR,10.0.0.0/8"),
        ];
        let config = config(json!({}), &[ss("A")], &rules);
        assert_eq!(
            routes(&config)[3..],
            [
                "port=80 domain=[regexp:.] => A",
                "domain=[full:a.com] => DIRECT",
                "sourcePort=7 domain=[regexp:.] => DIRECT",
                "ip=[::1/128] => DIRECT",
                "port=3478,5349 => A",
                "network=udp port=19302 => A",
                "port=80 => A",
                "ip=[198.51.100.0/24] => A",
                "sourcePort=7 => DIRECT",
                "ip=[10.0.0.0/8] => DIRECT",
                "network=udp => REJECT",
                "network=tcp,udp => A",
            ]
        );
    }

    #[test]
    fn test_rule_entries() {
        let mut entries = RuleEntries {
            domain: vec!["a.com".into()],
            domain_suffix: vec!["b.com".into()],
            subdomain: vec!["c.com".into()],
            domain_keyword: vec!["d".into()],
            domain_regex: vec!["^e$".into()],
            ..Default::default()
        };
        assert_eq!(
            domain_conditions(&mut entries),
            [
                "full:a.com",
                "domain:b.com",
                r"regexp:\.c\.com$",
                "keyword:d",
                "regexp:^e$"
            ]
        );

        let rules = [
            ("DIRECT", "GEOIP,CN\nDOMAIN,a.com"),
            ("DIRECT", "# nothing"),
        ];
        let generated = convert(json!({}), &[ss("A")], &rules).unwrap();
        assert_eq!(
            generated.warnings,
            ["Left out 1 rule that Xray cannot use, from: rule set 1."]
        );

        let request = json!({
            "target": "v2ray",
            "rule_sets": [{"source": "geosite:google", "policy": "DIRECT"}],
        });
        let error = generate(&PipelineOutput {
            request: serde_json::from_value(request).unwrap(),
            nodes: vec![],
            compiled_rules: vec![],
            rule_set_contents: vec![],
            warnings: vec![],
        })
        .unwrap_err();
        assert!(error.to_string().contains("geosite:google"), "{error}");
    }

    #[test]
    fn test_groups() {
        let request = json!({"proxy_groups": [
            {"name": "Proxy", "type": "select"},
            {"name": "Auto", "type": "url-test", "url": "http://t/", "interval": 60},
            {"name": "LB", "type": "load-balance"},
            {"name": "One", "type": "fallback", "filter": "B"},
            {"name": "Outer", "type": "select", "policy_only": true, "extra_proxies": ["Inner", "A"]},
            {"name": "Inner", "type": "select", "policy_only": true, "extra_proxies": ["Auto"]},
            {"name": "Home", "type": "select", "policy_only": true, "extra_proxies": ["DIRECT", "A"]},
            {"name": "Block", "type": "select", "policy_only": true, "extra_proxies": ["REJECT"]},
            {"name": "Skip", "type": "select", "policy_only": true, "extra_proxies": ["PASS"]},
        ]});
        let policies = [
            "Proxy",
            "LB",
            "One",
            "Outer",
            "Home",
            "Block",
            "Skip",
            "A",
            "REJECT-DROP",
            "PASS",
        ];
        let lists: Vec<String> = (0..policies.len())
            .map(|i| format!("DOMAIN,{i}.com"))
            .collect();
        let rules: Vec<(&str, &str)> = policies
            .into_iter()
            .zip(lists.iter().map(String::as_str))
            .collect();
        let config = config(request, &[ss("A"), ss("B")], &rules);
        let sets: Vec<String> = routes(&config)
            .into_iter()
            .filter(|rule| rule.contains(".com"))
            .collect();
        assert_eq!(
            sets,
            [
                "domain=[full:0.com] => Proxy",
                "domain=[full:1.com] => LB",
                "domain=[full:2.com] => B",
                "domain=[full:3.com] => Auto",
                "domain=[full:4.com] => DIRECT",
                "domain=[full:5.com] => REJECT",
                "domain=[full:7.com] => A",
                "domain=[full:8.com] => REJECT",
            ]
        );
        assert_eq!(
            config["routing"]["balancers"],
            json!([
                {"tag": "Proxy", "selector": ["A", "B"], "strategy": {"type": "leastPing"}, "fallbackTag": "A"},
                {"tag": "LB", "selector": ["A", "B"], "strategy": {"type": "random"}, "fallbackTag": "A"},
                {"tag": "Auto", "selector": ["A", "B"], "strategy": {"type": "leastPing"}, "fallbackTag": "A"},
            ])
        );
        assert_eq!(config["observatory"]["probeURL"], "http://t/");
        assert_eq!(config["observatory"]["probeInterval"], "60s");
    }

    /// The target of each group, as the rule for a set with that policy has it
    fn group_targets(groups: &Value, nodes: &[Value]) -> Result<Vec<String>> {
        let names: Vec<&str> = groups
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["name"].as_str().unwrap())
            .collect();
        let lists: Vec<String> = (0..names.len())
            .map(|i| format!("DOMAIN,{i}.com"))
            .collect();
        let rules: Vec<(&str, &str)> = names
            .iter()
            .copied()
            .zip(lists.iter().map(String::as_str))
            .collect();
        let request = json!({"proxy_groups": groups, "final_policy": "DIRECT"});
        let generated = convert(request, nodes, &rules)?;
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        let routes = routes(&config);
        let target = |index: usize| {
            let rule = format!("domain=[full:{index}.com] => ");
            let found = routes.iter().find_map(|route| route.strip_prefix(&rule));
            found.unwrap_or("PASS").to_string()
        };
        Ok((0..names.len()).map(target).collect())
    }

    #[test]
    fn test_groups_follow_their_default() {
        let nodes = [ss("HK 1"), ss("HK 2")];
        let auto = json!({"name": "Auto", "type": "url-test"});
        let blocking = json!({"name": "B", "type": "select", "policy_only": true,
                              "extra_proxies": ["REJECT-DROP", "HK 1"]});
        for (kind, members, target) in [
            // The filter matches nothing, so these are all the members.
            ("select", json!(["REJECT", "HK 1"]), "REJECT"),
            ("select", json!(["DIRECT", "HK 1", "HK 2"]), "DIRECT"),
            ("select", json!(["PASS", "HK 1"]), "PASS"),
            ("select", json!(["B", "HK 1"]), "REJECT"),
            ("select", json!(["HK 1", "REJECT"]), "HK 1"),
            ("select", json!(["HK 1", "DIRECT", "HK 2"]), "Ads"),
            ("fallback", json!(["REJECT", "HK 1"]), "HK 1"),
            ("fallback", json!(["B", "PASS", "HK 1", "HK 2"]), "Ads"),
            ("fallback", json!(["REJECT", "DIRECT", "HK 1"]), "DIRECT"),
            (
                "url-test",
                json!(["REJECT", "DIRECT", "HK 1", "HK 2"]),
                "Ads",
            ),
            ("load-balance", json!(["B", "HK 1"]), "HK 1"),
            ("url-test", json!(["REJECT", "B"]), "REJECT"),
            ("url-test", json!(["REJECT", "DIRECT"]), "DIRECT"),
        ] {
            for policy_only in [false, true] {
                let ads = json!({"name": "Ads", "type": kind, "filter": "US",
                                 "policy_only": policy_only, "extra_proxies": members});
                // A select group lists the ordinary groups too, so there is none here.
                let groups = json!([blocking, ads]);
                let targets = group_targets(&groups, &nodes).unwrap();
                assert_eq!(targets, ["REJECT", target], "{ads}");
            }
        }

        // The reviewer's input
        let ads = json!({"name": "Ads", "type": "select", "filter": "US",
                         "extra_proxies": ["REJECT", "HK 1"]});
        let proxy = json!({"name": "Proxy", "type": "select", "policy_only": true,
                           "extra_proxies": ["HK 1"]});
        let targets = group_targets(&json!([ads, proxy]), &nodes).unwrap();
        assert_eq!(targets, ["REJECT", "HK 1"]);
        // With an ordinary group, that is the first member and the default.
        let targets = group_targets(&json!([auto, ads]), &nodes).unwrap();
        assert_eq!(targets, ["Auto", "Auto"]);
    }

    /// What a group of the Clash config leads to: a built-in policy, `node`, or `skipped` for a node that
    /// Xray cannot use. None for a loop, and where the result depends on what replaces a skipped node.
    fn clash_default(groups: &Value, usable: &[&str], name: &str, path: &[&str]) -> Option<String> {
        if ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].contains(&name) {
            return Some(name.trim_end_matches("-DROP").into());
        }
        let Some(group) = groups
            .as_array()?
            .iter()
            .find(|group| group["name"] == name)
        else {
            let skipped = name.starts_with("skipped");
            return Some(if skipped { "skipped" } else { "node" }.into());
        };
        if path.contains(&name) {
            return None;
        }
        let path = [path, &[name]].concat();
        let members = group["proxies"].as_array()?.iter();
        let members: Vec<&str> = members.map(|member| member.as_str().unwrap()).collect();
        let tested = group["type"] != "select";
        if tested && group["type"] != "fallback" && members.iter().any(|m| usable.contains(m)) {
            return Some("node".into());
        }
        let first = clash_default(groups, usable, members[0], &path)?;
        if !tested || !["REJECT", "PASS"].contains(&first.as_str()) {
            return Some(first);
        }
        for member in &members[1..] {
            match clash_default(groups, usable, member, &path)?.as_str() {
                "REJECT" | "PASS" => {}
                "skipped" => return None,
                result => return Some(result.into()),
            }
        }
        Some(first)
    }

    /// Numbers below the given one, by xorshift, so that a failure can be repeated
    fn random(mut state: u64) -> impl FnMut(usize) -> usize {
        move |n| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % n
        }
    }

    #[test]
    fn test_random_groups_lead_where_they_do_in_clash() {
        let mut below = random(7);
        const USABLE: [&str; 3] = ["n1", "n2", "m1"];
        const OTHERS: [&str; 6] = [
            "skipped1",
            "skipped2",
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
        ];
        const NAMES: [&str; 5] = ["Proxy", "A", "B", "C", "D"];
        const KINDS: [&str; 6] = [
            "select",
            "select",
            "select",
            "url-test",
            "fallback",
            "load-balance",
        ];
        let ssr = |name: &str| json!({"name": name, "type": "ssr", "server": "s", "port": 1});
        let nodes: Vec<Value> = USABLE
            .iter()
            .map(|name| ss(name))
            .chain(OTHERS[..2].iter().map(|name| ssr(name)))
            .collect();
        let filters = [None, Some("n"), Some("-"), Some("-"), Some("skipped")];
        let mut compared: HashMap<String, usize> = HashMap::new();
        for round in 0..1_500 {
            let names = &NAMES[..1 + below(NAMES.len())];
            let pool = [&USABLE[..], &OTHERS[..], names].concat();
            let groups: Vec<Value> = names
                .iter()
                .map(|name| {
                    let extras: Vec<&str> =
                        (0..below(5)).map(|_| pool[below(pool.len())]).collect();
                    json!({
                        "name": name,
                        "type": KINDS[below(KINDS.len())],
                        "filter": filters[below(filters.len())],
                        "policy_only": below(3) == 0,
                        "extra_proxies": extras,
                    })
                })
                .collect();
            let groups = Value::from(groups);
            let Ok(targets) = group_targets(&groups, &nodes) else {
                continue;
            };

            let clash = crate::pipeline::convert(crate::pipeline::PipelineInput {
                request: serde_json::from_value(json!({"proxy_groups": groups})).unwrap(),
                subscription_contents: vec![
                    json!({"proxies": USABLE.iter().chain(&OTHERS[..2]).map(|n| ss(n)).collect::<Vec<_>>()})
                        .to_string(),
                ],
                rule_set_contents: vec![],
            })
            .unwrap();
            let clash: Value = serde_yaml::from_str(&clash).unwrap();
            for (name, target) in names.iter().zip(targets) {
                let Some(expected) = clash_default(&clash["proxy-groups"], &USABLE, name, &[])
                else {
                    continue;
                };
                // The default was a node, so its replacement has to be one.
                let expected = expected.replace("skipped", "node");
                let found = match target.as_str() {
                    "DIRECT" | "REJECT" | "PASS" => target.as_str(),
                    _ => "node",
                };
                assert_eq!(
                    found, expected,
                    "round {round}, {name}: {target} in {groups}"
                );
                *compared.entry(expected).or_default() += 1;
            }
        }
        for result in ["node", "DIRECT", "REJECT", "PASS"] {
            assert!(
                compared.get(result).is_some_and(|n| *n >= 50),
                "{compared:?}"
            );
        }
    }

    #[test]
    fn test_balancers_never_pick_other_nodes() {
        let request = json!({"proxy_groups": [
            {"name": "Proxy", "type": "select"},
            {"name": "Some", "type": "url-test", "policy_only": true,
             "extra_proxies": ["HK", "HK 2 b", "D", "JP"]},
        ]});
        let nodes = [
            "HK", "HK 2", "HK 2 b", "D", "JP", "HK ·x", "DIRECT", "DIRECT-2",
        ]
        .map(ss);
        let config = config(request, &nodes, &[("Some", "DOMAIN,a.com")]);
        let tags: Vec<&str> = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|outbound| outbound["tag"].as_str().unwrap())
            .collect();
        assert_eq!(
            tags,
            [
                "HK •", "HK 2", "HK 2 b", "D •", "JP", "HK ·x", "DIRECT-3", "DIRECT-2", "DIRECT",
                "REJECT", "dns-out"
            ]
        );

        // No other node is in the way here, so the names stay.
        let config = self::config(json!({}), &["HK", "HK 2"].map(ss), &[]);
        assert_eq!(
            config["routing"]["balancers"][0]["selector"],
            json!(["HK", "HK 2"])
        );
    }

    /// Converts nodes with these names and a balancer for each group, and checks the result the way Xray
    /// reads it. Returns the tags of the nodes.
    fn check_balancers(names: &[&str], groups: &[Vec<&str>]) -> Vec<String> {
        let server = |index: usize| format!("192.0.{}.{}", index / 256, index % 256);
        let nodes: Vec<Value> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let mut node = ss(name);
                node["server"] = server(index).into();
                node
            })
            .collect();
        let group_names: Vec<String> = (0..groups.len()).map(|i| format!("group {i}")).collect();
        let requested = group_names.iter().zip(groups).map(|(name, members)| {
            json!({"name": name, "type": "url-test", "policy_only": true, "extra_proxies": members})
        });
        let request = json!({"proxy_groups": requested.collect::<Vec<_>>(),
                             "final_policy": "DIRECT"});
        let rules: Vec<(&str, &str)> = group_names
            .iter()
            .map(|name| (name.as_str(), "DOMAIN,a.com"))
            .collect();
        let config = config(request, &nodes, &rules);

        // (tag, name); the built-in outbounds have no name
        let outbounds: Vec<(&str, Option<&str>)> = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|outbound| {
                let found = (0..names.len())
                    .find(|&index| outbound["settings"]["address"] == server(index).as_str());
                (
                    outbound["tag"].as_str().unwrap(),
                    found.map(|index| names[index]),
                )
            })
            .collect();
        let unique: HashSet<&str> = outbounds.iter().map(|outbound| outbound.0).collect();
        assert_eq!(unique.len(), names.len() + 3, "{outbounds:?}");
        let picked = |selector: &Value| -> HashSet<Option<&str>> {
            let selector: Vec<&str> = selector
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect();
            outbounds
                .iter()
                .filter(|(tag, _)| selector.iter().any(|start| tag.starts_with(start)))
                .map(|(_, name)| *name)
                .collect()
        };
        fn nodes_of<'a>(names: &[&'a str]) -> HashSet<Option<&'a str>> {
            names.iter().copied().map(Some).collect()
        }
        for (index, group) in groups.iter().enumerate() {
            let balancers = config["routing"]["balancers"].as_array().unwrap();
            let balancer = balancers
                .iter()
                .find(|b| b["tag"] == group_names[index].as_str())
                .unwrap();
            assert_eq!(
                picked(&balancer["selector"]),
                nodes_of(group),
                "{balancer} {outbounds:?}"
            );
        }
        let observed = picked(&config["observatory"]["subjectSelector"]);
        assert_eq!(observed, nodes_of(&groups.concat()), "{outbounds:?}");

        names
            .iter()
            .map(|name| {
                let (tag, _) = outbounds
                    .iter()
                    .find(|outbound| outbound.1 == Some(name))
                    .unwrap();
                let built_in = BUILT_IN.contains(name);
                let catches_other =
                    groups
                        .iter()
                        .filter(|group| group.contains(name))
                        .any(|group| {
                            let mut others = names.iter().chain(&BUILT_IN);
                            others.any(|other| other.starts_with(name) && !group.contains(other))
                        });
                assert_eq!(
                    tag == name,
                    !catches_other && !built_in,
                    "{name:?} is {tag:?}"
                );
                tag.to_string()
            })
            .collect()
    }

    #[test]
    fn test_several_balancers_never_pick_other_nodes() {
        for (names, groups, tags) in [
            // `HK ` is the start of what `HK` was renamed to.
            (
                vec!["HK", "HK ", "US"],
                vec![vec!["HK", "US"], vec!["HK ", "US"]],
                vec!["HK·", "HK ", "US"],
            ),
            (
                vec!["A", "A ", "A ·", "A ··", "US"],
                vec![
                    vec!["A", "US"],
                    vec!["A ", "US"],
                    vec!["A ·", "US"],
                    vec!["A ··", "US"],
                ],
                vec!["A•", "A •", "A ·•", "A ··", "US"],
            ),
            (
                vec!["A", "A ·", "A •", "A ◦", "US"],
                vec![vec!["A", "US"], vec!["A ·", "US"]],
                vec!["A ◧", "A ·", "A •", "A ◦", "US"],
            ),
            (
                vec!["HK", "HK 2", "D", "dns-out", "dns-out-2", "US"],
                vec![vec!["HK", "US"], vec!["HK", "HK 2"], vec!["D", "dns-out"]],
                vec!["HK ·", "HK 2", "D ·", "dns-out-3", "dns-out-2", "US"],
            ),
        ] {
            assert_eq!(check_balancers(&names, &groups), tags);
            // The order does not matter.
            let reversed: Vec<_> = groups.into_iter().rev().collect();
            assert_eq!(check_balancers(&names, &reversed), tags);
        }
    }

    #[test]
    fn test_random_balancers_never_pick_other_nodes() {
        let mut below = random(11);
        const PIECES: [&str; 9] = ["A", "A", "B", " ", " ", "·", "•", "-2", "DIRECT"];
        let mut renamed = 0;
        for _ in 0..1_500 {
            let mut names: Vec<String> = (0..3 + below(7))
                .map(|_| {
                    (0..1 + below(4))
                        .map(|_| PIECES[below(PIECES.len())])
                        .collect()
                })
                .collect();
            names.sort();
            names.dedup();
            // The plan reads it as the policy.
            names.retain(|name| name != DIRECT);
            if names.len() < 2 {
                continue;
            }
            let rotation = below(names.len());
            names.rotate_left(rotation);
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let groups: Vec<Vec<&str>> = (0..1 + below(4))
                .map(|_| {
                    let mut left = names.clone();
                    (0..2 + below(names.len() - 1))
                        .map(|_| left.remove(below(left.len())))
                        .collect()
                })
                .collect();
            let tags = check_balancers(&names, &groups);
            renamed += names
                .iter()
                .zip(&tags)
                .filter(|(name, tag)| name != tag)
                .count();
            let reversed: Vec<_> = groups.into_iter().rev().collect();
            assert_eq!(check_balancers(&names, &reversed), tags);
        }
        assert!(renamed > 300, "{renamed}");
    }

    #[test]
    fn test_dns_servers_follow_the_rules() {
        let options = json!({"dns": {
            "nameserver": ["https://p1/q#Proxy", "https://p2/q#Proxy&h3=true", "https://p3/q#Proxy"],
            "direct_nameserver": ["tls://d1.example:853", "192.0.2.53"],
            "proxy_server_nameserver": ["192.0.2.54:5353#Proxy"],
            "default_nameserver": ["192.0.2.55", "tls://not-an-address"],
        }});
        let mut node = ss("A");
        node["server"] = "Node.example".into();
        let rules = [
            ("Proxy", "DOMAIN,p.com"),
            ("REJECT", "DOMAIN,r.com"),
            ("DIRECT", "DOMAIN,d.com"),
            ("PASS", "DOMAIN,pass.com"),
            ("Proxy", "IP-CIDR,10.0.0.0/8"),
            ("DIRECT", "DOMAIN,e.com"),
            ("Proxy", "DOMAIN,last.com"),
        ];
        let request = json!({"clash_options": {"dns": options["dns"]}});
        let generated = convert(request.clone(), &[node.clone()], &rules).unwrap();
        assert_eq!(
            generated.warnings,
            [
                "Xray has no DNS over TLS or QUIC, so 2 DNS servers will be asked over HTTPS instead."
            ]
        );
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        assert_eq!(
            dns_servers(&config),
            [
                "192.0.2.55 [full:d1.example]!",
                "192.0.2.54 [full:node.example]!",
                "https://p1/q [full:p.com,full:r.com]",
                "https://p2/q [full:p.com,full:r.com]!",
                "https://d1.example/dns-query [full:d.com]!",
                "https://p1/q [full:pass.com]",
                "https://p2/q [full:pass.com]!",
                "https://d1.example/dns-query [full:e.com]!",
                "https://p1/q",
                "https://p2/q",
                "https://p3/q",
            ]
        );
        assert_eq!(config["dns"]["servers"][1]["port"], 5353);
        let rules_json = config["routing"]["rules"].as_array().unwrap();
        let first: Vec<String> = rules_json.iter().take(3).map(route).collect();
        assert_eq!(
            first,
            [
                "inboundTag=[dns-DIRECT] => DIRECT",
                "inboundTag=[node-dns-1] => A",
                "port=53 => dns-out"
            ]
        );

        let mut request = request;
        request["final_policy"] = "DIRECT".into();
        let config = self::config(request, &[ss("A")], &rules[..3]);
        assert_eq!(
            dns_servers(&config)[1..],
            [
                "https://p1/q [full:p.com,full:r.com]",
                "https://p2/q [full:p.com,full:r.com]!",
                "https://d1.example/dns-query",
                "192.0.2.53",
            ]
        );
    }

    #[test]
    fn test_pass_sets_use_the_proxied_resolver() {
        let request = json!({
            "proxy_groups": [
                {"name": "Proxy", "type": "select"},
                {"name": "Maybe", "type": "select", "policy_only": true,
                 "extra_proxies": ["PASS", "DIRECT"]},
            ],
            "clash_options": {"dns": {
                "nameserver": ["https://p/q#Proxy"], "direct_nameserver": ["192.0.2.53"],
            }},
        });
        let rules = [
            ("PASS", "DOMAIN,pass.test"),
            ("Maybe", "DOMAIN,maybe.test"),
            ("DIRECT", "DOMAIN,d.test"),
        ];
        let servers = [
            "https://p/q [full:pass.test,full:maybe.test]!",
            "192.0.2.53 [full:d.test]!",
            "https://p/q",
        ];
        let config = config(request.clone(), &[ss("A")], &rules);
        assert_eq!(dns_servers(&config), servers);
        assert!(
            !routes(&config)
                .iter()
                .any(|rule| rule.contains("pass.test"))
        );

        // As the final policy it means DIRECT.
        let mut request = request;
        request["final_policy"] = "PASS".into();
        let config = self::config(request, &[ss("A")], &rules);
        assert_eq!(dns_servers(&config), [servers[0], "192.0.2.53"]);
        assert_eq!(routes(&config).last().unwrap(), "network=tcp,udp => DIRECT");
    }

    #[test]
    fn test_stun_group_that_passes() {
        let groups = json!([
            {"name": "Proxy", "type": "select"},
            {"name": "STUN", "type": "select", "policy_only": true, "extra_proxies": ["PASS", "Proxy"]},
        ]);
        let config = config(json!({"proxy_groups": groups}), &[ss("A")], &[]);
        assert_eq!(
            routes(&config)[..3],
            [
                "network=udp port=3478,5349 domain=[regexp:.] => REJECT",
                "network=udp port=19302 domain=[regexp:.] => REJECT",
                "network=udp domain=[keyword:stun,keyword:turn] => REJECT",
            ]
        );
    }

    #[test]
    fn test_name_server_through_pass_is_blocked() {
        let options = json!({"dns": {"nameserver": ["https://p/q#PASS"]}});
        let config = config(json!({"clash_options": options}), &[ss("A")], &[]);
        let rule = &config["routing"]["rules"][0];
        assert_eq!(route(rule), "inboundTag=[dns-REJECT] => REJECT");
    }

    #[test]
    fn test_ipv6_switched_off() {
        for mode in ["rule-based", "strict-block", "unrestricted"] {
            let request = json!({"clash_options": {"ipv6": false, "ipv6_mode": mode}});
            let config = config(request, &[ss("A")], &[]);
            assert_eq!(config["dns"]["queryStrategy"], "UseIPv4", "{mode}");
            let sockopt = &outbound(&config, DIRECT)["streamSettings"]["sockopt"];
            assert_eq!(sockopt["domainStrategy"], "ForceIPv4", "{mode}");
        }
    }

    #[test]
    fn test_how_nodes_are_dialled_in_ipv6_modes() {
        let node = |name: &str, server: &str, dialer: Option<&str>| {
            let mut node = ss(name);
            node["server"] = server.into();
            if let Some(dialer) = dialer {
                node["dialer-proxy"] = dialer.into();
            }
            node
        };
        let nodes = [
            node("name", "a.example", None),
            node("direct", "b.example", Some("DIRECT")),
            node("dialing", "c.example", Some("name")),
            node("v6", "2001:db8::1", None),
            node("v4", "192.0.2.1", None),
        ];
        for (options, strategy) in [
            (json!({}), "UseIP"),
            (json!({"ipv6_mode": "unrestricted"}), "UseIP"),
            (json!({"ipv6_mode": "strict-block"}), "ForceIPv4"),
            (json!({"ipv6": false}), "ForceIPv4"),
        ] {
            let config = config(json!({"clash_options": options}), &nodes, &[]);
            let sockopt = |tag| outbound(&config, tag)["streamSettings"]["sockopt"].clone();
            let by_name = json!({"domainStrategy": strategy, "happyEyeballs": {"tryDelayMs": 300}});
            for tag in ["name", "direct", DIRECT] {
                assert_eq!(sockopt(tag), by_name, "{tag} {options}");
            }
            // The other end looks this name up.
            assert_eq!(sockopt("dialing"), json!({"dialerProxy": "name"}));
            // Clash dials such a node in `strict-block` too.
            for tag in ["v6", "v4"] {
                assert_eq!(outbound(&config, tag).get("streamSettings"), None);
            }
            let for_nodes = &dns_servers(&config)[0];
            assert!(
                for_nodes.ends_with(" [full:a.example,full:b.example]"),
                "{for_nodes}"
            );
        }
    }

    #[test]
    fn test_dns_switched_off() {
        for (options, query) in [
            (json!({}), "UseIP"),
            (json!({"ipv6_mode": "unrestricted"}), "UseIP"),
            (json!({"ipv6_mode": "strict-block"}), "UseIPv4"),
            (json!({"ipv6": false}), "UseIPv4"),
        ] {
            let mut options = options;
            // None of the other fields counts.
            options["dns"] = json!({"enable": false, "ipv6": false, "nameserver": ["tls://x#Proxy"],
                                    "direct_nameserver": ["dhcp://en0"]});
            let mut node = ss("A");
            node["server"] = "a.example".into();
            let rules = [("DIRECT", "DOMAIN,d.com\nIP-CIDR,10.0.0.0/8")];
            let request = json!({"clash_options": options});
            let generated = convert(request, &[node], &rules).unwrap();
            assert_eq!(generated.warnings, [""; 0]);
            let config: Value = serde_json::from_str(&generated.body).unwrap();
            assert_eq!(
                config["dns"],
                json!({"queryStrategy": query, "servers": [{"address": "localhost"}]})
            );
            let rules: Vec<String> = config["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(route)
                .collect();
            assert_eq!(rules[0], "port=3478,5349 domain=[regexp:.] => A");
            assert!(
                !rules.iter().any(|rule| rule.contains(DNS_OUT)),
                "{rules:?}"
            );
        }
    }

    #[test]
    fn test_unknown_name_server_policy_uses_the_primary_group() {
        let servers = [
            "https://p/q#nobody",
            "https://r/q#RULES",
            "https://o/q#Proxy&h3=true",
        ];
        let request = json!({"clash_options": {"dns": {"nameserver": servers}}});
        let config = config(request, &[ss("A"), ss("B")], &[]);
        let rule = &config["routing"]["rules"][0];
        assert_eq!(route(rule), "inboundTag=[dns-Proxy] => Proxy");
        for server in config["dns"]["servers"].as_array().unwrap() {
            assert_eq!(server["tag"], "dns-Proxy");
        }
    }

    #[test]
    fn test_old_vmess_warning() {
        let vmess = |name: &str, id: Value| {
            json!({"name": name, "type": "vmess", "server": "192.0.2.1", "port": 1, "uuid": UUID,
                   "alterId": id})
        };
        let nodes = [
            vmess("old", json!(64)),
            vmess("text", json!("2")),
            vmess("new", json!(0)),
        ];
        assert_eq!(
            convert(json!({}), &nodes, &[]).unwrap().warnings,
            ["Xray has no VMess with alterId above 0, so old servers may not answer: old, text."]
        );
    }

    #[test]
    fn test_dialer_proxy_with_built_in_policies() {
        for (policy, usable) in [
            ("PASS", false),
            ("DIRECT", true),
            ("direct", true),
            ("REJECT", false),
            ("REJECT-DROP", false),
            ("COMPATIBLE", false),
            ("GLOBAL", false),
        ] {
            let mut node = ss("N");
            node["dialer-proxy"] = policy.into();
            let config = config(json!({}), &[node, ss("A")], &[]);
            let outbounds = config["outbounds"].as_array().unwrap();
            let found = outbounds.iter().find(|outbound| outbound["tag"] == "N");
            assert_eq!(found.is_some(), usable, "{policy}");
            assert!(found.is_none_or(|node| node.get("streamSettings").is_none()));
        }
    }

    #[test]
    fn test_ipv4_mapped_ranges() {
        let list = "IP-CIDR6,::ffff:1.2.3.0/120\nIP-CIDR6,::ffff:1.2.3.4/96\nIP-CIDR,10.0.0.0/8";
        let config = config(json!({}), &[ss("A")], &[("DIRECT", list)]);
        let routes = routes(&config);
        assert!(routes.iter().any(|rule| rule.contains("10.0.0.0/8")));
        assert!(
            !routes.iter().any(|rule| rule.contains("ffff")),
            "{routes:?}"
        );
    }

    #[test]
    fn test_default_dns_servers_need_no_warning() {
        let generated = convert(json!({}), &[ss("A")], &[("DIRECT", "DOMAIN,d.com")]).unwrap();
        assert_eq!(generated.warnings, [""; 0]);
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        assert_eq!(
            dns_servers(&config)[..3],
            [
                "https://223.5.5.5/dns-query [full:d.com]!",
                "https://1.1.1.1/dns-query",
                "https://1.0.0.1/dns-query",
            ]
        );
    }

    #[test]
    fn test_skipped_nodes() {
        let mut dialing = ss("dialing");
        dialing["dialer-proxy"] = "hy".into();
        let mut second = ss("second");
        second["dialer-proxy"] = "dialing".into();
        let hy =
            json!({"name": "hy", "type": "hysteria2", "server": "h", "port": 1, "password": "p"});
        let request = json!({
            "proxy_groups": [
                {"name": "Proxy", "type": "select"},
                {"name": "Hy", "type": "url-test", "filter": "hy"},
            ],
            "tailscale_outbounds": [{"name": "home"}],
        });
        let nodes = [hy.clone(), dialing, second, ss("A")];
        let rules = [("Hy", "DOMAIN,a.com"), ("hy", "DOMAIN,b.com")];
        let generated = convert(request, &nodes, &rules).unwrap();
        let skipped = "Skipped 4 nodes that Xray cannot use: hy (hysteria2), home (tailscale), \
                       dialing (dialer-proxy), second (dialer-proxy).";
        assert!(
            generated.warnings.iter().any(|w| w == skipped),
            "{:?}",
            generated.warnings
        );
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        let routes = routes(&config);
        for rule in ["domain=[full:a.com] => A", "domain=[full:b.com] => A"] {
            assert!(routes.iter().any(|r| r == rule), "{routes:?}");
        }

        let error = convert(json!({}), &[hy], &[]).unwrap_err();
        assert!(
            matches!(error, SsconvError::InvalidSubscription(_)),
            "{error}"
        );
        assert!(error.to_string().contains("hy (hysteria2)"), "{error}");
    }

    #[test]
    fn test_chains_of_unusable_dialers() {
        let dialing = |name: &str, dialer: &str| {
            let mut node = ss(name);
            node["dialer-proxy"] = dialer.into();
            node
        };
        let request = json!({"proxy_groups": [
            {"name": "Proxy", "type": "select"},
            {"name": "One", "type": "url-test", "policy_only": true, "extra_proxies": ["n9"]},
        ]});
        // `via` has another way once the only node of its group is gone.
        let mut nodes = vec![dialing("via", "One"), dialing("after via", "via"), ss("A")];
        nodes.extend((0..100).map(|i| dialing(&format!("n{i}"), &format!("n{}", i + 1))));
        let generated = convert(request, &nodes, &[]).unwrap();
        // In the order of the nodes, so one round found them all.
        let skipped =
            "Skipped 100 nodes that Xray cannot use: n0 (dialer-proxy), n1 (dialer-proxy), ";
        assert!(
            generated.warnings.iter().any(|w| w.starts_with(skipped)),
            "{:?}",
            generated.warnings
        );
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        for (tag, dialer) in [("via", "A"), ("after via", "via")] {
            let sockopt = &outbound(&config, tag)["streamSettings"]["sockopt"];
            assert_eq!(*sockopt, json!({"dialerProxy": dialer}));
        }
    }

    /// What `firsts_in_loops` stands for: in turn, each node that still leads into a loop has to go.
    fn in_loops_by_trying(dialers: &[Dialer]) -> Vec<usize> {
        let mut dialers = dialers.to_vec();
        for start in 0..dialers.len() {
            let mut at = start;
            for _ in 0..=dialers.len() {
                let Dialer::Node(next) = dialers[at] else {
                    break;
                };
                at = next;
            }
            if matches!(dialers[at], Dialer::Node(_)) {
                dialers[start] = Dialer::Unusable;
            }
        }
        (0..dialers.len())
            .filter(|&index| dialers[index] == Dialer::Unusable)
            .collect()
    }

    #[test]
    fn test_loops_of_dialers() {
        let mut below = random(5);
        let mut several = 0;
        for _ in 0..20_000 {
            let count = 1 + below(9);
            let dialers: Vec<Dialer> = (0..count)
                .map(|_| match below(count + 1) {
                    0 => Dialer::None,
                    _ => Dialer::Node(below(count)),
                })
                .collect();
            let firsts = firsts_in_loops(&dialers);
            let found: Vec<usize> = (0..count)
                .filter(|&index| firsts[index] == Some(index))
                .collect();
            assert_eq!(found, in_loops_by_trying(&dialers), "{dialers:?}");
            several += usize::from(found.len() > 1);
        }
        assert!(several > 1_000, "{several}");
    }

    /// When every node went through the rest of the chain, or of the group, by itself, each of these took
    /// more than 20 times as long as the nodes without dialers.
    #[test]
    fn test_many_dialers() {
        const COUNT: usize = 5_000;
        let convert = |dialer: &dyn Fn(usize) -> Option<String>| {
            let mut nodes: Vec<Value> = (0..COUNT)
                .map(|index| {
                    let mut node = ss(&format!("n{index}"));
                    if let Some(dialer) = dialer(index) {
                        node["dialer-proxy"] = dialer.into();
                    }
                    node
                })
                .collect();
            nodes.push(ss("last"));
            let started = std::time::Instant::now();
            let generated = convert(json!({}), &nodes, &[]).unwrap();
            let time = started.elapsed();
            let dialing = generated.body.matches("dialerProxy").count();
            (time, dialing, generated.warnings.concat())
        };
        let (plain, ..) = convert(&|_| None);

        // The chain ends well, nowhere, at its start and in its middle. Or they all use the same group.
        for end in ["last", "nothing", "n0", "n2500", "Proxy"] {
            let (time, dialing, warnings) = convert(&|index| match index + 1 {
                _ if end == "Proxy" => Some(end.into()),
                COUNT => Some(end.into()),
                next => Some(format!("n{next}")),
            });
            if ["last", "Proxy"].contains(&end) {
                assert_eq!((dialing, warnings.as_str()), (COUNT, ""), "{end}");
            } else {
                assert_eq!(dialing, 0, "{end}");
                assert!(warnings.starts_with("Skipped 5000 nodes"), "{warnings}");
            }
            assert!(
                time < 15 * plain,
                "{end}: {time:?}, without dialers {plain:?}"
            );
        }
    }

    #[test]
    fn test_dialer_proxy() {
        let mut through_node = ss("N");
        through_node["dialer-proxy"] = "A".into();
        let mut through_group = ss("G");
        through_group["dialer-proxy"] = "Proxy".into();
        through_group["server"] = "g.example".into();
        let mut looped = ss("L");
        looped["dialer-proxy"] = "L".into();
        let nodes = [through_node, through_group, looped, ss("A")];
        let generated = convert(json!({}), &nodes, &[]).unwrap();
        assert_eq!(
            generated.warnings,
            ["Skipped 1 node that Xray cannot use: L (dialer-proxy)."]
        );
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        for tag in ["N", "G"] {
            let sockopt = &outbound(&config, tag)["streamSettings"]["sockopt"];
            assert_eq!(*sockopt, json!({"dialerProxy": "A"}));
        }
        assert_eq!(outbound(&config, "A").get("streamSettings"), None);
        // Resolved at the other end of the dialer
        assert!(
            dns_servers(&config)
                .iter()
                .all(|server| !server.contains("g.example"))
        );
    }

    fn stream(node: Value) -> Value {
        translate(&yaml(&node)).unwrap().stream.into()
    }

    /// `target/v6/probe/xrmatrix.py` compares a longer list with both Xray versions.
    #[test]
    fn test_vless_encryption() {
        let mlkem = |bytes: [u8; 3]| {
            let key = [bytes.repeat(384), vec![255; 32]].concat();
            BASE64_URL.encode(key).trim_end_matches('=').to_string()
        };
        let largest = mlkem([0x00, 0x0d, 0xd0]); // 3328 twice
        let accepted = [
            KEY.to_string(),
            format!("{KEY}.{largest}"),
            format!("{largest}.{KEY}"),
            format!(".{KEY}"),
            format!("100-35-35.{KEY}"),
            format!("100-111-1111.75-0-111.50-0-3333.{KEY}"),
            format!("+100-035-36-ignored.{KEY}"),
            format!("100-60000-35.0-99999-99999.0-0-5553.{KEY}"),
            // Go does not look at the last two bits, and skips line breaks.
            KEY.replace("Aw", "Ax"),
            format!("{KEY}\n"),
        ];
        let refused = [
            String::new(),
            "100-35-35".into(),
            format!("{KEY}="),
            format!("{KEY}A"),
            format!("{KEY}."),
            format!("{KEY}.100-35-35.{KEY}"),
            format!("..{KEY}"),
            format!("99-35-35.{KEY}"),
            format!("100-34-35.{KEY}"),
            format!("100-35-34.{KEY}"),
            format!("100-35.{KEY}"),
            format!("100-35-x.{KEY}"),
            format!("100-35--1.{KEY}"),
            format!("100-35-35.0-0.{KEY}"),
            format!("100-35-35.{KEY}.{}", &KEY[..42]),
            format!("100-60000-35.0-0-0.0-0-5554.{KEY}"),
            mlkem([0x01, 0x0d, 0x00]),
            mlkem([0x00, 0x10, 0xd0]),
        ];
        for (rest, reason) in accepted.iter().map(|rest| (rest, "")).chain(
            refused
                .iter()
                .map(|rest| (rest, "invalid VLESS encryption")),
        ) {
            let encryption = format!("mlkem768x25519plus.xorpub.1rtt.{rest}");
            let node = vless(json!({"tls": false, "encryption": encryption}));
            match translate(&yaml(&node)) {
                Ok(node) => {
                    assert_eq!("", reason, "{encryption}");
                    assert_eq!(node.settings["encryption"], encryption);
                }
                Err(error) => assert_eq!(error, reason, "{encryption}"),
            }
        }
        for start in [
            "mlkem768x25519plus.native.600s",
            "mlkem768x25519plus.Native.0rtt",
            "x.native.0rtt",
        ] {
            assert!(
                !valid_vless_encryption(&format!("{start}.{KEY}")),
                "{start}"
            );
        }
    }

    #[test]
    fn test_keys_as_go_reads_them() {
        for key in [
            format!("{KEY}="),
            format!("{KEY}=="),
            KEY.replace("Aw", "Ax"),
        ] {
            let node = vless(json!({"reality-opts": {"public-key": key}}));
            let written = &stream(node)["realitySettings"]["publicKey"];
            assert_eq!(*written, key.trim_end_matches('='));
        }
        // The last four bits are not zero.
        let key = "MDEyMzQ1Njc4OWFiY2RlZn==";
        let node = json!({"type": "ss", "server": "s", "port": 1, "password": key,
                          "cipher": "2022-blake3-aes-128-gcm"});
        assert_eq!(translate(&yaml(&node)).unwrap().settings["password"], key);
    }

    #[test]
    fn test_rule_urls_stay_out_of_the_result() {
        let source = "https://user:hunter2@example.com/SECRET/r.list?token=SECRET#SECRET";
        let list = "DOMAIN,a.com\nIP-CIDR,10.0.0.0/8,no-resolve\nIP-CIDR,10.0.0.0/8\nbad";
        for (inline, policy) in [(true, "DIRECT"), (false, "ssr"), (false, "nobody")] {
            let rule_set = json!({"source": source, "policy": policy, "behavior": "classical",
                                  "inline": inline});
            let request: ConversionRequest = serde_json::from_value(json!({
                "target": "v2ray", "final_policy": "Proxy", "rule_sets": [rule_set],
                "proxy_groups": [{"name": "Proxy", "type": "select"}],
            }))
            .unwrap();
            for content in [Some(list), None] {
                let sets = request.rule_sets.iter().cloned();
                let result = generate(&PipelineOutput {
                    request: request.clone(),
                    nodes: [ss("A"), json!({"name": "ssr", "type": "ssr"})]
                        .iter()
                        .map(|node| ProxyNode {
                            name: node["name"].as_str().unwrap().into(),
                            protocol: ProxyProtocol::Raw { value: yaml(node) },
                            full: None,
                        })
                        .collect(),
                    compiled_rules: vec![],
                    rule_set_contents: sets.zip(content.map(String::from)).collect(),
                    warnings: vec![],
                });
                let all = match result {
                    Ok(generated) => {
                        assert!(content.is_some() && generated.warnings.len() >= 2);
                        generated.body + &generated.warnings.concat()
                    }
                    Err(error) => error.to_string(),
                };
                for part in ["SECRET", "hunter2", "example.com", "token"] {
                    assert!(!all.contains(part), "{all}");
                }
            }
        }
    }

    #[test]
    fn test_reality_and_vision() {
        let reality = json!({"public-key": KEY, "short-id": "0123", "spider-x": "/a?b=c",
                             "support-x25519mlkem768": true});
        let node = vless(json!({"reality-opts": reality, "flow": "xtls-rprx-vision",
                                "servername": "a.com", "client-fingerprint": "Firefox"}));
        let translated = translate(&yaml(&node)).unwrap();
        assert_eq!(translated.settings["flow"], "xtls-rprx-vision");
        assert_eq!(translated.settings["encryption"], "none");
        assert_eq!(
            Value::from(translated.stream),
            json!({"security": "reality", "realitySettings": {
                "fingerprint": "firefox", "publicKey": KEY, "shortId": "0123",
                "serverName": "a.com", "spiderX": "/a?b=c",
            }})
        );
    }

    #[test]
    fn test_tls() {
        let hash = "AB:".repeat(32);
        let node = vless(json!({
            "tls": 1, "servername": "a.com", "name-cert-verify": "b.com", "alpn": ["h2", "fromMitm"], "client-fingerprint": "none",
            "skip-cert-verify": true, "fingerprint": hash.trim_end_matches(':'),
            "ech-opts": {"enable": true, "query-server-name": "e.com"},
        }));
        let translated = translate(&yaml(&node)).unwrap();
        assert!(!translated.unverified);
        assert_eq!(
            translated.stream["tlsSettings"],
            json!({
                "serverName": "a.com", "alpn": ["h2"], "pinnedPeerCertSha256": "ab".repeat(32),
                "verifyPeerCertByName": "b.com",
                "echConfigList": "e.com+https://223.5.5.5/dns-query",
            })
        );

        let nodes = [vless(json!({"skip-cert-verify": true}))];
        assert_eq!(
            convert(json!({}), &nodes, &[]).unwrap().warnings,
            ["Xray cannot skip certificate checks, so these nodes need a valid certificate: v."]
        );
    }

    #[test]
    fn test_transports() {
        let ws = json!({"path": "/w", "headers": {"host": "h.com", "X": 1}, "max-early-data": 2048,
                        "early-data-header-name": "Sec-WebSocket-Protocol"});
        assert_eq!(
            stream(vless(json!({"network": "ws", "ws-opts": ws}))),
            json!({
                "network": "ws",
                "wsSettings": {"path": "/w?ed=2048", "host": "h.com", "headers": {"X": "1"}},
                "security": "tls",
                "tlsSettings": {"serverName": "h.com"},
            })
        );
        let upgrade = json!({"path": "/u", "v2ray-http-upgrade": true});
        assert_eq!(
            stream(vless(json!({"network": "ws", "ws-opts": upgrade})))["httpupgradeSettings"],
            json!({"path": "/u"})
        );
        let grpc = json!({"grpc-service-name": "s"});
        assert_eq!(
            stream(vless(json!({"network": "grpc", "grpc-opts": grpc})))["grpcSettings"],
            json!({"serviceName": "s"})
        );
        let http = json!({"method": "GET", "path": ["/"], "headers": {"Host": ["a", "b"]}});
        assert_eq!(
            stream(vless(json!({"network": "http", "http-opts": http})))["rawSettings"]["header"],
            json!({"type": "http", "request": {
                "method": "GET", "path": ["/"], "headers": {"Host": ["a", "b"]},
            }})
        );
        let xhttp = json!({"path": "/x", "host": "h", "mode": "stream-up", "no-grpc-header": true,
                           "x-padding-bytes": 100, "reuse-settings": {"max-concurrency": "1-2"}});
        assert_eq!(
            stream(vless(json!({"network": "xhttp", "xhttp-opts": xhttp})))["xhttpSettings"],
            json!({"path": "/x", "host": "h", "mode": "stream-up", "noGRPCHeader": true,
                   "xPaddingBytes": "100-100", "xmux": {"maxConcurrency": "1-2"}})
        );
        // Vision needs TLS directly on the connection.
        let node = vless(json!({"network": "ws", "flow": "xtls-rprx-vision"}));
        assert_eq!(translate(&yaml(&node)).unwrap().settings.get("flow"), None);
    }

    /// The options that the typed nodes, and so the Clash config, do not have
    #[test]
    fn test_options_survive_parsing() {
        let encryption = format!("mlkem768x25519plus.native.0rtt.{KEY}");
        let links = format!(
            "vless://{UUID}@192.0.2.1:443?encryption={encryption}#enc\n\
             vless://{UUID}@192.0.2.1:443?security=tls&type=xhttp&path=%2Fx&host=h#xhttp\n\
             trojan://p@192.0.2.1:443?security=reality&pbk={KEY}&fp=firefox#trojan\n\
             trojan://p@192.0.2.1:443?sni=a.com#plain"
        );
        let mut node = ss("dialing");
        node["dialer-proxy"] = "plain".into();
        let clash = json!({"proxies": [node]}).to_string();
        let request = json!({"target": "v2ray", "final_policy": "DIRECT"});
        let generated = crate::pipeline::convert_with_warnings(crate::pipeline::PipelineInput {
            request: serde_json::from_value(request).unwrap(),
            subscription_contents: vec![links, clash],
            rule_set_contents: vec![],
        })
        .unwrap();
        assert_eq!(generated.warnings, [""; 0]);
        let config: Value = serde_json::from_str(&generated.body).unwrap();
        assert_eq!(
            outbound(&config, "enc")["settings"]["encryption"],
            encryption
        );
        let stream = |tag| &outbound(&config, tag)["streamSettings"];
        assert_eq!(stream("xhttp")["xhttpSettings"]["path"], "/x");
        assert_eq!(
            stream("trojan")["realitySettings"]["fingerprint"],
            "firefox"
        );
        assert_eq!(stream("dialing")["sockopt"]["dialerProxy"], "plain");
    }

    #[test]
    fn test_untyped_values() {
        let node = json!({"name": "s", "type": "socks5", "server": "[2001:db8::1]", "port": "1080",
                          "username": "u", "password": 123});
        let node = translate(&yaml(&node)).unwrap();
        assert_eq!(node.protocol, "socks");
        assert_eq!(
            node.settings,
            json!({"address": "2001:db8::1", "port": 1080, "user": "u", "pass": "123"})
        );
    }

    /// Each value here was tried with both Xray versions: those with a reason crash at least one of them.
    #[test]
    fn test_values_that_crash_xray() {
        let reason = |node: Value| translate(&yaml(&node)).err().unwrap_or_default();
        let node = |network: &str, server: &str, extra: Value| {
            let mut node = json!({"type": "vmess", "server": server, "port": 1, "uuid": UUID,
                                  "network": network});
            for (key, value) in extra.as_object().unwrap() {
                node[key] = value.clone();
            }
            node
        };
        let xhttp = |host: &str| {
            node(
                "xhttp",
                "s.example",
                json!({"xhttp-opts": {"path": "/", "host": host}}),
            )
        };
        let no_host = json!({"path": "/"});

        for host in [
            "https://a.example",
            "a.example/x",
            "a b",
            " a",
            "a.example\r",
            "a\0",
            "a#b",
            "a?b",
            "u@a.example",
            "a\\b",
            "a|b",
            "a.example:x",
            "a.example:1:2",
            "::1",
            "2001:db8::1",
            "fe80::1%en0",
            "[::1",
            "::1]",
            "[a]",
            "[1.2.3.4]",
            "a[b]",
            "[::1]x",
            "[::1%]",
            "[::1%é]",
            "ä.xn--999999999",
        ] {
            assert_eq!(reason(xhttp(host)), "invalid host", "{host:?}");
            // The server name stands in for the host,
            for extra in [
                json!({"tls": true, "servername": host, "xhttp-opts": no_host}),
                json!({"tls": true, "servername": host, "xhttp-opts": no_host,
                       "reality-opts": {"public-key": KEY}}),
            ] {
                assert_eq!(
                    reason(node("xhttp", "s.example", extra)),
                    "invalid host",
                    "{host:?}"
                );
            }
            // and nothing else makes a URL of either.
            let extra =
                json!({"tls": true, "servername": host, "ws-opts": {"headers": {"Host": host}}});
            for network in ["ws", "grpc", "tcp"] {
                assert_eq!(
                    reason(node(network, "s.example", extra.clone())),
                    "",
                    "{host:?}"
                );
            }
            let extra =
                json!({"tls": true, "servername": host, "xhttp-opts": {"host": "a.example"}});
            assert_eq!(reason(node("xhttp", "s.example", extra)), "", "{host:?}");
        }
        for host in [
            "a.example",
            "A_b.example.",
            "a.example:443",
            "a.example:",
            "1.2.3.4:80",
            "[::1]:443",
            "[::1]",
            "[::ffff:1.2.3.4]",
            "[fe80::1%en0]",
            "a%b",
            "a%zz",
            "a<b",
            "a,b",
            "*.example",
            "a..b",
            "münchen.example:443",
            "ä.xn--mnchen-3ya:443",
            "xn--999999999",
            "例え.jp",
            "💥.example",
            &"x".repeat(300),
        ] {
            assert_eq!(reason(xhttp(host)), "", "{host:?}");
        }

        for (path, expected) in [
            ("/?a\nb", "invalid path"),
            ("/?\u{7f}", "invalid path"),
            ("/?a#%zz", "invalid path"),
            ("/?a#b#%2", "invalid path"),
            ("/a\nb", ""),
            ("/a%zz#%zz", ""),
            ("/?a b=%zz", ""),
            ("/?a#%41\n", ""),
        ] {
            let node = node("xhttp", "s.example", json!({"xhttp-opts": {"path": path}}));
            assert_eq!(reason(node), expected, "{path:?}");
        }

        let long = "x".repeat(255);
        for (server, tcp, grpc, xhttp) in [
            ("s.example", "", "", ""),
            ("2001:db8::1", "", "", ""),
            ("[2001:db8::1]", "", "", ""),
            ("192.0.2.1\r", "", "", ""),
            ("a b", "", "", "invalid server"),
            ("s.example:x", "", "", "invalid server"),
            ("a%zz", "", "invalid server", ""),
            ("a%41", "", "", ""),
            ("a\0b", "", "invalid server", "invalid server"),
            (&long, "invalid server", "invalid server", "invalid server"),
            (&long[1..], "", "", ""),
        ] {
            let extra = json!({"xhttp-opts": no_host});
            for (network, expected) in [("tcp", tcp), ("grpc", grpc), ("xhttp", xhttp)] {
                let node = node(network, server, extra.clone());
                assert_eq!(reason(node), expected, "{network} {server:?}");
            }
        }
        let parsed = translate(&yaml(&node("tcp", " 192.0.2.1\r", json!({})))).unwrap();
        assert_eq!(parsed.settings["address"], "192.0.2.1");

        for (kind, username, password, expected) in [
            ("socks5", 255, 255, ""),
            ("socks5", 256, 1, "credentials too long"),
            ("socks5", 1, 256, "credentials too long"),
            ("http", 256, 256, ""),
        ] {
            let node = json!({"type": kind, "server": "s", "port": 1, "username": "u".repeat(username),
                              "password": "p".repeat(password)});
            assert_eq!(reason(node), expected, "{kind} {username} {password}");
        }
    }

    #[test]
    fn test_reasons() {
        let reality = |opts: Value| vless(json!({"reality-opts": opts}));
        let encryption = format!("mlkem768x25519plus.native.0rtt.{KEY}");
        let sip022 = |password: &str| {
            json!({"type": "ss", "server": "s", "port": 1, "password": password,
                   "cipher": "2022-blake3-aes-128-gcm"})
        };
        for (node, reason) in [
            (vless(json!({"tls": false})), "plain VLESS"),
            (vless(json!({"tls": false, "server": "192.168.1.1"})), ""),
            (vless(json!({"tls": false, "server": "nas.lan"})), ""),
            (vless(json!({"tls": false, "encryption": encryption})), ""),
            (
                vless(json!({"encryption": "aes"})),
                "invalid VLESS encryption",
            ),
            (vless(json!({"network": "h2"})), "h2 transport"),
            (
                vless(json!({"network": "xhttp"})),
                "xhttp without xhttp-opts",
            ),
            (
                vless(json!({"network": "xhttp", "xhttp-opts": {"session-key": "k"}})),
                "xhttp session-key",
            ),
            (
                vless(json!({"flow": "xtls-rprx-direct"})),
                "flow xtls-rprx-direct",
            ),
            (vless(json!({"uuid": "x".repeat(31)})), "invalid uuid"),
            (vless(json!({"uuid": "my-name"})), ""),
            (vless(json!({"port": 0})), "invalid port"),
            (
                reality(json!({"public-key": "short"})),
                "invalid REALITY key",
            ),
            (
                reality(json!({"public-key": KEY, "short-id": "012"})),
                "invalid REALITY short ID",
            ),
            (
                vless(json!({"network": "ws", "reality-opts": {"public-key": KEY}})),
                "REALITY over ws",
            ),
            (sip022("MDEyMzQ1Njc4OWFiY2RlZg=="), ""),
            (sip022("MDEyMzQ1"), "invalid key"),
            (json!({"type": "ssr"}), "ssr"),
            (json!({"type": UUID}), "unknown"),
            (vless(json!({"flow": UUID})), "flow unknown"),
            (
                vless(json!({"network": "https://h/?token=x"})),
                "unknown transport",
            ),
            (vless(json!({"tls": 0})), "plain VLESS"),
            (vless(json!({"jls-opts": {"password": "p"}})), "JLS"),
            (vless(json!({"jls-opts": {}})), ""),
            (vless(json!({"private-key": "k"})), "client certificate"),
        ] {
            let result = translate(&yaml(&node)).err().unwrap_or_default();
            assert_eq!(result, reason, "{node}");
        }
    }
}
