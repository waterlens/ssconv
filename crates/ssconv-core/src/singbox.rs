//! sing-box JSON, for 1.12 and later.
//!
//! The same file loads on every version, except for the fields that say how rule sets are downloaded.

use crate::error::{Result, SsconvError};
use crate::generator::clash_proxies;
use crate::json::to_pretty;
use crate::model::*;
use crate::pipeline::{Generated, PipelineOutput};
use crate::plan::{
    LOCAL_REAL_IP_DNS_RULES, Plan, PlannedGroup, PlannedRuleSet, PlannedTailscale, Policy,
    TailscaleRoute, name_list,
};
use crate::rule::{self, RuleEntries};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use serde_yaml::{Mapping, Value as Yaml};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

const DIRECT: &str = "DIRECT";

// DNS server tags
const DNS_PROXY: &str = "dns-proxy";
const DNS_DIRECT: &str = "dns-direct";
/// Resolves the host names of the nodes
const DNS_NODE: &str = "dns-node";
/// Resolves the host names of the DNS servers
const DNS_BOOTSTRAP: &str = "dns-bootstrap";
const DNS_LOCAL: &str = "dns-local";
const DNS_FAKE_IP: &str = "dns-fakeip";

const RULE_SET_BASE: &str = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing";
const RULE_SET_HTTP_CLIENT: &str = "rule-sets";

pub(crate) fn generate(output: &PipelineOutput) -> Result<Generated> {
    let minor = output.request.sing_box_minor()?;
    let mut warnings = Vec::new();
    let (nodes, skipped) = translate_nodes(output, minor);
    let (plan, nodes) = plan_with_detours(output, nodes, skipped, &mut warnings)?;
    warnings.extend(plan.warnings.iter().cloned());

    let routing = Routing::new(&plan, &nodes, &mut warnings)?;
    let (mut rule_sets, tags) = build_rule_sets(&plan, &routing, &mut warnings)?;
    let dns = DnsSetup::new(&plan, &routing)?;

    let mut endpoints = Vec::new();
    let mut outbounds = vec![json!({
        "type": "direct",
        "tag": DIRECT,
        "domain_resolver": DNS_DIRECT,
    })];
    outbounds.extend(routing.groups.iter().map(group_outbound));
    let mut names: HashSet<String> = plan
        .groups
        .iter()
        .map(|g| g.name.clone())
        .chain(nodes.iter().map(|n| n.name.clone()))
        .chain(plan.tailscale.iter().map(|t| t.config.name.clone()))
        .collect();
    for node in nodes {
        let is_endpoint = node.is_endpoint;
        let values = node.into_values(&plan, &dns, &mut names);
        if is_endpoint {
            endpoints.extend(values);
        } else {
            outbounds.extend(values);
        }
    }
    endpoints.extend(plan.tailscale.iter().map(|t| tailscale_endpoint(t, &plan)));
    warn_about_tailscale(&plan.tailscale, &mut warnings);

    // Rule sets are downloaded at start, through the proxy; 1.14 replaced the field for that, and
    // 1.15 refuses to start without the new one.
    let has_remote = rule_sets.iter().any(|set| set["type"] == "remote");
    let download_group = plan
        .primary_group
        .as_deref()
        // Without a detour if that group only blocks: sing-box does not start without the rule sets.
        .filter(|group| !routing.fixed_groups.contains_key(*group))
        .and_then(|group| detour_tag(&plan, group));
    let tun = plan.request.clash_options.tun.clone().unwrap_or_default();
    let mut route = Map::new();
    route.insert(
        "rules".into(),
        route_rules(&plan, &routing, &tags, dns.ipv6, &tun),
    );
    if has_remote
        && minor < 14
        && let Some(group) = &download_group
    {
        for set in &mut rule_sets {
            if set["type"] == "remote" {
                set["download_detour"] = json!(group);
            }
        }
    }
    if !rule_sets.is_empty() {
        route.insert("rule_set".into(), Value::Array(rule_sets));
    }
    if let Target::Outbound(outbound) = &routing.final_target {
        route.insert("final".into(), json!(outbound));
    }
    route.insert(
        "auto_detect_interface".into(),
        json!(tun.auto_detect_interface),
    );
    route.insert("default_domain_resolver".into(), json!(DNS_NODE));
    let use_http_client = has_remote && minor >= 14;
    if use_http_client {
        route.insert("default_http_client".into(), json!(RULE_SET_HTTP_CLIENT));
    }

    let mut config = Map::new();
    config.insert("log".into(), log_options(&plan));
    config.insert("dns".into(), dns.to_value(&plan, &routing, &tags));
    if use_http_client {
        let mut client = json!({ "tag": RULE_SET_HTTP_CLIENT });
        if let Some(group) = &download_group {
            client["detour"] = json!(group);
        }
        config.insert("http_clients".into(), json!([client]));
    }
    config.insert("inbounds".into(), inbounds(&plan, &tun)?);
    if !endpoints.is_empty() {
        config.insert("endpoints".into(), json!(endpoints));
    }
    config.insert("outbounds".into(), json!(outbounds));
    config.insert("route".into(), Value::Object(route));
    config.insert("experimental".into(), experimental(&plan));

    Ok(Generated {
        body: to_pretty(&Value::Object(config))?,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Skipped nodes and detours
// ---------------------------------------------------------------------------

/// A node with its reason for being left out
type Skipped = Vec<(String, String)>;

fn translate_nodes(output: &PipelineOutput, minor: u32) -> (Vec<Node>, Skipped) {
    let group_names: HashSet<&str> = output
        .request
        .proxy_groups
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    let mut nodes = Vec::new();
    let mut skipped = Vec::new();
    for (name, proxy) in clash_proxies(output) {
        // Two outbounds with one tag would stop sing-box from loading the whole file.
        let translated = if name.is_empty()
            || group_names.contains(name.as_str())
            || RESERVED_PROXY_NAMES.contains(&name.as_str())
        {
            Err("name already in use".to_string())
        } else {
            translate_node(&name, &proxy, minor)
        };
        match translated {
            Ok(node) => nodes.push(node),
            Err(reason) => skipped.push((name, reason)),
        }
    }
    (nodes, skipped)
}

/// Build the plan, leaving out nodes whose `dialer-proxy` leads nowhere or back to themselves:
/// sing-box does not start with either.
fn plan_with_detours<'a>(
    output: &'a PipelineOutput,
    mut nodes: Vec<Node>,
    mut skipped: Skipped,
    warnings: &mut Vec<String>,
) -> Result<(Plan<'a>, Vec<Node>)> {
    let mut skipped_tailscale: Skipped = Vec::new();
    let plan = loop {
        if nodes.is_empty() && !skipped.is_empty() {
            return Err(SsconvError::InvalidSubscription(format!(
                "no node that sing-box can use: {}",
                reasons(&skipped)
            )));
        }
        let names = skipped
            .iter()
            .chain(&skipped_tailscale)
            .map(|(name, _)| name.clone())
            .collect();
        let plan = Plan::build(output, &names)?;

        let bad = unusable_detours(&plan, &nodes);
        if bad.is_empty() {
            break plan;
        }
        let gone: HashSet<&str> = bad.iter().map(|(name, ..)| name.as_str()).collect();
        nodes.retain(|n| !gone.contains(n.name.as_str()));
        for (name, reason, is_tailscale) in bad {
            let list = if is_tailscale {
                &mut skipped_tailscale
            } else {
                &mut skipped
            };
            list.push((name, reason.to_string()));
        }
    };

    if !skipped.is_empty() {
        let count = skipped.len();
        let noun = if count == 1 { "node" } else { "nodes" };
        warnings.push(format!(
            "Skipped {count} {noun} that sing-box cannot use: {}.",
            reasons(&skipped)
        ));
    }
    if !skipped_tailscale.is_empty() {
        warnings.push(format!(
            "Skipped Tailscale outbounds that sing-box cannot use: {}.",
            reasons(&skipped_tailscale)
        ));
    }
    Ok((plan, nodes))
}

fn reasons(skipped: &Skipped) -> String {
    let items: Vec<String> = skipped
        .iter()
        .map(|(name, reason)| format!("{name} ({reason})"))
        .collect();
    name_list(&items)
}

/// The nodes and Tailscale outbounds (true) that cannot dial through their `dialer-proxy`, with the
/// reason.
///
/// What dials through one of them is in the list too, or a long chain would need a new plan for each of
/// its nodes. Only what dials through a group has to wait for that, because the group may have others.
fn unusable_detours(plan: &Plan, nodes: &[Node]) -> Vec<(String, &'static str, bool)> {
    struct Dialing<'a> {
        name: &'a str,
        detour: &'a str,
        is_tailscale: bool,
    }
    let with_detour = nodes.iter().filter_map(|n| {
        Some(Dialing {
            name: &n.name,
            detour: n.dialer_proxy.as_deref()?,
            is_tailscale: false,
        })
    });
    let tailscale = plan.tailscale.iter().filter_map(|t| {
        let detour = t.config.dialer_proxy.as_deref().map(str::trim)?;
        (!detour.is_empty()).then_some(Dialing {
            name: &t.config.name,
            detour,
            is_tailscale: true,
        })
    });
    let dialing: Vec<Dialing> = with_detour.chain(tailscale).collect();
    if dialing.is_empty() {
        return Vec::new();
    }

    // What leads to what: first the groups, then `dialing`
    let first = plan.groups.len();
    let names = plan.groups.iter().map(|g| g.name.as_str());
    let names = names.chain(dialing.iter().map(|d| d.name));
    let positions: HashMap<&str, usize> = names.zip(0..).collect();
    let position = |name: &str| positions.get(name).copied();
    let groups = plan.groups.iter().map(|g| {
        let members = g.members.iter();
        members.filter_map(|m| position(m)).collect()
    });
    let detours = dialing.iter().map(|d| Vec::from_iter(position(d.detour)));
    let links: Vec<Vec<usize>> = groups.chain(detours).collect();
    let mut in_loop = vec![false; links.len()];
    for component in components(&links) {
        if component.len() > 1 || links[component[0]].contains(&component[0]) {
            component.iter().for_each(|&at| in_loop[at] = true);
        }
    }

    const MISSING: &str = "dialer-proxy not available";
    let fixed_groups = WritableGroups::new(plan).fixed;
    let mut reasons: Vec<Option<&str>> = dialing
        .iter()
        .zip(&in_loop[first..])
        .map(|(node, in_loop)| match plan.policy(node.detour) {
            // In Mihomo, a connection through PASS is refused.
            Err(_) | Ok(Policy::Reject | Policy::RejectDrop | Policy::Pass) => Some(MISSING),
            Ok(Policy::Named(group)) if fixed_groups.contains_key(&group) => Some(MISSING),
            Ok(Policy::Named(_)) if *in_loop => Some("dialer-proxy loop"),
            Ok(_) => None,
        })
        .collect();

    let mut dialed_by: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, node) in dialing.iter().enumerate() {
        dialed_by.entry(node.detour).or_default().push(index);
    }
    let mut bad: Vec<usize> = (0..dialing.len())
        .filter(|&index| reasons[index].is_some())
        .collect();
    let mut next = 0;
    while let Some(&index) = bad.get(next) {
        next += 1;
        for &other in dialed_by.get(dialing[index].name).into_iter().flatten() {
            if reasons[other].is_none() {
                reasons[other] = Some(MISSING);
                bad.push(other);
            }
        }
    }
    bad.into_iter()
        .filter_map(|index| {
            let node = &dialing[index];
            Some((node.name.to_string(), reasons[index]?, node.is_tailscale))
        })
        .collect()
}

/// Tarjan's algorithm: the sets of vertices that all lead to each other, each set after those it leads
/// to. Without recursion, because a subscription can chain thousands of nodes.
fn components(links: &[Vec<usize>]) -> Vec<Vec<usize>> {
    const NEW: usize = usize::MAX;
    const DONE: usize = usize::MAX - 1;
    let mut components = Vec::new();
    // The number of each vertex in the order of the visits, then the lowest one it leads back to
    let mut lowest = vec![NEW; links.len()];
    let mut visits = 0;
    // Visited, but not yet in a component
    let mut open = Vec::new();
    for start in 0..links.len() {
        if lowest[start] != NEW {
            continue;
        }
        // Vertex, its number and how many of its links were followed
        let mut path = vec![(start, NEW, 0)];
        while let Some((vertex, number, followed)) = path.last_mut() {
            let at = *vertex;
            if *number == NEW {
                *number = visits;
                lowest[at] = visits;
                visits += 1;
                open.push(at);
            }
            if let Some(&to) = links[at].get(*followed) {
                if lowest[to] == NEW {
                    path.push((to, NEW, 0));
                    continue;
                }
                // Also on the way back from a vertex that was new
                *followed += 1;
                if lowest[to] != DONE {
                    lowest[at] = lowest[at].min(lowest[to]);
                }
                continue;
            }
            if lowest[at] == *number {
                let from = open.iter().rposition(|&v| v == at).unwrap_or(0);
                let component = open.split_off(from);
                component.iter().for_each(|&v| lowest[v] = DONE);
                components.push(component);
            }
            path.pop();
        }
    }
    components
}

// ---------------------------------------------------------------------------
// Policies and groups
// ---------------------------------------------------------------------------

/// What a policy comes down to in sing-box, where a group cannot offer "reject"
#[derive(Debug, Clone, PartialEq)]
enum Target {
    Outbound(String),
    Reject,
    RejectDrop,
    /// Go on with the next rule
    Pass,
}

/// Who answers DNS queries for names with a policy
#[derive(Debug, Clone, Copy, PartialEq)]
enum Resolver {
    Direct,
    Proxied,
    /// A Fake-IP for clients, and the proxied resolver for sing-box itself. In `redir-host` mode
    /// the same as `Proxied`.
    FakeIp,
}

struct Routing {
    /// Groups to write, with members sing-box has an outbound for
    groups: Vec<PlannedGroup>,
    /// Groups that are not written, because nothing but a reject (or pass) is left of them
    fixed_groups: HashMap<String, Target>,
    /// WireGuard nodes and Tailscale outbounds
    tunnels: HashSet<String>,
    stun_target: Target,
    /// One per rule set
    rule_targets: Vec<(Target, Resolver)>,
    final_target: Target,
    final_resolver: Resolver,
}

impl Routing {
    fn new(plan: &Plan, nodes: &[Node], warnings: &mut Vec<String>) -> Result<Self> {
        let WritableGroups {
            groups,
            fixed: fixed_groups,
            without_direct,
        } = WritableGroups::new(plan);

        let target = |policy: &str| -> Result<Target> {
            Ok(match plan.policy(policy)? {
                Policy::Direct => Target::Outbound(DIRECT.into()),
                Policy::Reject => Target::Reject,
                Policy::RejectDrop => Target::RejectDrop,
                Policy::Pass => Target::Pass,
                Policy::Named(name) => match fixed_groups.get(&name) {
                    Some(target) => target.clone(),
                    None => Target::Outbound(name),
                },
            })
        };

        let mut rule_targets = Vec::new();
        for rule_set in &plan.rule_sets {
            let requested = plan.policy(&rule_set.policy)?;
            let rule_target = match requested {
                // The group for this rule set lets Clash users switch; here the rule is fixed.
                Policy::Reject | Policy::RejectDrop | Policy::Pass => target(&rule_set.policy)?,
                _ => target(&rule_set.target_group)?,
            };
            let resolver = match (&requested, &rule_target) {
                (Policy::Direct, _) => Resolver::Direct,
                // A later rule decides about the connection, so neither a Fake-IP nor the direct
                // resolver is safe. Clash asks `nameserver` too.
                (_, Target::Pass) => Resolver::Proxied,
                _ => Resolver::FakeIp,
            };
            rule_targets.push((rule_target, resolver));
        }
        let stun_target = target(&plan.stun_group)?;
        // Mihomo connects directly when no rule is left after a PASS.
        let final_target = match target(&plan.final_policy)? {
            Target::Pass => Target::Outbound(DIRECT.into()),
            target => target,
        };
        let final_resolver = if final_target == Target::Outbound(DIRECT.into()) {
            Resolver::Direct
        } else {
            Resolver::FakeIp
        };

        // Groups that ssconv made, or that have nothing to switch to, lose nothing the user chose.
        let switchable = |target: &[Target]| -> Vec<&str> {
            plan.groups
                .iter()
                .filter(|g| plan.request.proxy_groups.iter().any(|r| r.name == g.name))
                .filter(|g| {
                    fixed_groups
                        .get(&g.name)
                        .is_some_and(|t| target.contains(t))
                        && g.members.iter().any(|member| {
                            matches!(plan.policy(member), Ok(Policy::Direct | Policy::Named(_)))
                        })
                })
                .map(|g| g.name.as_str())
                .collect()
        };
        let always_block = switchable(&[Target::Reject, Target::RejectDrop]);
        if !always_block.is_empty() {
            warnings.push(format!(
                "These groups start with REJECT and always block in sing-box, where they cannot be switched: {}.",
                name_list(&always_block)
            ));
        }
        let always_pass = switchable(&[Target::Pass]);
        if !always_pass.is_empty() {
            warnings.push(format!(
                "These groups start with PASS and are always passed over in sing-box, where they cannot be switched: {}.",
                name_list(&always_pass)
            ));
        }
        // With a single member, there is nothing to choose.
        let approximated: Vec<&str> = groups
            .iter()
            .filter(|g| has_order_or_spread(g) && g.members.len() > 1)
            .map(|g| g.name.as_str())
            .collect();
        if !approximated.is_empty() {
            warnings.push(format!(
                "sing-box has no fallback or load-balance groups; these use their fastest member instead: {}.",
                name_list(&approximated)
            ));
        }
        if !without_direct.is_empty() {
            warnings.push(format!(
                "These groups leave out direct connections, which would win the speed test of sing-box, and fail when nothing else works: {}.",
                name_list(&without_direct)
            ));
        }

        Ok(Self {
            groups,
            fixed_groups,
            tunnels: nodes
                .iter()
                .filter(|n| n.is_endpoint)
                .map(|n| n.name.clone())
                .chain(plan.tailscale.iter().map(|t| t.config.name.clone()))
                .collect(),
            stun_target,
            rule_targets,
            final_target,
            final_resolver,
        })
    }

    fn target(&self, name: String) -> Target {
        match self.fixed_groups.get(&name) {
            Some(target) => target.clone(),
            None => Target::Outbound(name),
        }
    }
}

/// The `detour` for a policy that does not block; None for a direct connection, where sing-box refuses
/// the field.
fn detour_tag(plan: &Plan, policy: &str) -> Option<String> {
    match plan.policy(policy) {
        Ok(Policy::Named(name)) => Some(name),
        _ => None,
    }
}

/// Groups that sing-box can only write as `urltest`, though they do not take the fastest member
fn has_order_or_spread(group: &PlannedGroup) -> bool {
    matches!(
        group.group_type,
        ProxyGroupType::Fallback | ProxyGroupType::LoadBalance
    )
}

struct WritableGroups {
    /// Without the members sing-box has no outbound for
    groups: Vec<PlannedGroup>,
    /// What the other groups come down to: those with nothing else, and select groups that block or
    /// pass unless the user switches them
    fixed: HashMap<String, Target>,
    /// Groups that lost the members that go direct
    without_direct: Vec<String>,
}

impl WritableGroups {
    fn new(plan: &Plan) -> Self {
        let mut groups = plan.groups.clone();
        let mut fixed: HashMap<String, Target> = HashMap::new();
        // Groups that go direct, or may choose to, before anybody switches them
        let mut may_go_direct: HashSet<String> = HashSet::new();
        let mut without_direct = HashSet::new();
        // What a group comes down to depends on its members, so those come first.
        for index in group_order(&plan.groups) {
            let group = &mut groups[index];
            // What a member is when there is no outbound for it
            let without_outbound = |member: &str| match fixed.get(member) {
                Some(target) => Some(target.clone()),
                None => match plan.policy(member) {
                    Ok(Policy::Reject) => Some(Target::Reject),
                    Ok(Policy::RejectDrop) => Some(Target::RejectDrop),
                    Ok(Policy::Pass) => Some(Target::Pass),
                    _ => None,
                },
            };
            // The first member is the default. Starting with the next one instead would send traffic
            // where the group does not.
            let default = group
                .members
                .first()
                .filter(|_| group.group_type == ProxyGroupType::Select);
            if let Some(target) = default.and_then(|member| without_outbound(member)) {
                fixed.insert(group.name.clone(), target);
                continue;
            }
            let mut first_dropped = None;
            let mut seen = HashSet::new();
            group.members.retain_mut(|member| {
                if let Some(target) = without_outbound(member) {
                    first_dropped.get_or_insert(target);
                    return false;
                }
                if matches!(plan.policy(member), Ok(Policy::Direct)) {
                    *member = DIRECT.to_string();
                }
                // sing-box 1.14 refuses a member that is listed twice.
                seen.insert(member.clone())
            });
            let Some(first) = group.members.first() else {
                let target = first_dropped.unwrap_or(Target::Reject);
                fixed.insert(group.name.clone(), target);
                continue;
            };

            let is_direct = |member: &String| member == DIRECT || may_go_direct.contains(member);
            let goes_direct = match group.group_type {
                ProxyGroupType::Select => is_direct(first),
                // It always works, so the members after it are never used.
                ProxyGroupType::Fallback if is_direct(first) => {
                    group.members.truncate(1);
                    true
                }
                // A direct connection would win the test. Clash uses it last, or for a share.
                _ if has_order_or_spread(group) && !group.members.iter().all(is_direct) => {
                    let before = group.members.len();
                    group.members.retain(|member| !is_direct(member));
                    if group.members.len() < before {
                        without_direct.insert(group.name.clone());
                    }
                    false
                }
                _ => group.members.iter().any(is_direct),
            };
            if goes_direct {
                may_go_direct.insert(group.name.clone());
            }
        }
        groups.retain(|g| !fixed.contains_key(&g.name));
        let without_direct = groups
            .iter()
            .filter(|g| without_direct.contains(&g.name))
            .map(|g| g.name.clone())
            .collect();
        Self {
            groups,
            fixed,
            without_direct,
        }
    }
}

/// Positions of the groups, each after the groups it lists
fn group_order(groups: &[PlannedGroup]) -> Vec<usize> {
    let names = groups.iter().map(|g| g.name.as_str());
    let positions: HashMap<&str, usize> = names.zip(0..).collect();
    let links = groups.iter().map(|g| {
        let members = g.members.iter();
        members
            .filter_map(|m| positions.get(m.as_str()).copied())
            .collect()
    });
    components(&Vec::from_iter(links))
        .into_iter()
        .flatten()
        .collect()
}

/// sing-box refuses durations that do not fit into 64 bits of nanoseconds; nobody needs over a year.
fn seconds(seconds: u64) -> String {
    format!("{}s", seconds.min(365 * 24 * 3600))
}

fn group_outbound(group: &PlannedGroup) -> Value {
    if group.group_type == ProxyGroupType::Select {
        return json!({ "type": "selector", "tag": group.name, "outbounds": group.members });
    }
    let mut value = json!({ "type": "urltest", "tag": group.name, "outbounds": group.members });
    if let Some(url) = group.url.as_deref().filter(|url| !url.trim().is_empty()) {
        value["url"] = json!(url);
    }
    if let Some(interval) = group.interval.filter(|&seconds| seconds > 0) {
        value["interval"] = json!(seconds(interval));
        // sing-box requires `interval` <= `idle_timeout`, which is 30 minutes unless set.
        if interval > 1800 {
            value["idle_timeout"] = json!(seconds(interval));
        }
    }
    if let Some(tolerance) = group.tolerance {
        value["tolerance"] = json!(tolerance.min(u16::MAX.into()));
    }
    value
}

// ---------------------------------------------------------------------------
// Rule sets
// ---------------------------------------------------------------------------

/// The sing-box rule sets that one requested set became. They are split by what has to happen
/// before they can match, so that names are only resolved when no domain rule matched.
#[derive(Default)]
struct RuleSetTags {
    /// Contains domains only, so DNS rules can use it too
    domain: Option<String>,
    other: Option<String>,
    /// The set has addresses to compare with the resolved destination. Also noted for a PASS set,
    /// which has no `other`.
    needs_resolve: bool,
}

/// The sing-box rule sets, and what each requested set became
fn build_rule_sets(
    plan: &Plan,
    routing: &Routing,
    warnings: &mut Vec<String>,
) -> Result<(Vec<Value>, Vec<RuleSetTags>)> {
    let mut values = Vec::new();
    let mut tags = Vec::new();
    let mut incomplete = Vec::new();
    let mut unknown_content = Vec::new();
    let mut remaining = rule::MAX_RULE_ENTRIES;

    for (index, set) in plan.rule_sets.iter().enumerate() {
        // Never the URL: it may contain a token.
        let label = if set.source.contains("://") {
            format!("rule set {}", index + 1)
        } else {
            set.source.to_string()
        };
        let (target, resolver) = &routing.rule_targets[index];
        // Its names still count for DNS: those of a PASS set get real addresses.
        let in_route = *target != Target::Pass;

        let mut set_tags = RuleSetTags::default();
        let tag = set.provider_name.clone();
        if let Some((url, format)) = remote_rule_set(set) {
            // Only domain sets are used in DNS rules; do not download a set that nothing uses.
            if in_route || set.behavior == RuleBehavior::Domain {
                values.push(json!({ "type": "remote", "tag": tag, "format": format, "url": url }));
            }
            match set.behavior {
                RuleBehavior::Domain => set_tags.domain = Some(tag),
                RuleBehavior::IpCidr => {
                    set_tags.other = in_route.then_some(tag);
                    set_tags.needs_resolve = true;
                }
                // It may contain anything. sing-box 1.14 does not start when a DNS rule uses a set
                // that turns out to have only addresses.
                RuleBehavior::Classical => {
                    set_tags.other = in_route.then_some(tag);
                    set_tags.needs_resolve = true;
                    if *resolver != routing.final_resolver {
                        unknown_content.push(label);
                    }
                }
            }
        } else {
            let Some(content) = set.content else {
                return Err(SsconvError::InvalidRequest(format!(
                    "the content of {label} is missing"
                )));
            };
            let mut entries = rule::parse_rule_entries(content, &set.behavior, &mut remaining)?;
            if entries.skipped > 0 {
                incomplete.push(format!("{} in {label}", entries.skipped));
            }
            // `:` cannot occur in a provider name, so the second tag is unique as well.
            if let Some(rule) = domain_rule(&mut entries) {
                values.push(inline_rule_set(&tag, vec![rule]));
                set_tags.domain = Some(tag.clone());
            }
            set_tags.needs_resolve = !entries.ip_cidr.is_empty();
            let rules = other_rules(entries);
            if in_route && !rules.is_empty() {
                let tag = format!("{tag}:other");
                values.push(inline_rule_set(&tag, rules));
                set_tags.other = Some(tag);
            }
        }
        tags.push(set_tags);
    }

    if !incomplete.is_empty() {
        warnings.push(format!(
            "Left out rules that sing-box cannot use: {}.",
            name_list(&incomplete)
        ));
    }
    if !unknown_content.is_empty() {
        warnings.push(format!(
            "Names in these rule sets are resolved like unmatched traffic, unless their behavior is set to domain: {}.",
            name_list(&unknown_content)
        ));
    }
    Ok((values, tags))
}

/// URL and format when sing-box downloads the set itself
fn remote_rule_set(set: &PlannedRuleSet) -> Option<(String, &'static str)> {
    let preset = |path: String| {
        // Also a fallback for inline presets that were not fetched, as in the Clash output
        (!set.inline || set.content.is_none())
            .then(|| (format!("{RULE_SET_BASE}/{path}"), "binary"))
    };
    if let Some(name) = set.source.strip_prefix("geosite:") {
        return preset(format!("geo/geosite/{name}.srs"));
    }
    if let Some(name) = set.source.strip_prefix("geoip:") {
        return preset(format!("geo/geoip/{name}.srs"));
    }
    if let Some(id) = set.source.strip_prefix("asn:") {
        let number = id.trim_start_matches(|c: char| !c.is_ascii_digit());
        return preset(format!("asn/AS{number}.srs"));
    }
    match rule::url_extension(set.source).as_str() {
        "srs" => Some((set.source.to_string(), "binary")),
        "json" => Some((set.source.to_string(), "source")),
        _ => None,
    }
}

// The next three move the long lists; `json!` would copy them.

fn inline_rule_set(tag: &str, rules: Vec<Value>) -> Value {
    let mut set = json!({ "type": "inline", "tag": tag });
    set["rules"] = rules.into();
    set
}

/// Takes the domain entries.
fn domain_rule(entries: &mut RuleEntries) -> Option<Value> {
    let mut suffixes = std::mem::take(&mut entries.domain_suffix);
    // With a leading dot only subdomains match.
    suffixes.extend(
        entries
            .subdomain
            .drain(..)
            .map(|domain| format!(".{domain}")),
    );
    let mut rule = Map::new();
    for (key, list) in [
        ("domain", std::mem::take(&mut entries.domain)),
        ("domain_suffix", suffixes),
        (
            "domain_keyword",
            std::mem::take(&mut entries.domain_keyword),
        ),
        ("domain_regex", std::mem::take(&mut entries.domain_regex)),
    ] {
        if !list.is_empty() {
            rule.insert(key.into(), list.into());
        }
    }
    (!rule.is_empty()).then_some(Value::Object(rule))
}

/// Fields of different kinds in one rule must all match, so each kind gets its own rule.
fn other_rules(mut entries: RuleEntries) -> Vec<Value> {
    let mut rules = Vec::new();
    let mut addresses = entries.ip_cidr;
    addresses.append(&mut entries.ip_cidr_no_resolve);
    if !addresses.is_empty() {
        let mut rule = Map::new();
        rule.insert("ip_cidr".into(), addresses.into());
        rules.push(rule.into());
    }
    if !entries.src_ip_cidr.is_empty() {
        rules.push(json!({ "source_ip_cidr": entries.src_ip_cidr }));
    }
    rules.extend(port_rule(&entries.dst_port, "port", "port_range"));
    rules.extend(port_rule(
        &entries.src_port,
        "source_port",
        "source_port_range",
    ));
    if !entries.process_name.is_empty() {
        rules.push(json!({ "process_name": entries.process_name }));
    }
    rules
}

fn port_rule(ports: &[String], single: &str, range: &str) -> Option<Value> {
    let singles: Vec<u16> = ports.iter().filter_map(|p| p.parse().ok()).collect();
    let ranges: Vec<String> = ports
        .iter()
        .filter(|p| p.contains('-'))
        .map(|p| p.replace('-', ":"))
        .collect();
    let mut rule = Map::new();
    if !singles.is_empty() {
        rule.insert(single.into(), json!(singles));
    }
    insert_list(&mut rule, range, &ranges);
    (!rule.is_empty()).then_some(Value::Object(rule))
}

// ---------------------------------------------------------------------------
// Route rules
// ---------------------------------------------------------------------------

fn route_rules(
    plan: &Plan,
    routing: &Routing,
    tags: &[RuleSetTags],
    ipv6: bool,
    tun: &TunConfig,
) -> Value {
    let options = &plan.request.clash_options;
    let mut rules: Vec<Value> = Vec::new();
    if options.sniffer.as_ref().is_none_or(|s| s.enable) {
        rules.push(json!({ "action": "sniff" }));
    }
    if plan.dns.enable {
        rules.push(json!({
            "type": "logical",
            "mode": "or",
            "rules": [{ "protocol": ["dns"] }, { "port": [53] }],
            "action": "hijack-dns",
        }));
    } else if tun.enable {
        // Clash has nothing to answer queries with then. But a TUN interface makes itself the DNS server
        // of the system, and only since 1.14 does sing-box answer there without a rule.
        let servers: Vec<IpAddr> = tun_addresses(plan, tun)
            .iter()
            .filter_map(|address| next_address(address))
            .collect();
        rules.push(json!({ "ip_cidr": servers, "port": [53], "action": "hijack-dns" }));
    }

    // ::1, and tailnet IPv6, have to match before `strict-block` rejects the rest.
    let direct = Target::Outbound(DIRECT.into());
    push_rule(&mut rules, json!({ "ip_cidr": ["::1/128"] }), &direct);
    for (domains, cidrs, target) in tailscale_rules(plan) {
        let target = routing.target(target);
        if target != Target::Pass && !domains.is_empty() {
            // Resolved here, a tailnet name still works when its group is switched to DIRECT, which
            // would ask the direct resolver.
            rules.push(json!({ "domain_suffix": domains, "action": "resolve" }));
        }
        let mut matcher = Map::new();
        insert_list(&mut matcher, "domain_suffix", &domains);
        insert_list(&mut matcher, "ip_cidr", &cidrs);
        push_rule(&mut rules, Value::Object(matcher), &target);
    }
    if options.ipv6_mode == Ipv6Mode::StrictBlock {
        push_rule(&mut rules, json!({ "ip_cidr": ["::/0"] }), &Target::Reject);
    }

    // The Clash rules end with REJECT-DROP copies of these for UDP, because Mihomo goes on to the next
    // rule when a node cannot do UDP. sing-box fails the connection instead, so the copies could only
    // match after a group that passes.
    let (networks, stun_target) = match routing.stun_target {
        Target::Pass => (json!(["udp"]), &Target::RejectDrop),
        _ => (json!(["tcp", "udp"]), &routing.stun_target),
    };
    for matcher in [
        json!({ "network": networks, "port": [3478, 5349] }),
        json!({ "network": ["udp"], "port": [19302] }),
        json!({ "network": ["udp"], "domain_keyword": ["stun", "turn"] }),
    ] {
        push_rule(&mut rules, matcher, stun_target);
    }

    // Address rules compare the resolved address, as in Clash. Only from the first one on, because it
    // costs a lookup, and sing-box then gives the node an address instead of the name.
    let strategy = if ipv6 { "prefer_ipv4" } else { "ipv4_only" };
    let resolve = json!({ "action": "resolve", "strategy": strategy });
    let mut resolved = false;
    for (tags, (target, _)) in tags.iter().zip(&routing.rule_targets) {
        if *target == Target::Pass {
            // The lookup counts for later rules, even `no-resolve` ones. Names in the set itself do
            // not get that far in Clash.
            if tags.needs_resolve && !resolved {
                match &tags.domain {
                    Some(tag) => rules.push(with(
                        &json!({ "rule_set": [tag], "invert": true }),
                        resolve.clone(),
                    )),
                    None => {
                        rules.push(resolve.clone());
                        resolved = true;
                    }
                }
            }
            continue;
        }
        let mut used: Vec<&String> = tags.domain.iter().collect();
        if tags.needs_resolve && !resolved {
            if !used.is_empty() {
                push_rule(&mut rules, json!({ "rule_set": used }), target);
                used.clear();
            }
            rules.push(resolve.clone());
            resolved = true;
        }
        used.extend(&tags.other);
        if !used.is_empty() {
            push_rule(&mut rules, json!({ "rule_set": used }), target);
        }
    }

    push_rule(
        &mut rules,
        json!({ "network": ["udp"] }),
        &Target::RejectDrop,
    );
    if !matches!(routing.final_target, Target::Outbound(_)) {
        push_rule(&mut rules, json!({}), &routing.final_target);
    }
    Value::Array(rules)
}

fn push_rule(rules: &mut Vec<Value>, mut rule: Value, target: &Target) {
    match target {
        Target::Outbound(outbound) => {
            rule["action"] = json!("route");
            rule["outbound"] = json!(outbound);
        }
        Target::Reject => rule["action"] = json!("reject"),
        Target::RejectDrop => {
            rule["action"] = json!("reject");
            rule["method"] = json!("drop");
        }
        Target::Pass => return,
    }
    rules.push(rule);
}

/// Neighbouring routes with the same target become one rule: (domains, CIDRs, target)
fn tailscale_rules(plan: &Plan) -> Vec<(Vec<String>, Vec<String>, String)> {
    let mut rules: Vec<(Vec<String>, Vec<String>, String)> = Vec::new();
    for (route, target) in &plan.tailscale_routes {
        if rules.last().is_none_or(|(_, _, last)| last != target) {
            rules.push((Vec::new(), Vec::new(), target.clone()));
        }
        if let Some((domains, cidrs, _)) = rules.last_mut() {
            match route {
                TailscaleRoute::Domain(domain) => domains.push(domain.clone()),
                TailscaleRoute::Cidr(network, prefix) => cidrs.push(format!("{network}/{prefix}")),
            }
        }
    }
    rules
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

struct DnsSetup {
    servers: Vec<Value>,
    fake_ip: bool,
    fake_ip6: bool,
    /// Whether any AAAA record is resolved at all
    ipv6: bool,
    /// The proxied servers go through a policy that blocks, so these lookups are refused
    proxy_blocked: bool,
    /// See `look_up_here`
    look_up_here: HashSet<String>,
}

impl DnsSetup {
    fn new(plan: &Plan, routing: &Routing) -> Result<Self> {
        let mut dns = plan.dns.clone();
        if !dns.enable {
            // Clash leaves everything to the system then.
            for list in [
                &mut dns.nameserver,
                &mut dns.direct_nameserver,
                &mut dns.proxy_server_nameserver,
            ] {
                *list = vec!["system".into()];
            }
        }
        // sing-box asks one server where Clash asks all of a list at once, so take the first usable.
        let first = |tag: &str, entries: &[String]| {
            entries
                .iter()
                .find_map(|entry| dns_server(entry, tag, dns_detour(entry, plan, routing)?))
        };
        let missing = |field: &str| {
            SsconvError::InvalidRequest(format!("no DNS server in {field} works in sing-box"))
        };

        // Dialling a node starts with a lookup of its name, and perhaps of the name of the DNS server
        // for that. These two servers are asked directly whatever `#Group` they have: through a node,
        // the lookup would wait for itself. For an empty list, take a server that is asked directly.
        let defaults = DnsConfig::default();
        let stand_ins = || {
            [&dns.direct_nameserver, &dns.nameserver]
                .into_iter()
                .flatten()
                .filter(|entry| dns_detour(entry, plan, routing) == Some(None))
                .chain(&dns.default_nameserver)
                .chain(&defaults.default_nameserver)
        };
        let node = if dns.proxy_server_nameserver.is_empty() {
            stand_ins().find_map(|entry| dns_server(entry, DNS_NODE, None))
        } else {
            let mut entries = dns.proxy_server_nameserver.iter();
            entries.find_map(|entry| dns_server(entry, DNS_NODE, None))
        };
        let direct = if dns.direct_nameserver.is_empty() {
            // As in Clash, unless that is blocked: names that are connected to directly can also be
            // asked for directly.
            first(DNS_DIRECT, &dns.nameserver)
                .or_else(|| stand_ins().find_map(|entry| dns_server(entry, DNS_DIRECT, None)))
        } else {
            first(DNS_DIRECT, &dns.direct_nameserver)
        };
        let proxied = first(DNS_PROXY, &dns.nameserver);
        let proxy_blocked = proxied.is_none()
            && dns
                .nameserver
                .iter()
                .any(|entry| dns_detour(entry, plan, routing).is_none());
        if proxied.is_none() && !proxy_blocked {
            return Err(missing("nameserver"));
        }

        let direct = direct.ok_or_else(|| missing("direct_nameserver"))?;
        let direct_is_routed = !direct["detour"].is_null();
        let mut servers: Vec<Value> = proxied.into_iter().chain([direct]).collect();
        servers.push(node.ok_or_else(|| missing("proxy_server_nameserver"))?);
        if servers.iter().any(|s| !s["domain_resolver"].is_null()) {
            let entries = dns.default_nameserver.iter().chain(stand_ins());
            servers.extend(
                entries
                    .filter_map(|entry| dns_server(entry, DNS_BOOTSTRAP, None))
                    .find(|server| server["domain_resolver"].is_null()),
            );
        }

        servers.push(json!({ "type": "local", "tag": DNS_LOCAL }));

        let ipv6 = plan.dns_ipv6 && plan.request.clash_options.ipv6;
        let fake_ip = dns.enable && dns.enhanced_mode == DnsMode::FakeIp;
        let range6 = plan.fake_ip_range6.as_deref().filter(|_| fake_ip && ipv6);
        if fake_ip {
            let mut server = json!({
                "type": "fakeip",
                "tag": DNS_FAKE_IP,
                "inet4_range": fake_ip_network(&dns.fake_ip_range, "fake_ip_range", 32)?,
            });
            if let Some(range) = range6 {
                server["inet6_range"] = json!(fake_ip_network(range, "fake_ip_range6", 128)?);
            }
            servers.push(server);
        }
        for tailscale in &plan.tailscale {
            servers.push(json!({
                "type": "tailscale",
                "tag": tailscale_dns_tag(&tailscale.config.name),
                "endpoint": tailscale.config.name,
            }));
        }
        Ok(Self {
            servers,
            fake_ip,
            fake_ip6: range6.is_some(),
            ipv6,
            proxy_blocked,
            look_up_here: look_up_here(routing, direct_is_routed),
        })
    }

    /// Whether a host name dialled through this policy needs the resolver for nodes: the one that is
    /// used otherwise may be asked through the node that is being dialled.
    fn needs_node_resolver(&self, plan: &Plan, detour: &str, host: &str) -> bool {
        if !self.look_up_here.contains(detour) || host.parse::<IpAddr>().is_ok() {
            return false;
        }
        // The DNS rules have these looked up in the tailnet, the only place that knows them.
        let host = host.to_ascii_lowercase();
        !plan.tailscale_domains.iter().any(|(domain, _)| {
            host.strip_suffix(domain.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
    }

    fn to_value(&self, plan: &Plan, routing: &Routing, tags: &[RuleSetTags]) -> Value {
        let mut rules: Vec<Value> = Vec::new();
        let mut last: Option<&str> = None;
        // Mihomo takes the most specific suffix, sing-box the first rule.
        let mut tailnets: Vec<&(String, String)> = plan.tailscale_domains.iter().collect();
        tailnets.sort_by_key(|(domain, _)| std::cmp::Reverse(domain.split('.').count()));
        for (domain, outbound) in tailnets {
            if last == Some(outbound)
                && let Some(Value::Array(domains)) =
                    rules.last_mut().map(|rule| &mut rule["domain_suffix"])
            {
                domains.push(json!(domain));
                continue;
            }
            last = Some(outbound);
            rules.push(json!({
                "domain_suffix": [domain],
                "action": "route",
                "server": tailscale_dns_tag(outbound),
            }));
        }
        let local: Vec<&str> = LOCAL_REAL_IP_DNS_RULES
            .iter()
            .filter_map(|rule| rule.strip_prefix("DOMAIN-SUFFIX,")?.split(',').next())
            .collect();
        rules.push(json!({ "domain_suffix": local, "action": "route", "server": DNS_LOCAL }));

        if self.fake_ip {
            self.push_rules(
                &mut rules,
                &json!({ "domain_keyword": ["stun"] }),
                Resolver::FakeIp,
            );
        }
        // Neighbouring sets that are resolved the same way share their rules.
        let mut runs: Vec<(Vec<&String>, Resolver)> = Vec::new();
        for (tags, (_, resolver)) in tags.iter().zip(&routing.rule_targets) {
            let Some(tag) = &tags.domain else {
                continue;
            };
            let resolver = match resolver {
                Resolver::FakeIp if !self.fake_ip => Resolver::Proxied,
                resolver => *resolver,
            };
            match runs.last_mut() {
                Some((run, last)) if *last == resolver => run.push(tag),
                _ => runs.push((vec![tag], resolver)),
            }
        }
        for (tags, resolver) in runs {
            self.push_rules(&mut rules, &json!({ "rule_set": tags }), resolver);
        }

        let last_server = if routing.final_resolver == Resolver::Direct {
            DNS_DIRECT
        } else {
            if self.fake_ip {
                self.push_fake_ip_rules(&mut rules, &json!({}));
            }
            if self.proxy_blocked {
                // `final` has to be a server, but nothing gets there.
                rules.push(json!({ "action": "reject" }));
                DNS_DIRECT
            } else {
                DNS_PROXY
            }
        };
        let mut value = json!({ "servers": self.servers, "rules": rules, "final": last_server });
        if !self.ipv6 {
            value["strategy"] = json!("ipv4_only");
        }
        value
    }

    fn push_rules(&self, rules: &mut Vec<Value>, matcher: &Value, resolver: Resolver) {
        if self.fake_ip && resolver == Resolver::FakeIp {
            self.push_fake_ip_rules(rules, matcher);
        }
        let action = if resolver == Resolver::Direct {
            json!({ "action": "route", "server": DNS_DIRECT })
        } else if self.proxy_blocked {
            json!({ "action": "reject" })
        } else {
            json!({ "action": "route", "server": DNS_PROXY })
        };
        rules.push(with(matcher, action));
    }

    /// Fake-IPs for clients. Lookups by sing-box itself pass over both rules: it never uses a Fake-IP
    /// server for them, and they do not have the protocol that hijacked queries have.
    fn push_fake_ip_rules(&self, rules: &mut Vec<Value>, matcher: &Value) {
        let (fake, empty) = if self.fake_ip6 {
            (json!(["A", "AAAA"]), json!(["HTTPS", "SVCB"]))
        } else {
            (json!(["A"]), json!(["AAAA", "HTTPS", "SVCB"]))
        };
        rules.push(with(
            matcher,
            json!({ "query_type": fake, "action": "route", "server": DNS_FAKE_IP }),
        ));
        rules.push(with(
            matcher,
            json!({
                "query_type": empty,
                "protocol": ["dns"],
                "action": "predefined",
                "rcode": "NOERROR",
            }),
        ));
    }
}

/// The policies that may look a name up on this side instead of handing it to the other end, with a
/// server that may be asked through a node: a tunnel follows the DNS rules for that, and a direct
/// connection asks `dns-direct`.
fn look_up_here(routing: &Routing, direct_is_routed: bool) -> HashSet<String> {
    let mut policies = routing.tunnels.clone();
    if direct_is_routed {
        policies.insert(DIRECT.into());
    }
    if !policies.is_empty() {
        for index in group_order(&routing.groups) {
            let group = &routing.groups[index];
            if group.members.iter().any(|m| policies.contains(m)) {
                policies.insert(group.name.clone());
            }
        }
    }
    policies
}

fn with(matcher: &Value, rest: Value) -> Value {
    let mut rule = matcher.clone();
    if let (Value::Object(rule), Value::Object(rest)) = (&mut rule, rest) {
        rule.extend(rest);
    }
    rule
}

fn tailscale_dns_tag(outbound: &str) -> String {
    format!("dns-tailscale-{outbound}")
}

/// The `detour` from the `#Group` of a nameserver, None for a direct connection. The outer None
/// means that nothing gets through: in Mihomo that is also so for a connection through PASS.
fn dns_detour(entry: &str, plan: &Plan, routing: &Routing) -> Option<Option<String>> {
    let params = entry.split_once('#').map_or("", |(_, params)| params);
    let Some(policy) = params
        .split('&')
        .rfind(|param| !param.is_empty() && !param.contains('='))
    else {
        return Some(None);
    };
    let name = match plan.policy(policy) {
        Ok(Policy::Direct) => return Some(None),
        Ok(Policy::Reject | Policy::RejectDrop | Policy::Pass) => return None,
        Ok(Policy::Named(name)) => name,
        // `RULES`, an interface, or a node that was skipped: not without the proxy.
        Err(_) => plan.primary_group.clone()?,
    };
    match routing.target(name) {
        Target::Outbound(name) => Some(Some(name)),
        Target::Reject | Target::RejectDrop | Target::Pass => None,
    }
}

/// A Clash nameserver such as `https://1.1.1.1/dns-query#Proxy` as a sing-box server; None when
/// sing-box cannot use it. For its group, see `dns_detour`.
fn dns_server(entry: &str, tag: &str, detour: Option<String>) -> Option<Value> {
    let (address, fragment) = entry.trim().split_once('#').unwrap_or((entry.trim(), ""));
    let is_set = |option: &str| fragment.split('&').any(|param| param == option);
    let http3 = is_set("h3=true");
    let insecure = is_set("skip-cert-verify=true");

    if matches!(address, "system" | "system://") {
        return Some(json!({ "type": "local", "tag": tag }));
    }
    if let Some(interface) = address.strip_prefix("dhcp://") {
        let mut server = json!({ "type": "dhcp", "tag": tag });
        if !matches!(interface, "" | "auto" | "system") {
            server["interface"] = json!(interface);
        }
        return Some(server);
    }
    let (scheme, rest) = address.split_once("://").unwrap_or(("udp", address));
    let kind = match scheme {
        "udp" | "tcp" | "tls" | "quic" => scheme,
        "https" if http3 => "h3",
        "https" => "https",
        _ => return None,
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    let mut server = json!({ "type": kind, "tag": tag, "server": host });
    if let Some(port) = port {
        server["server_port"] = json!(port);
    }
    if matches!(kind, "https" | "h3") && !matches!(path, "" | "/" | "/dns-query") {
        server["path"] = json!(path);
    }
    if insecure && !matches!(kind, "udp" | "tcp") {
        server["tls"] = json!({ "enabled": true, "insecure": true });
    }
    if host.parse::<IpAddr>().is_err() {
        server["domain_resolver"] = json!(DNS_BOOTSTRAP);
    }
    if let Some(detour) = detour {
        server["detour"] = json!(detour);
    }
    Some(server)
}

/// `host`, `host:port`, `[v6]:port` or a bare IPv6 address
fn split_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.parse::<IpAddr>().is_ok() {
        return Some((authority.to_string(), None));
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (host, port) = rest.split_once(']')?;
            host.parse::<IpAddr>().ok()?;
            (host, port.strip_prefix(':'))
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(port) => Some(port.parse().ok().filter(|&port| port != 0)?),
        None => None,
    };
    let valid = !host.is_empty() && !host.contains(char::is_whitespace);
    valid.then(|| (host.to_string(), port))
}

/// `198.18.0.1/16` as the network it is in: sing-box takes the address as the start of the range.
fn network(range: &str, field: &str) -> Result<String> {
    let invalid = || SsconvError::InvalidRequest(format!("dns {field} is not an IP range"));
    let (address, prefix) = range.trim().split_once('/').ok_or_else(invalid)?;
    let address: IpAddr = address.parse().map_err(|_| invalid())?;
    let prefix: u32 = prefix.parse().map_err(|_| invalid())?;
    let network = match address {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            IpAddr::from((u32::from(ip) & mask).to_be_bytes())
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            IpAddr::from((u128::from(ip) & mask).to_be_bytes())
        }
        _ => return Err(invalid()),
    };
    Ok(format!("{network}/{prefix}"))
}

/// `bits` is the length of an address in this family.
fn fake_ip_network(range: &str, field: &str, bits: u32) -> Result<String> {
    let network = network(range, field)?;
    let is_v6 = network.contains(':');
    let prefix = network
        .rsplit('/')
        .next()
        .and_then(|p| p.parse::<u32>().ok());
    // sing-box needs addresses to hand out, besides the first and the last one.
    if is_v6 != (bits == 128) || prefix.is_none_or(|prefix| prefix > bits - 2) {
        return Err(SsconvError::InvalidRequest(format!(
            "dns {field} must be an IPv{} range of /{} or larger",
            if bits == 128 { 6 } else { 4 },
            bits - 2
        )));
    }
    Ok(network)
}

// ---------------------------------------------------------------------------
// Log, inbounds, experimental
// ---------------------------------------------------------------------------

fn log_options(plan: &Plan) -> Value {
    let level = match plan.request.clash_options.log_level.as_str() {
        "silent" => return json!({ "disabled": true }),
        "debug" => "debug",
        "warning" | "warn" => "warn",
        "error" => "error",
        _ => "info",
    };
    json!({ "level": level, "timestamp": true })
}

fn inbounds(plan: &Plan, tun: &TunConfig) -> Result<Value> {
    let options = &plan.request.clash_options;
    let mut inbounds = Vec::new();
    if tun.enable {
        for address in &tun.inet6_address {
            let valid = address.split_once('/').is_some_and(|(ip, prefix)| {
                ip.parse::<IpAddr>().is_ok() && prefix.parse::<u8>().is_ok_and(|p| p <= 128)
            });
            if !valid {
                return Err(SsconvError::InvalidRequest(
                    "tun inet6_address is not an address with a prefix".into(),
                ));
            }
        }
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "address": tun_addresses(plan, tun),
            "auto_route": tun.auto_route,
            "strict_route": tun.strict_route,
        }));
    }
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if options.allow_lan { "::" } else { "127.0.0.1" },
        "listen_port": options.mixed_port,
    }));
    Ok(Value::Array(inbounds))
}

fn tun_addresses(plan: &Plan, tun: &TunConfig) -> Vec<String> {
    let mut addresses = vec![tun_address(&plan.dns.fake_ip_range).to_string()];
    addresses.extend(tun.inet6_address.iter().cloned());
    addresses
}

/// The address after that of `172.19.0.1/30`
fn next_address(address: &str) -> Option<IpAddr> {
    Some(match address.split_once('/')?.0.parse().ok()? {
        IpAddr::V4(ip) => IpAddr::from(u32::from(ip).checked_add(1)?.to_be_bytes()),
        IpAddr::V6(ip) => IpAddr::from(u128::from(ip).checked_add(1)?.to_be_bytes()),
    })
}

/// A private address for the TUN interface that is not a Fake-IP
fn tun_address(fake_ip_range: &str) -> &'static str {
    let fake_ip = fake_ip_range
        .split_once('/')
        .and_then(|(ip, prefix)| Some((ip.parse::<Ipv4Addr>().ok()?, prefix.parse::<u32>().ok()?)));
    let overlaps = |address: Ipv4Addr| {
        fake_ip.is_some_and(|(ip, prefix)| {
            let mask = u32::MAX.checked_shl(32 - prefix.min(30)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(address) & mask
        })
    };
    if overlaps(Ipv4Addr::new(172, 19, 0, 1)) {
        "10.255.19.1/30"
    } else {
        "172.19.0.1/30"
    }
}

fn experimental(plan: &Plan) -> Value {
    let mut value = json!({ "cache_file": { "enabled": true, "store_fakeip": true } });
    let controller = plan.request.clash_options.external_controller.trim();
    if !controller.is_empty() {
        value["clash_api"] = json!({ "external_controller": controller });
    }
    value
}

// ---------------------------------------------------------------------------
// Tailscale
// ---------------------------------------------------------------------------

fn tailscale_endpoint(tailscale: &PlannedTailscale, plan: &Plan) -> Value {
    let config = tailscale.config;
    let mut endpoint = Map::new();
    endpoint.insert("type".into(), json!("tailscale"));
    endpoint.insert("tag".into(), json!(config.name));
    for (key, value) in [
        ("state_directory", &tailscale.state_dir),
        ("auth_key", &config.auth_key),
        ("control_url", &config.control_url),
        ("hostname", &config.hostname),
        ("exit_node", &config.exit_node),
    ] {
        if let Some(value) = value.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            endpoint.insert(key.into(), json!(value));
        }
    }
    for (key, value) in [
        ("ephemeral", config.ephemeral),
        ("accept_routes", config.accept_routes),
        (
            "exit_node_allow_lan_access",
            config.exit_node_allow_lan_access,
        ),
    ] {
        if let Some(value) = value {
            endpoint.insert(key.into(), json!(value));
        }
    }
    let detour = config.dialer_proxy.as_deref().map(str::trim);
    match detour
        .filter(|name| !name.is_empty())
        .and_then(|name| detour_tag(plan, name))
    {
        Some(detour) => {
            endpoint.insert("detour".into(), json!(detour));
        }
        None => insert_ip_version(&mut endpoint, config.ip_version.as_deref()),
    }
    Value::Object(endpoint)
}

fn warn_about_tailscale(outbounds: &[PlannedTailscale], warnings: &mut Vec<String>) {
    let mut left_out = Vec::new();
    for config in outbounds.iter().map(|t| t.config) {
        let set = |value: &Option<String>| value.as_deref().is_some_and(|v| !v.trim().is_empty());
        let fields: Vec<&str> = [
            ("advertise-tags", !config.advertise_tags.is_empty()),
            ("udp: false", !config.udp),
            ("interface-name", set(&config.interface_name)),
            ("routing-mark", config.routing_mark.is_some()),
        ]
        .into_iter()
        .filter_map(|(field, is_set)| is_set.then_some(field))
        .collect();
        if !fields.is_empty() {
            left_out.push(format!("{} ({})", config.name, fields.join(", ")));
        }
    }
    if !left_out.is_empty() {
        warnings.push(format!(
            "Left out Tailscale settings that not every sing-box version has: {}.",
            name_list(&left_out)
        ));
    }
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

struct Node {
    name: String,
    main: Value,
    /// An outbound that carries `main`, for ShadowTLS
    carrier: Option<Value>,
    is_endpoint: bool,
    dialer_proxy: Option<String>,
}

impl Node {
    fn into_values(self, plan: &Plan, dns: &DnsSetup, names: &mut HashSet<String>) -> Vec<Value> {
        let detour = self
            .dialer_proxy
            .as_deref()
            .and_then(|name| detour_tag(plan, name));
        let Self {
            name,
            mut main,
            carrier,
            ..
        } = self;
        let Some(mut carrier) = carrier else {
            set_detour(&mut main, detour, plan, dns);
            return vec![main];
        };
        let mut tag = format!("{name} shadow-tls");
        while !names.insert(tag.clone()) {
            tag.push('+');
        }
        carrier["tag"] = json!(tag);
        set_detour(&mut carrier, detour, plan, dns);
        main["detour"] = json!(tag);
        vec![main, carrier]
    }
}

/// sing-box ignores, or refuses, the other dial fields next to a `detour`. Without a resolver, the
/// other end looks up the name of the server.
fn set_detour(outbound: &mut Value, detour: Option<String>, plan: &Plan, dns: &DnsSetup) {
    let (Value::Object(outbound), Some(detour)) = (outbound, detour) else {
        return;
    };
    for key in ["tcp_fast_open", "tcp_multi_path"] {
        outbound.shift_remove(key);
    }
    let server = outbound.get("server").and_then(Value::as_str);
    if server.is_some_and(|server| dns.needs_node_resolver(plan, &detour, server)) {
        let resolver = outbound.entry("domain_resolver");
        resolver.or_insert_with(|| json!(DNS_NODE));
    } else {
        outbound.shift_remove("domain_resolver");
    }
    outbound.insert("detour".into(), json!(detour));
}

/// A Clash proxy mapping, read as loosely as Mihomo does
struct Proxy<'a>(&'a Mapping);

impl<'a> Proxy<'a> {
    fn get(&self, key: &str) -> Option<&'a Yaml> {
        self.0.get(key).filter(|value| !value.is_null())
    }

    /// None when empty. Passwords and short IDs are often unquoted numbers.
    fn text(&self, key: &str) -> Option<String> {
        self.get(key).and_then(scalar).filter(|s| !s.is_empty())
    }

    fn flag(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            Yaml::Bool(value) => Some(*value),
            Yaml::Number(value) => Some(value.as_i64() != Some(0)),
            Yaml::String(value) => value.parse().ok(),
            _ => None,
        }
    }

    fn is_on(&self, key: &str) -> bool {
        self.flag(key) == Some(true)
    }

    fn number(&self, key: &str) -> Option<u64> {
        self.text(key)?.parse().ok()
    }

    fn list(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Yaml::Sequence(items)) => items.iter().filter_map(scalar).collect(),
            Some(value) => scalar(value).into_iter().collect(),
            None => Vec::new(),
        }
    }

    fn map(&self, key: &str) -> Option<Proxy<'a>> {
        self.get(key)?.as_mapping().map(Proxy)
    }

    /// Header names with their values. sing-box 1.15 does not load a file with an invalid one.
    fn headers(&self, key: &str) -> std::result::Result<Headers, String> {
        let Some(Proxy(headers)) = self.map(key) else {
            return Ok(Vec::new());
        };
        let headers: Headers = headers
            .iter()
            .filter_map(|(name, value)| {
                let values = match value {
                    Yaml::Sequence(items) => items.iter().filter_map(scalar).collect(),
                    value => vec![scalar(value)?],
                };
                Some((scalar(name)?, values))
            })
            .collect();
        let valid = headers.iter().all(|(name, values)| {
            is_header_name(name)
                && values
                    .iter()
                    .all(|value| !value.contains(|c: char| c.is_ascii_control() && c != '\t'))
        });
        valid
            .then_some(headers)
            .ok_or_else(|| "invalid header".into())
    }
}

type Headers = Vec<(String, Vec<String>)>;

fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// For host names other than the server's own
fn check_host(host: &str) -> std::result::Result<(), String> {
    if host.contains(|c: char| c.is_control()) {
        return Err("invalid host".into());
    }
    Ok(())
}

fn scalar(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(value) => Some(value.clone()),
        Yaml::Number(value) => Some(value.to_string()),
        Yaml::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn insert_list(map: &mut Map<String, Value>, key: &str, items: &[String]) {
    if !items.is_empty() {
        map.insert(key.into(), json!(items));
    }
}

/// The result is checked as strictly as sing-box does: it refuses the whole file for one bad value.
fn translate_node(name: &str, mapping: &Mapping, minor: u32) -> std::result::Result<Node, String> {
    let proxy = Proxy(mapping);
    let clash_type = proxy.text("type").unwrap_or_default();
    let mut carrier = None;
    let mut out = Map::new();
    let kind = match clash_type.as_str() {
        "ss" => "shadowsocks",
        "vmess" | "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "anytls" | "http"
        | "ssh" | "wireguard" => &clash_type,
        "socks5" => "socks",
        // The plan takes care of the others.
        "direct" => return Err("direct with dialer-proxy".into()),
        "" => return Err("no type".into()),
        _ => return Err(clash_type),
    };
    out.insert("type".into(), json!(kind));
    out.insert("tag".into(), json!(name));
    if kind != "wireguard" {
        // Hysteria nodes may have only a port range.
        let port = match server_port(&proxy) {
            None if kind.starts_with("hysteria") && !proxy.list("ports").is_empty() => None,
            port => Some(port.ok_or("no valid port")?),
        };
        out.insert("server".into(), json!(server_host(&proxy)?));
        if let Some(port) = port {
            out.insert("server_port".into(), json!(port));
        }
    }

    match kind {
        "shadowsocks" => carrier = shadowsocks(&proxy, &mut out)?,
        "vmess" => vmess(&proxy, &mut out)?,
        "vless" => vless(&proxy, &mut out)?,
        "trojan" => trojan(&proxy, &mut out)?,
        "hysteria" => hysteria(&proxy, &mut out)?,
        "hysteria2" => hysteria2(&proxy, &mut out)?,
        "tuic" => tuic(&proxy, &mut out)?,
        "anytls" => anytls(&proxy, &mut out)?,
        "socks" => {
            if proxy.is_on("tls") {
                return Err("socks5 over TLS".into());
            }
            out.insert("version".into(), json!("5"));
            insert_login(&proxy, &mut out);
        }
        "http" => {
            insert_login(&proxy, &mut out);
            insert_tls(&proxy, &mut out, Tls::IfSet)?;
            // sing-box 1.15 would offer HTTP/2, which many of these servers accept but cannot do.
            if let Some(tls) = out.get_mut("tls") {
                tls["alpn"] = json!(["http/1.1"]);
            }
            insert_headers(&mut out, proxy.headers("headers")?);
        }
        "ssh" => ssh(&proxy, &mut out)?,
        "wireguard" => wireguard(&proxy, &mut out, minor)?,
        _ => {}
    }

    // The others are TCP only, or have no such switch.
    let has_network = matches!(
        kind,
        "shadowsocks" | "vmess" | "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "socks"
    );
    if has_network && proxy.flag("udp") == Some(false) {
        out.insert("network".into(), json!("tcp"));
    }
    let dial = match &mut carrier {
        Some(Value::Object(carrier)) => carrier,
        _ => &mut out,
    };
    // sing-box refuses it for AnyTLS.
    if proxy.is_on("tfo") && kind != "anytls" {
        dial.insert("tcp_fast_open".into(), json!(true));
    }
    if proxy.is_on("mptcp") {
        dial.insert("tcp_multi_path".into(), json!(true));
    }
    insert_ip_version(dial, proxy.text("ip-version").as_deref());

    Ok(Node {
        name: name.to_string(),
        main: Value::Object(out),
        carrier,
        is_endpoint: kind == "wireguard",
        dialer_proxy: proxy.text("dialer-proxy"),
    })
}

fn server_host(proxy: &Proxy) -> std::result::Result<String, String> {
    let server = proxy.text("server").ok_or("no server")?;
    let host = server.trim().trim_matches(['[', ']']);
    if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c.is_control() || c == '/') {
        return Err("no valid server".into());
    }
    Ok(host.to_string())
}

fn server_port(proxy: &Proxy) -> Option<u16> {
    let port = u16::try_from(proxy.number("port")?).ok()?;
    (port != 0).then_some(port)
}

fn insert_ip_version(out: &mut Map<String, Value>, version: Option<&str>) {
    let strategy = match version {
        Some("ipv4") => "ipv4_only",
        Some("ipv6") => "ipv6_only",
        Some("ipv4-prefer") => "prefer_ipv4",
        Some("ipv6-prefer") => "prefer_ipv6",
        _ => return,
    };
    out.insert(
        "domain_resolver".into(),
        json!({ "server": DNS_NODE, "strategy": strategy }),
    );
}

fn insert_login(proxy: &Proxy, out: &mut Map<String, Value>) {
    for key in ["username", "password"] {
        if let Some(value) = proxy.text(key) {
            out.insert(key.into(), json!(value));
        }
    }
}

fn insert_headers(out: &mut Map<String, Value>, headers: Headers) {
    if !headers.is_empty() {
        out.insert("headers".into(), headers.into_iter().collect());
    }
}

fn required(proxy: &Proxy, key: &str) -> std::result::Result<String, String> {
    proxy.text(key).ok_or_else(|| format!("no {key}"))
}

fn shadowsocks(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
) -> std::result::Result<Option<Value>, String> {
    let cipher = required(proxy, "cipher")?.to_ascii_lowercase();
    let method = match cipher.as_str() {
        "plain" | "none" => "none",
        "chacha20-poly1305" => "chacha20-ietf-poly1305",
        "aes-128-gcm"
        | "aes-192-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305"
        | "aes-128-ctr"
        | "aes-192-ctr"
        | "aes-256-ctr"
        | "aes-128-cfb"
        | "aes-192-cfb"
        | "aes-256-cfb"
        | "rc4-md5"
        | "chacha20-ietf"
        | "xchacha20" => &cipher,
        _ => return Err(format!("ss cipher {cipher}")),
    };
    out.insert("method".into(), json!(method));
    let password = proxy.text("password").unwrap_or_default();
    if is_sip2022_cipher(method) {
        let length = if method.contains("aes-128") { 16 } else { 32 };
        let single_key = method.ends_with("chacha20-poly1305");
        let valid = password
            .split(':')
            .all(|key| STANDARD.decode(key).is_ok_and(|key| key.len() == length));
        if !valid || single_key && password.contains(':') {
            return Err("invalid ss key".into());
        }
    } else if password.is_empty() && method != "none" {
        return Err("no password".into());
    }
    out.insert("password".into(), json!(password));

    if proxy.is_on("udp-over-tcp") {
        // Mihomo's default is version 1.
        let version = match proxy.number("udp-over-tcp-version") {
            Some(2) => 2,
            _ => 1,
        };
        out.insert(
            "udp_over_tcp".into(),
            json!({ "enabled": true, "version": version }),
        );
    } else {
        insert_multiplex(proxy, out)?;
    }

    let Some(plugin) = proxy.text("plugin") else {
        return Ok(None);
    };
    let empty = Mapping::new();
    let options = proxy.map("plugin-opts").unwrap_or(Proxy(&empty));
    match plugin.as_str() {
        "obfs" => {
            let mode = options.text("mode").unwrap_or_default();
            if !matches!(mode.as_str(), "http" | "tls") {
                return Err("obfs mode".into());
            }
            let host = options.text("host").unwrap_or_else(|| "bing.com".into());
            check_host(&host)?;
            out.insert("plugin".into(), json!("obfs-local"));
            out.insert(
                "plugin_opts".into(),
                json!(format!("obfs={mode};obfs-host={}", plugin_value(&host))),
            );
            Ok(None)
        }
        "v2ray-plugin" => {
            let unsupported = ["skip-cert-verify", "v2ray-http-upgrade", "ech-opts"]
                .into_iter()
                .chain(["fingerprint", "certificate", "private-key"])
                .find(|key| options.is_on(key) || options.text(key).is_some_and(|v| v != "false"));
            if let Some(key) = unsupported {
                return Err(format!("v2ray-plugin {key}"));
            }
            if options.text("mode").is_none_or(|mode| mode != "websocket") {
                return Err("v2ray-plugin mode".into());
            }
            if options.map("ech-opts").is_some() || !options.headers("headers")?.is_empty() {
                return Err("v2ray-plugin options".into());
            }
            let mut text = "mode=websocket".to_string();
            if options.is_on("tls") {
                text += ";tls";
            }
            let host = options.text("host").unwrap_or_else(|| "bing.com".into());
            check_host(&host)?;
            text += &format!(";host={}", plugin_value(&host));
            if let Some(path) = options.text("path") {
                check_path(&path)?;
                text += &format!(";path={}", plugin_value(&path));
            }
            if options.flag("mux") == Some(false) {
                text += ";mux=0";
            }
            out.insert("plugin".into(), json!("v2ray-plugin"));
            out.insert("plugin_opts".into(), json!(text));
            Ok(None)
        }
        "shadow-tls" => shadow_tls(proxy, &options, out).map(Some),
        _ => Err(format!("ss plugin {plugin}")),
    }
}

/// Escaped for a SIP003 option string
fn plugin_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace('=', "\\=")
}

/// The ShadowTLS outbound takes over the server address, and the Shadowsocks one dials through it.
fn shadow_tls(
    proxy: &Proxy,
    options: &Proxy,
    out: &mut Map<String, Value>,
) -> std::result::Result<Value, String> {
    let version = options.number("version").unwrap_or(2);
    if !(1..=3).contains(&version) {
        return Err("shadow-tls version".into());
    }
    let mut carrier = json!({
        "type": "shadowtls",
        "tag": "",
        "server": out.shift_remove("server"),
        "server_port": out.shift_remove("server_port"),
        "version": version,
    });
    match options.text("password") {
        Some(password) if version > 1 => carrier["password"] = json!(password),
        None if version > 1 => return Err("no shadow-tls password".into()),
        _ => {}
    }
    check_tls_fields(options)?;
    let host = required(options, "host")?;
    check_host(&host)?;
    let mut tls = json!({ "enabled": true, "server_name": host });
    if options.is_on("skip-cert-verify") {
        tls["insecure"] = json!(true);
    }
    let alpn = options.list("alpn");
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }
    if version > 1
        && let Some(fingerprint) = client_fingerprint(proxy)
    {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
    }
    carrier["tls"] = tls;
    // UDP would go to the server without the disguise.
    if !out.contains_key("udp_over_tcp") {
        out.insert("network".into(), json!("tcp"));
    }
    Ok(carrier)
}

fn vmess(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    out.insert("uuid".into(), json!(required(proxy, "uuid")?));
    let security = proxy.text("cipher").unwrap_or_else(|| "auto".into());
    if !matches!(
        security.as_str(),
        "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305"
    ) {
        return Err(format!("vmess cipher {security}"));
    }
    // With TLS, sing-box takes `auto` as `zero`, which Xray servers refuse since 26.12. Mihomo uses a
    // real cipher, and every server has this one.
    let security = if security == "auto" && proxy.is_on("tls") {
        "aes-128-gcm"
    } else {
        &security
    };
    out.insert("security".into(), json!(security));
    if let Some(alter_id) = proxy.number("alterId").filter(|&id| id > 0) {
        out.insert("alter_id".into(), json!(alter_id.min(u16::MAX.into())));
    }
    for (clash, key) in [
        ("global-padding", "global_padding"),
        ("authenticated-length", "authenticated_length"),
    ] {
        if proxy.is_on(clash) {
            out.insert(key.into(), json!(true));
        }
    }
    let encoding = match proxy.text("packet-encoding").as_deref() {
        Some("packetaddr" | "packet") => Some("packetaddr"),
        Some("xudp") => Some("xudp"),
        _ if proxy.is_on("xudp") => Some("xudp"),
        _ if proxy.is_on("packet-addr") => Some("packetaddr"),
        _ => None,
    };
    if let Some(encoding) = encoding {
        out.insert("packet_encoding".into(), json!(encoding));
    }
    insert_tls(proxy, out, Tls::IfSet)?;
    insert_transport(proxy, out)?;
    insert_multiplex(proxy, out)
}

fn vless(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    out.insert("uuid".into(), json!(required(proxy, "uuid")?));
    if proxy.text("encryption").is_some_and(|e| e != "none") {
        return Err("vless encryption".into());
    }
    let flow = proxy.text("flow");
    match flow.as_deref() {
        None => {}
        Some("xtls-rprx-vision") => {
            out.insert("flow".into(), json!("xtls-rprx-vision"));
        }
        Some(flow) => return Err(format!("vless flow {flow}")),
    }
    // sing-box uses xudp when nothing is set, like Mihomo.
    if matches!(
        proxy.text("packet-encoding").as_deref(),
        Some("packetaddr" | "packet")
    ) || proxy.is_on("packet-addr")
    {
        out.insert("packet_encoding".into(), json!("packetaddr"));
    }
    insert_tls(proxy, out, Tls::IfSet)?;
    insert_transport(proxy, out)?;
    if flow.is_none() {
        insert_multiplex(proxy, out)?;
    }
    Ok(())
}

fn trojan(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    out.insert("password".into(), json!(required(proxy, "password")?));
    if proxy.map("ss-opts").is_some_and(|o| o.is_on("enabled")) {
        return Err("trojan ss-opts".into());
    }
    insert_tls(proxy, out, Tls::Always)?;
    insert_transport(proxy, out)?;
    insert_multiplex(proxy, out)
}

fn hysteria(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    // The second is the name in Stash. In links it has the kind of `obfs`, of which there is only one.
    let mut protocols = ["protocol", "obfs-protocol"]
        .into_iter()
        .filter_map(|key| proxy.text(key));
    if protocols.any(|p| !matches!(p.as_str(), "udp" | "xplus")) {
        return Err("hysteria protocol".into());
    }
    insert_port_hopping(proxy, out)?;
    for (clash, key) in [("up", "up_mbps"), ("down", "down_mbps")] {
        // `up-speed` is the name in Stash, for a plain number. Mihomo prefers it, and drops a fraction.
        let speed = proxy
            .text(&format!("{clash}-speed"))
            .and_then(|speed| mbps(speed.split('.').next()?))
            .or_else(|| mbps(&proxy.text(clash)?));
        out.insert(
            key.into(),
            json!(speed.ok_or_else(|| format!("no {clash} speed"))?),
        );
    }
    if let Some(obfs) = proxy.text("obfs") {
        out.insert("obfs".into(), json!(obfs));
    }
    if let Some(auth) = proxy.text("auth-str") {
        out.insert("auth_str".into(), json!(auth));
    } else if let Some(auth) = proxy.text("auth") {
        STANDARD.decode(&auth).map_err(|_| "invalid auth")?;
        out.insert("auth".into(), json!(auth));
    }
    insert_tls(proxy, out, Tls::Quic)
}

fn hysteria2(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    if proxy.map("realm-opts").is_some_and(|o| o.is_on("enable")) {
        return Err("hysteria2 realm".into());
    }
    insert_port_hopping(proxy, out)?;
    for (clash, key) in [("up", "up_mbps"), ("down", "down_mbps")] {
        if let Some(speed) = proxy.text(clash).and_then(|speed| mbps(&speed)) {
            out.insert(key.into(), json!(speed));
        }
    }
    match proxy.text("obfs").as_deref() {
        None => {}
        Some("salamander") => {
            let password = required(proxy, "obfs-password")?;
            out.insert(
                "obfs".into(),
                json!({ "type": "salamander", "password": password }),
            );
        }
        Some(obfs) => return Err(format!("hysteria2 obfs {obfs}")),
    }
    if let Some(password) = proxy.text("password") {
        out.insert("password".into(), json!(password));
    }
    insert_tls(proxy, out, Tls::Quic)
}

/// `443,8000-9000` becomes `443:443` and `8000:9000`
fn insert_port_hopping(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
) -> std::result::Result<(), String> {
    let mut ranges = Vec::new();
    for item in proxy.list("ports") {
        for range in item.split([',', '/']).map(str::trim) {
            let (from, to) = range.split_once('-').unwrap_or((range, range));
            match (from.trim().parse::<u16>(), to.trim().parse::<u16>()) {
                (Ok(from), Ok(to)) if 0 < from && from <= to => ranges.push(format!("{from}:{to}")),
                _ => return Err("invalid ports".into()),
            }
        }
    }
    if ranges.is_empty() {
        return Ok(());
    }
    insert_list(out, "server_ports", &ranges);
    // May be a range such as `15-30`; five seconds is the least sing-box accepts.
    let interval = proxy.text("hop-interval").and_then(|text| {
        let first = text.split('-').next()?.trim().trim_end_matches('s');
        first.parse::<u64>().ok()
    });
    if let Some(interval) = interval.filter(|&interval| interval > 0) {
        out.insert("hop_interval".into(), json!(seconds(interval.max(5))));
    }
    Ok(())
}

/// `100`, `100 Mbps` or `12 MBps`, rounded up
fn mbps(speed: &str) -> Option<u64> {
    let speed = speed.trim();
    let digits = speed.find(|c: char| !c.is_ascii_digit());
    let (number, unit) = speed.split_at(digits.unwrap_or(speed.len()));
    let number: u64 = number.parse().ok().filter(|&n| n > 0)?;
    let bits = match unit.trim() {
        "" => 1_000_000,
        unit => {
            let unit = unit.strip_suffix("ps")?;
            let bits: u64 = if unit.ends_with('B') { 8 } else { 1 };
            let prefix = unit.strip_suffix(['b', 'B'])?;
            bits * match prefix {
                "" => 1,
                "K" => 1_000,
                "M" => 1_000_000,
                "G" => 1_000_000_000,
                "T" => 1_000_000_000_000,
                _ => return None,
            }
        }
    };
    // Anything above this is a mistake, and would overflow in sing-box.
    Some(
        number
            .saturating_mul(bits)
            .div_ceil(1_000_000)
            .min(1_000_000),
    )
}

fn tuic(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    if proxy.text("token").is_some() {
        return Err("tuic v4".into());
    }
    let uuid = required(proxy, "uuid")?;
    if !is_uuid(&uuid) {
        return Err("invalid uuid".into());
    }
    out.insert("uuid".into(), json!(uuid));
    if let Some(password) = proxy.text("password") {
        out.insert("password".into(), json!(password));
    }
    if let Some(control) = proxy
        .text("congestion-controller")
        .filter(|c| matches!(c.as_str(), "cubic" | "new_reno" | "bbr"))
    {
        out.insert("congestion_control".into(), json!(control));
    }
    if proxy.is_on("udp-over-stream") {
        out.insert("udp_over_stream".into(), json!(true));
    } else if let Some(mode) = proxy
        .text("udp-relay-mode")
        .filter(|m| matches!(m.as_str(), "native" | "quic"))
    {
        out.insert("udp_relay_mode".into(), json!(mode));
    }
    if proxy.is_on("reduce-rtt") {
        out.insert("zero_rtt_handshake".into(), json!(true));
    }
    if let Some(interval) = proxy.number("heartbeat-interval").filter(|&ms| ms > 0) {
        out.insert(
            "heartbeat".into(),
            json!(format!("{}ms", interval.min(3_600_000))),
        );
    }
    insert_tls(proxy, out, Tls::Quic)?;
    // Mihomo has this option for TUIC only, and sing-box refuses it together with REALITY.
    if proxy.is_on("disable-sni") {
        out["tls"]["disable_sni"] = json!(true);
    }
    if proxy.list("alpn").is_empty() {
        out["tls"]["alpn"] = json!(["h3"]);
    }
    // An address to use instead of looking up `server`, which stays the name in the certificate.
    if let Some(ip) = proxy.text("ip").filter(|ip| ip.parse::<IpAddr>().is_ok()) {
        if out["tls"]["server_name"].is_null() {
            out["tls"]["server_name"] = out["server"].clone();
        }
        out.insert("server".into(), json!(ip));
    }
    Ok(())
}

fn is_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    match bytes.len() {
        36 => bytes.iter().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        }),
        32 => bytes.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    }
}

fn anytls(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    out.insert("password".into(), json!(required(proxy, "password")?));
    for (clash, key) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
    ] {
        if let Some(timeout) = proxy.number(clash).filter(|&timeout| timeout > 0) {
            out.insert(key.into(), json!(seconds(timeout)));
        }
    }
    if let Some(sessions) = proxy.number("min-idle-session").filter(|&n| n > 0) {
        out.insert("min_idle_session".into(), json!(sessions.min(1000)));
    }
    insert_tls(proxy, out, Tls::Always)
}

fn ssh(proxy: &Proxy, out: &mut Map<String, Value>) -> std::result::Result<(), String> {
    for (clash, key) in [("username", "user"), ("password", "password")] {
        if let Some(value) = proxy.text(clash) {
            out.insert(key.into(), json!(value));
        }
    }
    if let Some(key) = proxy.text("private-key") {
        // Otherwise it is the name of a file on the device.
        if !key.contains("PRIVATE KEY") {
            return Err("ssh private key file".into());
        }
        let passphrase = proxy.text("private-key-passphrase");
        if !is_ssh_key(&key, passphrase.is_some()) {
            return Err("invalid ssh private key".into());
        }
        let lines: Vec<&str> = key.trim().lines().map(str::trim_end).collect();
        out.insert("private_key".into(), json!(lines));
        if let Some(passphrase) = passphrase {
            out.insert("private_key_passphrase".into(), json!(passphrase));
        }
    }
    let host_keys = proxy.list("host-key");
    let valid = |key: &String| {
        let mut parts = key.split_whitespace();
        let kind = parts.next().unwrap_or_default();
        // The data starts with the length and name of the key type.
        parts
            .next()
            .and_then(|data| STANDARD.decode(data).ok())
            .is_some_and(|data| data.get(4..4 + kind.len()) == Some(kind.as_bytes()))
    };
    if !host_keys.iter().all(valid) {
        return Err("invalid ssh host key".into());
    }
    insert_list(out, "host_key", &host_keys);
    insert_list(
        out,
        "host_key_algorithms",
        &proxy.list("host-key-algorithms"),
    );
    Ok(())
}

/// PEM with what its first line promises, and not encrypted unless there is a passphrase
fn is_ssh_key(pem: &str, has_passphrase: bool) -> bool {
    let Some((head, rest)) = pem.trim().split_once('\n') else {
        return false;
    };
    let Some((body, end)) = rest.rsplit_once('\n') else {
        return false;
    };
    let Ok(data) = STANDARD.decode(body.split_whitespace().collect::<String>()) else {
        return false;
    };
    if !end.starts_with("-----END ") {
        return false;
    }
    match head.trim_end() {
        "-----BEGIN OPENSSH PRIVATE KEY-----" => data
            .strip_prefix(b"openssh-key-v1\0")
            // The cipher name, with its length in front
            .is_some_and(|rest| has_passphrase || rest.starts_with(b"\0\0\0\x04none")),
        "-----BEGIN PRIVATE KEY-----"
        | "-----BEGIN RSA PRIVATE KEY-----"
        | "-----BEGIN EC PRIVATE KEY-----" => data.first() == Some(&0x30),
        _ => false,
    }
}

fn wireguard(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
    minor: u32,
) -> std::result::Result<(), String> {
    if proxy.map("amnezia-wg-option").is_some() {
        return Err("amnezia-wg".into());
    }
    let mut addresses = Vec::new();
    for (key, prefix) in [("ip", 32), ("ipv6", 128)] {
        if let Some(address) = proxy.text(key) {
            let address = if address.contains('/') {
                address
            } else {
                format!("{address}/{prefix}")
            };
            if network(&address, "").is_err() {
                return Err("invalid wireguard address".into());
            }
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err("no wireguard address".into());
    }
    out.insert("address".into(), json!(addresses));
    out.insert(
        "private_key".into(),
        json!(wireguard_key(proxy, "private-key")?),
    );
    if let Some(mtu) = proxy
        .number("mtu")
        .filter(|mtu| (576..=65535).contains(mtu))
    {
        out.insert("mtu".into(), json!(mtu));
    }

    let peers: Vec<Proxy> = match proxy.get("peers") {
        Some(Yaml::Sequence(peers)) if !peers.is_empty() => peers
            .iter()
            .map(|peer| peer.as_mapping().map(Proxy).ok_or("invalid wireguard peer"))
            .collect::<std::result::Result<_, _>>()?,
        _ => vec![Proxy(proxy.0)],
    };
    let single = peers.len() == 1;
    let mut public_keys = HashSet::new();
    let keepalive = proxy
        .number("persistent-keepalive")
        .filter(|seconds| (1..=65535).contains(seconds));
    let peers = peers
        .iter()
        .map(|peer| {
            let public_key = wireguard_key(peer, "public-key")?;
            if !public_keys.insert(public_key.clone()) {
                return Err("wireguard peers with the same key".to_string());
            }
            let mut value = json!({
                "address": server_host(peer)?,
                "port": server_port(peer).ok_or("no valid port")?,
                "public_key": public_key,
            });
            let shared = ["pre-shared-key", "preshared-key"]
                .into_iter()
                .find(|key| peer.text(key).is_some());
            if let Some(key) = shared {
                value["pre_shared_key"] = json!(wireguard_key(peer, key)?);
            }
            let mut allowed = peer.list("allowed-ips");
            if allowed.is_empty() {
                allowed = vec!["0.0.0.0/0".into(), "::/0".into()];
            }
            if allowed.iter().any(|range| network(range, "").is_err()) {
                return Err("invalid wireguard allowed-ips".to_string());
            }
            // Deprecated in 1.15, where one peer gets everything; required before that.
            let everything = allowed.iter().any(|range| range.starts_with("0.0.0.0/0"));
            if minor < 15 || !single || !everything {
                value["allowed_ips"] = json!(allowed);
            }
            let reserved = wireguard_reserved(peer)?;
            if !reserved.is_empty() {
                value["reserved"] = json!(reserved);
            }
            if let Some(keepalive) = keepalive {
                value["persistent_keepalive_interval"] = json!(keepalive);
            }
            Ok(value)
        })
        .collect::<std::result::Result<Vec<_>, String>>()?;
    out.insert("peers".into(), json!(peers));
    Ok(())
}

/// The points of Curve25519 that no secret can be agreed on with: 0, 1, the two of order 8, and the
/// largest number below the prime with the next two, which are the same as 0 and 1
const WEAK_PUBLIC_KEYS: [&str; 7] = [
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "4Ot6fDtBuK4WVuP68Z/EatoJjeucMrH9hmIFFl9JuAA=",
    "X5yVvKNQjCSx0LFVnIPvWwREXMRYHI6G2CJO3dCfEVc=",
    "7P///////////////////////////////////////38=",
    "7f///////////////////////////////////////38=",
    "7v///////////////////////////////////////38=",
];

/// sing-box 1.15 does not start with an all-zero or a weak key, and no version can connect with one.
fn wireguard_key(proxy: &Proxy, key: &str) -> std::result::Result<String, String> {
    let value = required(proxy, key)?;
    let decoded = STANDARD.decode(&value).ok().filter(|key| key.len() == 32);
    let valid = decoded.is_some_and(|mut bytes| match key {
        "public-key" => {
            // The highest bit does not count.
            bytes[31] &= 0x7f;
            !WEAK_PUBLIC_KEYS.contains(&STANDARD.encode(bytes).as_str())
        }
        "private-key" => bytes.iter().any(|&byte| byte != 0),
        _ => true,
    });
    valid
        .then_some(value)
        .ok_or_else(|| format!("invalid wireguard {key}"))
}

/// Three numbers, or the same bytes in base64
fn wireguard_reserved(peer: &Proxy) -> std::result::Result<Vec<u8>, String> {
    let bytes = match peer.get("reserved") {
        None => return Ok(Vec::new()),
        Some(Yaml::String(text)) if text.is_empty() => return Ok(Vec::new()),
        Some(Yaml::String(text)) => STANDARD.decode(text).ok(),
        Some(_) => peer
            .list("reserved")
            .iter()
            .map(|byte| byte.parse().ok())
            .collect(),
    };
    bytes
        .filter(|bytes: &Vec<u8>| matches!(bytes.len(), 0 | 3))
        .ok_or_else(|| "invalid wireguard reserved".into())
}

// ---------------------------------------------------------------------------
// TLS, transport, multiplex
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Tls {
    /// When the node has `tls: true`
    IfSet,
    Always,
    /// Always, and without the options that only exist for TLS over TCP
    Quic,
}

/// Settings that decide which server is trusted, which sing-box 1.12 has no field for
fn check_tls_fields(proxy: &Proxy) -> std::result::Result<(), String> {
    let found = [
        ("fingerprint", "certificate fingerprint"),
        ("certificate", "client certificate"),
        ("private-key", "client certificate"),
        ("ca", "custom CA"),
        ("ca-str", "custom CA"),
    ]
    .into_iter()
    .find(|(key, _)| proxy.text(key).is_some());
    found.map_or(Ok(()), |(_, reason)| Err(reason.into()))
}

fn insert_tls(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
    mode: Tls,
) -> std::result::Result<(), String> {
    if mode == Tls::IfSet && !proxy.is_on("tls") {
        return Ok(());
    }
    check_tls_fields(proxy)?;
    let network = proxy.text("network").unwrap_or_default();
    let insecure = proxy.is_on("skip-cert-verify");
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));

    let server = out["server"].as_str().unwrap_or_default().to_string();
    let ws_headers = match proxy.map("ws-opts").filter(|_| network == "ws") {
        Some(options) => options.headers("headers")?,
        None => Vec::new(),
    };
    let server_name = proxy
        .text("servername")
        .or_else(|| proxy.text("sni"))
        .or_else(|| host_header(&ws_headers))
        // For an address sing-box wants to be told what to verify.
        .or_else(|| (!insecure && server.parse::<IpAddr>().is_ok()).then_some(server));
    if let Some(name) = server_name {
        check_host(&name)?;
        tls.insert("server_name".into(), json!(name));
    }
    if insecure {
        tls.insert("insecure".into(), json!(true));
    }
    // WebSocket needs HTTP/1.1, whatever the list says; Mihomo does the same.
    let alpn = if network == "ws" {
        vec!["http/1.1".to_string()]
    } else {
        proxy.list("alpn")
    };
    insert_list(&mut tls, "alpn", &alpn);
    if mode == Tls::Quic {
        insert_ech(proxy, &mut tls)?;
        out.insert("tls".into(), Value::Object(tls));
        return Ok(());
    }

    let mut fingerprint = client_fingerprint(proxy);
    if let Some(reality) = proxy.map("reality-opts") {
        let public_key = required(&reality, "public-key")?;
        let public_key = public_key.trim_end_matches('=');
        if !URL_SAFE_NO_PAD
            .decode(public_key)
            .is_ok_and(|key| key.len() == 32)
        {
            return Err("invalid REALITY public key".into());
        }
        let short_id = reality.text("short-id").unwrap_or_default();
        if short_id.len() > 16
            || short_id.len() % 2 != 0
            || !short_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid REALITY short ID".into());
        }
        // REALITY works only with uTLS, and not with ECH.
        fingerprint = fingerprint.or(Some("chrome".into()));
        tls.insert(
            "reality".into(),
            json!({ "enabled": true, "public_key": public_key, "short_id": short_id }),
        );
    } else {
        insert_ech(proxy, &mut tls)?;
    }
    if let Some(fingerprint) = fingerprint {
        tls.insert(
            "utls".into(),
            json!({ "enabled": true, "fingerprint": fingerprint }),
        );
    }
    out.insert("tls".into(), Value::Object(tls));
    Ok(())
}

fn insert_ech(proxy: &Proxy, tls: &mut Map<String, Value>) -> std::result::Result<(), String> {
    let Some(options) = proxy.map("ech-opts").filter(|o| o.is_on("enable")) else {
        return Ok(());
    };
    let mut ech = json!({ "enabled": true });
    if let Some(config) = options.text("config") {
        if STANDARD.decode(&config).is_err() {
            return Err("invalid ECH config".into());
        }
        ech["config"] = json!([
            "-----BEGIN ECH CONFIGS-----",
            config,
            "-----END ECH CONFIGS-----"
        ]);
    } else if options.text("query-server-name").is_some() {
        return Err("ECH query-server-name".into());
    }
    tls.insert("ech".into(), ech);
    Ok(())
}

/// For uTLS. Mihomo ignores names it does not know, and so do we.
fn client_fingerprint(proxy: &Proxy) -> Option<String> {
    proxy.text("client-fingerprint").filter(|name| {
        matches!(
            name.as_str(),
            "chrome"
                | "firefox"
                | "edge"
                | "safari"
                | "360"
                | "qq"
                | "ios"
                | "android"
                | "random"
                | "randomized"
        )
    })
}

fn host_header(headers: &[(String, Vec<String>)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .and_then(|(_, values)| values.first().cloned())
        .filter(|host| !host.is_empty())
}

fn insert_transport(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
) -> std::result::Result<(), String> {
    let network = proxy.text("network").unwrap_or_else(|| "tcp".into());
    let has_tls = out.contains_key("tls");
    let empty = Mapping::new();
    let options = proxy
        .map(&format!("{network}-opts"))
        .unwrap_or(Proxy(&empty));
    let mut transport = Map::new();
    match network.as_str() {
        "tcp" => return Ok(()),
        "ws" => {
            let path = options.text("path").unwrap_or_else(|| "/".into());
            check_path(&path)?;
            let mut headers = options.headers("headers")?;
            if options.is_on("v2ray-http-upgrade") {
                transport.insert("type".into(), json!("httpupgrade"));
                if let Some(host) = host_header(&headers) {
                    transport.insert("host".into(), json!(host));
                    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host"));
                }
                transport.insert("path".into(), json!(early_data(&path).0));
            } else {
                transport.insert("type".into(), json!("ws"));
                let (path, from_path) = early_data(&path);
                transport.insert("path".into(), json!(path));
                let size = options.number("max-early-data").filter(|&size| size > 0);
                if let Some(size) = size.or(from_path) {
                    transport.insert("max_early_data".into(), json!(size.min(u32::MAX.into())));
                    let header = options.text("early-data-header-name");
                    // For `?ed=` in the path, servers look in this header.
                    let header = header.or(from_path.map(|_| "Sec-WebSocket-Protocol".into()));
                    if let Some(header) = header {
                        if !is_header_name(&header) {
                            return Err("invalid header".into());
                        }
                        transport.insert("early_data_header_name".into(), json!(header));
                    }
                }
            }
            insert_headers(&mut transport, headers);
        }
        "grpc" => {
            transport.insert("type".into(), json!("grpc"));
            if let Some(service) = options.text("grpc-service-name") {
                // It becomes part of the request path, which sing-box escapes itself.
                check_host(&service)?;
                transport.insert("service_name".into(), json!(service));
            }
        }
        // One sing-box transport for both: HTTP/2 with TLS, HTTP/1.1 without.
        "h2" if has_tls => {
            transport.insert("type".into(), json!("http"));
            let hosts = options.list("host");
            hosts.iter().try_for_each(|host| check_host(host))?;
            insert_list(&mut transport, "host", &hosts);
            if let Some(path) = options.text("path") {
                check_path(&path)?;
                transport.insert("path".into(), json!(path));
            }
        }
        "http" if !has_tls => {
            transport.insert("type".into(), json!("http"));
            let mut headers = options.headers("headers")?;
            let hosts: Vec<String> = headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
                .flat_map(|(_, values)| values.clone())
                .collect();
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("host"));
            insert_list(&mut transport, "host", &hosts);
            if let Some(path) = options.list("path").into_iter().next() {
                check_path(&path)?;
                transport.insert("path".into(), json!(path));
            }
            let method = options.text("method").unwrap_or_else(|| "GET".into());
            if !is_header_name(&method) {
                return Err("invalid HTTP method".into());
            }
            transport.insert("method".into(), json!(method));
            insert_headers(&mut transport, headers);
        }
        "h2" => return Err("h2 without TLS".into()),
        "http" => return Err("http transport with TLS".into()),
        _ => return Err(format!("{network} transport")),
    }
    out.insert("transport".into(), Value::Object(transport));
    Ok(())
}

/// sing-box parses the path as a URL when it loads the file.
fn check_path(path: &str) -> std::result::Result<(), String> {
    let escapes_valid = path.split('%').skip(1).all(|rest| {
        let digits = rest.as_bytes().get(..2);
        digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    });
    if escapes_valid && !path.contains(|c: char| c.is_ascii_control()) {
        Ok(())
    } else {
        Err("invalid path".into())
    }
}

/// Takes `ed=2048` out of a WebSocket path: it is a setting for the client, not part of the path.
fn early_data(path: &str) -> (String, Option<u64>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), None);
    };
    let mut size = None;
    let rest: Vec<&str> = query
        .split('&')
        .filter(|param| {
            let value = param.strip_prefix("ed=").and_then(|v| v.parse().ok());
            size = size.or(value);
            value.is_none()
        })
        .collect();
    let path = if rest.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    (path, size.filter(|&size| size > 0))
}

fn insert_multiplex(
    proxy: &Proxy,
    out: &mut Map<String, Value>,
) -> std::result::Result<(), String> {
    let Some(smux) = proxy.map("smux").filter(|o| o.is_on("enabled")) else {
        return Ok(());
    };
    let mut value = json!({ "enabled": true });
    if let Some(protocol) = smux.text("protocol") {
        if !matches!(protocol.as_str(), "smux" | "yamux" | "h2mux") {
            return Err(format!("smux protocol {protocol}"));
        }
        value["protocol"] = json!(protocol);
    }
    // `max_streams` cannot be combined with the other two.
    let keys = [
        ("max-connections", "max_connections"),
        ("min-streams", "min_streams"),
        ("max-streams", "max_streams"),
    ];
    for (clash, key) in keys {
        if let Some(count) = smux.number(clash).filter(|&n| n > 0) {
            if key == "max_streams"
                && value
                    .as_object()
                    .is_some_and(|v| v.contains_key("max_connections"))
            {
                break;
            }
            value[key] = json!(count.min(65535));
        }
    }
    if smux.is_on("padding") {
        value["padding"] = json!(true);
    }
    if let Some(brutal) = smux.map("brutal-opts").filter(|o| o.is_on("enabled")) {
        let speed = |key| brutal.text(key).and_then(|speed| mbps(&speed));
        let (Some(up), Some(down)) = (speed("up"), speed("down")) else {
            return Err("brutal speed".into());
        };
        value["brutal"] = json!({ "enabled": true, "up_mbps": up, "down_mbps": down });
    }
    out.insert("multiplex".into(), value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ConversionRequest;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn raw(name: &str, mut fields: Value) -> ProxyNode {
        fields["name"] = json!(name);
        ProxyNode {
            name: name.into(),
            protocol: ProxyProtocol::Raw {
                value: serde_yaml::from_str(&fields.to_string()).unwrap(),
            },
            full: None,
        }
    }

    /// As the parser returns it
    fn direct(name: &str, extra: Value) -> ProxyNode {
        let fields = with_fields(json!({"name": name, "type": "direct"}), extra);
        let value = serde_yaml::from_str(&fields.to_string()).unwrap();
        ProxyNode {
            name: name.into(),
            protocol: ProxyProtocol::Direct(Box::new(ProxyMappingConfig { value })),
            full: None,
        }
    }

    fn ss(name: &str) -> ProxyNode {
        raw(name, ss_fields())
    }

    fn ss_fields() -> Value {
        json!({"type": "ss", "server": "a.test", "port": 8388, "cipher": "aes-256-gcm", "password": "p"})
    }

    fn run(
        request: Value,
        nodes: Vec<ProxyNode>,
        contents: &[&str],
    ) -> Result<(Value, Vec<String>)> {
        let mut request = request;
        request["target"] = json!("sing-box");
        let request: ConversionRequest = serde_json::from_value(request).unwrap();
        let rule_set_contents = request
            .rule_sets
            .iter()
            .cloned()
            .zip(contents.iter().map(|c| c.to_string()))
            .collect();
        let generated = generate(&PipelineOutput {
            request,
            nodes,
            compiled_rules: vec![],
            rule_set_contents,
            warnings: vec![],
        })?;
        let config = serde_json::from_str(&generated.body).unwrap();
        Ok((config, generated.warnings))
    }

    fn config(request: Value) -> Value {
        run(request, vec![ss("A")], &[]).unwrap().0
    }

    fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
        ["outbounds", "endpoints"]
            .into_iter()
            .filter_map(|key| config[key].as_array())
            .flatten()
            .find(|o| o["tag"] == tag)
            .unwrap_or(&Value::Null)
    }

    /// A node without its type and tag
    fn node(fields: Value) -> Value {
        let mapping: Mapping = serde_yaml::from_str(&fields.to_string()).unwrap();
        let mut main = translate_node("n", &mapping, 14).unwrap().main;
        for key in ["type", "tag", "server", "server_port"] {
            main.as_object_mut().unwrap().shift_remove(key);
        }
        main
    }

    fn with_fields(mut base: Value, extra: Value) -> Value {
        let extra = extra.as_object().unwrap().clone();
        base.as_object_mut().unwrap().extend(extra);
        base
    }

    fn reason(fields: Value) -> String {
        let mapping: Mapping = serde_yaml::from_str(&fields.to_string()).unwrap();
        translate_node("n", &mapping, 14)
            .err()
            .unwrap_or_else(|| panic!("accepted: {fields}"))
    }

    fn vless(extra: Value) -> Value {
        with_fields(
            json!({"type": "vless", "server": "a.test", "port": 443, "uuid": UUID}),
            extra,
        )
    }

    // -- Nodes --

    #[test]
    fn test_shadowsocks_plugins() {
        let plugin = |plugin: &str, options: Value| {
            node(with_fields(
                ss_fields(),
                json!({"plugin": plugin, "plugin-opts": options}),
            ))
        };
        let obfs = plugin("obfs", json!({"mode": "tls", "host": "a;b"}));
        assert_eq!(obfs["plugin"], "obfs-local");
        assert_eq!(obfs["plugin_opts"], "obfs=tls;obfs-host=a\\;b");
        let ws = plugin(
            "v2ray-plugin",
            json!({"mode": "websocket", "tls": true, "host": "h", "path": "/p?a=1", "mux": false}),
        );
        assert_eq!(
            ws["plugin_opts"],
            "mode=websocket;tls;host=h;path=/p?a\\=1;mux=0"
        );
    }

    #[test]
    fn test_shadow_tls_is_its_own_outbound() {
        let fields = with_fields(
            ss_fields(),
            json!({"plugin": "shadow-tls", "client-fingerprint": "chrome", "dialer-proxy": "A",
                   "plugin-opts": {"host": "h.test", "password": "q", "version": 3}}),
        );
        let (config, _) = run(json!({}), vec![ss("A"), raw("B", fields)], &[]).unwrap();
        let (main, carrier) = (outbound(&config, "B"), outbound(&config, "B shadow-tls"));
        assert_eq!(main["detour"], "B shadow-tls");
        assert_eq!(main["network"], "tcp");
        assert!(main["server"].is_null());
        assert_eq!(carrier["server"], "a.test");
        assert_eq!(carrier["version"], 3);
        assert_eq!(carrier["detour"], "A");
        assert_eq!(carrier["tls"]["server_name"], "h.test");
        assert_eq!(carrier["tls"]["utls"]["fingerprint"], "chrome");
        // The helper is not something to choose.
        let members = outbound(&config, "Proxy")["outbounds"].to_string();
        assert!(!members.contains("shadow-tls"), "{members}");
    }

    #[test]
    fn test_vless_reality() {
        let key = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw";
        let value = node(vless(json!({
            "tls": true, "servername": "s.test", "flow": "xtls-rprx-vision",
            "reality-opts": {"public-key": key, "short-id": 12},
        })));
        assert_eq!(value["flow"], "xtls-rprx-vision");
        assert_eq!(
            value["tls"],
            json!({
                "enabled": true, "server_name": "s.test",
                "reality": {"enabled": true, "public_key": key, "short_id": "12"},
                "utls": {"enabled": true, "fingerprint": "chrome"},
            })
        );
        for (options, want) in [
            (json!({"public-key": "abc"}), "invalid REALITY public key"),
            (
                json!({"public-key": key, "short-id": "abc"}),
                "invalid REALITY short ID",
            ),
            (
                json!({"public-key": key, "short-id": "zz"}),
                "invalid REALITY short ID",
            ),
        ] {
            let got = reason(vless(json!({"tls": true, "reality-opts": options})));
            assert_eq!(got, want);
        }
    }

    #[test]
    fn test_transports() {
        let transport = |fields: Value| node(vless(fields))["transport"].clone();
        assert_eq!(
            transport(
                json!({"network": "ws", "ws-opts": {"path": "/a?x=1&ed=2048", "headers": {"Host": "h"}}})
            ),
            json!({"type": "ws", "path": "/a?x=1", "max_early_data": 2048,
                   "early_data_header_name": "Sec-WebSocket-Protocol", "headers": {"Host": ["h"]}})
        );
        assert_eq!(
            transport(
                json!({"network": "ws", "ws-opts": {"path": "/u", "v2ray-http-upgrade": true, "headers": {"Host": "h"}}})
            ),
            json!({"type": "httpupgrade", "host": "h", "path": "/u"})
        );
        assert_eq!(
            transport(
                json!({"network": "http", "http-opts": {"path": ["/x"], "headers": {"Host": ["h"]}}})
            ),
            json!({"type": "http", "host": ["h"], "path": "/x", "method": "GET"})
        );
        assert_eq!(
            transport(
                json!({"network": "h2", "tls": true, "h2-opts": {"host": ["h"], "path": "/"}})
            ),
            json!({"type": "http", "host": ["h"], "path": "/"})
        );
        assert_eq!(
            transport(json!({"network": "grpc", "grpc-opts": {"grpc-service-name": "s"}})),
            json!({"type": "grpc", "service_name": "s"})
        );
    }

    #[test]
    fn test_websocket_tls_name_and_alpn() {
        let value = node(vless(json!({
            "tls": true, "network": "ws", "alpn": ["h2", "http/1.1"],
            "ws-opts": {"headers": {"Host": "h.test"}},
        })));
        assert_eq!(value["tls"]["server_name"], "h.test");
        assert_eq!(value["tls"]["alpn"], json!(["http/1.1"]));
    }

    #[test]
    fn test_vmess_auto_cipher() {
        let vmess = json!({"type": "vmess", "server": "a.test", "port": 443, "uuid": UUID, "cipher": "auto"});
        assert_eq!(node(vmess.clone())["security"], "auto");
        let tls = with_fields(vmess, json!({"tls": true}));
        assert_eq!(node(tls)["security"], "aes-128-gcm");
    }

    #[test]
    fn test_quic_nodes() {
        let hysteria2 = json!({"type": "hysteria2", "server": "192.0.2.1", "ports": "443, 1000-2000", "hop-interval": "15-30",
            "password": "p", "up": "50 Mbps", "down": "1 Gbps", "obfs": "salamander", "obfs-password": "o", "client-fingerprint": "chrome"});
        assert_eq!(
            node(hysteria2),
            json!({
                "server_ports": ["443:443", "1000:2000"], "hop_interval": "15s", "up_mbps": 50, "down_mbps": 1000,
                "obfs": {"type": "salamander", "password": "o"}, "password": "p",
                "tls": {"enabled": true, "server_name": "192.0.2.1"},
            })
        );
        let tuic = json!({"type": "tuic", "server": "a.test", "port": 443, "uuid": UUID, "password": "p",
            "ip": "192.0.2.7", "udp-over-stream": true, "udp-relay-mode": "native", "udp": false});
        assert_eq!(
            node(tuic),
            json!({
                "uuid": UUID, "password": "p", "udp_over_stream": true,
                "tls": {"enabled": true, "alpn": ["h3"], "server_name": "a.test"}, "network": "tcp",
            })
        );
    }

    #[test]
    fn test_hysteria_names_of_stash_and_links() {
        let base = json!({"type": "hysteria", "server": "a.test", "port": 443});
        let speeds = |extra: Value| {
            let node = node(with_fields(base.clone(), extra));
            [node["up_mbps"].clone(), node["down_mbps"].clone()]
        };
        for (fields, want) in [
            (json!({"up-speed": 30, "down-speed": "100"}), [30, 100]),
            (json!({"up-speed": 30, "down-speed": 99.5}), [30, 99]),
            (
                json!({"up-speed": 30, "up": "1 Gbps", "down": "100"}),
                [30, 100],
            ),
            (
                json!({"up-speed": 0, "up": 20, "down-speed": "", "down": "8 MBps"}),
                [20, 64],
            ),
        ] {
            assert_eq!(speeds(fields.clone()), want, "{fields}");
        }
        let refused = |extra: Value| reason(with_fields(base.clone(), extra));
        assert_eq!(refused(json!({"up-speed": 30})), "no down speed");
        let fast = json!({"up": 1, "down": 1});
        for protocol in [
            json!({"protocol": "faketcp"}),
            json!({"obfs-protocol": "faketcp"}),
            json!({"protocol": "wechat-video", "obfs-protocol": "xplus"}),
        ] {
            let fields = with_fields(fast.clone(), protocol);
            assert_eq!(refused(fields), "hysteria protocol");
        }

        let link = "hysteria://a.test:443?protocol=udp&auth=pw&upmbps=30&downmbps=100&obfs=xplus&obfsParam=o&insecure=1#link";
        let mut nodes = crate::parser::parse_subscription(link).unwrap();
        let yaml = json!({"auth_str": "pw", "obfs": "o", "up-speed": 30, "down_speed": 100, "skip_cert_verify": true});
        nodes.push(raw("yaml", with_fields(base, yaml)));
        let (config, _) = run(json!({}), nodes, &[]).unwrap();
        for name in ["link", "yaml"] {
            let node = outbound(&config, name);
            assert_eq!(node["auth_str"], "pw", "{name}");
            assert_eq!(node["obfs"], "o");
            assert_eq!([&node["up_mbps"], &node["down_mbps"]], [30, 100]);
            assert_eq!(node["tls"]["insecure"], true);
        }
    }

    #[test]
    fn test_speed_units() {
        for (text, want) in [
            ("100", Some(100)),
            ("30 Mbps", Some(30)),
            ("10 MBps", Some(80)),
            ("500 Kbps", Some(1)),
            ("2Gbps", Some(2000)),
            ("0", None),
            ("fast", None),
            ("99999999999999999999", None),
            ("9999999999999999999", Some(1_000_000)),
        ] {
            assert_eq!(mbps(text), want, "{text}");
        }
    }

    #[test]
    fn test_wireguard_allowed_ips_by_version() {
        let key = STANDARD.encode([7; 32]);
        let fields = json!({"type": "wireguard", "server": "a.test", "port": 51820, "ip": "172.16.0.2",
            "ipv6": "fd01::2/64", "private-key": key, "public-key": key, "reserved": "AQID"});
        let peers = |minor: &str, fields: &Value| {
            let request = json!({"sing_box_version": minor, "final_policy": "W"});
            let (config, _) = run(request, vec![raw("W", fields.clone())], &[]).unwrap();
            assert_eq!(
                config["endpoints"][0]["address"],
                json!(["172.16.0.2/32", "fd01::2/64"])
            );
            config["endpoints"][0]["peers"][0].clone()
        };
        assert_eq!(
            peers("1.14", &fields)["allowed_ips"],
            json!(["0.0.0.0/0", "::/0"])
        );
        assert_eq!(peers("1.14", &fields)["reserved"], json!([1, 2, 3]));
        assert!(peers("1.15", &fields)["allowed_ips"].is_null());
        let narrow = with_fields(fields, json!({"allowed-ips": ["10.0.0.0/8"]}));
        assert_eq!(peers("1.15", &narrow)["allowed_ips"], json!(["10.0.0.0/8"]));
    }

    /// sing-box 1.15 checks these only when it starts.
    #[test]
    fn test_wireguard_keys() {
        let key = |bytes: [u8; 32]| STANDARD.encode(bytes);
        let ending = |last: u8, rest: u8, first: u8| {
            let mut bytes = [rest; 32];
            (bytes[0], bytes[31]) = (first, last);
            key(bytes)
        };
        let fields = |public: &str, private: &str| {
            json!({"type": "wireguard", "server": "a.test", "port": 51820, "ip": "172.16.0.2",
                "private-key": private, "public-key": public})
        };
        let (good, other) = (key([2; 32]), key([3; 32]));
        // The highest bit of a public key does not count.
        for public in [
            key([0; 32]),
            ending(0x80, 0, 0),
            ending(0, 0, 1),
            ending(0x7f, 0xff, 0xec),
            ending(0xff, 0xff, 0xed),
        ]
        .iter()
        .map(String::as_str)
        .chain(WEAK_PUBLIC_KEYS)
        {
            let reason = reason(fields(public, &good));
            assert_eq!(reason, "invalid wireguard public-key", "{public}");
        }
        assert_eq!(
            reason(fields(&good, &key([0; 32]))),
            "invalid wireguard private-key"
        );
        for public in [ending(0, 0, 2), ending(0x7f, 0xff, 0xef), key([0xff; 32])] {
            node(fields(&public, &good));
        }
        // No pre-shared key is the same as zeros.
        let zeros = json!({"pre-shared-key": key([0; 32])});
        node(with_fields(fields(&good, &other), zeros));

        let peers = |keys: [&str; 2]| {
            let peer = |key| json!({"server": "a.test", "port": 1, "public-key": key});
            with_fields(fields("", &good), json!({"peers": keys.map(peer)}))
        };
        node(peers([&good, &other]));
        assert_eq!(
            reason(peers([&good, &good])),
            "wireguard peers with the same key"
        );
        let weak = reason(peers([&good, WEAK_PUBLIC_KEYS[0]]));
        assert_eq!(weak, "invalid wireguard public-key");
    }

    #[test]
    fn test_unusable_nodes() {
        let ss = |extra| with_fields(ss_fields(), extra);
        for (fields, want) in [
            (json!({"type": "ssr"}), "ssr"),
            (vless(json!({"network": "xhttp"})), "xhttp transport"),
            (
                vless(json!({"encryption": "mlkem768x25519plus"})),
                "vless encryption",
            ),
            (vless(json!({"network": "h2"})), "h2 without TLS"),
            (
                vless(json!({"network": "ws", "ws-opts": {"path": "/%zz"}})),
                "invalid path",
            ),
            (
                vless(json!({"tls": true, "fingerprint": "ab"})),
                "certificate fingerprint",
            ),
            (
                ss(json!({"cipher": "aes-256-foo"})),
                "ss cipher aes-256-foo",
            ),
            (
                ss(json!({"cipher": "2022-blake3-aes-256-gcm", "password": "AAAA"})),
                "invalid ss key",
            ),
            (ss(json!({"plugin": "restls"})), "ss plugin restls"),
            (ss(json!({"port": 0})), "no valid port"),
            (
                json!({"type": "socks5", "server": "a", "port": 1, "tls": true}),
                "socks5 over TLS",
            ),
            (
                json!({"type": "tuic", "server": "a", "port": 1, "uuid": "x"}),
                "invalid uuid",
            ),
            (
                json!({"type": "ssh", "server": "a", "port": 1, "private-key": "./id"}),
                "ssh private key file",
            ),
        ] {
            assert_eq!(reason(fields), want);
        }
    }

    #[test]
    fn test_skipped_nodes_are_reported_and_left_out() {
        let nodes = || {
            vec![
                raw("R", json!({"type": "ssr"})),
                raw(
                    "Loop",
                    with_fields(ss_fields(), json!({"dialer-proxy": "Proxy"})),
                ),
                raw(
                    "Via",
                    with_fields(ss_fields(), json!({"dialer-proxy": "R"})),
                ),
                raw("Auto", ss_fields()),
            ]
        };
        let mut all = nodes();
        all.push(ss("A"));
        let (config, warnings) = run(json!({}), all, &[]).unwrap();
        assert_eq!(outbound(&config, "Auto")["type"], "urltest");
        assert_eq!(outbound(&config, "Auto")["outbounds"], json!(["A"]));
        let text = warnings.join("\n");
        for part in [
            "Skipped 4 nodes that sing-box cannot use: R (ssr)",
            "Auto (name already in use)",
            "Loop (dialer-proxy loop)",
            "Via (dialer-proxy not available)",
        ] {
            assert!(text.contains(part), "{text}");
        }
        match run(json!({}), nodes(), &[]) {
            Err(SsconvError::InvalidSubscription(text)) => assert!(text.contains("R (ssr)")),
            other => panic!("{other:?}"),
        }
    }

    /// One new plan per node of a chain, or one search per node, would take minutes here.
    #[test]
    fn test_thousands_of_chained_nodes() {
        const COUNT: usize = 3000;
        // Node `i` dials through `dialer(i)`. The last three are a Shadowsocks node without a dialer, one
        // that sing-box cannot use and one that is not in any chain.
        let convert = |groups: Value, dialer: &dyn Fn(usize) -> String| {
            let mut nodes: Vec<ProxyNode> = (0..COUNT)
                .map(|i| {
                    let fields = json!({"dialer-proxy": dialer(i)});
                    raw(&format!("n{i}"), with_fields(ss_fields(), fields))
                })
                .collect();
            nodes.extend([ss("good"), raw("bad", json!({"type": "ssr"})), ss("other")]);
            let (config, warnings) = run(json!({"proxy_groups": groups}), nodes, &[]).unwrap();
            let outbounds = config["outbounds"].as_array().unwrap().iter();
            let left = outbounds.filter(|o| o["type"] == "shadowsocks").count();
            (left - 2, warnings.join("\n"))
        };
        let next = |i: usize, last: &str| match i + 1 {
            COUNT => last.to_string(),
            next => format!("n{next}"),
        };
        let proxy = json!([{"name": "Proxy", "type": "select"}]);

        assert_eq!(convert(proxy.clone(), &|i| next(i, "good")).0, COUNT);
        for (last, skipped, reason) in [
            ("bad", "3001 nodes", "n2999 (dialer-proxy not available)"),
            ("n0", "3001 nodes", "(dialer-proxy loop)"),
            // A loop at the end, and a chain that leads to it
            ("n2990", "3001 nodes", "(dialer-proxy loop)"),
            ("Proxy", "3001 nodes", "(dialer-proxy loop)"),
        ] {
            let (left, warnings) = convert(proxy.clone(), &|i| next(i, last));
            assert_eq!(left, 0, "{last}");
            assert!(warnings.contains(skipped), "{warnings}");
            assert!(warnings.contains(reason), "{warnings}");
        }

        // Groups that have all nodes, and lead to each other down to one that blocks. Every node dials
        // through the first, and so through itself.
        let groups: Vec<Value> = (0..25)
            .map(|i| {
                let group = |kind: &str, name: String, next: String, only_listed: bool| {
                    json!({"name": name, "type": kind, "extra_proxies": [next], "policy_only": only_listed})
                };
                let last = if i < 24 { format!("Block {}", i + 1) } else { "REJECT".into() };
                [
                    group("url-test", format!("All {i}"), format!("Block {i}"), false),
                    group("select", format!("Block {i}"), last, true),
                ]
            })
            .collect::<Vec<_>>()
            .concat();
        let (left, warnings) = convert(json!(groups), &|_| "All 0".into());
        assert_eq!(left, 0);
        assert!(warnings.contains("(dialer-proxy loop)"), "{warnings}");
        let (left, _) = convert(json!(groups), &|_| "good".into());
        assert_eq!(left, COUNT);
    }

    #[test]
    fn test_components() {
        let links = [
            vec![1],
            vec![2, 3],
            vec![1],
            vec![4, 4],
            vec![],
            vec![5, 3],
            vec![7],
            vec![8, 0],
            vec![6],
        ];
        let mut found = components(&links);
        // What a set leads to comes before it.
        let mut done: HashSet<usize> = HashSet::new();
        for component in &mut found {
            done.extend(component.iter());
            assert!(
                component
                    .iter()
                    .all(|&v| links[v].iter().all(|to| done.contains(to)))
            );
            component.sort();
        }
        found.sort();
        let want: [&[usize]; 6] = [&[0], &[1, 2], &[3], &[4], &[5], &[6, 7, 8]];
        assert_eq!(found, want);
    }

    #[test]
    fn test_detour_to_direct_is_left_out() {
        for target in ["DIRECT", "D"] {
            let chained = with_fields(ss_fields(), json!({"dialer-proxy": target}));
            let nodes = vec![direct("D", json!({})), raw("B", chained)];
            let (config, _) = run(json!({}), nodes, &[]).unwrap();
            assert!(!outbound(&config, "B").is_null());
            assert!(outbound(&config, "B")["detour"].is_null(), "{target}");
            // The node is only another name for DIRECT.
            assert!(outbound(&config, "D").is_null());
        }
    }

    // -- DNS --

    fn rule_sets() -> Value {
        json!([
            {"source": "geosite:category-ads-all", "policy": "REJECT"},
            {"source": "geosite:google", "policy": "Proxy"},
            {"source": "geoip:telegram", "policy": "Proxy"},
            {"source": "geosite:cn", "policy": "DIRECT"},
            {"source": "geoip:cn", "policy": "DIRECT"},
        ])
    }

    fn options(mode: &str, ipv6_mode: &str) -> Value {
        json!({"ipv6_mode": ipv6_mode, "dns": {"enhanced_mode": mode}})
    }

    /// Each DNS rule as `matcher types -> server`
    fn dns_rules(config: &Value) -> Vec<String> {
        let rules = config["dns"]["rules"].as_array().unwrap();
        let text = |value: &Value| {
            let items: Vec<&str> = value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            items.join(",")
        };
        rules
            .iter()
            .map(|rule| {
                let matcher = ["domain_suffix", "domain_keyword", "rule_set"]
                    .map(|key| text(&rule[key]))
                    .concat();
                let server = rule["server"].as_str().unwrap_or("empty");
                if server == "empty" {
                    assert_eq!(rule["action"], "predefined");
                    // Or lookups by sing-box 1.14 itself would get the empty answer too.
                    assert_eq!(rule["protocol"], json!(["dns"]));
                }
                format!("{matcher} {} -> {server}", text(&rule["query_type"]))
            })
            .collect()
    }

    const LOCAL: &str = "localhost,localdomain,local,lan,home.arpa  -> dns-local";

    #[test]
    fn test_dns_fake_ip() {
        for (mode, fake, empty) in [
            ("rule-based", "A", "AAAA,HTTPS,SVCB"),
            ("strict-block", "A", "AAAA,HTTPS,SVCB"),
            ("unrestricted", "A,AAAA", "HTTPS,SVCB"),
        ] {
            let config = config(json!({
                "rule_sets": rule_sets(), "final_policy": "Proxy", "clash_options": options("fake-ip", mode),
            }));
            let sets = "geosite-category-ads-all,geosite-google";
            assert_eq!(
                dns_rules(&config),
                [
                    LOCAL.to_string(),
                    format!("stun {fake} -> dns-fakeip"),
                    format!("stun {empty} -> empty"),
                    "stun  -> dns-proxy".into(),
                    format!("{sets} {fake} -> dns-fakeip"),
                    format!("{sets} {empty} -> empty"),
                    format!("{sets}  -> dns-proxy"),
                    "geosite-cn  -> dns-direct".into(),
                    format!(" {fake} -> dns-fakeip"),
                    format!(" {empty} -> empty"),
                ],
                "{mode}"
            );
            assert_eq!(config["dns"]["final"], "dns-proxy");
            let strict = mode == "strict-block";
            assert_eq!(config["dns"]["strategy"] == "ipv4_only", strict, "{mode}");
            let servers = config["dns"]["servers"].as_array().unwrap();
            let fake = servers.iter().find(|s| s["type"] == "fakeip").unwrap();
            assert_eq!(fake["inet4_range"], "198.18.0.0/16");
            assert_eq!(fake["inet6_range"] == "2001:2::/64", mode == "unrestricted");
        }
    }

    #[test]
    fn test_dns_redir_host_and_direct_final() {
        let redir = config(json!({
            "rule_sets": rule_sets(), "final_policy": "Proxy", "clash_options": options("redir-host", "unrestricted"),
        }));
        assert_eq!(
            dns_rules(&redir),
            [
                LOCAL,
                "geosite-category-ads-all,geosite-google  -> dns-proxy",
                "geosite-cn  -> dns-direct"
            ]
        );
        assert!(!redir["dns"].to_string().contains("fakeip"));

        let direct = config(json!({"rule_sets": rule_sets(), "final_policy": "DIRECT"}));
        assert_eq!(
            dns_rules(&direct).last().unwrap(),
            "geosite-cn  -> dns-direct"
        );
        assert_eq!(direct["dns"]["final"], "dns-direct");
    }

    #[test]
    fn test_dns_servers() {
        let (plan_output, entries) = (
            PipelineOutput {
                request: serde_json::from_value(json!({"target": "sing-box"})).unwrap(),
                nodes: vec![ss("A")],
                compiled_rules: vec![],
                rule_set_contents: vec![],
                warnings: vec![],
            },
            [
                (
                    "https://1.1.1.1/dns-query#Proxy",
                    json!({"type": "https", "server": "1.1.1.1", "detour": "Proxy"}),
                ),
                (
                    "https://dns.test:8443/q?k=v#h3=true&A",
                    json!({"type": "h3", "server": "dns.test", "server_port": 8443, "path": "/q?k=v", "domain_resolver": DNS_BOOTSTRAP, "detour": "A"}),
                ),
                (
                    "tls://223.5.5.5:853",
                    json!({"type": "tls", "server": "223.5.5.5", "server_port": 853}),
                ),
                (
                    "quic://dns.test#DIRECT",
                    json!({"type": "quic", "server": "dns.test", "domain_resolver": DNS_BOOTSTRAP}),
                ),
                (
                    "tcp://[2001:db8::1]:53",
                    json!({"type": "tcp", "server": "2001:db8::1", "server_port": 53}),
                ),
                ("8.8.8.8", json!({"type": "udp", "server": "8.8.8.8"})),
                (
                    "2001:db8::1",
                    json!({"type": "udp", "server": "2001:db8::1"}),
                ),
                ("system", json!({"type": "local"})),
                ("dhcp://en0", json!({"type": "dhcp", "interface": "en0"})),
                // Never around the proxy by mistake
                (
                    "8.8.8.8#gone",
                    json!({"type": "udp", "server": "8.8.8.8", "detour": "Proxy"}),
                ),
                ("8.8.8.8#REJECT", Value::Null),
                ("rcode://success", Value::Null),
                ("tls://", Value::Null),
            ],
        );
        let plan = Plan::build(&plan_output, &HashSet::new()).unwrap();
        let routing = Routing::new(&plan, &[], &mut Vec::new()).unwrap();
        for (entry, want) in entries {
            let mut got = dns_detour(entry, &plan, &routing)
                .and_then(|detour| dns_server(entry, "t", detour))
                .unwrap_or_default();
            if let Value::Object(got) = &mut got {
                got.shift_remove("tag");
            }
            assert_eq!(got, want, "{entry}");
        }
    }

    fn dns_server_by_tag<'a>(config: &'a Value, tag: &str) -> &'a Value {
        let servers = config["dns"]["servers"].as_array().unwrap();
        servers
            .iter()
            .find(|s| s["tag"] == tag)
            .unwrap_or(&Value::Null)
    }

    /// Through a node, the lookup of the name of that node would wait for itself.
    #[test]
    fn test_node_and_bootstrap_dns_are_direct() {
        let direct = |server: &str| json!({"type": "udp", "server": server});
        let built_in = json!({"type": "tls", "server": "223.5.5.5", "server_port": 853});
        let named = json!({"type": "udp", "server": "ns.test", "domain_resolver": DNS_BOOTSTRAP});
        let fast =
            json!({"type": "h3", "server": "4.4.4.4", "tls": {"enabled": true, "insecure": true}});
        // `proxy_server_nameserver`, `default_nameserver`, `direct_nameserver`, `nameserver`, and then
        // the server for the nodes and the one for the names of DNS servers
        type Case<'a> = ([&'a [&'a str]; 4], Value, Value);
        let cases: [Case; 11] = [
            (
                [
                    &["4.4.4.4#Proxy"],
                    &["3.3.3.3"],
                    &["2.2.2.2"],
                    &["1.1.1.1#Proxy"],
                ],
                direct("4.4.4.4"),
                Value::Null,
            ),
            (
                [
                    &["https://4.4.4.4/#skip-cert-verify=true&A&h3=true"],
                    &["3.3.3.3"],
                    &["2.2.2.2"],
                    &["1.1.1.1#Proxy"],
                ],
                fast,
                Value::Null,
            ),
            (
                [
                    &["ns.test#Proxy"],
                    &["3.3.3.3#Proxy"],
                    &["2.2.2.2"],
                    &["1.1.1.1"],
                ],
                named.clone(),
                direct("3.3.3.3"),
            ),
            (
                [
                    &["ns.test"],
                    &["ns.test", "3.3.3.3#A"],
                    &["2.2.2.2"],
                    &["1.1.1.1"],
                ],
                named.clone(),
                direct("3.3.3.3"),
            ),
            (
                [&["ns.test"], &["ns.test"], &["2.2.2.2"], &["1.1.1.1"]],
                named.clone(),
                direct("2.2.2.2"),
            ),
            (
                [&["ns.test"], &[], &["2.2.2.2#Proxy"], &["1.1.1.1#Proxy"]],
                named,
                built_in.clone(),
            ),
            (
                [&[], &["3.3.3.3"], &["2.2.2.2"], &["1.1.1.1#Proxy"]],
                direct("2.2.2.2"),
                Value::Null,
            ),
            (
                [&[], &["3.3.3.3"], &[], &["1.1.1.1"]],
                direct("1.1.1.1"),
                Value::Null,
            ),
            (
                [
                    &[],
                    &["3.3.3.3#Proxy"],
                    &["2.2.2.2#Proxy", "5.5.5.5#DIRECT"],
                    &["1.1.1.1"],
                ],
                direct("5.5.5.5"),
                Value::Null,
            ),
            (
                [
                    &[],
                    &["3.3.3.3#Proxy"],
                    &["2.2.2.2#Proxy"],
                    &["1.1.1.1#Proxy"],
                ],
                direct("3.3.3.3"),
                Value::Null,
            ),
            ([&[], &[], &[], &["1.1.1.1#Proxy"]], built_in, Value::Null),
        ];
        for (lists, node, bootstrap) in cases {
            let config = config(json!({"clash_options": {"dns": {
                "proxy_server_nameserver": lists[0], "default_nameserver": lists[1],
                "direct_nameserver": lists[2], "nameserver": lists[3],
            }}}));
            assert_eq!(config["route"]["default_domain_resolver"], DNS_NODE);
            for (tag, want) in [(DNS_NODE, node), (DNS_BOOTSTRAP, bootstrap)] {
                let mut got = dns_server_by_tag(&config, tag).clone();
                if let Value::Object(got) = &mut got {
                    got.shift_remove("tag");
                }
                assert_eq!(got, want, "{tag} {lists:?}");
            }
            // The user's choice for other names, as in Clash
            let routed =
                |entry: Option<&&str>| entry.is_some_and(|entry| entry.ends_with("#Proxy"));
            let expected = routed(lists[2].first().or(lists[3].first()));
            let detour = &dns_server_by_tag(&config, DNS_DIRECT)["detour"];
            assert_eq!(*detour == "Proxy", expected, "{lists:?}");
        }
    }

    #[test]
    fn test_dns_lists_when_the_primary_group_blocks_or_dns_is_off() {
        let request = |dns: Value| {
            json!({
                "proxy_groups": [
                    {"name": "Proxy", "type": "select", "extra_proxies": ["REJECT"], "policy_only": true},
                    {"name": "Work", "type": "select"},
                ],
                "final_policy": "Work",
                "clash_options": {"dns": dns},
            })
        };
        let blocked = config(request(json!({
            "nameserver": ["1.1.1.1#Proxy"], "direct_nameserver": [],
            "proxy_server_nameserver": ["4.4.4.4#Proxy"], "default_nameserver": ["3.3.3.3#Proxy"],
        })));
        assert!(dns_server_by_tag(&blocked, DNS_PROXY).is_null());
        for (tag, server) in [(DNS_DIRECT, "3.3.3.3"), (DNS_NODE, "4.4.4.4")] {
            assert_eq!(
                dns_server_by_tag(&blocked, tag),
                &json!({"type": "udp", "tag": tag, "server": server})
            );
        }

        let off = config(request(json!({
            "enable": false, "nameserver": ["ns.test#Proxy"], "direct_nameserver": [],
            "proxy_server_nameserver": [], "default_nameserver": [],
        })));
        for tag in [DNS_PROXY, DNS_DIRECT, DNS_NODE] {
            assert_eq!(
                dns_server_by_tag(&off, tag),
                &json!({"type": "local", "tag": tag})
            );
        }
        // Queries are ordinary traffic then, except for those to the TUN interface itself.
        let hijacks = |config: &Value| -> Vec<String> {
            let rules = route_rules_text(config).into_iter();
            rules.filter(|rule| rule.contains("hijack")).collect()
        };
        assert_eq!(
            hijacks(&off),
            ["{ip_cidr:[172.19.0.2,fdfe:dcba:9877::2],port:[53]} -> hijack-dns"]
        );
        let mut without_tun = request(json!({"enable": false}));
        without_tun["clash_options"]["tun"] = json!({"enable": false});
        assert!(hijacks(&config(without_tun)).is_empty());
        assert!(dns_server_by_tag(&off, DNS_BOOTSTRAP).is_null());
    }

    /// The name of a node with a dialer is looked up at the other end. Where that is this side after
    /// all, it must not be with a server that is asked through the node.
    #[test]
    fn test_resolver_of_chained_nodes() {
        let wireguard = json!({"type": "wireguard", "server": "w.test", "port": 51820, "ip": "172.16.0.2",
            "private-key": STANDARD.encode([1; 32]), "public-key": STANDARD.encode([2; 32])});
        let resolver = |dialer: &str, server: &str, direct_nameserver: &str, extra: Value| {
            let fields = json!({"server": server, "dialer-proxy": dialer, "tfo": true});
            let fields = with_fields(with_fields(ss_fields(), fields), extra);
            let request = json!({
                "proxy_groups": [
                    {"name": "Proxy", "type": "select"},
                    {"name": "Hop", "type": "select", "extra_proxies": ["B"], "policy_only": true},
                    {"name": "Maybe", "type": "select", "extra_proxies": ["B", "DIRECT"], "policy_only": true},
                    {"name": "Outer", "type": "select", "extra_proxies": ["Hop", "Maybe"], "policy_only": true},
                    {"name": "Tunnels", "type": "url-test", "extra_proxies": ["W"], "policy_only": true},
                ],
                "tailscale_outbounds": [{"name": "home", "domains": ["corp.test"]}],
                "clash_options": {"dns": {"direct_nameserver": [direct_nameserver]}},
            });
            let nodes = vec![raw("A", fields), ss("B"), raw("W", wireguard.clone())];
            let (config, warnings) = run(request, nodes, &[]).unwrap();
            assert!(!warnings.join("").contains("Skipped"), "{warnings:?}");
            let dialled = match outbound(&config, "A shadow-tls") {
                Value::Null => outbound(&config, "A"),
                carrier => carrier,
            };
            assert_eq!(dialled["detour"], dialer);
            assert!(dialled["tcp_fast_open"].is_null());
            dialled["domain_resolver"].clone()
        };
        for (dialer, server, direct_nameserver, want) in [
            ("B", "a.test", "2.2.2.2#Proxy", Value::Null),
            ("Hop", "a.test", "2.2.2.2#Proxy", Value::Null),
            ("Maybe", "a.test", "2.2.2.2#Proxy", json!(DNS_NODE)),
            ("Outer", "a.test", "2.2.2.2#Proxy", json!(DNS_NODE)),
            ("Outer", "192.0.2.1", "2.2.2.2#Proxy", Value::Null),
            ("Outer", "[2001:db8::1]", "2.2.2.2#Proxy", Value::Null),
            // Asked directly, it can find the node
            ("Outer", "a.test", "2.2.2.2", Value::Null),
            ("W", "a.test", "2.2.2.2", json!(DNS_NODE)),
            ("Tunnels", "a.test", "2.2.2.2", json!(DNS_NODE)),
            ("home", "a.test", "2.2.2.2", json!(DNS_NODE)),
            // Known only in the tailnet
            ("home", "nas.corp.test", "2.2.2.2", Value::Null),
            ("home", "nas.tail1234.ts.net", "2.2.2.2", Value::Null),
        ] {
            let got = resolver(dialer, server, direct_nameserver, json!({}));
            assert_eq!(got, want, "{dialer} {server} {direct_nameserver}");
        }
        let version = json!({"ip-version": "ipv4"});
        assert_eq!(
            resolver("W", "a.test", "2.2.2.2", version.clone()),
            json!({"server": DNS_NODE, "strategy": "ipv4_only"})
        );
        assert!(resolver("B", "a.test", "2.2.2.2", version).is_null());
        let shadow_tls =
            json!({"plugin": "shadow-tls", "plugin-opts": {"host": "h.test", "password": "q"}});
        assert_eq!(resolver("W", "a.test", "2.2.2.2", shadow_tls), DNS_NODE);
    }

    #[test]
    fn test_ranges() {
        for (range, want) in [
            ("198.18.0.1/16", Some("198.18.0.0/16")),
            ("1.2.3.4/32", Some("1.2.3.4/32")),
            ("1.2.3.4/0", Some("0.0.0.0/0")),
            ("2001:2::1/64", Some("2001:2::/64")),
            ("1.2.3.4/33", None),
            ("x/8", None),
            ("1.2.3.4", None),
        ] {
            assert_eq!(network(range, "f").ok().as_deref(), want, "{range}");
        }
        assert_eq!(tun_address("198.18.0.1/16"), "172.19.0.1/30");
        assert_eq!(tun_address("172.16.0.1/12"), "10.255.19.1/30");
    }

    // -- Route rules --

    /// Each route rule as `matcher -> action`
    fn route_rules_text(config: &Value) -> Vec<String> {
        let rules = config["route"]["rules"].as_array().unwrap();
        rules
            .iter()
            .map(|rule| {
                let mut matcher = rule.as_object().unwrap().clone();
                for key in ["action", "outbound", "method", "strategy"] {
                    matcher.shift_remove(key);
                }
                let matcher = Value::Object(matcher).to_string().replace('"', "");
                let end = ["outbound", "method", "strategy"]
                    .into_iter()
                    .find_map(|key| rule[key].as_str());
                let action = rule["action"].as_str().unwrap();
                format!(
                    "{matcher} -> {}",
                    [action, end.unwrap_or("")].join(" ").trim()
                )
            })
            .collect()
    }

    const HIJACK: &str =
        "{type:logical,mode:or,rules:[{protocol:[dns]},{port:[53]}]} -> hijack-dns";
    const STUN: [&str; 3] = [
        "{network:[tcp,udp],port:[3478,5349]} -> route STUN",
        "{network:[udp],port:[19302]} -> route STUN",
        "{network:[udp],domain_keyword:[stun,turn]} -> route STUN",
    ];

    #[test]
    fn test_route_rule_order() {
        for (mode, resolve) in [
            ("rule-based", "prefer_ipv4"),
            ("strict-block", "ipv4_only"),
            ("unrestricted", "prefer_ipv4"),
        ] {
            for dns_mode in ["fake-ip", "redir-host"] {
                let config = config(json!({
                    "rule_sets": rule_sets(), "final_policy": "Proxy", "clash_options": options(dns_mode, mode),
                }));
                let mut want = vec!["{} -> sniff", HIJACK, "{ip_cidr:[::1/128]} -> route DIRECT"];
                if mode == "strict-block" {
                    want.push("{ip_cidr:[::/0]} -> reject");
                }
                want.extend(STUN);
                let resolve = format!("{{}} -> resolve {resolve}");
                want.extend([
                    "{rule_set:[geosite-category-ads-all]} -> reject",
                    "{rule_set:[geosite-google]} -> route Google",
                    &resolve,
                    "{rule_set:[geoip-telegram]} -> route Telegram",
                    "{rule_set:[geosite-cn]} -> route CN",
                    "{rule_set:[geoip-cn]} -> route CN",
                    "{network:[udp]} -> reject drop",
                ]);
                assert_eq!(route_rules_text(&config), want, "{mode} {dns_mode}");
                assert_eq!(config["route"]["final"], "Proxy");
            }
        }
    }

    #[test]
    fn test_no_resolve_without_address_rules() {
        let sets = json!([
            {"source": "geosite:google", "policy": "Proxy"},
            {"source": "https://x.test/a.list", "policy": "Proxy", "behavior": "classical"},
        ]);
        let list = "DOMAIN,a.test\nIP-CIDR,192.0.2.0/24,no-resolve\n";
        let (config, _) = run(json!({"rule_sets": sets}), vec![ss("A")], &["", list]).unwrap();
        assert!(!route_rules_text(&config).join("\n").contains("resolve"));
    }

    #[test]
    fn test_classical_list_is_split() {
        let sets = json!([{"source": "https://x.test/a.list?token=s3cret", "policy": "Proxy", "behavior": "classical"}]);
        let list = "DOMAIN-SUFFIX,a.test\nIP-CIDR,192.0.2.0/24\nDST-PORT,25\nDST-PORT,80-90\nSRC-PORT,7\nPROCESS-NAME,foo\nSRC-IP-CIDR,10.0.0.0/8\nGEOIP,CN\n";
        let (config, warnings) = run(json!({"rule_sets": sets}), vec![ss("A")], &[list]).unwrap();
        let sets = config["route"]["rule_set"].as_array().unwrap();
        let (domain, other) = (&sets[0], &sets[1]);
        assert_eq!(domain["rules"], json!([{"domain_suffix": ["a.test"]}]));
        // One object would only match when everything in it does.
        assert_eq!(
            other["rules"],
            json!([
                {"ip_cidr": ["192.0.2.0/24"]}, {"source_ip_cidr": ["10.0.0.0/8"]},
                {"port": [25], "port_range": ["80:90"]}, {"source_port": [7]}, {"process_name": ["foo"]},
            ])
        );
        let rules = route_rules_text(&config);
        let at = |tag: &Value| {
            let text = format!("{{rule_set:[{}]}} -> route a", tag.as_str().unwrap());
            rules.iter().position(|r| *r == text).unwrap()
        };
        let resolve = rules.iter().position(|r| r.contains("-> resolve")).unwrap();
        assert!(at(&domain["tag"]) < resolve && resolve < at(&other["tag"]));
        assert!(dns_rules(&config).iter().all(|r| !r.contains(":other")));
        assert_eq!(
            warnings,
            ["Left out rules that sing-box cannot use: 1 in rule set 1."]
        );
    }

    /// The content is in the config, so nobody needs to know where it is from.
    #[test]
    fn test_url_of_an_embedded_list_stays_out() {
        let source = |path: &str| format!("https://user:SECRET@x.test/SECRET/{path}");
        let sets: Vec<Value> = ["a.list?token=SECRET", "a.list?token=SECRET2", "SECRET?a=b.list", "#SECRET"]
            .iter()
            .flat_map(|path| ["Proxy", "PASS", "REJECT"].map(|policy| (path, policy)))
            .map(|(path, policy)| json!({"source": source(path), "policy": policy, "behavior": "classical", "inline": true}))
            .collect();
        let list = "DOMAIN-SUFFIX,a.test\nIP-CIDR,192.0.2.0/24\nGEOIP,CN\n";
        let (config, warnings) = run(
            json!({"rule_sets": sets}),
            vec![ss("A")],
            &vec![list; sets.len()],
        )
        .unwrap();
        assert!(!warnings.is_empty());
        assert!(!config.to_string().contains("SECRET") && !config.to_string().contains("x.test"));
        assert!(!warnings.join("").contains("SECRET") && !warnings.join("").contains("x.test"));
        let tags: Vec<&Value> = config["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .map(|set| &set["tag"])
            .collect();
        // Domains of every set, and the rest of those that do not pass
        assert_eq!(tags.len(), 12 + 8);
        assert_eq!(tags.iter().collect::<HashSet<_>>().len(), tags.len());

        let missing = run(json!({"rule_sets": sets}), vec![ss("A")], &[]);
        let error = missing.unwrap_err().to_string();
        assert!(error.contains("rule set 1") && !error.contains("SECRET"));
    }

    #[test]
    fn test_rule_set_sources() {
        let sets = json!([
            {"source": "geosite:google@cn", "policy": "DIRECT"},
            {"source": "geoip:cn", "policy": "DIRECT"},
            {"source": "asn:AS13335", "policy": "Proxy"},
            {"source": "https://x.test/a.srs", "policy": "Proxy", "behavior": "domain"},
            {"source": "https://x.test/b.json", "policy": "Proxy", "behavior": "ipcidr"},
            {"source": "geosite:cn", "policy": "DIRECT", "inline": true},
        ]);
        let (config, _) = run(
            json!({"rule_sets": sets}),
            vec![ss("A")],
            &["", "", "", "", "", "+.a.cn\n.b.cn\nc.cn\n"],
        )
        .unwrap();
        let sets = config["route"]["rule_set"].as_array().unwrap();
        let got: Vec<String> = sets
            .iter()
            .map(|s| {
                [&s["format"], &s["url"]]
                    .map(|v| v.as_str().unwrap_or("-"))
                    .join(" ")
            })
            .collect();
        assert_eq!(
            got,
            [
                format!("binary {RULE_SET_BASE}/geo/geosite/google@cn.srs"),
                format!("binary {RULE_SET_BASE}/geo/geoip/cn.srs"),
                format!("binary {RULE_SET_BASE}/asn/AS13335.srs"),
                "binary https://x.test/a.srs".into(),
                "source https://x.test/b.json".into(),
                "- -".into(),
            ]
        );
        assert_eq!(
            sets[5]["rules"],
            json!([{"domain": ["c.cn"], "domain_suffix": ["a.cn", ".b.cn"]}])
        );
    }

    #[test]
    fn test_rule_set_download_by_version() {
        let sets = json!([{"source": "geosite:google", "policy": "Proxy"}]);
        let make = |version: Option<&str>, sets: &Value| {
            config(json!({"rule_sets": sets, "sing_box_version": version}))
        };
        for version in [Some("1.12.3"), Some("1.13")] {
            let old = make(version, &sets);
            assert_eq!(old["route"]["rule_set"][0]["download_detour"], "Proxy");
            assert!(old["http_clients"].is_null());
            assert!(old["route"]["default_http_client"].is_null());
        }
        for version in [None, Some("1.14"), Some("1.15.0-beta.8")] {
            let new = make(version, &sets);
            assert!(new["route"]["rule_set"][0]["download_detour"].is_null());
            assert_eq!(
                new["http_clients"],
                json!([{"tag": "rule-sets", "detour": "Proxy"}])
            );
            assert_eq!(new["route"]["default_http_client"], "rule-sets");
        }
        // Nothing to download
        assert!(make(None, &json!([]))["http_clients"].is_null());
        assert!(make(None, &json!([]))["route"]["rule_set"].is_null());
    }

    // -- Policies and groups --

    #[test]
    fn test_reject_policies() {
        let config = config(json!({
            "rule_sets": [
                {"source": "geosite:category-ads-all", "policy": "REJECT-DROP"},
                {"source": "geoip:cn", "policy": "PASS"},
                {"source": "geosite:google", "policy": "Block"},
            ],
            "proxy_groups": [
                {"name": "Proxy", "type": "select", "extra_proxies": ["REJECT", "DIRECT"]},
                {"name": "Block", "type": "select", "extra_proxies": ["REJECT"], "policy_only": true},
            ],
            "final_policy": "REJECT",
        }));
        let rules = route_rules_text(&config);
        assert!(rules.contains(&"{rule_set:[geosite-category-ads-all]} -> reject drop".into()));
        assert!(rules.contains(&"{rule_set:[geosite-google]} -> reject".into()));
        assert_eq!(rules.last().unwrap(), "{} -> reject");
        assert!(!rules.join("\n").contains("geoip-cn"));
        assert!(config["route"]["final"].is_null());
        // No group left that only existed for a rejected or passed set, or that can only reject
        for group in ["Ads-All", "CN", "Block", "Google"] {
            assert!(outbound(&config, group).is_null(), "{group}");
        }
        assert_eq!(
            outbound(&config, "Proxy")["outbounds"],
            json!(["A", "DIRECT"])
        );
    }

    #[test]
    fn test_group_of_a_passed_set_is_not_referenced() {
        let sets = json!([{"source": "geosite:category-ads-all", "policy": "PASS"}]);
        let chained = with_fields(ss_fields(), json!({"dialer-proxy": "Ads-All"}));
        let request = json!({
            "rule_sets": sets, "proxy_groups": [{"name": "Proxy", "type": "select"}],
            "clash_options": {"dns": {"nameserver": ["1.1.1.1#Ads-All", "8.8.8.8#Proxy"]}},
        });
        let (config, warnings) = run(request, vec![ss("B"), raw("A", chained)], &[]).unwrap();
        assert!(!config.to_string().contains("Ads-All"));
        assert_eq!(config["dns"]["servers"][0]["server"], "8.8.8.8");
        assert!(
            warnings[0].contains("A (dialer-proxy not available)"),
            "{warnings:?}"
        );
    }

    #[test]
    fn test_group_that_passes_by_default() {
        let make = |policy: &str, final_policy: &str, mode: &str| {
            let request = json!({
                "proxy_groups": [
                    {"name": "Proxy", "type": "select", "extra_proxies": ["Maybe", "DIRECT"]},
                    {"name": "Outer", "type": "select", "extra_proxies": ["Maybe", "DIRECT"], "policy_only": true},
                    {"name": "Maybe", "type": "select", "extra_proxies": ["PASS", "DIRECT"], "policy_only": true},
                    {"name": "Later", "type": "select", "extra_proxies": ["DIRECT", "PASS"], "policy_only": true},
                ],
                "rule_sets": [
                    {"source": "geosite:google", "policy": policy},
                    {"source": "geoip:cn", "policy": policy},
                    {"source": "geosite:steam", "policy": "Proxy"},
                ],
                "final_policy": final_policy,
                "clash_options": options(mode, "rule-based"),
            });
            run(request, vec![ss("A")], &[]).unwrap()
        };
        for mode in ["fake-ip", "redir-host"] {
            let plain = make("PASS", "Proxy", mode).0;
            // Real addresses, and not from the direct resolver: the connection may be proxied.
            assert!(
                dns_rules(&plain)
                    .iter()
                    .any(|r| r.starts_with("geosite-google") && r.ends_with("  -> dns-proxy")),
                "{mode}: {:?}",
                dns_rules(&plain)
            );
            for policy in ["Maybe", "Outer"] {
                let (config, warnings) = make(policy, "Proxy", mode);
                assert_eq!(config["dns"], plain["dns"], "{policy} {mode}");
                assert_eq!(
                    config["route"]["rules"], plain["route"]["rules"],
                    "{policy}"
                );
                assert!(
                    warnings.contains(&"These groups start with PASS and are always passed over in sing-box, where they cannot be switched: Outer, Maybe.".to_string()),
                    "{warnings:?}"
                );
            }
            // With nothing after it, a passed connection is direct.
            for policy in ["PASS", "Maybe", "Outer"] {
                let passed = make("PASS", policy, mode).0;
                let direct = make("PASS", "DIRECT", mode).0;
                assert_eq!(passed["route"]["final"], "DIRECT");
                assert_eq!(passed["dns"], direct["dns"], "{policy} {mode}");
            }
        }
        let config = make("Maybe", "Proxy", "fake-ip").0;
        let text = route_rules_text(&config).join("\n");
        assert!(!text.contains("geosite-google") && !text.contains("geoip-cn"));
        // Clash looks the name up for the address set, which later rules see. Nothing to download.
        assert!(text.contains("{} -> resolve prefer_ipv4\n{rule_set:[geosite-steam]}"));
        assert!(!config.to_string().contains("geoip-cn"));
        for group in ["Outer", "Maybe", "Google", "CN"] {
            assert!(outbound(&config, group).is_null(), "{group}");
        }
        assert_eq!(
            outbound(&config, "Proxy")["outbounds"],
            json!(["A", "DIRECT"])
        );
        assert_eq!(outbound(&config, "Later")["outbounds"], json!(["DIRECT"]));
    }

    #[test]
    fn test_lookup_of_a_passed_address_set() {
        let make = |lists: [(&str, &str, &str); 3]| {
            let names = ["a", "b", "c"];
            let sets: Vec<Value> = lists
                .iter()
                .zip(names)
                .map(|((behavior, policy, _), name)| {
                    json!({"source": format!("https://x.test/{name}.list"), "policy": policy, "behavior": behavior})
                })
                .collect();
            let request = json!({"rule_sets": sets, "final_policy": "DIRECT"});
            let config = run(request, vec![ss("A")], &lists.map(|(_, _, text)| text))
                .unwrap()
                .0;
            route_rules_text(&config)[6..].to_vec()
        };
        let late = ("classical", "Proxy", "IP-CIDR,192.0.2.0/24,no-resolve");
        let none = ("domain", "PASS", "");
        let used = "{rule_set:[b:other]} -> route b".to_string();
        let drop = "{network:[udp]} -> reject drop".to_string();
        let resolve = "{} -> resolve prefer_ipv4".to_string();
        assert_eq!(
            make([("ipcidr", "PASS", "192.0.2.0/25"), late, none]),
            [resolve.clone(), used.clone(), drop.clone()]
        );
        // Names in the set itself pass without a lookup, so a later set still has to ask for one.
        let mixed = "DOMAIN,a.test\nIP-CIDR,192.0.2.0/25";
        let other = ("ipcidr", "Proxy", "198.51.100.0/24");
        assert_eq!(
            make([("classical", "PASS", mixed), late, other]),
            [
                "{rule_set:[a],invert:true} -> resolve prefer_ipv4".into(),
                used.clone(),
                resolve,
                "{rule_set:[c:other]} -> route c".into(),
                drop.clone(),
            ]
        );
        // No lookup for these
        for list in [
            "IP-CIDR,192.0.2.0/25,no-resolve",
            "DST-PORT,80",
            "DOMAIN,a.test",
        ] {
            assert_eq!(
                make([("classical", "PASS", list), late, none]),
                [used.clone(), drop.clone()]
            );
        }
    }

    #[test]
    fn test_control_characters() {
        let http = |headers: Value| json!({"type": "http", "server": "a.test", "port": 80, "headers": headers});
        for headers in [
            json!({"A": "a\nb"}),
            json!({"A": "a\u{0}"}),
            json!({"A": ["ok", "\r"]}),
            json!({"A\n": "b"}),
            json!({"a b": "c"}),
            json!({"": "c"}),
        ] {
            assert_eq!(reason(http(headers)), "invalid header");
        }
        let fine = json!({"A": "\u{e4} b\tc", "X-1": [1, "2"]});
        assert_eq!(
            node(http(fine))["headers"],
            json!({"A": ["\u{e4} b\tc"], "X-1": ["1", "2"]})
        );
        for (fields, want) in [
            (
                json!({"network": "ws", "ws-opts": {"headers": {"Host": "a\nb"}}}),
                "invalid header",
            ),
            (
                json!({"network": "ws", "tls": true, "ws-opts": {"headers": {"A": "\n"}}}),
                "invalid header",
            ),
            (
                json!({"network": "ws", "ws-opts": {"v2ray-http-upgrade": true, "headers": {"A": "\n"}}}),
                "invalid header",
            ),
            (
                json!({"network": "ws", "ws-opts": {"max-early-data": 1, "early-data-header-name": "a\n"}}),
                "invalid header",
            ),
            (
                json!({"network": "http", "http-opts": {"headers": {"A": ["\n"]}}}),
                "invalid header",
            ),
            (
                json!({"network": "http", "http-opts": {"method": "G\n"}}),
                "invalid HTTP method",
            ),
            (
                json!({"network": "h2", "tls": true, "h2-opts": {"host": ["a\n"]}}),
                "invalid host",
            ),
            (
                json!({"network": "h2", "tls": true, "h2-opts": {"path": "/\n"}}),
                "invalid path",
            ),
            (
                json!({"network": "grpc", "grpc-opts": {"grpc-service-name": "a\n"}}),
                "invalid host",
            ),
            (json!({"tls": true, "servername": "a\n"}), "invalid host"),
            (json!({"server": "a\u{0}"}), "no valid server"),
        ] {
            assert_eq!(reason(vless(fields)), want);
        }
        for plugin in ["obfs", "v2ray-plugin", "shadow-tls"] {
            let mode = if plugin == "obfs" {
                "http"
            } else {
                "websocket"
            };
            let options = json!({"mode": mode, "host": "a\n", "password": "p"});
            let fields = json!({"plugin": plugin, "plugin-opts": options});
            assert_eq!(
                reason(with_fields(ss_fields(), fields)),
                "invalid host",
                "{plugin}"
            );
        }
    }

    #[test]
    fn test_stun_group_that_passes() {
        let config = config(json!({"proxy_groups": [
            {"name": "Proxy", "type": "select"},
            {"name": "STUN", "type": "select", "extra_proxies": ["PASS", "Proxy"], "policy_only": true},
        ]}));
        // As in Clash, UDP does not get past the REJECT-DROP rules for STUN, but TCP does.
        let rules = route_rules_text(&config);
        assert_eq!(
            rules[3..6],
            [
                "{network:[udp],port:[3478,5349]} -> reject drop",
                "{network:[udp],port:[19302]} -> reject drop",
                "{network:[udp],domain_keyword:[stun,turn]} -> reject drop",
            ]
        );
    }

    #[test]
    fn test_dialers_that_make_no_sense() {
        let nodes = |kind: Value, dialer: &str| {
            vec![
                ss("A"),
                raw("B", with_fields(kind, json!({"dialer-proxy": dialer}))),
            ]
        };
        for dialer in [
            "PASS",
            "REJECT",
            "REJECT-DROP",
            "COMPATIBLE",
            "GLOBAL",
            "nothing",
        ] {
            let (config, warnings) = run(json!({}), nodes(ss_fields(), dialer), &[]).unwrap();
            assert!(outbound(&config, "B").is_null(), "{dialer}");
            assert!(
                warnings[0].contains("B (dialer-proxy not available)"),
                "{warnings:?}"
            );
        }
        let chained = direct("B", json!({"dialer-proxy": "A"}));
        let (config, warnings) = run(json!({}), vec![ss("A"), chained], &[]).unwrap();
        assert!(outbound(&config, "B").is_null());
        assert!(
            warnings[0].contains("B (direct with dialer-proxy)"),
            "{warnings:?}"
        );
    }

    #[test]
    fn test_group_named_direct() {
        for name in ["Direct", "direct"] {
            let request = json!({
                "proxy_groups": [{"name": name, "type": "select"}], "final_policy": name,
                "clash_options": {"dns": {"nameserver": [format!("https://1.1.1.1/dns-query#{name}")]}},
                "rule_sets": [{"source": "geosite:google", "policy": name}],
            });
            let chained = with_fields(ss_fields(), json!({"dialer-proxy": "A"}));
            let (config, _) = run(request, vec![ss("A"), raw("B", chained)], &[]).unwrap();
            assert_eq!(config["dns"]["servers"][0]["detour"], name);
            assert_eq!(config["http_clients"][0]["detour"], name);
            assert_eq!(config["route"]["final"], name);
            assert_eq!(config["dns"]["final"], DNS_PROXY);
        }
    }

    #[test]
    fn test_tailnet_names_by_most_specific_suffix() {
        let request = json!({"tailscale_outbounds": [
            {"name": "home", "domains": ["corp.example"]},
            {"name": "work", "domains": ["x.corp.example", "tail-b.ts.net"]},
        ]});
        assert_eq!(
            dns_rules(&config(request))[..2],
            [
                "x.corp.example,tail-b.ts.net  -> dns-tailscale-work",
                "ts.net,corp.example  -> dns-tailscale-home",
            ]
        );
    }

    #[test]
    fn test_values_that_sing_box_refuses() {
        let key = "Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw";
        let reality = node(vless(
            json!({"tls": true, "disable-sni": true, "reality-opts": {"public-key": key}}),
        ));
        assert!(reality["tls"]["disable_sni"].is_null());
        let base = |kind: &str| json!({"type": kind, "server": "a.test", "port": 443, "password": "p", "uuid": UUID});
        let tuic = node(with_fields(
            base("tuic"),
            json!({"disable-sni": true, "heartbeat-interval": u64::MAX}),
        ));
        assert_eq!(tuic["tls"]["disable_sni"], true);
        assert_eq!(tuic["heartbeat"], "3600000ms");
        for interval in [json!(9999999999u64), json!("9999999999-1")] {
            let extra = json!({"ports": "1-9", "hop-interval": interval});
            let hysteria2 = node(with_fields(base("hysteria2"), extra));
            assert_eq!(hysteria2["hop_interval"], "31536000s");
        }
        let anytls = json!({"idle-session-timeout": u64::MAX, "tfo": true});
        let anytls = node(with_fields(base("anytls"), anytls));
        assert!(anytls["tcp_fast_open"].is_null());
        assert_eq!(anytls["idle_session_timeout"], "31536000s");
    }

    #[test]
    fn test_fake_ip_ranges() {
        let make = |range: &str, range6: &str| {
            let dns = json!({"fake_ip_range": range, "fake_ip_range6": range6});
            let options = json!({"ipv6_mode": "unrestricted", "dns": dns});
            run(json!({"clash_options": options}), vec![ss("A")], &[])
        };
        assert!(make("1.1.1.1/30", "2001:2::1/126").is_ok());
        for (range, range6, field) in [
            ("1.1.1.1/32", "2001:2::1/64", "fake_ip_range"),
            ("1.1.1.1/31", "2001:2::1/64", "fake_ip_range"),
            ("2001:2::1/64", "2001:2::1/64", "fake_ip_range"),
            ("x", "2001:2::1/64", "fake_ip_range"),
            ("198.18.0.1/16", "2001:2::1/127", "fake_ip_range6"),
            ("198.18.0.1/16", "198.18.0.1/16", "fake_ip_range6"),
        ] {
            match make(range, range6) {
                Err(SsconvError::InvalidRequest(text)) => {
                    assert!(text.contains(&format!("dns {field} ")), "{text}")
                }
                other => panic!("{range} {range6}: {other:?}"),
            }
        }
    }

    #[test]
    fn test_group_that_blocks_by_default_is_a_reject() {
        let group = |name: &str, kind: &str, members: Value| json!({"name": name, "type": kind, "extra_proxies": members, "policy_only": true});
        let make = |final_policy: &str, mode: &str| {
            let request = json!({
                "proxy_groups": [
                    {"name": "Proxy", "type": "select", "extra_proxies": ["Ads", "DIRECT", "REJECT"]},
                    group("Outer", "select", json!(["Ads", "DIRECT"])),
                    group("Ads", "select", json!(["REJECT", "DIRECT"])),
                    group("Drop", "select", json!(["REJECT-DROP", "Proxy"])),
                    group("Only", "select", json!(["REJECT"])),
                    group("Later", "select", json!(["DIRECT", "REJECT"])),
                    group("Fast", "fallback", json!(["REJECT", "Ads", "A"])),
                    group("Test", "url-test", json!(["REJECT-DROP", "A"])),
                    group("Spread", "load-balance", json!(["A", "REJECT"])),
                ],
                "rule_sets": [
                    {"source": "geosite:google", "policy": "Ads"},
                    {"source": "geosite:cn", "policy": "Outer"},
                    {"source": "geosite:apple", "policy": "Drop"},
                    {"source": "geosite:steam", "policy": "Later"},
                ],
                "final_policy": final_policy,
                "clash_options": options(mode, "rule-based"),
            });
            run(request, vec![ss("A")], &[]).unwrap()
        };
        let (config, warnings) = make("Outer", "fake-ip");
        let rules = route_rules_text(&config);
        for rule in [
            "{rule_set:[geosite-google]} -> reject",
            "{rule_set:[geosite-cn]} -> reject",
            "{rule_set:[geosite-apple]} -> reject drop",
            "{rule_set:[geosite-steam]} -> route Steam",
        ] {
            assert!(rules.contains(&rule.to_string()), "{rule}: {rules:?}");
        }
        assert_eq!(rules.last().unwrap(), "{} -> reject");
        assert!(config["route"]["final"].is_null());
        for name in ["Outer", "Ads", "Drop", "Only", "Google", "CN", "Apple"] {
            assert!(outbound(&config, name).is_null(), "{name}");
        }
        for (name, members) in [
            ("Proxy", json!(["A", "DIRECT"])),
            ("Later", json!(["DIRECT"])),
            ("Fast", json!(["A"])),
            ("Test", json!(["A"])),
            ("Spread", json!(["A"])),
        ] {
            assert_eq!(outbound(&config, name)["outbounds"], members, "{name}");
        }
        let blocking: Vec<&String> = warnings.iter().filter(|w| w.contains("REJECT")).collect();
        assert_eq!(
            blocking,
            [
                "These groups start with REJECT and always block in sing-box, where they cannot be switched: Outer, Ads, Drop."
            ]
        );
        // With one member left, they do what they do in Clash.
        assert!(!warnings.join("").contains("fastest"), "{warnings:?}");
        assert_eq!(
            route_rules_text(&make("Drop", "fake-ip").0).last().unwrap(),
            "{} -> reject drop"
        );
        for mode in ["fake-ip", "redir-host"] {
            assert_eq!(
                make("Ads", mode).0["dns"],
                make("REJECT", mode).0["dns"],
                "{mode}"
            );
        }
    }

    #[test]
    fn test_testing_groups_with_a_direct_connection() {
        let group = |name: &str, kind: &str, members: &[&str]| json!({"name": name, "type": kind, "extra_proxies": members, "policy_only": true});
        for (kind, members, want, loses_direct) in [
            ("fallback", &["A", "DIRECT"][..], &["A"][..], true),
            ("fallback", &["A", "direct", "B"], &["A", "B"], true),
            ("fallback", &["REJECT", "A", "DIRECT"], &["A"], true),
            // It always works, so nothing after it is used.
            ("fallback", &["DIRECT", "A"], &["DIRECT"], false),
            ("fallback", &["REJECT", "DIRECT", "A"], &["DIRECT"], false),
            ("fallback", &["DIRECT"], &["DIRECT"], false),
            ("load-balance", &["DIRECT", "A"], &["A"], true),
            ("load-balance", &["A", "DIRECT", "B"], &["A", "B"], true),
            ("load-balance", &["PASS", "DIRECT"], &["DIRECT"], false),
            // Groups that go direct, or may do so by themselves
            ("fallback", &["A", "Direct first"], &["A"], true),
            ("fallback", &["Direct first", "A"], &["Direct first"], false),
            ("fallback", &["A", "Direct tested"], &["A"], true),
            (
                "fallback",
                &["Direct tested", "A"],
                &["Direct tested"],
                false,
            ),
            ("fallback", &["A", "Deep", "B"], &["A", "B"], true),
            ("load-balance", &["Deep", "A"], &["A"], true),
            (
                "load-balance",
                &["Deep", "DIRECT"],
                &["Deep", "DIRECT"],
                false,
            ),
            // Groups that go direct only when the user switches them, or not at all
            (
                "fallback",
                &["A", "Direct later", "Without"],
                &["A", "Direct later", "Without"],
                false,
            ),
            // Clash measures it too.
            ("url-test", &["A", "DIRECT"], &["A", "DIRECT"], false),
            (
                "url-test",
                &["Deep", "A", "DIRECT"],
                &["Deep", "A", "DIRECT"],
                false,
            ),
        ] {
            let request = json!({"final_policy": "Main", "proxy_groups": [
                group("Main", kind, members),
                group("Deep", "select", &["Direct tested"]),
                group("Direct first", "select", &["DIRECT", "A"]),
                group("Direct later", "select", &["A", "DIRECT"]),
                group("Direct tested", "url-test", &["A", "DIRECT"]),
                group("Without", "fallback", &["B", "DIRECT"]),
            ]});
            let (config, warnings) = run(request, vec![ss("A"), ss("B")], &[]).unwrap();
            let text = warnings.join("\n");
            let main = outbound(&config, "Main");
            assert_eq!(main["type"], "urltest");
            assert_eq!(main["outbounds"], json!(want), "{kind} {members:?}");
            let named = |part: &str| {
                let warning = warnings.iter().find(|w| w.contains(part));
                warning.is_some_and(|w| w.contains("Main"))
            };
            assert_eq!(named("leave out direct"), loses_direct, "{text}");
            let approximated = kind != "url-test" && want.len() > 1;
            assert_eq!(named("fastest member instead"), approximated, "{text}");
            assert!(text.contains("Without"));
        }
    }

    #[test]
    fn test_primary_group_that_blocks() {
        let request = json!({
            "proxy_groups": [{"name": "Proxy", "type": "select", "extra_proxies": ["REJECT", "DIRECT"], "policy_only": true}],
            "rule_sets": [{"source": "geosite:google", "policy": "Proxy"}, {"source": "geosite:cn", "policy": "DIRECT"}],
            "final_policy": "Proxy",
            "clash_options": options("redir-host", "rule-based"),
        });
        let config = config(request);
        // Everything that would go through it is refused, and nothing refers to it any more.
        assert!(
            route_rules_text(&config)
                .contains(&"{network:[tcp,udp],port:[3478,5349]} -> reject".into())
        );
        assert!(outbound(&config, "STUN").is_null());
        assert_eq!(config["http_clients"], json!([{"tag": "rule-sets"}]));
        assert_eq!(config["dns"]["final"], DNS_DIRECT);
        let rules = config["dns"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[1..],
            [
                json!({"rule_set": ["geosite-google"], "action": "reject"}),
                json!({"rule_set": ["geosite-cn"], "action": "route", "server": DNS_DIRECT}),
                json!({"action": "reject"}),
            ]
        );
        assert!(!config.to_string().contains(DNS_PROXY));
    }

    #[test]
    fn test_stun_stays_blocked_without_a_proxy_group() {
        let request = json!({"proxy_groups": [
            {"name": "Mine", "type": "select", "extra_proxies": ["DIRECT"], "policy_only": true},
        ]});
        let config = config(request);
        assert!(
            route_rules_text(&config)
                .contains(&"{network:[tcp,udp],port:[3478,5349]} -> reject drop".into())
        );
        assert!(outbound(&config, "STUN").is_null());
    }

    #[test]
    fn test_url_test_group() {
        let config = config(json!({"proxy_groups": [
            {"name": "Proxy", "type": "select"},
            {"name": "Auto", "type": "url-test", "url": "http://t.test/", "interval": 3600, "tolerance": 70000},
        ]}));
        assert_eq!(
            outbound(&config, "Auto"),
            &json!({"type": "urltest", "tag": "Auto", "outbounds": ["A"], "url": "http://t.test/",
                    "interval": "3600s", "idle_timeout": "3600s", "tolerance": 65535})
        );
    }

    // -- Tailscale, inbounds --

    #[test]
    fn test_tailscale() {
        let request = json!({
            "clash_options": options("fake-ip", "strict-block"),
            "tailscale_outbounds": [{"name": "home", "auth_key": "k", "cidrs": ["192.168.7.0/24"],
                "domains": ["home.lan"], "advertise_tags": ["tag:a"], "accept_routes": true}],
        });
        let (config, warnings) = run(request, vec![ss("A")], &[]).unwrap();
        assert_eq!(
            config["endpoints"],
            json!([{"type": "tailscale", "tag": "home", "auth_key": "k", "accept_routes": true}])
        );
        assert_eq!(
            dns_rules(&config)[0],
            "ts.net,home.lan  -> dns-tailscale-home"
        );
        let servers = config["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.last().unwrap()["endpoint"], "home");
        let rules = route_rules_text(&config);
        let position = |part: &str| rules.iter().position(|r| r.contains(part)).unwrap();
        let tailnet = position("-> route Tailscale");
        assert!(
            rules[tailnet].contains("192.168.7.0/24")
                && rules[tailnet].contains("fd7a:115c:a1e0::/48")
        );
        // Resolved first, in case the group is switched to DIRECT, and before IPv6 is rejected
        assert_eq!(
            rules[tailnet - 1],
            "{domain_suffix:[home.lan,ts.net]} -> resolve"
        );
        assert!(tailnet < position("::/0"));
        assert!(
            warnings.iter().any(|w| w.contains("home (advertise-tags)")),
            "{warnings:?}"
        );
        assert!(!warnings.join("").contains("\"k\""));
    }

    #[test]
    fn test_inbounds() {
        let with_tun = config(json!({"clash_options": {"allow_lan": true, "mixed_port": 1234}}));
        let inbounds = &with_tun["inbounds"];
        assert_eq!(
            inbounds[0]["address"],
            json!(["172.19.0.1/30", "fdfe:dcba:9877::1/126"])
        );
        // Deprecated in 1.15
        assert!(inbounds[0]["stack"].is_null());
        assert_eq!(inbounds[1]["listen"], "::");
        assert_eq!(inbounds[1]["listen_port"], 1234);
        let without = config(json!({"clash_options": {"tun": {"enable": false}}}));
        assert_eq!(without["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(without["inbounds"][0]["listen"], "127.0.0.1");
    }
}
