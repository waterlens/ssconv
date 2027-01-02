//! What a request means, before any output format: groups and their members, where each rule set goes,
//! the DNS and IPv6 decisions and the Tailscale routes. All generators start from here.

use crate::error::{Result, SsconvError, quoted};
use crate::model::*;
use crate::parser::dialer_proxy;
use crate::pipeline::PipelineOutput;
use crate::request::{ConversionRequest, OutputTarget};
use crate::rule;
use serde_yaml::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

/// Names that always get a real answer, in Mihomo's `fake-ip-filter` syntax
pub(crate) const LOCAL_REAL_IP_DNS_RULES: &[&str] = &[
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

/// The parts of a conversion that all generators agree on.
pub struct Plan<'a> {
    pub request: &'a ConversionRequest,
    /// In output order, with their final members
    pub groups: Vec<PlannedGroup>,
    /// `Proxy`, else the first ordinary group
    pub primary_group: Option<String>,
    /// Where the built-in STUN rules go
    pub stun_group: String,
    pub tailscale_group: Option<String>,
    pub rule_sets: Vec<PlannedRuleSet<'a>>,
    pub final_policy: String,
    /// With defaults filled in, and `#Proxy` renamed to the primary group
    pub dns: DnsConfig,
    pub dns_ipv6: bool,
    /// None also when the DNS mode has no Fake-IPs
    pub fake_ip_range6: Option<String>,
    /// The usable outbounds, in order
    pub tailscale: Vec<PlannedTailscale<'a>>,
    /// Domain suffix and the outbound that resolves it
    pub tailscale_domains: Vec<(String, String)>,
    /// First match wins; the second item is a group or an outbound
    pub tailscale_routes: Vec<(TailscaleRoute, String)>,
    pub warnings: Vec<String>,
    /// Everything a policy can name: groups, and the usable nodes and Tailscale outbounds
    names: HashSet<String>,
    /// Nodes that are another name for a built-in policy, see `built_in_aliases`
    aliases: HashMap<String, &'static str>,
    skipped: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlannedGroup {
    pub name: String,
    pub group_type: ProxyGroupType,
    /// Nodes, groups, Tailscale outbounds and built-in policies such as `DIRECT`; never empty
    pub members: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<u64>,
    pub tolerance: Option<u64>,
    pub policy_only: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlannedRuleSet<'a> {
    pub source: &'a str,
    /// As requested, except that a skipped one is replaced by the primary group
    pub policy: String,
    pub target_group: String,
    /// Unique, made of `[A-Za-z0-9_-]`, and without secrets
    pub provider_name: String,
    /// What a Clash rule provider downloads; `format` is the format of that file
    pub url: String,
    pub behavior: RuleBehavior,
    pub format: &'static str,
    pub inline: bool,
    /// The fetched file, for the rule sets that `rule_sets_to_fetch` lists
    pub content: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlannedTailscale<'a> {
    pub config: &'a TailscaleOutboundConfig,
    /// None leaves the client's default
    pub state_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TailscaleRoute {
    Domain(String),
    Cidr(IpAddr, u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Policy {
    Direct,
    Reject,
    RejectDrop,
    Pass,
    /// A group, node or Tailscale outbound that exists in this plan
    Named(String),
}

/// `A, B, C, D, E and 3 more`: for warnings, which name at most five items.
pub(crate) fn name_list<S: AsRef<str>>(names: &[S]) -> String {
    const MAX: usize = 5;
    let mut text = names
        .iter()
        .take(MAX)
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > MAX {
        text += &format!(" and {} more", names.len() - MAX);
    }
    text
}

impl<'a> Plan<'a> {
    /// `skipped`: nodes and Tailscale outbounds the target cannot express. Clash passes an empty set.
    ///
    /// What pointed at a skipped one goes to the primary group, or a usable node if that goes direct.
    /// Node names are unique, also among groups and outbounds, except for Clash, which refuses others.
    pub fn build(output: &'a PipelineOutput, skipped: &HashSet<String>) -> Result<Plan<'a>> {
        let request = &output.request;
        request.validate_tailscale()?;
        let opts = &request.clash_options;
        let outbounds = request.tailscale_outbounds.as_slice();
        // Mihomo reports mistakes in the groups itself; the other clients' messages would name
        // things the user has never seen.
        let is_clash = request.target == OutputTarget::Clash;
        if !is_clash {
            check_groups(&request.proxy_groups)?;
        }

        let mut all_groups = request.proxy_groups.clone();
        // `direct` means `DIRECT`, unless something has exactly that name. In Clash output all names stay
        // as they are.
        let own_names: HashSet<&str> = names_in_use(output);
        let canonical = |name: &str| match built_in_policy(&name.to_ascii_uppercase()) {
            Some(_) if !is_clash && !own_names.contains(name) => name.to_ascii_uppercase(),
            _ => name.to_string(),
        };
        for name in all_groups.iter_mut().flat_map(|g| &mut g.extra_proxies) {
            *name = canonical(name);
        }
        // Mihomo keeps proxies and groups in one namespace.
        let mut seen_group_names: HashSet<String> = all_groups
            .iter()
            .map(|g| g.name.clone())
            .chain(output.nodes.iter().map(|n| n.name.clone()))
            .chain(outbounds.iter().map(|o| o.name.clone()))
            .chain(RESERVED_PROXY_NAMES.iter().map(|n| (*n).to_string()))
            .collect();

        // Resolved before the rule sets, so that one such as `geosite:tailscale` cannot take the name.
        let tailscale_group =
            resolve_tailscale_group(outbounds, &mut all_groups, &mut seen_group_names);
        add_tailscale_to_main_group(outbounds, &mut all_groups, tailscale_group.as_deref());

        // Identify the primary proxy group so DNS nameservers and auto-created
        // service groups never reference a non-existent hardcoded "Proxy" group.
        let primary_group = request
            .proxy_groups
            .iter()
            .find(|g| g.name == "Proxy")
            .or_else(|| {
                request
                    .proxy_groups
                    .iter()
                    .find(|g| !g.policy_only && Some(&g.name) != tailscale_group.as_ref())
            })
            .map(|g| g.name.clone());

        // Pre-resolve rule sets, disambiguating provider names and per-service group
        // names upfront so DNS fake-ip-filter, proxy-groups, rule-providers, and
        // rules always agree on exact identifiers.
        let existing_group_names: HashSet<String> =
            all_groups.iter().map(|g| g.name.clone()).collect();
        // The group the built-in STUN rules point to: the user's own, else the first
        // one a rule set (e.g. geosite:category-stun) creates, else a default one added below.
        let mut stun_group: Option<String> = existing_group_names.get(STUN_GROUP_NAME).cloned();
        // Groups created below, by their name in Clash and policy: the geosite and geoip sets of one
        // service share a group, unless they were given different policies.
        let mut service_groups: HashMap<(String, String), String> = HashMap::new();
        let referenced_names = request.referenced_names();
        let mut used_provider_names: HashSet<String> = HashSet::new();
        let mut rule_sets: Vec<PlannedRuleSet> = Vec::with_capacity(request.rule_sets.len());
        let mut contents = FetchedContents::new(output);

        for rs in &request.rule_sets {
            rule::validate_rule_source(rs)?;
            let prefer_mrs = is_clash && opts.mrs_rule_providers && !rs.inline;
            let (url, behavior, format) = rule::resolve_rule_provider_source(rs, prefer_mrs);
            let fetched = rule::fetch_url(rs, request.target)
                .map_err(SsconvError::InvalidRequest)?
                .is_some();

            let base_group = rule::group_name_from_source(&rs.source);
            let mut provider_name = rule::rule_provider_name(&rs.source);
            let mut new_group = base_group.clone();
            if fetched && (!is_clash || request.hide_urls) {
                let (provider, group) = rule::embedded_names(&rs.source);
                provider_name = provider;
                // A name that is written elsewhere in the request is no secret, and has to exist.
                if !referenced_names.contains(base_group.as_str()) {
                    new_group = group;
                }
            } else if !fetched && let Some(checksum) = rule::secrets_checksum(&rs.source) {
                // The client keeps what it downloads under this name. Lists that differ only in these
                // parts would otherwise swap names, and contents, when their order changes.
                provider_name = format!("{provider_name}-{checksum}");
            }
            let mut unique = unique_name(provider_name.clone(), &mut used_provider_names);
            if unique.len() > rule::MAX_PROVIDER_NAME_BYTES {
                let short = rule::shorten_provider_name(&provider_name);
                unique = unique_name(short, &mut used_provider_names);
            }
            let provider_name = unique;

            let policy = canonical(&rs.policy);
            let target_group = if existing_group_names.contains(&base_group) && base_group == policy
            {
                base_group
            } else if let Some(shared) = service_groups.get(&(base_group.clone(), policy.clone())) {
                shared.clone()
            } else {
                let is_stun_group = stun_group.is_none() && base_group == STUN_GROUP_NAME;
                let group_name = unique_name(new_group, &mut seen_group_names);
                service_groups.insert((base_group, policy.clone()), group_name.clone());
                let mut extras = vec![policy.clone()];
                if let Some(primary) = &primary_group
                    && *primary != policy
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

            rule_sets.push(PlannedRuleSet {
                source: &rs.source,
                policy,
                target_group,
                provider_name,
                url,
                behavior,
                format,
                inline: rs.inline,
                content: fetched.then(|| contents.take(&rs.source)).flatten(),
            });
        }

        // Ensure the built-in STUN policy group exists unless the user already
        // supplied one via proxy_groups or a rule set (e.g. geosite:category-stun).
        let stun_group = stun_group.unwrap_or_else(|| {
            let name = unique_name(STUN_GROUP_NAME.to_string(), &mut seen_group_names);
            let mut extras = Vec::new();
            if let Some(primary) = &primary_group {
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

        let aliases = match is_clash {
            true => HashMap::new(),
            false => built_in_aliases(output),
        };
        let mut node_names: Vec<String> = output.nodes.iter().map(|n| n.name.clone()).collect();
        // A subscription can start with a direct node. That must not become the default of every group,
        // least of all in Xray, where nobody can switch.
        node_names.sort_by_key(|name| aliases.contains_key(name));
        let mut groups: Vec<PlannedGroup> = all_groups
            .iter()
            .map(|g| PlannedGroup {
                name: g.name.clone(),
                group_type: g.group_type.clone(),
                members: group_members(g, &node_names, &all_groups, tailscale_group.as_deref()),
                url: g.url.clone(),
                interval: g.interval,
                tolerance: g.tolerance,
                policy_only: g.policy_only,
            })
            .collect();
        // Only now, because the filters go by the names of all nodes
        let resolve_alias = |name: &mut String| {
            if let Some(policy) = aliases.get(name) {
                *name = policy.to_string();
            }
        };
        if !aliases.is_empty() {
            node_names.retain(|name| !aliases.contains_key(name));
            for group in &mut groups {
                group.members.iter_mut().for_each(resolve_alias);
                let mut seen = HashSet::new();
                group
                    .members
                    .retain(|m| built_in_policy(m).is_none_or(|policy| seen.insert(policy)));
            }
            for rule_set in &mut rule_sets {
                resolve_alias(&mut rule_set.policy);
            }
        }
        let usable: Vec<String> = node_names
            .iter()
            .filter(|name| !skipped.contains(*name))
            .cloned()
            .collect();
        // Before any link or member is taken out
        let mut order = Vec::new();
        let mut defaults = Vec::new();
        if !is_clash {
            defaults = clash_defaults(&groups);
            order = break_group_loops(
                &mut groups,
                &all_groups,
                tailscale_group.as_deref(),
                &usable,
            )?;
        }

        let mut dns = opts.dns.clone().unwrap_or_default();
        if primary_group.as_deref() != Some("Proxy")
            && dns.nameserver == DnsConfig::default().nameserver
        {
            dns.nameserver = dns
                .nameserver
                .into_iter()
                .map(|ns| rewrite_default_dns_policy(&ns, primary_group.as_deref()))
                .collect();
        }
        let dns_ipv6 = match opts.ipv6_mode {
            Ipv6Mode::RuleBased => dns.ipv6,
            Ipv6Mode::StrictBlock => false,
            Ipv6Mode::Unrestricted => opts.ipv6,
        };
        let custom_range6 = dns
            .fake_ip_range6
            .as_deref()
            .map(str::trim)
            .filter(|range| !range.is_empty());
        let fake_ip_range6 = match opts.ipv6_mode {
            _ if dns.enhanced_mode != DnsMode::FakeIp => None,
            // Without a range, proxied domains get IPv4 Fake-IPs only, while `real-ip` ones
            // still resolve their AAAA records.
            Ipv6Mode::RuleBased => custom_range6,
            Ipv6Mode::StrictBlock => None,
            Ipv6Mode::Unrestricted => custom_range6.or(Some(DEFAULT_FAKE_IP_RANGE6)),
        }
        .map(String::from);

        // Directories are assigned before any outbound is left out, so that they stay the same.
        let tailscale: Vec<PlannedTailscale> = outbounds
            .iter()
            .zip(tailscale_state_dirs(outbounds, &output.nodes))
            .filter(|(config, _)| !skipped.contains(&config.name))
            .map(|(config, state_dir)| PlannedTailscale { config, state_dir })
            .collect();

        let mut final_policy = canonical(&request.final_policy);
        resolve_alias(&mut final_policy);
        let mut plan = Plan {
            request,
            groups,
            primary_group,
            stun_group,
            tailscale_group,
            rule_sets,
            final_policy,
            dns,
            dns_ipv6,
            fake_ip_range6,
            tailscale,
            tailscale_domains: Vec::new(),
            tailscale_routes: Vec::new(),
            warnings: Vec::new(),
            names: HashSet::new(),
            aliases,
            skipped: skipped.clone(),
        };
        // What takes the place of something skipped: the primary group, unless that blocks, or can go
        // direct before the user has switched anything, be it only when its nodes fail
        let fallback = plan.primary_group.clone().filter(|primary| {
            let mut groups = plan.groups.iter().zip(&defaults);
            groups.any(|(group, default)| {
                group.name == *primary && !default.is_built_in() && !default.could_go_direct
            })
        });
        let gone = match skipped.is_empty() {
            true => HashSet::new(),
            false => plan.drop_skipped(&node_names, skipped, fallback.as_ref())?,
        };
        plan.settle_defaults(&order, &defaults, fallback, gone, usable);
        if let Some(group) = &plan.tailscale_group {
            let usable: Vec<&TailscaleOutboundConfig> =
                plan.tailscale.iter().map(|t| t.config).collect();
            plan.tailscale_domains = tailscale_dns_domains(&usable)?;
            plan.tailscale_routes = tailscale_routes(&usable, group)?;
        }

        plan.names = plan
            .groups
            .iter()
            .map(|g| g.name.clone())
            .chain(node_names.into_iter().filter(|n| !skipped.contains(n)))
            .chain(plan.tailscale.iter().map(|t| t.config.name.clone()))
            .collect();
        if !is_clash {
            plan.check_policies()?;
        }
        Ok(plan)
    }

    /// What a policy, or a group member, means. Fails for a name that is nothing in this plan.
    pub fn policy(&self, name: &str) -> Result<Policy> {
        let name = self.aliases.get(name).copied().unwrap_or(name);
        if let Some(policy) = built_in_policy(name) {
            return Ok(policy);
        }
        if self.names.contains(name) {
            return Ok(Policy::Named(name.to_string()));
        }
        // Policies and members have been normalized, but a name in the DNS settings or a `dialer-proxy`
        // has not. One that means a skipped node means nothing else.
        let built_in = match self.skipped.contains(name) {
            true => None,
            false => built_in_policy(&name.to_ascii_uppercase()),
        };
        built_in.ok_or_else(|| {
            SsconvError::InvalidRequest(format!(
                "policy {} is not a group, a node or a built-in policy",
                quoted(name)
            ))
        })
    }

    fn check_policies(&self) -> Result<()> {
        for group in &self.groups {
            for member in &group.members {
                self.policy(member).map_err(|_| {
                    SsconvError::InvalidRequest(format!(
                        "proxy group {} lists {}, which is not a group, a node or a built-in policy",
                        quoted(&group.name),
                        quoted(member)
                    ))
                })?;
            }
        }
        for rule_set in &self.rule_sets {
            self.policy(&rule_set.policy)?;
        }
        self.policy(&self.final_policy).map(|_| ())
    }

    /// Take the skipped names out of everything but the groups. Returns them, with the Tailscale group
    /// if it goes too.
    fn drop_skipped(
        &mut self,
        node_names: &[String],
        skipped: &HashSet<String>,
        fallback: Option<&String>,
    ) -> Result<HashSet<String>> {
        let label = self.request.target.label();
        let first_usable = node_names.iter().find(|name| !skipped.contains(*name));
        let outbound = self.tailscale.first().map(|t| &t.config.name);
        let first_usable = match first_usable {
            Some(name) => name.clone(),
            None if node_names.is_empty() && outbound.is_some() => {
                outbound.cloned().unwrap_or_default()
            }
            None => {
                return Err(SsconvError::InvalidSubscription(format!(
                    "no node that {label} can use"
                )));
            }
        };

        // Names that stand for nothing any more
        let mut gone = skipped.clone();
        // A skipped node with the name of a group does not take the group with it.
        for group in &self.groups {
            gone.remove(&group.name);
        }
        if self.tailscale.is_empty()
            && let Some(name) = self.tailscale_group.take()
            && !self.request.proxy_groups.iter().any(|g| g.name == name)
        {
            gone.insert(name);
        }
        let replacement = fallback.cloned().unwrap_or(first_usable);

        let mut replaced: Vec<&str> = Vec::new();
        let mut replace = |policy: &mut String| {
            if let Some(name) = gone.get(policy.as_str()) {
                if !replaced.contains(&name.as_str()) {
                    replaced.push(name);
                }
                policy.clone_from(&replacement);
            }
        };
        for rule_set in &mut self.rule_sets {
            replace(&mut rule_set.policy);
            replace(&mut rule_set.target_group);
        }
        replace(&mut self.final_policy);
        for servers in [
            &mut self.dns.default_nameserver,
            &mut self.dns.proxy_server_nameserver,
            &mut self.dns.direct_nameserver,
            &mut self.dns.nameserver,
        ] {
            for server in servers {
                // `https://1.1.1.1/dns-query#Proxy&h3=true`
                if let Some((address, options)) = server.split_once('#') {
                    let mut options: Vec<String> = options.split('&').map(String::from).collect();
                    options.iter_mut().for_each(&mut replace);
                    *server = format!("{address}#{}", options.join("&"));
                }
            }
        }
        if !replaced.is_empty() {
            self.warnings.push(format!(
                "Traffic meant for {} uses {replacement} instead, because {label} cannot use {}.",
                name_list(&replaced),
                if replaced.len() == 1 { "it" } else { "them" },
            ));
        }

        Ok(gone)
    }

    /// Take the names that are gone out of the groups, and make each group do what it does in the Clash
    /// output as long as the nodes there work: use the same built-in policy, or else a node. It goes
    /// direct by itself only if the group does so in Clash.
    ///
    /// `order` has every group after the ones that list it; without one there is nothing to do.
    fn settle_defaults(
        &mut self,
        order: &[usize],
        defaults: &[ClashDefault],
        fallback: Option<String>,
        mut gone: HashSet<String>,
        mut usable: Vec<String>,
    ) {
        if usable.is_empty() && !gone.is_empty() {
            usable.extend(self.tailscale.iter().map(|t| t.config.name.clone()));
        }

        let mut finished: HashMap<String, Outcome> = HashMap::new();
        let mut moved: Vec<String> = Vec::new();
        let mut redirected: Vec<String> = Vec::new();
        for &index in order.iter().rev() {
            let group = &mut self.groups[index];
            let default = &defaults[index];
            if gone.contains(&group.name) {
                continue;
            }
            group.members.retain(|member| !gone.contains(member));
            let outcomes_of = |members: &[String]| -> Vec<Outcome> {
                let known = |member: &String| finished.get(member).cloned();
                let outcomes = members.iter();
                outcomes
                    .map(|member| known(member).unwrap_or_else(|| Outcome::of_member(member)))
                    .collect()
            };
            let outcomes = outcomes_of(&group.members);
            let first = group.group_type.first_used(&outcomes);
            let leads_to_node = |outcome: &Outcome| outcome.built_in.is_none();
            let is_safe = |outcome: &Outcome| leads_to_node(outcome) && !outcome.could_go_direct;

            if let Start::BuiltIn(policy) = &default.start {
                let now = outcomes.get(first).and_then(|now| now.built_in.as_ref());
                if now != Some(policy) {
                    group.members.retain(|member| member != policy);
                    group.members.insert(0, policy.clone());
                }
            } else if group.members.get(first) == Some(&default.first_used) {
                // What Clash uses is still there.
            } else if outcomes.iter().any(leads_to_node) {
                let position = match outcomes.iter().position(is_safe) {
                    Some(position) => position,
                    None if default.can_go_direct || usable.is_empty() => {
                        outcomes.iter().position(leads_to_node).unwrap_or(first)
                    }
                    None => {
                        group.members.push(usable[0].clone());
                        group.members.len() - 1
                    }
                };
                if position != first {
                    group.members[..=position].rotate_right(1);
                    moved.push(group.name.clone());
                }
            } else if usable.is_empty() {
                // No nodes at all, so nothing was meant to be proxied.
                if group.members.is_empty() {
                    group.members.push("REJECT".to_string());
                }
            } else if let Some(primary) = fallback.as_ref().filter(|p| **p != group.name) {
                group.members = vec![primary.clone()];
                redirected.push(group.name.clone());
                // It only stands for the primary group now. The groups that list it lose it, because
                // the primary group may be one of them.
                gone.insert(group.name.clone());
                continue;
            } else {
                self.warnings.push(format!(
                    "{} has no usable members left and lists all usable nodes instead.",
                    group.name
                ));
                group.members.clone_from(&usable);
            }
            let outcome = Outcome::of_group(&group.group_type, &outcomes_of(&group.members));
            finished.insert(group.name.clone(), outcome);
        }

        if !order.is_empty() {
            // Gone itself: the created Tailscale group without outbounds
            self.groups
                .retain(|group| !gone.contains(&group.name) || redirected.contains(&group.name));
        }
        // In the order of the config, not the one they were settled in
        for names in [&mut moved, &mut redirected] {
            let names_in_order = self.groups.iter().map(|g| &g.name);
            *names = names_in_order
                .filter(|n| names.contains(n))
                .cloned()
                .collect();
        }
        if !moved.is_empty() {
            self.warnings.push(format!(
                "{} cannot start with {} usual default and {} with the next usable member instead.",
                name_list(&moved),
                if moved.len() == 1 { "its" } else { "their" },
                if moved.len() == 1 { "starts" } else { "start" },
            ));
        }
        if let Some(primary) = &self.primary_group
            && !redirected.is_empty()
        {
            self.warnings.push(format!(
                "{} {} no usable members left and {} {primary} instead.",
                name_list(&redirected),
                if redirected.len() == 1 { "has" } else { "have" },
                if redirected.len() == 1 { "uses" } else { "use" },
            ));
        }
    }
}

/// What a group does in the Clash output until the user switches it
#[derive(Debug, Clone, PartialEq)]
struct ClashDefault {
    /// The member it uses while its nodes work, or the first of several
    first_used: String,
    start: Start,
    /// While its nodes work
    can_go_direct: bool,
    /// Also when they do not
    could_go_direct: bool,
}

/// What the member it uses comes down to
#[derive(Debug, Clone, PartialEq)]
enum Start {
    BuiltIn(String),
    /// Also a Tailscale outbound
    Node,
    /// Groups that list each other; Mihomo does not load that.
    Loop,
}

impl ClashDefault {
    fn is_built_in(&self) -> bool {
        matches!(self.start, Start::BuiltIn(_))
    }
}

/// The same for a group or other member in the finished plan
#[derive(Clone)]
struct Outcome {
    /// None for a node
    built_in: Option<String>,
    could_go_direct: bool,
}

impl Outcome {
    /// For everything but a group
    fn of_member(name: &str) -> Self {
        Self {
            built_in: is_built_in(name).then(|| name.to_string()),
            could_go_direct: goes_direct(name),
        }
    }

    /// For a group with such members, of which it needs at least one
    fn of_group(group_type: &ProxyGroupType, members: &[Self]) -> Self {
        let first = &members[group_type.first_used(members)];
        let can_change = *group_type != ProxyGroupType::Select && first.works();
        let others = members.iter().filter(|member| can_change && member.works());
        Self {
            built_in: first.built_in.clone(),
            could_go_direct: others.chain([first]).any(|member| member.could_go_direct),
        }
    }

    /// Whether it passes the test of the groups that test their members
    fn works(&self) -> bool {
        self.built_in.as_deref().is_none_or(passes_test)
    }
}

/// Everything else blocks the test, or passes it on to no one.
fn passes_test(policy: &str) -> bool {
    policy == "DIRECT"
}

/// `PASS` too: what no later rule takes goes direct.
fn goes_direct(policy: &str) -> bool {
    matches!(policy, "DIRECT" | "PASS")
}

impl ProxyGroupType {
    /// The member a group uses, or the first one it can use: all but select groups pass over what does
    /// not work, unless nothing does.
    fn first_used(&self, members: &[Outcome]) -> usize {
        match self {
            Self::Select => 0,
            _ => members.iter().position(Outcome::works).unwrap_or(0),
        }
    }
}

fn clash_defaults(groups: &[PlannedGroup]) -> Vec<ClashDefault> {
    let index_of: HashMap<&str, usize> = groups
        .iter()
        .enumerate()
        .map(|(index, group)| (group.name.as_str(), index))
        .collect();
    // Which groups get to something with a property by way of these members. Groups that only list each
    // other get nowhere.
    let reach = |members: &[Vec<&str>], has_property: &dyn Fn(&str) -> bool| -> Vec<bool> {
        let mut used_by: Vec<Vec<usize>> = vec![Vec::new(); groups.len()];
        let mut reached = vec![false; groups.len()];
        for (index, members) in members.iter().enumerate() {
            for member in members {
                match index_of.get(member) {
                    Some(&member) => used_by[member].push(index),
                    None => reached[index] |= has_property(member),
                }
            }
        }
        let mut queue: Vec<usize> = (0..groups.len()).filter(|&i| reached[i]).collect();
        while let Some(index) = queue.pop() {
            for &user in &used_by[index] {
                if !std::mem::replace(&mut reached[user], true) {
                    queue.push(user);
                }
            }
        }
        reached
    };

    let works = |name: &str| !is_built_in(name) || passes_test(name);
    let candidates: Vec<Vec<&str>> = groups
        .iter()
        .map(|group| match group.group_type {
            ProxyGroupType::Select => vec![group.members[0].as_str()],
            _ => group.members.iter().map(String::as_str).collect(),
        })
        .collect();
    let group_works = reach(&candidates, &works);
    let member_works = |name: &&str| match index_of.get(name) {
        Some(&index) => group_works[index],
        None => works(name),
    };
    // The first one of each list is used first. Nothing else is, unless something works.
    let working: Vec<Vec<&str>> = candidates
        .into_iter()
        .map(|candidates| {
            let working: Vec<&str> = candidates.iter().copied().filter(member_works).collect();
            match working.is_empty() {
                true => vec![candidates[0]],
                false => working,
            }
        })
        .collect();
    let first: Vec<Vec<&str>> = working.iter().map(|names| vec![names[0]]).collect();
    let used: Vec<Vec<&str>> = groups
        .iter()
        .zip(working.iter().zip(&first))
        .map(|(group, (working, first))| match group.group_type {
            ProxyGroupType::UrlTest | ProxyGroupType::LoadBalance => working.clone(),
            _ => first.clone(),
        })
        .collect();
    let can_go_direct = reach(&used, &goes_direct);
    let could_go_direct = reach(&working, &goes_direct);

    (0..groups.len())
        .map(|index| {
            let mut name = first[index][0];
            // More steps than groups are a loop.
            for _ in groups {
                if let Some(&next) = index_of.get(name) {
                    name = first[next][0];
                }
            }
            let start = match index_of.contains_key(name) {
                true => Start::Loop,
                false if is_built_in(name) => Start::BuiltIn(name.to_string()),
                false => Start::Node,
            };
            ClashDefault {
                first_used: first[index][0].to_string(),
                start,
                can_go_direct: can_go_direct[index],
                could_go_direct: could_go_direct[index],
            }
        })
        .collect()
}

/// Nodes that are only another name for a built-in policy: those of `type: direct`, `reject` and
/// `reject-drop`. The JSON targets use the policy in their place. As nodes, they would count as
/// something to proxy through.
///
/// A direct node with a `dialer-proxy` is none, except if that leads to DIRECT as well.
pub(crate) fn built_in_aliases(output: &PipelineOutput) -> HashMap<String, &'static str> {
    let mut aliases = HashMap::new();
    let mut direct: Vec<&str> = Vec::new();
    let mut dialing: HashMap<&str, Vec<&str>> = HashMap::new();
    for node in &output.nodes {
        let name = node.name.as_str();
        match &node.protocol {
            ProxyProtocol::Reject(_) => {
                aliases.insert(name.to_string(), "REJECT");
            }
            ProxyProtocol::RejectDrop(_) => {
                aliases.insert(name.to_string(), "REJECT-DROP");
            }
            ProxyProtocol::Direct(config) => match dialer_proxy(&config.value) {
                Some(dialer) => dialing.entry(dialer).or_default().push(name),
                None => direct.push(name),
            },
            _ => {}
        }
    }
    if !dialing.is_empty() {
        let own_names = names_in_use(output);
        let built_in = |name: &&&str| name.eq_ignore_ascii_case("DIRECT");
        let free = dialing.keys().filter(built_in).copied();
        let names: Vec<&str> = free.filter(|name| !own_names.contains(name)).collect();
        direct.extend(
            names
                .iter()
                .filter_map(|name| dialing.remove(name))
                .flatten(),
        );
    }
    while let Some(name) = direct.pop() {
        aliases.insert(name.to_string(), "DIRECT");
        direct.extend(dialing.remove(name).unwrap_or_default());
    }
    aliases
}

fn built_in_policy(name: &str) -> Option<Policy> {
    match name {
        "DIRECT" => Some(Policy::Direct),
        "REJECT" => Some(Policy::Reject),
        "REJECT-DROP" => Some(Policy::RejectDrop),
        "PASS" => Some(Policy::Pass),
        _ => None,
    }
}

fn names_in_use(output: &PipelineOutput) -> HashSet<&str> {
    let request = &output.request;
    let groups = request.proxy_groups.iter().map(|g| g.name.as_str());
    let outbounds = request.tailscale_outbounds.iter().map(|o| o.name.as_str());
    let nodes = output.nodes.iter().map(|n| n.name.as_str());
    groups.chain(outbounds).chain(nodes).collect()
}

fn is_built_in(name: &str) -> bool {
    built_in_policy(name).is_some()
}

/// The fetched files by source, in the order of the rule sets that use them
struct FetchedContents<'a>(HashMap<&'a str, VecDeque<&'a str>>);

impl<'a> FetchedContents<'a> {
    fn new(output: &'a PipelineOutput) -> Self {
        let mut contents: HashMap<&str, VecDeque<&str>> = HashMap::new();
        for (rs, content) in &output.rule_set_contents {
            contents
                .entry(rs.source.as_str())
                .or_default()
                .push_back(content.as_str());
        }
        Self(contents)
    }

    fn take(&mut self, source: &str) -> Option<&'a str> {
        let queue = self.0.get_mut(source)?;
        if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().copied()
        }
    }
}

/// Refuse groups that only Mihomo has, or that would give two things the same name.
fn check_groups(groups: &[ProxyGroupConfig]) -> Result<()> {
    let mut seen = HashSet::new();
    for group in groups {
        let name = &group.name;
        let problem = if name.trim().is_empty() {
            "needs a name"
        } else if RESERVED_PROXY_NAMES.contains(&name.as_str()) {
            "has the name of a built-in policy"
        } else if !seen.insert(name) {
            "is defined twice"
        } else if group.group_type == ProxyGroupType::Relay {
            "is a relay group, which only Clash has"
        } else {
            continue;
        };
        return Err(SsconvError::InvalidRequest(format!(
            "proxy group {} {problem}",
            quoted(name)
        )));
    }
    Ok(())
}

/// The members of a group: matching nodes, other groups, then its own list.
fn group_members(
    group: &ProxyGroupConfig,
    node_names: &[String],
    all_groups: &[ProxyGroupConfig],
    tailscale_group: Option<&str>,
) -> Vec<String> {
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

    proxies
}

/// Select groups list each other automatically, which the JSON clients refuse as a loop.
///
/// Puts the groups in an order and keeps only links from earlier to later ones. In the order chosen
/// here, every link that goes is part of a loop: two ordinary select groups always list each other,
/// and any other group comes late unless it leads to such a group through what it names itself.
///
/// Returns that order. A group may be left without members.
fn break_group_loops(
    groups: &mut [PlannedGroup],
    configs: &[ProxyGroupConfig],
    tailscale_group: Option<&str>,
    usable_nodes: &[String],
) -> Result<Vec<usize>> {
    let index_of: HashMap<&str, usize> = configs
        .iter()
        .enumerate()
        .map(|(index, config)| (config.name.as_str(), index))
        .collect();
    let mut named_by: Vec<Vec<usize>> = vec![Vec::new(); configs.len()];
    for (index, config) in configs.iter().enumerate() {
        for member in &config.extra_proxies {
            if let Some(&member) = index_of.get(member.as_str()) {
                named_by[member].push(index);
            }
        }
    }

    let nodes: HashSet<&str> = usable_nodes.iter().map(|n| n.as_str()).collect();
    let rank = |group: &PlannedGroup| {
        if Some(group.name.as_str()) == tailscale_group {
            0 // no other group lists it automatically
        } else if group.policy_only || group.group_type != ProxyGroupType::Select {
            4
        } else if group.members.iter().any(|m| nodes.contains(m.as_str())) {
            3
        } else if group.members.iter().any(|m| is_built_in(m)) {
            2 // without a node of its own, it has to keep its links to groups that have some
        } else {
            1
        }
    };
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&index| rank(&groups[index]));

    // Place each group after all the groups that name it, and otherwise in that order.
    let mut position: Vec<Option<usize>> = vec![None; configs.len()];
    let mut next = 0;
    for start in order {
        let mut path = vec![start];
        while let Some(&index) = path.last() {
            if position[index].is_some() {
                path.pop();
            } else if let Some(parent) = named_by[index].pop() {
                if let Some(at) = path.iter().position(|&seen| seen == parent) {
                    let mut looped: Vec<usize> = path.split_off(at);
                    looped.sort_unstable();
                    let names: Vec<&str> =
                        looped.iter().map(|&i| configs[i].name.as_str()).collect();
                    return Err(SsconvError::InvalidRequest(format!(
                        "proxy groups contain each other: {}",
                        name_list(&names)
                    )));
                }
                path.push(parent);
            } else {
                position[index] = Some(next);
                next += 1;
                path.pop();
            }
        }
    }

    for (index, group) in groups.iter_mut().enumerate() {
        group.members.retain(|member| {
            index_of
                .get(member.as_str())
                .is_none_or(|&other| position[index] < position[other])
        });
    }
    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by_key(|&index| position[index]);
    Ok(order)
}

pub(crate) fn unique_name(base: String, seen: &mut HashSet<String>) -> String {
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
fn tailscale_dns_domains(outbounds: &[&TailscaleOutboundConfig]) -> Result<Vec<(String, String)>> {
    let mut domains: Vec<(String, String)> = Vec::new();
    for outbound in outbounds {
        for domain in &outbound.domains {
            let domain = normalize_tailscale_domain(domain)?;
            if !domains.iter().any(|(seen, _)| *seen == domain) {
                domains.push((domain, outbound.name.clone()));
            }
        }
    }

    // MagicDNS comes first, and belongs to the first outbound unless one claims it.
    let magic_dns = match domains
        .iter()
        .position(|(domain, _)| domain == TAILSCALE_MAGIC_DNS_SUFFIX)
    {
        Some(index) => Some(domains.remove(index)),
        None => outbounds.first().map(|outbound| {
            (
                TAILSCALE_MAGIC_DNS_SUFFIX.to_string(),
                outbound.name.clone(),
            )
        }),
    };
    Ok(magic_dns.into_iter().chain(domains).collect())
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
}

/// Each outbound's own domains and subnets, then the common tailnet ranges, with their targets.
fn tailscale_routes(
    outbounds: &[&TailscaleOutboundConfig],
    group: &str,
) -> Result<Vec<(TailscaleRoute, String)>> {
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
        .into_iter()
        .map(|(route, target)| (route, target.to_string()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn outbounds(items: serde_json::Value) -> Vec<TailscaleOutboundConfig> {
        serde_json::from_value(items).unwrap()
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
        config.value.insert("state-dir".into(), "elsewhere".into());
        assert_eq!(dirs_only(json!([{"name": "home"}]), &[upstream]), [None]);
    }

    #[test]
    fn test_tailscale_rules_put_specific_routes_first() {
        let outbounds = outbounds(json!([
            {"name": "a", "domains": ["ts.net"], "cidrs": ["10.0.0.0/8", "fd00::/8"]},
            {"name": "b", "domains": ["x.tail.ts.net", "nots.net"], "cidrs": ["10.1.2.0/24"]},
            {"name": "c", "domains": ["tail.ts.net", "ts.net"], "cidrs": ["10.1.0.0/16", "10.9.9.9/8"]},
        ]));
        let routes: Vec<String> =
            tailscale_routes(&outbounds.iter().collect::<Vec<_>>(), "Tailscale")
                .unwrap()
                .into_iter()
                .map(|(route, target)| match route {
                    TailscaleRoute::Domain(domain) => format!("{domain} {target}"),
                    TailscaleRoute::Cidr(network, prefix) => format!("{network}/{prefix} {target}"),
                })
                .collect();
        assert_eq!(
            routes,
            [
                "x.tail.ts.net b",
                "tail.ts.net c",
                "ts.net a",
                "10.1.2.0/24 b",
                "10.1.0.0/16 c",
                "10.0.0.0/8 a",
                "fd7a:115c:a1e0::/48 Tailscale",
                "fd00::/8 a",
                "nots.net b",
                "100.64.0.0/10 Tailscale",
            ]
        );
    }

    #[test]
    fn test_tailscale_dns_owner_of_shared_domains() {
        let outbounds = outbounds(json!([
            {"name": "a", "domains": ["corp.example"]},
            {"name": "b", "domains": ["corp.example", "*.TS.net"]},
        ]));
        let domains = tailscale_dns_domains(&outbounds.iter().collect::<Vec<_>>()).unwrap();
        let domains: Vec<_> = domains
            .iter()
            .map(|(domain, outbound)| (domain.as_str(), outbound.as_str()))
            .collect();
        assert_eq!(domains, [("ts.net", "b"), ("corp.example", "a")]);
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
            full: None,
        }
    }

    fn output(mut request: serde_json::Value, nodes: &[&str]) -> PipelineOutput {
        if request.get("target").is_none() {
            request["target"] = json!("sing-box");
        }
        PipelineOutput {
            request: serde_json::from_value(request).unwrap(),
            nodes: nodes.iter().map(|name| node(name, "snell")).collect(),
            compiled_rules: vec![],
            rule_set_contents: vec![],
            warnings: vec![],
        }
    }

    fn skip(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn as_strs(names: &[String]) -> Vec<&str> {
        names.iter().map(String::as_str).collect()
    }

    fn members<'p>(plan: &'p Plan, name: &str) -> Vec<&'p str> {
        let group = plan.groups.iter().find(|g| g.name == name);
        let group = group.unwrap_or_else(|| panic!("no group {name}"));
        group.members.iter().map(String::as_str).collect()
    }

    fn policy_only(name: &str, kind: &str, members: &[&str]) -> serde_json::Value {
        json!({"name": name, "type": kind, "extra_proxies": members, "policy_only": true})
    }

    fn select(name: &str, filter: Option<&str>, extras: &[&str]) -> serde_json::Value {
        json!({"name": name, "type": "select", "filter": filter, "extra_proxies": extras})
    }

    #[test]
    fn test_skipped_nodes_leave_the_groups() {
        let output = output(json!({"final_policy": "Proxy"}), &["a", "b", "c"]);
        let plan = Plan::build(&output, &skip(&["b"])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["a", "c", "Auto", "DIRECT"]);
        assert_eq!(members(&plan, "Auto"), ["a", "c"]);
        assert!(plan.warnings.is_empty());
        assert!(plan.policy("b").is_err());
    }

    #[test]
    fn test_emptied_group_uses_the_primary_group() {
        let request = json!({"proxy_groups": [
            select("Proxy", None, &["DIRECT"]),
            select("HK", Some("hk"), &["DIRECT"]),
            {"name": "Fast", "type": "url-test", "filter": "hk"},
            // Loses its members only because Fast does
            {"name": "Streaming", "type": "select", "extra_proxies": ["Fast", "DIRECT"],
             "policy_only": true},
        ]});
        let output = output(request, &["us1", "hk1", "hk2"]);
        let plan = Plan::build(&output, &skip(&["hk1", "hk2"])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["us1", "DIRECT"]);
        // A select group without nodes of its own still has its link to the others.
        assert_eq!(members(&plan, "HK"), ["Proxy", "DIRECT"]);
        for name in ["Fast", "Streaming"] {
            assert_eq!(members(&plan, name), ["Proxy"], "{name}");
        }
        assert_eq!(
            plan.warnings,
            ["Fast, Streaming have no usable members left and use Proxy instead."]
        );
    }

    #[test]
    fn test_emptied_primary_group_lists_all_usable_nodes() {
        let request = json!({"proxy_groups": [
            select("Main", Some("hk"), &["DIRECT"]),
            {"name": "HK", "type": "url-test", "filter": "hk"},
        ]});
        let output = output(request, &["us1", "hk1", "us2"]);
        let plan = Plan::build(&output, &skip(&["hk1"])).unwrap();
        assert_eq!(members(&plan, "Main"), ["us1", "us2"]);
        assert_eq!(members(&plan, "HK"), ["Main"]);
        assert_eq!(plan.warnings.len(), 2);
    }

    #[test]
    fn test_skipped_default_member_does_not_become_direct() {
        let request = json!({"proxy_groups": [
            select("Proxy", None, &[]),
            {"name": "X", "type": "select", "extra_proxies": ["a", "DIRECT", "b"],
             "policy_only": true},
            {"name": "Y", "type": "select", "extra_proxies": ["DIRECT", "a", "b"],
             "policy_only": true},
        ]});
        let output = output(request, &["a", "b"]);
        let plan = Plan::build(&output, &skip(&["a"])).unwrap();
        assert_eq!(members(&plan, "X"), ["b", "DIRECT"]);
        assert_eq!(members(&plan, "Y"), ["DIRECT", "b"]);
    }

    #[test]
    fn test_skipped_policies_go_to_the_primary_group() {
        let request = json!({
            "rule_sets": [
                {"source": "geosite:google", "policy": "a"},
                {"source": "geosite:cn", "policy": "DIRECT"},
            ],
            "final_policy": "a",
            "clash_options": {"dns": {"nameserver": ["https://1.1.1.1/dns-query#a&h3=true"]}},
        });
        let output = output(request, &["a", "b"]);
        let plan = Plan::build(&output, &skip(&["a"])).unwrap();
        assert_eq!(plan.rule_sets[0].policy, "Proxy");
        assert_eq!(plan.rule_sets[0].target_group, "Google");
        assert_eq!(members(&plan, "Google"), ["Proxy", "DIRECT", "REJECT"]);
        assert_eq!(plan.rule_sets[1].policy, "DIRECT");
        assert_eq!(plan.final_policy, "Proxy");
        assert_eq!(
            plan.dns.nameserver,
            ["https://1.1.1.1/dns-query#Proxy&h3=true"]
        );
        assert_eq!(
            plan.warnings,
            ["Traffic meant for a uses Proxy instead, because sing-box cannot use it."]
        );
    }

    #[test]
    fn test_skipped_policies_without_a_primary_group() {
        let request = json!({
            "proxy_groups": [],
            "rule_sets": [{"source": "geosite:google", "policy": "a"}],
            "final_policy": "a",
        });
        let output = output(request, &["a", "b", "c"]);
        let plan = Plan::build(&output, &skip(&["a"])).unwrap();
        assert_eq!(members(&plan, "Google"), ["b", "c"]);
        assert_eq!(plan.final_policy, "b");
    }

    #[test]
    fn test_all_tailscale_outbounds_skipped() {
        let request = |groups: serde_json::Value| {
            json!({
                "target": "v2ray",
                "proxy_groups": groups,
                "tailscale_outbounds": [
                    {"name": "home", "exit_node": "x", "domains": ["home.lan"]},
                    {"name": "work"},
                ],
                "rule_sets": [
                    {"source": "geosite:tailscale", "policy": "Tailscale"},
                    {"source": "geosite:github", "policy": "work"},
                ],
                "final_policy": "Tailscale",
            })
        };
        let skipped = skip(&["home", "work"]);

        let proxy = select("Proxy", None, &["DIRECT"]);
        let created = output(request(json!([proxy])), &["a"]);
        let plan = Plan::build(&created, &skipped).unwrap();
        assert_eq!(plan.tailscale_group, None);
        assert!(plan.tailscale.is_empty());
        assert!(plan.tailscale_domains.is_empty() && plan.tailscale_routes.is_empty());
        let names: Vec<_> = plan.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["Proxy", "GitHub", "STUN"]);
        assert_eq!(members(&plan, "Proxy"), ["a", "DIRECT"]);
        assert_eq!(plan.rule_sets[0].target_group, "Proxy");
        assert_eq!(plan.rule_sets[1].policy, "Proxy");
        assert_eq!(plan.final_policy, "Proxy");

        // The user's own group of that name stays.
        let own = json!([proxy, {"name": "Tailscale", "type": "select", "policy_only": true}]);
        let adopted = output(request(own), &["a"]);
        let plan = Plan::build(&adopted, &skipped).unwrap();
        assert_eq!(plan.tailscale_group, None);
        assert_eq!(members(&plan, "Tailscale"), ["Proxy"]);
        assert_eq!(plan.final_policy, "Tailscale");
    }

    #[test]
    fn test_one_tailscale_outbound_skipped() {
        let request = json!({"tailscale_outbounds": [
            {"name": "home", "domains": ["home.lan"]},
            {"name": "work", "cidrs": ["10.0.0.0/8"]},
        ]});
        let output = output(request, &["a"]);
        let plan = Plan::build(&output, &skip(&["home"])).unwrap();
        assert_eq!(members(&plan, "Tailscale"), ["work", "DIRECT", "REJECT"]);
        assert_eq!(plan.tailscale_domains, [("ts.net".into(), "work".into())]);
        assert_eq!(plan.tailscale.len(), 1);
        // The directory does not depend on what is skipped.
        assert_eq!(
            plan.tailscale[0].state_dir.as_deref(),
            Some("tailscale-work")
        );
    }

    #[test]
    fn test_nothing_usable() {
        for (request, nodes) in [
            (json!({}), vec!["a"]),
            (json!({"tailscale_outbounds": [{"name": "a"}]}), vec![]),
        ] {
            let output = output(request, &nodes);
            let err = Plan::build(&output, &skip(&["a"])).err().unwrap();
            assert!(matches!(err, SsconvError::InvalidSubscription(_)), "{err}");
        }
        // No nodes at all is the caller's choice.
        assert!(Plan::build(&output(json!({}), &[]), &skip(&[])).is_ok());
    }

    #[test]
    fn test_policy() {
        let request = json!({"tailscale_outbounds": [{"name": "home"}]});
        let output = output(request, &["a"]);
        let plan = Plan::build(&output, &skip(&[])).unwrap();
        for (name, expected) in [
            ("DIRECT", Policy::Direct),
            ("direct", Policy::Direct),
            ("REJECT", Policy::Reject),
            ("REJECT-DROP", Policy::RejectDrop),
            ("PASS", Policy::Pass),
        ] {
            assert_eq!(plan.policy(name).unwrap(), expected);
        }
        for name in ["Proxy", "STUN", "Tailscale", "home", "a"] {
            assert_eq!(plan.policy(name).unwrap(), Policy::Named(name.into()));
        }
        for name in ["", "proxy", "GLOBAL", "b"] {
            let err = plan.policy(name).unwrap_err();
            assert!(matches!(err, SsconvError::InvalidRequest(_)), "{name}");
        }
    }

    #[test]
    fn test_json_targets_refuse_what_the_client_would() {
        let only = |extras: &[&str]| json!({"proxy_groups": [select("Main", None, extras)]});
        for (request, expected) in [
            (json!({"final_policy": "Nope"}), "'Nope'"),
            (
                json!({"rule_sets": [{"source": "geosite:cn", "policy": "Nope"}]}),
                "'Nope'",
            ),
            (only(&["Nope"]), "'Main' lists 'Nope'"),
            (only(&["Main"]), "contain each other: Main"),
            (
                json!({"proxy_groups": [select("A", None, &["B"]), select("B", None, &["A"])]}),
                "contain each other: A, B",
            ),
            (
                json!({"proxy_groups": [{"name": "R", "type": "relay"}]}),
                "'R' is a relay group",
            ),
            (
                json!({"proxy_groups": [select("A", None, &[]), select("A", None, &[])]}),
                "'A' is defined twice",
            ),
            (
                json!({"proxy_groups": [select("DIRECT", None, &[])]}),
                "built-in",
            ),
        ] {
            let mut clash = request.clone();
            clash["target"] = json!("clash");
            assert!(Plan::build(&output(clash, &["a"]), &skip(&[])).is_ok());
            let output = output(request, &["a"]);
            let err = Plan::build(&output, &skip(&[])).err().expect(expected);
            assert!(matches!(err, SsconvError::InvalidRequest(_)), "{err}");
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[test]
    fn test_select_groups_do_not_list_each_other_in_json_targets() {
        let request = json!({"proxy_groups": [
            select("Proxy", None, &["DIRECT"]),
            select("Main", None, &["DIRECT"]),
            // Names the first group itself, so that one must not list it
            select("Own", None, &["Proxy"]),
        ]});
        let output = output(request, &["a"]);
        let plan = Plan::build(&output, &skip(&[])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["a", "Main", "DIRECT"]);
        assert_eq!(members(&plan, "Main"), ["a", "DIRECT"]);
        assert_eq!(members(&plan, "Own"), ["a", "Proxy", "Main"]);
    }

    #[test]
    fn test_rule_set_contents() {
        let request = json!({"rule_sets": [
            {"source": "geosite:cn", "policy": "DIRECT"},
            {"source": "geosite:google", "policy": "Proxy", "inline": true},
        ]});
        for (target, expected) in [
            ("clash", [None, Some("google")]),
            ("sing-box", [None, Some("google")]),
            ("v2ray", [Some("cn"), Some("google")]),
        ] {
            let mut request = request.clone();
            request["target"] = json!(target);
            let mut output = output(request, &["a"]);
            output.rule_set_contents = output
                .request
                .rule_sets
                .iter()
                .map(|rs| (rs.clone(), rs.source.replace("geosite:", "")))
                .collect();
            let plan = Plan::build(&output, &skip(&[])).unwrap();
            let contents: Vec<_> = plan.rule_sets.iter().map(|rs| rs.content).collect();
            assert_eq!(contents, expected, "{target}");
        }
    }

    #[test]
    fn test_name_list() {
        assert_eq!(name_list(&["a", "b"]), "a, b");
        assert_eq!(name_list(&["a"; 7]), "a, a, a, a, a and 2 more");
    }

    #[test]
    fn test_groups_without_matching_nodes_follow_other_groups() {
        let auto = json!({"name": "Auto", "type": "url-test"});
        let proxy = select("Proxy", None, &["DIRECT"]);
        let us = select("US", Some("US"), &[]);
        let us_direct = select("US", Some("US"), &["DIRECT"]);
        let jp = select("JP", Some("JP"), &[]);
        let names_us = select("Proxy", None, &["US", "DIRECT"]);
        // (groups, [(group, its members)])
        type Case<'a> = (serde_json::Value, &'a [(&'a str, &'a [&'a str])]);
        let cases: [Case; 8] = [
            (json!([auto, us]), &[("US", &["Auto"]), ("Auto", &["a"])]),
            (
                json!([proxy, auto, us]),
                &[
                    ("US", &["Proxy", "Auto"]),
                    ("Proxy", &["a", "Auto", "DIRECT"]),
                ],
            ),
            (json!([auto, proxy]), &[("Proxy", &["a", "Auto", "DIRECT"])]),
            (
                json!([proxy, us_direct]),
                &[("US", &["Proxy", "DIRECT"]), ("Proxy", &["a", "DIRECT"])],
            ),
            (
                json!([proxy, us, jp]),
                &[
                    ("US", &["Proxy", "JP"]),
                    ("JP", &["Proxy"]),
                    ("Proxy", &["a", "DIRECT"]),
                ],
            ),
            // The user's own link stays if US has another group to follow. US never goes direct.
            (
                json!([names_us, auto, us_direct]),
                &[
                    ("Proxy", &["a", "Auto", "US", "DIRECT"]),
                    ("US", &["Auto", "DIRECT"]),
                ],
            ),
            (
                json!([names_us, us_direct]),
                &[("Proxy", &["a", "DIRECT"]), ("US", &["Proxy"])],
            ),
            // A url-test group that leads back to Proxy closes a loop, another one does not.
            (
                json!([
                    {"name": "Back", "type": "fallback", "filter": "-", "extra_proxies": ["Proxy"]},
                    {"name": "Fine", "type": "fallback", "filter": "-", "extra_proxies": ["Extra"]},
                    {"name": "Extra", "type": "select", "policy_only": true,
                     "extra_proxies": ["a"]},
                    proxy,
                ]),
                &[("Proxy", &["a", "Fine", "DIRECT"]), ("Back", &["Proxy"])],
            ),
        ];
        for (groups, expected) in cases {
            let output = output(json!({"proxy_groups": groups}), &["a"]);
            let plan = Plan::build(&output, &skip(&[])).unwrap();
            for (name, want) in expected {
                assert_eq!(members(&plan, name), *want, "{name} of {groups}");
            }
        }

        // The same if the only node that matches is skipped.
        let output = output(json!({"proxy_groups": [proxy, auto, us]}), &["a", "US 1"]);
        let plan = Plan::build(&output, &skip(&["US 1"])).unwrap();
        assert_eq!(members(&plan, "US"), ["Proxy", "Auto"]);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn test_adopted_tailscale_group_keeps_its_links() {
        let request = json!({
            "proxy_groups": [select("Proxy", None, &["DIRECT"]), select("Tailscale", None, &[])],
            "tailscale_outbounds": [{"name": "home"}],
        });
        let output = output(request, &["a"]);
        let plan = Plan::build(&output, &skip(&[])).unwrap();
        assert_eq!(members(&plan, "Tailscale"), ["a", "Proxy", "home"]);
    }

    #[test]
    fn test_built_in_default_survives_skipped_members() {
        let group = |name: &str, extras: &[&str]| json!({"name": name, "type": "select", "extra_proxies": extras, "policy_only": true});
        let request = json!({
            "proxy_groups": [
                select("Proxy", None, &["DIRECT"]),
                group("Ads", &["REJECT", "SR"]),
                group("Ads2", &["REJECT", "Gone"]),
                group("Gone", &["SR", "DIRECT"]),
                group("Nested", &["Ads", "SR"]),
                group("Home", &["DIRECT", "SR"]),
                group("Maybe", &["PASS", "SR"]),
            ],
            "rule_sets": [{"source": "geosite:category-ads-all", "policy": "Ads"}],
        });
        let output = output(request, &["a", "SR"]);
        let plan = Plan::build(&output, &skip(&["SR"])).unwrap();
        for (name, expected) in [
            ("Ads", "REJECT"),
            ("Ads2", "REJECT"),
            ("Gone", "Proxy"),
            ("Nested", "Ads"),
            ("Home", "DIRECT"),
            ("Maybe", "PASS"),
        ] {
            assert_eq!(members(&plan, name), [expected], "{name}");
        }
        assert_eq!(
            plan.warnings,
            ["Gone has no usable members left and uses Proxy instead."]
        );
    }

    #[test]
    fn test_built_in_names_in_lower_case() {
        let request = json!({
            "proxy_groups": [select("Proxy", None, &["DIRECT", "direct", "reject"])],
            "rule_sets": [
                {"source": "geosite:cn", "policy": "direct"},
                {"source": "geoip:cn", "policy": "DIRECT"},
            ],
            "final_policy": "Reject",
        });
        let lower = output(request.clone(), &["a"]);
        let plan = Plan::build(&lower, &skip(&[])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["a", "DIRECT", "REJECT"]);
        assert_eq!(members(&plan, "CN"), ["DIRECT", "Proxy", "REJECT"]);
        assert_eq!(plan.rule_sets[0].policy, "DIRECT");
        assert_eq!(plan.rule_sets[1].target_group, "CN");
        assert_eq!(plan.final_policy, "REJECT");

        // A node with exactly that name is meant.
        let named = output(request.clone(), &["a", "direct"]);
        let plan = Plan::build(&named, &skip(&[])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["a", "direct", "DIRECT", "REJECT"]);
        assert_eq!(
            members(&plan, "CN"),
            ["direct", "Proxy", "DIRECT", "REJECT"]
        );
        assert_eq!(plan.rule_sets[0].policy, "direct");

        // Clash output keeps what it got.
        let mut clash = request;
        clash["target"] = json!("clash");
        let clash = output(clash, &["a"]);
        let plan = Plan::build(&clash, &skip(&[])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["a", "DIRECT", "direct", "reject"]);
        assert_eq!(plan.final_policy, "Reject");
    }

    #[test]
    fn test_new_default_leads_to_a_node() {
        let group = |name: &str, kind: &str, extras: &[&str]| json!({"name": name, "type": kind, "extra_proxies": extras, "policy_only": true});
        let request = json!({"proxy_groups": [
            select("Proxy", None, &[]),
            group("Deep", "select", &["Media", "Svc", "DIRECT"]),
            group("Deep2", "select", &["Media", "Svc", "a"]),
            group("Media", "select", &["SR 2", "REJECT", "REJECT-DROP"]),
            group("Svc", "fallback", &["DIRECT", "REJECT-DROP"]),
        ]});
        let output = output(request, &["a", "SR 2"]);
        let plan = Plan::build(&output, &skip(&["SR 2"])).unwrap();
        assert_eq!(members(&plan, "Deep"), ["Proxy"]);
        assert_eq!(members(&plan, "Deep2"), ["a", "Svc"]);
        assert_eq!(members(&plan, "Media"), ["Proxy"]);
        assert_eq!(members(&plan, "Svc"), ["DIRECT", "REJECT-DROP"]);
        assert_eq!(
            plan.warnings,
            [
                "Deep2 cannot start with its usual default and starts with the next usable member \
                 instead.",
                "Deep, Media have no usable members left and use Proxy instead.",
            ]
        );
    }

    #[test]
    fn test_primary_group_that_goes_direct_is_no_replacement() {
        let request = json!({"proxy_groups": [
            select("Proxy", Some("-"), &["DIRECT", "a"]),
            {"name": "X", "type": "select", "extra_proxies": ["b", "DIRECT"], "policy_only": true},
        ]});
        let output = output(request, &["a", "b", "c"]);
        let plan = Plan::build(&output, &skip(&["b"])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["DIRECT", "a"]);
        assert_eq!(members(&plan, "X"), ["a", "c"]);
    }

    #[test]
    fn test_policies_of_skipped_nodes_do_not_go_direct_with_the_primary_group() {
        let request = json!({
            "proxy_groups": [
                {"name": "Proxy", "type": "select", "extra_proxies": ["DIRECT", "b"], "policy_only": true},
            ],
            "rule_sets": [{"source": "geosite:google", "policy": "a"}],
            "final_policy": "a",
            "clash_options": {"dns": {"nameserver": ["https://1.1.1.1/dns-query#a"]}},
        });
        let output = output(request, &["a", "b"]);
        let plan = Plan::build(&output, &skip(&["a"])).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["DIRECT", "b"]);
        assert_eq!(plan.final_policy, "b");
        assert_eq!(plan.rule_sets[0].policy, "b");
        assert_eq!(members(&plan, "Google"), ["b"]);
        assert_eq!(plan.dns.nameserver, ["https://1.1.1.1/dns-query#b"]);
    }

    /// The plan for a sing-box request with these nodes, written as in a subscription
    fn plan_of<'p>(
        slot: &'p mut Option<PipelineOutput>,
        request: serde_json::Value,
        nodes: &str,
        skipped: &[&str],
    ) -> Result<Plan<'p>> {
        let mut output = output(request, &[]);
        output.nodes = crate::parser::parse_subscription(&format!("proxies:\n{nodes}")).unwrap();
        Plan::build(slot.insert(output), &skip(skipped))
    }

    #[test]
    fn test_nodes_that_stand_for_built_in_policies() {
        let nodes = "- {name: HK, type: snell, server: h, port: 1}\n\
            - {name: my direct, type: direct, udp: true}\n\
            - {name: no ads, type: reject}\n\
            - {name: US, type: snell, server: h, port: 1}\n\
            - {name: drop, type: reject-drop}\n\
            - {name: via US, type: direct, dialer-proxy: US}\n\
            - {name: via direct, type: direct, dialer_proxy: my direct}\n\
            - {name: via DIRECT, type: direct, dialer-proxy: direct}\n";
        let request = json!({
            "proxy_groups": [
                select("Proxy", None, &["DIRECT"]),
                select("Ads", Some("ads"), &["no ads", "my direct"]),
                select("Home", Some("direct"), &["DIRECT", "US"]),
            ],
            "rule_sets": [
                {"source": "geosite:cn", "policy": "my direct"},
                {"source": "geosite:x", "policy": "via DIRECT"},
            ],
            "final_policy": "no ads",
            "clash_options": {"dns": {"nameserver": ["https://1.1.1.1/dns-query#via direct"]}},
        });
        let mut slot = None;
        let plan = plan_of(&mut slot, request.clone(), nodes, &["HK"]).unwrap();
        assert_eq!(
            members(&plan, "Proxy"),
            ["US", "via US", "DIRECT", "REJECT", "REJECT-DROP", "Home"]
        );
        assert_eq!(members(&plan, "Ads"), ["REJECT", "Proxy", "Home", "DIRECT"]);
        assert_eq!(members(&plan, "Home"), ["DIRECT", "US"]);
        assert_eq!(members(&plan, "CN"), ["DIRECT", "Proxy", "REJECT"]);
        assert_eq!(plan.rule_sets[0].policy, "DIRECT");
        assert_eq!(plan.rule_sets[1].policy, "DIRECT");
        assert_eq!(plan.final_policy, "REJECT");
        for (name, policy) in [
            ("my direct", Policy::Direct),
            ("via direct", Policy::Direct),
            ("via DIRECT", Policy::Direct),
            ("no ads", Policy::Reject),
            ("drop", Policy::RejectDrop),
            ("via US", Policy::Named("via US".into())),
        ] {
            assert_eq!(plan.policy(name).unwrap(), policy, "{name}");
        }

        // None of them is a proxy that could take the place of one.
        let mut slot = None;
        let err = plan_of(&mut slot, request, nodes, &["HK", "US", "via US"]);
        assert!(matches!(
            err.err(),
            Some(SsconvError::InvalidSubscription(_))
        ));

        // Without anything skipped, the default is the one of Clash.
        let mut slot = None;
        let only = "- {name: d, type: direct}\n- {name: r, type: reject}\n";
        let plan = plan_of(&mut slot, json!({"final_policy": "Proxy"}), only, &[]).unwrap();
        assert_eq!(members(&plan, "Proxy"), ["DIRECT", "REJECT", "Auto"]);
        assert_eq!(members(&plan, "Auto"), ["DIRECT", "REJECT"]);

        // In Clash output they are nodes like any other.
        let mut slot = None;
        let plan = plan_of(&mut slot, json!({"target": "clash"}), only, &[]).unwrap();
        assert_eq!(members(&plan, "Auto"), ["d", "r"]);
    }

    #[test]
    fn test_stand_ins_do_not_go_direct_by_themselves() {
        let request = json!({
            "proxy_groups": [
                {"name": "Main", "type": "url-test", "extra_proxies": ["DIRECT"]},
                {"name": "Pick", "type": "select", "extra_proxies": ["HK", "Main", "DIRECT"],
                 "policy_only": true},
                {"name": "Deep", "type": "fallback", "extra_proxies": ["Pick", "Main"],
                 "policy_only": true},
                {"name": "Lost", "type": "select", "extra_proxies": ["HK"], "policy_only": true},
                // In Clash this one starts with Main as well.
                {"name": "Same", "type": "select", "extra_proxies": ["Main", "HK"],
                 "policy_only": true},
                {"name": "STUN", "type": "select", "extra_proxies": ["HK", "Main"],
                 "policy_only": true},
            ],
            "rule_sets": [{"source": "geosite:google", "policy": "HK"}],
            "final_policy": "HK",
            "clash_options": {"dns": {"nameserver": ["https://1.1.1.1/dns-query#HK"]}},
        });
        let output = output(request, &["HK", "US", "JP"]);
        let plan = Plan::build(&output, &skip(&["HK"])).unwrap();
        for (group, expected) in [
            ("Main", &["US", "JP", "DIRECT"][..]),
            ("Pick", &["US", "Main", "DIRECT"]),
            ("Deep", &["Pick", "Main"]),
            ("Lost", &["US", "JP"]),
            ("Same", &["Main"]),
            ("STUN", &["US", "Main"]),
            ("Google", &["US", "Main", "DIRECT", "REJECT"]),
        ] {
            assert_eq!(members(&plan, group), expected, "{group}");
        }
        assert_eq!(plan.final_policy, "US");
        assert_eq!(plan.rule_sets[0].policy, "US");
        assert_eq!(plan.dns.nameserver, ["https://1.1.1.1/dns-query#US"]);
    }

    /// A group that tests its members passes over what blocks or passes, in Clash as well.
    #[test]
    fn test_testing_groups_stand_on_the_first_member_that_works() {
        let main = |kind: &str, filter: &str, extras: &[&str]| json!({"name": "Main", "type": kind, "filter": filter, "extra_proxies": extras});
        let inner = json!({"name": "Inner", "type": "url-test", "extra_proxies": ["DIRECT"]});
        let blocks = policy_only("Blocks", "select", &["REJECT", "US"]);
        let passes = policy_only("Passes", "fallback", &["REJECT", "PASS"]);
        let later = policy_only("Later", "fallback", &["US", "DIRECT"]);
        // (groups, members of Main): HK is skipped, `-` matches nothing
        let cases = [
            (
                json!([main("fallback", "-", &["REJECT", "HK", "DIRECT", "US"])]),
                &["US", "REJECT", "DIRECT"][..],
            ),
            (
                json!([main("fallback", "-", &["PASS", "HK", "DIRECT", "US"])]),
                &["US", "PASS", "DIRECT"],
            ),
            (
                json!([main("url-test", "-", &["REJECT", "HK", "DIRECT", "US"])]),
                &["US", "REJECT", "DIRECT"],
            ),
            (
                json!([main("load-balance", "-", &["PASS", "HK", "DIRECT"])]),
                &["US", "JP"],
            ),
            (
                json!([main("fallback", "-", &["REJECT", "HK", "DIRECT"])]),
                &["US", "JP"],
            ),
            (
                json!([main("fallback", "-", &["REJECT", "HK", "US", "DIRECT"])]),
                &["REJECT", "US", "DIRECT"],
            ),
            // Nothing that Clash uses is skipped.
            (
                json!([main("fallback", "-", &["REJECT", "DIRECT", "HK", "US"])]),
                &["REJECT", "DIRECT", "US"],
            ),
            (
                json!([main("fallback", "-", &["PASS", "US", "HK", "DIRECT"])]),
                &["PASS", "US", "DIRECT"],
            ),
            (
                json!([main("fallback", "-", &["REJECT", "PASS"]), blocks]),
                &["REJECT", "PASS"],
            ),
            (
                json!([main("select", "-", &["REJECT", "HK", "US"])]),
                &["REJECT", "US"],
            ),
            // Through other groups
            (
                json!([main("fallback", "HK", &["Inner"]), inner]),
                &["US", "Inner"],
            ),
            (
                json!([main("fallback", "HK", &["Later"]), later]),
                &["US", "Later"],
            ),
            (
                json!([
                    main("fallback", "-", &["Blocks", "Passes", "HK", "Inner"]),
                    inner,
                    blocks,
                    passes
                ]),
                &["US", "Blocks", "Passes", "Inner"],
            ),
            (
                json!([
                    main("fallback", "-", &["Blocks", "Inner", "HK"]),
                    inner,
                    blocks
                ]),
                &["Blocks", "Inner"],
            ),
        ];
        for (groups, expected) in cases {
            let output = output(
                json!({"proxy_groups": groups, "final_policy": "Main"}),
                &["HK", "US", "JP"],
            );
            let plan = Plan::build(&output, &skip(&["HK"])).unwrap();
            assert_eq!(members(&plan, "Main"), expected, "{groups}");
        }
    }

    #[test]
    fn test_nodes_that_are_no_proxies_come_last() {
        let nodes = "- {name: direct 1, type: direct}\n- {name: block, type: reject}\n\
            - {name: US 1, type: snell, server: h, port: 1}\n- {name: drop, type: reject-drop}\n\
            - {name: US 2, type: snell, server: h, port: 1}\n";
        let request = |target: &str| {
            json!({
                "target": target,
                "proxy_groups": [
                    select("All", None, &[]),
                    {"name": "Auto", "type": "fallback", "filter": "1"},
                    {"name": "Own", "type": "select", "extra_proxies": ["block", "US 1"], "policy_only": true},
                    {"name": "Only", "type": "url-test", "filter": "block"},
                ],
            })
        };
        let mut slot = None;
        let plan = plan_of(&mut slot, request("v2ray"), nodes, &[]).unwrap();
        assert_eq!(
            members(&plan, "All")[..5],
            ["US 1", "US 2", "DIRECT", "REJECT", "REJECT-DROP"]
        );
        assert_eq!(members(&plan, "Auto"), ["US 1", "DIRECT"]);
        assert_eq!(members(&plan, "Own"), ["REJECT", "US 1"]);
        assert_eq!(members(&plan, "Only"), ["REJECT"]);
        let mut slot = None;
        let plan = plan_of(&mut slot, request("clash"), nodes, &[]).unwrap();
        assert_eq!(members(&plan, "Auto"), ["direct 1", "US 1"]);
    }

    #[test]
    fn test_the_name_of_a_skipped_node_is_no_built_in_policy() {
        let output = output(json!({}), &["direct", "US"]);
        let plan = Plan::build(&output, &skip(&["direct"])).unwrap();
        assert!(plan.policy("direct").is_err());
        assert_eq!(plan.policy("Direct").unwrap(), Policy::Direct);
        assert_eq!(plan.policy("DIRECT").unwrap(), Policy::Direct);
    }

    #[test]
    fn test_names_of_rule_sets() {
        // (provider, group) of each rule set that is not a preset
        let names = |request: serde_json::Value, hide: bool| -> Vec<(String, String)> {
            let mut output = output(request, &["a"]);
            output.request.hide_urls = hide;
            let plan = Plan::build(&output, &skip(&[])).unwrap();
            let sets = plan.rule_sets.into_iter();
            sets.map(|rs| (rs.provider_name, rs.target_group)).collect()
        };
        let pairs = |items: &[(&str, &str)]| -> Vec<(String, String)> {
            let items = items.iter();
            items.map(|(a, b)| (a.to_string(), b.to_string())).collect()
        };
        let request = |target: &str, inline: bool| {
            let sources = [
                "https://u:p@h.test/dir/Ads.yaml?k=1#f",
                "https://h.test/dir/Ads.yaml?k=2",
                "https://h.test/one",
                "https://h.test/two",
                "https://h.test/two",
            ];
            let sets: Vec<_> = sources
                .iter()
                .map(|source| json!({"source": source, "policy": "Proxy", "inline": inline}))
                .collect();
            json!({"target": target, "rule_sets": sets})
        };
        let embedded = pairs(&[
            ("Ads", "Ads"),
            ("Ads-2", "Ads"),
            ("rules", "Custom"),
            ("rules-2", "Custom-2"),
            ("rules-3", "Custom-2"),
        ]);
        assert_eq!(names(request("sing-box", false), false), embedded);
        assert_eq!(names(request("v2ray", true), false), embedded);
        assert_eq!(names(request("clash", true), true), embedded);
        let clash = |ads: &str, other_ads: &str| {
            pairs(&[
                (ads, "Ads"),
                (other_ads, "Ads"),
                ("https-h-test-one", "one"),
                ("https-h-test-two", "two"),
                ("https-h-test-two-2", "two"),
            ])
        };
        assert_eq!(
            names(request("clash", true), false),
            clash("https-h-test-dir-Ads-yaml", "https-h-test-dir-Ads-yaml-2")
        );
        // The client downloads these, so their names do not depend on their order.
        for hide in [false, true] {
            assert_eq!(
                names(request("clash", false), hide),
                clash(
                    "https-h-test-dir-Ads-yaml-13ef3816",
                    "https-h-test-dir-Ads-yaml-59a69bbc"
                )
            );
        }

        // The user's own group of that name is meant, whatever the list is called.
        let own = json!({
            "proxy_groups": [select("two", None, &[])],
            "rule_sets": [{"source": "https://h.test/two", "policy": "two"}],
            "final_policy": "two",
        });
        assert_eq!(names(own, false), pairs(&[("rules", "two")]));

        // Nor do references to a group that is created for a list break.
        for (target, hide) in [("sing-box", false), ("v2ray", false), ("clash", true)] {
            let request = json!({
                "target": target,
                "rule_sets": [{"source": "https://h.test/two", "policy": "Proxy", "inline": true}],
                "final_policy": "two",
            });
            assert_eq!(names(request, hide), pairs(&[("rules", "two")]));
        }
    }

    #[test]
    fn test_provider_names_fit_file_name_limits() {
        // Together with `https-h-test-` and `-yaml`
        for (length, short) in [(232, false), (233, true), (5_000, true)] {
            let source = format!("https://h.test/{}.yaml", "x".repeat(length));
            let set = json!({"source": source, "policy": "Proxy"});
            let output = output(json!({"target": "clash", "rule_sets": [set, set]}), &["a"]);
            let plan = Plan::build(&output, &skip(&[])).unwrap();
            let names: Vec<&str> = plan.rule_sets.iter().map(|rs| &*rs.provider_name).collect();
            assert_eq!(names[0].len() == length + 18, !short, "{names:?}");
            assert_ne!(names[0], names[1]);
            for name in names {
                assert!(format!("{name}.yaml").len() <= 255, "{name}");
            }
        }
    }

    /// What a node of the property test is: a proxy, or another name for a built-in policy
    type Kinds<'k> = HashMap<&'k str, &'k str>;

    /// Where traffic for a policy goes while all nodes work and nobody has switched a group
    #[derive(Debug, Clone)]
    struct Use {
        /// A built-in policy, `node`, or `loop`. Of a group that picks the fastest member, or spreads the
        /// connections, the first one that works.
        first: String,
        goes_direct: bool,
        /// Whether groups on the way list each other, which Mihomo does not load
        has_loop: bool,
    }

    fn follow<'p>(plan: &'p Plan, name: &'p str, kinds: &Kinds, path: &[&str]) -> Use {
        let Some(group) = plan.groups.iter().find(|g| g.name == name) else {
            let policy = kinds.get(name).copied().unwrap_or(name);
            return Use {
                first: if is_built_in(policy) { policy } else { "node" }.into(),
                goes_direct: ["DIRECT", "PASS"].contains(&policy),
                has_loop: false,
            };
        };
        if path.contains(&name) {
            return Use {
                first: "loop".into(),
                goes_direct: false,
                has_loop: true,
            };
        }
        let path = [path, &[name]].concat();
        let mut members = group.members.iter().map(|m| follow(plan, m, kinds, &path));
        let first = members.next().unwrap();
        if group.group_type == ProxyGroupType::Select {
            return first;
        }
        let works = |member: &Use| ["node", "DIRECT"].contains(&member.first.as_str());
        let all = [vec![first.clone()], members.collect()].concat();
        let mut working = all.iter().filter(|member| works(member));
        let mut result = working.next().unwrap_or(&first).clone();
        if group.group_type != ProxyGroupType::Fallback && works(&result) {
            result.goes_direct |= working.any(|member| member.goes_direct);
        }
        result.has_loop = all.iter().any(|member| member.has_loop);
        result
    }

    /// Whether traffic for a policy can go direct before a user has switched a group, also when nodes fail
    fn could_go_direct(plan: &Plan, policy: &str) -> bool {
        match plan.groups.iter().find(|g| g.name == policy) {
            Some(group) if group.group_type == ProxyGroupType::Select => {
                could_go_direct(plan, &group.members[0])
            }
            Some(group) => {
                let passes = |member: &&String| member.as_str() != "PASS";
                let members = group.members.iter().filter(passes);
                members.into_iter().any(|m| could_go_direct(plan, m))
            }
            None => ["DIRECT", "PASS"].contains(&policy),
        }
    }

    #[test]
    fn test_defaults_of_random_groups_are_those_of_clash() {
        let mut state = 1u64;
        // xorshift, so that a failure can be repeated
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % n
        };
        // `-` matches the nodes that get another name.
        let filters = [None, Some("n"), Some("m2"), Some("-"), Some("-")];
        const BUILT_IN: [&str; 4] = ["DIRECT", "REJECT", "REJECT-DROP", "PASS"];
        const NAMES: [&str; 6] = ["Proxy", "A", "B", "C", "D", "Tailscale"];
        let mut seen: HashMap<String, usize> = HashMap::new();
        for round in 0..8_000 {
            let count = 1 + below(NAMES.len());
            // Sometimes without `Proxy`, or with the groups the other way round
            let mut names = NAMES[below(2)..].to_vec();
            names.truncate(count);
            if below(3) == 0 {
                names.reverse();
            }
            let has_tailscale = below(4) == 0;
            // Nodes as in the subscription. Some have the name of a group, perhaps one that is created
            // for a rule set, of a built-in policy, or of the Tailscale outbound.
            let mut nodes = vec!["n1", "n2", "m1", "m2"];
            let others = [&NAMES[..], &BUILT_IN[..], &["GLOBAL", "home", "X", "STUN"]].concat();
            for index in 0..nodes.len() {
                let other = others[below(others.len())];
                if below(4) == 0 && !nodes.contains(&other) {
                    nodes[index] = other;
                }
            }
            let is_taken = |name: &str| {
                names.contains(&name)
                    || RESERVED_PROXY_NAMES.contains(&name)
                    || (has_tailscale && name == "home")
            };
            // What a user would do about it in Clash, which refuses such a config
            let renamed: Vec<String> = nodes
                .iter()
                .map(|name| match is_taken(name) {
                    true => format!("{name}-2"),
                    false => name.to_string(),
                })
                .collect();
            let mut pool: Vec<&str> = [&nodes[..], &BUILT_IN[..], &names[..]].concat();
            // Not a policy in the JSON targets
            pool.retain(|name| *name != "GLOBAL");
            if has_tailscale {
                pool.push("home");
            }
            let groups: Vec<_> = names
                .iter()
                .map(|name| {
                    let kinds = [
                        "select",
                        "select",
                        "select",
                        "url-test",
                        "fallback",
                        "load-balance",
                    ];
                    let extras: Vec<&str> =
                        (0..below(5)).map(|_| pool[below(pool.len())]).collect();
                    json!({
                        "name": name,
                        "type": kinds[below(kinds.len())],
                        "filter": filters[below(filters.len())],
                        "policy_only": below(3) == 0,
                        "extra_proxies": extras,
                    })
                })
                .collect();
            let policies: Vec<&str> = (0..3).map(|_| pool[below(pool.len())]).collect();
            let mut request = json!({
                "proxy_groups": groups,
                "rule_sets": [
                    {"source": "geosite:x", "policy": policies[0]},
                    {"source": "geosite:y", "policy": policies[1]},
                ],
                "final_policy": policies[2],
                "tailscale_outbounds": if has_tailscale { json!([{"name": "home"}]) } else { json!([]) },
            });
            let mut kinds = Kinds::new();
            for name in &renamed {
                let policies = ["DIRECT", "DIRECT", "REJECT", "REJECT-DROP"];
                if below(3) == 0 {
                    kinds.insert(name, policies[below(policies.len())]);
                }
            }
            // Only proxies can be unusable. Without one that is left, the generators give up.
            let mut skipped: Vec<&str> = as_strs(&renamed);
            skipped.retain(|name| !kinds.contains_key(name));
            let proxies = skipped.len();
            skipped.retain(|_| below(3) == 0);
            if proxies > 0 && skipped.len() == proxies {
                skipped.pop();
            }
            if has_tailscale && proxies > 0 && below(2) == 0 {
                skipped.push("home");
            }

            request["target"] = json!(["sing-box", "v2ray"][below(2)]);
            let yaml = nodes.iter().zip(&renamed).map(|(name, renamed)| {
                let kind = match kinds.get(renamed.as_str()) {
                    Some(policy) => policy.to_lowercase(),
                    None => "trojan, server: h.test, port: 1, password: p".into(),
                };
                format!("- {{name: {name}, type: {kind}}}\n")
            });
            let yaml = format!("proxies:\n{}", yaml.collect::<String>());
            let for_json = crate::pipeline::compile(crate::pipeline::PipelineInput {
                request: serde_json::from_value(request.clone()).unwrap(),
                subscription_contents: vec![yaml],
                rule_set_contents: vec![],
            })
            .unwrap();
            let found: Vec<&String> = for_json.nodes.iter().map(|n| &n.name).collect();
            assert_eq!(found, renamed.iter().collect::<Vec<_>>(), "round {round}");
            let plan = match Plan::build(&for_json, &skip(&skipped)) {
                Ok(plan) => plan,
                Err(e) => {
                    assert!(e.to_string().contains("contain each other"), "{e}");
                    *seen.entry("refused".into()).or_default() += 1;
                    continue;
                }
            };
            request["target"] = json!("clash");
            // The JSON targets put the nodes that are no proxies last.
            let (others, proxies): (Vec<&str>, Vec<&str>) = as_strs(&renamed)
                .into_iter()
                .partition(|name| kinds.contains_key(name));
            let for_clash = output(request.clone(), &[proxies, others].concat());
            let clash = Plan::build(&for_clash, &skip(&[])).unwrap();
            if nodes != as_strs(&renamed) {
                *seen.entry("renamed".into()).or_default() += 1;
            }

            // Policies lead to the same as well, whatever became of the group or node they name.
            fn used_policies<'p>(plan: &'p Plan) -> Vec<&'p String> {
                let sets = plan.rule_sets.iter();
                let sets = sets.flat_map(|rs| [&rs.policy, &rs.target_group]);
                sets.chain([&plan.final_policy, &plan.stun_group]).collect()
            }
            let context = |what: &str| {
                format!(
                    "round {round}, {what} of {request} with {renamed:?} ({kinds:?}), \
                     without {skipped:?}"
                )
            };
            let mut compare = |got: &str, want: &str, is_skipped: bool| {
                let context = || context(want);
                let (is, was) = (
                    follow(&plan, got, &kinds, &[]),
                    follow(&clash, want, &kinds, &[]),
                );
                // What Mihomo refuses as a loop must not go direct either.
                if !was.has_loop {
                    assert_eq!(is.first, was.first, "{}", context());
                }
                assert!(!is.goes_direct || was.goes_direct, "{}", context());
                if was.first == "loop" {
                    assert_eq!(is.first, "node", "{}", context());
                }
                // No stand-in has DIRECT to fall back to.
                if is_skipped {
                    assert!(!could_go_direct(&plan, got), "{}", context());
                }
                *seen.entry(was.first.clone()).or_default() += 1;
                if was.goes_direct && was.first == "node" {
                    *seen.entry("direct later".into()).or_default() += 1;
                }
            };
            for (got, want) in used_policies(&plan).into_iter().zip(used_policies(&clash)) {
                compare(got, want, skipped.contains(&want.as_str()));
            }

            for group in &clash.groups {
                let context = || context(&group.name);
                let Some(planned) = plan.groups.iter().find(|g| g.name == group.name) else {
                    assert_eq!(Some(&group.name), clash.tailscale_group.as_ref());
                    continue;
                };
                compare(&group.name, &group.name, false);
                // Nor what a group starts with in the place of a skipped node
                let first = &planned.members[0];
                if planned.group_type == ProxyGroupType::Select
                    && skipped.contains(&group.members[0].as_str())
                    && first != &planned.name
                {
                    assert!(!could_go_direct(&plan, first), "{}", context());
                }

                let distinct: HashSet<&String> = planned.members.iter().collect();
                assert_eq!(distinct.len(), planned.members.len(), "{}", context());
                assert!(
                    !planned
                        .members
                        .iter()
                        .any(|m| skipped.contains(&m.as_str()) || kinds.contains_key(m.as_str()))
                );
            }
            // No loops are left, also not behind the first members.
            let all: Vec<ProxyGroupConfig> = plan
                .groups
                .iter()
                .map(|g| ProxyGroupConfig {
                    name: g.name.clone(),
                    group_type: ProxyGroupType::Fallback,
                    filter: None,
                    extra_proxies: g.members.clone(),
                    url: None,
                    interval: None,
                    tolerance: None,
                    policy_only: true,
                })
                .collect();
            break_group_loops(&mut plan.groups.clone(), &all, None, &[]).unwrap();
        }
        for kind in [
            "node",
            "loop",
            "refused",
            "renamed",
            "direct later",
            "DIRECT",
            "REJECT",
            "REJECT-DROP",
            "PASS",
        ] {
            assert!(seen.get(kind).is_some_and(|&n| n > 100), "{kind}: {seen:?}");
        }
    }
}
