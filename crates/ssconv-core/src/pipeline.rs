use crate::error::{Result, SsconvError};
use crate::generator;
use crate::model::*;
use crate::parser;
use crate::plan::{name_list, unique_name};
use crate::request::{ConversionRequest, OutputTarget};
use crate::rule;
use crate::{singbox, xray};
use std::collections::HashSet;

/// The most nodes of one conversion to a JSON target. Each group repeats the names of its nodes, and
/// the clients have trouble with far fewer.
pub const MAX_NODES: usize = 20_000;

/// Input to the conversion pipeline.
///
/// The caller (CLI, HTTP, WASM adapter) is responsible for fetching content.
/// The pipeline only does pure computation: parse → compile → generate.
pub struct PipelineInput {
    pub request: ConversionRequest,
    /// Raw subscription content bodies (already fetched)
    pub subscription_contents: Vec<String>,
    /// Raw rule-set content bodies (already fetched) of the sets that `rule::rule_sets_to_fetch` lists
    pub rule_set_contents: Vec<(RuleSetSource, String)>,
}

/// Output of the pipeline, before final serialization.
pub struct PipelineOutput {
    pub request: ConversionRequest,
    pub nodes: Vec<ProxyNode>,
    pub compiled_rules: Vec<CompiledRule>,
    /// Fetched rule-set contents, for the generator to embed
    pub rule_set_contents: Vec<(RuleSetSource, String)>,
    /// What went wrong so far without stopping the conversion
    pub warnings: Vec<String>,
}

/// A finished config, and what the user should know about it
#[derive(Debug, Clone)]
pub struct Generated {
    pub body: String,
    pub warnings: Vec<String>,
}

/// Run the full conversion pipeline.
///
/// 1. Parse all subscription contents into proxy nodes
/// 2. Compile inline rule-sets into rules
/// 3. Deduplicate rules
/// 4. Generate output for the requested target
pub fn convert(input: PipelineInput) -> Result<String> {
    convert_with_warnings(input).map(|generated| generated.body)
}

/// Like [`convert`], but also returns what was skipped or changed. The warnings never contain URLs.
pub fn convert_with_warnings(input: PipelineInput) -> Result<Generated> {
    let output = compile(input)?;
    let mut generated = generate(&output)?;
    generated.warnings.splice(0..0, output.warnings);
    Ok(generated)
}

/// Compile step: parse subscriptions and rules into intermediate form.
pub fn compile(input: PipelineInput) -> Result<PipelineOutput> {
    // 0. Validate tailscale outbounds and rule-set sources up front
    input.request.validate_tailscale()?;
    for rs in &input.request.rule_sets {
        rule::validate_rule_source(rs)?;
    }

    let is_clash = input.request.target == OutputTarget::Clash;

    // 1. Parse subscriptions
    let mut all_nodes: Vec<ProxyNode> = Vec::new();
    let mut last_sub_error: Option<SsconvError> = None;
    let mut bad_subscriptions = Problems::default();
    // The first node of a name is kept. In the Clash output, the user's own tailscale outbounds win
    // over upstream nodes of the same name.
    let mut seen_names: HashSet<String> = HashSet::new();
    if is_clash {
        let outbounds = input.request.tailscale_outbounds.iter();
        seen_names.extend(outbounds.map(|outbound| outbound.name.clone()));
    }
    let mut has_nodes = false;
    for (index, content) in input.subscription_contents.iter().enumerate() {
        let nodes = if is_clash {
            parser::parse_subscription(content)
        } else {
            parser::parse_subscription_loosely(content)
        };
        match nodes {
            Ok(nodes) => {
                has_nodes |= !nodes.is_empty();
                let nodes = nodes.into_iter();
                all_nodes.extend(nodes.filter(|node| seen_names.insert(node.name.clone())));
            }
            Err(e) => {
                // Go on with the other subscriptions
                bad_subscriptions.add(format!("subscription {}", index + 1), &e);
                last_sub_error = Some(e);
            }
        }
        if !is_clash && all_nodes.len() > MAX_NODES {
            return Err(SsconvError::InvalidRequest(format!(
                "the subscriptions have more than {MAX_NODES} nodes together"
            )));
        }
    }
    if !input.subscription_contents.is_empty() && !has_nodes {
        return Err(last_sub_error.unwrap_or_else(|| {
            SsconvError::InvalidSubscription("no valid proxy nodes found".into())
        }));
    }

    let mut warnings = bad_subscriptions.into_warnings();

    if !is_clash {
        let renamed = rename_clashing_nodes(&mut all_nodes, &input.request);
        if !renamed.is_empty() {
            warnings.push(format!(
                "Renamed nodes with the name of a group, Tailscale outbound or built-in policy: {}.",
                name_list(&renamed)
            ));
        }
    }

    // 2. Compile inline rule-sets. The generators for the JSON targets read the contents themselves.
    let mut compiled_rules: Vec<CompiledRule> = Vec::new();
    let mut bad_rule_sets = Problems::default();
    for (index, (rs, content)) in input.rule_set_contents.iter().enumerate() {
        if !is_clash {
            break;
        }
        let (_, behavior) = rule::resolve_rule_source(rs);
        match rule::parse_rule_set(content, &behavior, &rs.policy) {
            Ok(rules) => compiled_rules.extend(rules),
            Err(e) => bad_rule_sets.add(format!("inline rule set {}", index + 1), &e),
        }
    }
    warnings.extend(bad_rule_sets.into_warnings());

    // 3. Deduplicate rules
    compiled_rules = rule::deduplicate_rules(compiled_rules);

    Ok(PipelineOutput {
        request: input.request,
        nodes: all_nodes,
        compiled_rules,
        rule_set_contents: input.rule_set_contents,
        warnings,
    })
}

/// Give a free name to each node whose name already means something else: a group, a Tailscale outbound
/// or a built-in policy. The JSON clients refuse the whole config when two things share a name, and
/// without these nodes a group could end up empty and go direct.
///
/// Group filters still match the longer name. All other references in the request keep the meaning
/// they have in Clash, which is never the node.
///
/// Returns `old (now new)` for each.
fn rename_clashing_nodes(nodes: &mut [ProxyNode], request: &ConversionRequest) -> Vec<String> {
    let groups = request.proxy_groups.iter().map(|g| g.name.as_str());
    let outbounds = request.tailscale_outbounds.iter().map(|o| o.name.as_str());
    let taken: HashSet<&str> = groups
        .chain(outbounds)
        .chain(RESERVED_PROXY_NAMES.iter().copied())
        .collect();

    // Also names that the request or a `dialer-proxy` mentions: they stand for a group that is created
    // later, such as `Google-2`, or for a mistake, which must not lead to the node instead.
    let options = nodes.iter().filter_map(|node| node.full.as_ref());
    let dialers = options.filter_map(parser::dialer_proxy);
    let mut used: HashSet<String> = request
        .referenced_names()
        .into_iter()
        .chain(taken.iter().copied())
        .chain(dialers.map(str::trim))
        .chain(nodes.iter().map(|node| node.name.as_str()))
        .map(String::from)
        .collect();

    let mut renamed = Vec::new();
    for node in nodes {
        if taken.contains(node.name.as_str()) {
            let name = unique_name(node.name.clone(), &mut used);
            renamed.push(format!("{} (now {name})", node.name));
            node.name = name;
        }
    }
    renamed
}

/// Inputs that could not be read, grouped by reason so that each reason gives one warning
#[derive(Default)]
struct Problems(Vec<(String, Vec<String>)>);

impl Problems {
    fn add(&mut self, what: String, error: &SsconvError) {
        let reason = error.to_string();
        match self.0.iter_mut().find(|(seen, _)| *seen == reason) {
            Some((_, items)) => items.push(what),
            None => self.0.push((reason, vec![what])),
        }
    }

    fn into_warnings(self) -> Vec<String> {
        self.0
            .into_iter()
            .map(|(reason, items)| format!("Could not read {}: {reason}.", name_list(&items)))
            .collect()
    }
}

/// Generate output from compiled pipeline state.
pub fn generate(output: &PipelineOutput) -> Result<Generated> {
    match output.request.target {
        OutputTarget::Clash => generator::generate_clash(output).map(|body| Generated {
            body,
            warnings: Vec::new(),
        }),
        OutputTarget::SingBox => singbox::generate(output),
        OutputTarget::V2ray => xray::generate(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_full_pipeline() {
        let sub_content = "\
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server1.example.com:8388#Server1
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server2.example.com:8388#Server2
";
        let rule_content = "\
payload:
  - google.com
  - youtube.com
";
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
                policy_only: false,
            }],
            rule_sets: vec![RuleSetSource {
                source: "geosite:google".into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Domain,
                inline: true,
            }],
            final_policy: "Proxy".into(),
            clash_options: ClashOptions::default(),
            tailscale_outbounds: Vec::new(),
            sing_box_version: None,
            hide_urls: false,
        };

        let input = PipelineInput {
            request,
            subscription_contents: vec![sub_content.to_string()],
            rule_set_contents: vec![(
                RuleSetSource {
                    source: "geosite:google".into(),
                    policy: "Proxy".into(),
                    behavior: RuleBehavior::Domain,
                    inline: true,
                },
                rule_content.to_string(),
            )],
        };

        let result = convert(input).unwrap();
        assert!(result.contains("Server1"));
        assert!(result.contains("Server2"));
        assert!(result.contains("google.com"));
        assert!(result.contains("MATCH,Proxy"));
    }

    #[test]
    fn test_tailscale_outbound_replaces_upstream_node_of_same_name() {
        let compile_nodes = |content: &str| {
            let request = ConversionRequest {
                tailscale_outbounds: vec![TailscaleOutboundConfig {
                    name: "home".into(),
                    ..Default::default()
                }],
                ..serde_json::from_str("{}").unwrap()
            };
            let output = compile(PipelineInput {
                request,
                subscription_contents: vec![content.into()],
                rule_set_contents: vec![],
            })
            .unwrap();
            output.nodes.into_iter().map(|n| n.name).collect::<Vec<_>>()
        };
        let home = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@a.example.com:8388#home\n";
        let other = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@b.example.com:8388#other\n";

        assert_eq!(compile_nodes(&format!("{home}{other}")), ["other"]);
        // The subscription was valid, so losing its only node is not an error.
        assert!(compile_nodes(home).is_empty());
    }

    fn compile_with(target: &str, subscriptions: &[&str]) -> PipelineOutput {
        compile(PipelineInput {
            request: serde_json::from_value(json!({ "target": target })).unwrap(),
            subscription_contents: subscriptions.iter().map(|s| s.to_string()).collect(),
            rule_set_contents: vec![],
        })
        .unwrap()
    }

    #[test]
    fn test_broken_inputs_are_warnings_without_secrets() {
        let good = "trojan://pw@a.example.com:443#a";
        let output = compile_with("clash", &["SECRET", good, "SECRET", "trojan://SECRET@h"]);
        assert_eq!(output.nodes.len(), 1);
        assert_eq!(
            output.warnings,
            [
                "Could not read subscription 1, subscription 3: unrecognized subscription format.",
                "Could not read subscription 4: no valid proxy links found.",
            ]
        );
    }

    /// Node names after `compile`, and the warnings
    fn compile_names(request: serde_json::Value, names: &[&str]) -> (Vec<String>, Vec<String>) {
        let links: Vec<String> = names
            .iter()
            .map(|name| format!("trojan://pw@a.example.com:443#{name}"))
            .collect();
        let output = compile(PipelineInput {
            request: serde_json::from_value(request).unwrap(),
            subscription_contents: vec![links.join("\n")],
            rule_set_contents: vec![],
        })
        .unwrap();
        let names = output.nodes.into_iter().map(|n| n.name).collect();
        (names, output.warnings)
    }

    #[test]
    fn test_nodes_with_taken_names() {
        let names = [
            "Proxy", "DIRECT", "home", "a", "Proxy-2", "Proxy", "GLOBAL", "direct",
        ];
        let request =
            |target: &str| json!({"target": target, "tailscale_outbounds": [{"name": "home"}]});
        // Clash output stays as it was.
        let (clash, warnings) = compile_names(request("clash"), &names);
        assert_eq!(
            clash,
            ["Proxy", "DIRECT", "a", "Proxy-2", "GLOBAL", "direct"]
        );
        assert!(warnings.is_empty());
        for target in ["sing-box", "v2ray"] {
            let (names, warnings) = compile_names(request(target), &names);
            assert_eq!(
                names,
                [
                    "Proxy-3", "DIRECT-2", "home-2", "a", "Proxy-2", "GLOBAL-2", "direct"
                ]
            );
            assert_eq!(
                warnings,
                [
                    "Renamed nodes with the name of a group, Tailscale outbound or built-in policy: \
                     Proxy (now Proxy-3), DIRECT (now DIRECT-2), home (now home-2), \
                     GLOBAL (now GLOBAL-2)."
                ]
            );
        }
    }

    /// `US` dials through nothing in Clash. Through the renamed node, it would dial directly.
    #[test]
    fn test_renamed_nodes_do_not_take_a_name_another_node_dials_through() {
        for key in ["dialer-proxy", "dialer_proxy"] {
            let yaml = format!(
                "proxies:\n- {{name: DIRECT, type: direct}}\n\
                 - {{name: US, type: trojan, server: h, port: 1, password: p, {key}: DIRECT-2}}\n\
                 - {{name: JP, type: trojan, server: h, port: 1, password: p}}\n"
            );
            for target in ["sing-box", "v2ray"] {
                let input = || PipelineInput {
                    request: serde_json::from_value(json!({ "target": target })).unwrap(),
                    subscription_contents: vec![yaml.clone()],
                    rule_set_contents: vec![],
                };
                let names: Vec<String> = compile(input())
                    .unwrap()
                    .nodes
                    .into_iter()
                    .map(|node| node.name)
                    .collect();
                assert_eq!(names, ["DIRECT-3", "US", "JP"], "{target}");
                let warnings = convert_with_warnings(input()).unwrap().warnings;
                assert!(
                    warnings.iter().any(|w| w.contains("US (dialer-proxy")),
                    "{warnings:?}"
                );
            }
        }
    }

    #[test]
    fn test_number_of_nodes() {
        let links = |count: usize| {
            let links = (0..count).map(|i| format!("trojan://pw@a.example.com:443#{i}\n"));
            // The same ones again do not count.
            links.collect::<String>().repeat(2)
        };
        for (target, count, works) in [
            ("sing-box", MAX_NODES, true),
            ("sing-box", MAX_NODES + 1, false),
            ("v2ray", MAX_NODES + 1, false),
            ("clash", MAX_NODES + 1, true),
        ] {
            let result = compile(PipelineInput {
                request: serde_json::from_value(json!({ "target": target })).unwrap(),
                subscription_contents: vec![links(count)],
                rule_set_contents: vec![],
            });
            assert_eq!(result.is_ok(), works, "{target} {count}");
        }
    }

    #[test]
    fn test_renamed_nodes_do_not_take_a_name_the_request_mentions() {
        let request = json!({
            "target": "sing-box",
            "proxy_groups": [
                {"name": "Google", "type": "select", "extra_proxies": ["Google-2"]},
                {"name": "HK", "type": "select"},
            ],
            "rule_sets": [{"source": "geosite:google", "policy": "HK-2", "behavior": "domain"}],
            "final_policy": "Google-3",
            "clash_options": {"dns": {"nameserver": ["https://1.1.1.1/dns-query#h3=true&HK-3"]}},
            "tailscale_outbounds": [{"name": "home", "dialer_proxy": "HK-4"}],
        });
        let (names, _) = compile_names(request, &["Google", "HK"]);
        assert_eq!(names, ["Google-4", "HK-5"]);
    }
}
