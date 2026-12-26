use crate::error::{Result, SsconvError};
use crate::generator;
use crate::model::*;
use crate::parser;
use crate::request::{ConversionRequest, OutputTarget};
use crate::rule;

/// Input to the conversion pipeline.
///
/// The caller (CLI, HTTP, WASM adapter) is responsible for fetching content.
/// The pipeline only does pure computation: parse → compile → generate.
pub struct PipelineInput {
    pub request: ConversionRequest,
    /// Raw subscription content bodies (already fetched)
    pub subscription_contents: Vec<String>,
    /// Raw rule-set content bodies (already fetched), keyed by source identifier.
    /// Only needed for inline rule-sets.
    pub rule_set_contents: Vec<(RuleSetSource, String)>,
}

/// Output of the pipeline, before final serialization.
pub struct PipelineOutput {
    pub request: ConversionRequest,
    pub nodes: Vec<ProxyNode>,
    pub compiled_rules: Vec<CompiledRule>,
    /// Inline rule-set contents passed through for generator to embed as `type: inline` providers
    pub rule_set_contents: Vec<(RuleSetSource, String)>,
}

/// Run the full conversion pipeline.
///
/// 1. Parse all subscription contents into proxy nodes
/// 2. Compile inline rule-sets into rules
/// 3. Deduplicate rules
/// 4. Generate output for the requested target
pub fn convert(input: PipelineInput) -> Result<String> {
    let output = compile(input)?;
    generate(&output)
}

/// Compile step: parse subscriptions and rules into intermediate form.
pub fn compile(input: PipelineInput) -> Result<PipelineOutput> {
    // 0. Validate tailscale outbounds and rule-set sources up front
    input.request.validate_tailscale()?;
    for rs in &input.request.rule_sets {
        rule::validate_rule_source(rs)?;
    }

    // 1. Parse subscriptions
    let mut all_nodes: Vec<ProxyNode> = Vec::new();
    let mut last_sub_error: Option<SsconvError> = None;
    for content in &input.subscription_contents {
        match parser::parse_subscription(content) {
            Ok(nodes) => all_nodes.extend(nodes),
            Err(e) => {
                // Log warning and continue if other subscriptions succeed
                eprintln!("warning: failed to parse subscription: {e}");
                last_sub_error = Some(e);
            }
        }
    }
    if !input.subscription_contents.is_empty() && all_nodes.is_empty() {
        return Err(last_sub_error.unwrap_or_else(|| {
            SsconvError::InvalidSubscription("no valid proxy nodes found".into())
        }));
    }

    // Deduplicate nodes by name (keep first occurrence). The user's own tailscale
    // outbounds win over upstream nodes of the same name.
    let mut seen_names: std::collections::HashSet<String> = input
        .request
        .tailscale_outbounds
        .iter()
        .map(|outbound| outbound.name.clone())
        .collect();
    all_nodes.retain(|n| seen_names.insert(n.name.clone()));

    // 2. Compile inline rule-sets (source-family aware so AdGuard uses its dedicated parser)
    let mut compiled_rules: Vec<CompiledRule> = Vec::new();
    for (rs, content) in &input.rule_set_contents {
        let (_, behavior) = rule::resolve_rule_source(rs);
        match rule::parse_rule_set_for_source(content, &rs.source, &behavior, &rs.policy) {
            Ok(rules) => compiled_rules.extend(rules),
            Err(e) => {
                eprintln!("warning: failed to parse rule-set {}: {e}", rs.source);
            }
        }
    }

    // 3. Deduplicate rules
    compiled_rules = rule::deduplicate_rules(compiled_rules);

    Ok(PipelineOutput {
        request: input.request,
        nodes: all_nodes,
        compiled_rules,
        rule_set_contents: input.rule_set_contents,
    })
}

/// Generate output from compiled pipeline state.
pub fn generate(output: &PipelineOutput) -> Result<String> {
    match output.request.target {
        OutputTarget::Clash => generator::generate_clash(output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::ConversionRequest;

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
}
