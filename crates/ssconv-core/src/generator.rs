use crate::error::{Result, SsconvError};
use crate::model::*;
use crate::pipeline::PipelineOutput;
use crate::rule;
use serde_yaml::{Mapping, Value};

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
    insert_str_val(&mut config, "mode", "rule");
    insert_str_val(&mut config, "log-level", &opts.log_level);
    insert_str_val(&mut config, "external-controller", &opts.external_controller);

    // DNS
    if let Some(dns) = &opts.dns {
        let mut dns_map = Mapping::new();
        insert_bool(&mut dns_map, "enable", dns.enable);
        insert_str_val(&mut dns_map, "enhanced-mode", &dns.enhanced_mode);
        let ns: Vec<Value> = dns.nameserver.iter().map(|s| Value::String(s.clone())).collect();
        dns_map.insert(Value::String("nameserver".into()), Value::Sequence(ns));
        config.insert(Value::String("dns".into()), Value::Mapping(dns_map));
    }

    // Proxies
    let proxies: Vec<Value> = output.nodes.iter().map(proxy_to_value).collect();
    config.insert(Value::String("proxies".into()), Value::Sequence(proxies));

    // Proxy groups
    let node_names: Vec<String> = output.nodes.iter().map(|n| n.name.clone()).collect();
    let groups: Vec<Value> = output
        .request
        .proxy_groups
        .iter()
        .map(|g| group_to_value(g, &node_names, &output.request.proxy_groups))
        .collect();
    config.insert(
        Value::String("proxy-groups".into()),
        Value::Sequence(groups),
    );

    // Rule providers (for non-inline rule sets)
    let mut rule_providers = Mapping::new();
    let mut rules: Vec<Value> = Vec::new();

    for rs in &output.request.rule_sets {
        if rs.inline {
            // Inline rules were already compiled
        } else {
            let (url, behavior) = rule::resolve_rule_source(rs);
            let provider_name = rule::rule_provider_name(&rs.source);
            let mut provider = Mapping::new();
            insert_str_val(&mut provider, "type", "http");
            insert_str_val(&mut provider, "behavior", behavior.as_str());
            insert_str_val(&mut provider, "url", &url);
            insert_str_val(
                &mut provider,
                "path",
                &format!("./ruleset/{}.yaml", provider_name),
            );
            provider.insert(
                Value::String("interval".into()),
                Value::Number(86400i64.into()),
            );
            rule_providers.insert(
                Value::String(provider_name.clone()),
                Value::Mapping(provider),
            );
            rules.push(Value::String(format!(
                "RULE-SET,{},{}",
                provider_name, rs.policy
            )));
        }
    }

    // Inline compiled rules
    for r in &output.compiled_rules {
        rules.push(Value::String(r.to_clash_string()));
    }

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

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn insert_str_val(map: &mut Mapping, key: &str, val: &str) {
    map.insert(
        Value::String(key.into()),
        Value::String(val.to_string()),
    );
}

fn insert_bool(map: &mut Mapping, key: &str, val: bool) {
    map.insert(Value::String(key.into()), Value::Bool(val));
}

fn proxy_to_value(node: &ProxyNode) -> Value {
    let mut map = Mapping::new();
    map.insert(
        Value::String("name".into()),
        Value::String(node.name.clone()),
    );

    match &node.protocol {
        ProxyProtocol::Shadowsocks(ss) => {
            insert_str_val(&mut map, "type", "ss");
            insert_str_val(&mut map, "server", &ss.server);
            map.insert(
                Value::String("port".into()),
                Value::Number(ss.port.into()),
            );
            insert_str_val(&mut map, "cipher", &ss.cipher);
            insert_str_val(&mut map, "password", &ss.password);
            if let Some(plugin) = &ss.plugin {
                insert_str_val(&mut map, "plugin", plugin);
            }
            if let Some(opts) = &ss.plugin_opts {
                insert_str_val(&mut map, "plugin-opts", opts);
            }
            if let Some(udp) = ss.udp {
                insert_bool(&mut map, "udp", udp);
            }
        }
        ProxyProtocol::Vmess(v) => {
            insert_str_val(&mut map, "type", "vmess");
            insert_str_val(&mut map, "server", &v.server);
            map.insert(
                Value::String("port".into()),
                Value::Number(v.port.into()),
            );
            insert_str_val(&mut map, "uuid", &v.uuid);
            map.insert(
                Value::String("alterId".into()),
                Value::Number(v.alter_id.into()),
            );
            insert_str_val(&mut map, "cipher", &v.cipher);
            insert_str_val(&mut map, "network", &v.network);
            insert_bool(&mut map, "tls", v.tls);
            if let Some(sni) = &v.sni {
                insert_str_val(&mut map, "sni", sni);
            }
            if let Some(sn) = &v.servername {
                insert_str_val(&mut map, "servername", sn);
            }
            if let Some(ws) = &v.ws_opts {
                let mut ws_map = Mapping::new();
                if let Some(path) = &ws.path {
                    insert_str_val(&mut ws_map, "path", path);
                }
                if let Some(headers) = &ws.headers {
                    let mut h_map = Mapping::new();
                    for (k, v) in headers {
                        insert_str_val(&mut h_map, k, v);
                    }
                    ws_map.insert(
                        Value::String("headers".into()),
                        Value::Mapping(h_map),
                    );
                }
                map.insert(
                    Value::String("ws-opts".into()),
                    Value::Mapping(ws_map),
                );
            }
            if let Some(grpc) = &v.grpc_opts {
                let mut grpc_map = Mapping::new();
                if let Some(sn) = &grpc.grpc_service_name {
                    insert_str_val(&mut grpc_map, "grpc-service-name", sn);
                }
                map.insert(
                    Value::String("grpc-opts".into()),
                    Value::Mapping(grpc_map),
                );
            }
            if let Some(skip) = v.skip_cert_verify {
                insert_bool(&mut map, "skip-cert-verify", skip);
            }
            if let Some(udp) = v.udp {
                insert_bool(&mut map, "udp", udp);
            }
        }
        ProxyProtocol::Trojan(t) => {
            insert_str_val(&mut map, "type", "trojan");
            insert_str_val(&mut map, "server", &t.server);
            map.insert(
                Value::String("port".into()),
                Value::Number(t.port.into()),
            );
            insert_str_val(&mut map, "password", &t.password);
            if let Some(sni) = &t.sni {
                insert_str_val(&mut map, "sni", sni);
            }
            insert_bool(&mut map, "skip-cert-verify", t.skip_cert_verify);
            if let Some(net) = &t.network {
                insert_str_val(&mut map, "network", net);
            }
            if let Some(ws) = &t.ws_opts {
                let mut ws_map = Mapping::new();
                if let Some(path) = &ws.path {
                    insert_str_val(&mut ws_map, "path", path);
                }
                if let Some(headers) = &ws.headers {
                    let mut h_map = Mapping::new();
                    for (k, v) in headers {
                        insert_str_val(&mut h_map, k, v);
                    }
                    ws_map.insert(
                        Value::String("headers".into()),
                        Value::Mapping(h_map),
                    );
                }
                map.insert(
                    Value::String("ws-opts".into()),
                    Value::Mapping(ws_map),
                );
            }
            if let Some(grpc) = &t.grpc_opts {
                let mut grpc_map = Mapping::new();
                if let Some(sn) = &grpc.grpc_service_name {
                    insert_str_val(&mut grpc_map, "grpc-service-name", sn);
                }
                map.insert(
                    Value::String("grpc-opts".into()),
                    Value::Mapping(grpc_map),
                );
            }
            if let Some(udp) = t.udp {
                insert_bool(&mut map, "udp", udp);
            }
        }
    }

    Value::Mapping(map)
}

fn group_to_value(
    group: &ProxyGroupConfig,
    node_names: &[String],
    all_groups: &[ProxyGroupConfig],
) -> Value {
    let mut map = Mapping::new();
    insert_str_val(&mut map, "name", &group.name);
    insert_str_val(&mut map, "type", group.group_type.as_str());

    // Build proxy list: matched nodes + other groups (except self) + extra proxies
    let mut proxies: Vec<String> = Vec::new();

    // Filter nodes by regex if specified
    let matched_nodes: Vec<&String> = if let Some(ref filter) = group.filter {
        if filter.is_empty() || filter == ".*" {
            node_names.iter().collect()
        } else {
            // Simple substring match (a full regex engine could be added later)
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

    // Add other groups as options (for select groups)
    if matches!(group.group_type, ProxyGroupType::Select) {
        for other in all_groups {
            if other.name != group.name {
                proxies.push(other.name.clone());
            }
        }
    }

    // Add extra proxies (DIRECT, REJECT, etc.)
    for extra in &group.extra_proxies {
        if !proxies.contains(extra) {
            proxies.push(extra.clone());
        }
    }

    let proxy_values: Vec<Value> = proxies.into_iter().map(Value::String).collect();
    map.insert(Value::String("proxies".into()), Value::Sequence(proxy_values));

    if let Some(url) = &group.url {
        insert_str_val(&mut map, "url", url);
    }
    if let Some(interval) = group.interval {
        map.insert(
            Value::String("interval".into()),
            Value::Number(interval.into()),
        );
    }
    if let Some(tolerance) = group.tolerance {
        map.insert(
            Value::String("tolerance".into()),
            Value::Number(tolerance.into()),
        );
    }

    Value::Mapping(map)
}
