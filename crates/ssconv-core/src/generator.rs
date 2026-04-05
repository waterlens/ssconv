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
    insert_str_val(
        &mut config,
        "external-controller",
        &opts.external_controller,
    );

    // DNS
    if let Some(dns) = &opts.dns {
        let mut dns_map = Mapping::new();
        insert_bool(&mut dns_map, "enable", dns.enable);
        insert_str_val(&mut dns_map, "enhanced-mode", &dns.enhanced_mode);
        let ns: Vec<Value> = dns
            .nameserver
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect();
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
    map.insert(Value::String(key.into()), Value::String(val.to_string()));
}

fn insert_bool(map: &mut Mapping, key: &str, val: bool) {
    map.insert(Value::String(key.into()), Value::Bool(val));
}

fn insert_number(map: &mut Mapping, key: &str, val: u64) {
    map.insert(Value::String(key.into()), Value::Number(val.into()));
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
    }

    Value::Mapping(map)
}

fn emit_ss(map: &mut Mapping, ss: &ShadowsocksConfig) {
    insert_str_val(map, "type", "ss");
    insert_str_val(map, "server", &ss.server);
    insert_number(map, "port", ss.port as u64);
    insert_str_val(map, "cipher", &ss.cipher);
    insert_str_val(map, "password", &ss.password);
    insert_opt_str(map, "plugin", &ss.plugin);
    insert_opt_str(map, "plugin-opts", &ss.plugin_opts);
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
    insert_opt_str(map, "sni", &v.sni);
    insert_opt_str(map, "servername", &v.servername);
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
// Proxy group → YAML Value (unchanged)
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
            if other.name != group.name {
                proxies.push(other.name.clone());
            }
        }
    }

    for extra in &group.extra_proxies {
        if !proxies.contains(extra) {
            proxies.push(extra.clone());
        }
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
