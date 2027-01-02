use crate::cache::FileCache;
use crate::http::ServeOptions;
use crate::profiles::DEFAULT_MAX_PROFILES;
use crate::service::ConversionService;
use clap::{Parser, Subcommand};
use ssconv_core::model::*;
use ssconv_core::request::{ConversionRequest, OutputTarget, parse_tailscale_specs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "ssconv",
    version,
    about = "Subscription converter for Clash (Mihomo), sing-box and Xray"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Convert subscriptions to target config format
    Convert {
        /// Subscription URLs (can be specified multiple times)
        #[arg(short, long, required = true)]
        sub: Vec<String>,

        /// Output format: clash (or mihomo), sing-box, v2ray (or xray)
        #[arg(short, long, default_value = "clash")]
        target: OutputTarget,

        /// The sing-box version the config is for, 1.12 or later (default: the current one)
        #[arg(long, value_name = "VERSION")]
        sing_box_version: Option<String>,

        /// Rule sources in "source>policy" format (can be specified multiple times)
        /// Examples: "geosite:google>Proxy", "geoip:cn>DIRECT"
        #[arg(short, long)]
        rule: Vec<String>,

        /// Final/fallback policy for unmatched traffic
        #[arg(long, default_value = "DIRECT")]
        final_policy: String,

        /// Put all rules into the config instead of letting the client download them (always so for v2ray)
        #[arg(long)]
        inline_rules: bool,

        /// Prefer precompiled MRS for compatible rule-providers (Clash only)
        #[arg(long, alias = "mrs-rule-providers", conflicts_with = "inline_rules")]
        mrs_rules: bool,

        /// Proxy groups in "name:type" format (can be specified multiple times)
        /// Examples: "Proxy:select", "Auto:url-test"
        #[arg(short, long)]
        group: Vec<String>,

        /// Tailscale outbound as "key=value,..." or a JSON object (can be specified multiple times)
        /// Examples:
        /// "name=home,auth-key=tskey-auth-x,cidrs=192.168.1.0/24|10.0.0.0/8,domains=home.lan",
        /// '{"name":"home","auth_key":"tskey-auth-x","cidrs":["192.168.1.0/24"]}'
        #[arg(long = "tailscale", value_name = "SPEC")]
        tailscale: Vec<String>,

        /// Local port for HTTP and SOCKS
        #[arg(long, default_value = "7890", value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,

        /// DNS mode of the generated config
        #[arg(
            long,
            default_value = "fake-ip",
            value_parser = ["fake-ip", "redir-host"]
        )]
        dns_mode: String,

        /// IPv6 handling: let the rules decide, reject it all, or also use IPv6 Fake-IPs
        #[arg(
            long,
            default_value = "rule-based",
            value_parser = ["rule-based", "strict-block", "unrestricted"]
        )]
        ipv6_mode: String,

        /// Enable the X25519MLKEM768 key share for VLESS REALITY nodes that do not set it themselves
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        reality_mlkem: bool,

        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,

        /// Cache TTL in seconds
        #[arg(long, default_value = "86400")]
        cache_ttl: u64,
    },

    /// Encode a conversion request into a compact URL parameter
    Encode {
        /// JSON file containing a ConversionRequest
        #[arg(short, long)]
        input: PathBuf,
    },

    /// Decode a compact URL parameter back into a ConversionRequest
    Decode {
        /// The encoded string (q parameter value)
        encoded: String,
    },

    /// Start the HTTP server
    Serve {
        /// Listen address
        #[arg(short, long, default_value = "0.0.0.0:7694")]
        listen: String,

        /// Cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,

        /// Cache TTL in seconds
        #[arg(long, default_value = "86400")]
        cache_ttl: u64,

        /// Directory for hosted short links, for one server at a time (default: $STATE_DIRECTORY/profiles, else
        /// $XDG_DATA_HOME/ssconv/profiles, else ~/.local/share/ssconv/profiles)
        #[arg(long)]
        profile_dir: Option<PathBuf>,

        /// How many short links can be stored; 0 means no new ones
        #[arg(long, default_value_t = DEFAULT_MAX_PROFILES)]
        max_profiles: usize,

        /// Also serve the web frontend on this port (default: 7695)
        #[arg(long, num_args = 0..=1, default_missing_value = "7695")]
        with_frontend: Option<u16>,

        /// Allow fetching subscriptions and rule-sets from private/loopback IP addresses.
        /// Web pages from other hosts can then no longer use this server
        #[arg(long)]
        allow_private_ips: bool,
    },

    /// Show cache statistics
    CacheInfo {
        /// Cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },

    /// Clear the cache
    CacheClear {
        /// Cache directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Convert {
            sub,
            target,
            sing_box_version,
            rule,
            final_policy,
            inline_rules,
            mrs_rules,
            group,
            tailscale,
            port,
            dns_mode,
            ipv6_mode,
            reality_mlkem,
            output,
            cache_dir,
            cache_ttl,
        } => {
            let tailscale_outbounds = parse_tailscale_specs(&tailscale)?;

            let cache_dir = cache_dir.unwrap_or_else(FileCache::default_dir);
            let cache = Arc::new(FileCache::new(
                cache_dir,
                Duration::from_secs(cache_ttl),
                crate::cache::DEFAULT_MAX_CACHE_BYTES,
            )?);
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            let service = ConversionService::with_allow_private_ips(client, cache, true);

            // Parse proxy groups first so rules without explicit `>policy` default to the primary group.
            let proxy_groups = if group.is_empty() {
                // Default groups
                vec![
                    ProxyGroupConfig {
                        name: "Proxy".into(),
                        group_type: ProxyGroupType::Select,
                        filter: None,
                        extra_proxies: vec!["DIRECT".into()],
                        url: None,
                        interval: None,
                        tolerance: None,
                        policy_only: false,
                    },
                    ProxyGroupConfig {
                        name: "Auto".into(),
                        group_type: ProxyGroupType::UrlTest,
                        filter: None,
                        extra_proxies: Vec::new(),
                        url: Some("http://www.gstatic.com/generate_204".into()),
                        interval: Some(300),
                        tolerance: None,
                        policy_only: false,
                    },
                ]
            } else {
                let mut parsed_groups = Vec::with_capacity(group.len());
                for entry in &group {
                    let Some((name, gtype)) = entry.split_once(':') else {
                        return Err(format!(
                            "invalid --group '{entry}': expected 'name:type' format"
                        )
                        .into());
                    };
                    let name = name.trim();
                    if name.is_empty() {
                        return Err(format!(
                            "invalid --group '{entry}': group name cannot be empty"
                        )
                        .into());
                    }
                    let group_type = match gtype.trim() {
                        "select" => ProxyGroupType::Select,
                        "url-test" => ProxyGroupType::UrlTest,
                        "fallback" => ProxyGroupType::Fallback,
                        "load-balance" => ProxyGroupType::LoadBalance,
                        "relay" => ProxyGroupType::Relay,
                        other => {
                            return Err(format!(
                                "unknown group type '{other}' in --group '{entry}'"
                            )
                            .into());
                        }
                    };
                    let needs_probe = matches!(
                        group_type,
                        ProxyGroupType::UrlTest
                            | ProxyGroupType::Fallback
                            | ProxyGroupType::LoadBalance
                    );
                    parsed_groups.push(ProxyGroupConfig {
                        name: name.to_string(),
                        group_type: group_type.clone(),
                        filter: None,
                        extra_proxies: if matches!(group_type, ProxyGroupType::Select) {
                            vec!["DIRECT".into()]
                        } else {
                            Vec::new()
                        },
                        url: if needs_probe {
                            Some("http://www.gstatic.com/generate_204".into())
                        } else {
                            None
                        },
                        interval: if needs_probe { Some(300) } else { None },
                        tolerance: None,
                        policy_only: false,
                    });
                }
                parsed_groups
            };

            let default_rule_policy = proxy_groups
                .iter()
                .find(|g| g.name == "Proxy")
                .or_else(|| proxy_groups.iter().find(|g| !g.policy_only))
                .map(|g| g.name.as_str())
                .unwrap_or("Proxy")
                .to_string();

            // Parse rule sources
            let rule_sets: Vec<RuleSetSource> = rule
                .iter()
                .map(|entry| {
                    let (source, policy) = if let Some((s, p)) = entry.split_once('>') {
                        (s.trim().to_string(), p.trim().to_string())
                    } else {
                        (entry.trim().to_string(), default_rule_policy.clone())
                    };
                    let behavior = if source.starts_with("geosite:") {
                        RuleBehavior::Domain
                    } else if source.starts_with("geoip:") || source.starts_with("asn:") {
                        RuleBehavior::IpCidr
                    } else {
                        RuleBehavior::Classical
                    };
                    RuleSetSource {
                        source,
                        policy,
                        behavior,
                        inline: inline_rules,
                    }
                })
                .collect();

            let request = ConversionRequest {
                target,
                subscriptions: sub,
                proxy_groups,
                rule_sets,
                final_policy,
                clash_options: ClashOptions {
                    mixed_port: port,
                    ipv6_mode: ipv6_mode
                        .parse::<Ipv6Mode>()
                        .expect("clap validates IPv6 mode"),
                    reality_mlkem,
                    mrs_rule_providers: mrs_rules,
                    dns: Some(DnsConfig {
                        enhanced_mode: dns_mode
                            .parse::<DnsMode>()
                            .expect("clap validates DNS mode"),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                tailscale_outbounds,
                sing_box_version,
                hide_urls: false,
            };

            let output_data = service.convert(request).await?;
            for warning in &output_data.warnings {
                eprintln!("warning: {warning}");
            }

            if let Some(output_path) = output {
                std::fs::write(&output_path, &output_data.body)?;
                eprintln!("written to {}", output_path.display());
            } else {
                print!("{}", output_data.body);
            }
        }

        Commands::Encode { input } => {
            let json = std::fs::read_to_string(&input)?;
            let req: ConversionRequest = serde_json::from_str(&json)?;
            let encoded = ssconv_core::request::encode_request(&req)?;
            println!("{encoded}");
        }

        Commands::Decode { encoded } => {
            let req = ssconv_core::request::decode_request(&encoded)?;
            let json = serde_json::to_string_pretty(&req)?;
            println!("{json}");
        }

        Commands::Serve {
            listen,
            cache_dir,
            cache_ttl,
            profile_dir,
            max_profiles,
            with_frontend,
            allow_private_ips,
        } => {
            let server = crate::http::serve(ServeOptions {
                listen,
                cache_dir,
                cache_ttl,
                profile_dir,
                max_profiles,
                allow_private_ips,
            });
            if let Some(port) = with_frontend {
                let frontend_addr = format!("0.0.0.0:{port}");
                let frontend_listener = tokio::net::TcpListener::bind(&frontend_addr).await?;
                eprintln!("frontend: http://127.0.0.1:{port}");
                tokio::try_join!(
                    server,
                    crate::http::serve_frontend_listener(frontend_listener),
                )?;
            } else {
                server.await?;
            }
        }

        Commands::CacheInfo { cache_dir } => {
            let dir = cache_dir.unwrap_or_else(FileCache::default_dir);
            let (count, bytes) = crate::cache::cache_stats(&dir);
            println!("cache directory: {}", dir.display());
            println!("entries: {count}");
            println!("total size: {:.1} KB", bytes as f64 / 1024.0);
        }

        Commands::CacheClear { cache_dir } => {
            let dir = cache_dir.unwrap_or_else(FileCache::default_dir);
            if dir.exists() {
                std::fs::remove_dir_all(&dir)?;
                println!("cache cleared: {}", dir.display());
            } else {
                println!("cache directory does not exist: {}", dir.display());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn convert_accepts_repeated_tailscale_specs() {
        let cli = Cli::try_parse_from([
            "ssconv",
            "convert",
            "--sub",
            "https://example.com/sub",
            "--tailscale",
            "name=home,cidrs=192.168.1.0/24|10.0.0.0/8",
            "--tailscale",
            r#"{"name":"work","domains":["corp.example"]}"#,
        ])
        .unwrap();
        let Commands::Convert { tailscale, .. } = cli.command else {
            panic!("expected the convert command");
        };

        let outbounds = parse_tailscale_specs(&tailscale).unwrap();
        assert_eq!(outbounds.len(), 2);
        assert_eq!(outbounds[0].name, "home");
        assert_eq!(outbounds[0].cidrs, ["192.168.1.0/24", "10.0.0.0/8"]);
        assert_eq!(outbounds[1].name, "work");
        assert_eq!(outbounds[1].domains, ["corp.example"]);
    }

    #[test]
    fn convert_parses_ipv6_mode_and_reality_mlkem() {
        let parse = |args: &[&str]| {
            let base = ["ssconv", "convert", "--sub", "https://example.com/sub"];
            Cli::try_parse_from(base.iter().chain(args)).map(|cli| match cli.command {
                Commands::Convert {
                    ipv6_mode,
                    reality_mlkem,
                    ..
                } => (ipv6_mode, reality_mlkem),
                _ => panic!("expected the convert command"),
            })
        };
        assert_eq!(parse(&[]).unwrap(), ("rule-based".into(), true));
        assert_eq!(
            parse(&["--ipv6-mode", "strict-block", "--reality-mlkem", "false"]).unwrap(),
            ("strict-block".into(), false)
        );
        for bad in [["--ipv6-mode", "off"], ["--reality-mlkem", "maybe"]] {
            assert_eq!(parse(&bad).unwrap_err().kind(), ErrorKind::InvalidValue);
        }
    }

    #[test]
    fn convert_still_requires_sub_with_tailscale() {
        let err = Cli::try_parse_from(["ssconv", "convert", "--tailscale", "name=home"])
            .err()
            .expect("--sub must stay required");
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn convert_accepts_every_target_name() {
        let parse = |name: &str| {
            let args = ["ssconv", "convert", "--sub", "x", "--target", name];
            Cli::try_parse_from(args).map(|cli| match cli.command {
                Commands::Convert { target, .. } => target,
                _ => panic!("expected the convert command"),
            })
        };
        for (names, target) in [
            (["clash", "mihomo"], OutputTarget::Clash),
            (["sing-box", "singbox"], OutputTarget::SingBox),
            (["v2ray", "xray"], OutputTarget::V2ray),
        ] {
            for name in names {
                assert_eq!(parse(name).unwrap(), target);
            }
        }
        let err = parse("surge").unwrap_err().to_string();
        assert!(err.contains("sing-box"), "{err}");
    }
}
