use crate::cache::FileCache;
use crate::service::ConversionService;
use clap::{Parser, Subcommand};
use ssconv_core::model::*;
use ssconv_core::request::{ConversionRequest, OutputTarget};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "ssconv",
    version,
    about = "Subscription converter for Clash/Mihomo"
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

        /// Output target format
        #[arg(short, long, default_value = "clash")]
        target: String,

        /// Rule sources in "source>policy" format (can be specified multiple times)
        /// Examples: "geosite:google>Proxy", "geoip:cn>DIRECT"
        #[arg(short, long)]
        rule: Vec<String>,

        /// Final/fallback policy for unmatched traffic
        #[arg(long, default_value = "DIRECT")]
        final_policy: String,

        /// Inline all rule-sets instead of using rule-providers
        #[arg(long)]
        inline_rules: bool,

        /// Prefer precompiled MRS for compatible rule-providers
        #[arg(long, alias = "mrs-rule-providers", conflicts_with = "inline_rules")]
        mrs_rules: bool,

        /// Proxy groups in "name:type" format (can be specified multiple times)
        /// Examples: "Proxy:select", "Auto:url-test"
        #[arg(short, long)]
        group: Vec<String>,

        /// Mixed port for Clash config
        #[arg(long, default_value = "7890")]
        port: u16,

        /// DNS mode for generated Mihomo config
        #[arg(
            long,
            default_value = "fake-ip",
            value_parser = ["fake-ip", "redir-host"]
        )]
        dns_mode: String,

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

        /// Also serve the web frontend on this port (default: 7695)
        #[arg(long, num_args = 0..=1, default_missing_value = "7695")]
        with_frontend: Option<u16>,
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
            rule,
            final_policy,
            inline_rules,
            mrs_rules,
            group,
            port,
            dns_mode,
            output,
            cache_dir,
            cache_ttl,
        } => {
            let cache_dir = cache_dir.unwrap_or_else(FileCache::default_dir);
            let cache = Arc::new(FileCache::new(
                cache_dir,
                Duration::from_secs(cache_ttl),
                crate::cache::DEFAULT_MAX_CACHE_BYTES,
            )?);
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()?;
            let service = ConversionService::new(client, cache);

            let _target = match target.as_str() {
                "clash" | "mihomo" => OutputTarget::Clash,
                _ => {
                    eprintln!("error: unsupported target: {target}");
                    std::process::exit(1);
                }
            };

            // Parse rule sources
            let rule_sets: Vec<RuleSetSource> = rule
                .iter()
                .map(|entry| {
                    let (source, policy) = if let Some((s, p)) = entry.split_once('>') {
                        (s.trim().to_string(), p.trim().to_string())
                    } else {
                        (entry.trim().to_string(), "Proxy".to_string())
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

            // Parse proxy groups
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
                group
                    .iter()
                    .filter_map(|entry| {
                        let (name, gtype) = entry.split_once(':')?;
                        let group_type = match gtype.trim() {
                            "select" => ProxyGroupType::Select,
                            "url-test" => ProxyGroupType::UrlTest,
                            "fallback" => ProxyGroupType::Fallback,
                            "load-balance" => ProxyGroupType::LoadBalance,
                            _ => {
                                eprintln!("warning: unknown group type: {gtype}");
                                return None;
                            }
                        };
                        Some(ProxyGroupConfig {
                            name: name.trim().to_string(),
                            group_type: group_type.clone(),
                            filter: None,
                            extra_proxies: if matches!(group_type, ProxyGroupType::Select) {
                                vec!["DIRECT".into()]
                            } else {
                                Vec::new()
                            },
                            url: if !matches!(group_type, ProxyGroupType::Select) {
                                Some("http://www.gstatic.com/generate_204".into())
                            } else {
                                None
                            },
                            interval: if !matches!(group_type, ProxyGroupType::Select) {
                                Some(300)
                            } else {
                                None
                            },
                            tolerance: None,
                            policy_only: false,
                        })
                    })
                    .collect()
            };

            let request = ConversionRequest {
                target: _target,
                subscriptions: sub,
                proxy_groups,
                rule_sets,
                final_policy,
                clash_options: ClashOptions {
                    mixed_port: port,
                    mrs_rule_providers: mrs_rules,
                    dns: Some(DnsConfig {
                        enhanced_mode: dns_mode
                            .parse::<DnsMode>()
                            .expect("clap validates DNS mode"),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            };

            let output_data = service.convert(request).await?;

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
            with_frontend,
        } => {
            if let Some(port) = with_frontend {
                let frontend_addr = format!("0.0.0.0:{port}");
                tokio::spawn(crate::http::serve_frontend(frontend_addr));
                eprintln!("frontend: http://127.0.0.1:{port}");
            }
            crate::http::serve(&listen, cache_dir, cache_ttl).await?;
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
