use crate::cache::FileCache;
use ssconv_core::error::SsconvError;
use ssconv_core::model::RuleSetSource;
use ssconv_core::parser;
use ssconv_core::pipeline::PipelineInput;
use ssconv_core::request::ConversionRequest;
use ssconv_core::rule;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Maximum size for a single fetched rule file: 3 MiB.
const MAX_RULE_FILE_BYTES: usize = 3 * 1024 * 1024;

/// Maximum size for a single subscription body: 4 MiB.
const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;

/// Maximum HTTP redirects to follow per request (each hop is SSRF-validated).
const MAX_REDIRECTS: usize = 5;

/// Subscription-related headers captured from upstream for forwarding.
/// Merge policy: first upstream response providing each header wins.
#[derive(Debug, Default, Clone)]
pub struct UpstreamHeaders {
    pub content_disposition: Option<String>,
    pub profile_update_interval: Option<String>,
    pub subscription_userinfo: Option<String>,
    pub profile_web_page_url: Option<String>,
}

impl UpstreamHeaders {
    fn merge_first_wins(&mut self, other: &UpstreamHeaders) {
        if self.content_disposition.is_none() {
            self.content_disposition
                .clone_from(&other.content_disposition);
        }
        if self.profile_update_interval.is_none() {
            self.profile_update_interval
                .clone_from(&other.profile_update_interval);
        }
        if self.subscription_userinfo.is_none() {
            self.subscription_userinfo
                .clone_from(&other.subscription_userinfo);
        }
        if self.profile_web_page_url.is_none() {
            self.profile_web_page_url
                .clone_from(&other.profile_web_page_url);
        }
    }
}

/// Result of a full conversion: generated config body + upstream headers.
pub struct ConvertOutput {
    pub body: String,
    pub upstream_headers: UpstreamHeaders,
}

/// Service layer: orchestrates fetching, caching, and core pipeline invocation.
pub struct ConversionService {
    http_client: reqwest::Client,
    cache: Arc<FileCache>,
    allow_private_ips: bool,
}

/// Structured service errors so the HTTP layer can map client errors (400)
/// separately from upstream/network failures (502) and internal errors (500).
#[derive(Debug)]
pub enum ServiceError {
    BadRequest(String),
    BadGateway(String),
    Internal(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::BadRequest(msg)
            | ServiceError::BadGateway(msg)
            | ServiceError::Internal(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<SsconvError> for ServiceError {
    fn from(e: SsconvError) -> Self {
        match e {
            SsconvError::InvalidRequest(_)
            | SsconvError::InvalidRule(_)
            | SsconvError::InvalidSubscription(_)
            | SsconvError::InvalidProxyLink(_)
            | SsconvError::Encoding(_)
            | SsconvError::Parse(_) => ServiceError::BadRequest(e.to_string()),
            SsconvError::RuleFetchFailed { .. } | SsconvError::RuleCacheMiss(_) => {
                ServiceError::BadGateway(e.to_string())
            }
            SsconvError::Generator(_) => ServiceError::Internal(e.to_string()),
        }
    }
}

impl ConversionService {
    /// Create a service with configurable private-IP policy.
    /// HTTP servers default to `allow_private_ips = false` (SSRF protection enabled);
    /// CLI conversions and explicitly opted-in servers may set `true`.
    pub fn with_allow_private_ips(
        http_client: reqwest::Client,
        cache: Arc<FileCache>,
        allow_private_ips: bool,
    ) -> Self {
        Self {
            http_client,
            cache,
            allow_private_ips,
        }
    }

    /// Execute a full conversion: validate → fetch → parse → compile → generate.
    pub async fn convert(&self, request: ConversionRequest) -> Result<ConvertOutput, ServiceError> {
        // 0. Validate Tailscale outbounds and rule sources upfront before performing any
        // network requests.
        request.validate_tailscale().map_err(ServiceError::from)?;
        for rs in &request.rule_sets {
            rule::validate_rule_source(rs).map_err(ServiceError::from)?;
        }

        // 1. Fetch all subscriptions — never cached.
        let (sub_contents, upstream_headers) =
            self.fetch_subscriptions(&request.subscriptions).await?;

        // 2. Fetch inline rule-sets — cached.
        let rule_set_contents = self.fetch_inline_rule_sets(&request.rule_sets).await?;

        // 3. Run pipeline
        let input = PipelineInput {
            request,
            subscription_contents: sub_contents,
            rule_set_contents,
        };

        let body = ssconv_core::pipeline::convert(input).map_err(ServiceError::from)?;
        Ok(ConvertOutput {
            body,
            upstream_headers,
        })
    }

    /// Fetch subscriptions. These are always fetched fresh — never cached.
    /// Captures upstream headers using first-wins merge across all responses.
    async fn fetch_subscriptions(
        &self,
        urls: &[String],
    ) -> Result<(Vec<String>, UpstreamHeaders), ServiceError> {
        let mut contents = Vec::with_capacity(urls.len());
        let mut merged = UpstreamHeaders::default();
        for url in urls {
            // Never treat http(s):// subscription URLs (including those with basic auth)
            // as raw proxy links; only non-HTTP proxy schemes are accepted inline.
            if !is_http_url(url) && parser::parse_proxy_link(url).is_ok() {
                contents.push(url.to_string());
                continue;
            }
            let (content, headers) = self.fetch_subscription(url).await?;
            merged.merge_first_wins(&headers);
            contents.push(content);
        }
        Ok((contents, merged))
    }

    /// Fetch a single subscription: body + upstream headers.
    async fn fetch_subscription(
        &self,
        url: &str,
    ) -> Result<(String, UpstreamHeaders), ServiceError> {
        tracing::info!("fetching subscription: {url}");
        let resp = self.send_validated_request(url).await?;

        if !resp.status().is_success() {
            return Err(ServiceError::BadGateway(format!(
                "upstream returned HTTP {} for {url}",
                resp.status()
            )));
        }

        // Capture upstream headers before consuming the body.
        let upstream = extract_upstream_headers(&resp);
        let content = read_body_limited(resp, MAX_SUBSCRIPTION_BYTES, url).await?;
        Ok((content, upstream))
    }

    /// Fetch inline rule-sets with cache + stale fallback + size enforcement.
    async fn fetch_inline_rule_sets(
        &self,
        rule_sets: &[RuleSetSource],
    ) -> Result<Vec<(RuleSetSource, String)>, ServiceError> {
        let mut results = Vec::new();
        for rs in rule_sets {
            if !rs.inline {
                continue; // rule-providers are handled by the generator
            }
            let (url, _behavior) = rule::resolve_rule_source(rs);
            match self.fetch_rule_with_cache(&url).await {
                Ok(content) => results.push((rs.clone(), content)),
                Err(ServiceError::BadRequest(msg)) => {
                    // Never mask client-input/SSRF errors with stale cache.
                    return Err(ServiceError::BadRequest(msg));
                }
                Err(e) => {
                    // Try stale cache as fallback for transient upstream errors
                    if let Some(stale) = self.cache.get_stale(&url) {
                        tracing::warn!(
                            "rule fetch failed for {}, using stale cache: {e}",
                            rs.source
                        );
                        results.push((rs.clone(), stale.content));
                    } else {
                        return Err(ServiceError::BadGateway(format!(
                            "rule fetch failed for {} with no cache fallback: {e}",
                            rs.source
                        )));
                    }
                }
            }
        }
        Ok(results)
    }

    /// Fetch a rule file with cache. Enforces SSRF protection and streaming size limit.
    async fn fetch_rule_with_cache(&self, url: &str) -> Result<String, ServiceError> {
        // Always validate URL before checking cache so SSRF-blocked URLs are rejected immediately.
        let _ = validate_fetch_url(url, self.allow_private_ips).await?;

        if let Some(entry) = self.cache.get(url) {
            tracing::debug!("cache hit: {url}");
            return Ok(entry.content);
        }

        match self.fetch_remote_limited(url, MAX_RULE_FILE_BYTES).await {
            Ok(content) => {
                if let Err(e) = self.cache.set(url, &content) {
                    tracing::warn!("failed to cache {url}: {e}");
                }
                Ok(content)
            }
            Err(ServiceError::BadRequest(msg)) => Err(ServiceError::BadRequest(msg)),
            Err(e) => {
                if let Some(stale) = self.cache.get_stale(url) {
                    tracing::warn!("fetch failed for {url}, using stale cache: {e}");
                    Ok(stale.content)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Fetch a URL with SSRF checks and streaming size cap.
    /// Rejects responses that exceed `max_bytes` before buffering the full body.
    async fn fetch_remote_limited(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<String, ServiceError> {
        tracing::info!("fetching: {url}");
        let resp = self.send_validated_request(url).await?;

        if !resp.status().is_success() {
            return Err(ServiceError::BadGateway(format!(
                "upstream returned HTTP {} for {url}",
                resp.status()
            )));
        }

        read_body_limited(resp, max_bytes, url).await
    }

    /// Perform an HTTP GET with manual redirect following so every hop (and the
    /// actual connected peer IP) is validated against SSRF rules.
    async fn send_validated_request(
        &self,
        raw_url: &str,
    ) -> Result<reqwest::Response, ServiceError> {
        let mut current_url = validate_fetch_url(raw_url, self.allow_private_ips).await?;

        for redirect_count in 0..=MAX_REDIRECTS {
            let resp = self
                .http_client
                .get(current_url.clone())
                .header("User-Agent", concat!("ssconv/", env!("CARGO_PKG_VERSION")))
                .send()
                .await
                .map_err(|e| {
                    ServiceError::BadGateway(format!("http request failed for {current_url}: {e}"))
                })?;

            // Defense in depth against DNS rebinding or a client constructed without Policy::none().
            if !self.allow_private_ips {
                if let Some(remote) = resp.remote_addr()
                    && is_blocked_ip(remote.ip())
                {
                    return Err(ServiceError::BadRequest(format!(
                        "refusing connection to non-public address: {}",
                        remote.ip()
                    )));
                }
                if resp.url() != &current_url {
                    let _ = validate_fetch_url(resp.url().as_str(), false).await?;
                }
            }

            if resp.status().is_redirection() {
                if redirect_count == MAX_REDIRECTS {
                    return Err(ServiceError::BadGateway(format!(
                        "too many redirects (>{MAX_REDIRECTS}) for {raw_url}"
                    )));
                }
                let Some(location) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    return Err(ServiceError::BadGateway(format!(
                        "redirect response missing Location header for {current_url}"
                    )));
                };
                let next_url = current_url.join(location).map_err(|e| {
                    ServiceError::BadGateway(format!(
                        "invalid redirect Location '{location}' from {current_url}: {e}"
                    ))
                })?;
                current_url = validate_fetch_url(next_url.as_str(), self.allow_private_ips).await?;
                continue;
            }

            return Ok(resp);
        }

        Err(ServiceError::BadGateway(format!(
            "too many redirects for {raw_url}"
        )))
    }
}

/// Read an HTTP response body incrementally via `chunk()`, aborting before
/// buffering if the payload exceeds `max_bytes`.
async fn read_body_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
    url: &str,
) -> Result<String, ServiceError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ServiceError::BadGateway(format!(
            "response too large ({len} bytes > {max_bytes} bytes): {url}"
        )));
    }

    let initial_cap = resp
        .content_length()
        .map(|len| (len as usize).min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ServiceError::BadGateway(format!("reading response body from {url}: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ServiceError::BadGateway(format!(
                "response too large (> {max_bytes} bytes): {url}"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    String::from_utf8(buf).map_err(|e| {
        ServiceError::BadGateway(format!("response is not valid UTF-8 from {url}: {e}"))
    })
}

fn is_http_url(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Validate a fetch URL's scheme, host, and resolved IP addresses.
pub(crate) async fn validate_fetch_url(
    raw_url: &str,
    allow_private_ips: bool,
) -> Result<reqwest::Url, ServiceError> {
    let url = reqwest::Url::parse(raw_url)
        .map_err(|e| ServiceError::BadRequest(format!("invalid URL '{raw_url}': {e}")))?;

    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(ServiceError::BadRequest(format!(
                "unsupported URL scheme '{scheme}': only http and https are allowed"
            )));
        }
    }

    let Some(host_str) = url.host_str() else {
        return Err(ServiceError::BadRequest(format!(
            "URL missing host: '{raw_url}'"
        )));
    };

    if allow_private_ips {
        return Ok(url);
    }

    let trimmed_host = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);

    if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(ServiceError::BadRequest(format!(
                "refusing to fetch from non-public IP address: {ip}"
            )));
        }
        return Ok(url);
    }

    let domain = trimmed_host;
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
    {
        return Err(ServiceError::BadRequest(format!(
            "refusing to fetch from local/internal hostname: {domain}"
        )));
    }

    let port = url.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((domain, port)).await.map_err(|e| {
        ServiceError::BadGateway(format!("DNS resolution failed for {domain}: {e}"))
    })?;

    let mut resolved_any = false;
    for addr in addrs {
        resolved_any = true;
        if is_blocked_ip(addr.ip()) {
            return Err(ServiceError::BadRequest(format!(
                "refusing to fetch '{domain}': resolves to non-public IP {}",
                addr.ip()
            )));
        }
    }
    if !resolved_any {
        return Err(ServiceError::BadGateway(format!(
            "DNS resolution returned no addresses for {domain}"
        )));
    }

    Ok(url)
}

/// Returns true if the IP address is loopback, private, link-local, metadata,
/// multicast, documentation, CGNAT, or otherwise non-globally-routable.
pub(crate) fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 ("this network")
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 (CGNAT / shared)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol)
        || (o[0] == 198 && (o[1] & 0b1111_1110) == 18) // 198.18.0.0/15 (benchmarking)
        || o[0] >= 240 // 240.0.0.0/4 (reserved)
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d)
    if segs[0..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0; 4] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (segs[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32 documentation
        || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001) // 64:ff9b:1::/48 local NAT64
}

/// Extract subscription-related headers from an upstream response.
fn extract_upstream_headers(resp: &reqwest::Response) -> UpstreamHeaders {
    let h = resp.headers();
    let get = |name: &str| -> Option<String> {
        h.get(name).and_then(|v| v.to_str().ok()).map(String::from)
    };
    UpstreamHeaders {
        content_disposition: get("content-disposition"),
        profile_update_interval: get("profile-update-interval"),
        subscription_userinfo: get("subscription-userinfo"),
        profile_web_page_url: get("profile-web-page-url"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::DEFAULT_MAX_CACHE_BYTES;
    use ssconv_core::model::TailscaleOutboundConfig;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_service(allow_private_ips: bool) -> (ConversionService, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(
            tmp.path().to_path_buf(),
            Duration::from_secs(3600),
            DEFAULT_MAX_CACHE_BYTES,
        )
        .unwrap();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        (
            ConversionService::with_allow_private_ips(client, Arc::new(cache), allow_private_ips),
            tmp,
        )
    }

    #[tokio::test]
    async fn fetch_subscriptions_uses_raw_proxy_links_as_content() {
        let (service, _tmp) = test_service(false);
        let raw = "hysteria2://hy2.example.com:20000-50000/?hop-interval=30&password=secret";

        let (contents, headers) = service
            .fetch_subscriptions(&[raw.to_string()])
            .await
            .unwrap();

        assert_eq!(contents, vec![raw.to_string()]);
        assert!(headers.content_disposition.is_none());
        assert!(headers.profile_update_interval.is_none());
        assert!(headers.subscription_userinfo.is_none());
        assert!(headers.profile_web_page_url.is_none());
    }

    #[tokio::test]
    async fn invalid_tailscale_outbound_is_rejected_before_any_fetch() {
        let (service, _tmp) = test_service(true);
        // Nothing listens here, so any fetch attempt ends in BadGateway.
        let mut request = ConversionRequest {
            subscriptions: vec!["http://127.0.0.1:1/sub".into()],
            ..Default::default()
        };
        let err = service.convert(request.clone()).await.err().unwrap();
        assert!(matches!(err, ServiceError::BadGateway(_)), "got {err:?}");

        request.tailscale_outbounds = vec![TailscaleOutboundConfig {
            state_dir: Some("../foo".into()),
            ..Default::default()
        }];
        let err = service.convert(request).await.err().unwrap();
        assert!(matches!(err, ServiceError::BadRequest(_)), "got {err:?}");
        assert!(err.to_string().contains("state_dir"), "got {err}");
    }

    #[tokio::test]
    async fn ssrf_blocks_private_loopback_and_metadata_urls() {
        for blocked in [
            "http://127.0.0.1/sub",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/sub",
            "http://172.16.0.1/sub",
            "http://192.168.1.1/sub",
            "http://100.64.0.1/sub",
            "http://[::1]/sub",
            "http://[::ffff:127.0.0.1]/sub",
            "http://localhost:8080/sub",
            "http://foo.localhost/sub",
            "file:///etc/passwd",
        ] {
            let err = validate_fetch_url(blocked, false)
                .await
                .expect_err(&format!("expected {blocked} to be blocked"));
            assert!(
                matches!(err, ServiceError::BadRequest(_)),
                "expected BadRequest for {blocked}, got {err:?}"
            );
        }
    }

    #[test]
    fn public_ips_are_allowed() {
        assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_blocked_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }

    #[tokio::test]
    async fn fetch_subscriptions_fetches_http_basic_auth_url_instead_of_proxy_link() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#FromAuthSub\n";

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = socket.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nProfile-Update-Interval: 24\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let (service, _tmp) = test_service(true);
        let sub_url = format!("http://user:pass@{addr}/");
        let (contents, headers) = service.fetch_subscriptions(&[sub_url]).await.unwrap();
        server.await.unwrap();

        assert_eq!(contents, vec![body.to_string()]);
        assert_eq!(headers.profile_update_interval.as_deref(), Some("24"));
    }

    #[tokio::test]
    async fn streaming_limit_rejects_oversized_chunked_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = socket.read(&mut req_buf).await;
            let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = socket.write_all(header.as_bytes()).await;
            let chunk_data = vec![b'a'; 1024];
            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
            // Stream up to 50 KiB; client cap is 4 KiB so it must abort early.
            for _ in 0..50 {
                if socket.write_all(chunk_hdr.as_bytes()).await.is_err() {
                    break;
                }
                if socket.write_all(&chunk_data).await.is_err() {
                    break;
                }
                if socket.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });

        let (service, _tmp) = test_service(true);
        let url = format!("http://{addr}/huge");
        let err = service.fetch_remote_limited(&url, 4096).await.unwrap_err();
        server.abort();
        assert!(matches!(err, ServiceError::BadGateway(_)));
        assert!(err.to_string().contains("too large"));
    }

    #[tokio::test]
    async fn redirect_to_private_ip_is_blocked_when_ssrf_enabled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (service_strict, _tmp1) = test_service(false);
        let err = service_strict
            .fetch_remote_limited(&format!("http://{addr}/start"), 1024)
            .await
            .unwrap_err();
        assert!(matches!(err, ServiceError::BadRequest(_)));
        drop(listener);

        // Also test redirect cap (looping 302) with allow_private_ips=true
        let loop_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let loop_addr = loop_listener.local_addr().unwrap();
        let loop_server = tokio::spawn(async move {
            for _ in 0..=MAX_REDIRECTS {
                let Ok((mut socket, _)) = loop_listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{loop_addr}/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        let (service_local, _tmp2) = test_service(true);
        let err = service_local
            .fetch_remote_limited(&format!("http://{loop_addr}/start"), 1024)
            .await
            .unwrap_err();
        loop_server.abort();
        assert!(matches!(err, ServiceError::BadGateway(_)));
        assert!(err.to_string().contains("too many redirects"));
    }
}
