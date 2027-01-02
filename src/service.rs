use crate::cache::FileCache;
use futures_util::{StreamExt, TryStreamExt, stream};
use ssconv_core::error::SsconvError;
use ssconv_core::model::RuleSetSource;
use ssconv_core::parser;
use ssconv_core::pipeline::PipelineInput;
use ssconv_core::request::{ConversionRequest, OutputTarget};
use ssconv_core::rule::{self, RuleSetFetch};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Maximum size for a single fetched rule file: 3 MiB.
const MAX_RULE_FILE_BYTES: usize = 3 * 1024 * 1024;

/// Maximum size for a preset fetched for a JSON target: 8 MiB (`geoip:us` has 4.5 MB).
const MAX_PRESET_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum size of all rule files of one conversion to a JSON target: 64 MiB.
/// This only limits how much text is fetched and held. Parsed rules take many times more
/// memory than their text; the core limits their number.
const MAX_TOTAL_RULE_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// Rule files fetched at the same time within one conversion.
const MAX_CONCURRENT_RULE_FETCHES: usize = 8;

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
    pub content_type: &'static str,
    pub warnings: Vec<String>,
    pub upstream_headers: UpstreamHeaders,
}

/// Service layer: orchestrates fetching, caching, and core pipeline invocation.
pub struct ConversionService {
    http_client: reqwest::Client,
    cache: Arc<FileCache>,
    pub(crate) allow_private_ips: bool,
}

/// Lets the HTTP layer map client errors (400) separately from upstream/network
/// failures (502) and internal errors (500).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    BadRequest,
    BadGateway,
    Internal,
}

#[derive(Debug)]
pub struct ServiceError {
    pub kind: ErrorKind,
    /// For whoever made the request
    pub message: String,
    /// For whoever has only a short link: says nothing about what the request contains
    pub public_message: String,
}

impl ServiceError {
    /// An error whose text is the same for everyone, so it must not quote the request.
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            kind,
            public_message: message.clone(),
            message,
        }
    }

    fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BadRequest, message)
    }

    fn bad_gateway(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::BadGateway, message)
    }

    /// Say what could not be fetched, for the two audiences.
    fn about(self, subject: &str, public_subject: &str) -> Self {
        Self {
            kind: self.kind,
            message: format!("{subject} cannot be fetched: {}", self.message),
            public_message: format!(
                "{public_subject} cannot be fetched: {}",
                self.public_message
            ),
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ServiceError {}

impl From<SsconvError> for ServiceError {
    fn from(e: SsconvError) -> Self {
        let (kind, public_message) = match &e {
            SsconvError::InvalidSubscription(_) | SsconvError::InvalidProxyLink(_) => (
                ErrorKind::BadRequest,
                "the subscriptions have no nodes this client can use",
            ),
            SsconvError::InvalidRequest(_)
            | SsconvError::InvalidRule(_)
            | SsconvError::Encoding(_) => (
                ErrorKind::BadRequest,
                "the stored request does not work for this client",
            ),
            SsconvError::Generator(_) => (ErrorKind::Internal, "internal conversion error"),
        };
        Self {
            kind,
            message: e.to_string(),
            public_message: public_message.into(),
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

    /// Everything that can be checked without network access.
    pub fn check(&self, request: &ConversionRequest) -> Result<(), ServiceError> {
        request.validate_tailscale()?;
        for rs in &request.rule_sets {
            rule::validate_rule_source(rs)?;
        }
        for (index, url) in request.subscriptions.iter().enumerate() {
            if !is_inline_node(url) {
                parse_fetch_url(url, self.allow_private_ips)
                    .map_err(|e| about_subscription(e, index))?;
            }
        }
        for (index, fetch) in rule::rule_sets_to_fetch(request)?.iter().enumerate() {
            parse_fetch_url(&fetch.url, self.allow_private_ips)
                .map_err(|e| about_rule_set(e, fetch, index))?;
        }
        Ok(())
    }

    /// Execute a full conversion: validate → fetch → parse → compile → generate.
    pub async fn convert(&self, request: ConversionRequest) -> Result<ConvertOutput, ServiceError> {
        self.check(&request)?;

        // Subscriptions are never cached, rule sets are.
        let (subscription_contents, upstream_headers) =
            self.fetch_subscriptions(&request.subscriptions).await?;
        let rule_set_contents = self.fetch_rule_sets(&request).await?;

        let content_type = request.target.content_type();
        let generated = ssconv_core::pipeline::convert_with_warnings(PipelineInput {
            request,
            subscription_contents,
            rule_set_contents,
        })?;
        Ok(ConvertOutput {
            body: generated.body,
            content_type,
            warnings: generated.warnings,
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
        for (index, url) in urls.iter().enumerate() {
            if is_inline_node(url) {
                contents.push(url.to_string());
                continue;
            }
            tracing::info!("fetching subscription {} from {}", index + 1, host_of(url));
            let (content, headers) = self
                .fetch_subscription(url)
                .await
                .map_err(|e| about_subscription(e, index))?;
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
        let resp = self.send_validated_request(url).await?;
        // Capture upstream headers before consuming the body.
        let upstream = extract_upstream_headers(&resp);
        let content = read_body_limited(resp, MAX_SUBSCRIPTION_BYTES).await?;
        Ok((content, upstream))
    }

    /// Fetch the rule sets this request and target need, in order.
    async fn fetch_rule_sets(
        &self,
        request: &ConversionRequest,
    ) -> Result<Vec<(RuleSetSource, String)>, ServiceError> {
        let clash = request.target == OutputTarget::Clash;
        let fetches = rule::rule_sets_to_fetch(request)?;
        let pending: Vec<_> = fetches
            .iter()
            .enumerate()
            .map(|(index, fetch)| self.fetch_rule_set(fetch, index, clash))
            .collect();
        let mut pending = stream::iter(pending).buffered(MAX_CONCURRENT_RULE_FETCHES);

        let mut results = Vec::with_capacity(fetches.len());
        let mut total = 0;
        while let Some(content) = pending.try_next().await? {
            total += content.len();
            if !clash && total > MAX_TOTAL_RULE_TEXT_BYTES {
                return Err(ServiceError::bad_request(format!(
                    "the rule sets are too large together (> {MAX_TOTAL_RULE_TEXT_BYTES} bytes)"
                )));
            }
            results.push((fetches[results.len()].rule_set.clone(), content));
        }
        Ok(results)
    }

    /// Fetch one rule file, with cache and stale fallback.
    async fn fetch_rule_set(
        &self,
        fetch: &RuleSetFetch<'_>,
        index: usize,
        clash: bool,
    ) -> Result<String, ServiceError> {
        let max_bytes = if fetch.preset && !clash {
            MAX_PRESET_FILE_BYTES
        } else {
            MAX_RULE_FILE_BYTES
        };
        let name = rule_set_name(fetch);
        match self
            .fetch_rule_with_cache(&fetch.url, &name, max_bytes)
            .await
        {
            // Never mask client-input/SSRF errors with stale cache.
            Err(e) if e.kind == ErrorKind::BadGateway => match self.cache.get_stale(&fetch.url) {
                Some(stale) => {
                    tracing::warn!("rule set {name}: {e}; using stale cache");
                    Ok(stale.content)
                }
                None => Err(about_rule_set(e, fetch, index)),
            },
            result => result.map_err(|e| about_rule_set(e, fetch, index)),
        }
    }

    async fn fetch_rule_with_cache(
        &self,
        url: &str,
        name: &str,
        max_bytes: usize,
    ) -> Result<String, ServiceError> {
        // Always validate URL before checking cache so SSRF-blocked URLs are rejected immediately.
        validate_fetch_url(url, self.allow_private_ips).await?;

        if let Some(entry) = self.cache.get(url) {
            tracing::debug!("rule set {name}: cache hit");
            return Ok(entry.content);
        }

        tracing::info!("fetching rule set {name}");
        let content = self.fetch_remote_limited(url, max_bytes).await?;
        if let Err(e) = self.cache.set(url, &content) {
            tracing::warn!("rule set {name}: not cached: {e}");
        }
        Ok(content)
    }

    /// Fetch a URL with SSRF checks and streaming size cap.
    /// Rejects responses that exceed `max_bytes` before buffering the full body.
    async fn fetch_remote_limited(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<String, ServiceError> {
        read_body_limited(self.send_validated_request(url).await?, max_bytes).await
    }

    /// Perform an HTTP GET with manual redirect following so every hop (and the
    /// actual connected peer IP) is validated against SSRF rules.
    /// Anything but a success status is an error.
    async fn send_validated_request(
        &self,
        raw_url: &str,
    ) -> Result<reqwest::Response, ServiceError> {
        let mut current_url = validate_fetch_url(raw_url, self.allow_private_ips).await?;

        for _ in 0..=MAX_REDIRECTS {
            let resp = self
                .http_client
                .get(current_url.clone())
                .header("User-Agent", concat!("ssconv/", env!("CARGO_PKG_VERSION")))
                .send()
                .await
                .map_err(|e| transfer_error(&e))?;

            // Defense in depth against DNS rebinding or a client constructed without Policy::none().
            if !self.allow_private_ips {
                if let Some(remote) = resp.remote_addr()
                    && is_blocked_ip(remote.ip())
                {
                    return Err(non_public_address());
                }
                if resp.url() != &current_url {
                    validate_fetch_url(resp.url().as_str(), false).await?;
                }
            }

            if resp.status().is_redirection() {
                let next_url = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|location| current_url.join(location).ok())
                    .ok_or_else(|| {
                        ServiceError::bad_gateway("upstream sent a redirect without a valid target")
                    })?;
                current_url = validate_fetch_url(next_url.as_str(), self.allow_private_ips).await?;
                continue;
            }

            if !resp.status().is_success() {
                return Err(ServiceError::bad_gateway(format!(
                    "upstream returned HTTP {}",
                    resp.status()
                )));
            }
            return Ok(resp);
        }

        Err(ServiceError::bad_gateway(format!(
            "too many redirects (>{MAX_REDIRECTS})"
        )))
    }
}

// Errors and log lines name a subscription by its number and a rule set by its preset
// name or host: everything else in a URL can be a secret.

fn about_subscription(e: ServiceError, index: usize) -> ServiceError {
    let subject = format!("subscription {}", index + 1);
    e.about(&subject, &subject)
}

fn about_rule_set(e: ServiceError, fetch: &RuleSetFetch<'_>, index: usize) -> ServiceError {
    e.about(
        &format!("rule set {}", rule_set_name(fetch)),
        &format!("rule set {}", index + 1),
    )
}

fn rule_set_name(fetch: &RuleSetFetch<'_>) -> String {
    if fetch.preset {
        fetch.rule_set.source.clone()
    } else {
        format!("from {}", host_of(&fetch.url))
    }
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(String::from))
        .unwrap_or_else(|| "an invalid URL".into())
}

/// reqwest's own messages contain the URL.
fn transfer_error(e: &reqwest::Error) -> ServiceError {
    ServiceError::bad_gateway(if e.is_timeout() {
        "the request timed out"
    } else if e.is_connect() {
        "the connection failed"
    } else {
        "the transfer failed"
    })
}

fn non_public_address() -> ServiceError {
    ServiceError::bad_request("non-public addresses are not allowed")
}

/// Read an HTTP response body incrementally via `chunk()`, aborting before
/// buffering if the payload exceeds `max_bytes`.
async fn read_body_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, ServiceError> {
    let too_large =
        || ServiceError::bad_gateway(format!("the response is too large (> {max_bytes} bytes)"));
    let announced = resp.content_length().unwrap_or(0);
    if announced > max_bytes as u64 {
        return Err(too_large());
    }

    let mut buf = Vec::with_capacity((announced as usize).min(64 * 1024));
    while let Some(chunk) = resp.chunk().await.map_err(|e| transfer_error(&e))? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(too_large());
        }
        buf.extend_from_slice(&chunk);
    }

    String::from_utf8(buf).map_err(|_| ServiceError::bad_gateway("the response is not valid UTF-8"))
}

/// Whether a subscription entry is a node link rather than a URL to fetch.
/// http(s):// URLs (including those with basic auth) are never node links.
fn is_inline_node(entry: &str) -> bool {
    let lower = entry.trim().to_ascii_lowercase();
    !lower.starts_with("http://")
        && !lower.starts_with("https://")
        && parser::parse_proxy_link(entry).is_ok()
}

/// Parse a fetch URL and check its scheme and host, as far as that works without DNS.
fn parse_fetch_url(raw_url: &str, allow_private_ips: bool) -> Result<reqwest::Url, ServiceError> {
    let url = reqwest::Url::parse(raw_url)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
        .ok_or_else(|| ServiceError::bad_request("it is not a valid http or https URL"))?;
    if allow_private_ips {
        return Ok(url);
    }

    let host = bare_host(&url);
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok_and(is_blocked_ip)
        || normalized == "localhost"
        || [".localhost", ".local", ".internal"]
            .iter()
            .any(|suffix| normalized.ends_with(suffix))
    {
        return Err(non_public_address());
    }
    Ok(url)
}

/// The host without the brackets of an IPv6 address.
fn bare_host(url: &reqwest::Url) -> &str {
    let host = url.host_str().unwrap_or_default();
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// Validate a fetch URL's scheme, host, and resolved IP addresses.
async fn validate_fetch_url(
    raw_url: &str,
    allow_private_ips: bool,
) -> Result<reqwest::Url, ServiceError> {
    let url = parse_fetch_url(raw_url, allow_private_ips)?;
    let host = bare_host(&url);
    if allow_private_ips || host.parse::<IpAddr>().is_ok() {
        return Ok(url);
    }

    let port = url.port_or_known_default().unwrap_or(80);
    let unresolved = || ServiceError::bad_gateway("DNS resolution failed");
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| unresolved())?
        .peekable();
    if addrs.peek().is_none() {
        return Err(unresolved());
    }
    if addrs.any(|addr| is_blocked_ip(addr.ip())) {
        return Err(non_public_address());
    }
    drop(addrs);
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
        assert!(err.kind == ErrorKind::BadGateway, "got {err:?}");

        request.tailscale_outbounds = vec![TailscaleOutboundConfig {
            state_dir: Some("../foo".into()),
            ..Default::default()
        }];
        let err = service.convert(request).await.err().unwrap();
        assert!(err.kind == ErrorKind::BadRequest, "got {err:?}");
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
                err.kind == ErrorKind::BadRequest,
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
        assert!(err.kind == ErrorKind::BadGateway);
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
        assert!(err.kind == ErrorKind::BadRequest);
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
        assert!(err.kind == ErrorKind::BadGateway);
        assert!(err.to_string().contains("too many redirects"));
    }

    /// A server that answers every path with that path, `/fail...` with an error,
    /// and counts how many requests it has open at once.
    async fn spawn_echo() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let peak = Arc::new(AtomicUsize::new(0));
        let open = Arc::new(AtomicUsize::new(0));
        let seen = peak.clone();
        let app = axum::Router::new().fallback(async move |uri: axum::http::Uri| {
            // Only numbered files count: a late request of another test can end up at a reused port.
            if let Ok(n) = uri.path()[1..].parse::<u64>() {
                let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                // Earlier files take longer, so the order of arrival is not the requested one.
                tokio::time::sleep(Duration::from_millis(60 - 2 * n.min(25))).await;
                open.fetch_sub(1, Ordering::SeqCst);
            }
            if uri.path().starts_with("/fail") {
                Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
            } else {
                Ok(uri.path().to_string())
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        (addr, seen)
    }

    fn rule_request(urls: impl IntoIterator<Item = String>) -> ConversionRequest {
        ConversionRequest {
            rule_sets: urls
                .into_iter()
                .map(|source| RuleSetSource {
                    source,
                    policy: "Proxy".into(),
                    behavior: ssconv_core::model::RuleBehavior::Classical,
                    inline: true,
                })
                .collect(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn rule_sets_are_fetched_in_parallel_and_returned_in_order() {
        let (addr, peak) = spawn_echo().await;
        let (service, _tmp) = test_service(true);
        let request = rule_request((0..20).map(|n| format!("http://{addr}/{n}")));
        let fetched = service.fetch_rule_sets(&request).await.unwrap();
        assert_eq!(fetched.len(), 20);
        for (n, (rule_set, content)) in fetched.iter().enumerate() {
            assert_eq!(rule_set.source, format!("http://{addr}/{n}"));
            assert_eq!(*content, format!("/{n}"));
        }
        let peak = peak.load(std::sync::atomic::Ordering::SeqCst);
        assert!(peak > 1 && peak <= MAX_CONCURRENT_RULE_FETCHES, "{peak}");
    }

    #[tokio::test]
    async fn stale_rules_replace_failed_fetches_but_not_refused_ones() {
        let (addr, _) = spawn_echo().await;
        let tmp = tempfile::tempdir().unwrap();
        let url = format!("http://{addr}/fail-secret");
        let request = rule_request([url.clone()]);
        // Everything in this cache has expired.
        let service = |allow_private_ips| {
            let cache = FileCache::new(tmp.path().into(), Duration::ZERO, DEFAULT_MAX_CACHE_BYTES);
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let cache = Arc::new(cache.unwrap());
            ConversionService::with_allow_private_ips(client, cache, allow_private_ips)
        };
        let err = service(true).fetch_rule_sets(&request).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::BadGateway);
        assert_eq!(
            err.message,
            "rule set from 127.0.0.1 cannot be fetched: upstream returned HTTP 500 Internal Server Error"
        );
        assert_eq!(
            err.public_message,
            "rule set 1 cannot be fetched: upstream returned HTTP 500 Internal Server Error"
        );

        service(true).cache.set(&url, "old").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        let fetched = service(true).fetch_rule_sets(&request).await.unwrap();
        assert_eq!(fetched[0].1, "old");
        let err = service(false).fetch_rule_sets(&request).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::BadRequest);
    }

    #[tokio::test]
    async fn rule_sets_for_json_targets_have_a_total_limit() {
        let (service, _tmp) = test_service(true);
        let content = "x".repeat(MAX_PRESET_FILE_BYTES);
        let mut request = rule_request((0..9).map(|n| format!("http://127.0.0.1:1/{n}.list")));
        for rule_set in &request.rule_sets {
            service.cache.set(&rule_set.source, &content).unwrap();
        }
        assert_eq!(service.fetch_rule_sets(&request).await.unwrap().len(), 9);
        request.target = OutputTarget::V2ray;
        let err = service.fetch_rule_sets(&request).await.unwrap_err();
        assert!(err.message.contains("too large together"), "{err}");
    }
}
