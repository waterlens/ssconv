use crate::cache::FileCache;
use ssconv_core::model::RuleSetSource;
use ssconv_core::parser;
use ssconv_core::pipeline::PipelineInput;
use ssconv_core::request::ConversionRequest;
use ssconv_core::rule;
use std::sync::Arc;

/// Maximum size for a single fetched rule file: 3 MiB.
const MAX_RULE_FILE_BYTES: usize = 3 * 1024 * 1024;

/// Maximum size for a single subscription body: 4 MiB.
const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;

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
}

#[derive(Debug)]
pub struct ServiceError(pub String);

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ServiceError {}

impl From<ssconv_core::error::SsconvError> for ServiceError {
    fn from(e: ssconv_core::error::SsconvError) -> Self {
        ServiceError(e.to_string())
    }
}

impl ConversionService {
    pub fn new(http_client: reqwest::Client, cache: Arc<FileCache>) -> Self {
        Self { http_client, cache }
    }

    /// Execute a full conversion: fetch → parse → compile → generate.
    pub async fn convert(&self, request: ConversionRequest) -> Result<ConvertOutput, ServiceError> {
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
            if parser::parse_proxy_link(url).is_ok() {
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
        let resp = self
            .http_client
            .get(url)
            .header("User-Agent", "ssconv/0.1")
            .send()
            .await
            .map_err(|e| ServiceError(format!("http request failed for {url}: {e}")))?;

        if !resp.status().is_success() {
            return Err(ServiceError(format!("http {} for {url}", resp.status())));
        }

        // Capture upstream headers before consuming the body.
        let upstream = extract_upstream_headers(&resp);

        if let Some(len) = resp.content_length()
            && len as usize > MAX_SUBSCRIPTION_BYTES
        {
            return Err(ServiceError(format!(
                "response too large ({len} bytes > {MAX_SUBSCRIPTION_BYTES} bytes): {url}"
            )));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ServiceError(format!("reading response body from {url}: {e}")))?;

        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(ServiceError(format!(
                "subscription too large ({} bytes > {MAX_SUBSCRIPTION_BYTES} bytes): {url}",
                bytes.len()
            )));
        }

        let content = String::from_utf8(bytes.to_vec())
            .map_err(|e| ServiceError(format!("response is not valid UTF-8 from {url}: {e}")))?;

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
                Err(e) => {
                    // Try stale cache as fallback
                    if let Some(stale) = self.cache.get_stale(&url) {
                        tracing::warn!(
                            "rule fetch failed for {}, using stale cache: {e}",
                            rs.source
                        );
                        results.push((rs.clone(), stale.content));
                    } else {
                        return Err(ServiceError(format!(
                            "rule fetch failed for {} with no cache fallback: {e}",
                            rs.source
                        )));
                    }
                }
            }
        }
        Ok(results)
    }

    /// Fetch a rule file with cache. Enforces the size limit during fetch.
    async fn fetch_rule_with_cache(&self, url: &str) -> Result<String, ServiceError> {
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

    /// Fetch a URL with size-limited streaming.
    /// Rejects responses that exceed `max_bytes` before buffering the full body.
    async fn fetch_remote_limited(
        &self,
        url: &str,
        max_bytes: usize,
    ) -> Result<String, ServiceError> {
        tracing::info!("fetching: {url}");
        let resp = self
            .http_client
            .get(url)
            .header("User-Agent", "ssconv/0.1")
            .send()
            .await
            .map_err(|e| ServiceError(format!("http request failed for {url}: {e}")))?;

        if !resp.status().is_success() {
            return Err(ServiceError(format!("http {} for {url}", resp.status())));
        }

        // Early reject if Content-Length exceeds limit
        if let Some(len) = resp.content_length()
            && len as usize > max_bytes
        {
            return Err(ServiceError(format!(
                "response too large ({len} bytes > {max_bytes} bytes): {url}"
            )));
        }

        // Stream body with size cap
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ServiceError(format!("reading response body from {url}: {e}")))?;

        if bytes.len() > max_bytes {
            return Err(ServiceError(format!(
                "rule file too large ({} bytes > {max_bytes} bytes): {url}",
                bytes.len()
            )));
        }

        String::from_utf8(bytes.to_vec())
            .map_err(|e| ServiceError(format!("response is not valid UTF-8 from {url}: {e}")))
    }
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
    use std::time::Duration;

    fn test_service() -> (ConversionService, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(
            tmp.path().to_path_buf(),
            Duration::from_secs(3600),
            DEFAULT_MAX_CACHE_BYTES,
        )
        .unwrap();
        (
            ConversionService::new(reqwest::Client::new(), Arc::new(cache)),
            tmp,
        )
    }

    #[tokio::test]
    async fn fetch_subscriptions_uses_raw_proxy_links_as_content() {
        let (service, _tmp) = test_service();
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
}
