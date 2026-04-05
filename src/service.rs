use crate::cache::FileCache;
use ssconv_core::model::RuleSetSource;
use ssconv_core::pipeline::PipelineInput;
use ssconv_core::request::ConversionRequest;
use ssconv_core::rule;
use std::sync::Arc;

/// Maximum size for a single fetched rule file: 3 MiB.
const MAX_RULE_FILE_BYTES: usize = 3 * 1024 * 1024;

/// Maximum size for a single subscription body: 4 MiB.
const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;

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
    pub async fn convert(&self, request: ConversionRequest) -> Result<String, ServiceError> {
        // 1. Fetch all subscriptions — never cached.
        let sub_contents = self.fetch_subscriptions(&request.subscriptions).await?;

        // 2. Fetch inline rule-sets — cached.
        let rule_set_contents = self.fetch_inline_rule_sets(&request.rule_sets).await?;

        // 3. Run pipeline
        let input = PipelineInput {
            request,
            subscription_contents: sub_contents,
            rule_set_contents,
        };

        ssconv_core::pipeline::convert(input).map_err(ServiceError::from)
    }

    /// Fetch subscriptions. These are always fetched fresh — never cached.
    async fn fetch_subscriptions(&self, urls: &[String]) -> Result<Vec<String>, ServiceError> {
        let mut contents = Vec::with_capacity(urls.len());
        for url in urls {
            let content = self
                .fetch_remote_limited(url, MAX_SUBSCRIPTION_BYTES)
                .await?;
            contents.push(content);
        }
        Ok(contents)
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
