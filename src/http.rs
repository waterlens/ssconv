use crate::cache::{DEFAULT_MAX_CACHE_BYTES, FileCache};
use crate::service::{ConversionService, ServiceError};
use axum::{
    Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use ssconv_core::request;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tower_http::trace::TraceLayer;

// Embedded frontend assets (compiled into the binary)
const FRONTEND_HTML: &str = include_str!("../ssconv-frontend/index.html");
const FRONTEND_RULESETS: &str = include_str!("../ssconv-frontend/rulesets.json");

/// Maximum number of concurrent conversions in HTTP serve mode.
const MAX_CONCURRENT_CONVERSIONS: usize = 2;

/// Maximum number of subscription URLs allowed per request.
const MAX_SUBSCRIPTIONS_PER_REQUEST: usize = 3;

/// Maximum number of rule sets allowed per request.
const MAX_RULE_SETS_PER_REQUEST: usize = 100;

/// Maximum number of proxy groups allowed per request (prevents O(G^2) amplification).
const MAX_PROXY_GROUPS_PER_REQUEST: usize = 50;

/// Maximum number of Tailscale outbounds allowed per request.
const MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST: usize = 10;

/// Maximum number of concurrent `/encode` requests.
const MAX_CONCURRENT_ENCODES: usize = 2;

pub(crate) struct AppState {
    service: ConversionService,
    convert_semaphore: Semaphore,
    encode_semaphore: Semaphore,
}

pub(crate) fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/convert", get(handle_convert))
        .route("/health", get(handle_health))
        .route("/encode", get(handle_encode))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .with_state(state)
}

/// Like tower-http's default span, but without the query string: it can carry Tailscale auth keys.
fn request_span<B>(req: &axum::http::Request<B>) -> tracing::Span {
    tracing::debug_span!(
        target: "tower_http::trace::make_span",
        "request",
        method = %req.method(),
        path = %req.uri().path(),
        version = ?req.version(),
    )
}

pub async fn serve(
    listen: &str,
    cache_dir: Option<PathBuf>,
    cache_ttl: u64,
    allow_private_ips: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache_dir = cache_dir.unwrap_or_else(FileCache::default_dir);
    let cache = Arc::new(FileCache::new(
        cache_dir,
        Duration::from_secs(cache_ttl),
        DEFAULT_MAX_CACHE_BYTES,
    )?);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let state = Arc::new(AppState {
        service: ConversionService::with_allow_private_ips(client, cache, allow_private_ips),
        convert_semaphore: Semaphore::new(MAX_CONCURRENT_CONVERSIONS),
        encode_semaphore: Semaphore::new(MAX_CONCURRENT_ENCODES),
    });

    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("listening on {listen}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn validate_request_limits(req: &request::ConversionRequest) -> Result<(), (StatusCode, String)> {
    if req.subscriptions.len() > MAX_SUBSCRIPTIONS_PER_REQUEST {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "too many subscriptions ({}, max {MAX_SUBSCRIPTIONS_PER_REQUEST})",
                req.subscriptions.len()
            ),
        ));
    }

    if req.rule_sets.len() > MAX_RULE_SETS_PER_REQUEST {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "too many rule sets ({}, max {MAX_RULE_SETS_PER_REQUEST})",
                req.rule_sets.len()
            ),
        ));
    }

    if req.proxy_groups.len() > MAX_PROXY_GROUPS_PER_REQUEST {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "too many proxy groups ({}, max {MAX_PROXY_GROUPS_PER_REQUEST})",
                req.proxy_groups.len()
            ),
        ));
    }

    if req.tailscale_outbounds.len() > MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "too many tailscale outbounds ({}, max {MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST})",
                req.tailscale_outbounds.len()
            ),
        ));
    }

    // `q=` payloads are only decoded so far, not validated.
    req.validate_tailscale()
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))
}

/// Uses Vec<(String, String)> to preserve repeated query parameters
/// (e.g. multiple `rule_group` values).
async fn handle_convert(
    State(state): State<Arc<AppState>>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    let req = match request::parse_from_query_pairs(&params) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("invalid request: {e}")).into_response();
        }
    };

    if req.subscriptions.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "missing 'sub' parameter: provide at least one subscription URL",
        )
            .into_response();
    }

    if let Err(err_resp) = validate_request_limits(&req) {
        return err_resp.into_response();
    }

    // Acquire conversion permit — at most MAX_CONCURRENT_CONVERSIONS at once.
    let _permit = match state.convert_semaphore.acquire().await {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "conversion concurrency limit closed",
            )
                .into_response();
        }
    };

    match state.service.convert(req).await {
        Ok(output) => {
            let mut resp = (
                [(axum::http::header::CONTENT_TYPE, "text/yaml; charset=utf-8")],
                output.body,
            )
                .into_response();

            // Forward upstream subscription headers when present.
            let uh = &output.upstream_headers;
            let headers = resp.headers_mut();
            for (name, value) in [
                ("content-disposition", &uh.content_disposition),
                ("profile-update-interval", &uh.profile_update_interval),
                ("subscription-userinfo", &uh.subscription_userinfo),
                ("profile-web-page-url", &uh.profile_web_page_url),
            ] {
                if let Some(v) = value
                    && let Ok(hv) = v.parse()
                {
                    headers.insert(name, hv);
                }
            }

            resp
        }
        Err(ServiceError::BadRequest(msg)) => {
            (StatusCode::BAD_REQUEST, format!("invalid request: {msg}")).into_response()
        }
        Err(ServiceError::BadGateway(msg)) => {
            tracing::warn!("upstream conversion error: {msg}");
            (
                StatusCode::BAD_GATEWAY,
                format!("upstream fetch failed: {msg}"),
            )
                .into_response()
        }
        Err(ServiceError::Internal(msg)) => {
            tracing::error!("internal conversion error: {msg}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal conversion error",
            )
                .into_response()
        }
    }
}

async fn handle_health() -> &'static str {
    "ok"
}

/// Encode a ConversionRequest from query params into a compact `q` value.
async fn handle_encode(
    State(state): State<Arc<AppState>>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    let req = match request::parse_from_query_pairs(&params) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("invalid request: {e}")).into_response();
        }
    };

    if let Err(err_resp) = validate_request_limits(&req) {
        return err_resp.into_response();
    }

    let _permit = match state.encode_semaphore.acquire().await {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "encode concurrency limit closed",
            )
                .into_response();
        }
    };

    match request::encode_request(&req) {
        Ok(encoded) => {
            let json = serde_json::json!({
                "encoded": encoded,
                "request": req,
            });
            let headers = [(
                axum::http::header::CONTENT_TYPE,
                "application/json; charset=utf-8",
            )];
            (
                headers,
                serde_json::to_string_pretty(&json).unwrap_or_default(),
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, format!("encoding failed: {e}")).into_response(),
    }
}

// ---------------------------------------------------------------------------
// Frontend static server
// ---------------------------------------------------------------------------

pub async fn serve_frontend_listener(
    listener: tokio::net::TcpListener,
) -> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/", get(frontend_index))
        .route("/index.html", get(frontend_index))
        .route("/rulesets.json", get(frontend_rulesets));

    let addr = listener.local_addr()?;
    tracing::info!("frontend listening on {addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn frontend_index() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        FRONTEND_HTML,
    )
        .into_response()
}

async fn frontend_rulesets() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )],
        FRONTEND_RULESETS,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssconv_core::model::{ProxyGroupConfig, ProxyGroupType, TailscaleOutboundConfig};

    async fn spawn_test_server(
        allow_private_ips: bool,
    ) -> (std::net::SocketAddr, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            FileCache::new(
                tmp.path().to_path_buf(),
                Duration::from_secs(3600),
                DEFAULT_MAX_CACHE_BYTES,
            )
            .unwrap(),
        );
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let state = Arc::new(AppState {
            service: ConversionService::with_allow_private_ips(client, cache, allow_private_ips),
            convert_semaphore: Semaphore::new(MAX_CONCURRENT_CONVERSIONS),
            encode_semaphore: Semaphore::new(MAX_CONCURRENT_ENCODES),
        });
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, tmp)
    }

    #[tokio::test]
    async fn http_health_and_400_on_client_errors() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // /health -> 200 ok
        let health = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(health.text().await.unwrap(), "ok");

        // Missing sub -> 400
        let missing = client
            .get(format!("http://{addr}/convert"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

        // Non-inline AdGuard -> 400 (not 500)
        let adguard = client
            .get(format!(
                "http://{addr}/convert?sub=ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388&rules=AdGuard:Advertising>REJECT"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(adguard.status(), StatusCode::BAD_REQUEST);

        // SSRF to loopback -> 400
        let ssrf = client
            .get(format!("http://{addr}/convert?sub=http://127.0.0.1:1/sub"))
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf.status(), StatusCode::BAD_REQUEST);

        // Invalid port -> 400
        let bad_port = client
            .get(format!(
                "http://{addr}/convert?sub=ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388&port=0"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_port.status(), StatusCode::BAD_REQUEST);

        // Too many proxy_groups via q -> 400
        let req = request::ConversionRequest {
            subscriptions: vec!["ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#Node".into()],
            proxy_groups: (0..=MAX_PROXY_GROUPS_PER_REQUEST)
                .map(|i| ProxyGroupConfig {
                    name: format!("G{i}"),
                    group_type: ProxyGroupType::Select,
                    filter: None,
                    extra_proxies: Vec::new(),
                    url: None,
                    interval: None,
                    tolerance: None,
                    policy_only: false,
                })
                .collect(),
            ..Default::default()
        };
        let q = request::encode_request(&req).unwrap();
        let too_many_groups = client
            .get(format!("http://{addr}/convert?q={q}"))
            .send()
            .await
            .unwrap();
        assert_eq!(too_many_groups.status(), StatusCode::BAD_REQUEST);

        // /encode also enforces limits -> 400
        let too_many_encode = client
            .get(format!("http://{addr}/encode?q={q}"))
            .send()
            .await
            .unwrap();
        assert_eq!(too_many_encode.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn http_convert_succeeds_for_raw_proxy_link() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!(
                "http://{addr}/convert?sub=ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388%23MyNode"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.text().await.unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
        assert_eq!(yaml["proxies"][0]["name"].as_str(), Some("MyNode"));
    }

    #[tokio::test]
    async fn http_convert_returns_502_on_upstream_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let (addr, _tmp) = spawn_test_server(true).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!(
                "http://{addr}/convert?sub=http://{upstream_addr}/sub"
            ))
            .send()
            .await
            .unwrap();
        upstream_task.abort();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    const RAW_SUB: &str = "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#MyNode";
    const SECRET: &str = "s3cr3tkey";

    async fn get(
        addr: std::net::SocketAddr,
        path: &str,
        query: &[(&str, String)],
    ) -> (StatusCode, String) {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("http://{addr}{path}"))
            .query(query)
            .send()
            .await
            .unwrap();
        (resp.status(), resp.text().await.unwrap())
    }

    /// `sub` plus one `tailscale` parameter per spec.
    fn tailscale_query(specs: &[String]) -> Vec<(&'static str, String)> {
        std::iter::once(("sub", RAW_SUB.to_string()))
            .chain(specs.iter().map(|spec| ("tailscale", spec.clone())))
            .collect()
    }

    #[tokio::test]
    async fn http_rejects_invalid_tailscale_outbounds() {
        let (addr, _tmp) = spawn_test_server(false).await;

        let key = format!("auth-key=tskey-auth-{SECRET}");
        let q_payload = |outbounds: Vec<TailscaleOutboundConfig>| {
            let req = request::ConversionRequest {
                subscriptions: vec![RAW_SUB.into()],
                tailscale_outbounds: outbounds,
                ..Default::default()
            };
            vec![("q", request::encode_request(&req).unwrap())]
        };
        let outbound = |name: String| TailscaleOutboundConfig {
            name,
            auth_key: Some(format!("tskey-auth-{SECRET}")),
            ..Default::default()
        };
        let one = |spec: String| tailscale_query(&[spec]);

        // (case, query, text the error must contain)
        let cases = [
            (
                "name with a space",
                one(format!("name=my home,{key}")),
                "name must not contain",
            ),
            (
                "name with a colon",
                one(format!("name=my:home,{key}")),
                "name must not contain",
            ),
            (
                "name with a slash",
                one(format!("name=my/home,{key}")),
                "name must not contain",
            ),
            (
                "state_dir traversal",
                one(format!("state_dir=../foo,{key}")),
                "state_dir",
            ),
            (
                "absolute state_dir",
                one(format!("state_dir=/abs/path,{key}")),
                "state_dir",
            ),
            (
                "duplicate state_dir",
                tailscale_query(&[
                    format!("name=a,state-dir=ts,{key}"),
                    format!("name=b,state-dir=ts,{key}"),
                ]),
                "state_dir is already used",
            ),
            (
                "bad CIDR",
                one(format!("cidrs=192.168.1.0/99,{key}")),
                "cidrs",
            ),
            (
                "OAuth client secret without tags",
                one(format!("auth-key=tskey-client-{SECRET}")),
                "advertise_tags",
            ),
            (
                "tag without prefix",
                one(format!("advertise-tags=server,{key}")),
                "advertise_tags",
            ),
            (
                "group name clash",
                one(format!("name=Proxy,{key}")),
                "proxy group",
            ),
            (
                "too many outbounds",
                tailscale_query(&vec![key.clone(); MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST + 1]),
                "too many tailscale outbounds (11, max 10)",
            ),
            (
                "invalid outbound in q",
                q_payload(vec![outbound("my home".into())]),
                "name must not contain",
            ),
            (
                "group name clash in q",
                q_payload(vec![outbound("Proxy".into())]),
                "proxy group",
            ),
            (
                "too many outbounds in q",
                q_payload(
                    (0..=MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST)
                        .map(|i| outbound(format!("ts{i}")))
                        .collect(),
                ),
                "too many tailscale outbounds (11, max 10)",
            ),
        ];
        for (case, query, expected) in &cases {
            for path in ["/convert", "/encode"] {
                let (status, body) = get(addr, path, query).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path}, {case}: {body}");
                assert!(body.contains(expected), "{path}, {case}: {body}");
                assert!(!body.contains(SECRET), "{path}, {case} leaks the key");
            }
        }
    }

    #[tokio::test]
    async fn http_convert_requires_sub_with_tailscale() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let (status, body) = get(addr, "/convert", &[("tailscale", "name=home".into())]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            "missing 'sub' parameter: provide at least one subscription URL"
        );
    }

    #[tokio::test]
    async fn http_encode_round_trips_the_maximum_number_of_tailscale_outbounds() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let specs: Vec<String> = (0..MAX_TAILSCALE_OUTBOUNDS_PER_REQUEST)
            .map(|i| format!("name=ts{i},auth-key=tskey-auth-{i},cidrs=10.{i}.0.0/16,udp=false"))
            .collect();
        let (status, body) = get(addr, "/encode", &tailscale_query(&specs)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        let decoded = request::decode_request(json["encoded"].as_str().unwrap()).unwrap();
        assert_eq!(
            decoded.tailscale_outbounds,
            request::parse_tailscale_specs(&specs).unwrap()
        );
    }

    #[tokio::test]
    async fn http_convert_appends_tailscale_outbounds() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let query = tailscale_query(&["name=home".into(), r#"{"name":"work"}"#.into()]);
        let (status, body) = get(addr, "/convert", &query).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let yaml: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
        let proxies: Vec<_> = yaml["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|p| (p["name"].as_str().unwrap(), p["type"].as_str().unwrap()))
            .collect();
        assert_eq!(
            proxies,
            [
                ("MyNode", "ss"),
                ("home", "tailscale"),
                ("work", "tailscale")
            ]
        );
    }

    #[tokio::test]
    async fn server_log_omits_the_query_string() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // With a single subscriber alive, `tracing` lets the thread that first reaches a log call decide
        // whether it is enabled at all, and that may be another test's. A second one prevents this;
        // it is `OFF` so that no log call is reached before the real one is in place.
        let _second = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_max_level(tracing::level_filters::LevelFilter::OFF)
                .finish(),
        );

        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::sync::Mutex::new(log.reopen().unwrap()))
            .finish();
        // Covers the server task too: this test's runtime is single-threaded.
        let _guard = tracing::subscriber::set_default(subscriber);

        let (addr, _tmp) = spawn_test_server(false).await;
        // A plain socket, because an HTTP client would log the URL itself.
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /convert?sub=ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388&tailscale=auth-key={SECRET} \
             HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        // The key was really in play.
        assert!(response.contains(SECRET), "{response}");

        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(output.contains("/convert"), "{output}");
        assert!(!output.contains(SECRET), "{output}");
    }
}
