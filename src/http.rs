use crate::cache::{DEFAULT_MAX_CACHE_BYTES, FileCache};
use crate::service::ConversionService;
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

/// Maximum number of concurrent `/encode` requests.
const MAX_CONCURRENT_ENCODES: usize = 2;

struct AppState {
    service: ConversionService,
    convert_semaphore: Semaphore,
    encode_semaphore: Semaphore,
}

pub async fn serve(
    listen: &str,
    cache_dir: Option<PathBuf>,
    cache_ttl: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let cache_dir = cache_dir.unwrap_or_else(FileCache::default_dir);
    let cache = Arc::new(FileCache::new(
        cache_dir,
        Duration::from_secs(cache_ttl),
        DEFAULT_MAX_CACHE_BYTES,
    )?);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let state = Arc::new(AppState {
        service: ConversionService::new(client, cache),
        convert_semaphore: Semaphore::new(MAX_CONCURRENT_CONVERSIONS),
        encode_semaphore: Semaphore::new(MAX_CONCURRENT_ENCODES),
    });

    let app = Router::new()
        .route("/convert", get(handle_convert))
        .route("/health", get(handle_health))
        .route("/encode", get(handle_encode))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("listening on {listen}");
    axum::serve(listener, app).await?;
    Ok(())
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

    if req.subscriptions.len() > MAX_SUBSCRIPTIONS_PER_REQUEST {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "too many subscriptions ({}, max {MAX_SUBSCRIPTIONS_PER_REQUEST})",
                req.subscriptions.len()
            ),
        )
            .into_response();
    }

    if req.rule_sets.len() > MAX_RULE_SETS_PER_REQUEST {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "too many rule sets ({}, max {MAX_RULE_SETS_PER_REQUEST})",
                req.rule_sets.len()
            ),
        )
            .into_response();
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
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("conversion failed: {e}"),
        )
            .into_response(),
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

    let req = match request::parse_from_query_pairs(&params) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("invalid request: {e}")).into_response();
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
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encoding failed: {e}"),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Frontend static server
// ---------------------------------------------------------------------------

pub async fn serve_frontend(addr: String) -> Result<(), Box<dyn std::error::Error + Send>> {
    let app = Router::new()
        .route("/", get(frontend_index))
        .route("/index.html", get(frontend_index))
        .route("/rulesets.json", get(frontend_rulesets));

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| -> Box<dyn std::error::Error + Send> { Box::new(e) })?;
    tracing::info!("frontend listening on {addr}");
    axum::serve(listener, app)
        .await
        .map_err(|e| -> Box<dyn std::error::Error + Send> { Box::new(e) })?;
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
