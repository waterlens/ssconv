use crate::cache::{DEFAULT_MAX_CACHE_BYTES, FileCache};
use crate::profiles::{ProfileStore, StoreError};
use crate::service::{ConversionService, ErrorKind};
use axum::{
    Router,
    body::Bytes,
    extract::{
        DefaultBodyLimit, FromRequest, MatchedPath, Path, Query, Request, State,
        rejection::PathRejection,
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use ssconv_core::{
    request::{self, ConversionRequest, OutputTarget},
    rule,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tower_http::{cors, cors::CorsLayer, trace::TraceLayer};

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

/// Maximum size of a request to store as a short link.
const MAX_PROFILE_BODY_BYTES: usize = 128 * 1024;

/// Maximum size of the `X-Ssconv-Warnings` header; proxies often refuse headers over 8 KB in total.
const MAX_WARNINGS_HEADER_BYTES: usize = 4 * 1024;

/// How long a client may take to send a request body.
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

const WARNINGS_HEADER: HeaderName = HeaderName::from_static("x-ssconv-warnings");

type HttpError = (StatusCode, String);

pub(crate) struct AppState {
    service: ConversionService,
    convert_semaphore: Semaphore,
    encode_semaphore: Semaphore,
    body_timeout: Duration,
    /// None when there is no usable directory for them
    profiles: Option<Arc<ProfileStore>>,
}

pub(crate) fn build_router(state: Arc<AppState>) -> Router {
    // The page is served from another port, or from another site altogether.
    let allowed_origins = if state.service.allow_private_ips {
        // Any page could otherwise read addresses in this network through the server.
        cors::AllowOrigin::predicate(|origin, req| is_own_page(origin, &req.headers))
    } else {
        cors::Any.into()
    };
    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        .expose_headers([
            WARNINGS_HEADER,
            header::CONTENT_DISPOSITION,
            HeaderName::from_static("subscription-userinfo"),
            HeaderName::from_static("profile-update-interval"),
            HeaderName::from_static("profile-web-page-url"),
        ]);
    Router::new()
        .route("/convert", get(handle_convert))
        .route("/health", get(handle_health))
        .route("/encode", get(handle_encode))
        .route("/s/{id}", get(handle_short_link))
        .route("/profiles", post(create_profile))
        .route(
            "/profiles/{id}",
            get(read_profile).put(update_profile).delete(delete_profile),
        )
        .layer(DefaultBodyLimit::max(MAX_PROFILE_BODY_BYTES))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .layer(cors)
        .with_state(state)
}

/// Whether a page's origin has the host name this request was sent to. Port and scheme may
/// differ, as they do for the built-in page; the names of this machine count as one.
fn is_own_page(origin: &HeaderValue, headers: &HeaderMap) -> bool {
    let host_name = |url: &str| Some(reqwest::Url::parse(url).ok()?.host_str()?.to_lowercase());
    let page = origin.to_str().ok().and_then(host_name);
    let server = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host_name(&format!("http://{host}")));
    let (Some(page), Some(server)) = (page, server) else {
        return false;
    };
    let is_loopback = |host: &str| matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    page == server || (is_loopback(&page) && is_loopback(&server))
}

/// Like tower-http's default span, but with the route instead of the URI: a query string can
/// carry Tailscale auth keys, and the ID in a path gives access to a short link.
fn request_span<B>(req: &axum::http::Request<B>) -> tracing::Span {
    let route = req.extensions().get::<MatchedPath>();
    tracing::debug_span!(
        target: "tower_http::trace::make_span",
        "request",
        method = %req.method(),
        route = route.map_or("unknown", MatchedPath::as_str),
        version = ?req.version(),
    )
}

pub struct ServeOptions {
    pub listen: String,
    pub cache_dir: Option<PathBuf>,
    pub cache_ttl: u64,
    pub profile_dir: Option<PathBuf>,
    pub max_profiles: usize,
    pub allow_private_ips: bool,
}

pub async fn serve(options: ServeOptions) -> Result<(), Box<dyn std::error::Error>> {
    // First, so that a start that fails on a taken port leaves the other server's files alone.
    let listener = tokio::net::TcpListener::bind(&options.listen).await?;

    let cache_dir = options.cache_dir.unwrap_or_else(FileCache::default_dir);
    let cache = Arc::new(FileCache::new(
        cache_dir,
        Duration::from_secs(options.cache_ttl),
        DEFAULT_MAX_CACHE_BYTES,
    )?);
    let profiles = open_profiles(options.profile_dir, options.max_profiles)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let state = Arc::new(AppState {
        service: ConversionService::with_allow_private_ips(
            client,
            cache,
            options.allow_private_ips,
        ),
        convert_semaphore: Semaphore::new(MAX_CONCURRENT_CONVERSIONS),
        encode_semaphore: Semaphore::new(MAX_CONCURRENT_ENCODES),
        body_timeout: BODY_TIMEOUT,
        profiles,
    });

    let app = build_router(state);

    tracing::info!("listening on {}", options.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

/// A directory the user asked for has to work; without a default one, the server does the rest.
fn open_profiles(
    dir: Option<PathBuf>,
    max_profiles: usize,
) -> Result<Option<Arc<ProfileStore>>, String> {
    let explicit = dir.is_some();
    let Some(dir) = dir.or_else(ProfileStore::default_dir) else {
        tracing::warn!("short links are off: no directory for them, set --profile-dir");
        return Ok(None);
    };
    match ProfileStore::open(dir.clone(), max_profiles) {
        Ok(store) => {
            tracing::info!("short links are stored in {}", dir.display());
            Ok(Some(Arc::new(store)))
        }
        Err(e) if explicit => Err(format!("cannot use --profile-dir {}: {e}", dir.display())),
        Err(e) => {
            tracing::warn!("short links are off: cannot use {}: {e}", dir.display());
            Ok(None)
        }
    }
}

/// The only place that adds these words: no error has them in its own text.
fn invalid_request(problem: impl std::fmt::Display) -> HttpError {
    let message = format!("invalid request: {problem}");
    (StatusCode::BAD_REQUEST, message)
}

fn validate_request_limits(req: &ConversionRequest) -> Result<(), HttpError> {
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
        .and_then(|()| {
            req.rule_sets
                .iter()
                .try_for_each(rule::validate_rule_source)
        })
        .map_err(invalid_request)
}

/// Uses Vec<(String, String)> to preserve repeated query parameters
/// (e.g. multiple `rule_group` values).
async fn handle_convert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    let req = match request::parse_from_query_pairs(&params) {
        Ok(r) => r,
        Err(e) => return invalid_request(e).into_response(),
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

    convert_response(&state, &headers, req, Audience::Requester).await
}

/// Who reads the error texts of a conversion.
#[derive(Clone, Copy, PartialEq)]
enum Audience {
    /// Sent the request, so may see what is wrong with it
    Requester,
    /// Has only the short link, and must not learn what is behind it
    LinkHolder,
}

async fn convert_response(
    state: &AppState,
    headers: &HeaderMap,
    mut req: ConversionRequest,
    audience: Audience,
) -> Response {
    if req.target == OutputTarget::SingBox && req.sing_box_version.is_none() {
        req.sing_box_version = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .and_then(sing_box_version);
        // Checked here because this text is fine for everyone: it is about the client itself.
        if let Err(e) = req.sing_box_minor() {
            return invalid_request(e).into_response();
        }
    }
    let target = req.target;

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
            let mut resp =
                ([(header::CONTENT_TYPE, output.content_type)], output.body).into_response();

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
                    && (audience == Audience::Requester || is_harmless_header(name, v))
                    && let Ok(hv) = v.parse()
                {
                    headers.insert(name, hv);
                }
            }
            if target != OutputTarget::Clash
                && let Some(value) = warnings_header(&output.warnings)
            {
                headers.insert(WARNINGS_HEADER, value);
            }

            resp
        }
        Err(e) => {
            match e.kind {
                ErrorKind::BadRequest => {}
                ErrorKind::BadGateway => tracing::warn!("{e}"),
                ErrorKind::Internal => tracing::error!("internal conversion error: {e}"),
            }
            let message = match audience {
                Audience::Requester => e.message,
                Audience::LinkHolder => e.public_message,
            };
            match e.kind {
                ErrorKind::BadRequest => invalid_request(message),
                ErrorKind::BadGateway => (StatusCode::BAD_GATEWAY, message),
                ErrorKind::Internal => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal conversion error".into(),
                ),
            }
            .into_response()
        }
    }
}

/// Whether a header of a provider can go to someone who must not learn where a config is from. Panels
/// also send their own URL, with the token, and the account as a file name.
fn is_harmless_header(name: &str, value: &str) -> bool {
    let is_number = |text: &str| {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
        let mut parts = [whole, fraction].into_iter();
        parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    };
    match name {
        // `upload=1; download=2; total=3; expire=`, where a plan without an end has no number
        "subscription-userinfo" => {
            let pairs = value.trim().trim_end_matches(';').split(';');
            pairs.map(str::trim).all(|pair| {
                let is_name_byte = |b: u8| b.is_ascii_lowercase() || b == b'_' || b == b'-';
                pair.split_once('=').is_some_and(|(name, number)| {
                    !name.is_empty()
                        && name.bytes().all(is_name_byte)
                        && (number.is_empty() || is_number(number))
                })
            })
        }
        "profile-update-interval" => is_number(value.trim()),
        _ => false,
    }
}

/// The core version in a User-Agent such as `SFA/1.12.0 (588; sing-box 1.12.0; language en)`.
fn sing_box_version(user_agent: &str) -> Option<String> {
    const NAME: &str = "sing-box";
    user_agent.match_indices(NAME).find_map(|(start, _)| {
        let rest = user_agent[start + NAME.len()..].strip_prefix([' ', '/'])?;
        let end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        let version = rest[..end].trim_end_matches('.');
        version.contains('.').then(|| version.to_string())
    })
}

/// The warnings as a JSON array in ASCII; None if there are none.
fn warnings_header(warnings: &[String]) -> Option<HeaderValue> {
    if warnings.is_empty() {
        return None;
    }
    let encoded: Vec<String> = warnings.iter().map(|w| ascii_json(w)).collect();
    let value = (0..=encoded.len()).rev().find_map(|kept| {
        let mut items = encoded[..kept].to_vec();
        if kept < encoded.len() {
            items.push(ascii_json(&format!("and {} more", encoded.len() - kept)));
        }
        let value = format!("[{}]", items.join(","));
        (value.len() <= MAX_WARNINGS_HEADER_BYTES).then_some(value)
    })?;
    HeaderValue::from_str(&value).ok()
}

/// A JSON string with everything outside printable ASCII escaped.
fn ascii_json(text: &str) -> String {
    let mut out = String::new();
    for c in Value::from(text).to_string().chars() {
        if matches!(c, ' '..='~') {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Hosted short links
// ---------------------------------------------------------------------------

/// Serve the config behind a short link. Only `target` can be changed from outside.
async fn handle_short_link(
    State(state): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    let prepared = async {
        let target = params
            .iter()
            .find(|(key, _)| key == "target")
            .map(|(_, value)| value.parse::<OutputTarget>())
            .transpose()
            .map_err(invalid_request)?;
        let id = profile_id(id)?;
        let profile = with_profiles(&state, move |store| store.read(&id)).await?;
        let mut req: ConversionRequest = serde_json::from_value(profile.request)
            .map_err(|_| store_error(StoreError::Damaged))?;
        req.target = target.unwrap_or(req.target);
        req.hide_urls = true;
        Ok::<_, HttpError>(req)
    };
    let resp = match prepared.await {
        Ok(req) => convert_response(&state, &headers, req, Audience::LinkHolder).await,
        Err(e) => e.into_response(),
    };
    no_store(resp)
}

async fn create_profile(
    State(state): State<Arc<AppState>>,
    body: ProfileBody,
) -> Result<Response, HttpError> {
    let request = profile_request(&state, body)?;
    let (id, token) = with_profiles(&state, move |store| store.create(request)).await?;
    Ok(json_response(
        StatusCode::CREATED,
        json!({"id": id, "token": token}),
    ))
}

async fn read_profile(
    State(state): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<Response, HttpError> {
    let token = bearer_token(&headers)?;
    let id = profile_id(id)?;
    let key = id.clone();
    let profile = with_profiles(&state, move |store| store.read_with_token(&key, &token)).await?;
    Ok(json_response(
        StatusCode::OK,
        json!({
            "id": id,
            "request": profile.request,
            "created_at": profile.created_at,
            "updated_at": profile.updated_at,
        }),
    ))
}

async fn update_profile(
    State(state): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: ProfileBody,
) -> Result<Response, HttpError> {
    let token = bearer_token(&headers)?;
    let id = profile_id(id)?;
    let (key, key_token) = (id.clone(), token.clone());
    with_profiles(&state, move |store| store.read_with_token(&key, &key_token)).await?;
    let request = profile_request(&state, body)?;
    let key = id.clone();
    let updated_at =
        with_profiles(&state, move |store| store.update(&key, &token, request)).await?;
    Ok(json_response(
        StatusCode::OK,
        json!({"id": id, "updated_at": updated_at}),
    ))
}

async fn delete_profile(
    State(state): State<Arc<AppState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Result<StatusCode, HttpError> {
    let token = bearer_token(&headers)?;
    let id = profile_id(id)?;
    with_profiles(&state, move |store| store.delete(&id, &token)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A complete body, or why there is none: handlers look at the token first.
struct ProfileBody(Result<Bytes, HttpError>);

impl FromRequest<Arc<AppState>> for ProfileBody {
    type Rejection = std::convert::Infallible;

    async fn from_request(req: Request, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let body = tokio::time::timeout(state.body_timeout, Bytes::from_request(req, state)).await;
        Ok(Self(match body {
            Ok(Ok(body)) => Ok(body),
            Ok(Err(e)) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("request too large (max {MAX_PROFILE_BODY_BYTES} bytes)"),
            )),
            Ok(Err(_)) => Err((
                StatusCode::BAD_REQUEST,
                "the request body could not be read".into(),
            )),
            Err(_) => Err((
                StatusCode::REQUEST_TIMEOUT,
                "the request body took too long".into(),
            )),
        }))
    }
}

/// Check a body like `/convert` checks its query, and return it as the client wrote it.
fn profile_request(state: &AppState, ProfileBody(body): ProfileBody) -> Result<Value, HttpError> {
    let body = body?;
    // serde's own messages quote values, which may be secrets.
    let invalid = |e: serde_json::Error| {
        let problem = if e.is_data() {
            "a field is missing or has an unsupported value"
        } else {
            "not valid JSON"
        };
        invalid_request(format!(
            "{problem} (line {}, column {})",
            e.line(),
            e.column()
        ))
    };
    let req: ConversionRequest = serde_json::from_slice(&body).map_err(invalid)?;
    if req.subscriptions.is_empty() {
        return Err(invalid_request("provide at least one subscription"));
    }
    validate_request_limits(&req)?;
    state.service.check(&req).map_err(invalid_request)?;
    serde_json::from_slice(&body).map_err(invalid)
}

/// Run file work off the async threads.
async fn with_profiles<T: Send + 'static>(
    state: &AppState,
    work: impl FnOnce(&ProfileStore) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, HttpError> {
    let Some(store) = state.profiles.clone() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "short links are not available on this server".into(),
        ));
    };
    tokio::task::spawn_blocking(move || work(&store))
        .await
        .unwrap_or_else(|e| Err(StoreError::Io(std::io::Error::other(e))))
        .map_err(store_error)
}

fn store_error(e: StoreError) -> HttpError {
    let (status, message) = match e {
        StoreError::Unreadable => return invalid_request("nested too deeply"),
        StoreError::NotFound => (StatusCode::NOT_FOUND, "no such short link"),
        StoreError::WrongToken => (StatusCode::FORBIDDEN, "wrong edit token"),
        StoreError::Full => (
            StatusCode::INSUFFICIENT_STORAGE,
            "this server cannot store more short links",
        ),
        StoreError::Damaged => {
            tracing::error!("the file of a short link is damaged");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the stored data of this short link is damaged",
            )
        }
        StoreError::Io(e) => {
            tracing::error!("short link storage failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "short link storage failed",
            )
        }
    };
    (status, message.into())
}

/// An ID that is not even text is as unknown as any other.
fn profile_id(id: Result<Path<String>, PathRejection>) -> Result<String, HttpError> {
    id.map(|Path(id)| id)
        .map_err(|_| store_error(StoreError::NotFound))
}

fn bearer_token(headers: &HeaderMap) -> Result<String, HttpError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| !token.is_empty())
        .map(String::from)
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "an edit token is needed (Authorization: Bearer <token>)".into(),
            )
        })
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let content_type = [(header::CONTENT_TYPE, "application/json; charset=utf-8")];
    no_store((status, content_type, body.to_string()).into_response())
}

fn no_store(mut resp: Response) -> Response {
    let value = HeaderValue::from_static("no-store");
    resp.headers_mut().insert(header::CACHE_CONTROL, value);
    resp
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
        Err(e) => return invalid_request(e).into_response(),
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
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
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
    use ssconv_core::model::{
        ClashOptions, DEFAULT_FAKE_IP_RANGE6, DnsConfig, Ipv6Mode, ProxyGroupConfig,
        ProxyGroupType, RuleBehavior, RuleSetSource, TailscaleOutboundConfig,
    };

    const IPV6_MODES: [Ipv6Mode; 3] = [
        Ipv6Mode::RuleBased,
        Ipv6Mode::StrictBlock,
        Ipv6Mode::Unrestricted,
    ];

    async fn spawn_test_server(
        allow_private_ips: bool,
    ) -> (std::net::SocketAddr, tempfile::TempDir) {
        spawn_server(allow_private_ips, Some(100)).await
    }

    /// Cache in `cache/` and short links in `profiles/` of the returned directory;
    /// without a limit, the server has no short links.
    async fn spawn_server(
        allow_private_ips: bool,
        max_profiles: Option<usize>,
    ) -> (std::net::SocketAddr, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            FileCache::new(
                tmp.path().join("cache"),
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
        let profiles = max_profiles
            .map(|max| Arc::new(ProfileStore::open(tmp.path().join("profiles"), max).unwrap()));
        let state = Arc::new(AppState {
            service: ConversionService::with_allow_private_ips(client, cache, allow_private_ips),
            convert_semaphore: Semaphore::new(MAX_CONCURRENT_CONVERSIONS),
            encode_semaphore: Semaphore::new(MAX_CONCURRENT_ENCODES),
            body_timeout: Duration::from_secs(1),
            profiles,
        });
        (spawn_app(build_router(state)).await, tmp)
    }

    async fn spawn_app(app: Router) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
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

    /// The text from `start` up to the next `end`.
    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        let from = text.find(start).unwrap_or_else(|| panic!("no {start}")) + start.len();
        let len = text[from..].find(end).unwrap_or_else(|| panic!("no {end}"));
        &text[from..from + len]
    }

    #[test]
    fn frontend_catalog_matches_the_backend() {
        let catalog: serde_json::Value = serde_json::from_str(FRONTEND_RULESETS).unwrap();
        let validate = |source: &str| {
            rule::validate_rule_source(&RuleSetSource {
                source: source.into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Classical,
                inline: false,
            })
            .unwrap();
        };

        let mut ids = std::collections::HashSet::new();
        let mut group_owners = std::collections::HashMap::new();
        for entry in catalog["rules"].as_array().unwrap() {
            let id = entry["id"].as_str().unwrap();
            ids.insert(id);
            let mut groups: Vec<String> = ["site", "ip"]
                .iter()
                .filter_map(|part| Some(format!("geo{part}:{}", entry[*part].as_str()?)))
                .map(|source| {
                    validate(&source);
                    rule::group_name_from_source(&source)
                })
                .collect();
            groups.dedup();
            assert_eq!(groups.len(), 1, "{id}: Site and IP use different groups");
            if let Some(other) = group_owners.insert(groups.remove(0), id) {
                panic!("{id} and {other} would share a group");
            }
        }
        for kind in ["geosite", "geoip"] {
            for name in catalog["unlisted"][kind].as_array().unwrap() {
                validate(&format!("{kind}:{}", name.as_str().unwrap()));
            }
        }

        let selected: Vec<&str> = between(FRONTEND_HTML, "const DEFAULT_SELECTED=[", "];")
            .split('\'')
            .skip(1)
            .step_by(2)
            .collect();
        assert_eq!(selected.len(), 17);
        assert!(selected.iter().all(|id| ids.contains(id)), "{selected:?}");
        assert!(!selected.contains(&"geosite:category-pt"));
    }

    #[test]
    fn frontend_cards_have_no_part_controls() {
        let card = between(
            FRONTEND_HTML,
            "function hintHtml(r){",
            "function renderList(){",
        );
        assert!(card.contains("class=\"rc") && card.contains("class=\"rpol"));
        for forbidden in [
            "checkbox",
            "<input",
            "<label",
            "data-part",
            "mono",
            "<div class=\"p",
        ] {
            assert!(!card.contains(forbidden), "{forbidden} in {card}");
        }
        // Site and IP are switched in the Selected table.
        assert!(
            between(
                FRONTEND_HTML,
                "function renderSel(){",
                "function updateNote("
            )
            .contains("'data-key':part")
        );
    }

    /// The page reports options it cannot edit when they differ from the defaults it knows.
    #[test]
    fn frontend_knows_the_default_options() {
        let page: serde_json::Value =
            serde_json::from_str(between(FRONTEND_HTML, "const FIXED_OPTIONS=", ";\n")).unwrap();
        let request = request::ConversionRequest::default();
        assert_eq!(
            page["proxy_groups"],
            serde_json::to_value(&request.proxy_groups).unwrap()
        );
        for (name, defaults, editable, unset) in [
            (
                "clash_options",
                serde_json::to_value(&request.clash_options).unwrap(),
                &["mrs_rule_providers", "ipv6_mode", "reality_mlkem"][..],
                &[][..],
            ),
            (
                "dns",
                serde_json::to_value(DnsConfig::default()).unwrap(),
                &["enhanced_mode"],
                &["fake_ip_range6"],
            ),
        ] {
            let mut known = page[name].as_object().unwrap().clone();
            // Written only when set, so the comparison below cannot miss them
            for key in unset {
                assert_eq!(known.get(*key), Some(&serde_json::Value::Null), "{key}");
            }
            known.retain(|_, value| !value.is_null());
            let mut defaults = defaults.as_object().unwrap().clone();
            for key in editable {
                defaults.remove(*key);
            }
            assert_eq!(known, defaults, "{name}");
        }
    }

    #[test]
    fn frontend_option_controls_match_the_backend() {
        let select = between(FRONTEND_HTML, "<select id=\"ipv6Mode\"", "</select>");
        let values: Vec<&str> = select
            .split("<option value=\"")
            .skip(1)
            .map(|option| option.split('"').next().unwrap())
            .collect();
        assert_eq!(values[0], Ipv6Mode::default().as_str());
        assert!(!select.contains(" selected"), "{select}");
        let mut offered = values.clone();
        offered.sort_unstable();
        let mut modes = IPV6_MODES.map(|mode| mode.as_str());
        modes.sort_unstable();
        assert_eq!(offered, modes);

        let checkbox = FRONTEND_HTML
            .split("<input")
            .skip(1)
            .map(|rest| rest.split('>').next().unwrap())
            .find(|attributes| attributes.contains("id=\"realityMlkem\""))
            .expect("no #realityMlkem");
        assert!(checkbox.contains("type=\"checkbox\""), "{checkbox}");
        assert_eq!(
            checkbox
                .split([' ', '/'])
                .any(|attribute| attribute == "checked"),
            ClashOptions::default().reality_mlkem,
            "{checkbox}"
        );
    }

    #[test]
    fn frontend_keeps_its_palette() {
        for css in [
            r#":root, [data-theme="light"] {
  --bg:#f6f8fa; --surface:#fff; --surface2:#f0f2f5;
  --border:#d0d7de; --text:#1f2328; --text2:#656d76;
  --accent:#0969da; --accent2:#1a7f37; --warn:#9a6700; --danger:#cf222e;
  --tag-bg:#eef1f5; --sel-bg:#dafbe1; --sel-border:#1a7f37;
  --shadow:0 1px 3px rgba(0,0,0,.08);
}"#,
            r#"[data-theme="dark"] {
  --bg:#0d1117; --surface:#161b22; --surface2:#1c2129;
  --border:#30363d; --text:#e6edf3; --text2:#8b949e;
  --accent:#58a6ff; --accent2:#3fb950; --warn:#d29922; --danger:#f85149;
  --tag-bg:#1f2937; --sel-bg:#0f2d1a; --sel-border:#238636;
  --shadow:0 1px 3px rgba(0,0,0,.3);
}"#,
            r#".rpol-proxy{background:#dbeafe;color:#1e40af} [data-theme="dark"] .rpol-proxy{background:#1e3a5f;color:#93c5fd}"#,
            r#".rpol-direct{background:#d1fae5;color:#065f46} [data-theme="dark"] .rpol-direct{background:#064e3b;color:#6ee7b7}"#,
            r#".rpol-reject{background:#fee2e2;color:#991b1b} [data-theme="dark"] .rpol-reject{background:#450a0a;color:#fca5a5}"#,
        ] {
            assert!(FRONTEND_HTML.contains(css), "changed: {css}");
        }
    }

    /// Every target has many clients: the page hands out plain URLs, never links for one app.
    #[test]
    fn frontend_has_no_links_for_single_clients() {
        for link in [
            "Open in",
            "data-open",
            "clash://",
            "sing-box://",
            "v2rayng://",
        ] {
            assert!(!FRONTEND_HTML.contains(link), "{link}");
        }
    }

    #[tokio::test]
    async fn http_rejects_unsupported_rule_sources() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let sub = "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#Node";
        let query = |source: &str, inline: bool| {
            vec![
                ("sub", sub.to_string()),
                ("rules", format!("geosite:cn>DIRECT,{source}>Proxy")),
                ("inline", inline.to_string()),
            ]
        };
        let q = |source: &str, inline: bool| {
            let rule_set = |source: &str| RuleSetSource {
                source: source.into(),
                policy: "Proxy".into(),
                behavior: RuleBehavior::Classical,
                inline,
            };
            let req = request::ConversionRequest {
                subscriptions: vec![sub.into()],
                rule_sets: vec![rule_set("geosite:cn"), rule_set(source)],
                ..Default::default()
            };
            vec![("q", request::encode_request(&req).unwrap())]
        };

        let get = async |path: &str, query: Vec<(&str, String)>| {
            let resp = client
                .get(format!("http://{addr}{path}"))
                .query(&query)
                .send()
                .await
                .unwrap();
            (resp.status(), resp.text().await.unwrap())
        };
        for path in ["/convert", "/encode"] {
            for source in [
                "Clash:Apple",
                "Surge:GlobalMedia",
                "Loon:Apple",
                "QuantumultX:OpenAI",
                "Shadowrocket:GlobalMedia",
                "AdGuard:Advertising",
                "geosite:../../secret",
                "ftp://example.com/rules.yaml",
            ] {
                // The removed AdGuard source used to need inline mode.
                for inline in [false, true] {
                    for query in [query(source, inline), q(source, inline)] {
                        let (status, body) = get(path, query).await;
                        assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {source}: {body}");
                        // A URL may contain a token, so it is not quoted.
                        let is_url = source.contains("://");
                        assert_eq!(body.contains(source), !is_url, "{path} {source}: {body}");
                        assert!(
                            body.contains(
                                "geosite:<name>, geoip:<name>, asn:<id> or an https://... URL"
                            ),
                            "{path} {source}: {body}"
                        );
                    }
                }
            }
            for source in ["geosite:apple", "asn:13335", "https://example.com/r.yaml"] {
                for query in [query(source, false), q(source, false)] {
                    let (status, body) = get(path, query).await;
                    assert_eq!(status, StatusCode::OK, "{path} {source}: {body}");
                }
            }
        }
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
    const REALITY_SUB: &str = "vless://uuid@example.com:443?security=reality&sni=example.org&fp=chrome&pbk=KEY&sid=ab12&type=tcp#MyNode";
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

    /// `sub` plus the given option parameters.
    fn option_query(options: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        std::iter::once(("sub", REALITY_SUB.to_string()))
            .chain(options.iter().map(|(key, value)| (*key, value.to_string())))
            .collect()
    }

    #[tokio::test]
    async fn http_applies_ipv6_and_reality_options() {
        let (addr, _tmp) = spawn_test_server(false).await;
        for ipv6_mode in IPV6_MODES {
            for reality_mlkem in [true, false] {
                let case = format!("{ipv6_mode:?}, reality_mlkem {reality_mlkem}");
                let expected = ClashOptions {
                    ipv6_mode,
                    reality_mlkem,
                    ..Default::default()
                };
                let query = option_query(&[
                    ("ipv6_mode", ipv6_mode.as_str()),
                    ("reality_mlkem", &reality_mlkem.to_string()),
                ]);

                let (status, body) = get(addr, "/encode", &query).await;
                assert_eq!(status, StatusCode::OK, "{case}: {body}");
                let json: serde_json::Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    json["request"]["clash_options"],
                    serde_json::to_value(&expected).unwrap(),
                    "{case}"
                );
                let encoded = json["encoded"].as_str().unwrap().to_string();
                let decoded = request::decode_request(&encoded).unwrap();
                assert_eq!(decoded.clash_options, expected, "{case}");

                let (status, body) = get(addr, "/convert", &query).await;
                assert_eq!(status, StatusCode::OK, "{case}: {body}");
                let from_q = get(addr, "/convert", &[("q", encoded)]).await;
                assert_eq!(from_q, (StatusCode::OK, body.clone()), "{case}");

                let yaml: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
                let strict = ipv6_mode == Ipv6Mode::StrictBlock;
                assert_eq!(yaml["dns"]["ipv6"].as_bool(), Some(!strict), "{case}");
                assert_eq!(
                    yaml["dns"].get("fake-ip-range6").and_then(|v| v.as_str()),
                    (ipv6_mode == Ipv6Mode::Unrestricted).then_some(DEFAULT_FAKE_IP_RANGE6),
                    "{case}"
                );
                let rules = yaml["rules"].as_sequence().unwrap();
                assert_eq!(
                    rules.contains(&"IP-CIDR6,::/0,REJECT,no-resolve".into()),
                    strict,
                    "{case}"
                );
                assert_eq!(
                    yaml["proxies"][0]["reality-opts"]
                        .get("support-x25519mlkem768")
                        .map(|v| v.as_bool().unwrap()),
                    reality_mlkem.then_some(true),
                    "{case}"
                );
            }
        }
    }

    #[tokio::test]
    async fn http_rejects_invalid_ipv6_and_reality_options() {
        let (addr, _tmp) = spawn_test_server(false).await;
        for option in [
            ("ipv6_mode", "foo"),
            ("ipv6_mode", ""),
            ("ipv6-mode", "foo"),
            ("reality_mlkem", "maybe"),
            ("reality-mlkem", "maybe"),
        ] {
            for path in ["/convert", "/encode"] {
                let (status, body) = get(addr, path, &option_query(&[option])).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{path} {option:?}: {body}");
                assert!(body.starts_with("invalid request"), "{path}: {body}");
            }
        }
    }

    /// Serves nodes, rules and failures; the last path segment says which.
    async fn spawn_upstream() -> std::net::SocketAddr {
        async fn answer(uri: axum::http::Uri) -> Response {
            match uri.path().rsplit('/').next().unwrap() {
                "nodes" => (
                    [("subscription-userinfo", "upload=1; total=9")],
                    format!(
                        "{RAW_SUB}\nss://YWVzLTI1Ni1nY206{NODE_PASSWORD}@example.com:1#Other\n"
                    ),
                )
                    .into_response(),
                "junk" => "nothing to see".into_response(),
                "rules.list" => "DOMAIN-SUFFIX,example.org\nNOT-A-RULE,x\n".into_response(),
                "moved" => (
                    StatusCode::FOUND,
                    [("location", format!("/{MARK}-moved/denied?{MARK}=1"))],
                )
                    .into_response(),
                _ => StatusCode::FORBIDDEN.into_response(),
            }
        }
        spawn_app(Router::new().fallback(answer)).await
    }

    /// Part of every secret the leak tests use.
    const MARK: &str = "s3cr3t";
    /// "s3cr3tpw" in base64
    const NODE_PASSWORD: &str = "czNjcjN0cHc";

    fn secret_url(addr: std::net::SocketAddr, file: &str) -> String {
        format!("http://{MARK}user:{MARK}pw@{addr}/{MARK}path/{file}?{MARK}=query")
    }

    fn http_client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    async fn create_link(addr: std::net::SocketAddr, request: &Value) -> (String, String) {
        let resp = http_client()
            .post(format!("http://{addr}/profiles"))
            .body(request.to_string())
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        let text = |key: &str| created[key].as_str().unwrap().to_string();
        (text("id"), text("token"))
    }

    #[tokio::test]
    async fn short_link_lifecycle() {
        let (addr, _tmp) = spawn_test_server(true).await;
        let upstream = spawn_upstream().await;
        let client = http_client();
        let request = json!({"subscriptions": [secret_url(upstream, "nodes")], "note": "kept"});
        let (id, token) = create_link(addr, &request).await;
        assert_eq!((id.len(), token.len()), (16, 43));
        let profile_url = format!("http://{addr}/profiles/{id}");
        let short_url = format!("http://{addr}/s/{id}");

        let resp = client
            .get(&profile_url)
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["cache-control"], "no-store");
        let profile: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
        assert_eq!(profile["id"], json!(id));
        assert_eq!(profile["request"], request);
        assert!(profile["created_at"].as_u64().unwrap() > 1_700_000_000);

        let resp = client.get(&short_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["content-type"], "text/yaml; charset=utf-8");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert_eq!(resp.headers()["subscription-userinfo"], "upload=1; total=9");
        let served = resp.text().await.unwrap();
        let query = [("sub", secret_url(upstream, "nodes"))];
        assert_eq!(get(addr, "/convert", &query).await.1, served);
        // Other parameters do nothing.
        let extra = [("port", "1".to_string()), ("sub", "x".into())];
        assert_eq!(get(addr, &format!("/s/{id}"), &extra).await.1, served);

        let changed = json!({"subscriptions": [RAW_SUB], "clash_options": {"mixed_port": 1234}});
        let resp = client
            .put(&profile_url)
            .bearer_auth(&token)
            .body(changed.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let updated: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
        assert_eq!(updated["id"], json!(id));
        assert!(updated["updated_at"].as_u64() >= profile["updated_at"].as_u64());
        let (_, served) = get(addr, &format!("/s/{id}"), &[]).await;
        assert!(served.contains("mixed-port: 1234"), "{served}");

        let delete = || client.delete(&profile_url).bearer_auth(&token).send();
        let resp = delete().await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(resp.text().await.unwrap().is_empty());
        assert_eq!(delete().await.unwrap().status(), StatusCode::NOT_FOUND);
        let (status, _) = get(addr, &format!("/s/{id}"), &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn short_link_errors() {
        let (addr, tmp) = spawn_server(false, Some(1)).await;
        let client = http_client();
        let good = json!({"subscriptions": [RAW_SUB]});
        let send = async |method: Method, path: &str, token: Option<&str>, body: String| {
            let mut request = client
                .request(method, format!("http://{addr}{path}"))
                .body(body);
            if let Some(token) = token {
                request = request.header("authorization", token);
            }
            let resp = request.send().await.unwrap();
            assert_eq!(resp.headers()["access-control-allow-origin"], "*");
            let status = resp.status();
            let content_type = resp.headers().get("content-type").cloned();
            let body = resp.text().await.unwrap();
            if !status.is_success() {
                assert_eq!(content_type.unwrap(), "text/plain; charset=utf-8");
                assert!(!body.is_empty() && body.len() < 300, "{body}");
                assert!(!body.contains(MARK), "{body}");
            }
            (status.as_u16(), body)
        };

        let many = |n: usize, item: Value| vec![item; n];
        let rule_set = |source: &str| json!({"source": source, "policy": "Proxy"});
        let bodies = [
            "".to_string(),
            "{".into(),
            "[]".into(),
            "{}".into(),
            json!({"subscriptions": []}).to_string(),
            json!({"subscriptions": format!("https://example.com/{MARK}")}).to_string(),
            json!({"subscriptions": [RAW_SUB], "target": MARK}).to_string(),
            json!({"subscriptions": many(MAX_SUBSCRIPTIONS_PER_REQUEST + 1, json!(RAW_SUB))})
                .to_string(),
            json!({"subscriptions": [RAW_SUB],
                "rule_sets": many(MAX_RULE_SETS_PER_REQUEST + 1, rule_set("geosite:cn"))})
            .to_string(),
            json!({"subscriptions": [RAW_SUB], "rule_sets": [rule_set("geosite:../x")]})
                .to_string(),
            json!({"subscriptions": [format!("http://127.0.0.1/{MARK}")]}).to_string(),
            json!({"subscriptions": [format!("ss://{MARK}")]}).to_string(),
            json!({"subscriptions": [RAW_SUB], "target": "sing-box", "sing_box_version": "1.11"})
                .to_string(),
        ];
        for body in &bodies {
            let (status, text) = send(Method::POST, "/profiles", None, body.clone()).await;
            assert_eq!(status, 400, "{body}: {text}");
        }
        let huge = json!({"subscriptions": [RAW_SUB], "x": "x".repeat(MAX_PROFILE_BODY_BYTES)});
        let (status, _) = send(Method::POST, "/profiles", None, huge.to_string()).await;
        assert_eq!(status, 413);

        let (id, token) = create_link(addr, &good).await;
        let (status, _) = send(Method::POST, "/profiles", None, good.to_string()).await;
        assert_eq!(status, 507);

        let bearer = format!("Bearer {token}");
        let own = format!("/profiles/{id}");
        let unknown = "/profiles/aaaaaaaaaaaaaaaa";
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            for (path, auth, expected) in [
                (own.as_str(), None, 401),
                (&own, Some("Bearer"), 401),
                (&own, Some("Bearer "), 401),
                (&own, Some("Basic eDp5"), 401),
                (unknown, None, 401),
                (&own, Some("Bearer wrong"), 403),
                (unknown, Some(bearer.as_str()), 404),
                ("/profiles/%2e%2e%2fprofiles%2f..", Some(&bearer), 404),
                ("/profiles/%00", Some(&bearer), 404),
                ("/profiles/%ff", Some(&bearer), 404),
                (
                    &own.to_uppercase().replace("/PROFILES", "/profiles"),
                    Some(&bearer),
                    404,
                ),
            ] {
                let (status, body) = send(method.clone(), path, auth, good.to_string()).await;
                assert_eq!(status, expected, "{method} {path} {auth:?}: {body}");
            }
        }
        for body in &bodies {
            let (status, text) = send(Method::PUT, &own, Some(&bearer), body.clone()).await;
            assert_eq!(status, 400, "{body}: {text}");
        }
        let (status, _) = send(Method::PUT, &own, Some(&bearer), huge.to_string()).await;
        assert_eq!(status, 413);

        for path in ["/s/aaaaaaaaaaaaaaaa", "/s/..%2fx", "/s/%ff"] {
            assert_eq!(send(Method::GET, path, None, String::new()).await.0, 404);
        }
        let bad_target = format!("/s/{id}?target=surge");
        assert_eq!(
            send(Method::GET, &bad_target, None, String::new()).await.0,
            400
        );
        // None of this changed the link.
        let short = format!("/s/{id}");
        assert_eq!(send(Method::GET, &short, None, String::new()).await.0, 200);

        let file = tmp.path().join("profiles").join(format!("{id}.json"));
        std::fs::write(file, "{").unwrap();
        for (path, auth) in [(&short, None), (&own, Some(bearer.as_str()))] {
            let (status, body) = send(Method::GET, path, auth, String::new()).await;
            assert_eq!(status, 500);
            assert!(body.contains("damaged"), "{body}");
        }
    }

    #[tokio::test]
    async fn short_links_can_be_unavailable() {
        let (addr, _tmp) = spawn_server(false, None).await;
        let client = http_client();
        let body = json!({"subscriptions": [RAW_SUB]}).to_string();
        for (method, path) in [
            (Method::POST, "/profiles"),
            (Method::GET, "/profiles/aaaaaaaaaaaaaaaa"),
            (Method::PUT, "/profiles/aaaaaaaaaaaaaaaa"),
            (Method::DELETE, "/profiles/aaaaaaaaaaaaaaaa"),
            (Method::GET, "/s/aaaaaaaaaaaaaaaa"),
        ] {
            let resp = client
                .request(method.clone(), format!("http://{addr}{path}"))
                .bearer_auth("x")
                .body(body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 503, "{method} {path}");
        }
        assert_eq!(get(addr, "/health", &[]).await.0, StatusCode::OK);
    }

    #[test]
    fn only_an_explicit_profile_directory_is_required() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, "").unwrap();
        let err = open_profiles(Some(file.join("x")), 1).err().unwrap();
        assert!(err.contains("--profile-dir"), "{err}");
        assert!(
            open_profiles(Some(tmp.path().join("ok")), 1)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn api_allows_other_origins() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let client = http_client();
        for (method, path) in [
            ("GET", "/convert"),
            ("POST", "/profiles"),
            ("PUT", "/profiles/x"),
            ("DELETE", "/profiles/x"),
        ] {
            let resp = client
                .request(Method::OPTIONS, format!("http://{addr}{path}"))
                .header("origin", "http://page.example")
                .header("access-control-request-method", method)
                .header(
                    "access-control-request-headers",
                    "authorization,content-type",
                )
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let list = |name: &str| resp.headers()[name].to_str().unwrap().to_ascii_lowercase();
            assert_eq!(list("access-control-allow-origin"), "*");
            assert_eq!(
                list("access-control-allow-methods"),
                "get,post,put,delete,options"
            );
            assert_eq!(
                list("access-control-allow-headers"),
                "authorization,content-type"
            );
            assert!(
                !resp
                    .headers()
                    .contains_key("access-control-allow-credentials")
            );
        }

        // (path, status): errors need the headers too, or the page cannot show their text.
        for (path, status) in [
            (format!("/convert?sub={}", RAW_SUB.replace('#', "%23")), 200),
            ("/convert".into(), 400),
            ("/convert?sub=http://does-not-exist.invalid/".into(), 502),
            ("/profiles/x".into(), 401),
            ("/s/x".into(), 404),
            ("/nowhere".into(), 404),
            ("/profiles".into(), 405),
        ] {
            let resp = client
                .get(format!("http://{addr}{path}"))
                .header("origin", "http://page.example")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), status, "{path}");
            assert_eq!(resp.headers()["access-control-allow-origin"], "*", "{path}");
            assert_eq!(
                resp.headers()["access-control-expose-headers"],
                "x-ssconv-warnings,content-disposition,subscription-userinfo,\
                 profile-update-interval,profile-web-page-url",
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn private_networks_stay_closed_to_other_pages() {
        let upstream = spawn_upstream().await;
        let (open, _tmp) = spawn_test_server(false).await;
        let (private, _tmp2) = spawn_test_server(true).await;
        let sub = secret_url(upstream, "nodes");
        let client = http_client();
        let allowed = async |addr, host: &str, origin: &str| {
            let mut seen = Vec::new();
            for method in [Method::GET, Method::OPTIONS] {
                let resp = client
                    .request(method, format!("http://{addr}/convert"))
                    .query(&[("sub", &sub)])
                    .header("host", host)
                    .header("origin", origin)
                    .header("access-control-request-method", "GET")
                    .send()
                    .await
                    .unwrap();
                let vary = resp.headers().get_all("vary").iter();
                let vary: Vec<_> = vary.map(|v| v.to_str().unwrap().to_lowercase()).collect();
                assert!(vary.join(",").contains("origin"), "{vary:?}");
                let allowed = resp.headers().get("access-control-allow-origin");
                seen.push(allowed.map(|v| v.to_str().unwrap().to_string()));
            }
            assert_eq!(seen[0], seen[1], "{host} {origin}");
            seen.remove(0)
        };

        for (host, origin, expected) in [
            ("192.168.1.2:7694", "http://192.168.1.2:7695", true),
            ("Nas.lan:7694", "https://nas.lan", true),
            ("nas.lan", "http://nas.lan:7695", true),
            ("[fd00::1]:7694", "http://[fd00::1]:7695", true),
            ("localhost:7694", "http://127.0.0.1:7695", true),
            ("127.0.0.1:7694", "http://[::1]:7695", true),
            ("[::1]:7694", "http://localhost:3000", true),
            ("192.168.1.2:7694", "http://localhost:7695", false),
            ("localhost:7694", "http://192.168.1.2:7695", false),
            ("localhost:7694", "https://evil.example", false),
            ("localhost:7694", "http://localhost.evil.example", false),
            ("nas.lan:7694", "http://evil.nas.lan", false),
            ("nas.lan:7694", "http://nas.lan@evil.example", false),
            ("localhost:7694", "null", false),
        ] {
            let seen = allowed(private, host, origin).await;
            assert_eq!(
                seen.as_deref(),
                expected.then_some(origin),
                "{host} {origin}"
            );
            assert_eq!(allowed(open, host, origin).await.as_deref(), Some("*"));
        }
    }

    #[tokio::test]
    async fn stalled_uploads_are_ended() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (addr, _tmp) = spawn_test_server(false).await;
        let (id, token) = create_link(addr, &json!({"subscriptions": [RAW_SUB]})).await;
        for (method, path) in [("POST", "/profiles"), ("PUT", &format!("/profiles/{id}"))] {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\
                 Content-Length: 1000\r\n\r\n{{"
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            // Ends only when the server closes the connection
            let read = socket.read_to_string(&mut response);
            let in_time = tokio::time::timeout(Duration::from_secs(5), read).await;
            in_time.expect("still open").unwrap();
            assert!(response.starts_with("HTTP/1.1 408"), "{response}");
        }
    }

    #[tokio::test]
    async fn deeply_nested_requests_are_refused() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let (id, token) = create_link(addr, &json!({"subscriptions": [RAW_SUB]})).await;
        let own = format!("http://{addr}/profiles/{id}");
        let client = http_client();
        for (depth, expected) in [(125, 200), (126, 400), (127, 400), (50_000, 400)] {
            let body = format!(
                r#"{{"subscriptions":["{RAW_SUB}"],"x":{}{}}}"#,
                "[".repeat(depth),
                "]".repeat(depth)
            );
            let put = client.put(&own).bearer_auth(&token).body(body.clone());
            assert_eq!(put.send().await.unwrap().status(), expected, "{depth}");
            let post = client.post(format!("http://{addr}/profiles")).body(body);
            let created = post.send().await.unwrap().status();
            assert_eq!(created, if expected == 200 { 201 } else { 400 }, "{depth}");
            let read = client.get(&own).bearer_auth(&token).send().await.unwrap();
            assert_eq!(read.status(), 200, "{depth}");
            assert_eq!(get(addr, &format!("/s/{id}"), &[]).await.0, 200);
        }
    }

    #[tokio::test]
    async fn a_taken_port_stops_the_start_before_any_file_is_touched() {
        let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let result = serve(ServeOptions {
            listen: taken.local_addr().unwrap().to_string(),
            cache_dir: Some(tmp.path().join("cache")),
            cache_ttl: 1,
            profile_dir: Some(tmp.path().join("profiles")),
            max_profiles: 1,
            allow_private_ips: false,
        });
        assert!(result.await.is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn targets_have_their_content_type_and_version() {
        let (addr, _tmp) = spawn_test_server(false).await;
        let client = http_client();
        let request = json!({
            "subscriptions": [RAW_SUB, "ssr://ZXhhbXBsZS5jb206MTphdXRoX2NoYWluX2E6YWVzLTI1Ni1jZmI6cGxhaW46Y0hjLz9yZW1hcmtzPVUxTlM"],
            "rule_sets": [{"source": "geosite:cn", "policy": "DIRECT"}],
        });
        let (id, _) = create_link(addr, &request).await;
        let mut sing_box = request.clone();
        sing_box["target"] = json!("sing-box");
        let q = request::encode_request(&serde_json::from_value(sing_box).unwrap()).unwrap();
        let short = format!("/s/{id}?target=sing-box");
        let fetch = async |path: &str, user_agent: &str| {
            client
                .get(format!("http://{addr}{path}"))
                .header("user-agent", user_agent)
                .send()
                .await
                .unwrap()
        };

        for path in [format!("/convert?q={q}"), short.clone()] {
            let mut bodies = Vec::new();
            for user_agent in [
                "SFA/1.12.0 (588; sing-box 1.12.0; language en)",
                "sing-box 1.14.3",
                "curl/8",
            ] {
                let resp = fetch(&path, user_agent).await;
                assert_eq!(resp.status(), 200, "{path}");
                assert_eq!(
                    resp.headers()["content-type"],
                    "application/json; charset=utf-8"
                );
                let warnings = resp.headers()["x-ssconv-warnings"].to_str().unwrap();
                let warnings: Vec<String> = serde_json::from_str(warnings).unwrap();
                assert!(warnings.iter().any(|w| w.contains("SSR")), "{warnings:?}");
                let body = resp.text().await.unwrap();
                let config: Value = serde_json::from_str(&body).unwrap();
                assert!(config["outbounds"].is_array());
                bodies.push(body);
            }
            assert_ne!(bodies[0], bodies[1], "{path}");
            assert_eq!(bodies[1], bodies[2], "{path}");

            let resp = fetch(&path, "sing-box 1.11.4").await;
            assert_eq!(resp.status(), 400);
            assert!(resp.text().await.unwrap().contains("1.11.4"));
        }

        // The Clash answer has no such header, whatever was skipped.
        let resp = fetch(&format!("/s/{id}"), "sing-box 1.11.4").await;
        assert_eq!(resp.headers()["content-type"], "text/yaml; charset=utf-8");
        assert!(!resp.headers().contains_key("x-ssconv-warnings"));

        let (id, _) = create_link(addr, &json!({"subscriptions": [RAW_SUB]})).await;
        let resp = fetch(&format!("/s/{id}?target=v2ray"), "x").await;
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()["content-type"],
            "application/json; charset=utf-8"
        );
    }

    #[test]
    fn harmless_headers() {
        for (name, value, expected) in [
            (
                "subscription-userinfo",
                "upload=1; download=2; total=3; expire=4",
                true,
            ),
            (
                "subscription-userinfo",
                "upload=0;download=1.5;reset_day=3;",
                true,
            ),
            ("subscription-userinfo", "", false),
            ("subscription-userinfo", "upload=1; user=bob", false),
            ("subscription-userinfo", "upload=1; T0KEN=1", false),
            ("subscription-userinfo", "upload=1; https://h/?a=1", false),
            ("subscription-userinfo", "upload=1, 2", false),
            (
                "subscription-userinfo",
                "upload=5; download=6; total=1073741824; expire=",
                true,
            ),
            ("subscription-userinfo", "upload", false),
            ("subscription-userinfo", "=1", false),
            ("profile-update-interval", "24", true),
            ("profile-update-interval", " 0.5 ", true),
            ("profile-update-interval", "24h", false),
            ("profile-update-interval", ".", false),
            ("profile-update-interval", "", false),
            ("profile-web-page-url", "1", false),
            ("content-disposition", "attachment", false),
        ] {
            assert_eq!(is_harmless_header(name, value), expected, "{name}: {value}");
        }
    }

    #[test]
    fn sing_box_version_comes_from_the_user_agent() {
        for (user_agent, expected) in [
            (
                "SFA/1.12.0 (588; sing-box 1.12.0; language en_US)",
                Some("1.12.0"),
            ),
            ("sing-box 1.14.3", Some("1.14.3")),
            ("sing-box/1.15.0-beta.8", Some("1.15.0")),
            ("sing-box-app/3 sing-box 1.13", Some("1.13")),
            ("sing-box", None),
            ("sing-box unknown", None),
            ("sing-box-1.12", None),
            ("clash.meta/1.19", None),
        ] {
            assert_eq!(
                sing_box_version(user_agent).as_deref(),
                expected,
                "{user_agent}"
            );
        }
    }

    #[test]
    fn warnings_header_is_ascii_json_of_limited_size() {
        let decode = |warnings: &[String]| -> Vec<String> {
            let header = warnings_header(warnings).unwrap();
            assert!(header.len() <= MAX_WARNINGS_HEADER_BYTES);
            assert!(header.as_bytes().iter().all(|b| (b' '..=b'~').contains(b)));
            serde_json::from_slice(header.as_bytes()).unwrap()
        };
        assert!(warnings_header(&[]).is_none());
        let odd = vec!["节点 🇭🇰 \"1\"\r\n\u{7f}\\".to_string(), "b".into()];
        assert_eq!(decode(&odd), odd);

        let many: Vec<String> = (0..100)
            .map(|i| format!("{i} {}", "节".repeat(20)))
            .collect();
        let kept = decode(&many);
        let (last, kept) = kept.split_last().unwrap();
        assert!(kept.len() > 20 && kept == &many[..kept.len()]);
        assert_eq!(*last, format!("and {} more", 100 - kept.len()));
        assert_eq!(decode(&["x".repeat(5000)]), ["and 1 more"]);
    }

    /// Requests whose every secret contains `MARK`, with the status a short link to them has.
    fn leaky_requests(upstream: std::net::SocketAddr) -> Vec<(Value, u16)> {
        let request = |sub: &str, rules: &str, policy: &str| {
            json!({
                "subscriptions": [secret_url(upstream, sub)],
                "rule_sets": [{"source": secret_url(upstream, rules), "policy": policy,
                    "behavior": "classical", "inline": true}],
                "tailscale_outbounds": [{"name": "home", "auth_key": format!("tskey-auth-{MARK}")}],
            })
        };
        vec![
            (request("nodes", "rules.list", "Proxy"), 200),
            (request("denied", "rules.list", "Proxy"), 502),
            (request("moved", "rules.list", "Proxy"), 502),
            (request("junk", "rules.list", "Proxy"), 400),
            (request("nodes", "denied", "Proxy"), 502),
            (
                json!({"subscriptions": [format!("http://private-host.invalid/{MARK}")]}),
                502,
            ),
        ]
    }

    #[tokio::test]
    async fn short_link_errors_say_nothing_about_the_request() {
        let (addr, _tmp) = spawn_test_server(true).await;
        let upstream = spawn_upstream().await;
        let mut requests = leaky_requests(upstream);
        // Only wrong for some targets or at generation time, so it can be stored.
        requests.push((
            json!({"subscriptions": [RAW_SUB], "final_policy": MARK, "target": "sing-box"}),
            400,
        ));
        requests.push((
            json!({"subscriptions": [RAW_SUB], "target": "clash",
                "rule_sets": [{"source": format!("http://{upstream}/{MARK}.mrs"), "policy": "Proxy"}]}),
            200,
        ));
        for (request, expected) in requests {
            let (id, token) = create_link(addr, &request).await;
            for target in ["", "?target=clash", "?target=sing-box", "?target=v2ray"] {
                let (status, body) = get(addr, &format!("/s/{id}{target}"), &[]).await;
                if target.is_empty() {
                    assert_eq!(status, expected, "{request}: {body}");
                }
                if status != 200 {
                    for secret in [MARK, "127.0.0.1", &upstream.port().to_string(), ".invalid"] {
                        assert!(!body.contains(secret), "{target} {request}: {body}");
                    }
                    assert!(!body.contains(&id), "{body}");
                }
            }
            // Nor does the management route, without the right token
            let wrong = http_client()
                .get(format!("http://{addr}/profiles/{id}"))
                .bearer_auth(&token[1..])
                .send()
                .await
                .unwrap();
            assert_eq!(wrong.text().await.unwrap(), "wrong edit token");
        }
    }

    #[tokio::test]
    async fn server_log_has_no_secrets() {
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

        let (addr, _tmp) = spawn_test_server(true).await;
        let upstream = spawn_upstream().await;
        // A plain socket, because an HTTP client would log the URL itself.
        let send = async |method: &str, path: &str, token: &str, body: &str| {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).await.unwrap();
            let status: u16 = response[9..12].parse().unwrap();
            let body = response.split_once("\r\n\r\n").unwrap().1.to_string();
            (status, body)
        };

        let mut secrets = vec![MARK.to_string(), NODE_PASSWORD.into()];
        let path = format!(
            "/convert?sub=ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388&tailscale=auth-key={MARK}"
        );
        let (status, body) = send("GET", &path, "x", "").await;
        assert_eq!(status, 200, "{body}");
        // The key was really in play.
        assert!(body.contains(MARK), "{body}");

        for (request, expected) in leaky_requests(upstream) {
            let q = request::encode_request(&serde_json::from_value(request.clone()).unwrap());
            let (status, _) = send("GET", &format!("/convert?q={}", q.unwrap()), "x", "").await;
            assert_eq!(status, expected, "{request}");

            let request = request.to_string();
            let (status, body) = send("POST", "/profiles", "x", &request).await;
            assert_eq!(status, 201, "{body}");
            let created: Value = serde_json::from_str(&body).unwrap();
            let id = created["id"].as_str().unwrap();
            let token = created["token"].as_str().unwrap();
            secrets.extend([id.to_string(), token.to_string()]);

            let own = format!("/profiles/{id}");
            assert_eq!(send("GET", &format!("/s/{id}"), "x", "").await.0, expected);
            send("GET", &format!("/s/{id}?target=v2ray"), "x", "").await;
            assert_eq!(send("GET", &format!("/s/{id}/"), "x", "").await.0, 404);
            assert_eq!(send("GET", &own, token, "").await.0, 200);
            assert_eq!(send("GET", &own, MARK, "").await.0, 403);
            assert_eq!(send("PUT", &own, token, &request).await.0, 200);
            assert_eq!(
                send("PUT", &own, token, &format!("{{\"{MARK}")).await.0,
                400
            );
            assert_eq!(send("DELETE", &own, token, "").await.0, 204);
            assert_eq!(send("GET", &format!("/s/{id}"), "x", "").await.0, 404);
        }

        let output = std::fs::read_to_string(log.path()).unwrap();
        for route in ["/convert", "/s/{id}", "/profiles/{id}"] {
            assert!(output.contains(route), "{route}: {output}");
        }
        assert!(output.contains("fetching subscription 1 from 127.0.0.1"));
        assert!(output.contains("upstream returned HTTP 403"));
        for line in output.lines() {
            for secret in &secrets {
                assert!(!line.contains(secret), "{secret} in {line}");
            }
        }
    }
}
