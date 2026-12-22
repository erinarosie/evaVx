use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Path, Query, Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{env, fs, path::Path as FsPath};
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

use evavx_core::auth::{AuthManager, Role};

#[derive(Clone)]
struct AppState {
    events_path: String,
    alerts_path: String,
    timeline_path: String,
    iocs_path: String,
    database_path: String,
    auth: AuthManager,
}

async fn security_headers(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );

    if is_api {
        headers.insert(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        );
    }

    response
}

#[derive(Deserialize)]
struct EventQuery {
    limit: Option<u32>,
    offset: Option<u64>,
    severity: Option<String>,
    category: Option<String>,
    event_type: Option<String>,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    role: String,
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    role: Option<String>,
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct RegisterRequest {
    username: String,
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct ForgotPasswordRequest {
    email: String,
}

#[derive(Deserialize)]
struct ResetPasswordRequest {
    token: String,
    new_password: String,
}

#[derive(Deserialize)]
struct VerificationQuery {
    token: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(alias = "email", alias = "identifier")]
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct ResendVerificationRequest {
    email: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn required_role(path: &str) -> Role {
    if path.starts_with("/api/users") {
        Role::Admin
    } else if path == "/api/brain" || path == "/api/timeline" {
        Role::Analyst
    } else {
        Role::Viewer
    }
}

async fn require_auth(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let token = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match token.and_then(|t| state.auth.authenticate(t)) {
        Some(role) => {
            let required = required_role(request.uri().path());

            if !role.permits(required) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(ErrorResponse {
                        error: "Insufficient permissions".into(),
                    }),
                )
                    .into_response();
            }

            request.extensions_mut().insert(role);
            next.run(request).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Authentication required".into(),
            }),
        )
            .into_response(),
    }
}

fn local_dev_verification_enabled(public_url: &str) -> bool {
    let enabled = env::var("EVAVX_DEV_EMAIL_VERIFICATION")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);

    let local_url = public_url.starts_with("http://127.0.0.1")
        || public_url.starts_with("http://localhost")
        || public_url.starts_with("http://[::1]");

    enabled && local_url
}

fn is_public_https_url(public_url: &str) -> bool {
    let Some(host) = public_url
        .trim()
        .strip_prefix("https://")
        .and_then(|value| value.split('/').next())
    else {
        return false;
    };

    !host.is_empty()
        && host.contains('.')
        && !host.contains('@')
        && !host.contains(' ')
        && !host.starts_with("localhost")
        && !host.starts_with("127.")
        && !host.starts_with("[::1]")
        && !host.contains('?')
        && !host.contains('#')
}

async fn register(
    State(state): State<AppState>,
    Json(credentials): Json<RegisterRequest>,
) -> Response {
    if env::var("EVAVX_ALLOW_REGISTRATION")
        .map(|value| value == "0" || value.eq_ignore_ascii_case("false"))
        .unwrap_or(false)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Registration is disabled by the administrator"})),
        )
            .into_response();
    }

    let public_url =
        env::var("EVAVX_PUBLIC_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let public_url = public_url.trim_end_matches('/');

    if !local_dev_verification_enabled(public_url) && !is_public_https_url(public_url) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "Public HTTPS URL is unavailable. Start the Cloudflare tunnel before registering or resending verification emails."
            })),
        ).into_response();
    }

    let token = match state.auth.create_user_with_email(
        &credentials.username,
        &credentials.email,
        &credentials.password,
        Role::Viewer,
    ) {
        Ok(token) => token,
        Err(error) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
        }
    };

    let link = format!("{}/verify?token={}", public_url, token);

    if local_dev_verification_enabled(public_url) {
        return (
            StatusCode::CREATED,
            Json(json!({
                "status": "development_verification",
                "verification_url": link,
                "message": "Local development account created. Open the verification link to activate it."
            })),
        ).into_response();
    }

    let html = format!(
        "<h2>Verify your evaVx account</h2>\
         <p>Complete your registration by verifying your email address.</p>\
         <p><a href=\"{}\">Verify email address</a></p>\
         <p>This link can only be used once.</p>",
        link
    );

    match evavx_core::email::send_html_email(&credentials.email, "Verify your evaVx account", &html)
        .await
    {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({"status": "verification_email_sent"})),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(error = %error, "Registration verification email failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "Account created but verification email could not be sent. Configure SMTP or enable localhost development verification, then resend the link."
                })),
            ).into_response()
        }
    }
}

async fn resend_verification(
    State(state): State<AppState>,
    Json(input): Json<ResendVerificationRequest>,
) -> Response {
    let public_url =
        env::var("EVAVX_PUBLIC_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let public_url = public_url.trim_end_matches('/');

    if !local_dev_verification_enabled(public_url) && !is_public_https_url(public_url) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "Public HTTPS URL is unavailable. Start the Cloudflare tunnel before registering or resending verification emails."
            })),
        ).into_response();
    }

    match state.auth.issue_verification(&input.email) {
        Ok(Some((_username, email, token))) => {
            let link = format!("{}/verify?token={}", public_url, token);

            if local_dev_verification_enabled(public_url) {
                return Json(json!({
                    "status": "development_verification",
                    "verification_url": link,
                    "message": "Open this local verification link to activate the account."
                }))
                .into_response();
            }

            let html = format!(
                "<h2>Verify your evaVx account</h2>\
                 <p><a href=\"{}\">Verify email address</a></p>",
                link
            );

            match evavx_core::email::send_html_email(&email, "Verify your evaVx account", &html)
                .await
            {
                Ok(()) => Json(json!({
                    "status": "accepted",
                    "message": "If the account is pending verification, a new link has been sent."
                }))
                .into_response(),
                Err(error) => {
                    tracing::error!(error = %error, "Resend verification email failed");
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error": "Email delivery is unavailable. Configure SMTP or enable localhost development verification."})),
                    ).into_response()
                }
            }
        }
        Ok(None) => Json(json!({
            "status": "accepted",
            "message": "If the account is pending verification, a new link has been sent."
        }))
        .into_response(),
        Err(error) => internal_error("resend_verification", error),
    }
}

async fn verify_email(
    State(state): State<AppState>,
    Query(query): Query<VerificationQuery>,
) -> Response {
    match state.auth.verify_email(&query.token) {
        Ok(true) => Json(json!({
            "status": "verified",
            "message": "Email verified. You can now sign in."
        }))
        .into_response(),
        Ok(false) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Verification link is invalid or has already been used"})),
        )
            .into_response(),
        Err(error) => internal_error("verify_email", error),
    }
}

async fn forgot_password(
    State(state): State<AppState>,
    Json(input): Json<ForgotPasswordRequest>,
) -> Response {
    let generic = || {
        Json(json!({
            "status": "accepted",
            "message": "If the verified account exists, a password reset email will be sent."
        }))
    };

    let public_url =
        env::var("EVAVX_PUBLIC_BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    if !is_public_https_url(&public_url) {
        tracing::warn!("Password reset email not sent because a public HTTPS URL is unavailable");
        return (StatusCode::ACCEPTED, generic()).into_response();
    }
    let base = public_url.trim_end_matches('/');

    match state.auth.issue_password_reset(&input.email) {
        Ok(Some((_username, token))) => {
            let link = format!("{}/reset-password?token={}", base, token);

            let html = format!(
                "<h2>Reset your evaVx password</h2>\
                 <p>Use the link below to reset your password.</p>\
                 <p><a href=\"{}\">Reset password</a></p>\
                 <p>This link expires in one hour. If you did not request this, ignore this email.</p>",
                link
            );

            if let Err(error) =
                evavx_core::email::send_html_email(&input.email, "Reset your evaVx password", &html)
                    .await
            {
                if let Err(invalidation_error) = state.auth.invalidate_password_reset(&token) {
                    tracing::error!(
                        error = %invalidation_error,
                        "Could not invalidate undelivered password reset token"
                    );
                }
                tracing::error!(error = %error, "Password reset email delivery failed");
            }
        }
        Ok(None) => {}
        Err(error) => tracing::error!(error = %error, "Password reset request failed"),
    }

    (StatusCode::ACCEPTED, generic()).into_response()
}

async fn reset_password(
    State(state): State<AppState>,
    Json(input): Json<ResetPasswordRequest>,
) -> Response {
    match state.auth.reset_password(&input.token, &input.new_password) {
        Ok(true) => Json(json!({
            "status": "password_updated",
            "message": "Password updated. Sign in using your new password."
        }))
        .into_response(),
        Ok(false) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Reset link is invalid or expired"})),
        )
            .into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response(),
    }
}

async fn login(State(state): State<AppState>, Json(credentials): Json<LoginRequest>) -> Response {
    match state
        .auth
        .login(&credentials.username, &credentials.password)
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid username or password".into(),
            }),
        )
            .into_response(),
    }
}

async fn logout(State(state): State<AppState>, request: Request) -> Response {
    let token = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));

    match token {
        Some(token) => match state.auth.revoke(token) {
            Ok(_) => Json(json!({"status": "logged_out"})).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn list_users(State(state): State<AppState>, Extension(_role): Extension<Role>) -> Response {
    match state.auth.list_users() {
        Ok(users) => Json(users).into_response(),
        Err(e) => internal_error("list_users", e),
    }
}

async fn create_user(
    State(state): State<AppState>,
    Json(input): Json<CreateUserRequest>,
) -> Response {
    let role = match Role::parse(&input.role) {
        Ok(role) => role,
        Err(error) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
        }
    };

    match state
        .auth
        .create_user(&input.username, &input.password, role)
    {
        Ok(()) => (StatusCode::CREATED, Json(json!({"status": "created"}))).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response(),
    }
}

async fn update_user(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(input): Json<UpdateUserRequest>,
) -> Response {
    let role = match input.role {
        Some(value) => match Role::parse(&value) {
            Ok(role) => Some(role),
            Err(error) => {
                return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
            }
        },
        None => None,
    };

    match state.auth.update_user(&username, role, input.enabled) {
        Ok(()) => Json(json!({"status": "updated"})).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response(),
    }
}

fn internal_error(context: &str, error: String) -> Response {
    tracing::error!(context = context, error = %error, "Request failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": "Internal server error"})),
    )
        .into_response()
}

fn read_jsonl(path: &str) -> Result<Vec<Value>, String> {
    if !FsPath::new(path).exists() {
        return Ok(Vec::new());
    }

    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(|e| e.to_string()))
        .collect()
}

async fn status(State(state): State<AppState>) -> Response {
    let store = match evavx_core::api_database::ApiEventStore::open(&state.database_path) {
        Ok(v) => v,
        Err(e) => return internal_error("status", e),
    };

    let events = match store.count() {
        Ok(v) => v,
        Err(e) => return internal_error("status", e),
    };

    let alerts = match read_jsonl(&state.alerts_path) {
        Ok(v) => v,
        Err(e) => return internal_error("status", e),
    };

    let high_alerts = alerts
        .iter()
        .filter(|a| {
            matches!(
                a["severity"].as_str().unwrap_or("").to_lowercase().as_str(),
                "high" | "critical"
            )
        })
        .count();

    Json(json!({
        "status": "online",
        "events": events,
        "alerts": alerts.len(),
        "high_alerts": high_alerts,
        "storage": "sqlite"
    }))
    .into_response()
}

async fn events(State(state): State<AppState>, Query(query): Query<EventQuery>) -> Response {
    let store = match evavx_core::api_database::ApiEventStore::open(&state.database_path) {
        Ok(v) => v,
        Err(e) => return internal_error("events", e),
    };

    match store.query(
        query.limit.unwrap_or(100).clamp(1, 500),
        query.offset.unwrap_or(0),
        query.severity.as_deref(),
        query.category.as_deref(),
        query.event_type.as_deref(),
    ) {
        Ok(page) => Json(page).into_response(),
        Err(e) => internal_error("events", e),
    }
}

async fn alerts(State(state): State<AppState>) -> Response {
    match read_jsonl(&state.alerts_path) {
        Ok(v) => Json(Value::Array(v)).into_response(),
        Err(e) => internal_error("alerts", e),
    }
}

async fn timeline(State(state): State<AppState>) -> Response {
    if !FsPath::new(&state.timeline_path).exists() {
        return Json(json!({"total_entries": 0, "entries": []})).into_response();
    }

    match fs::read_to_string(&state.timeline_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal_error("timeline", e),
    }
}

async fn processes(State(state): State<AppState>) -> Response {
    let events_path = FsPath::new(&state.events_path);
    let graph_path = events_path
        .parent()
        .unwrap_or_else(|| FsPath::new("data/live"))
        .join("process_graph.json");

    if !graph_path.exists() {
        return Json(json!({
            "total_processes": 0,
            "processes": []
        }))
        .into_response();
    }

    match fs::read_to_string(&graph_path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
    {
        Ok(graph) => {
            let processes = graph["processes"]
                .as_object()
                .map(|items| items.values().cloned().collect::<Vec<Value>>())
                .unwrap_or_default();

            Json(json!({
                "total_processes": processes.len(),
                "processes": processes
            }))
            .into_response()
        }
        Err(e) => internal_error("processes", e),
    }
}

async fn brain(State(state): State<AppState>) -> Response {
    match evavx_core::brain::analyze_incident(
        &state.events_path,
        &state.alerts_path,
        &state.iocs_path,
    ) {
        Ok(v) => match serde_json::to_value(v) {
            Ok(data) => Json(data).into_response(),
            Err(e) => internal_error("brain", e.to_string()),
        },
        Err(e) => internal_error("brain", e),
    }
}

#[tokio::main]
async fn main() {
    let env_file = std::env::var_os("EVAVX_ENV_FILE")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| std::path::PathBuf::from(home).join(".config/evavx/.env"))
        });

    match env_file {
        Some(path) => match dotenvy::from_path(&path) {
            Ok(_) => eprintln!("evaVx environment loaded from: {}", path.display()),
            Err(error) => eprintln!(
                "WARNING: Could not load evaVx environment file {}: {}",
                path.display(),
                error
            ),
        },
        None => eprintln!("WARNING: HOME and EVAVX_ENV_FILE are unavailable."),
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let auth = AuthManager::from_env()
        .expect("Set EVAVX_ADMIN_PASSWORD (minimum 14 characters) before starting evaVx");

    let args: Vec<String> = env::args().collect();
    let state = AppState {
        events_path: args
            .get(1)
            .cloned()
            .unwrap_or_else(|| "data/simulation/events.jsonl".into()),
        alerts_path: args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "data/simulation/alerts.jsonl".into()),
        timeline_path: args
            .get(3)
            .cloned()
            .unwrap_or_else(|| "data/simulation/timeline.json".into()),
        iocs_path: args
            .get(4)
            .cloned()
            .unwrap_or_else(|| "data/intel/iocs.json".into()),
        database_path: args
            .get(5)
            .cloned()
            .unwrap_or_else(|| "data/evavx.db".into()),
        auth,
    };

    let store = evavx_core::api_database::ApiEventStore::open(&state.database_path)
        .expect("Could not initialize SQLite database");
    let imported = store
        .import_jsonl(&state.events_path)
        .expect("Could not import events");
    tracing::info!(imported, "Imported events");

    let protected = Router::new()
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/alerts", get(alerts))
        .route("/api/timeline", get(timeline))
        .route("/api/processes", get(processes))
        .route("/api/brain", get(brain))
        .route("/api/logout", post(logout))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{username}", axum::routing::patch(update_user))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let app = Router::new()
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/resend-verification", post(resend_verification))
        .route("/api/verify", get(verify_email))
        .route("/api/password/forgot", post(forgot_password))
        .route("/api/password/reset", post(reset_password))
        .route_service("/verify", ServeFile::new("console/index.html"))
        .route_service("/reset-password", ServeFile::new("console/index.html"))
        .merge(protected)
        .fallback_service(ServeDir::new("console").append_index_html_on_directories(true))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080")
        .await
        .expect("Could not bind evaVx server");

    tracing::info!("evaVx secured API listening on http://127.0.0.1:8080");
    axum::serve(listener, app).await.expect("Server failed");
}

#[cfg(test)]
mod authorization_tests {
    use super::*;

    #[test]
    fn user_management_requires_admin() {
        assert_eq!(required_role("/api/users"), Role::Admin);
        assert_eq!(required_role("/api/users/analyst"), Role::Admin);
    }

    #[test]
    fn investigation_endpoints_require_analyst() {
        assert_eq!(required_role("/api/brain"), Role::Analyst);
        assert_eq!(required_role("/api/timeline"), Role::Analyst);
    }

    #[test]
    fn operational_read_endpoints_allow_viewer() {
        for path in [
            "/api/status",
            "/api/events",
            "/api/alerts",
            "/api/processes",
            "/api/logout",
        ] {
            assert_eq!(required_role(path), Role::Viewer, "path: {path}");
        }
    }

    #[test]
    fn role_hierarchy_matches_endpoint_policy() {
        assert!(Role::Viewer.permits(required_role("/api/status")));
        assert!(!Role::Viewer.permits(required_role("/api/brain")));
        assert!(!Role::Viewer.permits(required_role("/api/users")));

        assert!(Role::Analyst.permits(required_role("/api/brain")));
        assert!(!Role::Analyst.permits(required_role("/api/users")));

        assert!(Role::Admin.permits(required_role("/api/users")));
    }
}
