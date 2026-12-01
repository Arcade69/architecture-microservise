mod common;

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use common::{env_bool, JwtConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, env, net::SocketAddr, sync::Arc};
use tokio::sync::RwLock;
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
struct AuthState {
    inner: Arc<AuthInner>,
}

struct AuthInner {
    jwt: JwtConfig,
    google: Option<GoogleConfig>,
    dev_login_enabled: bool,
    flows: RwLock<HashMap<String, String>>,
    users: RwLock<HashMap<String, Vec<String>>>,
}

#[derive(Clone)]
struct GoogleConfig {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

impl GoogleConfig {
    fn from_env() -> Result<Option<Self>, String> {
        let optional_env = |name: &str| {
            env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty())
        };
        let values = (
            optional_env("GOOGLE_CLIENT_ID"),
            optional_env("GOOGLE_CLIENT_SECRET"),
            optional_env("GOOGLE_REDIRECT_URI"),
        );
        match values {
            (None, None, None) => Ok(None),
            (Some(client_id), Some(client_secret), Some(redirect_uri)) => Ok(Some(Self {
                client_id,
                client_secret,
                redirect_uri,
            })),
            _ => Err(
                "GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI must all be set"
                    .to_owned(),
            ),
        }
    }
}

#[derive(Deserialize)]
struct DevLoginQuery {
    #[serde(rename = "as")]
    user: String,
}

#[derive(Serialize)]
struct TokenResponse {
    token: String,
    token_type: &'static str,
    expires_in: u64,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct GoogleToken {
    access_token: String,
}

#[derive(Deserialize)]
struct GoogleProfile {
    sub: String,
    #[serde(default)]
    email_verified: bool,
}

#[derive(Serialize)]
struct AuthError {
    error: String,
    detail: String,
}

impl AuthInner {
    fn token_for(&self, user_id: &str, roles: Vec<String>) -> Result<TokenResponse, String> {
        self.jwt
            .issue(user_id, roles)
            .map(|token| TokenResponse {
                token,
                token_type: "Bearer",
                expires_in: 15 * 60,
            })
            .map_err(|error| format!("Failed to issue token: {error}"))
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok"}))
}

async fn dev_login(
    State(state): State<AuthState>,
    Query(query): Query<DevLoginQuery>,
) -> Result<Json<TokenResponse>, AuthHttpError> {
    if !state.inner.dev_login_enabled {
        return Err(AuthHttpError::not_found());
    }
    let user = query.user.trim().to_lowercase();
    if user.is_empty() || user.chars().count() > 100 {
        return Err(AuthHttpError::bad_request(
            "invalid_user",
            "The 'as' value must contain 1 to 100 characters.",
        ));
    }
    let roles = if user == "ana" {
        vec!["user".to_owned(), "admin".to_owned()]
    } else {
        vec!["user".to_owned()]
    };
    let token = state
        .inner
        .token_for(&format!("dev:{user}"), roles)
        .map_err(AuthHttpError::internal)?;
    Ok(Json(token))
}

async fn login(State(state): State<AuthState>) -> Result<Redirect, AuthHttpError> {
    let google = state
        .inner
        .google
        .as_ref()
        .ok_or_else(|| {
            AuthHttpError::configuration(
                "Google OAuth is not configured. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI.",
            )
        })?;

    let csrf_state = Uuid::new_v4().to_string();
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    state
        .inner
        .flows
        .write()
        .await
        .insert(csrf_state.clone(), verifier);

    let mut url = Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
        .map_err(|error| AuthHttpError::internal(error.to_string()))?;
    url.query_pairs_mut()
        .append_pair("client_id", &google.client_id)
        .append_pair("redirect_uri", &google.redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid email profile")
        .append_pair("state", &csrf_state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("access_type", "online")
        .append_pair("prompt", "select_account");
    Ok(Redirect::temporary(url.as_str()))
}

async fn callback(
    State(state): State<AuthState>,
    Query(query): Query<CallbackQuery>,
) -> Result<Json<TokenResponse>, AuthHttpError> {
    if let Some(error) = query.error {
        return Err(AuthHttpError::bad_request("google_login_failed", &error));
    }
    let callback_state = query
        .state
        .ok_or_else(|| AuthHttpError::bad_request("missing_state", "Missing OAuth state."))?;
    let verifier = state
        .inner
        .flows
        .write()
        .await
        .remove(&callback_state)
        .ok_or_else(|| {
            AuthHttpError::bad_request(
                "invalid_state",
                "The OAuth state is invalid or has already been used.",
            )
        })?;
    let code = query
        .code
        .ok_or_else(|| AuthHttpError::bad_request("missing_code", "Missing authorization code."))?;
    let google = state
        .inner
        .google
        .as_ref()
        .ok_or_else(|| AuthHttpError::configuration("Google OAuth is not configured."))?;

    let client = reqwest::Client::new();
    let response = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("client_id", google.client_id.as_str()),
            ("client_secret", google.client_secret.as_str()),
            ("code", code.as_str()),
            ("grant_type", "authorization_code"),
            ("redirect_uri", google.redirect_uri.as_str()),
            ("code_verifier", verifier.as_str()),
        ])
        .send()
        .await
        .map_err(|error| AuthHttpError::upstream(error.to_string()))?;
    if !response.status().is_success() {
        let detail = response.text().await.unwrap_or_default();
        return Err(AuthHttpError::upstream(format!(
            "Google token exchange failed: {detail}"
        )));
    }
    let google_token: GoogleToken = response
        .json()
        .await
        .map_err(|error| AuthHttpError::upstream(error.to_string()))?;
    let profile_response = client
        .get("https://openidconnect.googleapis.com/v1/userinfo")
        .bearer_auth(google_token.access_token)
        .send()
        .await
        .map_err(|error| AuthHttpError::upstream(error.to_string()))?;
    if !profile_response.status().is_success() {
        return Err(AuthHttpError::upstream(
            "Google rejected the access token while loading the profile.".to_owned(),
        ));
    }
    let profile: GoogleProfile = profile_response
        .json()
        .await
        .map_err(|error| AuthHttpError::upstream(error.to_string()))?;
    if !profile.email_verified {
        return Err(AuthHttpError::forbidden(
            "Google did not verify this email address.",
        ));
    }

    let user_id = format!("google:{}", profile.sub);
    let mut users = state.inner.users.write().await;
    let roles = users
        .entry(user_id.clone())
        .or_insert_with(|| vec!["user".to_owned()])
        .clone();
    drop(users);

    let token = state
        .inner
        .token_for(&user_id, roles)
        .map_err(AuthHttpError::internal)?;
    Ok(Json(token))
}

struct AuthHttpError {
    status: StatusCode,
    error: String,
    detail: String,
}

impl AuthHttpError {
    fn bad_request(error: &str, detail: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: error.to_owned(),
            detail: detail.to_owned(),
        }
    }

    fn forbidden(detail: &str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error: "forbidden".to_owned(),
            detail: detail.to_owned(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: "not_found".to_owned(),
            detail: "This route is disabled.".to_owned(),
        }
    }

    fn configuration(detail: &str) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: "oauth_not_configured".to_owned(),
            detail: detail.to_owned(),
        }
    }

    fn upstream(detail: String) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            error: "upstream_oauth_error".to_owned(),
            detail,
        }
    }

    fn internal(detail: String) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "internal_error".to_owned(),
            detail,
        }
    }
}

impl IntoResponse for AuthHttpError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(AuthError {
                error: self.error,
                detail: self.detail,
            }),
        )
            .into_response()
    }
}

fn app() -> Result<Router, String> {
    let google = GoogleConfig::from_env()?;
    let dev_login_enabled =
        env_bool("DEV_LOGIN_ENABLED", google.is_none());
    let state = AuthState {
        inner: Arc::new(AuthInner {
            jwt: JwtConfig::from_env()?,
            google,
            dev_login_enabled,
            flows: RwLock::new(HashMap::new()),
            users: RwLock::new(HashMap::new()),
        }),
    };
    Ok(Router::new()
        .route("/health", get(health))
        .route("/dev-login", get(dev_login))
        .route("/login", get(login))
        .route("/callback", get(callback))
        .with_state(state))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = env::var("AUTH_PORT")
        .unwrap_or_else(|_| "8081".to_owned())
        .parse::<u16>()?;
    let address: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("Auth service listening on http://{address}");
    println!("Development login: GET /dev-login?as=ana");
    println!("Google login: GET /login");
    axum::serve(listener, app()?)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
