mod common;

use axum::{
    extract::{Json, Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Extension,
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Utc};
use common::{Claims, JwtConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    sync::Arc,
};
use tokio::sync::RwLock;
use utoipa_swagger_ui::SwaggerUi;
use uuid::Uuid;

const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 100;

#[derive(Clone)]
struct AppState {
    inner: Arc<RwLock<Store>>,
    jwt: JwtConfig,
}

#[derive(Default)]
struct Store {
    tasks: HashMap<Uuid, Task>,
    positions: HashMap<Uuid, u64>,
    next_position: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    id: Uuid,
    owner_id: String,
    title: String,
    description: Option<String>,
    completed: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TaskInput {
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    completed: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TaskPatch {
    #[serde(default)]
    title: PatchField<String>,
    #[serde(default)]
    description: PatchField<Option<String>>,
    #[serde(default)]
    completed: PatchField<bool>,
}

enum PatchField<T> {
    Missing,
    Present(T),
}

impl<T> Default for PatchField<T> {
    fn default() -> Self {
        Self::Missing
    }
}

impl<'de, T> Deserialize<'de> for PatchField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self::Present)
    }
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    after: Option<String>,
    completed: Option<bool>,
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskPage {
    items: Vec<Task>,
    next_cursor: Option<String>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    error_type: &'static str,
    title: &'static str,
    detail: String,
    errors: Option<Value>,
}

impl ApiError {
    fn invalid_task(errors: Value) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            error_type: "invalid-task",
            title: "Invalid task",
            detail: "The task contains invalid fields.".to_owned(),
            errors: Some(errors),
        }
    }

    fn invalid_cursor() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error_type: "invalid-cursor",
            title: "Invalid cursor",
            detail: "The 'after' query parameter is not a valid cursor.".to_owned(),
            errors: None,
        }
    }

    fn invalid_limit() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error_type: "invalid-limit",
            title: "Invalid limit",
            detail: format!("The 'limit' parameter must be between 1 and {MAX_LIMIT}."),
            errors: None,
        }
    }

    fn unauthorized(detail: &'static str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error_type: "unauthorized",
            title: "Unauthorized",
            detail: detail.to_owned(),
            errors: None,
        }
    }

    fn forbidden() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error_type: "forbidden",
            title: "Forbidden",
            detail: "You are not allowed to access this task.".to_owned(),
            errors: None,
        }
    }

    fn not_found(id: Uuid) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error_type: "task-not-found",
            title: "Task not found",
            detail: format!("No task exists with id '{id}'."),
            errors: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({
            "type": format!("urn:task-service:error:{}", self.error_type),
            "title": self.title,
            "status": self.status.as_u16(),
            "detail": self.detail,
        });
        if let Some(errors) = self.errors {
            body["errors"] = errors;
        }
        let mut response = (
            self.status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(body),
        )
            .into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                "Bearer".parse().expect("constant header value"),
            );
        }
        response
    }
}

async fn require_jwt(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("A Bearer token is required."))?;
    let token = authorization
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ApiError::unauthorized(
                "The Authorization header must contain a Bearer token.",
            )
        })?;
    let claims = state
        .jwt
        .verify(token)
        .map_err(|_| ApiError::unauthorized("The Bearer token is invalid or expired."))?;
    request.extensions_mut().insert(claims);
    Ok(next.run(request).await)
}

fn can_access(task: &Task, claims: &Claims) -> bool {
    task.owner_id == claims.sub || claims.has_role("admin")
}

fn validate_title(title: &str) -> Result<String, ApiError> {
    let title = title.trim();
    if title.is_empty() {
        return Err(ApiError::invalid_task(
            json!({"title": "Must not be blank."}),
        ));
    }
    if title.chars().count() > 200 {
        return Err(ApiError::invalid_task(
            json!({"title": "Must contain at most 200 characters."}),
        ));
    }
    Ok(title.to_owned())
}

fn validate_description(description: Option<String>) -> Result<Option<String>, ApiError> {
    if let Some(value) = &description {
        if value.chars().count() > 2_000 {
            return Err(ApiError::invalid_task(
                json!({"description": "Must contain at most 2000 characters."}),
            ));
        }
    }
    Ok(description.map(|value| value.trim().to_owned()))
}

fn encode_cursor(position: u64) -> String {
    URL_SAFE_NO_PAD.encode(position.to_string().as_bytes())
}

fn decode_cursor(cursor: &str) -> Result<u64, ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| ApiError::invalid_cursor())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ApiError::invalid_cursor())?;
    let position = text
        .parse::<u64>()
        .map_err(|_| ApiError::invalid_cursor())?;
    if position == 0 {
        return Err(ApiError::invalid_cursor());
    }
    Ok(position)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn list_tasks(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Query(query): Query<ListQuery>,
) -> Result<Json<TaskPage>, ApiError> {
    if !(1..=MAX_LIMIT).contains(&query.limit) {
        return Err(ApiError::invalid_limit());
    }
    let after = query
        .after
        .as_deref()
        .map(decode_cursor)
        .transpose()?
        .unwrap_or(0);

    let store = state.inner.read().await;
    let mut tasks: Vec<_> = store
        .tasks
        .values()
        .filter(|task| {
            can_access(task, &claims)
                && store.positions[&task.id] > after
                && query
                    .completed
                    .map_or(true, |completed| task.completed == completed)
        })
        .cloned()
        .collect();
    tasks.sort_by_key(|task| store.positions[&task.id]);

    let has_more = tasks.len() > query.limit;
    tasks.truncate(query.limit);
    let next_cursor = if has_more {
        tasks
            .last()
            .map(|task| encode_cursor(store.positions[&task.id]))
    } else {
        None
    };

    Ok(Json(TaskPage {
        items: tasks,
        next_cursor,
    }))
}

async fn create_task(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(input): Json<TaskInput>,
) -> Result<(StatusCode, Json<Task>), ApiError> {
    let title = validate_title(&input.title)?;
    let description = validate_description(input.description)?;
    let now = Utc::now();
    let task = Task {
        id: Uuid::new_v4(),
        owner_id: claims.sub,
        title,
        description,
        completed: input.completed,
        created_at: now,
        updated_at: now,
    };

    let mut store = state.inner.write().await;
    store.next_position += 1;
    let position = store.next_position;
    store.positions.insert(task.id, position);
    store.tasks.insert(task.id, task.clone());

    Ok((StatusCode::CREATED, Json(task)))
}

async fn get_task(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(task_id): Path<Uuid>,
) -> Result<Json<Task>, ApiError> {
    let store = state.inner.read().await;
    let task = store
        .tasks
        .get(&task_id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(task_id))?;
    if !can_access(&task, &claims) {
        return Err(ApiError::forbidden());
    }
    Ok(Json(task))
}

async fn replace_task(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(task_id): Path<Uuid>,
    Json(input): Json<TaskInput>,
) -> Result<Json<Task>, ApiError> {
    let title = validate_title(&input.title)?;
    let description = validate_description(input.description)?;
    let mut store = state.inner.write().await;
    let existing = store
        .tasks
        .get(&task_id)
        .ok_or_else(|| ApiError::not_found(task_id))?;
    if !can_access(existing, &claims) {
        return Err(ApiError::forbidden());
    }
    let task = Task {
        id: task_id,
        owner_id: existing.owner_id.clone(),
        title,
        description,
        completed: input.completed,
        created_at: existing.created_at,
        updated_at: Utc::now(),
    };
    store.tasks.insert(task_id, task.clone());
    Ok(Json(task))
}

async fn patch_task(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(task_id): Path<Uuid>,
    Json(input): Json<TaskPatch>,
) -> Result<Json<Task>, ApiError> {
    if matches!(input.title, PatchField::Missing)
        && matches!(input.description, PatchField::Missing)
        && matches!(input.completed, PatchField::Missing)
    {
        return Err(ApiError::invalid_task(
            json!({"body": "At least one field must be supplied."}),
        ));
    }

    let title = match &input.title {
        PatchField::Missing => None,
        PatchField::Present(title) => Some(validate_title(title)?),
    };
    let description = match input.description {
        PatchField::Missing => None,
        PatchField::Present(description) => Some(validate_description(description)?),
    };

    let mut store = state.inner.write().await;
    let existing = store
        .tasks
        .get_mut(&task_id)
        .ok_or_else(|| ApiError::not_found(task_id))?;
    if !can_access(existing, &claims) {
        return Err(ApiError::forbidden());
    }
    if let Some(title) = title {
        existing.title = title;
    }
    if let Some(description) = description {
        existing.description = description;
    }
    if let PatchField::Present(completed) = input.completed {
        existing.completed = completed;
    }
    existing.updated_at = Utc::now();
    Ok(Json(existing.clone()))
}

async fn delete_task(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(task_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut store = state.inner.write().await;
    let task = store
        .tasks
        .get(&task_id)
        .ok_or_else(|| ApiError::not_found(task_id))?;
    if !can_access(task, &claims) {
        return Err(ApiError::forbidden());
    }
    store.tasks.remove(&task_id);
    store.positions.remove(&task_id);
    Ok(StatusCode::NO_CONTENT)
}

fn openapi_document() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Task Service",
            "version": "1.0.0",
            "description": "A small in-memory task management API."
        },
        "paths": {
            "/health": {
                "get": {
                    "summary": "Check service health",
                    "security": [],
                    "responses": {"200": {"description": "Service is healthy"}}
                }
            },
            "/tasks": {
                "get": {
                    "summary": "List tasks with cursor pagination",
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "default": DEFAULT_LIMIT}},
                        {"name": "after", "in": "query", "schema": {"type": "string"}},
                        {"name": "completed", "in": "query", "schema": {"type": "boolean"}}
                    ],
                    "responses": {
                        "200": {"description": "A page of tasks"},
                        "401": {"description": "Missing or invalid JWT"}
                    }
                },
                "post": {
                    "summary": "Create a task",
                    "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/TaskInput"}}}},
                    "responses": {
                        "201": {"description": "Task created"},
                        "401": {"description": "Missing or invalid JWT"},
                        "422": {"description": "Invalid task"}
                    }
                }
            },
            "/tasks/{taskId}": {
                "get": {
                    "summary": "Get a task",
                    "parameters": [{"name": "taskId", "in": "path", "required": true, "schema": {"type": "string", "format": "uuid"}}],
                    "responses": {
                        "200": {"description": "Task found"},
                        "401": {"description": "Missing or invalid JWT"},
                        "403": {"description": "The task belongs to another user"},
                        "404": {"description": "Task not found"}
                    }
                },
                "put": {
                    "summary": "Replace a task",
                    "responses": {"200": {"description": "Task replaced"}, "404": {"description": "Task not found"}}
                },
                "patch": {
                    "summary": "Update fields of a task",
                    "responses": {"200": {"description": "Task updated"}, "404": {"description": "Task not found"}}
                },
                "delete": {
                    "summary": "Delete a task",
                    "responses": {"204": {"description": "Task deleted"}, "404": {"description": "Task not found"}}
                }
            }
        },
        "security": [{"bearerAuth": []}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT"
                }
            },
            "schemas": {
                "Task": {
                    "type": "object",
                    "required": ["id", "ownerId", "title", "description", "completed", "createdAt", "updatedAt"],
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "ownerId": {"type": "string"},
                        "title": {"type": "string"},
                        "description": {"type": "string", "nullable": true},
                        "completed": {"type": "boolean"},
                        "createdAt": {"type": "string", "format": "date-time"},
                        "updatedAt": {"type": "string", "format": "date-time"}
                    }
                },
                "TaskInput": {
                    "type": "object",
                    "required": ["title"],
                    "properties": {
                        "title": {"type": "string", "maxLength": 200},
                        "description": {"type": "string", "nullable": true, "maxLength": 2000},
                        "completed": {"type": "boolean", "default": false}
                    }
                }
            }
        }
    })
}

fn app() -> Result<Router, String> {
    let state = AppState {
        inner: Arc::new(RwLock::new(Store {
            next_position: 0,
            ..Store::default()
        })),
        jwt: JwtConfig::from_env()?,
    };

    let protected = Router::new()
        .route("/tasks", get(list_tasks).post(create_task))
        .route(
            "/tasks/:task_id",
            get(get_task)
                .put(replace_task)
                .patch(patch_task)
                .delete(delete_task),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_jwt,
        ))
        .with_state(state);

    Ok(Router::new()
        .route("/health", get(health))
        .merge(protected)
        .merge(
            SwaggerUi::new("/docs")
                .external_url_unchecked("/openapi.json", openapi_document()),
        ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = env::var("PORT")
        .unwrap_or_else(|_| "8080".to_owned())
        .parse::<u16>()?;
    let address: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;

    println!("Task API listening on http://{address}");
    println!("OpenAPI: GET /openapi.json");
    println!("Swagger UI: GET /docs/");
    axum::serve(listener, app()?)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_round_trip() {
        assert_eq!(decode_cursor(&encode_cursor(42)).unwrap(), 42);
    }

    #[test]
    fn rejects_zero_cursor() {
        assert!(decode_cursor(&encode_cursor(0)).is_err());
    }

    #[test]
    fn admin_can_access_another_users_task() {
        let task = Task {
            id: Uuid::new_v4(),
            owner_id: "ana".to_owned(),
            title: "Private task".to_owned(),
            description: None,
            completed: false,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let user = Claims {
            sub: "ben".to_owned(),
            iss: common::DEFAULT_ISSUER.to_owned(),
            aud: common::DEFAULT_AUDIENCE.to_owned(),
            exp: 1,
            iat: 0,
            roles: vec!["user".to_owned()],
        };
        let mut admin = user.clone();
        admin.roles.push("admin".to_owned());

        assert!(!can_access(&task, &user));
        assert!(can_access(&task, &admin));
    }
}