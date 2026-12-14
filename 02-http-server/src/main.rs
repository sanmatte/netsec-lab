use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;

type JsonOrStatus = Result<Json<serde_json::Value>, StatusCode>;

#[derive(Clone)]
struct AppState {
    notes: Arc<Mutex<HashMap<u64, String>>>,
    next_id: Arc<AtomicU64>,
}

#[derive(Deserialize)]
struct NoteIn {
    text: String,
}

#[tokio::main]
async fn main() {
    let state = AppState {
        notes: Arc::new(Mutex::new(HashMap::new())),
        next_id: Arc::new(AtomicU64::new(1)),
    };

    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/echo", get(echo))
        .route("/notes", post(create_note))
        .route("/notes/{id}", get(get_note).delete(delete_note))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("listening on 0.0.0.0:8080");
    axum::serve(listener, app).await.unwrap();
}

async fn echo(Query(params): Query<HashMap<String, String>>) -> Json<serde_json::Value> {
    Json(json!({ "msg": params.get("msg").cloned().unwrap_or_default() }))
}

async fn create_note(
    State(state): State<AppState>,
    Json(value): Json<serde_json::Value>,
) -> Response {
    let Ok(note) = serde_json::from_value::<NoteIn>(value) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let id = state.next_id.fetch_add(1, Ordering::Relaxed);
    state.notes.lock().unwrap().insert(id, note.text);
    (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
}

/// GET /notes/<id>
async fn get_note(State(state): State<AppState>, Path(id): Path<String>) -> JsonOrStatus {
    let (id, text) = id
        .parse::<u64>()
        .ok()
        .and_then(|id| {
            state
                .notes
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .map(|text| (id, text))
        })
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(json!({ "id": id, "text": text })))
}

/// DELETE /notes/<id>
async fn delete_note(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let id: u64 = id.parse().map_err(|_| StatusCode::NOT_FOUND)?;
    state
        .notes
        .lock()
        .unwrap()
        .remove(&id)
        .map(|_| StatusCode::NO_CONTENT)
        .ok_or(StatusCode::NOT_FOUND)
}
