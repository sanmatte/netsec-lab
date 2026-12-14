use std::{error::Error, sync::Arc};

use axum::{
    Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use tokio::sync::RwLock;

/// Last token received on POST /claim, shared by both listeners.
type LastToken = Arc<RwLock<Option<String>>>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/claim", post(claim).get(last_claim))
        .with_state(Arc::new(RwLock::new(None)));

    // Tor connects here (HiddenServicePort 80 -> 127.0.0.1:8080); the VPN
    // address is served on 0.0.0.0:8090.
    let onion = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    let vpn = tokio::net::TcpListener::bind("0.0.0.0:8090").await?;
    println!("listening on 127.0.0.1:8080 (Tor) and 0.0.0.0:8090 (VPN)");

    let onion_app = app.clone();
    tokio::spawn(async move {
        axum::serve(onion, onion_app).await
    });
    axum::serve(vpn, app).await?;
    Ok(())
}

async fn claim(State(last_token): State<LastToken>, token: String) -> StatusCode {
    *last_token.write().await = Some(token);
    StatusCode::OK
}

async fn last_claim(State(last_token): State<LastToken>) -> Response {
    match last_token.read().await.clone() {
        Some(token) => token.into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
