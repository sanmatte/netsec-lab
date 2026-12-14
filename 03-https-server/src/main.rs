use std::{error::Error, fs::File, io::BufReader, sync::Arc};

use axum::{
    Router,
    extract::{Extension, Json},
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use rustls_pemfile::{certs, private_key};
use serde::Deserialize;
use serde_json::json;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tower_sessions::{MemoryStore, Session, SessionManagerLayer};
use x509_parser::prelude::*;


#[derive(Deserialize)]
struct LoginIn {
    user: String,
    password: String,
}


/// Client-certificate Common Name, attached to every request on :8444.
#[derive(Clone)]
struct ClientCn(String);


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/certs");
    let ca_file = std::env::var("NETSEC_CA").unwrap_or_else(|_| format!("{dir}/ca.crt"));

    let session_layer = SessionManagerLayer::new(MemoryStore::default())
        .with_name("session")
        .with_secure(true)
        .with_http_only(true);
    let web = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/login", post(login))
        .route("/me", get(me))
        .layer(session_layer);
    let mtls = Router::new().route("/whoami", get(whoami));

    let tls = server_config(dir, None)?;
    let mtls_cfg = server_config(dir, Some(client_verifier(&ca_file)?))?;

    let tls_listener = tokio::net::TcpListener::bind("0.0.0.0:8443").await?;
    let mtls_listener = tokio::net::TcpListener::bind("0.0.0.0:8444").await?;
    println!("listening on 0.0.0.0:8443 (TLS) and 0.0.0.0:8444 (mTLS)");

    tokio::spawn(serve_tls(tls_listener, tls, web));
    serve_tls(mtls_listener, mtls_cfg, mtls).await?;
    Ok(())
}


/// Accept TLS connections on `listener` and serve `app` on them.
async fn serve_tls(
    listener: tokio::net::TcpListener,
    config: Arc<ServerConfig>,
    app: Router,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(config);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(stream).await else {
                return;
            };
            let cn = ClientCn(
                tls.get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(cert_cn)
                    .unwrap_or_default(),
            );
            // per-connection service carrying the client CN as an extension.
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let app = app.clone();
                let cn = cn.clone();
                async move {
                    request.extensions_mut().insert(cn);
                    app.oneshot(request).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}


fn server_config(
    dir: &str,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let chain = load_certs(&format!("{dir}/server.crt"))?;
    let key = load_key(&format!("{dir}/server.key"))?;
    let builder = rustls::ServerConfig::builder();
    let builder = match verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(builder.with_single_cert(chain, key)?))
}


/// Trust only client certificates signed by the course CA.
fn client_verifier(ca_file: &str) -> Result<Arc<dyn ClientCertVerifier>, Box<dyn Error>> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_file)? {
        roots.add(cert)?;
    }
    Ok(WebPkiClientVerifier::builder(Arc::new(roots)).build()?)
}


fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Box<dyn Error>> {
    let mut file = BufReader::new(File::open(path)?);
    Ok(certs(&mut file).collect::<Result<_, _>>()?)
}


fn load_key(path: &str) -> Result<PrivateKeyDer<'static>, Box<dyn Error>> {
    let mut file = BufReader::new(File::open(path)?);
    Ok(private_key(&mut file)?.ok_or("no private key found")?)
}


fn cert_cn(cert: &CertificateDer) -> String {
    parse_x509_certificate(cert.as_ref())
        .ok()
        .and_then(|(_, parsed)| {
            let cn = parsed.subject().iter_common_name().next()?.as_str().ok()?;
            Some(cn.to_string())
        })
        .unwrap_or_default()
}



async fn login(session: Session, Json(value): Json<serde_json::Value>) -> Response {
    let Ok(cred) = serde_json::from_value::<LoginIn>(value) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if cred.password != "netsec" {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    session.insert("user", cred.user.clone()).await.unwrap();
    (StatusCode::OK, Json(json!({ "user": cred.user }))).into_response()
}


async fn me(session: Session) -> Response {
    match session.get::<String>("user").await.unwrap_or_default() {
        Some(user) => (StatusCode::OK, Json(json!({ "user": user }))).into_response(),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// GET /whoami (mTLS): the client certificate's Common Name.
async fn whoami(Extension(cn): Extension<ClientCn>) -> String {
    cn.0
}
