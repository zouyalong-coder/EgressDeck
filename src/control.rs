use crate::protocol::{
    EnrollRequest, EnrollResponse, HeartbeatRequest, INVITE_SECONDS, Node, OFFLINE_SECONDS,
    PROTOCOL, endpoint_host, issue_grant, now, random_secret, secret_hash, valid_secret,
};
use anyhow::{Context, Result, anyhow};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::Serialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::task;

#[derive(Clone)]
struct AppState {
    db: Arc<PathBuf>,
}

#[derive(Serialize)]
struct ApiError {
    error: &'static str,
}

fn response(status: StatusCode, error: &'static str) -> Response<Body> {
    (status, Json(ApiError { error })).into_response()
}

fn open_db(path: &Path) -> Result<Connection> {
    let file_name = path.file_name().context("expected a database filename")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let path = parent.canonicalize()?.join(file_name);
    let metadata = std::fs::symlink_metadata(&path).context("inspect database path")?;
    anyhow::ensure!(metadata.is_file(), "database path must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "database permissions must allow access only to the owner"
        );
    }
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .with_context(|| format!("open database {}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

fn initialize_db(path: &Path) -> Result<Connection> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create database directory {}", parent.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
    }

    let conn = open_db(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS invites (
           node_id TEXT PRIMARY KEY,
           token_hash TEXT NOT NULL UNIQUE,
           expires_at INTEGER NOT NULL,
           consumed INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS nodes (
           id TEXT PRIMARY KEY,
           node_token_hash TEXT NOT NULL,
           signing_key TEXT NOT NULL,
           address TEXT NOT NULL,
           certificate_pem TEXT NOT NULL,
           ready INTEGER NOT NULL DEFAULT 0,
           last_seen INTEGER NOT NULL,
           revoked INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS clients (
           token_hash TEXT PRIMARY KEY,
           scope TEXT NOT NULL,
           revoked INTEGER NOT NULL DEFAULT 0
         );
         COMMIT;",
    )?;
    Ok(conn)
}

fn valid_node_id(node_id: &str) -> bool {
    let bytes = node_id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn invite(db: &Path, node_id: &str) -> Result<String> {
    if !valid_node_id(node_id) {
        return Err(anyhow!(
            "node ID must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}"
        ));
    }
    let token = random_secret();
    let expiry = now() + INVITE_SECONDS;
    let mut conn = initialize_db(db)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let existing: Option<bool> = tx
        .query_row("SELECT revoked FROM nodes WHERE id=?1", [node_id], |row| {
            row.get(0)
        })
        .optional()?;
    if existing == Some(false) {
        return Err(anyhow!(
            "node is already registered; revoke it before assigning a replacement"
        ));
    }
    tx.execute(
        "INSERT INTO invites(node_id,token_hash,expires_at,consumed) VALUES(?1,?2,?3,0)
         ON CONFLICT(node_id) DO UPDATE SET token_hash=excluded.token_hash, expires_at=excluded.expires_at,
         consumed=0",
        params![node_id, secret_hash(&token), expiry],
    )?;
    tx.commit()?;
    Ok(token)
}

pub fn create_client_token(db: &Path, scope: &str) -> Result<String> {
    if scope != "list" && scope != "issue" {
        return Err(anyhow!("client token scope must be 'list' or 'issue'"));
    }
    let token = random_secret();
    initialize_db(db)?.execute(
        "INSERT INTO clients(token_hash,scope,revoked) VALUES(?1,?2,0)",
        params![secret_hash(&token), scope],
    )?;
    Ok(token)
}

pub fn revoke_client_token(db: &Path, token: &str) -> Result<()> {
    let n = initialize_db(db)?.execute(
        "UPDATE clients SET revoked=1 WHERE token_hash=?1",
        [secret_hash(token)],
    )?;
    if n == 0 {
        return Err(anyhow!("client token not found"));
    }
    Ok(())
}

pub fn revoke_node(db: &Path, node_id: &str) -> Result<()> {
    let n =
        initialize_db(db)?.execute("UPDATE nodes SET revoked=1, ready=0 WHERE id=?1", [node_id])?;
    if n == 0 {
        return Err(anyhow!("node not found"));
    }
    Ok(())
}

fn database_error(error: anyhow::Error) -> Response<Body> {
    tracing::error!(%error, "database operation failed");
    response(StatusCode::INTERNAL_SERVER_ERROR, "database error")
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    value
        .strip_prefix("Bearer ")
        .filter(|value| valid_secret(value))
}

fn authorize_client(conn: &Connection, token: &str, scope: &str) -> Result<bool> {
    let found: Option<(String, bool)> = conn
        .query_row(
            "SELECT scope,revoked FROM clients WHERE token_hash=?1",
            [secret_hash(token)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(matches!(found, Some((s, false)) if s == scope))
}

async fn run_db<T, F>(path: Arc<PathBuf>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Path) -> Result<T> + Send + 'static,
{
    task::spawn_blocking(move || f(path.as_path()))
        .await
        .context("database worker failed")?
}

async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> Response<Body> {
    let Some(invitation) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing invitation credential");
    };
    if !valid_secret(&req.node_token)
        || !valid_secret(&req.signing_key)
        || req.node_token == req.signing_key
        || req.address.len() > 512
        || req.certificate_pem.len() > 32_768
    {
        return response(StatusCode::BAD_REQUEST, "invalid enrollment data");
    }
    if endpoint_host(&req.address).is_err() {
        return response(StatusCode::BAD_REQUEST, "invalid advertised address");
    }
    let cert = CertificateDer::from_pem_slice(req.certificate_pem.as_bytes());
    let valid_cert = match cert {
        Ok(cert) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).is_ok()
        }
        Err(_) => false,
    };
    if !valid_cert {
        return response(StatusCode::BAD_REQUEST, "invalid node certificate");
    }
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let invitation_hash = secret_hash(&invitation);
        let node_token_hash = secret_hash(&req.node_token);
        let invite: Option<(String, i64, bool)> = tx.query_row(
            "SELECT node_id,expires_at,consumed FROM invites WHERE token_hash=?1",
            [&invitation_hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?;
        let Some((node_id, expires_at, consumed)) = invite else { return Ok(None); };
        if consumed {
            let exact_replay: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM nodes
                   WHERE id=?1 AND node_token_hash=?2 AND signing_key=?3
                   AND address=?4 AND certificate_pem=?5 AND revoked=0)",
                params![node_id, node_token_hash, req.signing_key, req.address, req.certificate_pem],
                |row| row.get(0),
            )?;
            return Ok(exact_replay.then_some(EnrollResponse { node_id }));
        }
        if expires_at <= now() {
            return Ok(None);
        }
        let changed = tx.execute(
            "INSERT INTO nodes(id,node_token_hash,signing_key,address,certificate_pem,ready,last_seen,revoked)
             VALUES(?1,?2,?3,?4,?5,0,?6,0)
             ON CONFLICT(id) DO UPDATE SET node_token_hash=excluded.node_token_hash,
             signing_key=excluded.signing_key, address=excluded.address,
             certificate_pem=excluded.certificate_pem, ready=0, last_seen=excluded.last_seen, revoked=0
             WHERE nodes.revoked=1",
            params![node_id, node_token_hash, req.signing_key, req.address, req.certificate_pem, now()],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        tx.execute("UPDATE invites SET consumed=1 WHERE token_hash=?1", [&invitation_hash])?;
        tx.commit()?;
        Ok(Some(EnrollResponse { node_id }))
    }).await;
    match result {
        Ok(Some(enrollment)) => Json(enrollment).into_response(),
        Ok(None) => response(
            StatusCode::FORBIDDEN,
            "invalid or expired enrollment command",
        ),
        Err(error) => database_error(error),
    }
}

async fn heartbeat(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatRequest>,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing node credential");
    };
    let result = run_db(state.db, move |path| {
        let changed = open_db(path)?.execute(
            "UPDATE nodes SET last_seen=?1,ready=?2 WHERE id=?3 AND node_token_hash=?4 AND revoked=0",
            params![now(), body.ready, node_id, secret_hash(&token)],
        )?;
        Ok(changed)
    }).await;
    match result {
        Ok(1) => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => response(StatusCode::FORBIDDEN, "invalid or revoked node credential"),
        Err(error) => database_error(error),
    }
}

async fn list_nodes(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing client credential");
    };
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction()?;
        if !authorize_client(&tx, &token, "list")? { return Ok(None); }
        let mut stmt = tx.prepare("SELECT id,address,certificate_pem FROM nodes WHERE revoked=0 AND ready=1 AND last_seen>=?1 ORDER BY id")?;
        let rows = stmt.query_map([now() - OFFLINE_SECONDS], |row| Ok(Node {
            id: row.get(0)?, address: row.get(1)?, protocol: PROTOCOL.to_string(), certificate_pem: row.get(2)?,
        }))?;
        let nodes = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        tx.commit()?;
        Ok(Some(nodes))
    }).await;
    match result {
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid client credential"),
        Ok(Some(nodes)) => Json(nodes).into_response(),
        Err(error) => database_error(error),
    }
}

async fn grant(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing client credential");
    };
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction()?;
        if !authorize_client(&tx, &token, "issue")? {
            return Ok(None);
        }
        let node: Option<String> = tx.query_row(
            "SELECT signing_key FROM nodes WHERE id=?1 AND revoked=0 AND ready=1 AND last_seen>=?2",
            params![node_id, now() - OFFLINE_SECONDS],
            |row| row.get(0),
        ).optional()?;
        let Some(signing_key) = node else {
            return Ok(Some(None));
        };
        let grant = issue_grant(&node_id, &signing_key, now())?;
        tx.commit()?;
        Ok(Some(Some(grant)))
    })
    .await;
    match result {
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid client credential"),
        Ok(Some(None)) => response(StatusCode::NOT_FOUND, "node unavailable"),
        Ok(Some(Some(grant))) => Json(grant).into_response(),
        Err(error) => database_error(error),
    }
}

pub async fn serve(db: &Path, listen: SocketAddr, cert: &Path, key: &Path) -> Result<()> {
    let state = AppState {
        db: Arc::new(db.to_path_buf()),
    };
    let _ = initialize_db(db)?;
    let app = Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/nodes/{id}/heartbeat", post(heartbeat))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/{id}/grants", post(grant))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(state);
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
        .await
        .with_context(|| {
            format!(
                "load HTTPS certificate from {} and {}",
                cert.display(),
                key.display()
            )
        })?;
    axum_server::bind_rustls(listen, tls)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}
