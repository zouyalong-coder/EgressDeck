use crate::protocol::{
    CLIENT_USAGE_HEADER, ConnectionStats, EXPOSURE_HEADER, EnrollRequest, EnrollResponse,
    HEARTBEAT_SECONDS, HeartbeatRequest, INVITE_SECONDS, Node, OFFLINE_SECONDS, PROTOCOL,
    endpoint_host, issue_attributed_grant, now, random_secret, secret_hash, valid_secret,
};
use crate::runtime::{create_db, open_db, private_ip};
use anyhow::{Context, Result, anyhow, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, named_params, params};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::task;

mod client_usage;

#[derive(Clone)]
struct AppState {
    db: Arc<PathBuf>,
    private_client_cidrs: Arc<[IpNet]>,
}

impl AppState {
    fn is_private_client(&self, peer: SocketAddr) -> bool {
        let ip = peer.ip().to_canonical();
        self.private_client_cidrs
            .iter()
            .any(|network| network.contains(&ip))
    }
}

const CLIENT_ADDRESS: &str =
    "CASE WHEN :inside AND COALESCE(private_ready, public_active=0) AND private_endpoint IS NOT NULL
          THEN private_endpoint
          WHEN private_endpoint IS NULL THEN address
          WHEN public_enabled=1 AND public_active=1 THEN public_endpoint
     END";

#[derive(Serialize)]
struct ApiError {
    error: &'static str,
}

fn response(status: StatusCode, error: &'static str) -> Response<Body> {
    (status, Json(ApiError { error })).into_response()
}

fn initialize_db(path: &Path) -> Result<Connection> {
    let mut conn = create_db(path)?;
    conn.execute_batch("PRAGMA journal_mode=WAL;")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS invites (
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
           revoked INTEGER NOT NULL DEFAULT 0,
           heartbeat_count INTEGER NOT NULL DEFAULT 0,
           connection_stats TEXT,
           public_ip TEXT,
           private_ip TEXT,
           public_endpoint TEXT,
           private_endpoint TEXT,
           public_enabled INTEGER NOT NULL DEFAULT 1,
           public_active INTEGER,
           private_ready INTEGER,
           client_usage INTEGER NOT NULL DEFAULT 0,
           client_usage_seen INTEGER
         );
         CREATE TABLE IF NOT EXISTS clients (
           token_hash TEXT PRIMARY KEY,
           scope TEXT NOT NULL,
           revoked INTEGER NOT NULL DEFAULT 0,
           id TEXT,
           name TEXT,
           created_at INTEGER,
           rotated_at INTEGER,
           revision INTEGER NOT NULL DEFAULT 0
         );",
    )?;
    let columns = {
        let mut stmt = tx.prepare("SELECT name FROM pragma_table_info('nodes')")?;
        stmt.query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if !columns.iter().any(|column| column == "heartbeat_count") {
        tx.execute_batch(
            "ALTER TABLE nodes ADD COLUMN heartbeat_count INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    if !columns.iter().any(|column| column == "connection_stats") {
        tx.execute_batch("ALTER TABLE nodes ADD COLUMN connection_stats TEXT")?;
    }
    if !columns.iter().any(|column| column == "public_ip") {
        tx.execute_batch("ALTER TABLE nodes ADD COLUMN public_ip TEXT")?;
    }
    if !columns.iter().any(|column| column == "private_ip") {
        tx.execute_batch("ALTER TABLE nodes ADD COLUMN private_ip TEXT")?;
    }
    for (column, sql) in [
        (
            "public_endpoint",
            "ALTER TABLE nodes ADD COLUMN public_endpoint TEXT",
        ),
        (
            "private_endpoint",
            "ALTER TABLE nodes ADD COLUMN private_endpoint TEXT",
        ),
        (
            "public_enabled",
            "ALTER TABLE nodes ADD COLUMN public_enabled INTEGER NOT NULL DEFAULT 1",
        ),
        (
            "public_active",
            "ALTER TABLE nodes ADD COLUMN public_active INTEGER",
        ),
        (
            "private_ready",
            "ALTER TABLE nodes ADD COLUMN private_ready INTEGER",
        ),
        (
            "client_usage",
            "ALTER TABLE nodes ADD COLUMN client_usage INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "client_usage_seen",
            "ALTER TABLE nodes ADD COLUMN client_usage_seen INTEGER",
        ),
    ] {
        if !columns.iter().any(|known| known == column) {
            tx.execute_batch(sql)?;
        }
    }
    let has_token_metadata: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('clients') WHERE name='id')",
        [],
        |row| row.get(0),
    )?;
    if !has_token_metadata {
        tx.execute_batch(
            "ALTER TABLE clients ADD COLUMN id TEXT;
             ALTER TABLE clients ADD COLUMN name TEXT;
             ALTER TABLE clients ADD COLUMN created_at INTEGER;
             ALTER TABLE clients ADD COLUMN rotated_at INTEGER;
             ALTER TABLE clients ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS clients_id ON clients(id);
         UPDATE clients SET id=lower(hex(randomblob(16))) WHERE scope='client' AND id IS NULL;",
    )?;
    client_usage::initialize(&tx)?;
    tx.commit()?;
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
    if !matches!(scope, "client" | "manage") {
        return Err(anyhow!("token scope must be 'client' or 'manage'"));
    }
    insert_client_token(&initialize_db(db)?, scope, None).map(|(token, _)| token)
}

fn insert_client_token(
    conn: &Connection,
    scope: &str,
    name: Option<&str>,
) -> Result<(String, Option<String>)> {
    let token = random_secret();
    let id = conn.query_row(
        "INSERT INTO clients(token_hash,scope,id,name,created_at)
         VALUES(?1,?2,CASE WHEN ?2='client' THEN lower(hex(randomblob(16))) END,?3,?4)
         RETURNING id",
        params![secret_hash(&token), scope, name, now()],
        |row| row.get(0),
    )?;
    Ok((token, id))
}

pub fn revoke_client_token(db: &Path, token: &str) -> Result<()> {
    let n = initialize_db(db)?.execute(
        "UPDATE clients SET revision=revision+(revoked=0),revoked=1 WHERE token_hash=?1",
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

pub fn set_node_ips(
    db: &Path,
    node_id: &str,
    public_ip: Option<IpAddr>,
    private_ip: Option<IpAddr>,
) -> Result<()> {
    ensure!(
        public_ip.is_some() || private_ip.is_some(),
        "provide at least one IP"
    );
    ensure!(
        public_ip.is_none_or(crate::runtime::public_ip),
        "expected a public IP"
    );
    ensure!(
        private_ip.is_none_or(crate::runtime::private_ip),
        "expected a private IP"
    );
    let updated = initialize_db(db)?.execute(
        "UPDATE nodes SET public_ip=?1,private_ip=?2 WHERE id=?3",
        params![
            public_ip.map(|ip| ip.to_string()),
            private_ip.map(|ip| ip.to_string()),
            node_id
        ],
    )?;
    ensure!(updated == 1, "node not found");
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
    if req.private_address.as_ref().is_some_and(|address| {
        !address
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.port() != 0 && crate::runtime::private_ip(addr.ip()))
    }) {
        return response(StatusCode::BAD_REQUEST, "invalid private address");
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
                   AND COALESCE(public_endpoint,address)=?4 AND certificate_pem=?5
                   AND private_endpoint IS ?6 AND revoked=0)",
                params![node_id, node_token_hash, req.signing_key, req.address, req.certificate_pem, req.private_address],
                |row| row.get(0),
            )?;
            return Ok(exact_replay.then_some(EnrollResponse { node_id }));
        }
        if expires_at <= now() {
            return Ok(None);
        }
        let changed = tx.execute(
            "INSERT INTO nodes(id,node_token_hash,signing_key,address,certificate_pem,ready,last_seen,revoked,public_endpoint,private_endpoint)
             VALUES(?1,?2,?3,?4,?5,0,?6,0,CASE WHEN ?7 IS NOT NULL THEN ?4 END,?7)
             ON CONFLICT(id) DO UPDATE SET node_token_hash=excluded.node_token_hash,
             signing_key=excluded.signing_key, address=excluded.address,
             certificate_pem=excluded.certificate_pem, ready=0, last_seen=excluded.last_seen,
             revoked=0, heartbeat_count=0, connection_stats=NULL,
             public_enabled=CASE WHEN nodes.private_endpoint IS NOT NULL AND excluded.private_endpoint IS NOT NULL
                 THEN nodes.public_enabled ELSE 1 END,
             public_endpoint=excluded.public_endpoint, private_endpoint=excluded.private_endpoint,
             public_active=NULL, private_ready=NULL, client_usage=0, client_usage_seen=NULL
             WHERE nodes.revoked=1",
            params![node_id, node_token_hash, req.signing_key, req.address, req.certificate_pem, now(), req.private_address],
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

#[derive(Serialize, Deserialize)]
struct StoredConnectionStats {
    #[serde(flatten)]
    sample: ConnectionStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_totals: Option<LegacyTrafficTotals>,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct LegacyTrafficTotals {
    connections: u64,
    uploaded: u64,
    downloaded: u64,
}

impl From<ConnectionStats> for LegacyTrafficTotals {
    fn from(sample: ConnectionStats) -> Self {
        Self {
            connections: sample.total,
            uploaded: sample.upload_bytes.unwrap_or_default(),
            downloaded: sample.download_bytes.unwrap_or_default(),
        }
    }
}

fn update_connection_stats(
    previous: Option<String>,
    sample: Option<ConnectionStats>,
) -> Result<Option<String>> {
    let Some(mut sample) = sample else {
        return Ok(previous);
    };
    let stored: Option<StoredConnectionStats> =
        previous.as_deref().map(serde_json::from_str).transpose()?;
    let legacy_totals = if sample.recent_traffic.is_some() {
        // Preserve the last legacy snapshot once. New node reports are absolute
        // totals from its local database, so they replace earlier reports.
        let base = stored
            .as_ref()
            .map_or_else(LegacyTrafficTotals::default, |old| {
                old.legacy_totals.unwrap_or_else(|| old.sample.into())
            });
        sample.total = sample.total.saturating_add(base.connections);
        sample.upload_bytes = Some(
            sample
                .upload_bytes
                .unwrap_or_default()
                .saturating_add(base.uploaded),
        );
        sample.download_bytes = Some(
            sample
                .download_bytes
                .unwrap_or_default()
                .saturating_add(base.downloaded),
        );
        Some(base)
    } else {
        None
    };
    if let Some(old) = stored.as_ref().filter(|old| old.legacy_totals.is_some())
        && (legacy_totals.is_none()
            || sample.total < old.sample.total
            || sample.upload_bytes < old.sample.upload_bytes
            || sample.download_bytes < old.sample.download_bytes
            || sample.sampled_at < old.sample.sampled_at)
    {
        return Ok(previous);
    }
    Ok(Some(serde_json::to_string(&StoredConnectionStats {
        sample,
        legacy_totals,
    })?))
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
        let mut conn = open_db(path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let node: Option<(Option<String>, Option<bool>)> = tx.query_row(
            "SELECT connection_stats, CASE WHEN private_endpoint IS NOT NULL THEN public_enabled END
             FROM nodes WHERE id=?1 AND node_token_hash=?2 AND revoked=0",
            params![node_id, secret_hash(&token)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let Some((previous, enabled)) = node else { return Ok(None); };
        let sample = body.connections
            .filter(|stats| body.ready && (0..=253_402_300_799).contains(&stats.sampled_at));
        let stats = update_connection_stats(previous, sample)?;
        tx.execute(
            "UPDATE nodes SET last_seen=?1,heartbeat_count=heartbeat_count+1,connection_stats=?4,
             address=CASE WHEN private_endpoint IS NOT NULL AND ?2=1 THEN public_endpoint
                          WHEN private_endpoint IS NOT NULL AND ?2=0 THEN private_endpoint ELSE address END,
             ready=CASE WHEN private_endpoint IS NULL OR public_enabled=?2 THEN ?3 ELSE 0 END,
             public_active=CASE WHEN private_endpoint IS NOT NULL AND ?3 THEN ?2 ELSE NULL END,
             private_ready=CASE WHEN private_endpoint IS NOT NULL AND ?3 THEN ?6 END,
             client_usage=?7,client_usage_seen=CASE WHEN ?7 THEN client_usage_seen END
             WHERE id=?5",
            params![now(), body.public_active, body.ready, stats, node_id, body.private_ready,
                body.ready && body.client_usage],
        )?;
        tx.commit()?;
        Ok(Some(enabled))
    }).await;
    match result {
        Ok(Some(Some(enabled))) => (
            StatusCode::NO_CONTENT,
            [
                (EXPOSURE_HEADER, if enabled { "1" } else { "0" }),
                (CLIENT_USAGE_HEADER, "1"),
            ],
        )
            .into_response(),
        Ok(Some(None)) => (StatusCode::NO_CONTENT, [(CLIENT_USAGE_HEADER, "1")]).into_response(),
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid or revoked node credential"),
        Err(error) => database_error(error),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum NodeStatus {
    Ready,
    NotReady,
    Offline,
    Revoked,
}

#[derive(Serialize)]
struct MonitoredNode {
    id: String,
    address: String,
    client_address: Option<String>,
    public_ip: Option<String>,
    private_ip: Option<String>,
    status: NodeStatus,
    last_seen_at: i64,
    heartbeat_count: i64,
    connections: Option<ConnectionStats>,
    exposure: Option<NodeExposure>,
}

#[derive(Serialize)]
struct NodeExposure {
    public_enabled: bool,
    public_active: Option<bool>,
}

#[derive(Serialize)]
struct NodeSnapshot {
    server_time: i64,
    heartbeat_interval_seconds: u64,
    offline_after_seconds: i64,
    nodes: Vec<MonitoredNode>,
}

async fn monitor_nodes(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing manage credential");
    };
    let inside = state.is_private_client(peer);
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction()?;
        if !authorize_client(&tx, &token, "manage")? {
            return Ok(None);
        }
        let server_time = now();
        let mut stmt = tx.prepare(&format!(
            "SELECT id,address,ready,last_seen,revoked,heartbeat_count,connection_stats,public_ip,private_ip,
                    CASE WHEN private_endpoint IS NOT NULL THEN public_enabled END,public_active,
                    {CLIENT_ADDRESS} FROM nodes ORDER BY id",
        ))?;
        let mut rows = stmt.query(named_params! {":inside": inside})?;
        let mut nodes = Vec::new();
        while let Some(row) = rows.next()? {
            let last_seen_at: i64 = row.get(3)?;
            let status = if row.get::<_, bool>(4)? {
                NodeStatus::Revoked
            } else if last_seen_at < server_time - OFFLINE_SECONDS {
                NodeStatus::Offline
            } else if row.get::<_, bool>(2)? {
                NodeStatus::Ready
            } else {
                NodeStatus::NotReady
            };
            let stats: Option<String> = row.get(6)?;
            let mut connections: Option<ConnectionStats> =
                stats.as_deref().map(serde_json::from_str).transpose()?;
            if let Some(sample) = &mut connections
                && (!matches!(status, NodeStatus::Ready)
                    || sample.sampled_at < server_time - OFFLINE_SECONDS)
            {
                sample.recent_traffic = None;
            }
            let public_active = row.get(10)?;
            let exposure = row.get::<_, Option<bool>>(9)?.map(|public_enabled| NodeExposure {
                public_enabled,
                public_active,
            });
            nodes.push(MonitoredNode {
                id: row.get(0)?,
                address: row.get(1)?,
                client_address: if matches!(status, NodeStatus::Ready) { row.get(11)? } else { None },
                public_ip: row.get(7)?,
                private_ip: row.get(8)?,
                status,
                last_seen_at,
                heartbeat_count: row.get(5)?,
                connections,
                exposure,
            });
        }
        Ok(Some(NodeSnapshot {
            server_time,
            heartbeat_interval_seconds: HEARTBEAT_SECONDS,
            offline_after_seconds: OFFLINE_SECONDS,
            nodes,
        }))
    })
    .await;
    match result {
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid manage credential"),
        Ok(Some(snapshot)) => Json(snapshot).into_response(),
        Err(error) => database_error(error),
    }
}

#[derive(Deserialize)]
struct SetExposure {
    public_enabled: bool,
}

async fn set_exposure(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<SetExposure>,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing manage credential");
    };
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !authorize_client(&tx, &token, "manage")? {
            return Ok(None);
        }
        let count = tx.execute(
            "UPDATE nodes SET ready=CASE WHEN public_enabled=?1 THEN ready ELSE 0 END,public_enabled=?1
             WHERE id=?2 AND private_endpoint IS NOT NULL AND revoked=0",
            params![body.public_enabled, node_id],
        )?;
        tx.commit()?;
        Ok(Some(count))
    }).await;
    match result {
        Ok(Some(1)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Some(_)) => response(StatusCode::NOT_FOUND, "node cannot change exposure"),
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid manage credential"),
        Err(error) => database_error(error),
    }
}

#[derive(Serialize)]
struct DashboardClientToken {
    id: String,
    name: Option<String>,
    created_at: Option<i64>,
    rotated_at: Option<i64>,
    revoked: bool,
    revision: i64,
}

const TOKEN_FIELDS: &str = "id,name,created_at,rotated_at,revoked,revision";

fn dashboard_token_row(row: &Row<'_>) -> rusqlite::Result<DashboardClientToken> {
    Ok(DashboardClientToken {
        id: row.get(0)?,
        name: row.get(1)?,
        created_at: row.get(2)?,
        rotated_at: row.get(3)?,
        revoked: row.get(4)?,
        revision: row.get(5)?,
    })
}

fn dashboard_token(conn: &Connection, id: &str) -> Result<Option<DashboardClientToken>> {
    Ok(conn
        .query_row(
            &format!("SELECT {TOKEN_FIELDS} FROM clients WHERE scope='client' AND id=?1"),
            [id],
            dashboard_token_row,
        )
        .optional()?)
}

#[derive(Serialize)]
struct TokenResult {
    client: DashboardClientToken,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

#[derive(Deserialize)]
struct TokenName {
    name: String,
}

#[derive(Deserialize)]
struct TokenUpdate {
    revision: i64,
    #[serde(flatten)]
    change: TokenChange,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum TokenChange {
    Rename { name: String },
    Revoke,
    Rotate,
}

fn valid_token_name(name: &str) -> Option<&str> {
    let name = name.trim();
    (!name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control))
        .then_some(name)
}

fn invalid_token_name() -> Response<Body> {
    response(
        StatusCode::BAD_REQUEST,
        "name must contain 1 to 80 characters without control characters",
    )
}

async fn manage_db(
    state: AppState,
    headers: HeaderMap,
    behavior: TransactionBehavior,
    operation: impl FnOnce(&Connection) -> Result<Response<Body>> + Send + 'static,
) -> Response<Body> {
    let Some(manager) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing manage credential");
    };
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction_with_behavior(behavior)?;
        if !authorize_client(&tx, &manager, "manage")? {
            return Ok(response(StatusCode::FORBIDDEN, "invalid manage credential"));
        }
        let result = operation(&tx)?;
        tx.commit()?;
        Ok(result)
    })
    .await;
    result.unwrap_or_else(database_error)
}

async fn list_dashboard_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response<Body> {
    manage_db(state, headers, TransactionBehavior::Deferred, |conn| {
        let mut stmt = conn.prepare(&format!(
            "SELECT {TOKEN_FIELDS} FROM clients WHERE scope='client'
             ORDER BY revoked, created_at DESC, id"
        ))?;
        let clients = stmt
            .query_map([], dashboard_token_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Json(clients).into_response())
    })
    .await
}

async fn create_dashboard_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TokenName>,
) -> Response<Body> {
    manage_db(
        state,
        headers,
        TransactionBehavior::Immediate,
        move |conn| {
            let Some(name) = valid_token_name(&body.name) else {
                return Ok(invalid_token_name());
            };
            let (token, id) = insert_client_token(conn, "client", Some(name))?;
            let id = id.context("missing new client token ID")?;
            let client = dashboard_token(conn, &id)?.context("missing new client token record")?;
            Ok((
                StatusCode::CREATED,
                Json(TokenResult {
                    client,
                    token: Some(token),
                }),
            )
                .into_response())
        },
    )
    .await
}

async fn update_dashboard_token(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<TokenUpdate>,
) -> Response<Body> {
    manage_db(
        state,
        headers,
        TransactionBehavior::Immediate,
        move |conn| {
            let Some(client) = dashboard_token(conn, &id)? else {
                return Ok(response(StatusCode::NOT_FOUND, "client token not found"));
            };
            let credential_change = !matches!(&body.change, TokenChange::Rename { .. });
            if client.revision != body.revision || (client.revoked && credential_change) {
                return Ok(response(
                    StatusCode::CONFLICT,
                    "client token changed or was revoked",
                ));
            }
            let token = match body.change {
                TokenChange::Rename { name } => {
                    let Some(name) = valid_token_name(&name) else {
                        return Ok(invalid_token_name());
                    };
                    conn.execute(
                        "UPDATE clients SET name=?2,revision=revision+1 WHERE id=?1",
                        params![id, name],
                    )?;
                    None
                }
                TokenChange::Revoke => {
                    conn.execute(
                        "UPDATE clients SET revoked=1,revision=revision+1 WHERE id=?1",
                        [&id],
                    )?;
                    None
                }
                TokenChange::Rotate => {
                    let token = random_secret();
                    conn.execute(
                        "UPDATE clients SET token_hash=?2,rotated_at=?3,revision=revision+1 WHERE id=?1",
                        params![id, secret_hash(&token), now()],
                    )?;
                    Some(token)
                }
            };
            let client = dashboard_token(conn, &id)?.context("missing updated client token record")?;
            Ok(Json(TokenResult { client, token }).into_response())
        },
    )
    .await
}

async fn list_nodes(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing client credential");
    };
    let inside = state.is_private_client(peer);
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction()?;
        if !authorize_client(&tx, &token, "client")? {
            return Ok(None);
        }
        let mut stmt = tx.prepare(&format!(
            "SELECT id,client_address,certificate_pem FROM (
                SELECT id,{CLIENT_ADDRESS} AS client_address,certificate_pem FROM nodes
                WHERE revoked=0 AND ready=1 AND last_seen>=:min_seen
             ) WHERE client_address IS NOT NULL ORDER BY id",
        ))?;
        let rows = stmt.query_map(
            named_params! {":inside": inside, ":min_seen": now() - OFFLINE_SECONDS},
            |row| {
                Ok(Node {
                    id: row.get(0)?,
                    address: row.get(1)?,
                    protocol: PROTOCOL.to_string(),
                    certificate_pem: row.get(2)?,
                })
            },
        )?;
        let nodes = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        tx.commit()?;
        Ok(Some(nodes))
    })
    .await;
    match result {
        Ok(None) => response(StatusCode::FORBIDDEN, "invalid client credential"),
        Ok(Some(nodes)) => Json(nodes).into_response(),
        Err(error) => database_error(error),
    }
}

async fn grant(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    AxumPath(node_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(token) = bearer(&headers).map(str::to_owned) else {
        return response(StatusCode::UNAUTHORIZED, "missing client credential");
    };
    let inside = state.is_private_client(peer);
    let result = run_db(state.db, move |path| {
        let mut conn = open_db(path)?;
        let tx = conn.transaction()?;
        let client_id: Option<Option<String>> = tx
            .query_row(
                "SELECT id FROM clients WHERE token_hash=?1 AND scope='client' AND revoked=0",
                [secret_hash(&token)],
                |row| row.get(0),
            )
            .optional()?;
        let Some(client_id) = client_id else {
            return Ok(None);
        };
        let node: Option<(String, bool)> = tx.query_row(
            &format!("SELECT signing_key,client_usage FROM nodes
                      WHERE id=:id AND revoked=0 AND ready=1 AND last_seen>=:min_seen
                        AND ({CLIENT_ADDRESS}) IS NOT NULL"),
            named_params! {":id": node_id, ":inside": inside, ":min_seen": now() - OFFLINE_SECONDS},
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let Some((signing_key, client_usage)) = node else {
            return Ok(Some(None));
        };
        let attribution = if client_usage {
            client_id.as_deref()
        } else {
            None
        };
        let grant = issue_attributed_grant(&node_id, &signing_key, now(), attribution)?;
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

pub async fn serve(
    db: &Path,
    listen: SocketAddr,
    cert: &Path,
    key: &Path,
    private_client_cidrs: Vec<IpNet>,
) -> Result<()> {
    ensure!(
        private_client_cidrs
            .iter()
            .all(|net| private_ip(net.network()) && private_ip(net.broadcast())),
        "private client CIDRs must be within RFC 1918 or IPv6 unique-local space"
    );
    let state = AppState {
        db: Arc::new(db.to_path_buf()),
        private_client_cidrs: private_client_cidrs.into(),
    };
    let _ = initialize_db(db)?;
    let dashboard = Router::new()
        .route("/admin", get(crate::dashboard::page))
        .route("/admin/", get(crate::dashboard::page))
        .route("/admin/dashboard.css", get(crate::dashboard::style))
        .route("/admin/dashboard.js", get(crate::dashboard::script))
        .route("/v1/admin/nodes", get(monitor_nodes))
        .route("/v1/admin/nodes/{id}/exposure", patch(set_exposure))
        .route(
            "/v1/admin/tokens",
            get(list_dashboard_tokens).post(create_dashboard_token),
        )
        .route("/v1/admin/tokens/{id}", patch(update_dashboard_token))
        .route("/v1/admin/client-usage", get(client_usage::overview))
        .layer(axum::middleware::map_response(crate::dashboard::headers));
    let app = Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/nodes/{id}/heartbeat", post(heartbeat))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/nodes/{id}/grants", post(grant))
        .route("/v1/nodes/{id}/client-usage", post(client_usage::receive))
        .merge(dashboard)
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
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_token_management_migrates_and_rotates_existing_credentials() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let old_client = random_secret();
        let old_monitor = random_secret();
        let conn = open_db(db.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE clients (
                token_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        for (token, scope) in [(&old_client, "client"), (&old_monitor, "monitor")] {
            conn.execute(
                "INSERT INTO clients(token_hash,scope) VALUES(?1,?2)",
                params![secret_hash(token), scope],
            )
            .unwrap();
        }
        let manage = create_client_token(db.path(), "manage").unwrap();
        assert!(create_client_token(db.path(), "monitor").is_err());
        let state = AppState {
            db: Arc::new(db.path().into()),
            private_client_cidrs: Arc::from([]),
        };
        let peer = ConnectInfo("198.51.100.15:40000".parse().unwrap());
        let list = |token: &str| list_dashboard_tokens(State(state.clone()), credentials(token));
        let discover = |token: &str| list_nodes(State(state.clone()), peer, credentials(token));
        let issue = |token: &str| {
            grant(
                State(state.clone()),
                peer,
                AxumPath("absent".into()),
                credentials(token),
            )
        };
        assert_eq!(
            monitor_nodes(State(state.clone()), peer, credentials(&old_monitor))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(list(&old_monitor).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(list(&old_client).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(discover(&old_client).await.status(), StatusCode::OK);

        let listed = json_body(list(&manage).await).await;
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert!(listed[0]["name"].is_null());
        assert!(listed[0]["created_at"].is_null());
        assert_eq!(listed[0]["revision"], 0);
        assert!(listed[0].get("token").is_none());
        assert!(listed[0].get("token_hash").is_none());
        let id = listed[0]["id"].as_str().unwrap();
        let update = |token: &str, revision, change| {
            update_dashboard_token(
                State(state.clone()),
                AxumPath(id.to_owned()),
                credentials(token),
                Json(TokenUpdate { revision, change }),
            )
        };
        assert_eq!(
            update(&old_client, 0, TokenChange::Rotate).await.status(),
            StatusCode::FORBIDDEN
        );
        let response = update(
            &manage,
            0,
            TokenChange::Rename {
                name: " 调用方 ".into(),
            },
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let renamed = json_body(response).await;
        assert_eq!(renamed["client"]["id"], id);
        assert_eq!(renamed["client"]["name"], "调用方");
        assert!(renamed.get("token").is_none());
        assert_eq!(discover(&old_client).await.status(), StatusCode::OK);
        assert_eq!(
            update(&manage, 0, TokenChange::Rotate).await.status(),
            StatusCode::CONFLICT
        );
        let response = update(&manage, 1, TokenChange::Rotate).await;
        assert_eq!(response.status(), StatusCode::OK);
        let rotated = json_body(response).await;
        let replacement = rotated["token"].as_str().unwrap();
        assert!(valid_secret(replacement));
        assert_eq!(rotated["client"]["id"], id);
        assert_eq!(rotated["client"]["name"], "调用方");
        assert!(rotated["client"]["rotated_at"].is_i64());
        assert_eq!(discover(&old_client).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(issue(&old_client).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(discover(replacement).await.status(), StatusCode::OK);
        assert_eq!(issue(replacement).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            update(&manage, 2, TokenChange::Revoke).await.status(),
            StatusCode::OK
        );
        assert_eq!(discover(replacement).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            update(&manage, 3, TokenChange::Rotate).await.status(),
            StatusCode::CONFLICT
        );

        let create = |headers, name: &str| {
            create_dashboard_token(
                State(state.clone()),
                headers,
                Json(TokenName { name: name.into() }),
            )
        };
        assert_eq!(
            create(HeaderMap::new(), "service").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            create(credentials(&old_monitor), "service").await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            create(credentials(&manage), " ").await.status(),
            StatusCode::BAD_REQUEST
        );
        let response = create(credentials(&manage), "service").await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = json_body(response).await;
        let created_token = created["token"].as_str().unwrap();
        assert!(valid_secret(created_token));
        assert!(created["client"]["created_at"].is_i64());
        assert_eq!(created["client"]["name"], "service");

        revoke_client_token(db.path(), &manage).unwrap();
        assert_eq!(list(&manage).await.status(), StatusCode::FORBIDDEN);
    }

    async fn json_body(response: Response<Body>) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn discovery_and_grants_follow_the_tcp_peer_and_active_listeners() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let invitation = invite(db.path(), "edge").unwrap();
        let manage = create_client_token(db.path(), "manage").unwrap();
        let client = create_client_token(db.path(), "client").unwrap();
        let node_token = random_secret();
        let signing_key = random_secret();
        let cert =
            rcgen::generate_simple_self_signed(vec!["edge.example".into(), "172.22.164.13".into()])
                .unwrap();
        let state = AppState {
            db: Arc::new(db.path().into()),
            private_client_cidrs: vec!["172.22.160.0/20".parse().unwrap()].into(),
        };
        let enrollment = || EnrollRequest {
            node_token: node_token.clone(),
            signing_key: signing_key.clone(),
            address: "edge.example:8444".into(),
            private_address: Some("172.22.164.13:1080".into()),
            certificate_pem: cert.cert.pem(),
        };
        assert_eq!(
            enroll(
                State(state.clone()),
                credentials(&invitation),
                Json(enrollment())
            )
            .await
            .status(),
            StatusCode::OK,
        );
        let report = |public_active, private_ready| {
            heartbeat(
                State(state.clone()),
                AxumPath("edge".into()),
                credentials(&node_token),
                Json(HeartbeatRequest {
                    ready: true,
                    public_active: Some(public_active),
                    private_ready,
                    client_usage: false,
                    connections: Some(ConnectionStats {
                        sampled_at: now(),
                        current: 0,
                        total: 10,
                        upload_bytes: Some(1048),
                        download_bytes: Some(8192),
                        recent_traffic: None,
                    }),
                }),
            )
        };
        let inside = ConnectInfo("[::ffff:172.22.164.14]:40000".parse().unwrap());
        let outside = ConnectInfo("198.51.100.15:40000".parse().unwrap());
        let untrusted_private = ConnectInfo("10.206.0.6:40000".parse().unwrap());
        let mut forwarded = credentials(&client);
        forwarded.insert("x-forwarded-for", "172.22.164.14".parse().unwrap());
        let listed = |peer, headers| {
            let state = state.clone();
            async move {
                let response = list_nodes(State(state), peer, headers).await;
                assert_eq!(response.status(), StatusCode::OK);
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                serde_json::from_slice::<Vec<Node>>(&body).unwrap()
            }
        };
        assert_eq!(report(true, None).await.headers()[EXPOSURE_HEADER], "1");
        assert_eq!(
            listed(inside, credentials(&client)).await[0].address,
            "edge.example:8444"
        );
        assert_eq!(
            report(true, Some(true)).await.headers()[EXPOSURE_HEADER],
            "1"
        );
        assert_eq!(
            listed(inside, credentials(&client)).await[0].address,
            "172.22.164.13:1080"
        );
        assert_eq!(
            listed(outside, forwarded.clone()).await[0].address,
            "edge.example:8444"
        );
        assert_eq!(
            listed(untrusted_private, credentials(&client)).await[0].address,
            "edge.example:8444"
        );
        let turn_off = |token: &str| {
            set_exposure(
                State(state.clone()),
                AxumPath("edge".into()),
                credentials(token),
                Json(SetExposure {
                    public_enabled: false,
                }),
            )
        };
        assert_eq!(turn_off(&client).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(turn_off(&manage).await.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            report(true, Some(true)).await.headers()[EXPOSURE_HEADER],
            "0"
        );
        assert!(listed(outside, forwarded.clone()).await.is_empty());
        // A legacy node reports the confirmed private-only mode without private_ready.
        assert_eq!(report(false, None).await.headers()[EXPOSURE_HEADER], "0");
        assert!(listed(outside, forwarded).await.is_empty());
        assert_eq!(
            listed(inside, credentials(&client)).await[0].address,
            "172.22.164.13:1080"
        );
        let issue_for = |peer| {
            grant(
                State(state.clone()),
                peer,
                AxumPath("edge".into()),
                credentials(&client),
            )
        };
        assert_eq!(issue_for(outside).await.status(), StatusCode::NOT_FOUND);
        assert_eq!(issue_for(inside).await.status(), StatusCode::OK);
        let public_view = monitor_nodes(State(state.clone()), outside, credentials(&manage)).await;
        let body = axum::body::to_bytes(public_view.into_body(), 4096)
            .await
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(snapshot["nodes"][0]["client_address"].is_null());
        let response = monitor_nodes(State(state.clone()), inside, credentials(&manage)).await;
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(snapshot["nodes"][0]["client_address"], "172.22.164.13:1080");
        assert_eq!(snapshot["nodes"][0]["connections"]["upload_bytes"], 1048);
        assert_eq!(snapshot["nodes"][0]["connections"]["download_bytes"], 8192);
        assert_eq!(
            enroll(State(state), credentials(&invitation), Json(enrollment()))
                .await
                .status(),
            StatusCode::OK,
        );
    }

    fn credentials(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        headers
    }

    #[test]
    fn durable_samples_inherit_the_legacy_baseline_once() {
        let legacy =
            r#"{"sampled_at":101,"current":0,"total":6,"upload_bytes":1000,"download_bytes":2000}"#;
        let durable = |sampled_at, total, uploaded, downloaded| {
            serde_json::from_value(serde_json::json!({
                "sampled_at": sampled_at, "current": 0, "total": total,
                "upload_bytes": uploaded, "download_bytes": downloaded,
                "recent_traffic": {"upload_bytes": 40, "download_bytes": 80}
            }))
            .unwrap()
        };
        let incoming = durable(102, 2, 40, 80);
        let mut stored = update_connection_stats(Some(legacy.into()), Some(incoming)).unwrap();
        for report in [
            None,
            Some(incoming),
            Some(durable(103, 1, 20, 40)),
            Some(serde_json::from_str(legacy).unwrap()),
        ] {
            let unchanged = update_connection_stats(stored.clone(), report).unwrap();
            assert_eq!(unchanged, stored);
        }
        stored = update_connection_stats(stored, Some(durable(104, 3, 60, 120))).unwrap();
        let sample: ConnectionStats = serde_json::from_str(stored.as_deref().unwrap()).unwrap();
        assert_eq!(
            (sample.total, sample.upload_bytes, sample.download_bytes),
            (9, Some(1060), Some(2120))
        );
        assert_eq!(sample.recent_traffic.unwrap().download_bytes, 80);
    }

    #[tokio::test]
    async fn monitoring_migrates_existing_nodes_and_requires_a_manage_token() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let node_token = random_secret();
        let conn = open_db(db.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE nodes (
                id TEXT PRIMARY KEY, node_token_hash TEXT NOT NULL, signing_key TEXT NOT NULL,
                address TEXT NOT NULL, certificate_pem TEXT NOT NULL, ready INTEGER NOT NULL,
                last_seen INTEGER NOT NULL, revoked INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nodes VALUES ('old', ?1, 'secret', 'old.example:443', 'certificate', 1, ?2, 0)",
            params![secret_hash(&node_token), now()],
        )
        .unwrap();
        drop(conn);

        let manage_token = create_client_token(db.path(), "manage").unwrap();
        let client_token = create_client_token(db.path(), "client").unwrap();
        set_node_ips(
            db.path(),
            "old",
            Some("47.121.112.107".parse().unwrap()),
            Some("172.22.164.13".parse().unwrap()),
        )
        .unwrap();
        let state = AppState {
            db: Arc::new(db.path().into()),
            private_client_cidrs: vec!["172.22.160.0/20".parse().unwrap()].into(),
        };
        let peer = ConnectInfo("198.51.100.15:40000".parse().unwrap());
        assert_eq!(
            monitor_nodes(State(state.clone()), peer, HeaderMap::new())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            monitor_nodes(State(state.clone()), peer, credentials(&client_token))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            list_nodes(State(state.clone()), peer, credentials(&manage_token))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );

        let legacy_heartbeat = serde_json::from_str(
            r#"{"ready":true,"connections":{"sampled_at":1,"current":0,"total":2}}"#,
        )
        .unwrap();
        let response = heartbeat(
            State(state.clone()),
            AxumPath("old".into()),
            credentials(&node_token),
            Json(legacy_heartbeat),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = monitor_nodes(State(state.clone()), peer, credentials(&manage_token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let node = &snapshot["nodes"][0];
        assert_eq!(node["id"], "old");
        assert_eq!(node["status"], "ready");
        assert_eq!(node["heartbeat_count"], 1);
        assert_eq!(node["public_ip"], "47.121.112.107");
        assert_eq!(node["private_ip"], "172.22.164.13");
        assert_eq!(node["connections"]["total"], 2);
        assert!(node["connections"].get("upload_bytes").is_none());
        assert!(node["connections"].get("download_bytes").is_none());
        assert!(node.get("certificate_pem").is_none());
        assert!(node.get("signing_key").is_none());

        let response = list_nodes(State(state.clone()), peer, credentials(&client_token)).await;
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(listed[0]["address"], "old.example:443");
        assert!(listed[0].get("private_ip").is_none());

        let response = heartbeat(
            State(state.clone()),
            AxumPath("old".into()),
            credentials(&node_token),
            Json(serde_json::from_str(r#"{"ready":false}"#).unwrap()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let stored: Option<String> = open_db(db.path())
            .unwrap()
            .query_row(
                "SELECT connection_stats FROM nodes WHERE id='old'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_str::<ConnectionStats>(&stored.unwrap())
                .unwrap()
                .total,
            2
        );

        revoke_client_token(db.path(), &manage_token).unwrap();
        assert_eq!(
            monitor_nodes(State(state), peer, credentials(&manage_token))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
}
