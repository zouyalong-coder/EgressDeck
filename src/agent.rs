use std::fs::{self, OpenOptions};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rcgen::{CertificateParams, KeyPair};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::spawn_blocking,
    time::{Instant, sleep, timeout},
};

use crate::backend::{Backend, NodeContext, launch_node};
use crate::protocol::{
    CLIENT_USAGE_BATCH, CLIENT_USAGE_HEADER, ClientUsageReport, EXPOSURE_HEADER, EnrollRequest,
    EnrollResponse, HEARTBEAT_SECONDS, HeartbeatRequest, endpoint_host, grant_identity,
    issue_grant, now, random_secret, valid_secret,
};
use crate::runtime::{
    Management, private_ip, private_temp_dir, public_ip, require_success, secure_dir, secure_write,
    shutdown_signal, tls_socks_readiness, tls_target,
};
use crate::traffic::{TrafficRecord, TrafficStore};

pub struct Options {
    pub state_dir: PathBuf,
    pub server: Option<String>,
    pub ca: Option<PathBuf>,
    pub advertise: Option<String>,
    pub listen: Option<SocketAddr>,
    pub private_listen: Option<SocketAddr>,
    pub invite: Option<String>,
    pub backend: Backend,
}

#[derive(Serialize, Deserialize)]
struct Identity {
    server: String,
    ca: Option<PathBuf>,
    listen: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_listen: Option<SocketAddr>,
    invite: Option<String>,
    node_id: Option<String>,
    node_token: String,
    signing_key: String,
    address: String,
    certificate_pem: String,
    private_key_pem: String,
}

impl Identity {
    fn new(options: &Options) -> Result<Self> {
        let invite = options
            .invite
            .as_deref()
            .context("first run requires an enrollment invite")?;
        ensure!(valid_secret(invite), "invalid enrollment invite");
        let server = options
            .server
            .clone()
            .context("first run requires --server")?;
        let address = options
            .advertise
            .clone()
            .context("first run requires --advertise HOST:PORT")?;
        let host = endpoint_host(&address)?;
        let port = address
            .rsplit_once(':')
            .context("missing advertised port")?
            .1
            .parse()?;
        let listen = options.listen.unwrap_or_else(|| {
            let ip = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                "::"
            } else {
                "0.0.0.0"
            };
            SocketAddr::new(ip.parse().expect("constant IP address"), port)
        });
        ensure!(listen.port() != 0, "set a fixed node listen port");
        let ca = options
            .ca
            .as_deref()
            .map(fs::canonicalize)
            .transpose()
            .context("resolve HTTPS CA path")?;
        Management::new(&server, ca.as_deref())?;

        let mut names = vec![host];
        if let Some(private) = options.private_listen {
            ensure!(
                private_ip(private.ip()) && private.port() != 0,
                "expected a private IP and fixed port"
            );
            ensure!(
                private.port() != listen.port(),
                "use distinct public and private listen ports"
            );
            ensure!(
                names[0].parse::<IpAddr>().map_or(true, public_ip),
                "--advertise must be a public IP or hostname when using --private-listen"
            );
            names.push(private.ip().to_string());
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(names)?;
        let current_time = time::OffsetDateTime::now_utc();
        params.not_before = current_time - time::Duration::days(1);
        params.not_after = current_time + time::Duration::days(365);
        let certificate_pem = params.self_signed(&key)?.pem();
        Ok(Self {
            server,
            ca,
            listen,
            private_listen: options.private_listen,
            address,
            certificate_pem,
            invite: Some(invite.to_owned()),
            node_id: None,
            node_token: random_secret(),
            signing_key: random_secret(),
            private_key_pem: key.serialize_pem(),
        })
    }

    async fn enroll(&mut self, management: &Management, path: &Path) -> Result<()> {
        let invite = self
            .invite
            .as_deref()
            .context("saved identity has no enrollment invite")?;
        let payload = EnrollRequest {
            node_token: self.node_token.clone(),
            signing_key: self.signing_key.clone(),
            address: self.address.clone(),
            private_address: self.private_listen.map(|listen| listen.to_string()),
            certificate_pem: self.certificate_pem.clone(),
        };
        let response = management
            .request(Method::POST, "/v1/enroll", invite)
            .json(&payload)
            .send()
            .await
            .context("send enrollment request")?;
        let enrollment: EnrollResponse = require_success(response, "enrollment")?.json().await?;
        self.node_id = Some(enrollment.node_id);
        self.invite = None;
        secure_write(path, &serde_json::to_vec(self)?)?;
        Ok(())
    }
}

#[derive(Clone)]
struct AuthState {
    node_id: String,
    signing_key: String,
    revoked: Arc<AtomicBool>,
    observation: Arc<Mutex<Observation>>,
}

struct Observation {
    key: String,
    traffic: Option<TrafficStore>,
}

#[derive(Deserialize)]
struct TrafficReport {
    data: String,
}

async fn record_traffic(
    State(state): State<AuthState>,
    AxumPath(key): AxumPath<String>,
    Json(report): Json<TrafficReport>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let received_at = now();
    let data = STANDARD
        .decode(report.data)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let record: TrafficRecord =
        serde_json::from_slice(&data).map_err(|_| StatusCode::BAD_REQUEST)?;
    spawn_blocking(move || {
        let mut observation = state.observation.lock().expect("observation lock poisoned");
        if observation.key != key {
            return Err(StatusCode::FORBIDDEN);
        }
        let traffic = observation.traffic.as_mut().ok_or(StatusCode::FORBIDDEN)?;
        traffic.record(record, received_at).map_err(|error| {
            tracing::error!(%error, "could not persist proxy traffic");
            StatusCode::INTERNAL_SERVER_ERROR
        })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)??;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
struct AuthRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct AuthResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

async fn authenticate(
    State(state): State<AuthState>,
    Json(request): Json<AuthRequest>,
) -> Json<AuthResponse> {
    let identity = if state.revoked.load(Ordering::Acquire) {
        None
    } else {
        grant_identity(
            &state.node_id,
            &state.signing_key,
            &request.username,
            &request.password,
            now(),
        )
    };
    Json(AuthResponse {
        ok: identity.is_some(),
        id: identity.map(|identity| identity.client_id.unwrap_or_else(|| "egressdeck".into())),
    })
}

#[derive(Deserialize)]
struct ResolveRequest {
    host: String,
    #[serde(default)]
    network: String,
}

#[derive(Serialize)]
struct ResolveResponse {
    ok: bool,
    ips: Vec<IpAddr>,
}

async fn resolve(Json(request): Json<ResolveRequest>) -> Json<ResolveResponse> {
    let mut ippool = Vec::new();
    if let Ok(ip) = request.host.parse::<IpAddr>() {
        ippool.push(ip);
    } else if request.host.len() <= 254
        && request
            .host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && let Ok(Ok(addresses)) = timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((request.host.as_str(), 0)),
        )
        .await
    {
        ippool.extend(addresses.map(|address| address.ip()));
    }
    if ippool.iter().any(|&ip| !public_ip(ip)) {
        ippool.clear();
    }
    ippool.retain(|ip| match request.network.as_str() {
        "ip4" => ip.is_ipv4(),
        "ip6" => ip.is_ipv6(),
        _ => true,
    });
    ippool.sort_unstable();
    ippool.dedup();
    Json(ResolveResponse {
        ok: !ippool.is_empty(),
        ips: ippool,
    })
}

enum Heartbeat {
    Accepted {
        exposure: Option<bool>,
        client_usage: bool,
    },
    Revoked,
}

#[derive(Clone, Copy)]
struct ProxyStatus {
    ready: bool,
    public: bool,
}

async fn send_heartbeat(
    management: &Management,
    node_id: &str,
    token: &str,
    body: HeartbeatRequest,
) -> Result<Heartbeat> {
    let response = management
        .request(
            Method::POST,
            &format!("/v1/nodes/{node_id}/heartbeat"),
            token,
        )
        .json(&body)
        .send()
        .await?;
    match response.status() {
        StatusCode::NO_CONTENT => Ok(Heartbeat::Accepted {
            exposure: response.headers().get(EXPOSURE_HEADER).and_then(|value| {
                match value.as_bytes() {
                    b"1" => Some(true),
                    b"0" => Some(false),
                    _ => None,
                }
            }),
            client_usage: response.headers().contains_key(CLIENT_USAGE_HEADER),
        }),
        StatusCode::FORBIDDEN => Ok(Heartbeat::Revoked),
        other => bail!("heartbeat returned HTTP {other}"),
    }
}

fn mark_revoked(flag: &AtomicBool, path: &Path) {
    flag.store(true, Ordering::Release);
    if let Err(error) = secure_write(path, b"revoked\n") {
        tracing::error!(%error, "could not persist node revocation");
    }
}

async fn heartbeats(
    management: &Management,
    identity: &Identity,
    state: &AuthState,
    revoked_path: &Path,
    mut readiness: watch::Receiver<ProxyStatus>,
    exposure: watch::Sender<bool>,
    usage_enabled: watch::Sender<bool>,
) {
    let node_id = &state.node_id;
    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECONDS));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {},
            changed = readiness.changed() => {
                if changed.is_err() { return; }
            }
        }
        let ProxyStatus { ready, public } = *readiness.borrow_and_update();
        let connections = if ready {
            let observation = Arc::clone(&state.observation);
            let sample = spawn_blocking(move || {
                observation
                    .lock()
                    .expect("observation lock poisoned")
                    .traffic
                    .as_ref()
                    .map(|store| store.sample(now()))
                    .transpose()
            })
            .await;
            match sample
                .map_err(anyhow::Error::from)
                .and_then(|result| result)
            {
                Ok(sample) => sample,
                Err(error) => {
                    tracing::error!(%error, "could not sample proxy traffic");
                    None
                }
            }
        } else {
            None
        };
        let supports_usage = connections.is_some();
        match send_heartbeat(
            management,
            node_id,
            &identity.node_token,
            HeartbeatRequest {
                ready,
                public_active: identity.private_listen.map(|_| public),
                private_ready: identity.private_listen.map(|_| ready),
                connections,
                client_usage: supports_usage,
            },
        )
        .await
        {
            Ok(Heartbeat::Accepted {
                exposure: enabled,
                client_usage,
            }) => {
                usage_enabled.send_replace(supports_usage && client_usage);
                if identity.private_listen.is_some() {
                    exposure.send_if_modified(|old| {
                        let enabled = enabled.unwrap_or(false);
                        let changed = *old != enabled;
                        *old = enabled;
                        changed
                    });
                }
            }
            Ok(Heartbeat::Revoked) => {
                mark_revoked(&state.revoked, revoked_path);
                tracing::warn!(%node_id, "node revoked; new proxy authentication disabled");
                return;
            }
            Err(error) => tracing::warn!(%error, "heartbeat failed"),
        }
    }
}

async fn report_client_usage(
    management: &Management,
    identity: &Identity,
    state: &AuthState,
    readiness: watch::Receiver<ProxyStatus>,
    enabled: watch::Receiver<bool>,
) {
    let mut timer = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECONDS));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let path = format!("/v1/nodes/{}/client-usage", state.node_id);
    loop {
        timer.tick().await;
        if state.revoked.load(Ordering::Acquire) {
            return;
        }
        if !*enabled.borrow() || !readiness.borrow().ready {
            continue;
        }
        let result = async {
            let observation = Arc::clone(&state.observation);
            let (sampled_at, entries) = spawn_blocking(move || {
                let observation = observation.lock().expect("observation lock poisoned");
                let traffic = observation
                    .traffic
                    .as_ref()
                    .context("missing client usage store")?;
                Ok::<_, anyhow::Error>((now(), traffic.sample_clients()?))
            })
            .await??;
            let count = entries.len().max(1).div_ceil(CLIENT_USAGE_BATCH);
            for index in 0..count {
                let start = index * CLIENT_USAGE_BATCH;
                let end = (start + CLIENT_USAGE_BATCH).min(entries.len());
                let report = ClientUsageReport {
                    sampled_at,
                    complete: index + 1 == count,
                    entries: &entries[start..end],
                };
                let reply = management
                    .request(Method::POST, &path, &identity.node_token)
                    .json(&report)
                    .send()
                    .await?;
                require_success(reply, "report client usage")?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "client usage report failed");
        }
    }
}

pub async fn run(options: Options) -> Result<()> {
    secure_dir(&options.state_dir)?;
    let lock_path = options.state_dir.join("agent.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    fs2::FileExt::try_lock_exclusive(&lock)
        .context("another agent is using the state directory")?;
    let revoked_path = options.state_dir.join("revoked");
    ensure!(
        !revoked_path.try_exists()?,
        "node is revoked; enroll its replacement using a fresh state directory"
    );
    let path = options.state_dir.join("identity.json");
    let mut identity = match fs::read(&path) {
        Ok(blob) => serde_json::from_slice::<Identity>(&blob).context("read agent identity")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let identity = Identity::new(&options)?;
            secure_write(&path, &serde_json::to_vec(&identity)?)?;
            identity
        }
        Err(error) => return Err(error).context("read agent state"),
    };
    if let Some(server) = &options.server {
        ensure!(
            server == &identity.server,
            "--server differs from the saved identity"
        );
    }
    if let Some(listen) = options.listen {
        ensure!(
            listen == identity.listen,
            "--listen differs from the saved identity"
        );
    }
    if let Some(listen) = options.private_listen {
        ensure!(
            Some(listen) == identity.private_listen,
            "--private-listen differs from the saved identity"
        );
    }
    ensure!(
        identity.private_listen.is_none() || matches!(&options.backend, Backend::Gost(_)),
        "--private-listen requires the GOST backend"
    );
    if let Some(address) = &options.advertise {
        ensure!(
            address == &identity.address,
            "--advertise differs from the saved identity"
        );
    }
    if let Some(ca) = &options.ca {
        ensure!(
            Some(fs::canonicalize(ca)?) == identity.ca,
            "--ca differs from the saved identity"
        );
    }
    let management = Management::new(&identity.server, identity.ca.as_deref())?;
    if identity.node_id.is_none() {
        if let Some(invite) = &options.invite {
            ensure!(valid_secret(invite), "invalid enrollment invite");
            identity.invite = Some(invite.clone());
            secure_write(&path, &serde_json::to_vec(&identity)?)?;
        }
        identity.enroll(&management, &path).await?;
    }

    let node_id = identity
        .node_id
        .as_deref()
        .context("missing node identifier")?;
    let revoked = Arc::new(AtomicBool::new(false));
    let unavailable = || HeartbeatRequest {
        ready: false,
        public_active: None,
        private_ready: None,
        connections: None,
        client_usage: false,
    };
    let enabled =
        match send_heartbeat(&management, node_id, &identity.node_token, unavailable()).await {
            Ok(Heartbeat::Revoked) => {
                mark_revoked(&revoked, &revoked_path);
                bail!("node is revoked; enroll its replacement using a fresh state directory");
            }
            Ok(Heartbeat::Accepted { exposure, .. }) => exposure,
            Err(error) => {
                tracing::warn!(%error, "management server unavailable at startup");
                None
            }
        };
    let public = identity.private_listen.is_none() || enabled.unwrap_or(false);
    let (exposure_tx, exposure) = watch::channel(public);
    let auth_state = AuthState {
        node_id: node_id.to_owned(),
        signing_key: identity.signing_key.clone(),
        revoked: Arc::clone(&revoked),
        observation: Arc::new(Mutex::new(Observation {
            key: String::new(),
            traffic: matches!(&options.backend, Backend::Gost(_))
                .then(|| TrafficStore::open(&options.state_dir.join("traffic.sqlite")))
                .transpose()?,
        })),
    };
    let auth_listener = TcpListener::bind("127.0.0.1:0").await?;
    let auth_addr = auth_listener.local_addr()?;
    let app = Router::new()
        .route("/auth", post(authenticate))
        .route("/resolver", post(resolve))
        .route("/traffic/{key}", post(record_traffic))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(auth_state.clone());

    let work = private_temp_dir("runtime-", Some(&fs::canonicalize(&options.state_dir)?))?;
    let certificate = work.path().join("node.pem");
    let private_key = work.path().join("node-key.pem");
    secure_write(&certificate, identity.certificate_pem.as_bytes())?;
    secure_write(&private_key, identity.private_key_pem.as_bytes())?;
    let context = NodeContext {
        listen: identity.listen,
        public,
        private_listen: identity.private_listen,
        certificate: &certificate,
        private_key: &private_key,
        auth_addr,
    };
    let (status, readiness) = watch::channel(ProxyStatus {
        ready: false,
        public,
    });
    let (usage_tx, usage_enabled) = watch::channel(false);
    let heartbeat_task = heartbeats(
        &management,
        &identity,
        &auth_state,
        &revoked_path,
        readiness.clone(),
        exposure_tx,
        usage_tx,
    );
    let result = tokio::select! {
        result = shutdown_signal() => result,
        result = async { axum::serve(auth_listener, app).await } => result.context("backend callback server stopped"),
        result = supervise(&options.backend, work.path(), context, &identity, &auth_state, status, exposure) => result,
        result = async { heartbeat_task.await; std::future::pending::<Result<()>>().await } => result,
        result = async { report_client_usage(&management, &identity, &auth_state, readiness, usage_enabled).await; std::future::pending::<Result<()>>().await } => result,
    };
    let _ = timeout(
        Duration::from_secs(2),
        send_heartbeat(&management, node_id, &identity.node_token, unavailable()),
    )
    .await;
    result
}

async fn supervise(
    backend: &Backend,
    work: &Path,
    context: NodeContext<'_>,
    identity: &Identity,
    state: &AuthState,
    status: watch::Sender<ProxyStatus>,
    mut exposure: watch::Receiver<bool>,
) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    'profiles: loop {
        if state.revoked.load(Ordering::Acquire) {
            std::future::pending::<()>().await;
        }
        let public = *exposure.borrow_and_update();
        let mut checks = Vec::with_capacity(2);
        if public {
            let host = endpoint_host(&identity.address)?;
            checks.push((
                context.listen,
                tls_target(&identity.certificate_pem, &host)?,
            ));
        }
        if let Some(listen) = context.private_listen {
            let host = listen.ip().to_string();
            checks.push((listen, tls_target(&identity.certificate_pem, &host)?));
        }
        status.send_if_modified(|old| {
            let changed = old.public != public || old.ready;
            *old = ProxyStatus {
                ready: false,
                public,
            };
            changed
        });
        let observation = Arc::clone(&state.observation);
        let key = spawn_blocking(move || {
            let mut observation = observation.lock().expect("observation lock poisoned");
            if let Some(store) = &observation.traffic {
                store.reset_sessions()?;
            }
            observation.key = random_secret();
            Ok::<_, anyhow::Error>(observation.key.clone())
        })
        .await??;
        match launch_node(backend, work, NodeContext { public, ..context }, &key) {
            Ok(mut child) => {
                let mut healthy_at = Instant::now();
                loop {
                    if let Some(exit) = child.try_wait()? {
                        tracing::warn!(%exit, "proxy backend exited");
                        break;
                    }
                    if !state.revoked.load(Ordering::Acquire) {
                        let health = issue_grant(&state.node_id, &identity.signing_key, now())?;
                        let ready = timeout(Duration::from_secs(2), async {
                            for (listen, target) in &checks {
                                tls_socks_readiness(
                                    *listen,
                                    target,
                                    &health.username,
                                    &health.password,
                                )
                                .await?;
                            }
                            Ok::<_, anyhow::Error>(())
                        })
                        .await
                        .is_ok_and(|result| result.is_ok());
                        status.send_if_modified(|old| {
                            let changed = old.ready != ready;
                            old.ready = ready;
                            changed
                        });
                        if ready {
                            healthy_at = Instant::now();
                            backoff = Duration::from_secs(1);
                        } else if healthy_at.elapsed() >= Duration::from_secs(10) {
                            tracing::warn!("proxy backend failed authenticated TLS readiness");
                            child.kill().await?;
                            break;
                        }
                    }
                    tokio::select! {
                        _ = sleep(Duration::from_secs(2)) => {},
                        changed = exposure.changed() => {
                            changed.context("exposure channel closed")?;
                            child.kill().await?;
                            backoff = Duration::from_secs(1);
                            continue 'profiles;
                        }
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "unable to start proxy backend"),
        }
        status.send_if_modified(|old| std::mem::take(&mut old.ready));
        tokio::select! {
            _ = sleep(backoff) => {},
            changed = exposure.changed() => {
                changed.context("exposure channel closed")?;
                backoff = Duration::from_secs(1);
                continue 'profiles;
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
