use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, Proxy, Url};
use serde::Serialize;
use tokio::{
    net::TcpStream,
    process::Child,
    time::{Instant, sleep, timeout},
};

use crate::backend::{Backend, ClientContext, launch_client};
use crate::protocol::{Grant, Node, PROTOCOL, endpoint_host, now, random_secret};
use crate::runtime::{
    Management, http_client, https_url, private_temp_dir, require_success, secure_write,
    shutdown_signal, socks_handshake, tls_target,
};

pub async fn list(management: &Management, token: &str) -> Result<Vec<Node>> {
    let response = management
        .request(Method::GET, "/v1/nodes", token)
        .send()
        .await?;
    Ok(require_success(response, "list nodes")?.json().await?)
}

async fn grant(management: &Management, node_id: &str, token: &str) -> Result<Grant> {
    let path = format!("/v1/nodes/{node_id}/grants");
    let response = management
        .request(Method::POST, &path, token)
        .send()
        .await?;
    Ok(require_success(response, "issue proxy credentials")?
        .json()
        .await?)
}

pub struct ConnectionOptions<'a> {
    pub management: &'a Management,
    pub node_id: &'a str,
    pub list_token: &'a str,
    pub issue_token: &'a str,
    pub listen: SocketAddr,
    pub backend: &'a Backend,
}

struct Connection {
    node: Node,
    grant: Grant,
    cert: std::path::PathBuf,
    host: String,
    listen: SocketAddr,
    local_username: String,
    local_password: String,
}

impl Connection {
    async fn prepare(options: &ConnectionOptions<'_>, work: &Path) -> Result<Self> {
        let listen = options.listen;
        ensure!(
            listen.ip().is_loopback() && listen.port() != 0,
            "set a fixed loopback listen address"
        );
        let node = list(options.management, options.list_token)
            .await?
            .into_iter()
            .find(|node| node.id == options.node_id)
            .context("selected node is not ready or does not exist")?;
        ensure!(node.protocol == PROTOCOL, "unsupported node protocol");
        let host = endpoint_host(&node.address)?;
        tls_target(&node.certificate_pem, &host).context("invalid node certificate or identity")?;
        let grant = grant(options.management, options.node_id, options.issue_token).await?;
        ensure!(
            grant.expires_at > now(),
            "proxy credentials have already expired"
        );
        let cert = work.join("node.pem");
        secure_write(&cert, node.certificate_pem.as_bytes())?;
        Ok(Self {
            node,
            grant,
            cert,
            host,
            listen,
            local_username: random_secret(),
            local_password: random_secret(),
        })
    }

    fn local_url(&self) -> Result<Url> {
        Ok(Url::parse(&format!(
            "socks5h://{}:{}@{}",
            self.local_username, self.local_password, self.listen
        ))?)
    }

    async fn start(&self, backend: &Backend, work: &Path) -> Result<Child> {
        let context = ClientContext {
            listen: self.listen,
            address: &self.node.address,
            server_name: &self.host,
            certificate: &self.cert,
            username: &self.grant.username,
            password: &self.grant.password,
            local_username: &self.local_username,
            local_password: &self.local_password,
        };
        let mut process = launch_client(backend, work, context)?;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(8) {
            if let Some(status) = process.try_wait()? {
                bail!("client proxy backend exited during startup: {status}");
            }
            let ready = timeout(Duration::from_millis(400), async {
                let stream = TcpStream::connect(self.listen).await?;
                socks_handshake(stream, &self.local_username, &self.local_password).await
            })
            .await
            .is_ok_and(|result| result.is_ok());
            if ready {
                return Ok(process);
            }
            sleep(Duration::from_millis(150)).await;
        }
        bail!("client proxy backend failed authenticated SOCKS5 readiness");
    }
}

#[derive(Serialize)]
struct LocalProxy<'a> {
    node_id: &'a str,
    proxy_url: String,
    expires_at: i64,
}

pub async fn proxy(options: ConnectionOptions<'_>) -> Result<()> {
    let work = private_temp_dir("egressdeck-client-", None)?;
    let connection = Connection::prepare(&options, work.path()).await?;
    let mut process = connection.start(options.backend, work.path()).await?;
    let output = LocalProxy {
        node_id: &connection.node.id,
        proxy_url: connection.local_url()?.to_string(),
        expires_at: connection.grant.expires_at,
    };
    println!("{}", serde_json::to_string(&output)?);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let mut backoff = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        tokio::select! {
            result = &mut shutdown => {
                process.kill().await?;
                return result;
            }
            exit = process.wait() => tracing::warn!(status = %exit?, "client proxy backend exited"),
        }
        if started.elapsed() >= Duration::from_secs(10) {
            backoff = Duration::from_secs(1);
        }
        loop {
            ensure!(
                now() < connection.grant.expires_at,
                "client proxy backend stopped after its grant expired"
            );
            tokio::select! {
                result = &mut shutdown => return result,
                _ = sleep(backoff) => {}
            }
            let start = connection.start(options.backend, work.path());
            match tokio::select! {
                result = &mut shutdown => return result,
                result = start => result,
            } {
                Ok(child) => {
                    process = child;
                    break;
                }
                Err(error) => tracing::warn!(%error, "could not restart client proxy backend"),
            }
            backoff = (backoff * 2).min(Duration::from_secs(15));
        }
    }
}

#[derive(Serialize)]
pub struct ProbeResult {
    node_id: String,
    status: u16,
    response: String,
}

pub async fn probe(
    options: ConnectionOptions<'_>,
    url: &str,
    target_ca: Option<&Path>,
) -> Result<ProbeResult> {
    let target = https_url(url)?;
    let work = private_temp_dir("egressdeck-probe-", None)?;
    let connection = Connection::prepare(&options, work.path()).await?;
    let mut process = connection.start(options.backend, work.path()).await?;
    let result = tokio::select! {
        result = shutdown_signal() => {
            result?;
            bail!("probe interrupted");
        }
        result = fetch_probe(&connection, target, target_ca) => result,
    };
    process.kill().await?;
    result
}

async fn fetch_probe(
    connection: &Connection,
    target: Url,
    target_ca: Option<&Path>,
) -> Result<ProbeResult> {
    let http = http_client(target_ca)?
        .proxy(Proxy::all(connection.local_url()?)?)
        .build()?;
    let response = http
        .get(target)
        .send()
        .await
        .context("HTTPS probe through the selected node failed")?;
    let mut response = require_success(response, "HTTPS probe")?;
    let status = response.status().as_u16();
    let mut output = Vec::new();
    // Health responses are small. Keep the command output bounded even for a streamed response.
    while output.len() < 4096 {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        output.extend_from_slice(&chunk[..chunk.len().min(4096 - output.len())]);
    }
    Ok(ProbeResult {
        node_id: connection.node.id.clone(),
        status,
        response: String::from_utf8_lossy(&output).into_owned(),
    })
}
