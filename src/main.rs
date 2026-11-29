mod agent;
mod backend;
mod client;
mod control;
mod dashboard;
mod protocol;
mod runtime;
mod traffic;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use anyhow::Result;
use backend::Backend;
use clap::{Args, Parser, Subcommand, ValueEnum};
use runtime::Management;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Run the HTTPS service or administer it from the management machine.
    Server {
        #[arg(
            long,
            env = "EGRESSDECK_DB",
            default_value = "egressdeck.sqlite",
            global = true
        )]
        db: PathBuf,
        #[command(subcommand)]
        command: ServerCommand,
    },
    /// Register a node and supervise its locally installed proxy backend.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Discover nodes and connect to them from a script.
    Client {
        #[command(subcommand)]
        command: ClientCommand,
    },
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Start the HTTPS management API using deployment-provided PEM files.
    Serve {
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        /// Private CIDRs whose clients prefer private proxy endpoints.
        #[arg(
            long = "private-client-cidr",
            env = "EGRESSDECK_PRIVATE_CLIENT_CIDRS",
            value_delimiter = ','
        )]
        private_client_cidrs: Vec<ipnet::IpNet>,
    },
    /// Print a node enrollment command valid for ten minutes.
    Invite {
        #[arg(long)]
        node: String,
        #[arg(long)]
        server: String,
        #[arg(long, value_name = "HOST:PORT")]
        advertise: String,
    },
    /// Create a bearer token for listing nodes, issuing grants, or monitoring the pool.
    Token {
        #[arg(value_enum)]
        scope: Scope,
    },
    /// Disable a previously created bearer token.
    RevokeToken {
        #[arg(long, env = "EGRESSDECK_REVOKE_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Disable a node, allowing its ID to be assigned again.
    RevokeNode {
        #[arg(long)]
        node: String,
    },
    /// Set the public and private IPs shown for a node in the monitor.
    NodeIps {
        #[arg(long)]
        node: String,
        #[arg(long)]
        public_ip: Option<IpAddr>,
        #[arg(long)]
        private_ip: Option<IpAddr>,
    },
}

#[derive(Clone, ValueEnum)]
enum Scope {
    List,
    Issue,
    Monitor,
    Manage,
}

#[derive(Subcommand)]
enum AgentCommand {
    /// Enroll a new node or resume a node saved in the state directory.
    Run {
        #[arg(long, default_value = ".egressdeck-agent")]
        state_dir: PathBuf,
        #[arg(long, env = "EGRESSDECK_SERVER")]
        server: Option<String>,
        #[arg(long, env = "EGRESSDECK_CA")]
        ca: Option<PathBuf>,
        #[arg(long, env = "EGRESSDECK_INVITE", hide_env_values = true)]
        invite: Option<String>,
        #[arg(long, value_name = "HOST:PORT")]
        advertise: Option<String>,
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Private-only bind and advertised address used by the dashboard's public switch.
        #[arg(long, value_name = "PRIVATE_IP:PORT")]
        private_listen: Option<SocketAddr>,
        #[command(flatten)]
        backend: BackendOptions,
    },
}

#[derive(Args)]
struct BackendOptions {
    #[arg(
        long,
        env = "EGRESSDECK_GOST",
        default_value = "gost",
        conflicts_with = "adapter"
    )]
    gost: PathBuf,
    #[arg(long, env = "EGRESSDECK_ADAPTER")]
    adapter: Option<PathBuf>,
}

impl BackendOptions {
    async fn into_backend(self) -> Result<Backend> {
        let resolve = |path: PathBuf| -> Result<PathBuf> {
            if path.components().count() > 1 || path.is_absolute() {
                Ok(std::fs::canonicalize(path)?)
            } else {
                Ok(path)
            }
        };
        let backend = match self.adapter {
            Some(path) => Backend::Command(resolve(path)?),
            None => Backend::Gost(resolve(self.gost)?),
        };
        backend.validate().await?;
        Ok(backend)
    }
}

#[derive(Subcommand)]
enum ClientCommand {
    /// Print the current list of ready nodes as JSON.
    List {
        #[command(flatten)]
        access: ListAccess,
    },
    /// Run a local authenticated SOCKS5 proxy and print its URL as JSON.
    Proxy {
        #[command(flatten)]
        connection: ProxyOptions,
    },
    /// Request an HTTPS health URL through the selected node.
    Probe {
        #[command(flatten)]
        connection: ProxyOptions,
        #[arg(long)]
        url: String,
        #[arg(long)]
        target_ca: Option<PathBuf>,
    },
}

#[derive(Args)]
struct ListAccess {
    #[arg(long, env = "EGRESSDECK_SERVER")]
    server: String,
    #[arg(long, env = "EGRESSDECK_CA")]
    ca: Option<PathBuf>,
    #[arg(long, env = "EGRESSDECK_LIST_TOKEN", hide_env_values = true)]
    list_token: String,
}

#[derive(Args)]
struct ProxyOptions {
    #[command(flatten)]
    access: ListAccess,
    #[arg(long, env = "EGRESSDECK_ISSUE_TOKEN", hide_env_values = true)]
    issue_token: String,
    #[arg(long)]
    node: String,
    #[arg(long, default_value = "127.0.0.1:1080")]
    listen: SocketAddr,
    #[command(flatten)]
    backend: BackendOptions,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    match cli.role {
        Role::Server { db, command } => match command {
            ServerCommand::Serve {
                listen,
                cert,
                key,
                private_client_cidrs,
            } => control::serve(&db, listen, &cert, &key, private_client_cidrs).await?,
            ServerCommand::Invite {
                node,
                server,
                advertise,
            } => {
                let _ = Management::new(&server, None)?;
                protocol::endpoint_host(&advertise)?;
                let token = control::invite(&db, &node)?;
                println!(
                    "egressdeck agent run --server {} --advertise {} --invite {}",
                    shell_quote(&server),
                    shell_quote(&advertise),
                    shell_quote(&token)
                );
            }
            ServerCommand::Token { scope } => {
                let scope = match scope {
                    Scope::List => "list",
                    Scope::Issue => "issue",
                    Scope::Monitor => "monitor",
                    Scope::Manage => "manage",
                };
                println!("{}", control::create_client_token(&db, scope)?);
            }
            ServerCommand::RevokeToken { token } => control::revoke_client_token(&db, &token)?,
            ServerCommand::RevokeNode { node } => control::revoke_node(&db, &node)?,
            ServerCommand::NodeIps {
                node,
                public_ip,
                private_ip,
            } => control::set_node_ips(&db, &node, public_ip, private_ip)?,
        },
        Role::Agent { command } => match command {
            AgentCommand::Run {
                state_dir,
                server,
                ca,
                invite,
                advertise,
                listen,
                private_listen,
                backend,
            } => {
                agent::run(agent::Options {
                    state_dir,
                    server,
                    ca,
                    advertise,
                    listen,
                    private_listen,
                    invite,
                    backend: backend.into_backend().await?,
                })
                .await?;
            }
        },
        Role::Client { command } => match command {
            ClientCommand::List { access } => {
                let management = Management::new(&access.server, access.ca.as_deref())?;
                let nodes = client::list(&management, &access.list_token).await?;
                println!("{}", serde_json::to_string(&nodes)?);
            }
            ClientCommand::Proxy { connection } => run_proxy(connection, None).await?,
            ClientCommand::Probe {
                connection,
                url,
                target_ca,
            } => run_proxy(connection, Some((url, target_ca))).await?,
        },
    }
    Ok(())
}

async fn run_proxy(options: ProxyOptions, probe: Option<(String, Option<PathBuf>)>) -> Result<()> {
    let management = Management::new(&options.access.server, options.access.ca.as_deref())?;
    let backend = options.backend.into_backend().await?;
    let connection = client::ConnectionOptions {
        management: &management,
        node_id: &options.node,
        list_token: &options.access.list_token,
        issue_token: &options.issue_token,
        listen: options.listen,
        backend: &backend,
    };
    if let Some((url, ca)) = probe {
        let result = client::probe(connection, &url, ca.as_deref()).await?;
        println!("{}", serde_json::to_string(&result)?);
    } else {
        client::proxy(connection).await?;
    }
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}
