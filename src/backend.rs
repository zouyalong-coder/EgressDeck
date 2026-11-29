use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};

pub const NODE_SERVICE: &str = "egressdeck-node";
pub const PRIVATE_NODE_SERVICE: &str = "egressdeck-node-private";

#[derive(Debug, Clone)]
pub enum Backend {
    Gost(PathBuf),
    Command(PathBuf),
}

pub struct NodeContext<'a> {
    pub listen: SocketAddr,
    pub public: bool,
    pub private_listen: Option<SocketAddr>,
    pub certificate: &'a Path,
    pub private_key: &'a Path,
    pub auth_addr: SocketAddr,
}

pub struct ClientContext<'a> {
    pub listen: SocketAddr,
    pub address: &'a str,
    pub server_name: &'a str,
    pub certificate: &'a Path,
    pub username: &'a str,
    pub password: &'a str,
    pub local_username: &'a str,
    pub local_password: &'a str,
}

impl Backend {
    pub async fn validate(&self) -> Result<()> {
        let Self::Gost(executable) = self else {
            return Ok(());
        };
        let child = Command::new(executable)
            .arg("-V")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(Duration::from_secs(3), child)
            .await
            .context("GOST version check timed out")?
            .with_context(|| format!("run {} -V", executable.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let version = stdout
            .split_whitespace()
            .nth(1)
            .map(|version| version.strip_prefix('v').unwrap_or(version))
            .and_then(|version| {
                let mut parts = version.split('.');
                Some((
                    parts.next()?.parse::<u32>().ok()?,
                    parts.next()?.parse::<u32>().ok()?,
                    parts.next()?.parse::<u32>().ok()?,
                ))
            });
        ensure!(
            output.status.success()
                && version
                    .is_some_and(|(major, minor, patch)| major == 3 && (minor, patch) >= (3, 3)),
            "the GOST adapter requires GOST 3.3.3 or a later v3 stable release"
        );
        Ok(())
    }
}

pub fn launch_node(
    backend: &Backend,
    work_dir: &Path,
    context: NodeContext<'_>,
    traffic_key: &str,
) -> Result<Child> {
    match backend {
        Backend::Gost(executable) => {
            let config = node_config(&context, traffic_key);
            launch_gost(executable, work_dir, "node", &config)
        }
        Backend::Command(executable) => {
            let config = adapter_node_context(&context);
            launch_adapter(executable, work_dir, "node", &config)
        }
    }
}

pub fn launch_client(
    backend: &Backend,
    work_dir: &Path,
    context: ClientContext<'_>,
) -> Result<Child> {
    match backend {
        Backend::Gost(executable) => {
            let config = client_config(&context);
            launch_gost(executable, work_dir, "client", &config)
        }
        Backend::Command(executable) => {
            let config = adapter_client_context(&context);
            launch_adapter(executable, work_dir, "client", &config)
        }
    }
}

fn node_service(context: &NodeContext<'_>, listen: SocketAddr, name: &str) -> Value {
    json!({
        "name": name,
        "addr": listen.to_string(),
        "bypass": "egressdeck-public-destinations",
        "resolver": "egressdeck-public-resolver",
        "recorders": [{
            "name": "egressdeck-traffic",
            "record": "recorder.service.handler"
        }],
        "handler": {
            "type": "socks5",
            "auther": "egressdeck-credentials",
            "metadata": {
                "bind": false,
                "udp": false,
                "notls": true,
                "recorder.period": "5s"
            }
        },
        "listener": {
            "type": "tls",
            "tls": {
                "certFile": context.certificate,
                "keyFile": context.private_key
            }
        }
    })
}

fn node_config(context: &NodeContext<'_>, traffic_key: &str) -> Value {
    let resolver_url = format!("http://{}/resolver", context.auth_addr);
    let auth_url = format!("http://{}/auth", context.auth_addr);

    let public = context
        .public
        .then(|| node_service(context, context.listen, NODE_SERVICE));
    let private = context.private_listen.map(|listen| {
        let mut service = node_service(context, listen, PRIVATE_NODE_SERVICE);
        service["admission"] = json!("egressdeck-private-sources");
        service
    });
    let services: Vec<_> = public.into_iter().chain(private).collect();

    let mut config = json!({
        "services": services,
        "authers": [{
            "name": "egressdeck-credentials",
            "plugin": {
                "type": "http",
                "addr": auth_url
            }
        }],
        "resolvers": [{
            "name": "egressdeck-public-resolver",
            "plugin": {
                "type": "http",
                "addr": resolver_url
            }
        }],
        "recorders": [{
            "name": "egressdeck-traffic",
            "plugin": {
                "type": "http",
                "addr": format!("http://{}/traffic/{traffic_key}", context.auth_addr),
                "timeout": "2s"
            }
        }],
        "bypasses": [{
            "name": "egressdeck-public-destinations",
            "matchers": denied_destination_matchers()
        }],
        "log": {
            "level": "warn",
            "format": "json",
            "output": "stderr"
        }
    });
    if context.private_listen.is_some() {
        config["admissions"] = json!([{
            "name": "egressdeck-private-sources",
            "whitelist": true,
            "matchers": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        }]);
    }
    config
}

fn client_config(context: &ClientContext<'_>) -> Value {
    json!({
        "services": [{
            "name": "egressdeck-client",
            "addr": context.listen.to_string(),
            "handler": {
                "type": "socks5",
                "auth": {
                    "username": context.local_username,
                    "password": context.local_password
                },
                "chain": "egressdeck-upstream",
                "metadata": {
                    "bind": false,
                    "udp": false,
                    "notls": true
                }
            },
            "listener": { "type": "tcp" }
        }],
        "chains": [{
            "name": "egressdeck-upstream",
            "hops": [{
                "name": "egressdeck-node",
                "selector": { "maxFails": 2147483647 },
                "nodes": [{
                    "name": "egressdeck-node",
                    "addr": context.address,
                    "connector": {
                        "type": "socks5",
                        "auth": {
                            "username": context.username,
                            "password": context.password
                        },
                        "metadata": { "notls": true }
                    },
                    "dialer": {
                        "type": "tls",
                        "tls": {
                            "caFile": context.certificate,
                            "secure": true,
                            "serverName": context.server_name
                        }
                    }
                }]
            }]
        }],
        "log": {
            "level": "warn",
            "format": "json",
            "output": "stderr"
        }
    })
}

fn denied_destination_matchers() -> Vec<&'static str> {
    vec![
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/3",
        "4000::/2",
        "8000::/1",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/16",
        "localhost",
        "*.localhost",
        "*.local",
        "metadata",
        "metadata.google.internal",
        "169.254.169.254",
    ]
}

fn adapter_node_context(context: &NodeContext<'_>) -> Value {
    json!({
        "role": "node",
        "listen": context.listen.to_string(),
        "certificate": context.certificate,
        "private_key": context.private_key,
        "auth_addr": context.auth_addr.to_string(),
        "auth_url": format!("http://{}/auth", context.auth_addr),
        "resolver_url": format!("http://{}/resolver", context.auth_addr),
        "destination_policy": {
            "mode": "public-internet-only",
            "deny": denied_destination_matchers(),
            "resolver_plugin_contract": "POST JSON {network,host,client}; return {ok:true,ips:[...]}; only globally routable addresses are allowed; fail closed on errors"
        }
    })
}

fn adapter_client_context(context: &ClientContext<'_>) -> Value {
    json!({
        "role": "client",
        "listen": context.listen.to_string(),
        "address": context.address,
        "server_name": context.server_name,
        "certificate": context.certificate,
        "username": context.username,
        "password": context.password,
        "local_username": context.local_username,
        "local_password": context.local_password,
        "upstream_protocol": "socks5+tls",
        "local_protocol": "socks5",
        "destination_policy": "public-internet-only"
    })
}

fn launch_gost(executable: &Path, work_dir: &Path, role: &str, config: &Value) -> Result<Child> {
    let config_path = write_private_json(work_dir, role, config)?;
    let mut command = Command::new(executable);
    command.arg("-C").arg(config_path);
    spawn(command, executable, work_dir)
}

fn launch_adapter(
    executable: &Path,
    work_dir: &Path,
    role: &str,
    context: &Value,
) -> Result<Child> {
    let context_path = write_private_json(work_dir, role, context)?;
    let mut command = Command::new(executable);
    command.arg(role).env("EGRESSDECK_CONTEXT", context_path);
    spawn(command, executable, work_dir)
}

fn spawn(mut command: Command, executable: &Path, work_dir: &Path) -> Result<Child> {
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id() as libc::pid_t;
        // The forked child uses only Linux syscalls before exec. Recheck the parent
        // after prctl to cover a supervisor exit between fork and registration.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                Ok(())
            });
        }
    }
    command
        .current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start proxy backend {}", executable.display()))
}

fn write_private_json(work_dir: &Path, role: &str, value: &Value) -> Result<PathBuf> {
    let path = work_dir.join(format!("{role}.json"));
    let serialized = serde_json::to_vec(value).context("serialize backend configuration")?;
    crate::runtime::secure_write(&path, &serialized)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_counts_forwarded_sessions_instead_of_listener_connections() {
        let context = NodeContext {
            listen: "127.0.0.1:8443".parse().unwrap(),
            public: true,
            private_listen: None,
            certificate: Path::new("cert.pem"),
            private_key: Path::new("key.pem"),
            auth_addr: "127.0.0.1:8100".parse().unwrap(),
        };
        let config = node_config(&context, "secret");
        let service = &config["services"][0];
        assert!(service.get("observer").is_none());
        assert_eq!(
            service["recorders"][0]["record"],
            "recorder.service.handler"
        );
        assert_eq!(service["handler"]["metadata"]["recorder.period"], "5s");
        assert_eq!(
            config["recorders"][0]["plugin"]["addr"],
            "http://127.0.0.1:8100/traffic/secret"
        );
    }

    #[test]
    fn node_keeps_the_private_listener_in_both_public_modes() {
        let mut context = NodeContext {
            listen: "172.22.164.13:8443".parse().unwrap(),
            public: true,
            private_listen: Some("172.22.164.13:1080".parse().unwrap()),
            certificate: Path::new("cert.pem"),
            private_key: Path::new("key.pem"),
            auth_addr: "127.0.0.1:8100".parse().unwrap(),
        };
        let config = node_config(&context, "secret");
        let services = config["services"].as_array().unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(services[0]["addr"], "172.22.164.13:8443");
        assert!(services[0].get("admission").is_none());
        assert_eq!(services[1]["addr"], "172.22.164.13:1080");
        assert_eq!(services[1]["admission"], "egressdeck-private-sources");
        assert_eq!(services[1]["recorders"], services[0]["recorders"]);
        assert_ne!(services[0]["name"], services[1]["name"]);

        context.public = false;
        let config = node_config(&context, "secret");
        assert_eq!(config["services"], json!([services[1]]));
    }
}
