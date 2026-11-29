use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url};
use rusqlite::{Connection, OpenFlags};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub fn https_url(server: &str) -> Result<Url> {
    let url = Url::parse(server).context("invalid HTTPS URL")?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected an HTTPS URL without embedded credentials or a fragment"
    );
    Ok(url)
}

pub struct Management {
    http: Client,
    origin: Url,
}

impl Management {
    pub fn new(server: &str, ca: Option<&Path>) -> Result<Self> {
        let origin = https_url(server)?;
        ensure!(
            origin.path() == "/" && origin.query().is_none(),
            "expected the management server origin"
        );
        Ok(Self {
            http: http_client(ca)?.build()?,
            origin,
        })
    }

    pub fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: &str,
    ) -> reqwest::RequestBuilder {
        let mut url = self.origin.clone();
        url.set_path(path);
        self.http.request(method, url).bearer_auth(token)
    }
}

pub fn http_client(ca: Option<&Path>) -> Result<reqwest::ClientBuilder> {
    let mut builder = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8));
    if let Some(ca) = ca {
        let pem = fs::read(ca).context("unable to read HTTPS trust bundle")?;
        for certificate in reqwest::Certificate::from_pem_bundle(&pem)? {
            builder = builder.add_root_certificate(certificate);
        }
    }
    Ok(builder)
}

pub fn require_success(response: reqwest::Response, operation: &str) -> Result<reqwest::Response> {
    if !response.status().is_success() {
        bail!("{operation} returned HTTP {}", response.status());
    }
    Ok(response)
}

pub fn secure_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
    }
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir(),
        "expected a state directory at {}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "state directory must be private: {}",
            path.display()
        );
    }
    Ok(())
}

pub fn private_temp_dir(prefix: &str, parent: Option<&Path>) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(match parent {
        Some(parent) => builder.tempdir_in(parent)?,
        None => builder.tempdir()?,
    })
}

pub(crate) fn open_db(path: &Path) -> Result<Connection> {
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

pub(crate) fn create_db(path: &Path) -> Result<Connection> {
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
    open_db(path)
}

pub fn secure_write(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

pub fn local_address(listen: SocketAddr) -> SocketAddr {
    if !listen.ip().is_unspecified() {
        return listen;
    }
    let ip = if listen.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    SocketAddr::new(ip, listen.port())
}

pub fn tls_target(certificate: &str, host: &str) -> Result<(TlsConnector, ServerName<'static>)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(certificate.as_bytes())?)?;
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((
        TlsConnector::from(Arc::new(config)),
        ServerName::try_from(host.to_owned())?,
    ))
}

pub async fn socks_handshake(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    username: &str,
    password: &str,
) -> Result<()> {
    // RFC 1929 authentication is enough for readiness. The consumer probe adds a real CONNECT.
    stream.write_all(&[5, 1, 2]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    ensure!(
        response == [5, 2],
        "backend did not negotiate authenticated SOCKS5"
    );
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.extend([1, u8::try_from(username.len())?]);
    request.extend_from_slice(username.as_bytes());
    request.push(u8::try_from(password.len())?);
    request.extend_from_slice(password.as_bytes());
    stream.write_all(&request).await?;
    stream.read_exact(&mut response).await?;
    ensure!(response == [1, 0], "backend rejected SOCKS5 authentication");
    Ok(())
}

pub async fn tls_socks_readiness(
    listen: SocketAddr,
    target: &(TlsConnector, ServerName<'static>),
    username: &str,
    password: &str,
) -> Result<()> {
    let tcp = TcpStream::connect(local_address(listen)).await?;
    let mut tls = target.0.connect(target.1.clone(), tcp).await?;
    socks_handshake(&mut tls, username, password).await?;
    // An authenticated CONNECT to loopback must be denied without making an outbound probe.
    tls.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 1]).await?;
    let mut response = [0; 2];
    tls.read_exact(&mut response).await?;
    ensure!(
        response[0] == 5 && response[1] != 0,
        "backend accepted a loopback destination"
    );
    Ok(())
}

pub fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            (0x2000..0x4000).contains(&first)
                && !(first == 0x2001 && (second < 0x200 || second == 0x0db8))
                && first != 0x2002
                && first != 0x3fff
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_filter_handles_private_and_mapped_ips() {
        for blocked in [
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.3",
            "192.168.1.2",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1234",
            "2001:db8::1",
        ] {
            assert!(!public_ip(blocked.parse().unwrap()), "{blocked}");
        }
        for allowed in ["1.1.1.1", "2001:4860:4860::8888"] {
            assert!(public_ip(allowed.parse().unwrap()), "{allowed}");
        }
    }
}
