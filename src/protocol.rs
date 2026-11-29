use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const HEARTBEAT_SECONDS: u64 = 10;
pub const OFFLINE_SECONDS: i64 = 30;
pub const RECENT_TRAFFIC_SECONDS: i64 = 5 * 60;
pub const GRANT_SECONDS: i64 = 300;
pub const INVITE_SECONDS: i64 = 600;
pub const PROTOCOL: &str = "socks5+tls";
pub const EXPOSURE_HEADER: &str = "x-egressdeck-public-enabled";

#[derive(Serialize, Deserialize)]
pub struct EnrollRequest {
    pub node_token: String,
    pub signing_key: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_address: Option<String>,
    pub certificate_pem: String,
}

#[derive(Serialize, Deserialize)]
pub struct EnrollResponse {
    pub node_id: String,
}

#[derive(Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<ConnectionStats>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct ConnectionStats {
    pub sampled_at: i64,
    pub current: u64,
    pub total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes: Option<u64>,
    // Present when the node is reporting durable totals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_traffic: Option<TrafficBytes>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct TrafficBytes {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub address: String,
    pub protocol: String,
    pub certificate_pem: String,
}

#[derive(Serialize, Deserialize)]
pub struct Grant {
    pub username: String,
    pub password: String,
    pub expires_at: i64,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn random_secret() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn secret_hash(secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(secret.as_bytes()))
}

pub fn valid_secret(secret: &str) -> bool {
    secret.len() == 43
        && URL_SAFE_NO_PAD
            .decode(secret)
            .is_ok_and(|bytes| bytes.len() == 32)
}

pub fn endpoint_host(address: &str) -> Result<String> {
    let (host, port) = address.rsplit_once(':').context("expected host:port")?;
    ensure!(
        port.parse::<u16>().is_ok_and(|port| port > 0),
        "invalid endpoint port"
    );
    if let Some(ipv6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ok(ipv6
            .parse::<std::net::Ipv6Addr>()
            .context("invalid IPv6 address")?
            .to_string());
    }
    ensure!(!host.contains(':'), "IPv6 endpoints must use brackets");
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(
        host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.as_bytes()[0].is_ascii_alphanumeric()
                    && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }),
        "invalid endpoint hostname"
    );
    Ok(host.to_ascii_lowercase())
}

fn grant_mac(node_id: &str, signing_key: &str, payload: &[u8]) -> Result<Hmac<Sha256>> {
    let key = URL_SAFE_NO_PAD
        .decode(signing_key)
        .context("invalid node signing key")?;
    ensure!(key.len() == 32, "invalid node signing key length");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).context("invalid node signing key")?;
    mac.update(b"egressdeck/socks5-grant/v1\0");
    mac.update(node_id.as_bytes());
    mac.update(b"\0");
    mac.update(payload);
    Ok(mac)
}

pub fn issue_grant(node_id: &str, signing_key: &str, now: i64) -> Result<Grant> {
    let expires_at = now + GRANT_SECONDS;
    let mut payload = [0; 24];
    payload[..8].copy_from_slice(&expires_at.to_be_bytes());
    OsRng.fill_bytes(&mut payload[8..]);
    let mac = grant_mac(node_id, signing_key, &payload)?
        .finalize()
        .into_bytes();
    Ok(Grant {
        username: URL_SAFE_NO_PAD.encode(payload),
        password: URL_SAFE_NO_PAD.encode(mac),
        expires_at,
    })
}

pub fn verify_grant(
    node_id: &str,
    signing_key: &str,
    username: &str,
    password: &str,
    now: i64,
) -> bool {
    if username.len() != 32 || !valid_secret(password) {
        return false;
    }
    let (Ok(payload), Ok(tag)) = (
        URL_SAFE_NO_PAD.decode(username),
        URL_SAFE_NO_PAD.decode(password),
    ) else {
        return false;
    };
    let Ok(bytes) = <[u8; 24]>::try_from(payload.as_slice()) else {
        return false;
    };
    let mut expiry = [0; 8];
    expiry.copy_from_slice(&bytes[..8]);
    i64::from_be_bytes(expiry) > now
        && grant_mac(node_id, signing_key, &bytes).is_ok_and(|mac| mac.verify_slice(&tag).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_reusable_until_expiry_and_bound_to_node_and_key() {
        let key = random_secret();
        let grant = issue_grant("a", &key, 1000).unwrap();
        assert!(verify_grant(
            "a",
            &key,
            &grant.username,
            &grant.password,
            1000
        ));
        assert!(verify_grant(
            "a",
            &key,
            &grant.username,
            &grant.password,
            1299
        ));
        assert!(!verify_grant(
            "b",
            &key,
            &grant.username,
            &grant.password,
            1000
        ));
        assert!(!verify_grant(
            "a",
            &random_secret(),
            &grant.username,
            &grant.password,
            1000
        ));
        assert!(!verify_grant(
            "a",
            &key,
            &grant.username,
            &grant.password,
            1300
        ));
    }
}
