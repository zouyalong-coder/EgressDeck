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
pub const CLIENT_USAGE_HEADER: &str = "x-egressdeck-client-usage";
pub const CLIENT_USAGE_BATCH: usize = 128;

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
    #[serde(default)]
    pub client_usage: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ClientUsage {
    pub client_id: String,
    pub current: u64,
    pub total: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ClientUsageReport<T> {
    pub sampled_at: i64,
    pub complete: bool,
    pub entries: T,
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

pub fn valid_client_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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
    mac.update(if payload.len() == 24 {
        b"egressdeck/socks5-grant/v1\0"
    } else {
        b"egressdeck/socks5-grant/v2\0"
    });
    mac.update(node_id.as_bytes());
    mac.update(b"\0");
    mac.update(payload);
    Ok(mac)
}

pub fn issue_grant(node_id: &str, signing_key: &str, now: i64) -> Result<Grant> {
    issue_attributed_grant(node_id, signing_key, now, None)
}

pub fn issue_attributed_grant(
    node_id: &str,
    signing_key: &str,
    now: i64,
    client_id: Option<&str>,
) -> Result<Grant> {
    ensure!(
        client_id.is_none_or(valid_client_id),
        "invalid client token ID"
    );
    let expires_at = now + GRANT_SECONDS;
    let mut payload = [0; 56];
    payload[..8].copy_from_slice(&expires_at.to_be_bytes());
    OsRng.fill_bytes(&mut payload[8..24]);
    let payload = match client_id {
        Some(id) => {
            payload[24..].copy_from_slice(id.as_bytes());
            &payload[..]
        }
        None => &payload[..24],
    };
    let mac = grant_mac(node_id, signing_key, payload)?
        .finalize()
        .into_bytes();
    Ok(Grant {
        username: URL_SAFE_NO_PAD.encode(payload),
        password: URL_SAFE_NO_PAD.encode(mac),
        expires_at,
    })
}

pub struct GrantIdentity {
    pub client_id: Option<String>,
}

pub fn grant_identity(
    node_id: &str,
    signing_key: &str,
    username: &str,
    password: &str,
    now: i64,
) -> Option<GrantIdentity> {
    if !matches!(username.len(), 32 | 75) || !valid_secret(password) {
        return None;
    }
    let payload = URL_SAFE_NO_PAD.decode(username).ok()?;
    let tag = URL_SAFE_NO_PAD.decode(password).ok()?;
    let client_id = match payload.len() {
        24 => None,
        56 => Some(std::str::from_utf8(&payload[24..]).ok()?.to_owned()),
        _ => return None,
    };
    let expiry = i64::from_be_bytes(payload[..8].try_into().ok()?);
    if expiry <= now || !client_id.as_deref().is_none_or(valid_client_id) {
        return None;
    }
    grant_mac(node_id, signing_key, &payload)
        .ok()?
        .verify_slice(&tag)
        .ok()?;
    Some(GrantIdentity { client_id })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_grant(node: &str, key: &str, user: &str, password: &str, now: i64) -> bool {
        grant_identity(node, key, user, password, now).is_some()
    }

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

    #[test]
    fn attributed_grants_bind_the_token_id_to_the_signature() {
        let key = random_secret();
        let id = "00112233445566778899aabbccddeeff";
        let grant = issue_attributed_grant("a", &key, 1000, Some(id)).unwrap();
        assert_eq!(
            grant_identity("a", &key, &grant.username, &grant.password, 1001)
                .unwrap()
                .client_id
                .as_deref(),
            Some(id)
        );
        let mut payload = URL_SAFE_NO_PAD.decode(&grant.username).unwrap();
        *payload.last_mut().unwrap() = b'0';
        let forged = URL_SAFE_NO_PAD.encode(payload);
        assert!(grant_identity("a", &key, &forged, &grant.password, 1001).is_none());
    }
}
