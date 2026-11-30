use std::collections::BTreeMap;

use super::{AppState, bearer, database_error, manage_db, response, run_db};
use crate::protocol::{
    CLIENT_USAGE_BATCH, ClientUsage, ClientUsageReport, OFFLINE_SECONDS, now, secret_hash,
    valid_client_id,
};
use anyhow::Result;
use axum::{
    Json,
    body::Body,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Serialize;

pub(super) fn initialize(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_client_usage (
            node_id TEXT NOT NULL,
            node_token_hash TEXT NOT NULL,
            client_id TEXT NOT NULL,
            sampled_at INTEGER NOT NULL,
            received_at INTEGER NOT NULL,
            current INTEGER NOT NULL,
            total INTEGER NOT NULL,
            uploaded INTEGER NOT NULL,
            downloaded INTEGER NOT NULL,
            PRIMARY KEY(node_id,node_token_hash,client_id)
         ) STRICT;",
    )?;
    Ok(())
}

fn valid_entry(entry: &ClientUsage) -> bool {
    valid_client_id(&entry.client_id)
        && entry.current <= entry.total
        && [entry.total, entry.upload_bytes, entry.download_bytes]
            .into_iter()
            .all(|value| i64::try_from(value).is_ok())
}

pub(super) async fn receive(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<String>,
    headers: HeaderMap,
    Json(report): Json<ClientUsageReport<Vec<ClientUsage>>>,
) -> Response<Body> {
    let Some(node_token) = bearer(&headers) else {
        return response(StatusCode::UNAUTHORIZED, "missing node credential");
    };
    let node_hash = secret_hash(node_token);
    if report.entries.len() > CLIENT_USAGE_BATCH
        || !(0..=253_402_300_799).contains(&report.sampled_at)
        || !report.entries.iter().all(valid_entry)
    {
        return response(StatusCode::BAD_REQUEST, "invalid client usage report");
    }
    let result = run_db(state.db, move |path| {
        let mut conn = crate::runtime::open_db(path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let allowed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=?1 AND node_token_hash=?2
                           AND revoked=0 AND client_usage=1)",
            params![node_id, node_hash],
            |row| row.get(0),
        )?;
        if !allowed {
            return Ok(false);
        }
        let received_at = now();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO node_client_usage
                 SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9
                 WHERE EXISTS(SELECT 1 FROM clients WHERE id=?3 AND scope='client')
                 ON CONFLICT(node_id,node_token_hash,client_id) DO UPDATE SET
                    sampled_at=excluded.sampled_at, received_at=excluded.received_at,
                    current=excluded.current, total=max(total,excluded.total),
                    uploaded=max(uploaded,excluded.uploaded),
                    downloaded=max(downloaded,excluded.downloaded)
                 WHERE excluded.sampled_at>=node_client_usage.sampled_at",
            )?;
            for entry in report.entries {
                stmt.execute(params![
                    node_id,
                    node_hash,
                    entry.client_id,
                    report.sampled_at,
                    received_at,
                    entry.current,
                    entry.total,
                    entry.upload_bytes,
                    entry.download_bytes,
                ])?;
            }
        }
        if report.complete {
            tx.execute(
                "UPDATE nodes SET client_usage_seen=?2 WHERE id=?1",
                params![node_id, received_at],
            )?;
        }
        tx.commit()?;
        Ok(true)
    })
    .await;
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => response(
            StatusCode::FORBIDDEN,
            "invalid node credential or usage disabled",
        ),
        Err(error) => database_error(error),
    }
}

#[derive(Serialize)]
struct TokenUsage {
    id: String,
    name: Option<String>,
    revoked: bool,
    current: Option<u64>,
    total: u64,
    upload_bytes: u64,
    download_bytes: u64,
}

#[derive(Serialize)]
struct UsageOverview {
    reporting_nodes: u64,
    ready_nodes: u64,
    clients: Vec<TokenUsage>,
}

fn summarize(conn: &Connection, min_seen: i64) -> Result<UsageOverview> {
    let (ready_nodes, reporting_nodes): (u64, u64) = conn.query_row(
        "SELECT COUNT(*),COUNT(CASE WHEN client_usage=1 AND client_usage_seen>=?1 THEN 1 END)
         FROM nodes WHERE revoked=0 AND ready=1 AND last_seen>=?1",
        [min_seen],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let mut clients = BTreeMap::new();
    let mut stmt = conn
        .prepare("SELECT id,name,revoked FROM clients WHERE scope='client' AND id IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        clients.insert(
            id.clone(),
            TokenUsage {
                id,
                name: row.get(1)?,
                revoked: row.get(2)?,
                current: (reporting_nodes > 0).then_some(0),
                total: 0,
                upload_bytes: 0,
                download_bytes: 0,
            },
        );
    }

    let mut stmt = conn.prepare(
        "SELECT u.client_id,u.total,u.uploaded,u.downloaded,
                 CASE WHEN n.ready=1 AND n.revoked=0 AND n.last_seen>=?1
                       AND n.client_usage=1 AND n.client_usage_seen>=?1 AND u.received_at>=?1
                      THEN u.current ELSE 0 END
         FROM node_client_usage u
         LEFT JOIN nodes n ON n.id=u.node_id AND n.node_token_hash=u.node_token_hash",
    )?;
    let mut rows = stmt.query([min_seen])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let Some(client) = clients.get_mut(&id) else {
            continue;
        };
        client.total = client.total.saturating_add(row.get(1)?);
        client.upload_bytes = client.upload_bytes.saturating_add(row.get(2)?);
        client.download_bytes = client.download_bytes.saturating_add(row.get(3)?);
        if let Some(current) = &mut client.current {
            *current = current.saturating_add(row.get(4)?);
        }
    }

    Ok(UsageOverview {
        reporting_nodes,
        ready_nodes,
        clients: clients.into_values().collect(),
    })
}

pub(super) async fn overview(State(state): State<AppState>, headers: HeaderMap) -> Response<Body> {
    manage_db(state, headers, TransactionBehavior::Deferred, |conn| {
        Ok(Json(summarize(conn, now() - OFFLINE_SECONDS)?).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{initialize_db, insert_client_token};
    use crate::protocol::random_secret;
    use axum::http::header::AUTHORIZATION;
    use std::sync::Arc;

    #[tokio::test]
    async fn usage_is_authenticated_monotonic_and_aggregated_across_live_nodes() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let conn = initialize_db(db.path()).unwrap();
        let (client_token, client_id) = insert_client_token(&conn, "client", Some("app")).unwrap();
        let client_id = client_id.unwrap();
        let (manager, _) = insert_client_token(&conn, "manage", None).unwrap();
        let first = random_secret();
        let second = random_secret();
        let sampled_at = now();
        for (id, secret) in [("east", &first), ("west", &second)] {
            conn.execute(
                "INSERT INTO nodes(id,node_token_hash,signing_key,address,certificate_pem,ready,last_seen,client_usage)
                 VALUES(?1,?2,'key','host:443','cert',1,?3,1)",
                params![id, secret_hash(secret), sampled_at],
            )
            .unwrap();
        }
        let state = State(AppState {
            db: Arc::new(db.path().to_path_buf()),
            private_client_cidrs: Arc::from([]),
        });
        let credentials = |secret: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, format!("Bearer {secret}").parse().unwrap());
            headers
        };
        let send = |node: &str, secret: &str, timestamp, total, current| {
            receive(
                state.clone(),
                AxumPath(node.to_owned()),
                credentials(secret),
                Json(ClientUsageReport {
                    sampled_at: timestamp,
                    complete: true,
                    entries: vec![ClientUsage {
                        client_id: client_id.clone(),
                        current,
                        total,
                        upload_bytes: total * 20,
                        download_bytes: total * 40,
                    }],
                }),
            )
        };
        assert_eq!(
            send("east", &second, sampled_at, 3, 1).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send("east", &first, sampled_at, 3, 4).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send("east", &first, sampled_at, 3, 1).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send("west", &second, sampled_at, 5, 2).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send("east", &first, sampled_at - 1, 2, 0).await.status(),
            StatusCode::NO_CONTENT
        );

        assert_eq!(
            overview(state.clone(), credentials(&client_token))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let response = overview(state, credentials(&manager)).await;
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let overview: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(overview["reporting_nodes"], 2);
        assert_eq!(overview["clients"][0]["current"], 3);
        assert_eq!(overview["clients"][0]["total"], 8);
        assert_eq!(overview["clients"][0]["upload_bytes"], 160);
        assert_eq!(overview["clients"][0]["download_bytes"], 320);

        conn.execute("UPDATE nodes SET ready=0 WHERE id='east'", [])
            .unwrap();
        conn.execute(
            "UPDATE clients SET name='renamed',token_hash=?2 WHERE id=?1",
            params![client_id, secret_hash(&random_secret())],
        )
        .unwrap();
        let snapshot = summarize(&conn, sampled_at - OFFLINE_SECONDS).unwrap();
        assert_eq!(snapshot.reporting_nodes, 1);
        assert_eq!(snapshot.clients[0].name.as_deref(), Some("renamed"));
        assert_eq!(snapshot.clients[0].current, Some(2));
        assert_eq!(snapshot.clients[0].total, 8);
        let stale = summarize(&conn, now() + OFFLINE_SECONDS).unwrap();
        assert_eq!(stale.clients[0].current, None);
        assert_eq!(stale.clients[0].total, 8);
    }
}
