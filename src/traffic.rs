use std::path::Path;

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

use crate::backend::{NODE_SERVICE, PRIVATE_NODE_SERVICE};
use crate::protocol::{
    ClientUsage, ConnectionStats, RECENT_TRAFFIC_SECONDS, TrafficBytes, valid_client_id,
};
use crate::runtime::create_db;

pub(crate) struct TrafficStore {
    db: Connection,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TrafficRecord {
    service: String,
    network: String,
    dst: String,
    #[serde(default)]
    err: String,
    #[serde(rename = "sessionID")]
    session_id: String,
    #[serde(rename = "clientID", default)]
    client_id: Option<String>,
    phase: RecordPhase,
    input_bytes: u64,
    output_bytes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RecordPhase {
    Interim,
    Final,
}

impl TrafficStore {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let db = create_db(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS traffic_totals (
                id INTEGER PRIMARY KEY CHECK(id=1), connections INTEGER NOT NULL,
                uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
             ) STRICT;
             INSERT OR IGNORE INTO traffic_totals VALUES (1, 0, 0, 0);
             CREATE TABLE IF NOT EXISTS traffic_buckets (
                second INTEGER PRIMARY KEY, uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS client_traffic_totals (
                client_id TEXT PRIMARY KEY, connections INTEGER NOT NULL,
                uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL
             ) STRICT;
             CREATE TEMP TABLE proxy_sessions (
                id TEXT PRIMARY KEY, uploaded INTEGER NOT NULL, downloaded INTEGER NOT NULL,
                finished INTEGER NOT NULL, client_id TEXT
             ) STRICT;
             CREATE INDEX open_sessions ON proxy_sessions(client_id) WHERE finished=0;",
        )?;
        Ok(Self { db })
    }

    pub(crate) fn reset_sessions(&self) -> Result<()> {
        // A new GOST process gets a new callback key. Earlier sessions cannot report again.
        self.db.execute("DELETE FROM proxy_sessions", [])?;
        Ok(())
    }

    pub(crate) fn record(&mut self, record: TrafficRecord, received_at: i64) -> Result<()> {
        // GOST sets dst after upstream dial and sets err if the CONNECT reply fails.
        if !matches!(record.service.as_str(), NODE_SERVICE | PRIVATE_NODE_SERVICE)
            || record.network != "tcp"
            || record.dst.is_empty()
            || !record.err.is_empty()
        {
            return Ok(());
        }

        let tx = self.db.transaction()?;
        let previous: Option<(u64, u64, bool, Option<String>)> = tx
            .query_row(
                "SELECT uploaded,downloaded,finished,client_id FROM proxy_sessions WHERE id=?1",
                [&record.session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let new_session = previous.is_none();
        let (previous_upload, previous_download, finished, previous_client) =
            previous.unwrap_or_default();
        if finished {
            return Ok(());
        }
        let client_id = if new_session {
            record.client_id.as_deref().filter(|id| valid_client_id(id))
        } else {
            previous_client.as_deref()
        };
        let uploaded = record.input_bytes.max(previous_upload);
        let downloaded = record.output_bytes.max(previous_download);
        let upload_delta = uploaded - previous_upload;
        let download_delta = downloaded - previous_download;
        tx.execute(
            "INSERT INTO proxy_sessions VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(id) DO UPDATE SET uploaded=excluded.uploaded,
                 downloaded=excluded.downloaded,finished=excluded.finished",
            params![
                record.session_id,
                uploaded,
                downloaded,
                matches!(record.phase, RecordPhase::Final),
                client_id
            ],
        )?;
        tx.execute(
            "UPDATE traffic_totals SET connections=connections+?1,uploaded=uploaded+?2,
                 downloaded=downloaded+?3 WHERE id=1",
            params![new_session, upload_delta, download_delta],
        )?;
        if let Some(client_id) = client_id {
            tx.execute(
                "INSERT INTO client_traffic_totals VALUES (?1,?2,?3,?4)
                 ON CONFLICT(client_id) DO UPDATE SET connections=connections+excluded.connections,
                 uploaded=uploaded+excluded.uploaded,downloaded=downloaded+excluded.downloaded",
                params![client_id, new_session, upload_delta, download_delta],
            )?;
        }
        if upload_delta != 0 || download_delta != 0 {
            tx.execute(
                "INSERT INTO traffic_buckets VALUES (?1,?2,?3)
                 ON CONFLICT(second) DO UPDATE SET uploaded=uploaded+excluded.uploaded,
                     downloaded=downloaded+excluded.downloaded",
                params![received_at, upload_delta, download_delta],
            )?;
            tx.execute(
                "DELETE FROM traffic_buckets WHERE second <= ?1",
                [received_at - RECENT_TRAFFIC_SECONDS],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn sample(&self, sampled_at: i64) -> Result<ConnectionStats> {
        Ok(self.db.query_row(
            "SELECT totals.connections,totals.uploaded,totals.downloaded,
                (SELECT COUNT(*) FROM proxy_sessions WHERE finished=0),
                recent.uploaded,recent.downloaded
             FROM traffic_totals AS totals CROSS JOIN (
                SELECT COALESCE(SUM(uploaded),0) AS uploaded,
                       COALESCE(SUM(downloaded),0) AS downloaded
                FROM traffic_buckets WHERE second>?1 AND second<=?2
             ) AS recent WHERE totals.id=1",
            params![sampled_at - RECENT_TRAFFIC_SECONDS, sampled_at],
            |row| {
                Ok(ConnectionStats {
                    sampled_at,
                    current: row.get(3)?,
                    total: row.get(0)?,
                    upload_bytes: Some(row.get(1)?),
                    download_bytes: Some(row.get(2)?),
                    recent_traffic: Some(TrafficBytes {
                        upload_bytes: row.get(4)?,
                        download_bytes: row.get(5)?,
                    }),
                })
            },
        )?)
    }

    pub(crate) fn sample_clients(&self) -> Result<Vec<ClientUsage>> {
        let mut statement = self.db.prepare(
            "SELECT c.client_id,c.connections,c.uploaded,c.downloaded,
                    (SELECT COUNT(*) FROM proxy_sessions s WHERE s.client_id=c.client_id AND s.finished=0)
             FROM client_traffic_totals c ORDER BY c.client_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(ClientUsage {
                client_id: row.get(0)?,
                total: row.get(1)?,
                upload_bytes: row.get(2)?,
                download_bytes: row.get(3)?,
                current: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        session: &str,
        phase: &str,
        dst: &str,
        err: &str,
        input: u64,
        output: u64,
    ) -> TrafficRecord {
        serde_json::from_value(serde_json::json!({
            "sessionID": session,
            "phase": phase,
            "service": NODE_SERVICE,
            "network": "tcp",
            "dst": dst,
            "err": err,
            "inputBytes": input,
            "outputBytes": output,
        }))
        .unwrap()
    }

    fn stats(traffic: &TrafficStore, when: i64) -> (u64, u64, u64, u64, u64, u64) {
        let sample = traffic.sample(when).unwrap();
        let recent = sample.recent_traffic.unwrap();
        (
            sample.current,
            sample.total,
            sample.upload_bytes.unwrap(),
            sample.download_bytes.unwrap(),
            recent.upload_bytes,
            recent.download_bytes,
        )
    }

    #[test]
    fn client_usage_attributes_only_successful_sessions_and_persists_without_active_counts() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let mut store = TrafficStore::open(db.path()).unwrap();
        let first = "00000000000000000000000000000001";
        let second = "00000000000000000000000000000002";
        let report = |session, phase, destination, id: Option<&str>, upload, download| {
            let mut report = record(session, phase, destination, "", upload, download);
            report.client_id = id.map(str::to_owned);
            report
        };
        let dst = "1.1.1.1:443";
        for entry in [
            report("failed", "final", "", Some(first), 800, 700),
            report("legacy", "final", dst, None, 400, 300),
            report("one", "interim", dst, Some(first), 30, 40),
            report("one", "final", dst, Some(first), 100, 200),
            report("one", "final", dst, Some(first), 100, 200),
            report("two", "interim", dst, Some(second), 50, 60),
        ] {
            store.record(entry, 100).unwrap();
        }
        let usage = store.sample_clients().unwrap();
        assert_eq!(usage.len(), 2);
        assert_eq!(usage[0].client_id, first);
        assert_eq!(
            (
                usage[0].current,
                usage[0].total,
                usage[0].upload_bytes,
                usage[0].download_bytes
            ),
            (0, 1, 100, 200)
        );
        assert_eq!(usage[1].client_id, second);
        assert_eq!((usage[1].current, usage[1].total), (1, 1));
        assert_eq!(stats(&store, 100).0, 1);
        drop(store);
        let store = TrafficStore::open(db.path()).unwrap();
        let usage = store.sample_clients().unwrap();
        assert_eq!(
            (usage[1].current, usage[1].total, usage[1].download_bytes),
            (0, 1, 60)
        );
    }

    #[test]
    fn traffic_counts_only_forwarded_sessions_and_deduplicates_reports() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let mut traffic = TrafficStore::open(db.path()).unwrap();
        let dst = "1.1.1.1:443";
        for report in [
            record("health", "final", "", "", 120, 10),
            record("failed", "final", "", "connect refused", 50, 10),
            record("interrupted", "final", dst, "broken pipe", 50, 10),
        ] {
            traffic.record(report, 100).unwrap();
        }
        assert_eq!(stats(&traffic, 100), (0, 0, 0, 0, 0, 0));
        traffic
            .record(record("a", "interim", dst, "", 100, 200), 100)
            .unwrap();
        assert_eq!(stats(&traffic, 100), (1, 1, 100, 200, 100, 200));
        for report in [
            record("a", "interim", dst, "", 100, 200),
            record("a", "interim", dst, "", 75, 150),
            record("b", "final", dst, "", 200, 300),
            record("a", "final", dst, "", 150, 500),
            record("a", "final", dst, "", 150, 500),
            record("a", "interim", dst, "", 100, 200),
        ] {
            traffic.record(report, 100).unwrap();
        }
        assert_eq!(stats(&traffic, 100), (0, 2, 350, 800, 350, 800));
    }

    #[test]
    fn totals_and_recent_traffic_survive_reopening_and_expire_independently() {
        let db = tempfile::NamedTempFile::new().unwrap();
        let dst = "1.1.1.1:443";
        let mut traffic = TrafficStore::open(db.path()).unwrap();
        traffic
            .record(record("a", "interim", dst, "", 100, 200), 100)
            .unwrap();
        drop(traffic);

        let mut traffic = TrafficStore::open(db.path()).unwrap();
        assert_eq!(stats(&traffic, 101), (0, 1, 100, 200, 100, 200));
        traffic
            .record(record("b", "final", dst, "", 50, 80), 200)
            .unwrap();
        assert_eq!(stats(&traffic, 399), (0, 2, 150, 280, 150, 280));
        assert_eq!(stats(&traffic, 400), (0, 2, 150, 280, 50, 80));
        assert_eq!(stats(&traffic, 500), (0, 2, 150, 280, 0, 0));
        traffic.reset_sessions().unwrap();
        assert_eq!(stats(&traffic, 500), (0, 2, 150, 280, 0, 0));
    }
}
