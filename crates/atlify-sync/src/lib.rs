//! Offline-first synchronization primitives: HLC, causal DAG sorting, SQLite WAL migrations,
//! and optional Loro CRDT helpers.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("causal DAG contains a cycle, duplicate ID or missing parent")]
    CyclicOrIncompleteDag,
    #[cfg(feature = "sqlite")]
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("migration version must be strictly ascending (got {0} after {1})")]
    NonMonotonicMigration(i32, i32),
}

/// Hybrid Logical Clock timestamp with deterministic total order `(wall_ms, counter, node_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub counter: u32,
    pub node_id: String,
}

impl HlcTimestamp {
    pub fn new(wall_ms: u64, node_id: impl Into<String>) -> Self {
        Self {
            wall_ms,
            counter: 0,
            node_id: node_id.into(),
        }
    }

    /// Advances the local clock using current physical wall time `now_ms`.
    pub fn tick(&mut self, now_ms: u64) -> Self {
        if now_ms > self.wall_ms {
            self.wall_ms = now_ms;
            self.counter = 0;
        } else {
            self.counter = self.counter.saturating_add(1);
        }
        self.clone()
    }

    /// Merges a received remote HLC timestamp with the local physical wall time `now_ms`.
    pub fn observe(&mut self, remote: &Self, now_ms: u64) -> Self {
        let max_wall = self.wall_ms.max(remote.wall_ms).max(now_ms);
        if max_wall == self.wall_ms && max_wall == remote.wall_ms {
            self.counter = self.counter.max(remote.counter).saturating_add(1);
        } else if max_wall == self.wall_ms {
            self.counter = self.counter.saturating_add(1);
        } else if max_wall == remote.wall_ms {
            self.wall_ms = max_wall;
            self.counter = remote.counter.saturating_add(1);
        } else {
            self.wall_ms = max_wall;
            self.counter = 0;
        }
        self.clone()
    }
}

/// Content-addressed event node for deterministic causal-DAG materialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagNode {
    pub id: [u8; 32],
    pub parents: Vec<[u8; 32]>,
    pub hlc: HlcTimestamp,
}

/// Computes a domain-separated BLAKE3 content hash for an event payload.
pub fn content_id(domain: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Deterministically orders a causal DAG using Kahn's algorithm with an HLC + ID min-heap
/// tie-breaker so every peer materializes the exact same state regardless of arrival order.
pub fn kahn_order(nodes: &[DagNode]) -> Result<Vec<[u8; 32]>, SyncError> {
    let mut by_id: HashMap<[u8; 32], &DagNode> = HashMap::with_capacity(nodes.len());
    for n in nodes {
        // A repeated root would decrement the same child's in-degree twice.
        if by_id.insert(n.id, n).is_some() {
            return Err(SyncError::CyclicOrIncompleteDag);
        }
    }

    let mut in_degree: HashMap<[u8; 32], usize> = HashMap::with_capacity(nodes.len());
    let mut children: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::with_capacity(nodes.len());

    for n in nodes {
        let mut deg = 0usize;
        for p in &n.parents {
            if !by_id.contains_key(p) {
                return Err(SyncError::CyclicOrIncompleteDag);
            }
            children.entry(*p).or_default().push(n.id);
            deg += 1;
        }
        in_degree.insert(n.id, deg);
    }

    let mut heap: BinaryHeap<Reverse<(&HlcTimestamp, [u8; 32])>> = BinaryHeap::new();
    for n in nodes {
        if in_degree[&n.id] == 0 {
            heap.push(Reverse((&n.hlc, n.id)));
        }
    }

    let mut ordered = Vec::with_capacity(nodes.len());
    while let Some(Reverse((_, id))) = heap.pop() {
        ordered.push(id);
        if let Some(kids) = children.get(&id) {
            for kid in kids {
                let d = in_degree.get_mut(kid).expect("child in graph");
                *d -= 1;
                if *d == 0 {
                    heap.push(Reverse((&by_id[kid].hlc, *kid)));
                }
            }
        }
    }

    if ordered.len() != nodes.len() {
        return Err(SyncError::CyclicOrIncompleteDag);
    }

    Ok(ordered)
}

/// A forward-only SQLite schema migration keyed by monotonic `PRAGMA user_version`.
#[cfg(feature = "sqlite")]
pub struct SqliteMigration {
    pub version: i32,
    pub sql: &'static str,
}

/// Opens a local SQLite database with Atlify WAL/durability defaults and applies any pending
/// forward-only migrations inside transactions.
#[cfg(feature = "sqlite")]
pub fn open_and_migrate(
    path: &std::path::Path,
    migrations: &[SqliteMigration],
) -> Result<rusqlite::Connection, SyncError> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = rusqlite::Connection::open(path)?;
    configure_sqlite(&conn)?;
    apply_migrations(&conn, migrations)?;
    Ok(conn)
}

/// Configures recommended local-first SQLite pragmas (`WAL`, `foreign_keys`, `busy_timeout`).
#[cfg(feature = "sqlite")]
pub fn configure_sqlite(conn: &rusqlite::Connection) -> Result<(), SyncError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

/// Applies strictly ascending `PRAGMA user_version` migrations atomically.
#[cfg(feature = "sqlite")]
pub fn apply_migrations(
    conn: &rusqlite::Connection,
    migrations: &[SqliteMigration],
) -> Result<i32, SyncError> {
    let mut prev = 0i32;
    for m in migrations {
        if m.version <= prev {
            return Err(SyncError::NonMonotonicMigration(m.version, prev));
        }
        prev = m.version;
    }

    let current: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let mut applied = current;

    for m in migrations {
        if m.version > current {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(m.sql)?;
            tx.pragma_update(None, "user_version", m.version)?;
            tx.commit()?;
            applied = m.version;
        }
    }

    Ok(applied)
}

#[cfg(feature = "crdt")]
pub mod crdt {
    pub use loro::{ExportMode, LoroDoc};

    /// Exports a full snapshot suitable for initial peer sync or local persistence.
    pub fn export_snapshot(doc: &LoroDoc) -> Result<Vec<u8>, loro::LoroError> {
        Ok(doc.export(ExportMode::Snapshot)?)
    }

    /// Merges remote snapshot or update bytes into `doc` conflict-free.
    pub fn import_bytes(doc: &LoroDoc, bytes: &[u8]) -> Result<(), loro::LoroError> {
        doc.import(bytes)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "crdt")]
    #[test]
    fn snapshot_round_trip() -> Result<(), loro::LoroError> {
        let left = crdt::LoroDoc::new();
        left.get_text("draft").insert(0, "One note")?;
        let bytes = crdt::export_snapshot(&left)?;
        let right = crdt::LoroDoc::new();
        crdt::import_bytes(&right, &bytes)?;
        assert_eq!(right.get_text("draft").to_string(), "One note");
        Ok(())
    }

    #[test]
    fn hlc_is_strictly_monotonic() {
        let mut a = HlcTimestamp::new(1000, "node-a");
        let t1 = a.tick(1000);
        let t2 = a.tick(900); // clock skew backwards
        assert!(t2 > t1);
        let remote = HlcTimestamp {
            wall_ms: 5000,
            counter: 4,
            node_id: "node-b".into(),
        };
        let t3 = a.observe(&remote, 1000);
        assert_eq!(t3.wall_ms, 5000);
        assert_eq!(t3.counter, 5);
    }

    #[test]
    fn repeated_ids_are_rejected_before_traversal() {
        let root = DagNode {
            id: [1; 32],
            parents: vec![],
            hlc: HlcTimestamp::new(1, "a"),
        };
        let child = DagNode {
            id: [2; 32],
            parents: vec![root.id],
            hlc: HlcTimestamp::new(2, "a"),
        };
        assert!(matches!(
            kahn_order(&[root.clone(), child, root]),
            Err(SyncError::CyclicOrIncompleteDag)
        ));
    }

    #[test]
    fn kahn_materialization_is_order_independent() {
        let root = DagNode {
            id: content_id("test", b"root"),
            parents: vec![],
            hlc: HlcTimestamp::new(100, "a"),
        };
        let b = DagNode {
            id: content_id("test", b"b"),
            parents: vec![root.id],
            hlc: HlcTimestamp::new(200, "b"),
        };
        let c = DagNode {
            id: content_id("test", b"c"),
            parents: vec![root.id],
            hlc: HlcTimestamp::new(200, "a"),
        };
        let tip = DagNode {
            id: content_id("test", b"tip"),
            parents: vec![b.id, c.id],
            hlc: HlcTimestamp::new(300, "a"),
        };

        let order1 = kahn_order(&[tip.clone(), b.clone(), c.clone(), root.clone()]).unwrap();
        let order2 = kahn_order(&[root.clone(), c.clone(), tip.clone(), b.clone()]).unwrap();
        assert_eq!(order1, order2);
        assert_eq!(order1, vec![root.id, c.id, b.id, tip.id]);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_forward_only_migrations() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.sqlite");
        let migrations = [
            SqliteMigration {
                version: 1,
                sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT NOT NULL);",
            },
            SqliteMigration {
                version: 2,
                sql: "ALTER TABLE items ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;",
            },
        ];
        let conn = open_and_migrate(&db, &migrations).unwrap();
        let ver: i32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 2);
        // Re-running is idempotent
        assert_eq!(apply_migrations(&conn, &migrations).unwrap(), 2);
    }
}
