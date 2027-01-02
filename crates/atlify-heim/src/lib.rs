//! Optional encrypted replication over the existing Heim v1 protocol.
//! Clients own conflict resolution. A profile is scoped to one app, data set
//! and Heim node. Failure to contact the node must never block local edits.
mod access;
pub mod files;
mod pairing;
pub use pairing::Join;
mod home;
mod profile;
pub use home::{Home, write_invitation};
mod proto;
use anyhow::{Context, Result, bail, ensure};
use atlify_identity::E2eCipher;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
pub use profile::enroll;
use proto::{
    MAX_FRAME_BYTES, REPLICA_ALPN, ReplicaRequest as Request, ReplicaResponse as Response,
};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{fs::File, net::SocketAddr, time::Duration};
use zeroize::Zeroizing;

const PAGE: u32 = 64;
pub const MAX_RECORD: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum App {
    Skriv,
    Lytt,
    Ark,
    Heim,
    // Appended to keep existing Postcard discriminants stable.
    #[serde(rename = "lytt-media")]
    LyttMedia,
}
impl App {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skriv => "skriv",
            Self::Lytt => "lytt",
            Self::Ark => "ark",
            Self::Heim => "heim",
            Self::LyttMedia => "lytt-media",
        }
    }
}

pub struct Replica {
    app: App,
    scoped: bool,
    node: EndpointId,
    address: SocketAddr,
    key: SecretKey,
    cipher: E2eCipher,
    digest_key: Zeroizing<[u8; 32]>,
    namespace: String,
    aad: Vec<u8>,
    db: Connection,
    _lock: File,
}

#[derive(Default, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub sent: usize,
    pub received: usize,
    pub pending: u64,
    pub more: bool,
}

impl Replica {
    pub fn device(&self) -> EndpointId {
        self.key.public()
    }
    pub fn app(&self) -> App {
        self.app
    }
    pub fn pending(&self) -> Result<u64> {
        Ok(self
            .db
            .query_row("SELECT count(*) FROM outgoing", [], |row| row.get(0))?)
    }
    fn cursor(&self) -> Result<u64> {
        Ok(self
            .db
            .query_row("SELECT cursor FROM binding WHERE id=1", [], |r| r.get(0))?)
    }

    /// Queue one immutable, versioned app event without opening any network
    /// connection. Repeating the same bytes is safe. Include a revision for
    /// intentional resets. Retain the original sealed bytes until acknowledged.
    pub fn queue(&mut self, record: &[u8]) -> Result<bool> {
        ensure!(
            !record.is_empty() && record.len() <= MAX_RECORD,
            "invalid Heim event size"
        );
        let digest = blake3::keyed_hash(&self.digest_key, record);
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM submitted WHERE digest=?1
                  UNION ALL SELECT 1 FROM outgoing WHERE digest=?1)",
            [digest.as_bytes()],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(false);
        }
        let sealed = self.cipher.seal(record, &self.aad)?;
        self.db.execute(
            "INSERT INTO outgoing(digest,sealed) VALUES(?1,?2)",
            (digest.as_bytes(), sealed),
        )?;
        Ok(true)
    }

    /// Send and receive at most a page in each direction. The callback must
    /// durably and idempotently apply an event before returning success. A
    /// crash after applying but before committing the cursor can replay it.
    pub async fn sync(&mut self, mut apply: impl FnMut(&[u8]) -> Result<()>) -> Result<Report> {
        let ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(self.key.clone())
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await?;
        let result = self.exchange(&ep, &mut apply).await;
        ep.close().await;
        result
    }

    async fn rpc(&self, ep: &Endpoint, request: Request) -> Result<Response> {
        let addr = EndpointAddr::new(self.node).with_ip_addr(self.address);
        Self::rpc_at(ep, addr, self.scoped, request).await
    }

    async fn rpc_at(
        ep: &Endpoint,
        addr: EndpointAddr,
        scoped: bool,
        request: Request,
    ) -> Result<Response> {
        tokio::time::timeout(Duration::from_secs(12), async {
            let conn = ep
                .connect(addr, if scoped { access::SCOPED } else { REPLICA_ALPN })
                .await?;
            let (mut tx, mut rx) = conn.open_bi().await?;
            let bytes = postcard::to_stdvec(&request)?;
            ensure!(bytes.len() <= MAX_FRAME_BYTES, "request too large");
            tx.write_all(&bytes).await?;
            tx.finish()?;
            let data = rx.read_to_end(MAX_FRAME_BYTES).await?;
            conn.close(0u32.into(), b"done");
            let (response, rest) = postcard::take_from_bytes(&data)?;
            ensure!(rest.is_empty(), "trailing response");
            match response {
                Response::Error { message } if message.starts_with("storage quota exceeded") => {
                    bail!("Heim quota exhausted")
                }
                Response::Error { .. } => bail!("Heim rejected the request"),
                other => Ok(other),
            }
        })
        .await
        .context("Heim request timed out")?
    }

    fn accept(
        &mut self,
        seq: u64,
        hash: [u8; 32],
        sealed: &[u8],
        apply: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            sealed.len() <= MAX_RECORD + 40 && *blake3::hash(sealed).as_bytes() == hash,
            "Heim record mismatch"
        );
        let bytes = Zeroizing::new(self.cipher.open(sealed, &self.aad)?);
        apply(&bytes)?;
        self.acknowledge(seq, hash)
    }
    fn acknowledge(&mut self, seq: u64, hash: [u8; 32]) -> Result<()> {
        let t = self.db.transaction()?;
        t.execute("INSERT OR IGNORE INTO received(hash) VALUES(?1)", [hash])?;
        ensure!(
            t.execute(
                "UPDATE binding SET cursor=?1 WHERE id=1 AND cursor<?1",
                [seq]
            )? == 1,
            "non-monotonic cursor"
        );
        t.commit()?;
        Ok(())
    }
    fn known(&self, hash: [u8; 32]) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM received WHERE hash=?1)",
            [hash],
            |r| r.get(0),
        )?)
    }
    async fn exchange(
        &mut self,
        ep: &Endpoint,
        apply: &mut impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Report> {
        let mut report = Report::default();
        let app = self.app.as_str().to_owned();
        let namespace = self.namespace.clone();
        // Pull first. A full node must still allow readers to recover their data.
        let mut after = self.cursor()?;
        let Response::EnvelopeList { entries } = self
            .rpc(
                ep,
                Request::ListSince {
                    app: app.clone(),
                    namespace: namespace.clone(),
                    after_seq: after,
                    limit: PAGE,
                },
            )
            .await?
        else {
            bail!("expected a Heim page")
        };
        ensure!(entries.len() <= PAGE as usize, "oversized Heim page");
        report.more = entries.len() == PAGE as usize;
        for entry in entries {
            let seq = entry.local_seq;
            ensure!(
                seq > after && seq <= i64::MAX as u64,
                "invalid Heim sequence"
            );
            let hash = entry.envelope_hash;
            if self.known(hash)? {
                self.acknowledge(seq, hash)?;
            } else {
                let Response::Envelope {
                    ciphertext: Some(payload),
                } = self
                    .rpc(
                        ep,
                        Request::GetEnvelope {
                            app: app.clone(),
                            namespace: namespace.clone(),
                            envelope_hash: hash,
                        },
                    )
                    .await?
                else {
                    bail!("missing Heim event")
                };
                self.accept(seq, hash, &payload, apply)?;
                report.received += 1;
            }
            after = seq;
        }
        for _ in 0..PAGE {
            let next = self
                .db
                .query_row(
                    "SELECT id,sealed FROM outgoing ORDER BY id LIMIT 1",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            let Some((id, ciphertext)) = next else { break };
            let hash = *blake3::hash(&ciphertext).as_bytes();
            let reply = self
                .rpc(
                    ep,
                    Request::PutEnvelope {
                        app: app.clone(),
                        namespace: namespace.clone(),
                        envelope_hash: hash,
                        ciphertext,
                    },
                )
                .await?;
            ensure!(
                matches!(reply,Response::Stored{local_seq} if local_seq>0),
                "expected a Heim receipt"
            );
            // A receipt never advances the read cursor past unseen remote events.
            let t = self.db.transaction()?;
            t.execute(
                "INSERT INTO submitted SELECT digest FROM outgoing WHERE id=?1",
                [id],
            )?;
            t.execute("INSERT OR IGNORE INTO received(hash) VALUES(?1)", [hash])?;
            t.execute("DELETE FROM outgoing WHERE id=?1", [id])?;
            t.commit()?;
            report.sent += 1;
        }
        report.pending = self.pending()?;
        report.more |= report.pending > 0;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atlify_identity::{AtlifyTicket, IdentityKeypair, TicketKind, TicketPayload, now_epoch_ms};

    fn ticket(app: &str, expires: u64) -> Result<String> {
        let kp = IdentityKeypair::generate();
        Ok(AtlifyTicket::issue(
            &kp,
            TicketPayload {
                app: app.into(),
                kind: TicketKind::DevicePair,
                endpoint_id: kp.public_key_bytes(),
                relay_hint: None,
                secret: vec![0; 16],
                expires_at_ms: expires,
            },
        )?
        .encode()?)
    }
    fn fixture() -> Result<(tempfile::TempDir, Replica)> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("test");
        enroll(
            &root,
            App::Lytt,
            "127.0.0.1:12345".parse()?,
            &ticket("heim", now_epoch_ms() + 300_000)?,
            None,
        )?;
        let client = Replica::open(&root, App::Lytt)?;
        Ok((tmp, client))
    }
    #[test]
    fn two_private_imports_are_independent_paused_and_non_destructive() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let code = ticket("heim", now_epoch_ms() + 60_000)?;
        let file = tmp.path().join("setup.heim");
        let addr = "127.0.0.1:43517".parse()?;
        write_invitation(&file, App::Skriv, addr, &code, None)?;
        assert!(write_invitation(&file, App::Skriv, addr, &code, None).is_err());
        let a = Home::new(tmp.path(), App::Skriv);
        assert!(!a.enabled());
        assert!(a.import(&[0; 16385]).is_err());
        assert!(Home::new(tmp.path(), App::Lytt).import_file(&file).is_err());
        let left = a.import_file(&file)?;
        assert_eq!(a.device()?, left);
        assert!(!a.enabled());
        assert!(a.connect().is_err());
        assert!(a.import_file(&file).is_err());
        let other = tempfile::tempdir()?;
        let b = Home::new(other.path(), App::Skriv);
        assert_ne!(left, b.import_file(&file)?);
        a.set_enabled(true)?;
        b.set_enabled(true)?;
        let mut client = a.connect()?;
        assert_eq!(client.namespace, b.connect()?.namespace);
        client.queue(b"draft")?;
        drop(client);
        a.set_enabled(false)?;
        assert!(a.connect().is_err());
        a.set_enabled(true)?;
        assert_eq!(a.connect()?.pending()?, 1);
        Ok(())
    }

    #[test]
    fn rejects_inappropriate_tickets_before_creating_any_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("invalid");
        for code in [
            ticket("skriv", now_epoch_ms() + 60_000)?,
            ticket("heim", 1)?,
            ticket("heim", 0)?,
            "not-a-ticket".into(),
        ] {
            assert!(enroll(&root, App::Lytt, "127.0.0.1:12345".parse()?, &code, None).is_err());
            assert!(!root.exists());
        }
        Ok(())
    }
    #[test]
    fn duplicate_queue_and_profile_lock_survive_restart() -> Result<()> {
        let (tmp, mut client) = fixture()?;
        let root = tmp.path().join("test");
        assert!(Replica::open(&root, App::Lytt).is_err());
        assert!(client.queue(&[]).is_err());
        assert!(client.queue(&vec![1; MAX_RECORD + 1]).is_err());
        assert!(client.queue(b"one")?);
        drop(client);
        let mut next = Replica::open(&root, App::Lytt)?;
        assert!(!next.queue(b"one")?);
        assert_eq!(next.pending()?, 1);
        drop(next);
        std::fs::remove_file(root.join("device.key"))?;
        assert!(Replica::open(&root, App::Lytt).is_err());
        assert!(!root.join("device.key").exists());
        Ok(())
    }
    #[test]
    fn invalid_or_interrupted_delivery_does_not_commit_progress() -> Result<()> {
        let (_tmp, mut client) = fixture()?;
        let bytes = client.cipher.seal(b"bookmark", &client.aad)?;
        let hash = *blake3::hash(&bytes).as_bytes();
        let bad = client.cipher.seal(b"other", b"other app")?;
        assert!(client.accept(1, hash, &bad, &mut |_| panic!()).is_err());
        assert!(
            client
                .accept(1, *blake3::hash(&bad).as_bytes(), &bad, &mut |_| panic!())
                .is_err()
        );
        assert!(
            client
                .accept(1, hash, &bytes, &mut |_| bail!("offline"))
                .is_err()
        );
        assert_eq!(client.cursor()?, 0);
        assert!(!client.known(hash)?);
        client.accept(2, hash, &bytes, &mut |v| {
            assert_eq!(v, b"bookmark");
            Ok(())
        })?;
        assert!(client.known(hash)?);
        assert!(client.acknowledge(1, [1u8; 32]).is_err());
        assert_eq!(client.cursor()?, 2);
        assert!(!client.known([1u8; 32])?);
        Ok(())
    }
}
