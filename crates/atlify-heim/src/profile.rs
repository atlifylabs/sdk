use std::{fs, io::Write, net::SocketAddr, path::Path};

use anyhow::{Context, Result, ensure};
use atlify_identity::{AtlifyTicket, E2eCipher, IdentityKeypair, TicketKind, now_epoch_ms};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{App, Replica};

// A transfer file conveys membership of one app on one node only. It never
// includes an endpoint's private key. Every device has to be allowed separately.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Membership {
    pub(crate) version: u8,
    pub(crate) app: App,
    pub(crate) node: [u8; 32],
    pub(crate) secret: [u8; 32],
}
impl Drop for Membership {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}

pub(crate) fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file() && meta.len() <= 4096, "invalid profile file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "profile files must be private (0600)"
        );
    }
    Ok(Zeroizing::new(fs::read(path)?))
}

pub(crate) fn membership(path: &Path) -> Result<Membership> {
    let file = read_private(path)?;
    let m: Membership = serde_json::from_slice(&file).context("invalid Heim membership")?;
    ensure!(matches!(m.version, 1 | 2), "unsupported membership version");
    Ok(m)
}

pub(crate) fn create(path: &Path, contents: &[u8]) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    f.write_all(contents)?;
    f.as_file().sync_all()?;
    f.persist_noclobber(path)?;
    Ok(())
}

/// Create a new private directory. The caller obtains the ticket through a
/// trusted channel and independently checks the endpoint printed by Heim.
pub fn enroll(
    dir: &Path,
    app: App,
    address: SocketAddr,
    ticket: &str,
    join: Option<&Path>,
) -> Result<EndpointId> {
    let member = verified(app, address, ticket, join.map(membership).transpose()?)?;
    initialize(dir, address, &member)
}

fn verified(
    app: App,
    address: SocketAddr,
    ticket: &str,
    existing: Option<Membership>,
) -> Result<Membership> {
    ensure!(app != App::LyttMedia, "Audio backup requires a scoped home");
    ensure!(ticket.len() <= 8192, "oversize ticket");
    let p = AtlifyTicket::decode_and_verify(ticket, now_epoch_ms())?.payload;
    ensure!(
        p.kind == TicketKind::DevicePair && p.app == "heim" && p.expires_at_ms > 0,
        "expected a short-lived Heim pairing ticket"
    );
    validate_address(address)?;
    if let Some(m) = existing {
        ensure!(
            m.version == 1 && m.app == app && m.node == p.endpoint_id,
            "membership belongs to a different app or node"
        );
        Ok(m)
    } else {
        Ok(Membership {
            version: 1,
            app,
            node: p.endpoint_id,
            secret: rand::random(),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    address: SocketAddr,
    ticket: String,
    membership: Membership,
}

pub(crate) fn write_invitation(
    out: &Path,
    app: App,
    address: SocketAddr,
    ticket: &str,
    join: Option<&Path>,
) -> Result<()> {
    let membership = verified(app, address, ticket, join.map(membership).transpose()?)?;
    let content = Invitation {
        address,
        ticket: ticket.to_owned(),
        membership,
    };
    create(out, &Zeroizing::new(serde_json::to_vec(&content)?))
}

pub(crate) fn import(dir: &Path, app: App, bytes: &[u8]) -> Result<String> {
    let invite: Invitation =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid invitation"))?;
    let member = verified(app, invite.address, &invite.ticket, Some(invite.membership))?;
    Ok(initialize(dir, invite.address, &member)?.to_string())
}

pub(crate) fn device(dir: &Path) -> Result<String> {
    let bytes = read_private(&dir.join("device.key"))?;
    let seed: &[u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("invalid device identity")?;
    Ok(SecretKey::from_bytes(seed).public().to_string())
}

fn initialize(dir: &Path, address: SocketAddr, member: &Membership) -> Result<EndpointId> {
    scoped_init(dir, address, member, None)
}
pub(crate) fn scoped_init(
    dir: &Path,
    address: SocketAddr,
    member: &Membership,
    key: Option<&SecretKey>,
) -> Result<EndpointId> {
    let mut builder = fs::DirBuilder::new();
    // Enrollment must fail if a profile already exists.
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).context("use a new profile directory")?;
    if let Some(k) = key {
        create(&dir.join("device.key"), &k.to_bytes())?;
    }
    let id = IdentityKeypair::load_or_create(&dir.join("device.key"))?;
    create(&dir.join("address"), address.to_string().as_bytes())?;
    create(
        &dir.join("membership.json"),
        &Zeroizing::new(serde_json::to_vec(member)?),
    )?;
    Ok(EndpointId::from_bytes(&id.public_key_bytes())?)
}

fn validate_address(addr: SocketAddr) -> Result<()> {
    ensure!(
        addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
        "use the node's direct socket address"
    );
    Ok(())
}

impl Replica {
    /// A missing profile never creates an identity or enables networking.
    pub fn open(dir: &Path, app: App) -> Result<Self> {
        let m = membership(&dir.join("membership.json"))?;
        ensure!(m.app == app, "wrong app for this profile");
        let node = EndpointId::from_bytes(&m.node)?;
        let address = fs::read_to_string(dir.join("address"))?.trim().parse()?;
        validate_address(address)?;
        let secret = read_private(&dir.join("device.key"))?;
        let seed: &[u8; 32] = secret
            .as_slice()
            .try_into()
            .context("invalid Heim device identity")?;
        let key = SecretKey::from_bytes(seed);
        let context = format!("atlify/heim/1/{node}/{}", app.as_str());
        let namespace = blake3::keyed_hash(&m.secret, context.as_bytes())
            .to_hex()
            .to_string();
        let aad = format!("{context}/{namespace}").into_bytes();
        let cipher = E2eCipher::derive(&m.secret, &m.node, &aad)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("client.lock"))?;
        lock.try_lock()
            .context("another Heim client owns this profile")?;
        let db = rusqlite::Connection::open(dir.join("queue.sqlite"))?;
        db.execute_batch("PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS binding(id INTEGER PRIMARY KEY CHECK(id=1),scope TEXT NOT NULL,device TEXT NOT NULL,cursor INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS outgoing(id INTEGER PRIMARY KEY,digest BLOB UNIQUE NOT NULL,sealed BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS submitted(digest BLOB PRIMARY KEY NOT NULL);
            CREATE TABLE IF NOT EXISTS received(hash BLOB PRIMARY KEY NOT NULL);")?;
        let device = key.public().to_string();
        db.execute(
            "INSERT OR IGNORE INTO binding(id,scope,device) VALUES (1,?1,?2)",
            (&namespace, &device),
        )?;
        let ok: bool = db.query_row(
            "SELECT scope=?1 AND device=?2 FROM binding WHERE id=1",
            (&namespace, &device),
            |row| row.get(0),
        )?;
        ensure!(ok, "profile keys changed; use a new profile to restore");
        Ok(Self {
            scoped: m.version == 2,
            app,
            node,
            address,
            key,
            cipher,
            digest_key: Zeroizing::new(blake3::derive_key("atlify/heim/local-outbox/1", &m.secret)),
            namespace,
            aad,
            db,
            _lock: lock,
        })
    }
}
