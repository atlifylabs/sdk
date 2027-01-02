//! Foreground setup. QR challenges contain no reusable app key. Only an
//! owner can approve the exact installation keys on the other screen.
mod manager;
mod mobile;

use crate::{
    App, Home,
    access::*,
    profile::{self, Membership},
};
use anyhow::{Result, bail, ensure};
use atlify_identity::{E2eCipher, now_epoch_ms};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use serde::{Deserialize, Serialize};
use std::{fs, net::SocketAddr, time::Duration};
use zeroize::Zeroizing;

fn check_address(a: SocketAddr) -> Result<()> {
    ensure!(
        a.port() != 0
            && match a.ip() {
                std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback(),
                std::net::IpAddr::V6(v) => v.is_unique_local() || v.is_loopback(),
            },
        "use a private network address"
    );
    Ok(())
}

async fn call(key: &SecretKey, node: EndpointId, addr: SocketAddr, op: Operation) -> Result<Reply> {
    check_address(addr)?;
    let ep = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(key.clone())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let result = tokio::time::timeout(Duration::from_secs(12), async {
        let conn = ep
            .connect(EndpointAddr::new(node).with_ip_addr(addr), ACCESS)
            .await?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        let data = Zeroizing::new(serde_json::to_vec(&op)?);
        ensure!(data.len() <= 256 * 1024);
        tx.write_all(&data).await?;
        tx.finish()?;
        let raw = rx.read_to_end(4096).await?;
        conn.close(0u32.into(), b"ok");
        let response: Reply = serde_json::from_slice(&raw)?;
        ensure!(response != Reply::Denied, "request rejected by Heim");
        Ok::<_, anyhow::Error>(response)
    })
    .await;
    ep.close().await;
    result?
}

fn check_time(t: u64) -> Result<()> {
    let now = now_epoch_ms();
    ensure!(
        t > now && t <= now + WINDOW + 15_000,
        "setup code expired or clocks disagree"
    );
    Ok(())
}
fn scope(app: App, node: EndpointId, secret: &[u8; 32]) -> String {
    blake3::keyed_hash(
        secret,
        format!("atlify/heim/1/{node}/{}", app.as_str()).as_bytes(),
    )
    .to_hex()
    .to_string()
}
fn group(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}
fn seed(path: &std::path::Path) -> Result<SecretKey> {
    let raw = profile::read_private(path)?;
    Ok(SecretKey::from_bytes(raw.as_slice().try_into()?))
}
struct Setup {
    addr: SocketAddr,
    node: EndpointId,
    token: String,
}
impl Setup {
    fn parse(qr: &str) -> Result<Self> {
        let rest = qr
            .strip_prefix("ah1:")
            .ok_or_else(|| anyhow::anyhow!("invalid home code"))?;
        let parts = rest.split('/').collect::<Vec<_>>();
        ensure!(
            parts.len() == 4
                && parts[2].len() == 64
                && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
        );
        let addr = parts[0].parse()?;
        check_address(addr)?;
        check_time(parts[3].parse()?)?;
        Ok(Self {
            addr,
            node: parts[1].parse()?,
            token: parts[2].to_owned(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Install {
    app: App,
    endpoint: [u8; 32],
    fresh_scope: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
struct Request {
    node: [u8; 32],
    expires: u64,
    one_time: [u8; 32],
    installs: Vec<Install>,
}
impl Request {
    fn parse(qr: &str) -> Result<Self> {
        ensure!(qr.len() <= 3000);
        let encoded = qr
            .strip_prefix("aj1:")
            .ok_or_else(|| anyhow::anyhow!("unknown request"))?;
        let raw = Zeroizing::new(B64.decode(encoded)?);
        let (req, remaining): (Self, _) = postcard::take_from_bytes(&raw)?;
        ensure!(
            remaining.is_empty()
                && req.qr()? == qr
                && !req.installs.is_empty()
                && req.installs.len() <= 12
        );
        check_time(req.expires)?;
        for (i, item) in req.installs.iter().enumerate() {
            EndpointId::from_bytes(&item.endpoint)?;
            ensure!(
                !req.installs[..i]
                    .iter()
                    .any(|p| p.app == item.app || p.endpoint == item.endpoint)
            );
        }
        Ok(req)
    }
    fn qr(&self) -> Result<String> {
        Ok(format!("aj1:{}", B64.encode(postcard::to_stdvec(self)?)))
    }
    fn cipher(&self, item: &Install) -> Result<E2eCipher> {
        Ok(E2eCipher::derive(
            &self.one_time,
            &self.node,
            &postcard::to_stdvec(item)?,
        )?)
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.one_time.zeroize();
    }
}

impl Home {
    /// UI must show this text and obtain explicit approval before calling approve_qr.
    pub fn review_qr(&self, qr: &str) -> Result<String> {
        if qr.starts_with("ah1:") {
            ensure!(!self.configured(), "already joined");
            let setup = Setup::parse(qr)?;
            return Ok(format!(
                "Set up Atlify Home\n{}\nThis device will manage access.\nVerify {}",
                setup.addr.ip(),
                &group(qr.as_bytes())[..8]
            ));
        }
        if self.app == App::Heim {
            return self.review_install(qr, None);
        }
        let r = Request::parse(qr)?;
        let m = profile::membership(&self.directory.join("membership.json"))?;
        ensure!(
            m.node == r.node && m.app == self.app && m.version == 2,
            "wrong home"
        );
        if !self.directory.join("owner.key").is_file() {
            ensure!(
                self.is_linked_phone()
                    && r.installs.len() == 1
                    && r.installs[0].app == self.app
                    && r.installs[0].fresh_scope.is_none(),
                "only a computer for this app can be added here"
            );
        }
        let mut text = format!("Add device · {}", &group(qr.as_bytes())[..8]);
        for item in &r.installs {
            let permission = if item.fresh_scope.is_some() {
                "new, empty collection"
            } else {
                ensure!(item.app == self.app, "open the matching app");
                if item.app == App::Lytt {
                    "read listening progress"
                } else {
                    "read and write"
                }
            };
            text.push_str(&format!("\n{} · {permission}", item.app.as_str()));
        }
        Ok(text)
    }
    pub async fn approve_qr(&self, qr: &str) -> Result<String> {
        if self.app == App::Heim && qr.starts_with("aj1:") {
            return self.approve_install(qr, None).await;
        }
        let confirmation = self.review_qr(qr)?;
        let group = group(qr.as_bytes());
        if qr.starts_with("ah1:") {
            let setup = Setup::parse(qr)?;
            let key = SecretKey::generate();
            let owner = SecretKey::generate();
            let m = Membership {
                version: 2,
                app: self.app,
                node: *setup.node.as_bytes(),
                secret: rand::random(),
            };
            let grant = Grant {
                endpoint: key.public().to_string(),
                app: self.app.as_str().into(),
                scope: scope(self.app, setup.node, &m.secret),
                write: true,
                fresh: true,
                parcel: vec![],
            };
            ensure!(!self.directory.try_exists()?);
            let root = self
                .directory
                .parent()
                .ok_or_else(|| anyhow::anyhow!("invalid path"))?;
            fs::create_dir_all(root)?;
            let staged = tempfile::Builder::new().prefix(".home-").tempdir_in(root)?;
            let state = staged.path().join("heim");
            profile::scoped_init(&state, setup.addr, &m, Some(&key))?;
            profile::create(&state.join("owner.key"), &owner.to_bytes())?;
            // Keep the prepared credentials if a transport error leaves the outcome uncertain.
            profile::create(&state.join("device-group"), group.as_bytes())?;
            let op = Operation::Claim {
                token: setup.token,
                group: group.clone(),
                grants: vec![grant],
            };
            let mut reply = call(&owner, setup.node, setup.addr, op).await;
            if reply.is_err() && self.app == App::Heim {
                reply = call(
                    &owner,
                    setup.node,
                    setup.addr,
                    Operation::CheckOwner {
                        primary: key.public().to_string(),
                    },
                )
                .await;
            }
            if reply.is_err() {
                let _ = staged.keep();
                bail!("claim failed, verify the home before retrying")
            }
            ensure!(reply? == Reply::Ok);
            let path = staged.keep();
            fs::rename(&state, &self.directory)?;
            let _ = fs::remove_dir(path);
        } else {
            let r = Request::parse(qr)?;
            let m = profile::membership(&self.directory.join("membership.json"))?;
            let owner = self.approval_key()?;
            let node = EndpointId::from_bytes(&m.node)?;
            let addr = fs::read_to_string(self.directory.join("address"))?.parse()?;
            let mut grants = Vec::new();
            for item in &r.installs {
                let (scope, secret, write) = if let Some(fresh) = item.fresh_scope {
                    (blake3::Hash::from_bytes(fresh).to_string(), &[][..], true)
                } else {
                    ensure!(item.app == m.app);
                    (
                        scope(item.app, node, &m.secret),
                        m.secret.as_slice(),
                        item.app != App::Lytt,
                    )
                };
                let parcel = r.cipher(item)?.seal(secret, group.as_bytes())?;
                grants.push(Grant {
                    endpoint: EndpointId::from_bytes(&item.endpoint)?.to_string(),
                    app: item.app.as_str().into(),
                    scope,
                    write,
                    fresh: item.fresh_scope.is_some(),
                    parcel,
                });
            }
            let reply = call(
                &owner,
                node,
                addr,
                Operation::Approve {
                    group: group.clone(),
                    expires: r.expires,
                    grants,
                },
            )
            .await?;
            ensure!(reply == Reply::Ok);
        }
        if qr.starts_with("aj1:") {
            let dir = self.directory.join("devices");
            fs::create_dir_all(&dir)?;
            let text = confirmation;
            profile::create(&dir.join(&group), text.as_bytes())?;
        }
        Ok(group)
    }
    pub fn approved_devices(&self) -> Result<Vec<(String, String)>> {
        let dir = self.directory.join("devices");
        if !dir.try_exists()? {
            return Ok(Vec::new());
        }
        let mut list = Vec::new();
        for file in fs::read_dir(dir)? {
            let file = file?;
            let name = file.file_name().to_string_lossy().into_owned();
            if name.len() == 64
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && file.file_type()?.is_file()
            {
                list.push((name, fs::read_to_string(file.path())?));
            }
        }
        list.sort();
        Ok(list)
    }

    pub async fn revoke_group(&self, group: &str) -> Result<()> {
        let owner = self.approval_key()?;
        let m = profile::membership(&self.directory.join("membership.json"))?;
        let addr = fs::read_to_string(self.directory.join("address"))?.parse()?;
        ensure!(
            call(
                &owner,
                EndpointId::from_bytes(&m.node)?,
                addr,
                Operation::Revoke {
                    group: group.to_owned()
                }
            )
            .await?
                == Reply::Ok
        );
        ensure!(group.len() == 64 && group.bytes().all(|b| b.is_ascii_hexdigit()));
        let file = self.directory.join("devices").join(group);
        if file.try_exists()? {
            fs::remove_file(file)?;
        }
        Ok(())
    }
}

type Target = (Home, SecretKey, Option<Zeroizing<[u8; 32]>>);

/// On-demand picker. It receives only paths selected by the person setting up
/// the device. Every installation has a separate endpoint and private folder.
pub struct Join {
    node: EndpointId,
    addr: SocketAddr,
    request: Request,
    targets: Vec<Target>,
    done: usize,
}
impl Join {
    /// A public locator contains only the pinned Heim endpoint and private socket address.
    pub fn from_locator(locator: &str) -> Result<Self> {
        let mut fields = locator.split_whitespace();
        let node = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing home identity"))?
            .parse()?;
        let addr = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing home address"))?
            .parse()?;
        ensure!(fields.next().is_none());
        Self::new(node, addr)
    }
    pub fn fingerprint(&self) -> Result<String> {
        Ok(group(self.qr()?.as_bytes())[..8].into())
    }
    pub fn png(&self) -> Result<Vec<u8>> {
        let code = Zeroizing::new(self.qr()?);
        let matrix = qrcode::QrCode::new(code.as_bytes())?;
        let n = matrix.width();
        let scale = 6;
        let side = (n + 8) * scale;
        let mut pixels = vec![255u8; side * side];
        for y in 0..n {
            for x in 0..n {
                if matrix[(x, y)] == qrcode::Color::Dark {
                    for k in 0..scale {
                        let start = ((y + 4) * scale + k) * side + (x + 4) * scale;
                        pixels[start..start + scale].fill(0);
                    }
                }
            }
        }
        let mut image = Vec::new();
        png::Encoder::new(&mut image, side as u32, side as u32)
            .write_header()?
            .write_image_data(&pixels)?;
        Ok(image)
    }
    /// Use only from a background worker outside the app's UI runtime.
    pub fn check(&mut self) -> Result<bool> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(self.poll())
    }
    pub fn new(node: EndpointId, addr: SocketAddr) -> Result<Self> {
        check_address(addr)?;
        Ok(Self {
            node,
            addr,
            request: Request {
                node: *node.as_bytes(),
                expires: now_epoch_ms() + WINDOW - 15_000,
                one_time: rand::random(),
                installs: vec![],
            },
            targets: vec![],
            done: 0,
        })
    }
    pub fn add(&mut self, home: Home, fresh: bool) -> Result<()> {
        ensure!(
            self.done == 0
                && !home.directory.try_exists()?
                && !self
                    .targets
                    .iter()
                    .any(|(h, _, _)| h.app == home.app || h.directory == home.directory),
            "choose an unused app profile"
        );
        let key = SecretKey::generate();
        let secret: Option<Zeroizing<[u8; 32]>> = fresh.then(|| Zeroizing::new(rand::random()));
        let fresh_scope = secret
            .as_ref()
            .map(|s| blake3::Hash::from_hex(scope(home.app, self.node, s)).map(|h| *h.as_bytes()))
            .transpose()?;
        self.request.installs.push(Install {
            app: home.app,
            endpoint: *key.public().as_bytes(),
            fresh_scope,
        });
        self.targets.push((home, key, secret));
        Ok(())
    }
    pub fn qr(&self) -> Result<String> {
        ensure!(!self.targets.is_empty());
        self.request.qr()
    }
    pub async fn poll(&mut self) -> Result<bool> {
        let group = group(self.qr()?.as_bytes());
        while self.done < self.targets.len() {
            let (home, key, secret) = &self.targets[self.done];
            let item = &self.request.installs[self.done];
            check_time(self.request.expires)?;
            if !home.configured() {
                let parcel = match call(key, self.node, self.addr, Operation::Collect).await? {
                    Reply::Parcel(bytes) => bytes,
                    Reply::Waiting => return Ok(false),
                    _ => bail!("unexpected reply"),
                };
                let raw =
                    Zeroizing::new(self.request.cipher(item)?.open(&parcel, group.as_bytes())?);
                let secret = if let Some(s) = secret {
                    ensure!(raw.is_empty());
                    **s
                } else {
                    raw.as_slice().try_into()?
                };
                let m = Membership {
                    version: 2,
                    app: home.app,
                    node: self.request.node,
                    secret,
                };
                fs::create_dir_all(
                    home.directory
                        .parent()
                        .ok_or_else(|| anyhow::anyhow!("invalid profile"))?,
                )?;
                profile::scoped_init(&home.directory, self.addr, &m, Some(key))?;
                profile::create(&home.directory.join("device-group"), group.as_bytes())?;
            }
            ensure!(
                home.device()? == key.public().to_string(),
                "profile changed"
            );
            ensure!(call(key, self.node, self.addr, Operation::Confirm).await? == Reply::Ok);
            self.done += 1;
        }
        Ok(true)
    }
}
