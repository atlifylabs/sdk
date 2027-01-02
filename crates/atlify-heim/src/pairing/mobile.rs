//! Foreground phone enrollment and offline owner recovery. The platform checks
//! the calling package and signer before exposing a locator or reviewing a link.
//! The cross-app messages contain public identifiers, never owner or app keys.
use super::*;
use std::path::PathBuf;
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    app: App,
    node: [u8; 32],
    endpoint: String,
    scope: String,
    expires: u64,
    group: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    membership: Membership,
    address: SocketAddr,
    primary: String,
    rescue: [u8; 32],
}

impl Drop for Recovery {
    fn drop(&mut self) {
        self.rescue.zeroize();
    }
}

fn hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|v| v.is_ascii_hexdigit() && !v.is_ascii_uppercase())
}

fn recovery_cipher(code: &str) -> Result<E2eCipher> {
    ensure!(code.len() <= 96);
    let compact = Zeroizing::new(
        code.chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect::<String>(),
    );
    ensure!(compact.len() == 64);
    let mut key = Zeroizing::new([0u8; 32]);
    for (out, pair) in key.iter_mut().zip(compact.as_bytes().as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(E2eCipher::derive(
        key.as_slice(),
        b"atlify/heim/recovery/1",
        b"offline owner kit",
    )?)
}

fn open_kit(app: App, kit: &str, code: &str) -> Result<Recovery> {
    ensure!(kit.len() <= 8192);
    let data = B64.decode(
        kit.trim()
            .strip_prefix("ahk1:")
            .ok_or_else(|| anyhow::anyhow!("unknown kit"))?,
    )?;
    let raw = Zeroizing::new(recovery_cipher(code)?.open(&data, b"ahk1")?);
    let kit: Recovery = serde_json::from_slice(&raw)?;
    ensure!(kit.membership.version == 2 && kit.membership.app == app);
    check_address(kit.address)?;
    Ok(kit)
}

impl Home {
    pub fn is_linked_phone(&self) -> bool {
        self.configured() && self.directory.join("phone-link").is_file()
    }

    pub(super) fn approval_key(&self) -> Result<SecretKey> {
        seed(&self.directory.join(
            if self.is_linked_phone()
                || (self.app == App::Heim && !self.directory.join("owner.key").is_file())
            {
                "device.key"
            } else {
                "owner.key"
            },
        ))
    }

    pub(super) fn owner(&self) -> Result<(SecretKey, Membership, SocketAddr)> {
        let m = profile::membership(&self.directory.join("membership.json"))?;
        ensure!(m.version == 2 && m.app == self.app);
        let address = fs::read_to_string(self.directory.join("address"))?.parse()?;
        check_address(address)?;
        Ok((seed(&self.directory.join("owner.key"))?, m, address))
    }

    pub(super) fn management_identity(&self) -> Result<(SecretKey, Membership, SocketAddr)> {
        if self.app != App::Heim || self.directory.join("owner.key").is_file() {
            return self.owner();
        }
        let m = profile::membership(&self.directory.join("membership.json"))?;
        ensure!(m.version == 2 && m.app == App::Heim);
        Ok((
            seed(&self.directory.join("device.key"))?,
            m,
            fs::read_to_string(self.directory.join("address"))?.parse()?,
        ))
    }

    pub fn phone_locator(&self) -> Result<String> {
        let (_, m, address) = self.owner()?;
        Ok(format!("{} {address}", EndpointId::from_bytes(&m.node)?))
    }

    pub(super) fn stage(&self, kind: &str, id: &str) -> Result<PathBuf> {
        ensure!(
            hex(id) && !self.directory.try_exists()?,
            "use an empty profile"
        );
        let root = self
            .directory
            .parent()
            .ok_or_else(|| anyhow::anyhow!("invalid path"))?;
        fs::create_dir_all(root)?;
        Ok(root.join(format!(".heim-{kind}-{id}")))
    }

    /// Generate both keys locally. No collection secret is provided by the owner.
    pub fn prepare_phone_link(&self, locator: &str) -> Result<String> {
        ensure!(locator.len() <= 256 && matches!(self.app, App::Skriv | App::Lytt));
        let home = Join::from_locator(locator)?;
        let m = Membership {
            version: 2,
            app: self.app,
            node: *home.node.as_bytes(),
            secret: rand::random(),
        };
        let group = group(&rand::random::<[u8; 32]>());
        let dir = self.stage("phone", &group)?;
        let key = SecretKey::generate();
        let link = Link {
            app: self.app,
            node: m.node,
            endpoint: key.public().to_string(),
            scope: scope(self.app, home.node, &m.secret),
            expires: now_epoch_ms() + WINDOW - 15000,
            group,
        };
        let request = serde_json::to_string(&link)?;
        profile::scoped_init(&dir, home.addr, &m, Some(&key))?;
        profile::create(&dir.join("phone-link"), request.as_bytes())?;
        profile::create(&dir.join("device-group"), link.group.as_bytes())?;
        Ok(request)
    }

    fn parse_phone_link(&self, caller: App, request: &str) -> Result<Link> {
        ensure!(
            request.len() <= 1024 && caller != self.app && matches!(caller, App::Lytt | App::Skriv)
        );
        let (_, m, _) = self.owner()?;
        let link: Link = serde_json::from_str(request)?;
        ensure!(link.app == caller && m.node == link.node && hex(&link.scope) && hex(&link.group));
        let endpoint: EndpointId = link.endpoint.parse()?;
        ensure!(endpoint.to_string() == link.endpoint);
        check_time(link.expires)?;
        Ok(link)
    }

    pub fn review_phone_link(&self, caller: App, request: &str) -> Result<String> {
        let link = self.parse_phone_link(caller, request)?;
        Ok(link.group[..8].to_owned())
    }

    pub async fn approve_phone_link(&self, caller: App, request: &str) -> Result<String> {
        let link = self.parse_phone_link(caller, request)?;
        let (owner, _, addr) = self.owner()?;
        let op = Operation::Link {
            group: link.group.clone(),
            expires: link.expires,
            app: link.app.as_str().into(),
            endpoint: link.endpoint,
            scope: link.scope,
        };
        ensure!(call(&owner, EndpointId::from_bytes(&link.node)?, addr, op).await? == Reply::Ok);
        let dir = self.directory.join("devices");
        fs::create_dir_all(&dir)?;
        profile::create(
            &dir.join(&link.group),
            format!("Phone app\n{}", caller.as_str()).as_bytes(),
        )?;
        Ok(link.group)
    }

    /// Commit only after the server confirms this specific installation.
    pub async fn finish_phone_link(&self, id: &str) -> Result<()> {
        let dir = self.stage("phone", id)?;
        let staged = Self {
            directory: dir.clone(),
            app: self.app,
        };
        let info: Link = serde_json::from_slice(&profile::read_private(&dir.join("phone-link"))?)?;
        ensure!(info.app == self.app && info.group == id && info.endpoint == staged.device()?);
        let addr = fs::read_to_string(dir.join("address"))?.parse()?;
        let key = seed(&dir.join("device.key"))?;
        ensure!(
            call(
                &key,
                EndpointId::from_bytes(&info.node)?,
                addr,
                Operation::Confirm
            )
            .await?
                == Reply::Ok
        );
        ensure!(!self.directory.try_exists()?);
        fs::rename(dir, &self.directory)?;
        Ok(())
    }

    /// A canceled, uncommitted request owns only these generated profile files.
    pub fn cancel_phone_link(&self, id: &str) -> Result<()> {
        let dir = self.stage("phone", id)?;
        ensure!(dir.symlink_metadata()?.file_type().is_dir());
        let link: Link = serde_json::from_slice(&profile::read_private(&dir.join("phone-link"))?)?;
        ensure!(link.group == id && link.app == self.app);
        for f in [
            "device.key",
            "membership.json",
            "address",
            "device-group",
            "phone-link",
        ] {
            fs::remove_file(dir.join(f))?;
        }
        fs::remove_dir(dir)?;
        Ok(())
    }

    /// The exported file contains a standby credential, never a copy of a live
    /// endpoint. Store it separately from the random 256-bit opening code.
    pub fn make_recovery(&self) -> Result<(String, Zeroizing<String>)> {
        let (_, membership, address) = self.owner()?;
        let code = Zeroizing::new(
            blake3::Hash::from_bytes(rand::random())
                .to_hex()
                .to_string(),
        );
        let recovery = Recovery {
            membership,
            address,
            primary: self.device()?,
            rescue: SecretKey::generate().to_bytes(),
        };
        let data = Zeroizing::new(serde_json::to_vec(&recovery)?);
        let sealed = recovery_cipher(&code)?.seal(&data, b"ahk1")?;
        Ok((format!("ahk1:{}", B64.encode(sealed)), code))
    }

    /// Call only after the file was saved and the user recorded the opening code.
    pub async fn activate_recovery(&self, kit: &str, code: &str) -> Result<()> {
        let backup = open_kit(self.app, kit, code)?;
        let (owner, m, addr) = self.owner()?;
        ensure!(
            backup.membership.node == m.node
                && backup.primary == self.device()?
                && backup.membership.secret == m.secret
                && backup.address == addr
        );
        let op = Operation::Protect {
            recovery: SecretKey::from_bytes(&backup.rescue).public().to_string(),
            primary: backup.primary.clone(),
        };
        ensure!(call(&owner, EndpointId::from_bytes(&m.node)?, addr, op).await? == Reply::Ok);
        Ok(())
    }

    pub fn review_recovery(&self, kit: &str, code: &str) -> Result<String> {
        ensure!(!self.directory.try_exists()?);
        let backup = open_kit(self.app, kit, code)?;
        Ok(format!(
            "{} · {}",
            backup.address.ip(),
            &EndpointId::from_bytes(&backup.membership.node)?.to_string()[..8]
        ))
    }

    /// Persist new keys before the remote transaction. A retry after a lost
    /// response can verify ownership without spending the recovery grant twice.
    pub async fn restore_recovery(&self, kit: &str, code: &str) -> Result<()> {
        let backup = open_kit(self.app, kit, code)?;
        let node = EndpointId::from_bytes(&backup.membership.node)?;
        let id = group(kit.trim().as_bytes());
        let stage = self.stage("recovery", &id)?;
        if !stage.try_exists()? {
            let tmp = tempfile::Builder::new()
                .prefix(".restore-")
                .tempdir_in(stage.parent().unwrap())?;
            let dir = tmp.path().join("home");
            profile::scoped_init(
                &dir,
                backup.address,
                &backup.membership,
                Some(&SecretKey::generate()),
            )?;
            profile::create(&dir.join("owner.key"), &SecretKey::generate().to_bytes())?;
            profile::create(
                &dir.join("device-group"),
                group(&rand::random::<[u8; 32]>()).as_bytes(),
            )?;
            fs::rename(&dir, &stage)?;
        }
        let owner = seed(&stage.join("owner.key"))?;
        let primary = profile::device(&stage)?;
        let op = Operation::Restore {
            owner: owner.public().to_string(),
            primary: primary.clone(),
            group: fs::read_to_string(stage.join("device-group"))?,
        };
        let result = call(
            &SecretKey::from_bytes(&backup.rescue),
            node,
            backup.address,
            op,
        )
        .await;
        if !matches!(result, Ok(Reply::Ok)) {
            ensure!(
                call(
                    &owner,
                    node,
                    backup.address,
                    Operation::CheckOwner { primary }
                )
                .await?
                    == Reply::Ok
            );
        }
        ensure!(!self.directory.try_exists()?);
        fs::rename(stage, &self.directory)?;
        Ok(())
    }

    /// Include grants issued after the kit was made and by linked phone apps.
    pub async fn refresh_devices(&self) -> Result<()> {
        let (owner, m, addr) = self.management_identity()?;
        let node = EndpointId::from_bytes(&m.node)?;
        let mut after = String::new();
        let mut entries = Vec::new();
        loop {
            let Reply::Devices(rows) = call(
                &owner,
                node,
                addr,
                Operation::Roster {
                    after: after.clone(),
                },
            )
            .await?
            else {
                bail!("cannot read devices")
            };
            let count = rows.len();
            ensure!(count <= 12 && entries.len() < 4096);
            for (id, label) in rows {
                ensure!(hex(&id) && id > after && label.len() <= 256);
                after = id.clone();
                entries.push((id, label));
            }
            if count < 12 {
                break;
            }
        }
        let dir = self.directory.join("devices");
        fs::create_dir_all(&dir)?;
        let old = self.approved_devices()?;
        for (id, label) in &entries {
            let file = dir.join(id);
            if !file.try_exists()? {
                profile::create(&file, label.as_bytes())?;
            }
        }
        for (id, _) in old {
            if hex(&id) && !entries.iter().any(|item| item.0 == id) {
                fs::remove_file(dir.join(id))?;
            }
        }
        Ok(())
    }
}

// This adapter runs behind each app's native bindings, never as an IPC surface.
// Only the two peer operations are exposed to a verified companion on Android.
impl Home {
    pub async fn phone_action(&self, action: &str, input: String) -> Result<String> {
        let input = Zeroizing::new(input);
        ensure!(input.len() < 9000);
        if self.app == App::LyttMedia {
            match action {
                "start-client" => return self.prepare_client(&input),
                "confirm-client" => self.finish_client(&input).await?,
                "discard-client" => self.discard_client(&input)?,
                _ => bail!("unsupported audio enrollment operation"),
            }
            return Ok(String::new());
        }
        let other = match self.app {
            App::Skriv => App::Lytt,
            App::Lytt => App::Skriv,
            App::Heim
                if matches!(
                    action,
                    "locator" | "create" | "activate" | "inspect" | "restore"
                ) =>
            {
                App::Heim
            }
            _ => bail!("not a phone app"),
        };
        match action {
            "locator" => return self.phone_locator(),
            "start-client" => return self.prepare_client(&input),
            "confirm-client" => self.finish_client(&input).await?,
            "discard-client" => self.discard_client(&input)?,
            "prepare" => return self.prepare_phone_link(&input),
            "review" => return self.review_phone_link(other, &input),
            "approve" => return self.approve_phone_link(other, &input).await,
            "finish" => self.finish_phone_link(&input).await?,
            "cancel" => self.cancel_phone_link(&input)?,
            "devices" => self.refresh_devices().await?,
            "create" => {
                let (file, code) = self.make_recovery()?;
                return Ok(format!("{file}\n{}", code.as_str()));
            }
            "activate" | "inspect" | "restore" => {
                let (file, code) = input
                    .split_once('\n')
                    .ok_or_else(|| anyhow::anyhow!("missing recovery file"))?;
                match action {
                    "inspect" => return self.review_recovery(file, code),
                    "activate" => self.activate_recovery(file, code).await?,
                    _ => self.restore_recovery(file, code).await?,
                }
            }
            _ => bail!("unsupported phone action"),
        }
        Ok(String::new())
    }
}
