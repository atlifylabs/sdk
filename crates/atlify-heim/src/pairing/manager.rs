//! Dedicated manager. The server sees per-app opaque scopes, never a key.
//! A desktop Heim grant carries a random credential, never the owner's root.
use super::*;

impl Home {
    fn manager_owner(&self) -> Result<(SecretKey, Membership, SocketAddr)> {
        ensure!(self.app == App::Heim);
        self.owner()
    }

    fn inspect_install(&self, qr: &str, phone: Option<App>) -> Result<Request> {
        let (_, owner, _) = self.manager_owner()?;
        let req = Request::parse(qr)?;
        ensure!(owner.node == req.node);
        ensure!(req.installs.iter().all(|i| i.fresh_scope.is_none()));
        if let Some(app) = phone {
            ensure!(
                matches!(app, App::Lytt | App::LyttMedia | App::Skriv)
                    && req.installs.len() == 1
                    && req.installs[0].app == app
            );
        }
        Ok(req)
    }

    pub fn review_install(&self, qr: &str, phone: Option<App>) -> Result<String> {
        let req = self.inspect_install(qr, phone)?;
        let mut text = format!(
            "{} · {}",
            if phone.is_some() {
                "Phone app"
            } else {
                "Computer"
            },
            &group(qr.as_bytes())[..8]
        );
        for item in &req.installs {
            text.push_str(match item.app {
                App::Heim => "\nHeim · View storage and remove devices",
                App::Lytt if phone.is_some() => "\nLytt · Save listening progress",
                App::Lytt => "\nLytt · Read listening progress",
                App::Skriv => "\nSkriv · Read and edit text drafts",
                App::Ark => "\nArk · Read and edit notes",
                App::LyttMedia => "\nLytt · Back up and retrieve audio files",
            });
        }
        Ok(text)
    }

    pub async fn approve_install(&self, qr: &str, phone: Option<App>) -> Result<String> {
        let req = self.inspect_install(qr, phone)?;
        let (admin, m, addr) = self.manager_owner()?;
        let node = EndpointId::from_bytes(&m.node)?;
        let group = group(qr.as_bytes());
        let mut grants = Vec::new();
        for item in &req.installs {
            // Domain separation makes every installation of one collection
            // interoperable, including PC-first enrollment and owner recovery.
            let secret = Zeroizing::new(if item.app == App::Heim {
                rand::random::<[u8; 32]>()
            } else {
                blake3::derive_key(
                    &format!("atlify/heim/collection/1/{node}/{}", item.app.as_str()),
                    &m.secret,
                )
            });
            grants.push(Grant {
                app: item.app.as_str().into(),
                scope: scope(item.app, node, &secret),
                write: match item.app {
                    App::Heim => false,
                    App::Lytt => phone.is_some(),
                    _ => true,
                },
                fresh: false,
                endpoint: EndpointId::from_bytes(&item.endpoint)?.to_string(),
                parcel: req
                    .cipher(item)?
                    .seal(secret.as_slice(), group.as_bytes())?,
            });
        }
        let op = Operation::Enroll {
            group: group.clone(),
            expires: req.expires,
            phone: phone.is_some(),
            grants,
        };
        ensure!(call(&admin, node, addr, op).await? == Reply::Ok);
        Ok(group)
    }

    pub async fn dashboard(&self) -> Result<String> {
        ensure!(self.app == App::Heim);
        let (key, m, addr) = self.management_identity()?;
        let node = EndpointId::from_bytes(&m.node)?;
        let Reply::Health {
            used,
            quota,
            records,
            recovery,
        } = call(&key, node, addr, Operation::Health).await?
        else {
            bail!("incompatible home")
        };
        self.refresh_devices().await?;
        let here = fs::read_to_string(self.directory.join("device-group"))?;
        let devices = self.approved_devices()?;
        Ok(
            serde_json::json!({"used":used,"quota":quota,"records":records,"recovery":recovery,
            "home":&node.to_string()[..8],"devices":devices,"here":here})
            .to_string(),
        )
    }

    // A signed client creates the target endpoint in its own Android sandbox.
    // Only the expiring request crosses processes. No persistent credential does.
    pub fn prepare_client(&self, locator: &str) -> Result<String> {
        ensure!(
            matches!(self.app, App::Lytt | App::LyttMedia | App::Skriv) && locator.len() <= 256
        );
        let mut join = Join::from_locator(locator)?;
        join.add(self.clone(), false)?;
        let qr = join.qr()?;
        let id = group(qr.as_bytes());
        let dir = self.stage("app", &id)?;
        let temp = tempfile::Builder::new()
            .prefix(".request-")
            .tempdir_in(dir.parent().unwrap())?;
        let draft = temp.path().join("pending");
        fs::create_dir(&draft)?;
        profile::create(&draft.join("request"), qr.as_bytes())?;
        profile::create(&draft.join("key"), &join.targets[0].1.to_bytes())?;
        profile::create(&draft.join("address"), join.addr.to_string().as_bytes())?;
        fs::rename(draft, dir)?;
        Ok(serde_json::json!({"group":id,"request":qr}).to_string())
    }
    pub async fn finish_client(&self, id: &str) -> Result<()> {
        let dir = self.stage("app", id)?;
        let raw = profile::read_private(&dir.join("request"))?;
        ensure!(group(&raw) == id);
        let request = Request::parse(std::str::from_utf8(&raw)?)?;
        let key = seed(&dir.join("key"))?;
        ensure!(
            request.installs.len() == 1
                && request.installs[0].app == self.app
                && request.installs[0].endpoint == *key.public().as_bytes()
        );
        let mut join = Join {
            node: EndpointId::from_bytes(&request.node)?,
            addr: fs::read_to_string(dir.join("address"))?.parse()?,
            request,
            targets: vec![(Home::new(&dir, self.app), key, None)],
            done: 0,
        };
        ensure!(join.poll().await?, "waiting for approval");
        ensure!(!self.directory.try_exists()?);
        fs::rename(dir.join("heim"), &self.directory)?;
        let _ = fs::remove_dir_all(dir);
        Ok(())
    }
    pub fn discard_client(&self, id: &str) -> Result<()> {
        let dir = self.stage("app", id)?;
        ensure!(dir.symlink_metadata()?.file_type().is_dir());
        ensure!(group(&profile::read_private(&dir.join("request"))?) == id);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    /// The native adapter used exclusively by the dedicated Heim app.
    pub async fn manager_action(&self, action: &str, input: String) -> Result<String> {
        ensure!(self.app == App::Heim && input.len() < 9000);
        match action {
            "ready" => Ok(self.configured().to_string()),
            "status" => self.dashboard().await,
            "review" if input.starts_with("ah1:") => self.review_qr(&input),
            "review" => self.review_install(&input, None),
            "approve" if input.starts_with("ah1:") => self.approve_qr(&input).await,
            "approve" => self.approve_install(&input, None).await,
            "revoke" => {
                self.revoke_group(&input).await?;
                Ok(String::new())
            }
            "review-lytt" | "review-skriv" | "approve-lytt" | "approve-skriv" => {
                // The signed Lytt package may request exactly one of two
                // independent grants. Review displays the requested scope.
                let app = if action.ends_with("-lytt") {
                    let req = Request::parse(&input)?;
                    ensure!(req.installs.len() == 1);
                    let target = req.installs[0].app;
                    ensure!(matches!(target, App::Lytt | App::LyttMedia));
                    target
                } else {
                    App::Skriv
                };
                if action.starts_with("review") {
                    self.review_install(&input, Some(app))
                } else {
                    self.approve_install(&input, Some(app)).await
                }
            }
            "locator" | "create" | "activate" | "inspect" | "restore" => {
                self.phone_action(action, input).await
            }
            _ => bail!("unknown manager operation"),
        }
    }
}
