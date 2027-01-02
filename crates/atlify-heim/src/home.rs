//! An application owns one local profile. Loading an invitation never enables sync.
use crate::{App, Replica, profile};
use anyhow::{Result, ensure};
use std::{
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Home {
    pub directory: PathBuf,
    pub(crate) app: App,
}
impl Home {
    pub fn new(data: &Path, app: App) -> Self {
        Self {
            directory: data.join("heim"),
            app,
        }
    }
    pub fn app(&self) -> App {
        self.app
    }
    pub fn configured(&self) -> bool {
        self.directory.join("membership.json").is_file()
    }
    pub fn enabled(&self) -> bool {
        self.configured() && self.directory.join("enabled").is_file()
    }
    pub fn set_enabled(&self, on: bool) -> Result<()> {
        let marker = self.directory.join("enabled");
        if on {
            // A partial enrollment or missing key must stay offline.
            let _ = Replica::open(&self.directory, self.app)?;
            if !marker.try_exists()? {
                profile::create(&marker, b"1")?;
            }
        } else if marker.try_exists()? {
            fs::remove_file(marker)?;
        }
        Ok(())
    }
    pub fn connect(&self) -> Result<Replica> {
        ensure!(self.enabled(), "Heim is paused");
        Replica::open(&self.directory, self.app)
    }
    pub fn import(&self, bytes: &[u8]) -> Result<String> {
        ensure!(bytes.len() <= 16384, "invitation too large");
        profile::import(&self.directory, self.app, bytes)
    }
    pub fn import_file(&self, path: &Path) -> Result<String> {
        let mut bytes = Zeroizing::new(Vec::new());
        fs::File::open(path)?.take(16385).read_to_end(&mut bytes)?;
        self.import(&bytes)
    }
    pub fn device(&self) -> Result<String> {
        profile::device(&self.directory)
    }
}

/// Write a new private app membership or reissue a fresh ticket for an existing one.
/// This file contains the content key. Never send it to Heim or include it in logs.
pub fn write_invitation(
    out: &Path,
    app: App,
    address: SocketAddr,
    ticket: &str,
    join: Option<&Path>,
) -> Result<()> {
    profile::write_invitation(out, app, address, ticket, join)
}
