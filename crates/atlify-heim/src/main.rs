//! Enrollment utility. The owner supplies tickets through stdin. The content
//! secret only ever travels between clients through a trusted private channel.
use anyhow::Result;
use atlify_heim::{App, Replica, enroll};
use clap::{Parser, Subcommand};
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
};

#[derive(Parser)]
#[command(about = "Enroll an optional Heim client or inspect its local queue")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Open a short-lived, foreground device picker. Use only new profile directories.
    Join {
        #[arg(long)]
        node: iroh::EndpointId,
        #[arg(long)]
        address: SocketAddr,
        /// Selected app data directories as name=directory, one per option.
        #[arg(long = "share")]
        shared: Vec<String>,
        /// Create a separate empty collection on this computer.
        #[arg(long = "new")]
        fresh: Vec<String>,
        /// Private QR PNG removed when the picker exits.
        #[arg(long)]
        qr: PathBuf,
        /// Turn sync on after the phone approves this exact selection.
        #[arg(long)]
        enable: bool,
    },
    /// Review a setup or join request on stdin. Approval requires the matching short fingerprint.
    Review {
        #[arg(long)]
        app: App,
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        approve: Option<String>,
    },
    /// Revoke every app in a previously approved group.
    Remove {
        #[arg(long)]
        app: App,
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        group: String,
    },
    /// Read a signed ticket on stdin. Transfer the private file only between trusted clients.
    Invite {
        #[arg(long)]
        app: App,
        #[arg(long)]
        address: SocketAddr,
        #[arg(long)]
        out: PathBuf,
        /// Existing membership.json to extend this data set with a fresh ticket.
        #[arg(long)]
        join: Option<PathBuf>,
    },
    /// Read a signed Heim ticket on stdin and create a new per-device app profile.
    Enroll {
        #[arg(long)]
        app: App,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        address: SocketAddr,
        /// Private membership file from the first device. Never copy device.key.
        #[arg(long)]
        join: Option<PathBuf>,
    },
    /// Show the public device ID for the allowlist, and count pending events.
    Status {
        #[arg(long)]
        app: App,
        #[arg(long)]
        profile: PathBuf,
    },
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Join {
            node,
            address,
            shared,
            fresh,
            qr,
            enable,
        } => {
            let mut picker = atlify_heim::Join::new(node, address)?;
            let mut homes = vec![];
            for (values, new) in [(shared, false), (fresh, true)] {
                for selection in values {
                    let (name, path) = selection
                        .split_once('=')
                        .ok_or_else(|| anyhow::anyhow!("use app=directory"))?;
                    let app = <App as clap::ValueEnum>::from_str(name, false)
                        .map_err(anyhow::Error::msg)?;
                    let data = std::path::Path::new(path);
                    anyhow::ensure!(data.is_absolute(), "use an absolute app data directory");
                    let home = atlify_heim::Home::new(data, app);
                    picker.add(home.clone(), new)?;
                    homes.push(home);
                }
            }
            let code = zeroize::Zeroizing::new(picker.qr()?);
            let group = blake3::hash(code.as_bytes()).to_hex().to_string();
            println!("Compare {}", &group[..8]);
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
            let dir = qr
                .parent()
                .ok_or_else(|| anyhow::anyhow!("missing QR folder"))?;
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            std::io::Write::write_all(&mut tmp, &image)?;
            tmp.into_temp_path().persist_noclobber(&qr)?;
            struct Cleanup(PathBuf);
            impl Drop for Cleanup {
                fn drop(&mut self) {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
            let _cleanup = Cleanup(qr);
            let rt = tokio::runtime::Runtime::new()?;
            while !rt.block_on(picker.poll())? {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            for home in homes {
                if enable {
                    home.set_enabled(true)?;
                }
            }
            println!("Approved group {group}");
        }
        Command::Review { app, data, approve } => {
            let home = atlify_heim::Home::new(&data, app);
            let mut raw = zeroize::Zeroizing::new(String::new());
            io::stdin().lock().take(3001).read_to_string(&mut raw)?;
            let code = raw.trim();
            let message = home.review_qr(code)?;
            println!("{message}");
            if let Some(confirm) = approve {
                anyhow::ensure!(
                    confirm == blake3::hash(code.as_bytes()).to_hex()[..8],
                    "fingerprint mismatch"
                );
                let group = tokio::runtime::Runtime::new()?.block_on(home.approve_qr(code))?;
                println!("Approved group {group}");
            }
        }
        Command::Remove { app, data, group } => {
            let home = atlify_heim::Home::new(&data, app);
            tokio::runtime::Runtime::new()?.block_on(home.revoke_group(&group))?;
            println!("Device group revoked");
        }
        Command::Invite {
            app,
            address,
            out,
            join,
        } => {
            let mut ticket = zeroize::Zeroizing::new(String::new());
            io::stdin().lock().take(8193).read_to_string(&mut ticket)?;
            atlify_heim::write_invitation(&out, app, address, ticket.trim(), join.as_deref())?;
            eprintln!(
                "Private membership created. Transfer it directly to trusted devices, then remove the transport copies."
            );
        }
        Command::Enroll {
            profile,
            app,
            address,
            join,
        } => {
            let mut ticket = zeroize::Zeroizing::new(String::new());
            io::stdin().lock().take(8193).read_to_string(&mut ticket)?;
            println!(
                "{}",
                enroll(&profile, app, address, &ticket, join.as_deref())?
            );
        }
        Command::Status { app, profile } => {
            let replica = Replica::open(&profile, app)?;
            println!(
                "{} device {} · {} pending",
                app.as_str(),
                replica.device(),
                replica.pending()?
            );
        }
    }
    Ok(())
}
