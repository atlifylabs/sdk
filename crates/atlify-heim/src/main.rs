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
