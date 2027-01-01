//! Run with HEIM_TEST_BIN pointing to the Heim v0.2.0 executable.
use anyhow::{Result, bail};
use atlify_heim::{App, Replica, enroll};
use rusqlite::Connection;
use std::{
    io::{BufRead, BufReader},
    net::UdpSocket,
    path::Path,
    process::{Child, Command, Stdio},
};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn command(path: &Path) -> Command {
    let mut cmd = Command::new(std::env::var_os("HEIM_TEST_BIN").expect("set HEIM_TEST_BIN"));
    cmd.env("HEIM_DATA_DIR", path)
        .env_remove("HEIM_BIND")
        .env_remove("HEIM_LOCAL_ONLY")
        .env_remove("HEIM_QUOTA_MB");
    cmd
}
fn run(path: &Path, args: &[&str]) -> String {
    let o = command(path).args(args).output().unwrap();
    assert!(o.status.success(), "daemon command failed");
    String::from_utf8(o.stdout).unwrap()
}

#[tokio::test]
#[ignore = "requires HEIM_TEST_BIN"]
async fn delayed_delivery_restart_interruption_and_revocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("node");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    drop(socket);
    let ticket = run(&home, &["pair"]);
    let left = enroll(&a, App::Lytt, addr, &ticket, None)?;
    let share = a.join("membership.json");
    let right = enroll(&b, App::Lytt, addr, &ticket, Some(&share))?;
    assert_ne!(left, right);
    assert!(
        enroll(
            &dir.path().join("other"),
            App::Skriv,
            addr,
            &ticket,
            Some(&share)
        )
        .is_err()
    );
    let mut sender = Replica::open(&a, App::Lytt)?;
    let value = b"private listening history for a test device";
    assert!(sender.queue(value)?);
    assert!(!sender.queue(value)?);
    assert!(Replica::open(&a, App::Lytt).is_err());
    assert!(Replica::open(&a, App::Ark).is_err());
    drop(sender);

    for id in [left, right] {
        run(&home, &["allow", &id.to_string()]);
    }
    let start = |quota: &str| -> Result<Daemon> {
        let mut d = Daemon(
            command(&home)
                .args([
                    "start",
                    "--local-only",
                    "--bind",
                    &addr.to_string(),
                    "--quota-mb",
                    quota,
                ])
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut s = String::new();
        BufReader::new(d.0.stdout.as_mut().unwrap()).read_line(&mut s)?;
        assert!(s.contains("online"));
        Ok(d)
    };
    let node = start("1")?;
    let mut sender = Replica::open(&a, App::Lytt)?;
    assert_eq!(sender.sync(|_| bail!("unexpected echo")).await?.sent, 1);
    assert!(!sender.queue(value)?);
    assert_eq!(sender.sync(|_| bail!("unexpected echo")).await?.received, 0);
    drop(sender);
    drop(node);
    let db = Connection::open(home.join("heim.sqlite"))?;
    let blob: Vec<u8> = db.query_row("SELECT ciphertext FROM envelopes", [], |r| r.get(0))?;
    assert!(!blob.windows(value.len()).any(|w| w == value));
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM envelopes", [], |r| r.get::<_, u32>(0))?,
        1
    );
    let node = start("1")?;
    let mut reader = Replica::open(&b, App::Lytt)?;
    assert!(
        reader
            .sync(|_| bail!("simulate interrupted import"))
            .await
            .is_err()
    );
    drop(reader);
    let mut reader = Replica::open(&b, App::Lytt)?;
    assert_eq!(
        reader
            .sync(|bytes| {
                assert_eq!(bytes, value);
                Ok(())
            })
            .await?
            .received,
        1
    );
    assert_eq!(reader.sync(|_| bail!("replayed")).await?.received, 0);
    run(&home, &["revoke", &right.to_string()]);
    assert!(reader.queue(b"resume after re-authorization")?);
    assert!(reader.sync(|_| Ok(())).await.is_err());
    assert_eq!(reader.pending()?, 1);
    drop(node);
    run(&home, &["allow", &right.to_string()]);
    let node = start("0")?;
    let err = reader.sync(|_| Ok(())).await.unwrap_err();
    assert!(
        err.to_string().contains("quota"),
        "unexpected failure {err}"
    );
    assert_eq!(reader.pending()?, 1);
    drop(node);
    let _node = start("1")?;
    assert_eq!(reader.sync(|_| Ok(())).await?.sent, 1);
    assert_eq!(reader.pending()?, 0);
    Ok(())
}
