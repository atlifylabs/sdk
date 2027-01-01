//! Run the full suite with HEIM_TEST_BIN pointing to a scoped-capable Heim build.
//! The delayed delivery test also supports the released v0.2.0 executable.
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
        .env_remove("HEIM_SCOPED")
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

#[tokio::test]
#[ignore = "requires HEIM_TEST_BIN"]
async fn approved_home_device_catches_up_with_owner_offline() -> Result<()> {
    use atlify_heim::{Home, Join};
    let dir = tempfile::tempdir()?;
    let data = dir.path().join("node");
    let addr = UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
    let start = || -> Result<Daemon> {
        let mut d = Daemon(
            command(&data)
                .args([
                    "start",
                    "--local-only",
                    "--bind",
                    &addr.to_string(),
                    "--scoped",
                ])
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let mut s = String::new();
        BufReader::new(d.0.stdout.as_mut().unwrap()).read_line(&mut s)?;
        assert!(s.contains("online"));
        Ok(d)
    };
    let server = start()?;
    let qr = run(&data, &["setup", "--address", &addr.to_string()]);
    let node = qr.split('/').nth(1).unwrap().parse()?;
    let phone = Home::new(&dir.path().join("phone"), App::Lytt);
    phone.approve_qr(qr.trim()).await?;
    assert!(!phone.enabled());
    let impostor = Home::new(&dir.path().join("other"), App::Skriv);
    assert!(impostor.approve_qr(qr.trim()).await.is_err());
    assert!(!impostor.configured());
    let pc = Home::new(&dir.path().join("pc"), App::Lytt);
    let notes = Home::new(&dir.path().join("notes"), App::Ark);
    let mut join = Join::new(node, addr)?;
    join.add(pc.clone(), false)?;
    join.add(notes.clone(), true)?;
    assert!(!join.poll().await?);
    let challenge = join.qr()?;
    let review = phone.review_qr(&challenge)?;
    assert!(review.contains("read listening progress") && review.contains("new, empty"));
    let group = phone.approve_qr(&challenge).await?;
    assert!(phone.approve_qr(&challenge).await.is_err());
    assert!(join.poll().await?);
    for client in [&phone, &notes, &pc] {
        client.set_enabled(true)?;
    }
    let mut writer = phone.connect()?;
    writer.queue(b"position in ms")?;
    assert_eq!(writer.sync(|_| Ok(())).await?.sent, 1);
    drop(writer);
    drop(server);
    let _restart = start()?;
    let mut reader = pc.connect()?;
    assert_eq!(
        reader
            .sync(|x| {
                assert_eq!(x, b"position in ms");
                Ok(())
            })
            .await?
            .received,
        1
    );
    let mut notebook = notes.connect()?;
    assert_eq!(
        notebook.sync(|_| bail!("cross collection")).await?.received,
        0
    );
    reader.queue(b"read-only")?;
    assert!(reader.sync(|_| Ok(())).await.is_err());
    phone.revoke_group(&group).await?;
    assert!(notebook.sync(|_| Ok(())).await.is_err());
    assert!(phone.approve_qr(&challenge).await.is_err());
    Ok(())
}
