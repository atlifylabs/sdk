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

#[tokio::test]
#[ignore = "requires a scoped-capable HEIM_TEST_BIN"]
async fn independent_phone_apps_and_one_time_owner_recovery() -> Result<()> {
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
        let mut line = String::new();
        BufReader::new(d.0.stdout.as_mut().unwrap()).read_line(&mut line)?;
        assert!(line.contains("online"));
        Ok(d)
    };
    let server = start()?;
    let setup = run(&data, &["setup", "--address", &addr.to_string()]);
    let node = setup.split('/').nth(1).unwrap().parse()?;
    let profile = |name: &str, app| Home::new(&dir.path().join(name), app);
    let owner = profile("phone", App::Lytt);
    owner.approve_qr(setup.trim()).await?;
    let drafts = profile("drafts", App::Skriv);
    let locator = owner.phone_locator()?;
    let canceled = drafts.prepare_phone_link(&locator)?;
    let request: serde_json::Value = serde_json::from_str(&canceled)?;
    drafts.cancel_phone_link(request["group"].as_str().unwrap())?;
    let proposal = drafts.prepare_phone_link(&locator)?;
    assert!(!drafts.configured());
    assert!(!proposal.contains("secret"));
    assert!(owner.review_phone_link(App::Lytt, &proposal).is_err());
    let receipt = owner.review_phone_link(App::Skriv, &proposal)?;
    let id = owner.approve_phone_link(App::Skriv, &proposal).await?;
    assert!(id.starts_with(&receipt));
    drafts.finish_phone_link(&id).await?;
    assert!(drafts.is_linked_phone() && !drafts.enabled());
    assert!(drafts.make_recovery().is_err());
    assert!(
        drafts
            .approve_phone_link(App::Lytt, &proposal)
            .await
            .is_err()
    );

    let pc = profile("desk", App::Skriv);
    let mut join = Join::new(node, addr)?;
    join.add(pc.clone(), false)?;
    let challenge = join.qr()?;
    assert!(owner.review_qr(&challenge).is_err());
    let desktop_group = drafts.approve_qr(&challenge).await?;
    assert!(join.poll().await?);
    let mut wrong = Join::new(node, addr)?;
    wrong.add(profile("player", App::Lytt), false)?;
    assert!(drafts.review_qr(&wrong.qr()?).is_err());
    let mut extra = Join::new(node, addr)?;
    extra.add(profile("empty", App::Ark), true)?;
    assert!(drafts.review_qr(&extra.qr()?).is_err());

    for h in [&owner, &drafts, &pc] {
        h.set_enabled(true)?;
    }
    let mut source = drafts.connect()?;
    source.queue(b"test draft")?;
    assert_eq!(source.sync(|_| Ok(())).await?.sent, 1);
    let mut desktop = pc.connect()?;
    assert_eq!(
        desktop
            .sync(|data| {
                assert_eq!(data, b"test draft");
                Ok(())
            })
            .await?
            .received,
        1
    );
    let mut music = owner.connect()?;
    music.queue(b"playback")?;
    assert_eq!(
        music
            .sync(|data| {
                assert_eq!(data, b"playback");
                Ok(())
            })
            .await?
            .sent,
        1
    );
    let (old, old_code) = owner.make_recovery()?;
    owner.activate_recovery(&old, &old_code).await?;
    let (kit, code) = owner.make_recovery()?;
    assert_ne!(kit, old);
    assert!(!kit.contains(code.as_str()));
    assert!(owner.activate_recovery(&kit, &old_code).await.is_err());
    owner.activate_recovery(&kit, &code).await?;
    drop(server);
    let _restart = start()?;
    let replacement = profile("new", App::Lytt);
    assert!(replacement.review_recovery(&kit, "abcd").is_err());
    assert!(
        profile("other", App::Skriv)
            .review_recovery(&kit, &code)
            .is_err()
    );
    assert!(owner.restore_recovery(&kit, &code).await.is_err());
    assert!(replacement.restore_recovery(&old, &old_code).await.is_err());
    assert!(!replacement.configured());
    assert!(
        replacement
            .review_recovery(&kit, &code)?
            .contains("127.0.0.1")
    );
    replacement.restore_recovery(&kit, &code).await?;
    assert!(!replacement.enabled());
    assert_ne!(replacement.device()?, owner.device()?);
    assert!(owner.refresh_devices().await.is_err());
    assert!(owner.activate_recovery(&old, &old_code).await.is_err());
    assert!(music.sync(|_| Ok(())).await.is_err());
    assert!(source.sync(|_| Ok(())).await.is_err());
    let another = profile("again", App::Lytt);
    assert!(another.restore_recovery(&kit, &code).await.is_err());
    assert!(!another.configured());
    // Simulate loss of the server acknowledgement before the local rename.
    let suffix = blake3::hash(kit.as_bytes()).to_hex();
    let pending = replacement
        .directory
        .parent()
        .unwrap()
        .join(format!(".heim-recovery-{suffix}"));
    std::fs::rename(&replacement.directory, pending)?;
    replacement.restore_recovery(&kit, &code).await?;
    replacement.set_enabled(true)?;
    assert_eq!(
        replacement
            .connect()?
            .sync(|data| {
                assert_eq!(data, b"playback");
                Ok(())
            })
            .await?
            .received,
        1
    );
    replacement.refresh_devices().await?;
    assert_eq!(replacement.approved_devices()?[0].0, desktop_group);
    replacement.revoke_group(&desktop_group).await?;
    assert!(desktop.sync(|_| Ok(())).await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires a scoped-capable HEIM_TEST_BIN"]
async fn dedicated_heim_orders_recovery_and_delayed_sync() -> Result<()> {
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
        let mut line = String::new();
        BufReader::new(d.0.stdout.as_mut().unwrap()).read_line(&mut line)?;
        assert!(line.contains("online"));
        Ok(d)
    };
    let server = start()?;
    let setup = run(&data, &["setup", "--address", &addr.to_string()]);
    let node = setup.split('/').nth(1).unwrap().parse()?;
    let profile = |name: &str, app| Home::new(&dir.path().join(name), app);
    let owner = profile("owner", App::Heim);
    owner.manager_action("approve", setup.trim().into()).await?;
    let locator = owner.phone_locator()?;
    let console = profile("console", App::Heim);
    let win = profile("WinLytt", App::Lytt);
    let pc = profile("WinSkriv", App::Skriv);
    let notes = profile("WinArk", App::Ark);
    let mut join = Join::new(node, addr)?;
    for client in [&console, &win, &pc, &notes] {
        join.add(client.clone(), false)?;
    }
    let qr = join.qr()?;
    let review = owner.review_install(&qr, None)?;
    assert!(
        review.contains("Read listening") && review.contains("Heim") && review.contains("drafts")
    );
    assert!(owner.review_install(&qr, Some(App::Skriv)).is_err());
    let computers = owner.approve_install(&qr, None).await?;
    assert!(join.poll().await?);
    assert!(!console.dashboard().await?.is_empty());
    assert!(console.approve_install(&qr, None).await.is_err());
    assert!(console.make_recovery().is_err());
    let phone = profile("phone", App::Lytt);
    let drafts = profile("mobile", App::Skriv);
    for client in [&phone, &drafts] {
        let mut request: serde_json::Value =
            serde_json::from_str(&client.prepare_client(&locator)?)?;
        client.discard_client(request["group"].as_str().unwrap())?;
        request = serde_json::from_str(&client.prepare_client(&locator)?)?;
        let body = request["request"].as_str().unwrap();
        assert!(owner.review_install(body, Some(App::Ark)).is_err());
        assert!(
            owner
                .review_install(
                    body,
                    Some(if client.app() == App::Lytt {
                        App::Skriv
                    } else {
                        App::Lytt
                    })
                )
                .is_err()
        );
        assert!(
            client
                .finish_client(request["group"].as_str().unwrap())
                .await
                .is_err()
        );
        let receipt = owner.approve_install(body, Some(client.app())).await?;
        assert_eq!(receipt, request["group"]);
        client.finish_client(&receipt).await?;
        assert!(!client.enabled() && !client.directory.join("owner.key").exists());
        assert!(client.revoke_group(&computers).await.is_err());
        client.set_enabled(true)?;
    }
    for client in [&win, &pc, &notes] {
        client.set_enabled(true)?;
    }
    for (writer, payload) in [(&phone, "12345"), (&drafts, "unsent draft")] {
        let mut c = writer.connect()?;
        c.queue(payload.as_bytes())?;
        assert_eq!(c.sync(|_| Ok(())).await?.sent, 1);
    }
    drop(server);
    let _server = start()?;
    for (reader, payload) in [(&win, "12345"), (&pc, "unsent draft")] {
        assert_eq!(
            reader
                .connect()?
                .sync(|data| {
                    assert_eq!(data, payload.as_bytes());
                    Ok(())
                })
                .await?
                .received,
            1
        );
    }
    let mut c = win.connect()?;
    c.queue(b"no write")?;
    assert!(c.sync(|_| Ok(())).await.is_err());
    assert_eq!(
        notes
            .connect()?
            .sync(|_| bail!("wrong collection"))
            .await?
            .received,
        0
    );
    let stats: serde_json::Value = serde_json::from_str(&console.dashboard().await?)?;
    assert_eq!(stats["records"], 2);
    assert_eq!(stats["devices"].as_array().unwrap().len(), 3);
    assert!(
        console
            .revoke_group(&std::fs::read_to_string(
                owner.directory.join("device-group")
            )?)
            .await
            .is_err()
    );
    let (kit, code) = owner.make_recovery()?;
    owner.activate_recovery(&kit, &code).await?;
    let restored = profile("recovered", App::Heim);
    restored.restore_recovery(&kit, &code).await?;
    assert!(owner.dashboard().await.is_err());
    assert!(drafts.connect()?.sync(|_| Ok(())).await.is_err());
    let fresh = profile("fresh", App::Skriv);
    let req: serde_json::Value = serde_json::from_str(&fresh.prepare_client(&locator)?)?;
    let id = restored
        .approve_install(req["request"].as_str().unwrap(), Some(App::Skriv))
        .await?;
    fresh.finish_client(&id).await?;
    fresh.set_enabled(true)?;
    assert_eq!(
        fresh
            .connect()?
            .sync(|d| {
                assert_eq!(d, b"unsent draft");
                Ok(())
            })
            .await?
            .received,
        1
    );
    console.revoke_group(&id).await?;
    assert!(fresh.connect()?.sync(|_| Ok(())).await.is_err());
    restored.revoke_group(&computers).await?;
    assert!(console.dashboard().await.is_err());
    assert!(pc.connect()?.sync(|_| Ok(())).await.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires a file-capable HEIM_TEST_BIN"]
async fn scoped_attachment_is_separate_seekable_and_revocable() -> Result<()> {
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
        let mut line = String::new();
        BufReader::new(d.0.stdout.as_mut().unwrap()).read_line(&mut line)?;
        assert!(line.contains("online"));
        Ok(d)
    };
    let server = start()?;
    let setup = run(&data, &["setup", "--address", &addr.to_string()]);
    let node = setup.split('/').nth(1).unwrap().parse()?;
    let profile = |name: &str, app| Home::new(&dir.path().join(name), app);
    let owner = profile("owner", App::Heim);
    owner.manager_action("approve", setup.trim().into()).await?;
    use atlify_heim::files::{Attachment, PART_BYTES};
    let src = profile("writer", App::LyttMedia);
    let dst = profile("reader", App::LyttMedia);
    let listener = profile("progress", App::Lytt);
    let mut grants = vec![];
    for client in [&src, &dst, &listener] {
        let mut join = Join::new(node, addr)?;
        join.add(client.clone(), false)?;
        let qr = join.qr()?;
        let review = owner.review_install(&qr, None)?;
        assert_eq!(
            review.contains("audio files"),
            client.app() == App::LyttMedia
        );
        grants.push(owner.approve_install(&qr, None).await?);
        assert!(join.poll().await?);
        assert!(client.files().await.is_err());
        client.set_enabled(true)?;
    }
    assert!(listener.files().await.is_err());
    let mobile = profile("mobile-audio", App::LyttMedia);
    let locator = owner.manager_action("locator", String::new()).await?;
    let proposal: serde_json::Value =
        serde_json::from_str(&mobile.phone_action("start-client", locator).await?)?;
    let body = proposal["request"].as_str().unwrap().to_owned();
    assert!(
        owner
            .manager_action("review-skriv", body.clone())
            .await
            .is_err()
    );
    assert!(owner.review_install(&body, Some(App::Lytt)).is_err());
    assert!(
        owner
            .manager_action("review-lytt", body.clone())
            .await?
            .contains("audio files")
    );
    let receipt = owner.manager_action("approve-lytt", body).await?;
    mobile.phone_action("confirm-client", receipt).await?;
    assert!(!mobile.enabled());
    assert!(mobile.phone_action("create", String::new()).await.is_err());
    mobile.set_enabled(true)?;
    let mut data = vec![13; 2 * PART_BYTES + 173];
    data[PART_BYTES] = 22;
    let io = src.files().await?;
    let file = io.upload(data.as_slice(), data.len() as u64).await?;
    assert_eq!(io.upload(data.as_slice(), data.len() as u64).await?, file);
    io.close().await;
    let mut c = src.connect()?;
    c.queue(&postcard::to_stdvec(&file)?)?;
    assert_eq!(c.sync(|_| bail!("received a part")).await?.sent, 1);
    drop(c);
    drop(server);
    let _again = start()?;
    let mut saved = None;
    let report = dst
        .connect()?
        .sync(|raw| {
            saved = Some(postcard::from_bytes::<Attachment>(raw)?);
            Ok(())
        })
        .await?;
    assert_eq!(report.received, 1);
    assert_eq!(saved, Some(file.clone()));
    assert_eq!(
        listener
            .connect()?
            .sync(|_| bail!("wrong collection"))
            .await?
            .received,
        0
    );
    let phone = mobile.files().await?;
    assert_eq!(phone.part(&file, 1).await?[0], 22);
    phone.close().await;
    let io = dst.files().await?;
    assert_eq!(io.part(&file, 1).await?[0], 22);
    assert_eq!(io.part(&file, 2).await?.len(), 173);
    let mut restored = vec![];
    io.restore(&file, &mut restored).await?;
    assert_eq!(restored, data);
    dst.set_enabled(false)?;
    assert!(io.part(&file, 0).await.is_err());
    dst.set_enabled(true)?;
    owner.revoke_group(&grants[1]).await?;
    assert!(io.part(&file, 1).await.is_err());
    io.close().await;
    Ok(())
}
