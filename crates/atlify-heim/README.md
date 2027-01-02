# Optional Heim replication

**Development preview.** The SDK supports the released Heim 0.2.0 protocol and the [scoped Home preview](https://github.com/atlifylabs/heim/pull/6) over a direct Iroh connection. The existing app protocols can keep working without it. No background task runs until an app explicitly enrolls and invokes sync. Use disposable data for the preview.

## Try Ark (Paper)

The command-line example exercises Markdown revision conflicts. A separate Ark desktop preview uses the same record format. Use a disposable profile for this example.

From the SDK workspace, build the two commands and point the test at a trusted local Heim executable. The Ark example runs on v1. The complete suite also exercises owner approval and requires a development server with `heim start --scoped` and `heim setup`. The test creates a temporary loopback-only node and verifies restart, duplicate suppression, interruption, revocation and quota behavior.

```bash
cargo build --locked -p atlify-heim --bin atlify-heim --example ark
HEIM_TEST_BIN="$(command -v heim)" cargo test -p atlify-heim --test daemon delayed_delivery -- --ignored
```

For a manual run, start a **new test node** and keep it running. The directory and UDP port below must be unused.

```bash
umask 077
mkdir test-home
heim start --data-dir test-home --local-only --bind 127.0.0.1:43517
```

In a second terminal in the same directory, create two independent client identities. The membership file belongs only on trusted clients. These commands simulate both devices on a single test computer. The public device IDs printed by the enrollment tool are the inputs to the node's explicit allowlist.

```bash
set -eu
umask 077
client=target/debug/atlify-heim
ark=target/debug/examples/ark
a=$(heim pair --data-dir test-home | "$client" enroll --app ark --address 127.0.0.1:43517 --profile test-a)
b=$(heim pair --data-dir test-home | "$client" enroll --app ark --address 127.0.0.1:43517 --profile test-b --join test-a/membership.json)
heim allow --data-dir test-home "$a"
heim allow --data-dir test-home "$b"
base=$(printf '# Packing list\n' | "$ark" --profile test-a save field)
"$ark" --profile test-a sync
"$ark" --profile test-b sync
"$ark" --profile test-b show field "$base"
```

Edit independently, inspect both heads, then save an explicit merge. Each device can keep editing while the daemon is stopped.

```bash
one=$(printf '# Packing list\nWater\n' | "$ark" --profile test-a save field --parent "$base")
two=$(printf '# Packing list\nTea\n' | "$ark" --profile test-b save field --parent "$base")
"$ark" --profile test-a sync
"$ark" --profile test-b sync
"$ark" --profile test-b heads field
merged=$(printf '# Packing list\nTea\nWater\n' | "$ark" --profile test-b save field --parent "$one" --parent "$two")
"$ark" --profile test-b sync
"$ark" --profile test-a sync
"$ark" --profile test-a show field "$merged"
```

## Integration contract

- Enroll with a signed, expiring `heim` ticket received over a trusted channel, the node's verified address and a fresh private profile. Each data set needs a unique membership. Each device gets an individual identity. Enrollment alone grants no access.
- Queue immutable, versioned events with a stable encoding. A successful `queue` persists encrypted bytes locally. Identical events are suppressed. Include a distinct revision on intentional resets. For crash safety, keep a durable source of local changes until they have entered the queue.
- Call `sync` outside the UI thread. Each pass pulls up to 64 records, then pushes up to 64. Repeat while `more` is true. Schedule a later retry with backoff after failure. A Heim receipt says nothing about another app having applied a change.
- The callback should validate the payload and durably apply revisions idempotently before returning success. A crash between application and cursor commit can replay a delivery. A failed import leaves the cursor before that entry. There is no automatic skip for a permanently malformed record.
- The example supports 1 MiB records. Version 1 binds each record to the node, app and opaque namespace using the SDK's `E2eCipher`. Heim sees routing metadata, sizes and timing. The daemon cannot inspect app content. Devices holding a membership file can read and author that data set's records.
- The queue, read cursor and history belong to one profile. Losing a device key does not automatically create a new identity. For a fresh client, enroll a new profile with a trusted copy of `membership.json` and a fresh ticket, authorize its new ID and replay from the beginning. Never copy `device.key` across devices or send membership to the daemon.
- Keep private files out of source control, logs and cloud shares. Enrollment uses a private directory and restricted key files on Unix. Windows inherits directory access controls. App state such as Ark's notebook remains readable locally. Use a private device account.
- Use one trusted group per node. Heim v1 grants node-wide ciphertext access. Revoking the endpoint stops subsequent access through that identity. It cannot invalidate previous copies of membership or content. Before a production rollout, implement membership rotation, bounded history and checkpoint recovery, mobile key storage, single-device disable controls and durable app-specific conflict policies.

## Enroll app previews on v1

Use a new test data set for each app. On a trusted client, pipe a signed, unexpired ticket from your verified home into the CLI. Use the address that both clients can reach. For an isolated local test the address could be a loopback socket.

```sh
umask 077
atlify-heim invite --app lytt --address 127.0.0.1:43517 --out listening.heim < ticket
```

Import the same private file on both devices using the app's Heim settings. Each installation generates its own endpoint identity. Verify those public IDs on the devices, allow them individually with `heim allow`, then enable sync in each app. Use a separate invitation for Skriv and another for Ark. Pass `--join <existing-profile>/membership.json` with a fresh ticket when adding a later device.

**Handle the file like a password.** It contains the data set key. Ticket expiry prevents normal enrollment after the deadline but cannot expire a copy of the key. Use a trusted private channel, remove transfer copies promptly and never upload an invitation to a node, public share or issue. Accept invitations only from the person who controls your data. The signed ticket identifies the node. The file's address and membership are supplied separately by the trusted sender. Pausing stops new sync passes. It retains the local queue, allows an in-flight pass to finish and does not revoke remote access.

## Atlify Home · scoped setup preview

Use a LAN-only home started with `--scoped` for new households. The scoped client uses `/atlify/heim/replica/2` exclusively. A v1 profile stays on v1. The two modes never share a store. Blob operations remain disabled on scoped homes.

1. On first boot, show the private output of `heim setup --address <private-ip:port> --svg` to the owner. Heim for Android calls `Home::review_qr`, obtains consent and calls `Home::approve_qr`. The home stores the administrator's public identity. A different key represents the first collection. Explicitly enable replication after setup.
2. A new computer needs the public Heim endpoint ID and LAN address. Use `Join` from one app or the foreground picker. Add only the selected app data folders. The picker generates one installation identity per app, renders `Join::qr` and waits on `Join::poll`. Scan the QR in Heim on the owner phone, check the fingerprint and read every permission before approving.
3. On a dedicated Heim home, request shared collections with `Join::add(home, false)`. Windows Lytt can read progress. The phone can publish it. Skriv and Ark use separate writable collections. The owner accepts only shared requests in this mode. Each app receives only its own sealed parcel. QR codes contain temporary secrets. Never log, publish or permanently display them. Delete a stale PNG if the picker was forcibly interrupted.
4. `Home::approved_devices` lists local approval receipts. `Home::revoke_group` cancels all pending or active grants in a group. Remove direct pairings separately. Copied data and previous keys can remain on a removed device. Replacing the owner does not rotate content keys or restore a lost server.

The CLI accepts `join --node <public-id> --address <private-ip:port> --share lytt=<absolute-folder> --share ark=<absolute-folder> --qr <private.png>`. Sync starts paused unless the user requested `--enable`. App folders must be trusted, private and free of existing Heim profiles. The CLI exits after setup. Use the primary app's scanner for approval or pipe a code through standard input to `review` and supply the matching fingerprint using `--approve`.

Run the real server tests with `HEIM_TEST_BIN=/path/to/heim cargo test -p atlify-heim --test daemon -- --ignored`.

## Heim management

Use Heim on Android for the first claim, enrollment review and recovery. A Windows manager enrolled with an explicit Heim grant can check storage and remove devices. It cannot enroll an app, replace the owner or read app payloads using that grant. The manager exits without interrupting sync. Consumer apps retain direct sync, a local queue and an independent switch for delayed delivery. A linked installation starts paused.

The Android client generates an endpoint in its private directory and sends a temporary enrollment request to the verified manager. Check package and signing certificate in both directions and never log the request. Heim checks the caller's exact app against the request. The new client collects a sealed parcel through its own endpoint, then confirms. The owner derives distinct keys per app and home from the private recovery root. The Pi receives only opaque identifiers and ciphertext.

Keep the encrypted recovery file apart from its opening code. A kit activated in Heim restores management and the ability to re-enroll apps into the same collections on the same home. It replaces the old owner and phone grants. Review surviving computers and create a new kit. A kit cannot restore server data, live pairings or previously independent preview collections. Historical app-owned profiles use the earlier protocol. Keep those profiles separate.
