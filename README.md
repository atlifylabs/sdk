# Atlify SDK

> Shared Rust platform workspace for Atlify Labs: Iroh 1.7 networking, Ed25519 identity and tickets, causal/CRDT sync, GPUI desktop design system, minisign updates, and BoltFFI bindings.

[atlify.com](https://atlify.com/#platform) · [RFCs](https://github.com/atlifylabs/standards/tree/main/rfcs) · [Desktop Spec](https://github.com/atlifylabs/standards/blob/main/design/DESKTOP-GPUI.md) · `Apache-2.0`

---

## Crates

| Crate | Responsibility |
|---|---|
| [`atlify-net`](./crates/atlify-net) | Iroh 1.7 endpoint builder, Atlify relay auth and fallback (`RFC-0001`), Local-only mode, `/atlify/<app>/<proto>/<ver>` ALPN helper |
| [`atlify-identity`](./crates/atlify-identity) | Ed25519 identity storage, Argon2id backups, signed `atlify1_...` pairing tickets (`RFC-0002`), `XChaCha20-Poly1305` + `HKDF-SHA256` encryption |
| [`atlify-sync`](./crates/atlify-sync) | Hybrid Logical Clock (HLC), BLAKE3 causal-DAG envelopes, Kahn materializer, SQLite WAL migrations, optional Loro CRDT helpers |
| [`atlify-gpui`](./crates/atlify-gpui) | Canonical Atlify desktop UI components and Light/Dark/System themes on Zed GPUI + GPUI Kit with bundled Geist and Geist Mono fonts |
| [`atlify-updater`](./crates/atlify-updater) | Minisign-verified updater anchored to `releases.atlify.com` (`RFC-0003`) |
| [`atlify-ffi`](./crates/atlify-ffi) | Shared BoltFFI error types, PII-safe mobile log redaction, and reusable Tokio runtime handle |

## Quickstart

Local builds use [`mr-boxington`](https://github.com/jdx/mr-boxington) (`mbx`) to share compiled artifacts across Atlify repositories. Standard `cargo` works as well.

```bash
mbx test --workspace
mbx clippy --workspace --all-targets -- -D warnings
```

## Local Linking

To develop against a local checkout of `atlifylabs/sdk` inside a sibling app (`../skriv`, `../tavle`, `../lytt`, `../heim`), run from the app repository:

```bash
../standards/scripts/link-local.sh on
# Revert before committing
../standards/scripts/link-local.sh off
```

## License

Apache-2.0. See [LICENSE](./LICENSE).
