# Atlify SDK (`atlifylabs/sdk`)

Shared Rust platform workspace powering Atlify Labs applications (`skriv`, `tavle`, `lytt`, `heim`, and future apps).

- **Website:** [atlify.com/#platform](https://atlify.com/#platform)
- **License:** Apache-2.0

## Crates

| Crate | Purpose |
|---|---|
| [`atlify-net`](./crates/atlify-net) | Iroh 1.7 endpoint builder, Atlify relay auth & fallback (`RFC-0001`), Local-only mode, `/atlify/<app>/<proto>/<ver>` ALPN helper |
| [`atlify-identity`](./crates/atlify-identity) | Ed25519 identity persistence, Argon2id encrypted backups, `atlify1_...` signed QR/invite tickets (`RFC-0002`), `XChaCha20-Poly1305` + `HKDF-SHA256` E2E cipher |
| [`atlify-sync`](./crates/atlify-sync) | Hybrid Logical Clock (HLC), BLAKE3 causal-DAG envelopes + deterministic Kahn materializer, SQLite WAL + forward-only `user_version` migrations, optional Loro CRDT helpers |
| [`atlify-gpui`](./crates/atlify-gpui) | Canonical Atlify Desktop Design System on Zed GPUI + GPUI Kit (bundled Geist + Geist Mono, Light/Dark/System palettes, 80%–150% UI zoom) |
| [`atlify-updater`](./crates/atlify-updater) | Privacy-respecting minisign-verified `gpui-updater` wrapper anchored on `releases.atlify.com` (`RFC-0003`) |
| [`atlify-ffi`](./crates/atlify-ffi) | Shared BoltFFI error types, PII-safe mobile log redaction, and reusable Tokio runtime handle |

## Development

```bash
mbx setup
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

For live local linking into sibling apps (`../skriv`, `../tavle`, `../lytt`), run `../standards/scripts/link-local.sh on` inside the app repo.

## License

Apache-2.0. See [LICENSE](./LICENSE).
