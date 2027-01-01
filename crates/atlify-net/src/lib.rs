//! Iroh 1.7 transport, Atlify relay configuration, and ALPN helpers (RFC-0001).

use std::path::Path;

use anyhow::{Context, Result};
use iroh::{Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, endpoint::presets};
use thiserror::Error;

/// Default Atlify-hosted Iroh relay servers (US West + EU Central).
pub const ATLIFY_RELAY_URLS: &[&str] = &[
    "https://relay-us-west.atlify.com",
    "https://relay-eu-central.atlify.com",
];

/// Public status page for the hosted Atlify relay cluster.
pub const ATLIFY_STATUS_URL: &str = "https://atlify.com/status";

/// Errors returned while parsing relay configuration or constructing endpoints.
#[derive(Debug, Error)]
pub enum NetError {
    #[error("relay URL must start with https:// or http:// (got '{0}')")]
    InvalidScheme(String),
    #[error("invalid relay URL: '{0}'")]
    InvalidUrl(String),
    #[error("enter at least one valid relay URL or leave blank for defaults")]
    EmptyRelayList,
}

/// User-facing relay policy per RFC-0001.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RelayPolicy {
    /// Use Atlify relays when a token is configured, falling back to `RelayMode::Default`.
    #[default]
    Default,
    /// Disable relays completely (LAN / direct QUIC connections only).
    LocalOnly,
    /// Connect only via explicit user-supplied relay URLs.
    Custom(Vec<RelayUrl>),
}

/// Constructs a canonical Atlify ALPN identifier: `/atlify/<app>/<proto>/<version>`.
pub fn alpn(app: &str, proto: &str, version: u32) -> Vec<u8> {
    format!("/atlify/{app}/{proto}/{version}").into_bytes()
}

/// Parses a comma-separated list of custom relay URLs (`https://...` or `http://...`).
/// Returns `Ok(Vec::new())` when `raw` is blank.
pub fn parse_custom_relay_urls(raw: &str) -> std::result::Result<Vec<RelayUrl>, NetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut urls = Vec::new();
    for part in trimmed.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        if !s.starts_with("https://") && !s.starts_with("http://") {
            return Err(NetError::InvalidScheme(s.to_owned()));
        }
        let parsed = s
            .parse::<RelayUrl>()
            .map_err(|_| NetError::InvalidUrl(s.to_owned()))?;
        urls.push(parsed);
    }
    if urls.is_empty() {
        return Err(NetError::EmptyRelayList);
    }
    Ok(urls)
}

/// Returns true if the URL targets an Atlify-operated relay host.
pub fn is_atlify_host(url: &RelayUrl) -> bool {
    url.host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("atlify.com") || h.ends_with(".atlify.com"))
}

fn clean_token(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"').trim_matches('\'').trim();
    (!s.is_empty()).then(|| s.to_owned())
}

/// Resolves the `RelayMode` using explicit policy and an optional bearer token.
///
/// Bearer tokens are attached strictly to HTTPS `atlify.com` / `*.atlify.com` hosts so
/// user-configured third-party relays never receive Atlify credentials.
pub fn build_relay_mode(policy: &RelayPolicy, token: Option<&str>) -> RelayMode {
    let clean = token.and_then(clean_token);

    let urls: Vec<RelayUrl> = match policy {
        RelayPolicy::LocalOnly => return RelayMode::Disabled,
        RelayPolicy::Custom(urls) if !urls.is_empty() => urls.clone(),
        RelayPolicy::Default | RelayPolicy::Custom(_) => {
            if clean.is_none() {
                return RelayMode::Default;
            }
            ATLIFY_RELAY_URLS
                .iter()
                .map(|u| {
                    u.parse::<RelayUrl>()
                        .expect("valid built-in Atlify relay URL")
                })
                .collect()
        }
    };

    let configs = urls.into_iter().map(|url| {
        let attach_token = url.scheme() == "https" && is_atlify_host(&url);
        let cfg = RelayConfig::new(url, None);
        match (attach_token, clean.as_deref()) {
            (true, Some(t)) => cfg.with_auth_token(t),
            _ => cfg,
        }
    });
    RelayMode::Custom(RelayMap::from_iter(configs))
}

/// Resolves `RelayMode` following RFC-0001 precedence:
/// 1. `local_only == true` -> `RelayMode::Disabled`
/// 2. `custom_raw` UI setting -> `RelayPolicy::Custom`
/// 3. `ATLIFY_RELAYS` env var -> `RelayPolicy::Custom`
/// 4. `ATLIFY_RELAY_TOKEN` (runtime env, then `compile_time_token`) -> Atlify relay cluster
/// 5. Fallback -> `RelayMode::Default` (source builds without a token)
pub fn resolve_relay_mode(
    local_only: bool,
    custom_raw: Option<&str>,
    compile_time_token: Option<&str>,
) -> RelayMode {
    if local_only {
        return RelayMode::Disabled;
    }

    let token = std::env::var("ATLIFY_RELAY_TOKEN")
        .ok()
        .and_then(|s| clean_token(&s))
        .or_else(|| compile_time_token.and_then(clean_token));

    let ui_urls = custom_raw
        .and_then(|raw| parse_custom_relay_urls(raw).ok())
        .filter(|v| !v.is_empty());

    let custom_urls = ui_urls.or_else(|| {
        std::env::var("ATLIFY_RELAYS")
            .ok()
            .and_then(|raw| parse_custom_relay_urls(&raw).ok())
            .filter(|v| !v.is_empty())
    });

    let policy = match custom_urls {
        Some(urls) => RelayPolicy::Custom(urls),
        None => RelayPolicy::Default,
    };

    build_relay_mode(&policy, token.as_deref())
}

/// Loads a persistent 32-byte Iroh `SecretKey` from `path`, generating and saving a new
/// one (with `0600` permissions on Unix) if the file does not exist.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey> {
    let identity = atlify_identity::IdentityKeypair::load_or_create(path).with_context(|| {
        format!(
            "failed to load or create Iroh secret key at {}",
            path.display()
        )
    })?;
    Ok(SecretKey::from_bytes(&identity.to_bytes()))
}

/// Builds and binds an Iroh 1.7 `Endpoint` using Atlify defaults and the provided ALPNs.
pub async fn bind_endpoint(
    secret_key: SecretKey,
    relay_mode: RelayMode,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    // N0 also enables public DNS publishing and resolution. Disabling
    // just its relays still leaves those public discovery services enabled.
    let builder = if matches!(relay_mode, RelayMode::Disabled) {
        Endpoint::builder(presets::Minimal)
    } else {
        Endpoint::builder(presets::N0)
    }
    .secret_key(secret_key)
    .relay_mode(relay_mode)
    .alpns(alpns);
    builder.bind().await.context("failed to bind Iroh endpoint")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_alpn_format() {
        assert_eq!(alpn("skriv", "sync", 1), b"/atlify/skriv/sync/1");
        assert_eq!(alpn("tavle", "quorum", 1), b"/atlify/tavle/quorum/1");
    }

    #[test]
    fn relay_mode_local_only_disables_relays() {
        let mode = build_relay_mode(&RelayPolicy::LocalOnly, Some("atlify_test_token"));
        assert!(matches!(mode, RelayMode::Disabled));
    }

    #[test]
    fn relay_mode_falls_back_to_default_without_token() {
        let mode = build_relay_mode(&RelayPolicy::Default, None);
        assert!(matches!(mode, RelayMode::Default));
    }

    #[test]
    fn relay_mode_uses_atlify_relays_with_token() {
        let mode = build_relay_mode(
            &RelayPolicy::Default,
            Some(concat!("atlify_app_", "0123456789abcdef")),
        );
        match mode {
            RelayMode::Custom(map) => {
                let urls: Vec<String> = map
                    .urls::<Vec<_>>()
                    .into_iter()
                    .map(|u| u.to_string())
                    .collect();
                assert_eq!(urls.len(), 2);
                assert!(urls.iter().any(|u| u.contains("relay-us-west.atlify.com")));
                assert!(
                    urls.iter()
                        .any(|u| u.contains("relay-eu-central.atlify.com"))
                );
            }
            other => panic!("expected Custom RelayMode, got {other:?}"),
        }
    }

    #[test]
    fn custom_relay_credentials_require_https_and_an_atlify_host() {
        for (raw, allowed) in [
            (ATLIFY_RELAY_URLS[0], true),
            ("http://relay-us-west.atlify.com", false),
            ("https://atlify.com.example.org", false),
            ("https://other.example.org", false),
        ] {
            let url = raw.parse::<RelayUrl>().unwrap();
            let mode = build_relay_mode(&RelayPolicy::Custom(vec![url.clone()]), Some("test"));
            let RelayMode::Custom(map) = mode else {
                panic!("missing custom map")
            };
            assert_eq!(map.get(&url).unwrap().auth_token.is_some(), allowed);
        }
    }

    #[test]
    fn parse_custom_urls_rejects_bad_scheme() {
        let err = parse_custom_relay_urls("ftp://example.com").unwrap_err();
        assert!(matches!(err, NetError::InvalidScheme(_)));
    }

    #[test]
    fn secret_key_roundtrips_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let k1 = load_or_create_secret_key(&path).unwrap();
        let k2 = load_or_create_secret_key(&path).unwrap();
        assert_eq!(k1.public(), k2.public());
        let id = atlify_identity::IdentityKeypair::load_or_create(&path).unwrap();
        assert_eq!(k1.public().as_bytes(), &id.public_key_bytes());
    }
}
