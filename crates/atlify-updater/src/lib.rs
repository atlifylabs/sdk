//! Privacy-respecting, minisign-verified desktop updater wrapper anchored on `releases.atlify.com` (RFC-0003).

use std::path::PathBuf;

use gpui_kit::{AppContext as _, Context, Entity};
pub use gpui_updater::{
    EngineConfig, ErrorKind, StaticManifestSource, UpdateStatus, Updater, Verification, Version,
    VersionBinding,
};

/// Minimum 24 hours between background update checks.
pub const AUTO_CHECK_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;

/// Default maximum download size allowed for a desktop release artifact (256 MiB).
pub const DEFAULT_MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

/// Configuration describing a single Atlify desktop app's signed update channel.
#[derive(Debug, Clone)]
pub struct AppUpdateConfig {
    pub app_slug: String,
    pub app_id: String,
    pub channel: String,
    pub current_version: String,
    pub minisign_public_key: String,
    pub manifest_url: String,
    pub releases_url: String,
    pub max_download_bytes: u64,
}

impl AppUpdateConfig {
    /// Creates an RFC-0003 compliant configuration anchored to `releases.atlify.com/<slug>/latest.json`.
    pub fn for_atlify_app(
        app_slug: impl Into<String>,
        app_id: impl Into<String>,
        current_version: impl Into<String>,
        minisign_public_key: impl Into<String>,
    ) -> Self {
        let slug = app_slug.into();
        Self {
            manifest_url: format!("https://releases.atlify.com/{slug}/latest.json"),
            releases_url: format!("https://releases.atlify.com/{slug}"),
            app_slug: slug,
            app_id: app_id.into(),
            channel: "stable".to_owned(),
            current_version: current_version.into(),
            minisign_public_key: minisign_public_key.into(),
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
        }
    }
}

/// Whether this build is permitted to self-update in place.
/// Disabled in debug builds and when compiled without `--features self-update`.
pub fn can_self_update() -> bool {
    cfg!(all(not(debug_assertions), feature = "self-update"))
}

pub fn target_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    }
}

pub fn target_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

pub fn target_format() -> &'static str {
    match std::env::consts::OS {
        "macos" => "dmg",
        "windows" => "exe",
        _ => "tar.gz",
    }
}

/// Constructs a GPUI `Entity<Updater>` backed by an Atlify signed static manifest.
pub fn build_updater<T: 'static>(
    cfg: &AppUpdateConfig,
    data_dir: PathBuf,
    cx: &mut Context<T>,
) -> Entity<Updater> {
    let current = Version::parse(&cfg.current_version).unwrap_or_else(|_| Version::new(0, 1, 0));

    let source = StaticManifestSource::new(&cfg.manifest_url)
        .app_id(&cfg.app_id)
        .channel(&cfg.channel)
        .minisign_public_key(&cfg.minisign_public_key)
        .os(target_os())
        .arch(target_arch())
        .format(target_format());

    let engine = EngineConfig::new(current)
        .minisign_public_key(&cfg.minisign_public_key)
        .verification(Verification::Strict)
        .version_binding(VersionBinding::Required)
        .max_download_size(cfg.max_download_bytes)
        .download_dir(data_dir.join("updates"));

    cx.new(|cx| Updater::new(source, engine, cx))
}

/// Returns true when a background update check is due (at most once per 24 hours).
pub fn should_auto_check(last_check_ms: i64, now_ms: i64) -> bool {
    if last_check_ms <= 0 {
        return true;
    }
    now_ms.saturating_sub(last_check_ms) >= AUTO_CHECK_INTERVAL_MS
}

/// True when an error means the install is read-only or managed by a package manager.
pub fn requires_manual_download(status: &UpdateStatus) -> bool {
    matches!(
        status,
        UpdateStatus::Errored(err)
            if matches!(
                err.kind(),
                ErrorKind::Location | ErrorKind::Permission | ErrorKind::Unsupported
            )
    )
}

/// Returns download completion percentage (`0..=100`) when total byte length is known.
pub fn progress_percent(downloaded: u64, total: Option<u64>) -> Option<u64> {
    total
        .filter(|t| *t > 0)
        .map(|tot| (downloaded.saturating_mul(100) / tot).min(100))
}

/// Concise, user-friendly status summary for Settings -> Updates rows.
pub fn status_summary(status: &UpdateStatus, current_ver: &str) -> String {
    match status {
        UpdateStatus::Idle | UpdateStatus::Checking => format!("v{current_ver}"),
        UpdateStatus::UpToDate => format!("v{current_ver} · Up to date"),
        UpdateStatus::Available(v) => format!("v{v} available"),
        UpdateStatus::Downloading { downloaded, total } => match total {
            Some(tot) if *tot > 0 => {
                let pct = ((*downloaded).saturating_mul(100) / *tot).min(100);
                let dl_mb = *downloaded as f64 / (1024.0 * 1024.0);
                let tot_mb = *tot as f64 / (1024.0 * 1024.0);
                format!("Downloading… {pct}% ({dl_mb:.1} / {tot_mb:.1} MB)")
            }
            _ => {
                let dl_mb = *downloaded as f64 / (1024.0 * 1024.0);
                format!("Downloading… {dl_mb:.1} MB")
            }
        },
        UpdateStatus::Installing => "Verifying signature & installing…".to_owned(),
        UpdateStatus::Staged(v) => format!("v{v} ready — restart to finish"),
        UpdateStatus::Errored(err) => match err.kind() {
            ErrorKind::Location | ErrorKind::Permission | ErrorKind::Unsupported => {
                "Install manually from releases".to_owned()
            }
            ErrorKind::Verification => "Signature verification failed".to_owned(),
            ErrorKind::Network if err.message().contains("404") => {
                "No update manifest published yet".to_owned()
            }
            ErrorKind::Network => "Could not reach update server".to_owned(),
            ErrorKind::Metadata => "No update manifest published yet".to_owned(),
            _ => err.message().to_owned(),
        },
        _ => format!("v{current_ver}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_releases_atlify_com() {
        let cfg = AppUpdateConfig::for_atlify_app("skriv", "com.atlify.skriv", "0.2.0", "RWTest");
        assert_eq!(
            cfg.manifest_url,
            "https://releases.atlify.com/skriv/latest.json"
        );
        assert_eq!(cfg.releases_url, "https://releases.atlify.com/skriv");
    }

    #[test]
    fn auto_check_respects_24h_interval() {
        assert!(should_auto_check(0, 1000));
        assert!(!should_auto_check(1000, 1000 + AUTO_CHECK_INTERVAL_MS - 1));
        assert!(should_auto_check(1000, 1000 + AUTO_CHECK_INTERVAL_MS));
    }

    #[test]
    fn progress_percent_clamps() {
        assert_eq!(progress_percent(50, Some(200)), Some(25));
        assert_eq!(progress_percent(300, Some(200)), Some(100));
        assert_eq!(progress_percent(50, None), None);
    }
}
