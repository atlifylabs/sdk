//! Shared BoltFFI helpers for Android JNI and iOS XCFramework bridges.

use std::sync::OnceLock;

use thiserror::Error;
use tokio::runtime::{Builder, Runtime};

/// Standardized FFI error envelope safe to surface across Kotlin and Swift boundaries.
#[derive(Debug, Clone, Error)]
pub enum FfiError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("not initialized: {0}")]
    NotInitialized(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("crypto/auth error: {0}")]
    Auth(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Returns a shared multi-threaded Tokio runtime suitable for embedded mobile FFI bridges.
pub fn shared_runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("atlify-ffi")
            .build()
            .expect("failed to build shared Atlify FFI Tokio runtime")
    })
}

/// Redact relay credentials and the ticket formats used by Lytt, Heim, Skriv and Tavle.
/// Match inside structured fields while preserving surrounding quotes and whitespace.
pub fn redact_sensitive(input: &str) -> String {
    static SECRET: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:atlify1?_|ab1_|skriv-pair:)[A-Za-z0-9_-]+").unwrap()
    });
    SECRET.replace_all(input, "[REDACTED]").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_tickets() {
        let line = concat!(
            "connect token=ok ",
            "atlify_skriv_",
            "0123456789abcdef",
            " ticket atlify1_abcXYZ done"
        );
        assert_eq!(
            redact_sensitive(line),
            "connect token=ok [REDACTED] ticket [REDACTED] done"
        );
    }

    #[test]
    fn redacts_structured_and_legacy_fields() {
        let log = "🔒 token=atlify_test-key,\t\"invite\":\"ab1_m-N\"\n(skriv-pair:abc23) ?t=atlify1_a_B&ok";
        let expected =
            "🔒 token=[REDACTED],\t\"invite\":\"[REDACTED]\"\n([REDACTED]) ?t=[REDACTED]&ok";
        assert_eq!(redact_sensitive(log), expected);
        assert_eq!(redact_sensitive(expected), expected);
    }

    #[test]
    fn shared_runtime_executes_async_work() {
        let v = shared_runtime().block_on(async { 40 + 2 });
        assert_eq!(v, 42);
    }
}
