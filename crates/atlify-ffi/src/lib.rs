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

/// Redacts Atlify relay tokens and ticket secrets from diagnostic log lines so mobile logs
/// (logcat / os_log) never expose secrets.
pub fn redact_sensitive(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for word in input.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim();
        let trailing = &word[trimmed.len()..];
        if trimmed.starts_with("atlify_") || trimmed.starts_with("atlify1_") {
            out.push_str("[REDACTED]");
            out.push_str(trailing);
        } else {
            out.push_str(word);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_tickets() {
        let line = concat!("connect token=ok ", "atlify_skriv_", "0123456789abcdef", " ticket atlify1_abcXYZ done");
        assert_eq!(
            redact_sensitive(line),
            "connect token=ok [REDACTED] ticket [REDACTED] done"
        );
    }

    #[test]
    fn shared_runtime_executes_async_work() {
        let v = shared_runtime().block_on(async { 40 + 2 });
        assert_eq!(v, 42);
    }
}
