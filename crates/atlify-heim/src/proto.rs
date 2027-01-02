// Postcard variant order is wire ABI. Verified against the released Heim daemon.
//! Wire protocol for `/atlify/heim/replica/1` (RFC-0004).

use serde::{Deserialize, Serialize};

/// Canonical Iroh ALPN for Heim blind encrypted replication.
pub const REPLICA_ALPN: &[u8] = b"/atlify/heim/replica/1";

/// Maximum framed RPC payload size (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeRef {
    pub local_seq: u64,
    pub envelope_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaRequest {
    PutEnvelope {
        app: String,
        namespace: String,
        envelope_hash: [u8; 32],
        ciphertext: Vec<u8>,
    },
    ListSince {
        app: String,
        namespace: String,
        after_seq: u64,
        limit: u32,
    },
    GetEnvelope {
        app: String,
        namespace: String,
        envelope_hash: [u8; 32],
    },
    PutBlob {
        app: String,
        data: Vec<u8>,
    },
    HasBlob {
        hash: [u8; 32],
    },
    GetBlob {
        hash: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaResponse {
    Stored { local_seq: u64 },
    EnvelopeList { entries: Vec<EnvelopeRef> },
    Envelope { ciphertext: Option<Vec<u8>> },
    BlobStored { hash: [u8; 32] },
    BlobPresent { present: bool },
    Blob { data: Option<Vec<u8>> },
    Error { message: String },
}
