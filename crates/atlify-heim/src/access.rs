//! Wire format for Heim device enrollment.
use serde::{Deserialize, Serialize};
pub const ACCESS: &[u8] = b"/atlify/heim/access/1";
pub const SCOPED: &[u8] = b"/atlify/heim/replica/2";
pub const WINDOW: u64 = 300_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub endpoint: String,
    pub app: String,
    pub scope: String,
    pub write: bool,
    pub fresh: bool,
    pub parcel: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
pub enum Operation {
    Claim {
        token: String,
        group: String,
        grants: Vec<Grant>,
    },
    Approve {
        group: String,
        expires: u64,
        grants: Vec<Grant>,
    },
    Enroll {
        group: String,
        expires: u64,
        phone: bool,
        grants: Vec<Grant>,
    },
    Health,
    Link {
        group: String,
        expires: u64,
        app: String,
        endpoint: String,
        scope: String,
    },
    Roster {
        after: String,
    },
    Protect {
        recovery: String,
        primary: String,
    },
    Restore {
        owner: String,
        primary: String,
        group: String,
    },
    CheckOwner {
        primary: String,
    },
    Collect,
    Confirm,
    Revoke {
        group: String,
    },
}
#[derive(Serialize, Deserialize, PartialEq, Debug)]
pub enum Reply {
    Ok,
    Health {
        used: u64,
        quota: u64,
        records: u64,
        recovery: bool,
    },
    Waiting,
    Devices(Vec<(String, String)>),
    Parcel(Vec<u8>),
    Denied,
}
