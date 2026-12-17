use std::fmt::Display;

use serde::Deserialize;
use serde::Serialize;

use crate::application::loops::sync_loop::sync_progress::SyncProgress;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, Eq, PartialEq)]
#[cfg_attr(feature = "mock-rpc", derive(strum::EnumCount))]
pub enum SyncStatus {
    #[default]
    Unknown,
    Syncing(SyncProgress),
    Synced,
}

impl Display for SyncStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncStatus::Unknown => write!(f, "unknown"),
            SyncStatus::Syncing(status) => write!(f, "{status}"),
            SyncStatus::Synced => write!(f, "synced"),
        }
    }
}

#[cfg(feature = "mock-rpc")]
impl rand::distr::Distribution<SyncStatus> for rand::distr::StandardUniform {
    fn sample<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> SyncStatus {
        use rand::RngExt;
        match rng.random_range(0usize..<SyncStatus as strum::EnumCount>::COUNT) {
            0 => SyncStatus::Unknown,
            1 => SyncStatus::Syncing(rng.random()),
            2 => SyncStatus::Synced,
            _ => unreachable!(),
        }
    }
}
