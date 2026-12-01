//! Auto-upgrade system with ML-DSA signature verification.
//!
//! This module handles:
//! - Reading the release manifest from the release origins (see `sources`)
//! - Verifying archives against the manifest and ML-DSA-65 signatures
//! - Replacing the running binary with rollback support
//! - Staged rollout to prevent mass network restarts
//! - Auto-apply: download, verify, extract, replace, restart

mod apply;
mod binary_cache;
mod cache_dir;
mod manifest;
mod monitor;
mod release_cache;
mod rollout;
mod signature;
mod sources;
#[cfg(test)]
mod test_http;
pub(crate) mod traffic;

pub use apply::{AutoApplyUpgrader, RESTART_EXIT_CODE};
pub use binary_cache::BinaryCache;
pub use cache_dir::upgrade_cache_dir;
pub use manifest::{PlatformEntry, ReleaseManifest};
pub use monitor::UpgradeMonitor;
pub use release_cache::ReleaseCache;
pub use rollout::StagedRollout;
pub use signature::{
    verify_binary_signature, verify_binary_signature_with_key, verify_from_file,
    verify_from_file_with_key, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, SIGNING_CONTEXT,
};

use semver::Version;

/// Information about an available upgrade, taken from the release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeInfo {
    /// The new version.
    pub version: Version,
    /// Key of the release archive, relative to a release origin's root.
    pub archive_key: String,
    /// Key of the archive's detached ML-DSA-65 signature.
    pub signature_key: String,
    /// Lowercase hex SHA-256 of the archive.
    pub sha256: String,
    /// Archive size in bytes.
    pub size: u64,
}

/// Result of an upgrade operation.
#[derive(Debug)]
pub enum UpgradeResult {
    /// Upgrade was successful and the process should exit to complete the restart.
    Success {
        /// The new version.
        version: Version,
        /// Exit code to use when terminating the process.
        /// The caller should trigger graceful shutdown, then exit with this code.
        exit_code: i32,
    },
    /// Upgrade failed, rolled back.
    RolledBack {
        /// Error that caused the rollback.
        reason: String,
    },
    /// No upgrade available.
    NoUpgrade,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_upgrade_info() {
        let info = UpgradeInfo {
            version: Version::new(1, 2, 3),
            archive_key: "ant-node/1.2.3/ant-node-cli-linux-x64.tar.gz".to_string(),
            signature_key: "ant-node/1.2.3/ant-node-cli-linux-x64.tar.gz.sig".to_string(),
            sha256: "ab".repeat(32),
            size: 42,
        };

        assert_eq!(info.version, Version::new(1, 2, 3));
        assert_eq!(info.signature_key, format!("{}.sig", info.archive_key));
    }

    #[test]
    fn test_upgrade_result_variants() {
        let success = UpgradeResult::Success {
            version: Version::new(1, 0, 0),
            exit_code: 0,
        };
        assert!(matches!(success, UpgradeResult::Success { .. }));

        let rolled_back = UpgradeResult::RolledBack {
            reason: "Test failure".to_string(),
        };
        assert!(matches!(rolled_back, UpgradeResult::RolledBack { .. }));

        let no_upgrade = UpgradeResult::NoUpgrade;
        assert!(matches!(no_upgrade, UpgradeResult::NoUpgrade));
    }
}
