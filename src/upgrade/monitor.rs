//! Release monitor for auto-upgrades.
//!
//! This module provides functionality to:
//! - Read the release manifest from the release origins, primary first
//! - Filter releases by channel (stable/beta)
//! - Pick this platform's archive from the manifest
//! - Detect available upgrades
//! - Staged rollout with deterministic delays

use crate::config::UpgradeChannel;
use crate::error::{Error, Result};
use crate::logging::{debug, info, warn};
use crate::upgrade::manifest::{self, ReleaseManifest, MAX_MANIFEST_BYTES};
use crate::upgrade::release_cache::ReleaseCache;
use crate::upgrade::rollout::StagedRollout;
use crate::upgrade::sources;
use crate::upgrade::traffic::UpgradeFetch;
use crate::upgrade::UpgradeInfo;
use semver::Version;
use std::time::{Duration, Instant};

/// Monitors the release origins for new versions.
pub struct UpgradeMonitor {
    /// Release channel to track.
    channel: UpgradeChannel,
    /// How often to check for updates.
    check_interval: Duration,
    /// Current version.
    current_version: Version,
    /// HTTP client for manifest requests.
    client: reqwest::Client,
    /// Release origins, primary first.
    sources: Vec<String>,
    /// Manifest platform name of this build, or `None` if nothing is
    /// published for it.
    platform: Option<&'static str>,
    /// Staged rollout calculator (optional).
    staged_rollout: Option<StagedRollout>,
    /// Disk cache for release manifests (shared across instances).
    release_cache: Option<ReleaseCache>,
    /// When the current pending upgrade was first detected.
    pending_upgrade_detected: Option<Instant>,
    /// The version of the pending upgrade (for tracking rollout state).
    pending_upgrade_version: Option<Version>,
}

impl UpgradeMonitor {
    /// Create a new upgrade monitor reading the compiled-in release origins.
    ///
    /// # Arguments
    ///
    /// * `channel` - Release channel to track (Stable or Beta)
    /// * `check_interval_hours` - How often to check for updates
    #[must_use]
    pub fn new(channel: UpgradeChannel, check_interval_hours: u64) -> Self {
        let current_version =
            Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or_else(|_| Version::new(0, 0, 0));
        let platform = manifest::current_platform();
        if platform.is_none() {
            manifest::log_unsupported_platform_once();
        }
        Self::build(
            channel,
            check_interval_hours,
            current_version,
            sources::default_sources(),
            platform,
        )
    }

    fn build(
        channel: UpgradeChannel,
        check_interval_hours: u64,
        current_version: Version,
        sources: Vec<String>,
        platform: Option<&'static str>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .user_agent(concat!("ant-node/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|e| {
                warn!("Failed to build reqwest client for upgrades: {e}");
                reqwest::Client::new()
            });

        Self {
            channel,
            check_interval: Duration::from_secs(check_interval_hours * 3600),
            current_version,
            client,
            sources,
            platform,
            staged_rollout: None,
            release_cache: None,
            pending_upgrade_detected: None,
            pending_upgrade_version: None,
        }
    }

    /// Configure a shared disk cache for release manifests.
    ///
    /// When set, `check_for_updates` will consult the cache before fetching
    /// the manifest. Fresh results are written back so that other nodes on
    /// the same machine can reuse them.
    #[must_use]
    pub fn with_release_cache(mut self, cache: ReleaseCache) -> Self {
        self.release_cache = Some(cache);
        self
    }

    /// Configure staged rollout for this monitor.
    ///
    /// # Arguments
    ///
    /// * `node_id` - The node's unique identifier for deterministic delay calculation
    /// * `max_delay_hours` - Maximum rollout window (0 to disable)
    #[must_use]
    pub fn with_staged_rollout(mut self, node_id: &[u8], max_delay_hours: u64) -> Self {
        if max_delay_hours > 0 {
            self.staged_rollout = Some(StagedRollout::new(node_id, max_delay_hours));
            info!("Staged rollout enabled: {} hour window", max_delay_hours);
        }
        self
    }

    /// Create a monitor with a custom current version (for testing).
    #[cfg(test)]
    #[must_use]
    pub fn with_version(
        channel: UpgradeChannel,
        check_interval_hours: u64,
        current_version: Version,
    ) -> Self {
        Self::build(
            channel,
            check_interval_hours,
            current_version,
            sources::default_sources(),
            manifest::current_platform(),
        )
    }

    /// Create a monitor that reads `sources` as if it ran on `platform`
    /// (for testing).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_sources(
        channel: UpgradeChannel,
        current_version: Version,
        sources: Vec<String>,
        platform: Option<&'static str>,
    ) -> Self {
        Self::build(channel, 1, current_version, sources, platform)
    }

    /// Get the check interval.
    #[must_use]
    pub fn check_interval(&self) -> Duration {
        self.check_interval
    }

    /// Get the current version.
    #[must_use]
    pub fn current_version(&self) -> &Version {
        &self.current_version
    }

    /// Check if version matches the configured channel.
    ///
    /// - Stable: only final releases, i.e. no pre-release component at all.
    /// - Beta: final releases, plus pre-releases whose first identifier is exactly `beta`
    ///   (`0.17.0-beta.1`, `0.17.0-beta`).
    ///
    /// Every other pre-release suffix, `-rc.*` included, is rejected on both channels.
    #[must_use]
    pub fn version_matches_channel(&self, version: &Version) -> bool {
        version_matches_channel(version, self.channel)
    }

    /// Check the release manifests for available updates.
    ///
    /// This method only checks for available updates, it does not respect
    /// staged rollout delays. Use [`Self::check_for_ready_upgrade`] for staged rollout
    /// aware upgrade checking.
    ///
    /// # Errors
    ///
    /// Returns an error if a manifest cannot be fetched from any source.
    pub async fn check_for_updates(&self) -> Result<Option<UpgradeInfo>> {
        let manifest_keys = sources::manifest_keys(self.channel);

        // Try the shared disk cache first (lock-free fast path)
        if let Some(ref cache) = self.release_cache {
            if let Some(cached) = cache.read_if_valid(&manifest_keys, self.platform) {
                info!("Using cached release info ({} manifests)", cached.len());
                return Ok(self.select(&cached));
            }

            // Cache stale/missing — acquire lock and re-check so only one
            // node actually fetches the manifest while the rest wait.
            let cache_clone = cache.clone();
            let keys_clone = manifest_keys.clone();
            let platform = self.platform;
            let (lock_guard, rechecked) = tokio::task::spawn_blocking(move || {
                cache_clone.lock_and_recheck(&keys_clone, platform)
            })
            .await
            .map_err(|e| Error::Upgrade(format!("Cache lock task failed: {e}")))??;

            if let Some(cached) = rechecked {
                info!(
                    "Using cached release info after lock ({} manifests)",
                    cached.len()
                );
                return Ok(self.select(&cached));
            }

            info!("No valid cache under lock, fetching release manifest");

            // Fetch while holding the lock
            let (manifests, bodies) = self.fetch_manifests(&manifest_keys).await?;

            // Write the fetched bodies, with every platform's entry, under
            // the lock for other nodes
            if let Err(e) = cache.write_under_lock(lock_guard, &manifest_keys, &bodies) {
                warn!("Failed to write release cache: {e}");
            }

            return Ok(self.select(&manifests));
        }

        // No cache configured — fetch directly
        let (manifests, _) = self.fetch_manifests(&manifest_keys).await?;
        Ok(self.select(&manifests))
    }

    /// Check for available updates with staged rollout awareness.
    ///
    /// This method:
    /// 1. Checks the release manifests for available updates
    /// 2. If staged rollout is enabled and an upgrade is found:
    ///    - Starts tracking the upgrade detection time
    ///    - Returns `None` until the calculated delay has passed
    ///    - Returns the upgrade info once the node is ready to apply it
    ///
    /// # Errors
    ///
    /// Returns an error if a manifest cannot be fetched from any source.
    pub async fn check_for_ready_upgrade(&mut self) -> Result<Option<UpgradeInfo>> {
        let upgrade_info = self.check_for_updates().await?;

        let Some(info) = upgrade_info else {
            // No upgrade available - reset tracking state
            self.pending_upgrade_detected = None;
            self.pending_upgrade_version = None;
            return Ok(None);
        };

        // If staged rollout is not enabled, return immediately
        let Some(ref rollout) = self.staged_rollout else {
            let restart_time = chrono::Utc::now();
            info!(
                "Node will stop/restart for upgrade at {}",
                restart_time.to_rfc3339()
            );
            return Ok(Some(info));
        };

        // Check if this is a new version or we're still tracking the same one
        let is_new_version = self
            .pending_upgrade_version
            .as_ref()
            .is_none_or(|v| *v != info.version);

        if is_new_version {
            // New version detected - start rollout timer
            self.pending_upgrade_detected = Some(Instant::now());
            self.pending_upgrade_version = Some(info.version.clone());

            let delay = rollout.calculate_delay_for_version(&info.version);
            let restart_time = chrono::Utc::now()
                + chrono::Duration::from_std(delay).unwrap_or_else(|_| chrono::Duration::hours(1));
            info!(
                new_version = %info.version,
                delay_hours = delay.as_secs() / 3600,
                delay_minutes = (delay.as_secs() % 3600) / 60,
                "New version detected, staged rollout delay calculated"
            );
            info!(
                "Node will stop/restart for upgrade at {}",
                restart_time.to_rfc3339()
            );
        }

        // Calculate if we're past the rollout delay
        let Some(detected_at) = self.pending_upgrade_detected else {
            // Should not happen, but handle gracefully
            warn!("Pending upgrade detected but no timestamp recorded");
            return Ok(Some(info));
        };

        let delay = rollout.calculate_delay_for_version(&info.version);
        let elapsed = detected_at.elapsed();

        if elapsed >= delay {
            info!(
                version = %info.version,
                "Staged rollout delay elapsed, ready to upgrade"
            );
            Ok(Some(info))
        } else {
            let remaining = delay.saturating_sub(elapsed);
            debug!(
                "Staged rollout: {}h {}m remaining before upgrade to {}",
                remaining.as_secs() / 3600,
                (remaining.as_secs() % 3600) / 60,
                info.version
            );
            Ok(None)
        }
    }

    /// Run the ADR-0010 selection over `manifests` for this node.
    fn select(&self, manifests: &[ReleaseManifest]) -> Option<UpgradeInfo> {
        select_upgrade_from_manifests(
            manifests,
            &self.current_version,
            self.channel,
            self.pending_upgrade_version.as_ref(),
        )
    }

    /// Fetch and validate every manifest key, each from the first source
    /// that serves an acceptable copy.
    ///
    /// Returns the manifests parsed for this node's platform, and alongside
    /// them each body as fetched, which is what the shared cache stores.
    async fn fetch_manifests(
        &self,
        manifest_keys: &[String],
    ) -> Result<(Vec<ReleaseManifest>, Vec<String>)> {
        let mut manifests = Vec::with_capacity(manifest_keys.len());
        let mut bodies = Vec::with_capacity(manifest_keys.len());
        for key in manifest_keys {
            debug!("Checking for updates: {key}");
            let platform = self.platform;
            let manifest = sources::fetch_from_sources(
                &self.client,
                &self.sources,
                key,
                UpgradeFetch::Manifest,
                MAX_MANIFEST_BYTES,
                |body| {
                    let manifest = manifest::parse_manifest(body, platform)?;
                    // A body that parsed as JSON is valid UTF-8.
                    let text = String::from_utf8(body.to_vec())
                        .map_err(|e| format!("manifest is not UTF-8: {e}"))?;
                    Ok((manifest, text))
                },
            )
            .await
            .map_err(|reasons| {
                Error::Network(format!(
                    "Release manifest unavailable from all sources: {}",
                    reasons.join("; ")
                ))
            })?;
            manifests.push(manifest.0);
            bodies.push(manifest.1);
        }
        Ok((manifests, bodies))
    }

    /// Get the remaining time until this node should upgrade.
    ///
    /// Returns `None` if no upgrade is pending or staged rollout is disabled.
    #[must_use]
    pub fn time_until_upgrade(&self) -> Option<Duration> {
        let rollout = self.staged_rollout.as_ref()?;
        let version = self.pending_upgrade_version.as_ref()?;
        let detected_at = self.pending_upgrade_detected?;

        let delay = rollout.calculate_delay_for_version(version);
        let elapsed = detected_at.elapsed();

        if elapsed >= delay {
            Some(Duration::ZERO)
        } else {
            Some(delay.saturating_sub(elapsed))
        }
    }

    /// Check if staged rollout is enabled.
    #[must_use]
    pub fn has_staged_rollout(&self) -> bool {
        self.staged_rollout.is_some()
    }

    /// Get the pending upgrade version, if any.
    #[must_use]
    pub fn pending_version(&self) -> Option<&Version> {
        self.pending_upgrade_version.as_ref()
    }
}

/// Check whether a version is eligible for the given upgrade channel.
///
/// - Stable: only final releases, i.e. no pre-release component at all.
/// - Beta: final releases, plus pre-releases whose first identifier is exactly `beta`
///   (`0.17.0-beta.1`, `0.17.0-beta`).
///
/// Every other pre-release suffix is rejected on both channels. In particular `-rc.*`
/// is not a beta candidate: release candidates are published before the release gates
/// have given a verdict, and semver ranks `-rc` above `-beta`, so accepting them would
/// pull beta nodes off their soak build and onto un-gated code.
#[must_use]
fn version_matches_channel(version: &Version, channel: UpgradeChannel) -> bool {
    if version.pre.is_empty() {
        return true;
    }

    match channel {
        UpgradeChannel::Stable => false,
        UpgradeChannel::Beta => is_beta_prerelease(version),
    }
}

/// Whether a version's pre-release component marks it as a beta build.
///
/// Matches on the exact first identifier, so `0.17.0-beta.1` and `0.17.0-beta` qualify while
/// `0.17.0-betax.1` does not.
#[must_use]
fn is_beta_prerelease(version: &Version) -> bool {
    version.pre.as_str().split('.').next() == Some("beta")
}

/// Whether upgrading to `candidate` would only trade a beta build for its own promotion.
///
/// Promoting `X.Y.Z-beta.N` to the final `X.Y.Z` re-tags the same code, so a node already running
/// that beta would swap its binary and restart for no behavioural change. Semver ranks the final
/// above the pre-release, so without this the hop would happen on every release train, to every
/// beta node.
///
/// Only the matching final is skipped. A genuinely newer final — `0.19.0` while running
/// `0.18.0-beta.1` — is still taken, so a node does not stagnate if the beta line stalls.
///
/// `current` is the build the node is *committed to*, which during a staged rollout is the target
/// it has already selected rather than the one it is still running. Without that, a node part-way
/// through its rollout delay for `0.19.0-beta.1` would compare `0.19.0` against the older
/// `0.18.0-beta.1`, find the cores differ, and take the final instead — so whether a node kept its
/// beta identity would depend on where its rollout jitter fell.
///
/// Beta channel only: a node running a beta build while configured for `stable` should land on the
/// final, since that is its route back to the stable line.
#[must_use]
fn is_redundant_beta_promotion(
    candidate: &Version,
    current: &Version,
    channel: UpgradeChannel,
) -> bool {
    channel == UpgradeChannel::Beta
        && candidate.pre.is_empty()
        && is_beta_prerelease(current)
        && (candidate.major, candidate.minor, candidate.patch)
            == (current.major, current.minor, current.patch)
}

/// Select the most appropriate upgrade from a list of release manifests.
///
/// Only versions eligible for the channel are considered, and a beta node skips the promotion of
/// the build it is committed to; see `version_matches_channel` and `is_redundant_beta_promotion`.
///
/// Returns the newest version that matches the channel and has an entry for this platform.
fn select_upgrade_from_manifests(
    manifests: &[ReleaseManifest],
    current_version: &Version,
    channel: UpgradeChannel,
    pending_version: Option<&Version>,
) -> Option<UpgradeInfo> {
    // The build this node is committed to: the staged-rollout target it has already selected if
    // there is one, otherwise whatever it is running. Only the redundancy check uses this — the
    // "is it newer" guard stays on the running version, so a withdrawn pending release cannot
    // strand the node above everything still published.
    let committed_version = pending_version.unwrap_or(current_version);
    let mut best: Option<UpgradeInfo> = None;

    for manifest in manifests {
        let version = &manifest.version;

        if *version <= *current_version {
            continue;
        }

        if !version_matches_channel(version, channel) {
            continue;
        }

        if is_redundant_beta_promotion(version, committed_version, channel) {
            debug!("Skipping {version}: promotion of the beta already running");
            continue;
        }

        let Some(entry) = manifest.platform.as_ref() else {
            debug!("Skipping {version}: no build for this platform");
            continue;
        };

        let should_replace = best.as_ref().is_none_or(|b| *version > b.version);

        if should_replace {
            best = Some(UpgradeInfo {
                version: version.clone(),
                archive_key: entry.key.clone(),
                signature_key: entry.signature_key.clone(),
                sha256: entry.sha256.clone(),
                size: entry.size,
            });
        }
    }

    best
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::upgrade::manifest::tests::{manifest_json, SHA};
    use crate::upgrade::manifest::PlatformEntry;
    use crate::upgrade::test_http::{refused_base, TestServer};

    const KEY: &str = "ant-node/manifest.json";

    /// Test 1: Version comparison - newer available
    #[test]
    fn test_version_newer_available() {
        let current = Version::new(1, 0, 0);
        let latest = Version::new(1, 1, 0);
        assert!(latest > current);
    }

    /// Test 2: Version comparison - same version
    #[test]
    fn test_version_same() {
        let current = Version::new(1, 0, 0);
        let latest = Version::new(1, 0, 0);
        assert!(latest <= current);
    }

    /// Test 3: Version comparison - older available (downgrade prevention)
    #[test]
    fn test_version_older_rejected() {
        let current = Version::new(1, 1, 0);
        let latest = Version::new(1, 0, 0);
        assert!(latest <= current);
    }

    /// Test 4: Pre-release handling
    #[test]
    fn test_prerelease_version() {
        let stable = Version::parse("1.0.0").unwrap();
        let beta = Version::parse("1.1.0-beta.1").unwrap();
        // Beta 1.1.0 considered newer than stable 1.0.0
        assert!(beta > stable);
    }

    /// Test 5: Channel filtering - stable only
    #[test]
    fn test_stable_channel_filters_beta() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Stable, 24);

        let beta_version = Version::parse("1.0.0-beta.1").unwrap();
        assert!(!monitor.version_matches_channel(&beta_version));

        let stable_version = Version::parse("1.0.0").unwrap();
        assert!(monitor.version_matches_channel(&stable_version));
    }

    /// Test 5b: Stable rejects release candidates too
    #[test]
    fn test_stable_channel_filters_rc() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Stable, 24);

        assert!(!monitor.version_matches_channel(&Version::parse("1.0.0-rc.1").unwrap()));
        assert!(monitor.version_matches_channel(&Version::parse("1.0.0").unwrap()));
    }

    /// Test 6: Channel filtering - beta includes beta
    #[test]
    fn test_beta_channel_accepts_beta() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Beta, 24);

        let beta_version = Version::parse("1.0.0-beta.1").unwrap();
        assert!(monitor.version_matches_channel(&beta_version));

        let stable_version = Version::parse("1.0.0").unwrap();
        assert!(monitor.version_matches_channel(&stable_version));
    }

    /// Test 6b: Beta rejects release candidates and any other pre-release suffix
    #[test]
    fn test_beta_channel_rejects_rc() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Beta, 24);

        assert!(!monitor.version_matches_channel(&Version::parse("1.0.0-rc.1").unwrap()));
        assert!(!monitor.version_matches_channel(&Version::parse("1.0.0-alpha.1").unwrap()));
        // Only an exact `beta` identifier qualifies, not a prefix match.
        assert!(!monitor.version_matches_channel(&Version::parse("1.0.0-betax.1").unwrap()));
        assert!(monitor.version_matches_channel(&Version::parse("1.0.0-beta").unwrap()));
    }

    /// Test 10: Monitor check interval
    #[test]
    fn test_check_interval() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Stable, 24);
        assert_eq!(monitor.check_interval(), Duration::from_hours(24));

        let monitor2 = UpgradeMonitor::new(UpgradeChannel::Stable, 6);
        assert_eq!(monitor2.check_interval(), Duration::from_hours(6));
    }

    /// Test 16: Current version getter
    #[test]
    fn test_monitor_current_version() {
        let monitor =
            UpgradeMonitor::with_version(UpgradeChannel::Stable, 24, Version::new(2, 3, 4));
        assert_eq!(*monitor.current_version(), Version::new(2, 3, 4));
    }

    /// The production monitor reads the two compiled-in origins, primary first.
    #[test]
    fn test_monitor_reads_the_compiled_in_sources() {
        let monitor = UpgradeMonitor::new(UpgradeChannel::Stable, 24);
        assert_eq!(monitor.sources, sources::default_sources());
    }

    // -- selection (ADR-0010) -------------------------------------------------

    /// A manifest fixture carrying a platform entry, so that
    /// `select_upgrade_from_manifests` does not skip it.
    fn manifest(version: &str) -> ReleaseManifest {
        ReleaseManifest {
            version: Version::parse(version).unwrap(),
            platform: Some(PlatformEntry {
                key: format!("ant-node/{version}/ant-node-cli-linux-x64.tar.gz"),
                size: 10,
                sha256: SHA.to_string(),
                signature_key: format!("ant-node/{version}/ant-node-cli-linux-x64.tar.gz.sig"),
            }),
        }
    }

    #[test]
    fn test_select_upgrade_newer_version() {
        let current = Version::new(1, 0, 0);
        let upgrade = select_upgrade_from_manifests(
            &[manifest("1.1.0")],
            &current,
            UpgradeChannel::Stable,
            None,
        )
        .unwrap();
        assert_eq!(upgrade.version, Version::new(1, 1, 0));
        assert_eq!(
            upgrade.archive_key,
            "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz"
        );
        assert_eq!(
            upgrade.signature_key,
            "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz.sig"
        );
        assert_eq!(upgrade.sha256, SHA);
        assert_eq!(upgrade.size, 10);
    }

    #[test]
    fn test_select_upgrade_same_or_older_version() {
        for current in ["1.0.0", "1.1.0"] {
            let current = Version::parse(current).unwrap();
            assert!(select_upgrade_from_manifests(
                &[manifest("1.0.0")],
                &current,
                UpgradeChannel::Stable,
                None
            )
            .is_none());
        }
    }

    #[test]
    fn test_select_upgrade_skips_manifest_without_this_platform() {
        let current = Version::new(1, 0, 0);
        let no_platform = ReleaseManifest {
            version: Version::new(1, 1, 0),
            platform: None,
        };
        assert!(select_upgrade_from_manifests(
            &[no_platform],
            &current,
            UpgradeChannel::Stable,
            None
        )
        .is_none());
    }

    #[test]
    fn test_select_upgrade_stable_ignores_prerelease() {
        let current = Version::new(1, 0, 0);
        let manifests = vec![manifest("1.1.0-beta.1"), manifest("1.1.0")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Stable, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::new(1, 1, 0));
        assert!(upgrade.archive_key.contains("/1.1.0/"));
    }

    /// Stable filters out a beta even when it is the only newer version.
    #[test]
    fn test_select_upgrade_stable_filters_lone_beta() {
        let current = Version::new(1, 0, 0);
        assert!(select_upgrade_from_manifests(
            &[manifest("1.1.0-beta.1")],
            &current,
            UpgradeChannel::Stable,
            None
        )
        .is_none());
    }

    #[test]
    fn test_select_upgrade_beta_accepts_prerelease_if_newest() {
        let current = Version::new(1, 0, 0);
        let manifests = vec![manifest("1.1.0"), manifest("1.2.0-beta.1")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("1.2.0-beta.1").unwrap());
        assert!(upgrade.archive_key.contains("beta"));
    }

    /// Mixed release list: stable takes the final, beta takes the beta, neither takes the rc.
    #[test]
    fn test_select_upgrade_never_picks_rc() {
        let current = Version::parse("0.15.0").unwrap();
        let manifests = vec![
            manifest("0.16.0"),
            manifest("0.17.0-beta.1"),
            manifest("0.17.0-rc.1"),
        ];

        let stable =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Stable, None)
                .unwrap();
        assert_eq!(stable.version, Version::parse("0.16.0").unwrap());

        let beta = select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
            .unwrap();
        assert_eq!(beta.version, Version::parse("0.17.0-beta.1").unwrap());
    }

    /// A beta node does not restart onto the promotion of the build it is already running:
    /// `0.18.0-beta.1` -> `0.18.0` re-tags the same code.
    #[test]
    fn test_select_upgrade_beta_skips_own_promotion() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.18.0")];

        assert!(
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .is_none(),
            "beta node should stay on 0.18.0-beta.1 when only its own promotion is published"
        );
    }

    /// A node part-way through its staged rollout for `0.19.0-beta.1` holds that target when the
    /// promoted `0.19.0` appears, instead of being retargeted onto the final.
    #[test]
    fn test_select_upgrade_beta_holds_pending_beta_against_its_promotion() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let pending = Version::parse("0.19.0-beta.1").unwrap();
        let manifests = vec![manifest("0.19.0-beta.1"), manifest("0.19.0")];

        let upgrade = select_upgrade_from_manifests(
            &manifests,
            &current,
            UpgradeChannel::Beta,
            Some(&pending),
        )
        .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.19.0-beta.1").unwrap());
    }

    /// Without a pending target the same release pair resolves to the final: the node is running
    /// `0.18.0-beta.1`, whose core differs from `0.19.0`, so nothing marks the final redundant.
    /// This is what makes threading the pending target through necessary.
    #[test]
    fn test_select_upgrade_beta_without_pending_takes_the_final() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.19.0-beta.1"), manifest("0.19.0")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.19.0").unwrap());
    }

    /// The skip is narrow: a genuinely newer final is still taken, so a beta node does not
    /// stagnate if the beta line stalls.
    #[test]
    fn test_select_upgrade_beta_takes_newer_final() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.18.0"), manifest("0.19.0")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.19.0").unwrap());
    }

    /// With its own promotion and a newer beta both published, the beta wins and the promotion is
    /// skipped rather than taken first.
    #[test]
    fn test_select_upgrade_beta_prefers_next_beta_over_own_promotion() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.18.0"), manifest("0.19.0-beta.1")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.19.0-beta.1").unwrap());
    }

    /// The skip is beta-channel only. A node running a beta build but configured for stable takes
    /// the final, since that is its route back onto the stable line.
    #[test]
    fn test_select_upgrade_stable_takes_promotion_of_running_beta() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.18.0")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Stable, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.18.0").unwrap());
    }

    /// A later beta of the same version is still an upgrade — the skip only covers finals.
    #[test]
    fn test_select_upgrade_beta_takes_later_beta_of_same_version() {
        let current = Version::parse("0.18.0-beta.1").unwrap();
        let manifests = vec![manifest("0.18.0-beta.2")];

        let upgrade =
            select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
                .unwrap();
        assert_eq!(upgrade.version, Version::parse("0.18.0-beta.2").unwrap());
    }

    /// Ship-and-promote on the same day: a node soaking `0.16.0-beta.1` sees both the promoted
    /// `0.16.0` and the next cut `0.17.0-beta.1`, and hops straight to the new beta.
    #[test]
    fn test_select_upgrade_beta_ship_and_promote_same_day() {
        let current = Version::parse("0.16.0-beta.1").unwrap();
        let manifests = vec![manifest("0.16.0"), manifest("0.17.0-beta.1")];

        let beta = select_upgrade_from_manifests(&manifests, &current, UpgradeChannel::Beta, None)
            .unwrap();
        assert_eq!(beta.version, Version::parse("0.17.0-beta.1").unwrap());
    }

    // -- fetching the manifest from the sources --------------------------------

    fn good_manifest() -> String {
        manifest_json(
            "1.1.0",
            "linux-x64",
            "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz",
            SHA,
        )
    }

    fn monitor_for(sources: Vec<String>) -> UpgradeMonitor {
        UpgradeMonitor::with_sources(
            UpgradeChannel::Stable,
            Version::new(1, 0, 0),
            sources,
            Some("linux-x64"),
        )
    }

    #[tokio::test]
    async fn manifest_primary_succeeds_and_fallback_is_not_contacted() {
        let primary = TestServer::start().await;
        let fallback = TestServer::start().await;
        primary.serve(KEY, good_manifest());
        fallback.serve(KEY, good_manifest());

        let info = monitor_for(vec![primary.base(), fallback.base()])
            .check_for_updates()
            .await
            .unwrap()
            .unwrap();

        assert_eq!(info.version, Version::new(1, 1, 0));
        assert_eq!(primary.hits(), 1);
        assert_eq!(fallback.hits(), 0, "the fallback must not be contacted");
    }

    /// How the primary answers in a fallback test. `None` means nothing listens on it.
    type PrimaryResponse = Option<(u16, Vec<u8>)>;

    /// Each way the primary can fail moves the check on to the fallback.
    #[tokio::test]
    async fn manifest_primary_fails_and_fallback_succeeds() {
        let mut schema_2: serde_json::Value = serde_json::from_str(&good_manifest()).unwrap();
        schema_2["schema_version"] = 2.into();
        let mut wrong_product: serde_json::Value = serde_json::from_str(&good_manifest()).unwrap();
        wrong_product["product"] = "ant-client".into();
        let mut oversize = good_manifest().into_bytes();
        oversize.resize(MAX_MANIFEST_BYTES + 1, b' ');
        let mut query_key: serde_json::Value = serde_json::from_str(&good_manifest()).unwrap();
        query_key["platforms"]["linux-x64"]["key"] =
            "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz?x=1".into();
        let mut encoded_sig_key: serde_json::Value =
            serde_json::from_str(&good_manifest()).unwrap();
        encoded_sig_key["platforms"]["linux-x64"]["signature_key"] =
            "ant-node/%2e%2e/evil.sig".into();

        let cases: Vec<(&str, PrimaryResponse)> = vec![
            ("connection error", None),
            ("404", Some((404, b"not found".to_vec()))),
            ("403", Some((403, b"AccessDenied".to_vec()))),
            ("invalid JSON", Some((200, b"{not json".to_vec()))),
            (
                "wrong product",
                Some((200, wrong_product.to_string().into_bytes())),
            ),
            (
                "schema_version 2",
                Some((200, schema_2.to_string().into_bytes())),
            ),
            ("body over 1 MiB", Some((200, oversize))),
            (
                "key with a query",
                Some((200, query_key.to_string().into_bytes())),
            ),
            (
                "signature_key with encoded traversal",
                Some((200, encoded_sig_key.to_string().into_bytes())),
            ),
        ];

        for (name, primary_response) in cases {
            let fallback = TestServer::start().await;
            fallback.serve(KEY, good_manifest());

            let server;
            let primary_base = match primary_response {
                None => refused_base().await,
                Some((status, body)) => {
                    server = TestServer::start().await;
                    server.respond(KEY, status, body);
                    server.base()
                }
            };

            let info = monitor_for(vec![primary_base, fallback.base()])
                .check_for_updates()
                .await
                .expect(name)
                .expect(name);
            assert_eq!(info.version, Version::new(1, 1, 0), "{name}");
            assert_eq!(fallback.hits(), 1, "{name}: fallback must be used");
        }
    }

    #[tokio::test]
    async fn manifest_both_sources_fail() {
        let primary = TestServer::start().await;
        let fallback = TestServer::start().await;
        fallback.respond(KEY, 403, "AccessDenied");

        let err = monitor_for(vec![primary.base(), fallback.base()])
            .check_for_updates()
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Network(_)), "{err:?}");
        let text = err.to_string();
        assert!(
            text.starts_with("network error: Release manifest unavailable from all sources: "),
            "{text}"
        );
        assert!(
            text.contains(&format!("{}: status 404", primary.base())),
            "{text}"
        );
        assert!(
            text.contains(&format!("{}: status 403", fallback.base())),
            "{text}"
        );
    }

    /// Nothing is written to the disk cache when the check fails.
    #[tokio::test]
    async fn manifest_failure_writes_nothing_to_the_cache() {
        let dir = tempfile::TempDir::new().unwrap();
        let primary = TestServer::start().await;
        let monitor = monitor_for(vec![primary.base()]).with_release_cache(ReleaseCache::new(
            dir.path().to_path_buf(),
            Duration::from_hours(1),
        ));

        assert!(monitor.check_for_updates().await.is_err());
        assert!(!dir.path().join("release-manifest.json").exists());
    }

    /// Two monitors built for different platforms share one cache directory, as an `x86_64` and
    /// an `aarch64` build can on one Mac. The second reads the cache the first wrote and still
    /// selects its own platform's archive.
    #[tokio::test]
    async fn monitors_for_two_platforms_sharing_a_cache_each_select_their_own_archive() {
        let dir = tempfile::TempDir::new().unwrap();
        let primary = TestServer::start().await;
        let mut body: serde_json::Value = serde_json::from_str(&good_manifest()).unwrap();
        body["platforms"]["macos-arm64"] = serde_json::json!({
            "key": "ant-node/1.1.0/ant-node-cli-macos-arm64.tar.gz",
            "size": 11,
            "sha256": SHA,
            "signature_key": "ant-node/1.1.0/ant-node-cli-macos-arm64.tar.gz.sig",
        });
        primary.serve(KEY, body.to_string());

        let monitor = |platform| {
            UpgradeMonitor::with_sources(
                UpgradeChannel::Stable,
                Version::new(1, 0, 0),
                vec![primary.base()],
                Some(platform),
            )
            .with_release_cache(ReleaseCache::new(
                dir.path().to_path_buf(),
                Duration::from_hours(1),
            ))
        };

        let x64 = monitor("linux-x64")
            .check_for_updates()
            .await
            .unwrap()
            .unwrap();
        let arm = monitor("macos-arm64")
            .check_for_updates()
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            primary.hits(),
            1,
            "the second monitor must read the shared cache"
        );
        assert_eq!(
            x64.archive_key,
            "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz"
        );
        assert_eq!(
            arm.archive_key,
            "ant-node/1.1.0/ant-node-cli-macos-arm64.tar.gz"
        );
        assert_eq!(arm.size, 11);
    }

    /// A fresh cache is used without contacting any source; a fetched manifest is cached.
    #[tokio::test]
    async fn manifest_is_cached_and_reused() {
        let dir = tempfile::TempDir::new().unwrap();
        let primary = TestServer::start().await;
        primary.serve(KEY, good_manifest());
        let cache = ReleaseCache::new(dir.path().to_path_buf(), Duration::from_hours(1));
        let monitor = monitor_for(vec![primary.base()]).with_release_cache(cache.clone());

        let first = monitor.check_for_updates().await.unwrap().unwrap();
        let second = monitor.check_for_updates().await.unwrap().unwrap();

        assert_eq!(first.version, second.version);
        assert_eq!(
            primary.hits(),
            1,
            "the second check must come from the cache"
        );
        assert!(cache
            .read_if_valid(&[KEY.to_string()], Some("linux-x64"))
            .is_some());
    }

    #[tokio::test]
    async fn manifest_without_this_platform_yields_no_upgrade_and_no_error() {
        let primary = TestServer::start().await;
        primary.serve(
            KEY,
            manifest_json("1.1.0", "windows-x64", "ant-node/1.1.0/a.zip", SHA),
        );

        let result = monitor_for(vec![primary.base()]).check_for_updates().await;
        assert!(matches!(result, Ok(None)), "{result:?}");
    }

    /// A node on a platform with no published build never gets an upgrade.
    #[tokio::test]
    async fn unsupported_platform_yields_no_upgrade() {
        let primary = TestServer::start().await;
        primary.serve(KEY, good_manifest());

        let monitor = UpgradeMonitor::with_sources(
            UpgradeChannel::Stable,
            Version::new(1, 0, 0),
            vec![primary.base()],
            None,
        );
        assert!(matches!(monitor.check_for_updates().await, Ok(None)));
    }
}
