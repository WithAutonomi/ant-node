//! Disk cache for release manifests.
//!
//! When multiple ant-node instances run on the same machine, each would
//! otherwise fetch the release manifest independently. `ReleaseCache` stores
//! the most recently validated manifests on disk with a configurable TTL so
//! that only the first node to hit a stale cache actually contacts the
//! release origins.
//!
//! The cache lives in `release-manifest.json` and is locked through
//! `release-manifest.lock`. Older builds, which read a release list, used
//! `releases.json` and `releases.lock` in the same directory; during a
//! rollout old and new nodes share the directory, so this cache never reads
//! or writes those files.
//!
//! The cache holds each manifest's body exactly as fetched, with every
//! platform's entry, and every read re-parses it for the reader's own
//! platform. Processes built for different platforms (an `x86_64` and an
//! `aarch64` build on one Mac under Rosetta, say) share the directory, so
//! nothing platform-specific may be cached: one would otherwise pick up the
//! other's archive.

use crate::error::{Error, Result};
use crate::logging::debug;
use crate::upgrade::manifest::{parse_manifest, ReleaseManifest};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Cache file name.
const CACHE_FILE: &str = "release-manifest.json";
/// Lock file name.
const LOCK_FILE: &str = "release-manifest.lock";
/// Temporary file the cache is written to before being renamed into place.
const TMP_FILE: &str = "release-manifest.json.tmp";

/// On-disk cache for validated release manifests.
#[derive(Clone)]
pub struct ReleaseCache {
    /// Directory that holds the cache file and its lock.
    cache_dir: PathBuf,
    /// How long a cached response is considered fresh.
    ttl: Duration,
}

/// Serialized container written to disk.
#[derive(Serialize, Deserialize)]
struct CachedManifests {
    /// The manifest keys these manifests were fetched for, in order.
    manifest_keys: Vec<String>,
    /// When the manifests were fetched (seconds since UNIX epoch).
    fetched_at_epoch_secs: u64,
    /// Each manifest's body as fetched, one per key, in key order.
    manifests: Vec<String>,
}

impl ReleaseCache {
    /// Create a new release cache backed by the given directory.
    #[must_use]
    pub fn new(cache_dir: PathBuf, ttl: Duration) -> Self {
        Self { cache_dir, ttl }
    }

    /// Return the cached manifests, parsed and validated for `platform`, if
    /// the cache file exists, was fetched for the same manifest keys, has
    /// not expired, and every body still passes validation. Returns `None`
    /// otherwise (missing, corrupted, expired, other keys, invalid body);
    /// callers should fall back to the network in that case.
    #[must_use]
    pub fn read_if_valid(
        &self,
        manifest_keys: &[String],
        platform: Option<&str>,
    ) -> Option<Vec<ReleaseManifest>> {
        let data = fs::read_to_string(self.cache_file()).ok()?;
        let cached: CachedManifests = serde_json::from_str(&data).ok()?;

        if cached.manifest_keys != manifest_keys {
            debug!(
                "Release cache key mismatch: cached={:?}, wanted={:?}",
                cached.manifest_keys, manifest_keys
            );
            return None;
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        let age_secs = now.saturating_sub(cached.fetched_at_epoch_secs);
        if age_secs >= self.ttl.as_secs() {
            debug!(
                "Release cache expired (age={}s, ttl={}s)",
                age_secs,
                self.ttl.as_secs()
            );
            return None;
        }

        if cached.manifests.len() != manifest_keys.len() {
            debug!("Release cache holds the wrong number of manifests");
            return None;
        }

        cached
            .manifests
            .iter()
            .map(|body| parse_manifest(body.as_bytes(), platform).ok())
            .collect()
    }

    /// Acquire the exclusive cache lock, re-check the cache, and return
    /// valid cached manifests if another node populated them while we
    /// waited.
    ///
    /// Returns `Ok(Some(manifests))` if a valid cache was found under the
    /// lock, or `Ok(None)` if the cache is still stale or missing and the
    /// caller should fetch from the network. The returned lock guard must be
    /// held until after writing the fresh data so that other nodes block
    /// rather than all hitting the origins.
    ///
    /// **Note:** `lock_exclusive()` blocks the calling thread. Callers in
    /// async contexts should wrap this in `tokio::task::spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file cannot be created or acquired.
    pub fn lock_and_recheck(
        &self,
        manifest_keys: &[String],
        platform: Option<&str>,
    ) -> Result<(ReleaseCacheLockGuard, Option<Vec<ReleaseManifest>>)> {
        let lock = self.lock()?;
        let cached = self.read_if_valid(manifest_keys, platform);
        Ok((ReleaseCacheLockGuard { _file: lock }, cached))
    }

    /// Write manifest bodies to the cache, using an exclusive file lock to
    /// coordinate with other nodes on the same machine.
    ///
    /// `bodies` are the manifests exactly as fetched, one per key in
    /// `manifest_keys`, each of which has already passed validation.
    ///
    /// The write is atomic: data goes to a temp file first, then is renamed
    /// over the cache file.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock cannot be acquired or the file cannot be
    /// written.
    pub fn write(&self, manifest_keys: &[String], bodies: &[String]) -> Result<()> {
        let lock = self.lock()?;
        let result = self.write_inner(manifest_keys, bodies);
        drop(lock); // Dropping the file releases the exclusive lock
        result
    }

    /// Write manifests to the cache while the caller already holds the lock
    /// guard. The guard is consumed to ensure the lock is released after
    /// writing.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn write_under_lock(
        &self,
        _guard: ReleaseCacheLockGuard,
        manifest_keys: &[String],
        bodies: &[String],
    ) -> Result<()> {
        self.write_inner(manifest_keys, bodies)
    }

    // -- private helpers -----------------------------------------------------

    fn lock(&self) -> Result<File> {
        let lock = File::create(self.lock_file())
            .map_err(|e| Error::Upgrade(format!("Failed to create release cache lock: {e}")))?;
        lock.lock_exclusive()
            .map_err(|e| Error::Upgrade(format!("Failed to acquire release cache lock: {e}")))?;
        Ok(lock)
    }

    fn write_inner(&self, manifest_keys: &[String], bodies: &[String]) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Upgrade(format!("System clock error: {e}")))?
            .as_secs();

        let cached = CachedManifests {
            manifest_keys: manifest_keys.to_vec(),
            fetched_at_epoch_secs: now,
            manifests: bodies.to_vec(),
        };

        let json = serde_json::to_string(&cached)
            .map_err(|e| Error::Upgrade(format!("Failed to serialize release cache: {e}")))?;

        // Write to temp file then rename into place.
        // Remove dest first on Windows where rename fails if it exists.
        let tmp_path = self.cache_dir.join(TMP_FILE);
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        let cache_file = self.cache_file();
        let _ = fs::remove_file(&cache_file);
        fs::rename(&tmp_path, &cache_file)?;

        debug!("Wrote release cache ({} manifests)", bodies.len());
        Ok(())
    }

    fn cache_file(&self) -> PathBuf {
        self.cache_dir.join(CACHE_FILE)
    }

    fn lock_file(&self) -> PathBuf {
        self.cache_dir.join(LOCK_FILE)
    }
}

/// RAII guard that holds an exclusive release cache lock.
///
/// The underlying file lock is released when this guard is dropped.
pub struct ReleaseCacheLockGuard {
    _file: File,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::upgrade::manifest::tests::SHA;
    use crate::upgrade::manifest::PlatformEntry;
    use semver::Version;
    use tempfile::TempDir;

    fn keys() -> Vec<String> {
        vec!["ant-node/manifest.json".to_string()]
    }

    /// A manifest body with one entry for `linux-x64` and one for `macos-x64`.
    fn body() -> String {
        serde_json::json!({
            "schema_version": 1,
            "product": "ant-node",
            "version": "1.2.0",
            "platforms": {
                "linux-x64": {
                    "key": "ant-node/1.2.0/ant-node-cli-linux-x64.tar.gz",
                    "size": 42,
                    "sha256": SHA,
                    "signature_key": "ant-node/1.2.0/ant-node-cli-linux-x64.tar.gz.sig",
                },
                "macos-x64": {
                    "key": "ant-node/1.2.0/ant-node-cli-macos-x64.tar.gz",
                    "size": 43,
                    "sha256": SHA,
                    "signature_key": "ant-node/1.2.0/ant-node-cli-macos-x64.tar.gz.sig",
                }
            }
        })
        .to_string()
    }

    fn bodies() -> Vec<String> {
        vec![body()]
    }

    fn entry_for(platform: &str, size: u64) -> PlatformEntry {
        PlatformEntry {
            key: format!("ant-node/1.2.0/ant-node-cli-{platform}.tar.gz"),
            size,
            sha256: SHA.to_string(),
            signature_key: format!("ant-node/1.2.0/ant-node-cli-{platform}.tar.gz.sig"),
        }
    }

    fn cache_in(tmp: &TempDir, ttl: Duration) -> ReleaseCache {
        ReleaseCache::new(tmp.path().to_path_buf(), ttl)
    }

    #[test]
    fn test_write_read_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let cache = cache_in(&tmp, Duration::from_mins(5));

        cache.write(&keys(), &bodies()).unwrap();

        let loaded = cache.read_if_valid(&keys(), Some("linux-x64")).unwrap();
        assert_eq!(
            loaded,
            vec![ReleaseManifest {
                version: Version::new(1, 2, 0),
                platform: Some(entry_for("linux-x64", 42)),
            }]
        );
        assert!(tmp.path().join("release-manifest.json").exists());
        assert!(tmp.path().join("release-manifest.lock").exists());
    }

    /// Two processes built for different platforms share one cache
    /// directory. Each must get its own platform's entry from the cache the
    /// other wrote, never the writer's.
    #[test]
    fn test_two_platforms_sharing_one_cache_each_get_their_own_entry() {
        let tmp = TempDir::new().unwrap();
        let linux = cache_in(&tmp, Duration::from_mins(5));
        let macos = cache_in(&tmp, Duration::from_mins(5));

        // The linux process fetched and wrote the cache.
        let (guard, cached) = linux.lock_and_recheck(&keys(), Some("linux-x64")).unwrap();
        assert!(cached.is_none());
        linux.write_under_lock(guard, &keys(), &bodies()).unwrap();

        // The macOS process reads it and gets the macOS archive.
        let mac = macos.read_if_valid(&keys(), Some("macos-x64")).unwrap();
        assert_eq!(mac[0].platform, Some(entry_for("macos-x64", 43)));

        let lin = linux.read_if_valid(&keys(), Some("linux-x64")).unwrap();
        assert_eq!(lin[0].platform, Some(entry_for("linux-x64", 42)));

        // A platform with no entry gets a valid manifest offering nothing.
        let arm = macos.read_if_valid(&keys(), Some("linux-arm64")).unwrap();
        assert_eq!(arm[0].platform, None);
    }

    #[test]
    fn test_ttl_expiry_returns_none() {
        let tmp = TempDir::new().unwrap();
        // TTL of 0 seconds — anything written is immediately expired
        let cache = cache_in(&tmp, Duration::from_secs(0));

        cache.write(&keys(), &bodies()).unwrap();

        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_none());
    }

    #[test]
    fn test_key_mismatch_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = cache_in(&tmp, Duration::from_mins(5));

        cache.write(&keys(), &bodies()).unwrap();

        assert!(cache
            .read_if_valid(
                &["staging/ant-node/manifest.json".to_string()],
                Some("linux-x64")
            )
            .is_none());
    }

    #[test]
    fn test_corrupted_file_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = cache_in(&tmp, Duration::from_mins(5));

        fs::write(cache.cache_file(), "not valid json!!!").unwrap();

        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_none());
    }

    /// A cached body that no longer passes validation is a miss, not an
    /// unchecked key.
    #[test]
    fn test_damaged_body_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = cache_in(&tmp, Duration::from_mins(5));
        cache.write(&keys(), &bodies()).unwrap();

        let data = fs::read_to_string(cache.cache_file()).unwrap();
        fs::write(
            cache.cache_file(),
            data.replace(
                "ant-node/1.2.0/ant-node-cli-linux",
                "/abs/ant-node-cli-linux",
            ),
        )
        .unwrap();

        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_none());
    }

    #[test]
    fn test_missing_file_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = cache_in(&tmp, Duration::from_mins(5));

        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_none());
    }

    /// Old and new nodes share the cache directory during a rollout. The old
    /// format must be neither read nor touched.
    #[test]
    fn test_old_format_releases_json_is_neither_read_nor_modified() {
        let tmp = TempDir::new().unwrap();
        let old = r#"{"repo":"ant-node/manifest.json","fetched_at_epoch_secs":99999999999,"releases":[]}"#;
        fs::write(tmp.path().join("releases.json"), old).unwrap();
        fs::write(tmp.path().join("releases.lock"), "").unwrap();

        let cache = cache_in(&tmp, Duration::from_mins(5));
        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_none());

        let (guard, cached) = cache.lock_and_recheck(&keys(), Some("linux-x64")).unwrap();
        assert!(cached.is_none());
        cache.write_under_lock(guard, &keys(), &bodies()).unwrap();

        assert_eq!(
            fs::read_to_string(tmp.path().join("releases.json")).unwrap(),
            old
        );
        assert_eq!(
            fs::read_to_string(tmp.path().join("releases.lock")).unwrap(),
            ""
        );
        assert!(cache.read_if_valid(&keys(), Some("linux-x64")).is_some());
    }
}
