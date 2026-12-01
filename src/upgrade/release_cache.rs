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

use crate::error::{Error, Result};
use crate::logging::debug;
use crate::upgrade::manifest::{validate_entry, PlatformEntry, ReleaseManifest};
use fs2::FileExt;
use semver::Version;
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
    /// The cached manifests.
    manifests: Vec<CachedManifest>,
}

/// Serialized form of a [`ReleaseManifest`].
#[derive(Serialize, Deserialize)]
struct CachedManifest {
    version: String,
    platform: Option<PlatformEntry>,
}

impl From<&ReleaseManifest> for CachedManifest {
    fn from(m: &ReleaseManifest) -> Self {
        Self {
            version: m.version.to_string(),
            platform: m.platform.clone(),
        }
    }
}

impl CachedManifest {
    /// Re-validate on the way out, so a damaged entry is a miss rather than
    /// an unchecked key.
    fn into_manifest(self) -> Option<ReleaseManifest> {
        let version = Version::parse(&self.version).ok()?;
        let platform = match self.platform {
            Some(entry) => Some(validate_entry(entry).ok()?),
            None => None,
        };
        Some(ReleaseManifest { version, platform })
    }
}

impl ReleaseCache {
    /// Create a new release cache backed by the given directory.
    #[must_use]
    pub fn new(cache_dir: PathBuf, ttl: Duration) -> Self {
        Self { cache_dir, ttl }
    }

    /// Return the cached manifests if the cache file exists, was fetched for
    /// the same manifest keys, and has not expired. Returns `None` on any
    /// error (missing, corrupted, expired, other keys); callers should fall
    /// back to the network in that case.
    #[must_use]
    pub fn read_if_valid(&self, manifest_keys: &[String]) -> Option<Vec<ReleaseManifest>> {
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

        cached
            .manifests
            .into_iter()
            .map(CachedManifest::into_manifest)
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
    ) -> Result<(ReleaseCacheLockGuard, Option<Vec<ReleaseManifest>>)> {
        let lock = self.lock()?;
        let cached = self.read_if_valid(manifest_keys);
        Ok((ReleaseCacheLockGuard { _file: lock }, cached))
    }

    /// Write manifests to the cache, using an exclusive file lock to
    /// coordinate with other nodes on the same machine.
    ///
    /// The write is atomic: data goes to a temp file first, then is renamed
    /// over the cache file.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock cannot be acquired or the file cannot be
    /// written.
    pub fn write(&self, manifest_keys: &[String], manifests: &[ReleaseManifest]) -> Result<()> {
        let lock = self.lock()?;
        let result = self.write_inner(manifest_keys, manifests);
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
        manifests: &[ReleaseManifest],
    ) -> Result<()> {
        self.write_inner(manifest_keys, manifests)
    }

    // -- private helpers -----------------------------------------------------

    fn lock(&self) -> Result<File> {
        let lock = File::create(self.lock_file())
            .map_err(|e| Error::Upgrade(format!("Failed to create release cache lock: {e}")))?;
        lock.lock_exclusive()
            .map_err(|e| Error::Upgrade(format!("Failed to acquire release cache lock: {e}")))?;
        Ok(lock)
    }

    fn write_inner(&self, manifest_keys: &[String], manifests: &[ReleaseManifest]) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Error::Upgrade(format!("System clock error: {e}")))?
            .as_secs();

        let cached = CachedManifests {
            manifest_keys: manifest_keys.to_vec(),
            fetched_at_epoch_secs: now,
            manifests: manifests.iter().map(CachedManifest::from).collect(),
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

        debug!("Wrote release cache ({} manifests)", manifests.len());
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
    use tempfile::TempDir;

    fn keys() -> Vec<String> {
        vec!["ant-node/manifest.json".to_string()]
    }

    fn sample_manifests() -> Vec<ReleaseManifest> {
        vec![
            ReleaseManifest {
                version: Version::new(1, 2, 0),
                platform: Some(PlatformEntry {
                    key: "ant-node/1.2.0/ant-node-cli-linux-x64.tar.gz".to_string(),
                    size: 42,
                    sha256: "ab".repeat(32),
                    signature_key: "ant-node/1.2.0/ant-node-cli-linux-x64.tar.gz.sig".to_string(),
                }),
            },
            ReleaseManifest {
                version: Version::parse("1.3.0-beta.1").unwrap(),
                platform: None,
            },
        ]
    }

    #[test]
    fn test_write_read_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));

        cache.write(&keys(), &sample_manifests()).unwrap();

        let loaded = cache.read_if_valid(&keys()).unwrap();
        assert_eq!(loaded, sample_manifests());
        assert!(tmp.path().join("release-manifest.json").exists());
        assert!(tmp.path().join("release-manifest.lock").exists());
    }

    #[test]
    fn test_ttl_expiry_returns_none() {
        let tmp = TempDir::new().unwrap();
        // TTL of 0 seconds — anything written is immediately expired
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_secs(0));

        cache.write(&keys(), &sample_manifests()).unwrap();

        assert!(cache.read_if_valid(&keys()).is_none());
    }

    #[test]
    fn test_key_mismatch_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));

        cache.write(&keys(), &sample_manifests()).unwrap();

        assert!(cache
            .read_if_valid(&["staging/ant-node/manifest.json".to_string()])
            .is_none());
    }

    #[test]
    fn test_corrupted_file_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));

        fs::write(cache.cache_file(), "not valid json!!!").unwrap();

        assert!(cache.read_if_valid(&keys()).is_none());
    }

    #[test]
    fn test_damaged_entry_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));
        cache.write(&keys(), &sample_manifests()).unwrap();

        let data = fs::read_to_string(cache.cache_file()).unwrap();
        fs::write(
            cache.cache_file(),
            data.replace("ant-node/1.2.0/ant-node-cli", "/abs/ant-node-cli"),
        )
        .unwrap();

        assert!(cache.read_if_valid(&keys()).is_none());
    }

    #[test]
    fn test_missing_file_returns_none() {
        let tmp = TempDir::new().unwrap();
        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));

        assert!(cache.read_if_valid(&keys()).is_none());
    }

    /// Old and new nodes share the cache directory during a rollout. The old
    /// format must be neither read nor touched.
    #[test]
    fn test_old_format_releases_json_is_neither_read_nor_modified() {
        let tmp = TempDir::new().unwrap();
        let old = r#"{"repo":"ant-node/manifest.json","fetched_at_epoch_secs":99999999999,"releases":[]}"#;
        fs::write(tmp.path().join("releases.json"), old).unwrap();
        fs::write(tmp.path().join("releases.lock"), "").unwrap();

        let cache = ReleaseCache::new(tmp.path().to_path_buf(), Duration::from_mins(5));
        assert!(cache.read_if_valid(&keys()).is_none());

        let (guard, cached) = cache.lock_and_recheck(&keys()).unwrap();
        assert!(cached.is_none());
        cache
            .write_under_lock(guard, &keys(), &sample_manifests())
            .unwrap();

        assert_eq!(
            fs::read_to_string(tmp.path().join("releases.json")).unwrap(),
            old
        );
        assert_eq!(
            fs::read_to_string(tmp.path().join("releases.lock")).unwrap(),
            ""
        );
        assert_eq!(cache.read_if_valid(&keys()).unwrap(), sample_manifests());
    }
}
