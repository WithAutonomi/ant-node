//! Auto-apply upgrade functionality.
//!
//! This module handles the complete auto-upgrade workflow:
//! 1. Download the archive from the release origins, primary first, checking
//!    its size and SHA-256 against the manifest
//! 2. Download its detached signature the same way
//! 3. Verify the ML-DSA signature over the archive
//! 4. Extract the binary from tar.gz/zip
//! 5. Check that the binary reports the manifest's version
//! 6. Replace running binary with backup
//! 7. Restart the node process

use crate::error::{Error, Result};
use crate::logging::{debug, error, info, warn};
use crate::upgrade::binary_cache::BinaryCache;
use crate::upgrade::signature::{self, SIGNATURE_SIZE};
use crate::upgrade::sources;
use crate::upgrade::traffic::UpgradeFetch;
use crate::upgrade::{UpgradeInfo, UpgradeResult};
use flate2::read::GzDecoder;
use saorsa_pqc::api::sig::MlDsaPublicKey;
use semver::Version;
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use tar::Archive;

/// Maximum allowed upgrade archive size (200 MiB).
pub(super) const MAX_ARCHIVE_SIZE_BYTES: usize = 200 * 1024 * 1024;

/// Exit code that signals the service manager to restart the process.
///
/// On Windows, `trigger_restart` exits with this code instead of using
/// `exec()`.  The wrapping service (e.g. NSSM or Windows Service) should be
/// configured to restart on this exit code.
pub const RESTART_EXIT_CODE: i32 = 100;

/// Auto-apply upgrader with archive support.
pub struct AutoApplyUpgrader {
    /// Current running version.
    current_version: Version,
    /// HTTP client for downloads.
    client: reqwest::Client,
    /// Shared binary cache (optional).
    binary_cache: Option<BinaryCache>,
    /// When true, exit cleanly for service manager restart instead of spawning.
    stop_on_upgrade: bool,
    /// Release origins, primary first.
    sources: Vec<String>,
    /// Key to verify signatures against instead of the pinned release key.
    /// Only the test constructor sets it.
    verify_key: Option<MlDsaPublicKey>,
}

impl AutoApplyUpgrader {
    /// Create a new auto-apply upgrader.
    #[must_use]
    pub fn new() -> Self {
        let current_version =
            Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or_else(|_| Version::new(0, 0, 0));

        Self {
            current_version,
            client: reqwest::Client::builder()
                .user_agent(concat!("ant-node/", env!("CARGO_PKG_VERSION")))
                .timeout(std::time::Duration::from_mins(5))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            binary_cache: None,
            stop_on_upgrade: false,
            sources: sources::default_sources(),
            verify_key: None,
        }
    }

    /// Create an upgrader that downloads from `sources` and verifies
    /// signatures against `verify_key` (for testing).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_sources(
        current_version: Version,
        sources: Vec<String>,
        verify_key: MlDsaPublicKey,
    ) -> Self {
        Self {
            current_version,
            sources,
            verify_key: Some(verify_key),
            ..Self::new()
        }
    }

    /// Configure a shared binary cache for downloaded upgrades.
    ///
    /// When set, `apply_upgrade` will check the cache before downloading
    /// and store freshly verified binaries so other nodes can reuse them.
    #[must_use]
    pub fn with_binary_cache(mut self, cache: BinaryCache) -> Self {
        self.binary_cache = Some(cache);
        self
    }

    /// Configure the upgrader to exit cleanly instead of spawning a new process.
    ///
    /// When enabled, the node exits after applying an upgrade, relying on an
    /// external service manager (systemd, launchd, Windows Service) to restart it.
    #[must_use]
    pub fn with_stop_on_upgrade(mut self, stop: bool) -> Self {
        self.stop_on_upgrade = stop;
        self
    }

    /// Get the current version.
    #[must_use]
    pub fn current_version(&self) -> &Version {
        &self.current_version
    }

    /// Get the path to the currently running binary.
    ///
    /// On Linux, `/proc/self/exe` may have a `" (deleted)"` suffix when the on-disk binary has
    /// been replaced by another node's upgrade. This function strips that suffix so that backup
    /// creation, binary replacement, and restart all target the correct on-disk path.
    ///
    /// # Errors
    ///
    /// Returns an error if the binary path cannot be determined.
    pub fn current_binary_path() -> Result<PathBuf> {
        // Prefer the invoked path (argv[0]) if it exists, as it preserves symlinks.
        // Fall back to current_exe() which resolves symlinks via /proc/self/exe.
        let invoked_path = env::args().next().map(PathBuf::from);

        if let Some(ref invoked) = invoked_path {
            // Check for "(deleted)" suffix first — on Linux, /proc/self/exe
            // reports this when the on-disk binary has been replaced. The
            // `exists()` check below would return false for the suffixed path,
            // so we must strip it before testing existence.
            let path_str = invoked.to_string_lossy();
            let cleaned = if path_str.ends_with(" (deleted)") {
                let stripped = path_str.trim_end_matches(" (deleted)");
                debug!("Stripped '(deleted)' suffix from invoked path: {stripped}");
                PathBuf::from(stripped)
            } else {
                invoked.clone()
            };

            if cleaned.exists() {
                // Canonicalize to an absolute path so that trigger_restart
                // works even if the CWD has changed since startup.
                if let Ok(canonical) = cleaned.canonicalize() {
                    return Ok(canonical);
                }
                return Ok(cleaned);
            }
        }

        // Fall back to current_exe (resolves symlinks on Linux)
        let path = env::current_exe()
            .map_err(|e| Error::Upgrade(format!("Cannot determine binary path: {e}")))?;

        #[cfg(unix)]
        {
            let path_str = path.to_string_lossy();
            if path_str.ends_with(" (deleted)") {
                let cleaned = path_str.trim_end_matches(" (deleted)");
                debug!("Stripped '(deleted)' suffix from binary path: {cleaned}");
                return Ok(PathBuf::from(cleaned));
            }
        }

        Ok(path)
    }

    /// Perform the complete auto-apply upgrade workflow.
    ///
    /// # Arguments
    ///
    /// * `info` - Upgrade information from the monitor
    ///
    /// # Returns
    ///
    /// Returns `UpgradeResult::Success` and triggers a restart on success.
    /// Returns `UpgradeResult::RolledBack` if any step fails.
    ///
    /// # Errors
    ///
    /// Returns an error only for critical failures where rollback also fails.
    pub async fn apply_upgrade(&self, info: &UpgradeInfo) -> Result<UpgradeResult> {
        info!(
            "Starting auto-apply upgrade from {} to {}",
            self.current_version, info.version
        );

        // Validate upgrade (prevent downgrade)
        if info.version <= self.current_version {
            warn!(
                "Ignoring downgrade attempt: {} -> {}",
                self.current_version, info.version
            );
            return Ok(UpgradeResult::NoUpgrade);
        }

        // Get current binary path
        let current_binary = Self::current_binary_path()?;
        let binary_dir = current_binary
            .parent()
            .ok_or_else(|| Error::Upgrade("Cannot determine binary directory".to_string()))?;

        // Create temp directory for upgrade.
        //
        // On Unix, create it with 0700 so a same-host attacker on a different
        // UID cannot read/write the staging area between when the cache
        // re-verifies the ML-DSA signature on a private copy and when
        // `extract_binary` reads it (closes a verify-vs-extract TOCTOU on
        // the staging directory). The `tempfile::Builder::permissions`
        // path is supported on tempfile 3 — on platforms that don't honour
        // it the call is a no-op and the ML-DSA verification on the
        // private copy still bounds the residual.
        let mut tempdir_builder = tempfile::Builder::new();
        tempdir_builder.prefix("ant-upgrade-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tempdir_builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let temp_dir = tempdir_builder
            .tempdir_in(binary_dir)
            .map_err(|e| Error::Upgrade(format!("Failed to create temp dir: {e}")))?;

        let version_str = info.version.to_string();

        // Try the binary cache first; download/verify/extract errors are
        // recoverable and result in RolledBack rather than a hard error.
        let extracted_binary = match self
            .resolve_upgrade_binary(info, temp_dir.path(), &version_str)
            .await
        {
            Ok(path) => path,
            Err(e) => {
                warn!("Download/verify/extract failed: {e}");
                return Ok(UpgradeResult::RolledBack {
                    reason: format!("{e}"),
                });
            }
        };

        // Check if the on-disk binary has already been upgraded by a sibling service.
        // This prevents redundant backup/replace cycles when multiple nodes share one binary.
        if let Some(disk_version) = on_disk_version(&current_binary).await {
            if disk_version == info.version {
                info!(
                    "Binary already upgraded to {} by another service, skipping replacement",
                    info.version
                );
                let exit_code = self.prepare_restart(&current_binary)?;
                return Ok(UpgradeResult::Success {
                    version: info.version.clone(),
                    exit_code,
                });
            }
        }

        // Step 5: Create backup of current binary
        let backup_path = binary_dir.join(format!(
            "{}.backup",
            current_binary
                .file_name()
                .map_or_else(|| "ant-node".into(), |s| s.to_string_lossy())
        ));
        info!("Creating backup at {}...", backup_path.display());
        if let Err(e) = fs::copy(&current_binary, &backup_path) {
            warn!("Backup creation failed: {e}");
            return Ok(UpgradeResult::RolledBack {
                reason: format!("Backup failed: {e}"),
            });
        }

        // Step 6: Replace binary (offloaded to blocking thread to avoid
        // starving the tokio runtime, especially on Windows where retries sleep)
        info!("Replacing binary...");
        let new_bin = extracted_binary.clone();
        let target_bin = current_binary.clone();
        let replace_result =
            tokio::task::spawn_blocking(move || Self::replace_binary(&new_bin, &target_bin))
                .await
                .map_err(|e| Error::Upgrade(format!("Binary replacement task panicked: {e}")))?;
        if let Err(e) = replace_result {
            warn!("Binary replacement failed: {e}");
            // Attempt rollback
            if let Err(restore_err) = fs::copy(&backup_path, &current_binary) {
                error!("CRITICAL: Replacement failed ({e}) AND rollback failed ({restore_err})");
                return Err(Error::Upgrade(format!(
                    "Critical: replacement failed ({e}) AND rollback failed ({restore_err})"
                )));
            }
            return Ok(UpgradeResult::RolledBack {
                reason: format!("Replacement failed: {e}"),
            });
        }

        info!(
            "Successfully upgraded to version {}! Restarting...",
            info.version
        );

        // Step 7: Prepare restart (spawn new process if standalone mode)
        let exit_code = self.prepare_restart(&current_binary)?;

        Ok(UpgradeResult::Success {
            version: info.version.clone(),
            exit_code,
        })
    }

    /// Download the release archive from the first source whose copy
    /// matches the manifest's size and SHA-256, and write it to `dest`.
    async fn fetch_archive(&self, info: &UpgradeInfo, dest: &Path) -> Result<()> {
        let expected_size = usize::try_from(info.size)
            .ok()
            .filter(|size| *size <= MAX_ARCHIVE_SIZE_BYTES)
            .ok_or_else(|| {
                Error::Upgrade(format!(
                    "Manifest archive size {} exceeds the {MAX_ARCHIVE_SIZE_BYTES} byte limit",
                    info.size
                ))
            })?;

        let bytes = sources::fetch_from_sources(
            &self.client,
            &self.sources,
            &info.archive_key,
            UpgradeFetch::Archive,
            MAX_ARCHIVE_SIZE_BYTES,
            |body| {
                if body.len() != expected_size {
                    return Err(format!(
                        "size {} does not match the manifest's {expected_size}",
                        body.len()
                    ));
                }
                let sha256 = hex::encode(Sha256::digest(body));
                if sha256 != info.sha256 {
                    return Err(format!(
                        "SHA-256 {sha256} does not match the manifest's {}",
                        info.sha256
                    ));
                }
                Ok(body.to_vec())
            },
        )
        .await
        .map_err(|reasons| {
            Error::Network(format!(
                "Release archive unavailable from all sources: {}",
                reasons.join("; ")
            ))
        })?;

        fs::write(dest, &bytes)?;
        debug!("Downloaded {} bytes to {}", bytes.len(), dest.display());
        Ok(())
    }

    /// Download the archive's detached signature from the first source whose
    /// copy is exactly `SIGNATURE_SIZE` bytes and verifies over the archive
    /// at `archive`, and write it to `dest`.
    ///
    /// Verifying here, as part of accepting a source, means a correctly sized
    /// but invalid or stale signature on one origin moves on to the next
    /// rather than failing the upgrade.
    async fn fetch_signature(&self, info: &UpgradeInfo, archive: &Path, dest: &Path) -> Result<()> {
        let bytes = sources::fetch_from_sources(
            &self.client,
            &self.sources,
            &info.signature_key,
            UpgradeFetch::Signature,
            SIGNATURE_SIZE,
            |body| {
                if body.len() != SIGNATURE_SIZE {
                    return Err(format!(
                        "signature is {} bytes, expected {SIGNATURE_SIZE}",
                        body.len()
                    ));
                }
                self.verify_signature(archive, body)
                    .map_err(|e| format!("signature does not verify: {e}"))?;
                Ok(body.to_vec())
            },
        )
        .await
        .map_err(|reasons| {
            Error::Network(format!(
                "Release signature unavailable from all sources: {}",
                reasons.join("; ")
            ))
        })?;

        fs::write(dest, &bytes)?;
        Ok(())
    }

    /// Verify an ML-DSA signature over the archive against the pinned
    /// release key.
    fn verify_signature(&self, archive: &Path, sig: &[u8]) -> Result<()> {
        self.verify_key.as_ref().map_or_else(
            || signature::verify_binary_signature(archive, sig),
            |key| signature::verify_binary_signature_with_key(archive, sig, key),
        )
    }

    /// Resolve the upgrade binary, checking the cache first and falling back
    /// to a full download/verify/extract cycle.
    ///
    /// On a cache miss the exclusive download lock is acquired (via
    /// `spawn_blocking` to avoid blocking the tokio runtime), the cache is
    /// re-checked, and if still missing the full download runs while the lock
    /// is held so that only one node downloads per version.
    async fn resolve_upgrade_binary(
        &self,
        info: &UpgradeInfo,
        dest_dir: &Path,
        version_str: &str,
    ) -> Result<PathBuf> {
        if let Some(ref cache) = self.binary_cache {
            // Fast path — cache hit without locking. The cache re-verifies
            // the ML-DSA signature over the archive on every call, so a
            // tampered cache entry returns None here and we fall through to
            // a fresh, fully verified download.
            // `dest_dir` is this upgrade's process-private temp dir, so the
            // cache stages + verifies the archive there; extraction then
            // reads exactly the verified bytes (no shared-file TOCTOU).
            if let Some(verified_archive) = cache.get_verified_archive(version_str, dest_dir) {
                match Self::extract_and_check_version(&verified_archive, dest_dir, info).await {
                    Ok(binary) => {
                        info!("Reused signature-verified cached archive for {version_str}");
                        return Ok(binary);
                    }
                    Err(e) => {
                        warn!("Failed to use cached archive, will re-download: {e}");
                        return self
                            .download_verify_extract(info, dest_dir, Some(cache))
                            .await;
                    }
                }
            }

            // Cache miss — acquire exclusive download lock via spawn_blocking
            // to avoid blocking the tokio runtime while waiting for the lock.
            let cache_clone = cache.clone();
            // Named `lock_guard` (not `_lock_guard`) so the compiler keeps it
            // alive across the `.await` below — dropping it would release the
            // file lock before the download completes.
            let lock_guard =
                tokio::task::spawn_blocking(move || cache_clone.acquire_download_lock())
                    .await
                    .map_err(|e| Error::Upgrade(format!("Lock task failed: {e}")))??;

            // Re-check cache under the lock — another node may have populated
            // it. Same re-verification guarantee as the fast path.
            if let Some(verified_archive) = cache.get_verified_archive(version_str, dest_dir) {
                if let Ok(binary) =
                    Self::extract_and_check_version(&verified_archive, dest_dir, info).await
                {
                    info!(
                        "Signature-verified cached archive became available under lock for {version_str}"
                    );
                    return Ok(binary);
                }
            }

            // Still missing — download while holding the lock
            let result = self
                .download_verify_extract(info, dest_dir, Some(cache))
                .await;
            drop(lock_guard);
            result
        } else {
            self.download_verify_extract(info, dest_dir, None).await
        }
    }

    /// Download archive, verify signature, extract binary, check its
    /// version, and optionally store the archive in the binary cache.
    ///
    /// # Errors
    ///
    /// Returns an error if any step (download, signature verification,
    /// extraction, version check) fails.
    async fn download_verify_extract(
        &self,
        info: &UpgradeInfo,
        dest_dir: &Path,
        cache: Option<&BinaryCache>,
    ) -> Result<PathBuf> {
        let archive_path = dest_dir.join("archive");
        let sig_path = dest_dir.join("signature");

        // Step 1: Download archive, checking its size and SHA-256 against
        // the manifest.
        info!("Downloading ant-node binary...");
        self.fetch_archive(info, &archive_path).await?;

        // Steps 2 and 3: Download the signature and verify it over the
        // archive BEFORE extraction. Verification is part of accepting a
        // source, so an invalid signature on one origin falls back to the
        // next.
        info!("Downloading signature and verifying ML-DSA signature on archive...");
        self.fetch_signature(info, &archive_path, &sig_path).await?;
        info!("Archive signature verified successfully");

        // Steps 4 and 5: Extract binary from the just-verified archive and
        // check that it is the version the manifest claims.
        info!("Extracting binary from archive...");
        let extracted_binary =
            Self::extract_and_check_version(&archive_path, dest_dir, info).await?;

        // Step 6: Cache the signature-verified ARCHIVE (+ its signature)
        // AFTER successful extraction and the version check. We cache the
        // signed artifact, never the extracted binary, so every later cache
        // hit can re-verify the signature. Caching only after extract proves
        // the archive is actually usable on this platform avoids turning a
        // validly-signed-but-malformed release into a shared cache poison
        // pill (every later node would hit cache, fail extract, and
        // re-download). Caching only after the version check keeps a
        // mislabelled archive out of the cache entry for the claimed
        // version.
        if let Some(c) = cache {
            let version_str = info.version.to_string();
            if let Err(e) = c.store_archive(&version_str, &archive_path, &sig_path) {
                warn!("Failed to store verified archive in cache: {e}");
            }
        }

        Ok(extracted_binary)
    }

    /// Extract the binary from a verified archive and check that it reports
    /// the manifest's version.
    async fn extract_and_check_version(
        archive_path: &Path,
        dest_dir: &Path,
        info: &UpgradeInfo,
    ) -> Result<PathBuf> {
        let binary = Self::extract_binary(archive_path, dest_dir)?;
        check_binary_version(&binary, &info.version).await?;
        Ok(binary)
    }

    /// Extract the ant-node binary from an archive (tar.gz or zip).
    ///
    /// The archive format is detected by magic bytes:
    /// - `1f 8b` → gzip (tar.gz)
    /// - `50 4b` → zip
    fn extract_binary(archive_path: &Path, dest_dir: &Path) -> Result<PathBuf> {
        let mut file = File::open(archive_path)?;
        let mut magic = [0u8; 2];
        file.read_exact(&mut magic)
            .map_err(|e| Error::Upgrade(format!("Failed to read archive header: {e}")))?;
        drop(file);

        match magic {
            [0x1f, 0x8b] => Self::extract_from_tar_gz(archive_path, dest_dir),
            [0x50, 0x4b] => Self::extract_from_zip(archive_path, dest_dir),
            _ => Err(Error::Upgrade(format!(
                "Unknown archive format (magic bytes: {:02x} {:02x})",
                magic[0], magic[1]
            ))),
        }
    }

    /// Extract the ant-node binary from a tar.gz archive.
    fn extract_from_tar_gz(archive_path: &Path, dest_dir: &Path) -> Result<PathBuf> {
        let file = File::open(archive_path)?;
        let decoder = GzDecoder::new(file);
        let mut archive = Archive::new(decoder);

        let binary_name = if cfg!(windows) {
            "ant-node.exe"
        } else {
            "ant-node"
        };
        let extracted_binary = dest_dir.join(binary_name);

        for entry in archive
            .entries()
            .map_err(|e| Error::Upgrade(format!("Failed to read archive: {e}")))?
        {
            let mut entry =
                entry.map_err(|e| Error::Upgrade(format!("Failed to read entry: {e}")))?;
            let path = entry
                .path()
                .map_err(|e| Error::Upgrade(format!("Invalid path in archive: {e}")))?;

            // Look for the ant-node binary
            if let Some(name) = path.file_name() {
                let name_str = name.to_string_lossy();
                if name_str == "ant-node" || name_str == "ant-node.exe" {
                    debug!("Found binary in tar.gz archive: {}", path.display());

                    // Stream directly to disk to avoid large heap allocations
                    let mut out = File::create(&extracted_binary)?;
                    std::io::copy(&mut entry, &mut out)
                        .map_err(|e| Error::Upgrade(format!("Failed to write binary: {e}")))?;

                    // Make executable on Unix
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mut perms = fs::metadata(&extracted_binary)?.permissions();
                        perms.set_mode(0o755);
                        fs::set_permissions(&extracted_binary, perms)?;
                    }

                    return Ok(extracted_binary);
                }
            }
        }

        Err(Error::Upgrade(
            "ant-node binary not found in tar.gz archive".to_string(),
        ))
    }

    /// Extract the ant-node binary from a zip archive.
    fn extract_from_zip(archive_path: &Path, dest_dir: &Path) -> Result<PathBuf> {
        let file = File::open(archive_path)?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| Error::Upgrade(format!("Failed to open zip archive: {e}")))?;

        let binary_name = if cfg!(windows) {
            "ant-node.exe"
        } else {
            "ant-node"
        };
        let extracted_binary = dest_dir.join(binary_name);

        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| Error::Upgrade(format!("Failed to read zip entry: {e}")))?;

            let path = match entry.enclosed_name() {
                Some(p) => p.clone(),
                None => continue,
            };

            if let Some(name) = path.file_name() {
                let name_str = name.to_string_lossy();
                if name_str == "ant-node" || name_str == "ant-node.exe" {
                    debug!("Found binary in zip archive: {}", path.display());

                    // Stream directly to disk to avoid large heap allocations
                    let mut out = File::create(&extracted_binary)?;
                    std::io::copy(&mut entry, &mut out)
                        .map_err(|e| Error::Upgrade(format!("Failed to write binary: {e}")))?;

                    // Make executable on Unix
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mut perms = fs::metadata(&extracted_binary)?.permissions();
                        perms.set_mode(0o755);
                        fs::set_permissions(&extracted_binary, perms)?;
                    }

                    return Ok(extracted_binary);
                }
            }
        }

        Err(Error::Upgrade(
            "ant-node binary not found in zip archive".to_string(),
        ))
    }

    /// Replace the current binary with the new one.
    ///
    /// This is a blocking operation (filesystem I/O, and on Windows potentially
    /// retries with back-off). Call via `spawn_blocking` from async context.
    fn replace_binary(new_binary: &Path, target: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            // Preserve original permissions on Unix
            if let Ok(meta) = fs::metadata(target) {
                let perms = meta.permissions();
                fs::set_permissions(new_binary, perms)?;
            }
            // Atomic rename
            fs::rename(new_binary, target)?;
        }

        #[cfg(windows)]
        {
            let _ = target; // target is the current exe — self_replace handles it
                            // Retry with back-off: Windows file locks may delay replacement
            let delays = [500u64, 1000, 2000];
            let mut last_err = None;
            for (attempt, delay_ms) in delays.iter().enumerate() {
                match self_replace::self_replace(new_binary) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        warn!(
                            "self_replace attempt {} failed: {e}, retrying in {delay_ms}ms",
                            attempt + 1
                        );
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(*delay_ms));
                    }
                }
            }
            if let Some(e) = last_err {
                return Err(Error::Upgrade(format!(
                    "self_replace failed after retries: {e}"
                )));
            }
        }

        debug!("Binary replacement complete");
        Ok(())
    }

    /// Prepare for a restart after a successful upgrade.
    ///
    /// Returns the exit code that the process should use after graceful shutdown.
    /// The caller is responsible for triggering graceful shutdown (e.g. via
    /// `CancellationToken`) and then calling `std::process::exit()` with the
    /// returned code **after** all async cleanup has completed.
    ///
    /// **Service manager mode** (`stop_on_upgrade = true`):
    /// Returns exit code 0 on Unix or [`RESTART_EXIT_CODE`] on Windows so the
    /// service manager (systemd, launchd, Windows Service) restarts the process.
    ///
    /// **Standalone mode** (`stop_on_upgrade = false`):
    /// Spawns the new binary as a child process with the same arguments, then
    /// returns exit code 0.
    fn prepare_restart(&self, binary_path: &Path) -> Result<i32> {
        if self.stop_on_upgrade {
            let exit_code;

            #[cfg(unix)]
            {
                info!("Service manager mode: will exit with code 0 after graceful shutdown");
                exit_code = 0;
            }

            #[cfg(windows)]
            {
                let _ = binary_path;
                info!(
                    "Service manager mode: will exit with code {} after graceful shutdown",
                    RESTART_EXIT_CODE
                );
                exit_code = RESTART_EXIT_CODE;
            }

            #[cfg(not(any(unix, windows)))]
            {
                let _ = binary_path;
                warn!("Auto-restart not supported on this platform. Please restart manually.");
                exit_code = 0;
            }

            Ok(exit_code)
        } else {
            // Standalone mode: spawn new process, then exit after graceful shutdown
            let args: Vec<String> = env::args().skip(1).collect();

            info!("Spawning new process: {} {:?}", binary_path.display(), args);

            std::process::Command::new(binary_path)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .map_err(|e| Error::Upgrade(format!("Failed to spawn new binary: {e}")))?;

            info!("New process spawned, will exit after graceful shutdown");
            Ok(0)
        }
    }
}

/// Run the on-disk binary with `--version` and parse the reported version.
///
/// Returns `None` if the binary cannot be executed, times out, or the output
/// cannot be parsed.  Uses `tokio::process::Command` with a 5-second timeout
/// to avoid blocking the async runtime.
///
/// Output format is expected to be "ant-node X.Y.Z" or "ant-node X.Y.Z-rc.N".
async fn on_disk_version(binary_path: &Path) -> Option<Version> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new(binary_path)
            .arg("--version")
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version_str = stdout.trim().strip_prefix("ant-node ")?;
    Version::parse(version_str).ok()
}

/// Refuse a binary that does not report exactly `expected` from `--version`.
///
/// The ML-DSA signature covers the archive but not a version, so without this
/// a validly signed archive of one release could be served under another
/// release's name. Running the binary is the only way to learn what it is.
async fn check_binary_version(binary: &Path, expected: &Version) -> Result<()> {
    match on_disk_version(binary).await {
        Some(actual) if actual == *expected => Ok(()),
        Some(actual) => Err(Error::Upgrade(format!(
            "Version mismatch: manifest claims {expected} but the binary reports {actual}"
        ))),
        None => Err(Error::Upgrade(format!(
            "Version mismatch: manifest claims {expected} but the binary reports \
             no version (it could not be run, or its output was not understood)"
        ))),
    }
}

impl Default for AutoApplyUpgrader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_auto_apply_upgrader_creation() {
        let upgrader = AutoApplyUpgrader::new();
        assert!(
            !upgrader.current_version().to_string().is_empty(),
            "expected a non-empty current version"
        );
    }

    #[test]
    fn test_current_binary_path() {
        let result = AutoApplyUpgrader::current_binary_path();
        assert!(result.is_ok());
        let path = result.unwrap();
        assert!(path.exists() || path.to_string_lossy().contains("test"));
    }

    #[test]
    fn test_default_impl() {
        let upgrader = AutoApplyUpgrader::default();
        assert!(
            !upgrader.current_version().to_string().is_empty(),
            "expected a non-empty current version"
        );
    }

    /// Helper: create a tar.gz archive containing a fake binary.
    fn create_tar_gz_archive(dir: &Path, binary_name: &str, content: &[u8]) -> PathBuf {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let archive_path = dir.join("test.tar.gz");
        let file = File::create(&archive_path).unwrap();
        let encoder = GzEncoder::new(file, Compression::default());
        let mut builder = tar::Builder::new(encoder);

        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, binary_name, content)
            .unwrap();
        builder.finish().unwrap();

        archive_path
    }

    /// Helper: create a zip archive containing a fake binary.
    fn create_zip_archive(dir: &Path, binary_name: &str, content: &[u8]) -> PathBuf {
        create_zip_archive_with_method(dir, binary_name, content, zip::CompressionMethod::Stored)
    }

    /// Helper: create a zip archive containing a fake binary compressed with `method`.
    fn create_zip_archive_with_method(
        dir: &Path,
        binary_name: &str,
        content: &[u8],
        method: zip::CompressionMethod,
    ) -> PathBuf {
        use std::io::Write;

        let archive_path = dir.join("test.zip");
        let file = File::create(&archive_path).unwrap();
        let mut zip_writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default().compression_method(method);
        zip_writer.start_file(binary_name, options).unwrap();
        zip_writer.write_all(content).unwrap();
        zip_writer.finish().unwrap();

        archive_path
    }

    #[test]
    fn test_extract_binary_from_tar_gz() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"fake-binary-content";
        let archive = create_tar_gz_archive(dir.path(), "ant-node", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_ok());

        let extracted = result.unwrap();
        assert!(extracted.exists());
        assert_eq!(fs::read(&extracted).unwrap(), content);
    }

    #[test]
    fn test_extract_binary_from_zip() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"fake-binary-content";
        let archive = create_zip_archive(dir.path(), "ant-node", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_ok());

        let extracted = result.unwrap();
        assert!(extracted.exists());
        assert_eq!(fs::read(&extracted).unwrap(), content);
    }

    #[test]
    fn test_extract_binary_from_zip_with_exe() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"fake-windows-binary";
        let archive = create_zip_archive(dir.path(), "ant-node.exe", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_ok());

        let extracted = result.unwrap();
        assert!(extracted.exists());
        assert_eq!(fs::read(&extracted).unwrap(), content);
    }

    #[test]
    fn test_extract_binary_from_deflated_zip() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"fake-deflated-binary-content".repeat(1024);
        let archive = create_zip_archive_with_method(
            dir.path(),
            "ant-node",
            &content,
            zip::CompressionMethod::Deflated,
        );

        // Release zips use Deflate, so check the entry really is compressed.
        {
            let mut zip_archive = zip::ZipArchive::new(File::open(&archive).unwrap()).unwrap();
            let entry = zip_archive.by_index(0).unwrap();
            assert_eq!(entry.compression(), zip::CompressionMethod::Deflated);
            assert!(entry.compressed_size() < entry.size());
        }

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_ok());

        let extracted = result.unwrap();
        assert_eq!(fs::read(&extracted).unwrap(), content);
    }

    #[test]
    fn test_extract_binary_from_tar_gz_nested_path() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"nested-binary";
        let archive = create_tar_gz_archive(dir.path(), "some/nested/path/ant-node", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_ok());

        let extracted = result.unwrap();
        assert!(extracted.exists());
        assert_eq!(fs::read(&extracted).unwrap(), content);
    }

    #[test]
    fn test_extract_binary_unknown_format() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("bad_archive");
        fs::write(&archive_path, b"XX not a real archive").unwrap();

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive_path, dest.path());
        assert!(result.is_err());

        let err = result.unwrap_err().to_string();
        assert!(err.contains("Unknown archive format"));
    }

    #[test]
    fn test_extract_binary_missing_binary_in_tar_gz() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"not-the-binary";
        let archive = create_tar_gz_archive(dir.path(), "other-file", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_err());

        let err = result.unwrap_err().to_string();
        assert!(err.contains("not found in tar.gz archive"));
    }

    #[test]
    fn test_extract_binary_missing_binary_in_zip() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"not-the-binary";
        let archive = create_zip_archive(dir.path(), "other-file", content);

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive, dest.path());
        assert!(result.is_err());

        let err = result.unwrap_err().to_string();
        assert!(err.contains("not found in zip archive"));
    }

    #[test]
    fn test_extract_binary_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("empty");
        fs::write(&archive_path, b"").unwrap();

        let dest = tempfile::tempdir().unwrap();
        let result = AutoApplyUpgrader::extract_binary(&archive_path, dest.path());
        assert!(result.is_err());
    }

    // -- fetching from the sources and binding the version ---------------------

    use crate::config::UpgradeChannel;
    use crate::upgrade::test_http::{refused_base, TestServer};
    use crate::upgrade::UpgradeMonitor;
    use saorsa_pqc::api::sig::{ml_dsa_65, MlDsaSecretKey};
    use std::sync::OnceLock;

    const ARCHIVE_KEY: &str = "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz";
    const SIG_KEY: &str = "ant-node/1.1.0/ant-node-cli-linux-x64.tar.gz.sig";

    /// One generated keypair for the whole module (keygen is expensive).
    fn test_keypair() -> &'static (MlDsaPublicKey, MlDsaSecretKey) {
        static KP: OnceLock<(MlDsaPublicKey, MlDsaSecretKey)> = OnceLock::new();
        KP.get_or_init(|| ml_dsa_65().generate_keypair().unwrap())
    }

    /// A signed release whose `ant-node` is a script printing `ant-node {reports}`.
    struct Release {
        archive: Vec<u8>,
        sig: Vec<u8>,
        info: UpgradeInfo,
    }

    fn release(version: &str, reports: &str) -> Release {
        let dir = tempfile::tempdir().unwrap();
        let script = format!("#!/bin/sh\necho \"ant-node {reports}\"\n");
        let archive_path = create_tar_gz_archive(dir.path(), "ant-node", script.as_bytes());
        let archive = fs::read(archive_path).unwrap();
        let sig = ml_dsa_65()
            .sign_with_context(&test_keypair().1, &archive, signature::SIGNING_CONTEXT)
            .unwrap()
            .to_bytes();
        let info = UpgradeInfo {
            version: Version::parse(version).unwrap(),
            archive_key: ARCHIVE_KEY.to_string(),
            signature_key: SIG_KEY.to_string(),
            sha256: hex::encode(Sha256::digest(&archive)),
            size: archive.len() as u64,
        };
        Release { archive, sig, info }
    }

    fn upgrader_for(sources: Vec<String>) -> AutoApplyUpgrader {
        AutoApplyUpgrader::with_sources(Version::new(1, 0, 0), sources, test_keypair().0.clone())
    }

    fn serve_release(server: &TestServer, r: &Release) {
        server.serve(ARCHIVE_KEY, r.archive.clone());
        server.serve(SIG_KEY, r.sig.clone());
    }

    #[tokio::test]
    async fn archive_primary_fails_and_fallback_succeeds() {
        let r = release("1.1.0", "1.1.0");
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let dest = tempfile::tempdir().unwrap();
        let path = dest.path().join("archive");

        upgrader_for(vec![refused_base().await, fallback.base()])
            .fetch_archive(&r.info, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.archive);
    }

    #[tokio::test]
    async fn archive_primary_succeeds_and_fallback_is_not_contacted() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        let fallback = TestServer::start().await;
        serve_release(&primary, &r);
        serve_release(&fallback, &r);
        let dest = tempfile::tempdir().unwrap();

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_archive(&r.info, &dest.path().join("archive"))
            .await
            .unwrap();

        assert_eq!(fallback.hits(), 0);
    }

    #[tokio::test]
    async fn archive_size_mismatch_moves_to_the_next_source() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        let mut longer = r.archive.clone();
        longer.push(0);
        primary.serve(ARCHIVE_KEY, longer);
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let dest = tempfile::tempdir().unwrap();
        let path = dest.path().join("archive");

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_archive(&r.info, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.archive);
        assert_eq!(fallback.hits(), 1);
    }

    #[tokio::test]
    async fn archive_sha256_mismatch_moves_to_the_next_source() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        let mut flipped = r.archive.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xff;
        primary.serve(ARCHIVE_KEY, flipped);
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let dest = tempfile::tempdir().unwrap();
        let path = dest.path().join("archive");

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_archive(&r.info, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.archive);
        assert_eq!(fallback.hits(), 1);
    }

    #[tokio::test]
    async fn archive_both_sources_fail() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        let fallback = TestServer::start().await;
        fallback.respond(ARCHIVE_KEY, 403, "AccessDenied");
        let dest = tempfile::tempdir().unwrap();
        let path = dest.path().join("archive");

        let err = upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_archive(&r.info, &path)
            .await
            .unwrap_err()
            .to_string();

        assert!(
            err.contains("Release archive unavailable from all sources"),
            "{err}"
        );
        assert!(
            err.contains("status 404") && err.contains("status 403"),
            "{err}"
        );
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn archive_over_the_size_limit_is_refused_before_download() {
        let mut r = release("1.1.0", "1.1.0");
        r.info.size = MAX_ARCHIVE_SIZE_BYTES as u64 + 1;
        let primary = TestServer::start().await;
        serve_release(&primary, &r);
        let dest = tempfile::tempdir().unwrap();

        assert!(upgrader_for(vec![primary.base()])
            .fetch_archive(&r.info, &dest.path().join("archive"))
            .await
            .is_err());
        assert_eq!(primary.hits(), 0);
    }

    /// Write `r`'s archive into a fresh directory, as the download step does
    /// before the signature is fetched.
    fn archive_on_disk(r: &Release) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive");
        fs::write(&path, &r.archive).unwrap();
        (dir, path)
    }

    /// A correctly sized signature that does not verify over `r`'s archive:
    /// a genuine signature over a different archive, as a stale mirror would
    /// serve.
    fn stale_signature() -> Vec<u8> {
        release("1.0.9", "1.0.9").sig
    }

    #[tokio::test]
    async fn signature_primary_fails_and_fallback_succeeds() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        primary.respond(SIG_KEY, 403, "AccessDenied");
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let (dir, archive) = archive_on_disk(&r);
        let path = dir.path().join("signature");

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_signature(&r.info, &archive, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.sig);
    }

    #[tokio::test]
    async fn signature_of_the_wrong_length_moves_to_the_next_source() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        primary.serve(SIG_KEY, r.sig[..SIGNATURE_SIZE - 1].to_vec());
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let (dir, archive) = archive_on_disk(&r);
        let path = dir.path().join("signature");

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_signature(&r.info, &archive, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.sig);
        assert_eq!(fallback.hits(), 1);
    }

    /// A correctly sized signature that does not verify moves on to the next
    /// source instead of failing the upgrade.
    #[tokio::test]
    async fn signature_that_does_not_verify_moves_to_the_next_source() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        primary.serve(SIG_KEY, stale_signature());
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let (dir, archive) = archive_on_disk(&r);
        let path = dir.path().join("signature");

        upgrader_for(vec![primary.base(), fallback.base()])
            .fetch_signature(&r.info, &archive, &path)
            .await
            .unwrap();

        assert_eq!(fs::read(&path).unwrap(), r.sig);
        assert_eq!(fallback.hits(), 1);
    }

    /// End to end: an invalid signature on the primary and the authentic one
    /// on the fallback still upgrades.
    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_primary_signature_and_valid_fallback_upgrades() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        primary.serve(ARCHIVE_KEY, r.archive.clone());
        primary.serve(SIG_KEY, stale_signature());
        let fallback = TestServer::start().await;
        serve_release(&fallback, &r);
        let dest = tempfile::tempdir().unwrap();

        let binary = upgrader_for(vec![primary.base(), fallback.base()])
            .download_verify_extract(&r.info, dest.path(), None)
            .await
            .unwrap();

        assert_eq!(on_disk_version(&binary).await, Some(Version::new(1, 1, 0)));
        assert_eq!(
            fs::read(dest.path().join("signature")).unwrap(),
            r.sig,
            "the fallback's signature must be the one kept"
        );
    }

    /// End to end: when no source has a signature that verifies, the upgrade
    /// is refused, nothing is extracted and nothing is cached.
    #[tokio::test]
    async fn both_signatures_invalid_is_refused() {
        let r = release("1.1.0", "1.1.0");
        let primary = TestServer::start().await;
        let fallback = TestServer::start().await;
        for server in [&primary, &fallback] {
            server.serve(ARCHIVE_KEY, r.archive.clone());
            server.serve(SIG_KEY, stale_signature());
        }
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = BinaryCache::new_with_verify_key(
            cache_dir.path().to_path_buf(),
            test_keypair().0.clone(),
        );
        let dest = tempfile::tempdir().unwrap();

        let err = upgrader_for(vec![primary.base(), fallback.base()])
            .download_verify_extract(&r.info, dest.path(), Some(&cache))
            .await
            .unwrap_err()
            .to_string();

        assert!(
            err.contains("Release signature unavailable from all sources"),
            "{err}"
        );
        assert_eq!(err.matches("signature does not verify").count(), 2, "{err}");
        assert!(!dest.path().join("ant-node").exists());
        assert!(!dest.path().join("signature").exists());
        assert!(fs::read_dir(cache_dir.path()).unwrap().next().is_none());
    }

    /// The manifest comes from one origin and the archive and signature from the other.
    #[cfg(unix)]
    #[tokio::test]
    async fn manifest_from_one_source_and_archive_from_the_other() {
        let r = release("1.1.0", "1.1.0");
        let a = TestServer::start().await;
        let b = TestServer::start().await;
        a.serve(
            "ant-node/manifest.json",
            serde_json::json!({
                "schema_version": 1,
                "product": "ant-node",
                "version": "1.1.0",
                "platforms": {
                    "linux-x64": {
                        "key": ARCHIVE_KEY,
                        "size": r.info.size,
                        "sha256": r.info.sha256,
                        "signature_key": SIG_KEY,
                    }
                }
            })
            .to_string(),
        );
        serve_release(&b, &r);
        let sources = vec![a.base(), b.base()];

        let info = UpgradeMonitor::with_sources(
            UpgradeChannel::Stable,
            Version::new(1, 0, 0),
            sources.clone(),
            Some("linux-x64"),
        )
        .check_for_updates()
        .await
        .unwrap()
        .unwrap();
        assert_eq!(info, r.info);

        let cache_dir = tempfile::tempdir().unwrap();
        let cache = BinaryCache::new_with_verify_key(
            cache_dir.path().to_path_buf(),
            test_keypair().0.clone(),
        );
        let dest = tempfile::tempdir().unwrap();
        let binary = upgrader_for(sources)
            .download_verify_extract(&info, dest.path(), Some(&cache))
            .await
            .unwrap();

        assert_eq!(on_disk_version(&binary).await, Some(Version::new(1, 1, 0)));
        assert!(cache.cached_archive_path("1.1.0").exists());
    }

    /// A validly signed archive whose binary is another version is refused and never cached.
    #[cfg(unix)]
    #[tokio::test]
    async fn version_mismatch_is_refused_and_not_cached() {
        let r = release("1.1.0", "9.9.9");
        let primary = TestServer::start().await;
        serve_release(&primary, &r);
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = BinaryCache::new_with_verify_key(
            cache_dir.path().to_path_buf(),
            test_keypair().0.clone(),
        );
        let dest = tempfile::tempdir().unwrap();

        let err = upgrader_for(vec![primary.base()])
            .download_verify_extract(&r.info, dest.path(), Some(&cache))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Upgrade(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "upgrade error: Version mismatch: manifest claims 1.1.0 but the binary reports 9.9.9"
        );
        assert!(!cache.cached_archive_path("1.1.0").exists());
        assert!(fs::read_dir(cache_dir.path()).unwrap().next().is_none());
    }

    /// A binary that cannot report a version is refused too.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_binary_that_reports_no_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ant-node");
        fs::write(&bin, b"not a program").unwrap();

        let err = check_binary_version(&bin, &Version::new(1, 1, 0))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Version mismatch: manifest claims 1.1.0 but the binary reports"),
            "{err}"
        );
    }

    /// A cached archive whose binary fails the version check is not used: the
    /// upgrader falls through to a fresh download.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_mislabelled_cache_hit_falls_through_to_a_fresh_download() {
        let good = release("1.1.0", "1.1.0");
        let bad = release("1.1.0", "1.0.5");
        let cache_dir = tempfile::tempdir().unwrap();
        let cache = BinaryCache::new_with_verify_key(
            cache_dir.path().to_path_buf(),
            test_keypair().0.clone(),
        );
        let staging = tempfile::tempdir().unwrap();
        fs::write(staging.path().join("a"), &bad.archive).unwrap();
        fs::write(staging.path().join("s"), &bad.sig).unwrap();
        cache
            .store_archive(
                "1.1.0",
                &staging.path().join("a"),
                &staging.path().join("s"),
            )
            .unwrap();

        let primary = TestServer::start().await;
        serve_release(&primary, &good);
        let dest = tempfile::tempdir().unwrap();
        let binary = upgrader_for(vec![primary.base()])
            .with_binary_cache(cache)
            .resolve_upgrade_binary(&good.info, dest.path(), "1.1.0")
            .await
            .unwrap();

        assert_eq!(on_disk_version(&binary).await, Some(Version::new(1, 1, 0)));
        assert!(
            primary.hits() >= 2,
            "archive and signature must be downloaded"
        );
    }
}
