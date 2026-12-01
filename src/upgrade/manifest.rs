//! The release manifest: the document a node reads to discover an upgrade.
//!
//! Each release origin serves `ant-node/manifest.json`, which names the
//! current full release and gives the archive key, size and SHA-256 for each
//! platform. A manifest is only accepted if it passes [`parse_manifest`];
//! anything else counts as that origin failing.

use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Once;

use crate::logging::info;

/// Largest manifest body accepted (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// The only manifest schema this build understands.
const SCHEMA_VERSION: u64 = 1;

/// The product a manifest must name.
const PRODUCT: &str = "ant-node";

/// A validated release manifest, reduced to what this node needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    /// The release version.
    pub version: Version,
    /// The entry for this node's platform, if the release has one.
    ///
    /// A manifest without one is valid but offers this node no upgrade.
    pub platform: Option<PlatformEntry>,
}

/// One platform's archive in a release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformEntry {
    /// Key of the archive, relative to the origin root.
    pub key: String,
    /// Archive size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the archive.
    pub sha256: String,
    /// Key of the detached ML-DSA-65 signature over the archive.
    pub signature_key: String,
}

/// The manifest as published. Unknown fields are ignored.
#[derive(Deserialize)]
struct RawManifest {
    schema_version: u64,
    product: String,
    version: String,
    #[serde(default)]
    platforms: BTreeMap<String, serde_json::Value>,
}

/// The manifest name for the platform this binary was built for.
///
/// Returns `None` on any platform that has no published build; such a node
/// never upgrades. The mapping is exact on purpose.
#[must_use]
pub fn current_platform() -> Option<&'static str> {
    platform_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// The manifest name for an OS and architecture pair, as `std::env::consts`
/// names them.
#[must_use]
pub fn platform_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("linux-x64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        ("macos", "x86_64") => Some("macos-x64"),
        ("macos", "aarch64") => Some("macos-arm64"),
        ("windows", "x86_64") => Some("windows-x64"),
        _ => None,
    }
}

/// Log, once per process, that this platform never gets an upgrade.
pub fn log_unsupported_platform_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        info!(
            "No release is published for {}-{}; automatic upgrades will never find one for this platform",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
    });
}

/// Parse and validate a manifest body, keeping only `platform`'s entry.
///
/// # Errors
///
/// Returns the reason the manifest is rejected: it is over
/// [`MAX_MANIFEST_BYTES`], is not JSON, has a `schema_version` other than 1,
/// names another product, has a version that is not semver, or has an entry
/// for `platform` that is incomplete or whose keys are not plain relative
/// paths.
pub fn parse_manifest(
    body: &[u8],
    platform: Option<&str>,
) -> std::result::Result<ReleaseManifest, String> {
    if body.len() > MAX_MANIFEST_BYTES {
        return Err(format!("manifest larger than {MAX_MANIFEST_BYTES} bytes"));
    }

    let raw: RawManifest =
        serde_json::from_slice(body).map_err(|e| format!("invalid manifest: {e}"))?;

    if raw.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported manifest schema_version {}",
            raw.schema_version
        ));
    }
    if raw.product != PRODUCT {
        return Err(format!("manifest is for product {:?}", raw.product));
    }
    let version = Version::parse(&raw.version)
        .map_err(|e| format!("manifest version {:?} is not semver: {e}", raw.version))?;

    let platform = match platform.and_then(|p| raw.platforms.get(p).map(|v| (p, v))) {
        Some((name, value)) => {
            let entry: PlatformEntry = serde_json::from_value(value.clone())
                .map_err(|e| format!("manifest entry for {name} is invalid: {e}"))?;
            Some(
                validate_entry(entry)
                    .map_err(|e| format!("manifest entry for {name} is invalid: {e}"))?,
            )
        }
        None => None,
    };

    Ok(ReleaseManifest { version, platform })
}

/// Check a platform entry's fields, normalising its SHA-256 to lowercase.
///
/// # Errors
///
/// Returns the reason the entry is rejected.
pub fn validate_entry(mut entry: PlatformEntry) -> std::result::Result<PlatformEntry, String> {
    if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("sha256 is not 64 hex characters".to_string());
    }
    entry.sha256.make_ascii_lowercase();
    validate_key(&entry.key).map_err(|e| format!("key {:?} {e}", entry.key))?;
    validate_key(&entry.signature_key)
        .map_err(|e| format!("signature_key {:?} {e}", entry.signature_key))?;
    Ok(entry)
}

/// Check that a key is a plain path relative to the origin root.
///
/// A key is joined straight onto an origin's base URL, so it must mean the
/// same thing as a URL path as it does as an object key. Each `/`-separated
/// segment may use only ASCII letters, digits and `.`, `_`, `-`, `+`, `~`,
/// none of which URL parsing treats specially. That excludes `?` and `#`
/// (which would start a query or fragment), `%` (which would let an encoded
/// `..` be normalised into traversal), `:`, whitespace and backslashes.
/// Empty, `.` and `..` segments are rejected too, since URL parsing collapses
/// them.
///
/// No prefix is required: test builds read manifests whose keys start with
/// `staging/` rather than `ant-node/`.
fn validate_key(key: &str) -> std::result::Result<(), String> {
    if key.is_empty() {
        return Err("is empty".to_string());
    }
    if key.contains("://") {
        return Err("has a scheme".to_string());
    }
    if key.starts_with('/') {
        return Err("starts with '/'".to_string());
    }
    if key.contains('\\') {
        return Err("contains a backslash".to_string());
    }
    for segment in key.split('/') {
        match segment {
            ".." => return Err("has a '..' segment".to_string()),
            "." => return Err("has a '.' segment".to_string()),
            "" => return Err("has an empty segment".to_string()),
            _ => {}
        }
    }
    if let Some(c) = key
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '~')))
    {
        return Err(format!("contains {c:?}, which is not allowed in a key"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod tests {
    use super::*;

    pub const SHA: &str = "189cfe7c3b9e7d4b15a96a9436ea7cc98214e4c61a44300fc1afd52fe03ab0a1";

    /// A manifest body for `version` with one `platform` entry.
    pub fn manifest_json(version: &str, platform: &str, key: &str, sha: &str) -> String {
        serde_json::json!({
            "schema_version": 1,
            "product": "ant-node",
            "version": version,
            "tag": format!("v{version}"),
            "source_repo": "example/ant-node",
            "published_at": "2026-11-05T21:14:41Z",
            "platforms": {
                platform: {
                    "key": key,
                    "size": 10,
                    "sha256": sha,
                    "content_type": "application/gzip",
                    "signature_key": format!("{key}.sig"),
                }
            }
        })
        .to_string()
    }

    fn with_key(key: &str) -> String {
        manifest_json("0.24.0", "linux-x64", key, SHA)
    }

    #[test]
    fn the_live_manifest_shape_parses() {
        let body = manifest_json(
            "0.24.0",
            "linux-x64",
            "ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz",
            SHA,
        );
        let m = parse_manifest(body.as_bytes(), Some("linux-x64")).unwrap();
        assert_eq!(m.version, Version::new(0, 24, 0));
        let entry = m.platform.unwrap();
        assert_eq!(entry.key, "ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz");
        assert_eq!(
            entry.signature_key,
            "ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz.sig"
        );
        assert_eq!(entry.size, 10);
        assert_eq!(entry.sha256, SHA);
    }

    #[test]
    fn a_manifest_without_this_platform_is_valid_with_no_entry() {
        let body = manifest_json("0.24.0", "linux-x64", "ant-node/a.tar.gz", SHA);
        let m = parse_manifest(body.as_bytes(), Some("macos-arm64")).unwrap();
        assert!(m.platform.is_none());
        let m = parse_manifest(body.as_bytes(), None).unwrap();
        assert!(m.platform.is_none());
    }

    #[test]
    fn a_staging_key_is_accepted() {
        let body = with_key("staging/ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz");
        assert!(parse_manifest(body.as_bytes(), Some("linux-x64")).is_ok());
    }

    /// Bad keys, each with a word its rejection reason must contain.
    const BAD_KEYS: &[(&str, &str)] = &[
        ("https://evil.example/a.tar.gz", "scheme"),
        ("file://a.tar.gz", "scheme"),
        ("/ant-node/a.tar.gz", "starts with"),
        ("ant-node/../a.tar.gz", ".."),
        ("..", ".."),
        ("ant-node/./a.tar.gz", "'.' segment"),
        ("ant-node//a.tar.gz", "empty segment"),
        ("ant-node/", "empty segment"),
        ("ant-node\\a.tar.gz", "backslash"),
        ("", "empty"),
        // URL syntax that would change which object is requested.
        ("ant-node/a.tar.gz?x=1", "'?'"),
        ("ant-node/a.tar.gz#frag", "'#'"),
        ("ant-node/%2e%2e/a.tar.gz", "'%'"),
        ("ant-node/%2E%2E/a.tar.gz", "'%'"),
        ("ant-node%2Fa.tar.gz", "'%'"),
        ("ant-node/a b.tar.gz", "' '"),
        ("c:/a.tar.gz", "':'"),
        ("ant-node/a.tar.gz\n", "'\\n'"),
    ];

    #[test]
    fn each_key_rule_rejects_its_bad_key() {
        for (key, why) in BAD_KEYS {
            let err = parse_manifest(with_key(key).as_bytes(), Some("linux-x64")).unwrap_err();
            assert!(err.contains("key"), "key {key:?}: {err}");
            assert!(err.contains(why), "key {key:?}: {err}");
        }
    }

    #[test]
    fn each_key_rule_rejects_its_bad_signature_key() {
        for (key, why) in BAD_KEYS {
            let mut v: serde_json::Value =
                serde_json::from_str(&with_key("ant-node/a.tar.gz")).unwrap();
            v["platforms"]["linux-x64"]["signature_key"] = (*key).into();
            let err = parse_manifest(v.to_string().as_bytes(), Some("linux-x64")).unwrap_err();
            assert!(
                err.contains("signature_key"),
                "signature_key {key:?}: {err}"
            );
            assert!(err.contains(why), "signature_key {key:?}: {err}");
        }
    }

    #[test]
    fn real_key_shapes_are_accepted() {
        for key in [
            "ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz",
            "ant-node/0.24.0/ant-node-cli-windows-x64.zip",
            "ant-node/0.25.0-beta.1/ant-node-cli-macos-arm64.tar.gz",
            "ant-node/0.25.0+build.7/ant-node-cli_linux~x64.tar.gz",
            "staging/ant-node/0.24.0/ant-node-cli-linux-x64.tar.gz",
        ] {
            assert!(
                parse_manifest(with_key(key).as_bytes(), Some("linux-x64")).is_ok(),
                "{key}"
            );
        }
    }

    #[test]
    fn a_dotted_name_that_is_not_a_parent_segment_is_accepted() {
        let body = with_key("ant-node/0.24.0/..ant-node..tar.gz");
        assert!(parse_manifest(body.as_bytes(), Some("linux-x64")).is_ok());
    }

    #[test]
    fn header_fields_are_checked() {
        let base: serde_json::Value = serde_json::from_str(&with_key("ant-node/a.tar.gz")).unwrap();

        let mut v = base.clone();
        v["schema_version"] = 2.into();
        assert!(parse_manifest(v.to_string().as_bytes(), Some("linux-x64"))
            .unwrap_err()
            .contains("schema_version"));

        let mut v = base.clone();
        v["product"] = "ant-client".into();
        assert!(parse_manifest(v.to_string().as_bytes(), Some("linux-x64"))
            .unwrap_err()
            .contains("product"));

        let mut v = base.clone();
        v["version"] = "latest".into();
        assert!(parse_manifest(v.to_string().as_bytes(), Some("linux-x64"))
            .unwrap_err()
            .contains("semver"));

        let mut v = base;
        v.as_object_mut().unwrap().remove("schema_version");
        assert!(parse_manifest(v.to_string().as_bytes(), Some("linux-x64")).is_err());
    }

    #[test]
    fn this_platforms_entry_must_be_complete() {
        for field in ["key", "size", "sha256", "signature_key"] {
            let mut v: serde_json::Value =
                serde_json::from_str(&with_key("ant-node/a.tar.gz")).unwrap();
            v["platforms"]["linux-x64"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                parse_manifest(v.to_string().as_bytes(), Some("linux-x64")).is_err(),
                "missing {field} must be rejected"
            );
        }
    }

    #[test]
    fn sha256_must_be_64_hex_characters() {
        let short = manifest_json("0.24.0", "linux-x64", "ant-node/a.tar.gz", "abc");
        assert!(parse_manifest(short.as_bytes(), Some("linux-x64")).is_err());

        let not_hex = manifest_json("0.24.0", "linux-x64", "ant-node/a.tar.gz", &"z".repeat(64));
        assert!(parse_manifest(not_hex.as_bytes(), Some("linux-x64")).is_err());

        let upper = manifest_json(
            "0.24.0",
            "linux-x64",
            "ant-node/a.tar.gz",
            &SHA.to_ascii_uppercase(),
        );
        let m = parse_manifest(upper.as_bytes(), Some("linux-x64")).unwrap();
        assert_eq!(m.platform.unwrap().sha256, SHA);
    }

    #[test]
    fn invalid_json_and_oversize_bodies_are_rejected() {
        assert!(parse_manifest(b"not json", Some("linux-x64")).is_err());
        let big = vec![b' '; MAX_MANIFEST_BYTES + 1];
        assert!(parse_manifest(&big, Some("linux-x64"))
            .unwrap_err()
            .contains("larger than"));
    }

    #[test]
    fn platform_mapping_is_exact() {
        assert_eq!(platform_for("linux", "x86_64"), Some("linux-x64"));
        assert_eq!(platform_for("linux", "aarch64"), Some("linux-arm64"));
        assert_eq!(platform_for("macos", "x86_64"), Some("macos-x64"));
        assert_eq!(platform_for("macos", "aarch64"), Some("macos-arm64"));
        assert_eq!(platform_for("windows", "x86_64"), Some("windows-x64"));
        assert_eq!(platform_for("windows", "aarch64"), None);
        assert_eq!(platform_for("linux", "x86"), None);
        assert_eq!(platform_for("freebsd", "x86_64"), None);
    }
}
