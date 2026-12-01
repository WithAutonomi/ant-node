//! Where upgrades come from.
//!
//! This is the only place the release origins are named. Every release is
//! published to both origins, which mirror each other byte for byte:
//!
//! 1. `https://downloads.autonomi.com`: the primary, a Cloudflare Worker in
//!    front of the R2 bucket.
//! 2. `https://autonomi-releases.lon1.digitaloceanspaces.com`: the fallback,
//!    the plain `DigitalOcean` Spaces origin. Not the Spaces CDN hostname, which
//!    is itself fronted by Cloudflare and so would share the primary's failure
//!    modes.
//!
//! The sources are compiled in and deliberately not configurable: there is no
//! config field, CLI flag or environment variable for them. A test build that
//! needs other origins changes these constants. See ADR-0031.
//!
//! Each object (the manifest, the archive, the signature) is fetched on its
//! own: every source is tried in order and the first acceptable response
//! wins, so a manifest from one origin may be paired with an archive from the
//! other. The fallback is only consulted when the primary fails.

use crate::config::UpgradeChannel;
use crate::logging::warn;
use crate::upgrade::traffic::{self, UpgradeFetch};

/// Release origins, primary first.
pub const SOURCES: [&str; 2] = [
    "https://downloads.autonomi.com",
    "https://autonomi-releases.lon1.digitaloceanspaces.com",
];

/// Key of the release manifest that names the current full release.
pub const MANIFEST_KEY: &str = "ant-node/manifest.json";

/// The release origins as owned strings, primary first.
///
/// Only the top-level constructors call this. Everything below them takes the
/// source list as an argument, which is what lets tests point it at a local
/// server.
#[must_use]
pub fn default_sources() -> Vec<String> {
    SOURCES.iter().map(|s| (*s).to_string()).collect()
}

/// The manifest keys a node on `channel` reads.
///
/// Both channels read the one full-release manifest today. The beta channel
/// keeps its selection rules (see ADR-0010), but no beta build is
/// discoverable until a beta pointer is published: when one is, its key is
/// added to the beta list here and selection picks the highest eligible
/// version across all the manifests read.
#[must_use]
pub fn manifest_keys(channel: UpgradeChannel) -> Vec<String> {
    match channel {
        UpgradeChannel::Stable | UpgradeChannel::Beta => vec![MANIFEST_KEY.to_string()],
    }
}

/// URL of `key` on the origin at `base`.
#[must_use]
pub fn object_url(base: &str, key: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), key)
}

/// Fetch `key` from each source in turn and return the first body that
/// `accept` takes.
///
/// A source fails if the request errors or times out, returns a non-2xx
/// status, sends a body longer than `max_len`, or sends a body that `accept`
/// rejects. One attempt is made per source. Each body read in full is counted
/// with [`traffic::record_rx`] and each failed attempt with
/// [`traffic::record_error`].
///
/// # Errors
///
/// Returns one reason per source, in the form `{base}: {reason}`, if no
/// source yields an acceptable body.
pub async fn fetch_from_sources<T, F>(
    client: &reqwest::Client,
    sources: &[String],
    key: &str,
    kind: UpgradeFetch,
    max_len: usize,
    accept: F,
) -> std::result::Result<T, Vec<String>>
where
    F: Fn(&[u8]) -> std::result::Result<T, String>,
{
    let mut reasons = Vec::with_capacity(sources.len());

    for (i, base) in sources.iter().enumerate() {
        let attempt = match fetch_body(client, &object_url(base, key), max_len).await {
            Ok(body) => {
                traffic::record_rx(kind, body.len());
                accept(&body)
            }
            Err(reason) => Err(reason),
        };

        match attempt {
            Ok(value) => return Ok(value),
            Err(reason) => {
                traffic::record_error(kind);
                if i + 1 < sources.len() {
                    warn!(
                        "Upgrade source {base} failed for {key}: {reason}; trying the next source"
                    );
                }
                reasons.push(format!("{base}: {reason}"));
            }
        }
    }

    Err(reasons)
}

/// GET `url` and read the whole body, refusing anything over `max_len` bytes.
async fn fetch_body(
    client: &reqwest::Client,
    url: &str,
    max_len: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    let status = response.status();
    if !status.is_success() {
        return Err(format!("status {status}"));
    }

    let too_large = || format!("body larger than {max_len} bytes");
    if let Some(len) = response.content_length() {
        if len > max_len as u64 {
            return Err(too_large());
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read body: {e}"))?
    {
        if body.len() + chunk.len() > max_len {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sources_are_the_two_origins_primary_first() {
        assert_eq!(
            default_sources(),
            vec![
                "https://downloads.autonomi.com".to_string(),
                "https://autonomi-releases.lon1.digitaloceanspaces.com".to_string(),
            ]
        );
    }

    #[test]
    fn both_channels_read_the_full_release_manifest() {
        assert_eq!(
            manifest_keys(UpgradeChannel::Stable),
            vec!["ant-node/manifest.json".to_string()]
        );
        assert_eq!(
            manifest_keys(UpgradeChannel::Beta),
            vec!["ant-node/manifest.json".to_string()]
        );
    }

    #[test]
    fn object_url_joins_base_and_key() {
        assert_eq!(
            object_url("https://downloads.autonomi.com", "ant-node/manifest.json"),
            "https://downloads.autonomi.com/ant-node/manifest.json"
        );
        assert_eq!(
            object_url("http://127.0.0.1:1/", "a/b"),
            "http://127.0.0.1:1/a/b"
        );
    }
}
