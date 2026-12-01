# ADR-0031: Discover and download upgrades from release manifests on two fixed origins

- **Status:** Proposed
- **Date:** 2026-11-30
- **Decision owners:** Chris O'Neil
- **Reviewers:** To be assigned at review
- **Supersedes:** none
- **Superseded by:** none
- **Related:** Linear V2-1991, INFRA-732; ADR-0010; `src/upgrade/sources.rs`, `src/upgrade/manifest.rs`, `src/upgrade/monitor.rs`, `src/upgrade/apply.rs`

## Context

Nodes auto-upgraded by polling the GitHub releases API for `WithAutonomi/ant-node`, choosing the
highest eligible tag (ADR-0010), and downloading the platform archive and its `.sig` from the
release's assets. The repository was named by the `upgrade.github_repo` config field.

The `WithAutonomi` GitHub organisation is suspended. The releases API returns 404, so no node can
discover an upgrade, and the release archives on GitHub are gone too. Upgrades are the only way to
move the fleet forward, including to fix a bad release, so the upgrade path cannot depend on an
origin we do not control.

Every release is now published by our own pipeline to two origins that mirror each other byte for
byte:

| Role | Base URL | What it is |
| -- | -- | -- |
| Primary | `https://downloads.autonomi.com` | Cloudflare Worker in front of the R2 bucket |
| Fallback | `https://autonomi-releases.lon1.digitaloceanspaces.com` | DigitalOcean Spaces, plain origin |

Each origin serves `ant-node/manifest.json`, which names the current full release and gives, for
each platform, the archive key, size, SHA-256 and signature key. Keys are relative to the origin
root, so any object's URL is `{base}/{key}` on either origin.

## Decision Drivers

- Upgrades must not depend on GitHub, or on any single origin.
- ML-DSA-65 signature verification against the embedded key stays the authoritative gate.
- The upgrade path is how a bad release is fixed, so it should be hard to misconfigure.
- Existing log lines are matched by rollout tooling and must not change.
- No new dependencies.

## Considered Options

1. Keep GitHub as the source and move the repository elsewhere on GitHub.
2. Read the worker-generated `latest.json` from the primary only.
3. Read `ant-node/manifest.json` from two compiled-in origins, falling back per object.
4. Option 3, but with the origins configurable.
5. Option 3, keeping GitHub as a third source.

## Decision

We will discover and download upgrades from `ant-node/manifest.json` on two compiled-in origins,
the R2 primary and the Spaces fallback, and remove every piece of GitHub upgrade code.

**Sources.** `src/upgrade/sources.rs` is the only place the origins and the manifest key are
named. The fetch code takes the source list as an argument; only the top-level constructors pass
the constants. The fallback is the plain Spaces origin, not the Spaces CDN hostname, because that
hostname is fronted by Cloudflare like the primary.

**Sources are deliberately not configurable.** There is no config field, CLI flag or environment
variable for them, and `upgrade.github_repo` is removed (old config files that carry it still
load, because nothing declares `deny_unknown_fields`). A setting that points nodes elsewhere is a
setting that can point them at the wrong place, and the upgrade path is the one we need to work
when everything else has gone wrong. A test build that needs other origins changes the constants
in source.

**Per-object fallback.** The manifest, the archive and the signature are each fetched on their
own: the primary first, then the fallback, one attempt per source per check, no retry loop. A
source fails on a request error or timeout, a non-2xx status (a missing object is 404 on R2 and
403 on Spaces), or a body that does not pass that object's checks. A manifest from one origin may
be paired with an archive from the other. The fallback is only consulted when the primary fails;
the two manifests are never compared.

**The manifest is the discovery document.** `latest.json` is never read: it is built by the
worker, does not exist on Spaces, and will be removed. A manifest is accepted only if its body is
at most 1 MiB of JSON, `schema_version` is 1, `product` is `ant-node`, `version` is semver, and,
if it has an entry for this platform, that entry has `key`, `size`, a 64-hex-character `sha256`
and `signature_key`, with both keys plain relative paths. A key is joined straight onto the
origin's base URL, so it must mean the same as a URL path as it does as an object key: each
`/`-separated segment may use only ASCII letters, digits and `.`, `_`, `-`, `+`, `~`, and empty,
`.` and `..` segments are rejected. That rules out a scheme, a leading `/`, a backslash, and the
URL syntax that would change which object is requested: `?`, `#`, and `%` (so no encoded
traversal). No prefix is required, so test builds can use `staging/`. A valid
manifest with no entry for this platform is not a failure; it offers no upgrade. The platform
mapping is exact (`linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`, `windows-x64`), and
any other platform never upgrades.

**Selection.** The ADR-0010 channel rules run unchanged over the list of fetched manifests:
newer than the running version, eligible for the channel, not a redundant beta promotion, has an
entry for this platform; the highest version wins. This answers ADR-0010's review trigger about
channel selection no longer being semver-on-tag: selection is now semver on the manifest's
`version`, with the same rules.

**Verification order.**

1. The archive's length and SHA-256 must match the manifest. A mismatch fails that source.
2. The signature must be exactly `SIGNATURE_SIZE` bytes, and the ML-DSA-65 signature must verify
   over the accepted archive against the embedded key. Either failure fails that source, so a
   correctly sized but invalid or stale signature on the primary falls back to the fallback's.
   ML-DSA verification is the authoritative gate; if no source has a signature that verifies, the
   upgrade is refused.
3. After extraction, the binary is run with `--version` and must report exactly the manifest's
   version, or the upgrade is refused with `Version mismatch: manifest claims X but the binary
   reports Y`.

**Version binding.** The signature covers the archive but not a version, so without step 4 a
validly signed archive of one release could be served under another release's name. This check
(step 3) runs on every path that yields an extracted binary, including both binary-cache hits. On
the download path it runs before the archive is stored in the binary cache, so a mislabelled
archive is never cached; a cache hit that fails it falls through to a fresh download.

**Disk cache.** The shared release cache stores each validated manifest's body as fetched, with
every platform's entry, in `release-manifest.json`, locked by `release-manifest.lock`, keyed by
the manifest keys it was fetched for. Every read re-parses and re-validates the bodies for the
reader's own platform. The cache directory is shared by every ant-node process of the user, which
can include builds for different platforms on one host (`x86_64` and `aarch64` under Rosetta), so
nothing platform-specific is cached. Older nodes use `releases.json` and `releases.lock` in the same directory during a
rollout; the new cache never reads or writes them.

**The beta seam.** The beta channel keeps its flag and ADR-0010's rules, but there is no beta
pointer yet: `manifest_keys(channel)` returns the one full-release key for both channels. When a
beta pointer is published, its key is added to the beta list there and selection picks across
both manifests.

## Consequences

### Positive

- Nodes can discover and apply upgrades again, without GitHub.
- An outage of either origin alone does not stop upgrades.
- The archive is bound to the manifest's size, hash and version as well as the signature, so a
  validly signed archive of another release cannot be installed under the wrong version.
- Nothing in configuration can redirect the upgrade path.

### Negative / Trade-offs

- **The manifest is unsigned.** A party who can write to an origin can point nodes at any
  validly signed release newer than the one they run. They cannot make a node run an unsigned
  binary, or one that reports a version other than the manifest's. Signing the manifest is later
  work.
- **No beta build is discoverable** until a beta pointer is published and its key added to the
  list in `sources.rs`.
- Changing the origins needs a new release; there is no runtime override.
- If the primary is down and the fallback serves an older manifest while a staged rollout is
  pending, the node sees no upgrade and resets its rollout timer, as it does today when a release
  disappears. Both buckets are written in the same pipeline job, so this was accepted.
- Public items are removed from `ant_node::upgrade` (`GitHubRelease`, `Asset`,
  `find_platform_asset`, `version_from_tag`, the legacy `Upgrader` and `perform_upgrade`), and
  `UpgradeConfig::github_repo` is removed.

### Neutral / Operational

- Manifest requests keep their 30-second timeout and archive and signature requests their
  5-minute timeout; the user agent and the 200 MiB archive cap are unchanged.
- Existing log lines are unchanged. Two are new: a `warn` reading
  `Upgrade source {base} failed for {key}: {reason}; trying the next source`, and the check error
  `Release manifest unavailable from all sources: {reasons}`.
- The upgrade traffic summary keeps its `binary_*` fields, which now always read zero.
- The manifest is published by `scripts/release_upload.py` in `autonomi/ci-templates`, only for a
  full release.

## Validation

- Unit tests run the fetch code against a local listener: primary success without touching the
  fallback; fallback after a connection error, 404, 403, invalid JSON, wrong product,
  `schema_version` 2, an oversize body and a bad key; both sources failing; archive size and hash
  mismatches; signature length mismatch; a correctly sized signature that does not verify, end
  to end with a valid fallback and with both invalid; a manifest from one origin with an archive
  from the other; two platforms sharing one cache; and a version mismatch that is refused and
  never cached.
- Every ADR-0010 selection test passes, adapted to manifests, with the same expectations.
- `grep -rni github src/upgrade src/config.rs src/node.rs config/production.toml` finds nothing
  about the upgrade path.
- A dev testnet run upgrades nodes from the origins before this ships.
- Review trigger: revisit this ADR when the manifest is signed, when a beta pointer is published,
  or if an origin is added, removed or replaced.

## Notes for AI-assisted work

AI tools may help draft this ADR, but **must not mark it Accepted without human review**. Accepted ADRs are immutable: create a new superseding ADR rather than editing an Accepted ADR.
