# Changelog

All notable changes to `ant-node` are recorded here.

## [0.25.0]

### Changed

- Automatic upgrades now read the release manifest from `https://downloads.autonomi.com`, and fall
  back to DigitalOcean Spaces when it cannot be reached. They no longer use GitHub. See
  [ADR-0031](docs/adr/ADR-0031-upgrades-from-release-manifests-on-two-origins.md).
- The `upgrade.github_repo` config field is ignored. A config file that sets it still loads.
