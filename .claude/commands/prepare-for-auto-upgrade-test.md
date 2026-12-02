# Prepare for Auto Upgrade Test

@Cargo.toml
@src/config.rs
@src/upgrade/sources.rs
@src/upgrade/monitor.rs
@src/node.rs

I want you to help me prepare for a test of the automatic-upgrades process.

## Overview

The process has 4 phases:

* Derive test parameters from the current version
* Clear previous test artifacts
* Prepare the current branch for an auto-upgrade test
* Create a dummy release and trigger a rehearsal of the release pipeline

A test needs two things: a test build of the node, and a dummy release for it to upgrade to. Nodes
take upgrades from a release manifest served by two origins: `https://downloads.autonomi.com` (R2)
first, then `https://autonomi-releases.lon1.digitaloceanspaces.com` (Spaces) if that fails. The
dummy release is published by a **rehearsal tag**, and the test build is pointed at that rehearsal's
own manifest. Using the current version `0.24.0` as the example, a test goes like this:

1. The dummy version is the current `Cargo.toml` version with 10 added to the patch number:
   `0.24.10`. It is a plain final version, with no `-beta` suffix. If an earlier test already
   published `0.24.10`, the next unused patch is taken instead (`0.24.11`, and so on), because a
   dummy version is never reused (see Phase 1).
2. A temporary commit on the branch under test compresses the upgrade timings. It also changes
   `MANIFEST_KEY` in `src/upgrade/sources.rs` from `ant-node/manifest.json` to
   `staging/ant-node/0.24.10/manifest.json`. The two base URLs in `SOURCES` are not changed.
3. `saorsa-deploy` builds that branch and deploys the testnet. The nodes run `0.24.0`.
4. A second commit, on a separate local branch, bumps `Cargo.toml` to `0.24.10`. The tag
   `rehearsal/v0.24.10` is pushed to GitLab. A rehearsal tag runs the whole release pipeline,
   including the real ML-DSA signing, and writes everything under `staging/ant-node/0.24.10/` in
   both buckets. It creates no GitLab Release and publishes nothing to crates.io.
5. Each test node fetches `staging/ant-node/0.24.10/manifest.json` from
   `https://downloads.autonomi.com`, and from the Spaces origin if that fails. The keys inside a
   rehearsal manifest already start with `staging/`, so the archive and signature resolve the same
   way.
6. The node verifies the size, SHA-256, ML-DSA signature and reported version, replaces its binary
   and restarts as `0.24.10`. It then reads the same manifest, sees its own version and stops.

Production nodes never read anything under `staging/`, so the dummy release cannot reach them.
That is why no upgrade channel is involved: test nodes run on the default `stable` channel.

# Phase 1: Derive Test Parameters

We need to derive all test parameters from the current `Cargo.toml` version and the git remotes.

Follow these steps:
- Read the current version from `Cargo.toml` (the `version` field under `[package]`).
- Create a `GITLAB_REMOTE` parameter: the name of the git remote whose URL points at `gitlab.com`
  and `autonomi/ant-node`. Remote names differ between checkouts, so find it with `git remote -v`
  and match on the URL, not the name. Accept both HTTPS and SSH forms (for example
  `https://gitlab.com/autonomi/ant-node.git` and `git@gitlab.com:autonomi/ant-node.git`), with or
  without the `.git` suffix. If no remote matches, stop and tell me; do not guess.
- Create a `DUMMY_VERSION` parameter. Start from the current version with 10 added to the PATCH
  component, with no suffix: for `0.24.0` the first candidate is `0.24.10`. Then make sure the
  candidate has never been used, as described below. If it has, add 1 to its PATCH component
  (`0.24.11`, then `0.24.12`, ...) and check again, until you reach one that is unused.
- Create a `TAG_NAME` parameter: `rehearsal/v<DUMMY_VERSION>`. For example: `rehearsal/v0.24.10`.
- Create a `DUMMY_BRANCH` parameter: `upgrade-test-<DUMMY_VERSION>`. For example:
  `upgrade-test-0.24.10`. This branch is local only and is never pushed.
- Create a `MANIFEST_KEY` parameter: `staging/ant-node/<DUMMY_VERSION>/manifest.json`. For example:
  `staging/ant-node/0.24.10/manifest.json`.

**A dummy version is never reused.** The test build is deployed in Phase 3, before the rehearsal
tag is pushed in Phase 4. If a manifest from an earlier run already sits at `MANIFEST_KEY`, the test
nodes upgrade to that earlier, already-signed binary as soon as they start. When the new rehearsal
later overwrites it, those nodes already report `DUMMY_VERSION` and never install the new binary, so
the test would exercise the previous build instead of the branch under test. Deleting the git tag
does not help: it removes neither the manifest nor the artifacts from the buckets.

A candidate version is **used** if any of these is true:
- `curl -s -o /dev/null -w '%{http_code}\n' https://downloads.autonomi.com/staging/ant-node/<candidate>/manifest.json`
  prints `200`;
- `curl -s -o /dev/null -w '%{http_code}\n' https://autonomi-releases.lon1.digitaloceanspaces.com/staging/ant-node/<candidate>/manifest.json`
  prints `200`;
- the tag `rehearsal/v<candidate>` exists on `GITLAB_REMOTE`. Its pipeline may still be running,
  or may have failed part-way, and could publish the manifest later.

Check the tag with `--exit-code`, and look at the exit status, not at whether anything was printed:

```
git ls-remote --exit-code --tags GITLAB_REMOTE refs/tags/rehearsal/v<candidate>; echo "exit=$?"
```

- exit `0`: the tag exists, so the candidate is used;
- exit `2`: the lookup succeeded and the tag does not exist;
- any other exit status: the lookup itself failed (authentication, network, a wrong remote). An
  empty result from a failed lookup proves nothing. Stop and ask me to fix access to
  `GITLAB_REMOTE`, then check again. Do not pick a version until the lookup succeeds.

A candidate is **unused** only when the primary returns `404`, Spaces returns `403` (what each
origin returns for a missing object) and the tag lookup exits with `2`. If either origin returns
anything else, or cannot be reached, stop and tell me rather than guessing.

Do not add a numeric suffix to the dummy version the way earlier rehearsal tags did
(`rehearsal/v0.24.0-1` and so on). The suffix would become part of the release version, and the
dummy binary would not report it, so every test node would refuse the upgrade. Moving to the next
patch number is the only way to get a fresh version.

Print the values you have obtained for these parameters, together with every candidate version you
skipped and why, and prompt me to verify them before proceeding to the next phase.

# Phase 2: Clear Previous Test Artifacts

It's possible there was a previous test run that has not been cleaned up. We need to remove any
artifacts from any previous test.

Phase 1 guarantees that `TAG_NAME` does not exist on `GITLAB_REMOTE` and that nothing is published
at `MANIFEST_KEY`. What can remain are local leftovers for `DUMMY_VERSION`, and remote tags for the
versions Phase 1 skipped.

Follow these steps:
- If a `DUMMY_BRANCH` branch exists locally, delete it.
- If a `TAG_NAME` tag exists locally, delete it.
- For each version Phase 1 skipped, delete the local `upgrade-test-<version>` branch and the local
  `rehearsal/v<version>` tag if they exist.
- For each version Phase 1 skipped because its `rehearsal/v<version>` tag exists on
  `GITLAB_REMOTE`, apply the remote tag rule below. Never delete a remote tag the rule keeps.

For each step, check if the artifact exists before attempting deletion. Report what was cleaned up,
and report every remote tag the rule kept, with the reason.

**The remote tag rule.** A remote rehearsal tag is what marks its version as used until the
version's manifest is published. Deleting the tag while the manifest is missing would let a later
run pick the same version, and a retried or late pipeline could then publish a stale manifest at
the key that run's test nodes read. So a remote tag `rehearsal/v<version>` may be deleted only when
all of these hold:

- `https://downloads.autonomi.com/staging/ant-node/<version>/manifest.json` returns `200`;
- `https://autonomi-releases.lon1.digitaloceanspaces.com/staging/ant-node/<version>/manifest.json`
  returns `200`;
- no pipeline for the tag is running or pending (`glab ci list --ref rehearsal/v<version>`).

Once the manifest is published on both origins, it marks the version as used by itself, permanently,
so the tag is no longer needed. In every other case (the manifest is missing on either origin, an
origin cannot be reached, or a pipeline is still active) keep the tag. A tag kept this way is
intended: its version simply stays used, and the next run moves past it.

When the rule allows deletion, ask me first. Once I agree, try
`git push GITLAB_REMOTE --delete refs/tags/rehearsal/v<version>`. Tags on this project are
protected, so GitLab may refuse that. If it does, delete the tag through the GitLab API instead,
with the tag name URL-encoded (`/` becomes `%2F`):

```
glab api --method DELETE "projects/autonomi%2Fant-node/repository/tags/rehearsal%2Fv<version>"
```

Objects that earlier runs wrote under `staging/ant-node/<version>/` in the buckets are left alone.
Do not try to delete them: a published manifest is what keeps its version from being reused.

# Phase 3: Preparing the Current Branch

For the test, the current branch needs a temporary commit that compresses the upgrade timing so that
test nodes detect and apply the dummy release quickly, and that points them at the dummy release's
manifest.

The timing parameters and the manifest key are not runtime-configurable, so they have to be compiled
in. This means the tested binary is a modified build: it checks more often, rolls out faster and
reads a staging manifest instead of `ant-node/manifest.json`. That is a known and accepted
limitation of a mechanism test. The two base URLs in `SOURCES` stay exactly as in production.

Follow these steps:

* Compress the upgrade check interval from 1 hour to 20 minutes. The interval is currently held in
  hours as a `u64`, so it cannot express 20 minutes as a fraction. Convert the field to minutes:
  - Rename the `check_interval_hours` field in `UpgradeConfig` (`src/config.rs`) to
    `check_interval_minutes`, keeping the `u64` type.
  - Change `default_check_interval()` to return `20`.
  - In `UpgradeMonitor::new` and `UpgradeMonitor::build` (`src/upgrade/monitor.rs`), rename the
    `check_interval_hours` parameter to `check_interval_minutes` and compute the interval as
    `check_interval_minutes * 60` seconds instead of `check_interval_hours * 3600`.
  - Update the serde field name and every other reference to `check_interval_hours` in the
    codebase, including `src/node.rs` and tests.

* Change the staged rollout window from 24 hours to 2 hours for the test. Update
  `default_staged_rollout_hours()` in `src/config.rs` to return `2`. This keeps the test duration
  practical (100 nodes over 2 hours ≈ 1 restart/minute) while still validating even distribution.

* Point the node at the dummy release's manifest. Change the `MANIFEST_KEY` constant in
  `src/upgrade/sources.rs` from `"ant-node/manifest.json"` to the value of `MANIFEST_KEY`. Do not
  touch `SOURCES`.

* Adjust any test that asserts the old values (the check interval, the rollout window or the
  manifest key) so that the crate still compiles and its tests pass. Run `cargo test` to confirm.

* Create a chore commit with these changes. The commit message should say that these are temporary
  changes for auto-upgrade testing (compressed timings and a staging manifest key) and will be
  removed after the test. Let me review the commit before proceeding.

* Once I approve, ask me which remote to push the current branch to. Do not assume one. Push the
  branch there; force pushing is fine if necessary. Then print the remote (name and URL) and the
  branch name, so I can give them to `saorsa-deploy` to build the testnet.

# Phase 4: Create the Dummy Release

Now we need to create the dummy release and push a rehearsal tag that publishes it.

Follow these steps:

* Create a new local branch called `DUMMY_BRANCH` from the current branch, so the dummy release
  carries the Phase 3 commit. This matters: after upgrading, a node keeps reading `MANIFEST_KEY`,
  which only works if the dummy binary was built with the same manifest key.
* Update the `version` field in `Cargo.toml` to the value of `DUMMY_VERSION`, and refresh
  `Cargo.lock` to match (for example with `cargo update -p ant-node --offline`, or `cargo check`).
  The `Cargo.toml` version must equal the version in `TAG_NAME`. The pipeline does not check this
  on a rehearsal, but the node does: it refuses an upgrade whose binary does not report the
  manifest's version, so a mismatch makes every test node refuse the dummy release.
* Put this change in a commit with the title `chore(release): dummy release DUMMY_VERSION` and in
  the body, say that it exists only for testing automatic upgrades and must never be merged.

Allow me to review the commit, and once I approve:

* Create the tag `TAG_NAME` pointing at the HEAD of `DUMMY_BRANCH`.
* Push **the tag only** to `GITLAB_REMOTE`: `git push GITLAB_REMOTE refs/tags/TAG_NAME`. Do not push
  `DUMMY_BRANCH`. The tag starts the rehearsal pipeline, which builds, signs and uploads the dummy
  release under `staging/ant-node/DUMMY_VERSION/` in both buckets.

After pushing, print a reminder, with every placeholder filled in:
- The rehearsal pipeline takes a while to complete (it builds every platform and signs the
  artifacts). Watch it with `glab ci status --branch TAG_NAME --live`, or list it with
  `glab ci list --ref TAG_NAME`.
- Once it finishes, both of these must print `200`:

  ```
  curl -s -o /dev/null -w '%{http_code}\n' https://downloads.autonomi.com/staging/ant-node/DUMMY_VERSION/manifest.json
  curl -s -o /dev/null -w '%{http_code}\n' https://autonomi-releases.lon1.digitaloceanspaces.com/staging/ant-node/DUMMY_VERSION/manifest.json
  ```

  Before the manifest exists, the first returns `404` and the second `403`.
- Test nodes need no channel flag. They run on the default `stable` channel and the Phase 3 build.
- Until the pipeline has published the manifest, every check on a test node logs
  `Error during upgrade process: network error: Release manifest unavailable from all sources:`.
  That is expected, and it stops once the manifest exists.
- Nodes detect the dummy release within about 20 minutes of the manifest appearing, and apply it
  across the 2-hour staged rollout window.
- After testing, clean up:
  - remove the temporary commit from the branch under test (and force push it to the remote chosen
    in Phase 3, if the branch is to be kept);
  - delete the local `DUMMY_BRANCH` branch;
  - delete the local `TAG_NAME` tag;
  - delete `TAG_NAME` on `GITLAB_REMOTE` only if the remote tag rule from Phase 2 allows it, that
    is, only once the dummy release's manifest returns `200` on both origins and no pipeline for
    the tag is running or pending. Otherwise leave the tag in place: it is what stops a later run
    from reusing `DUMMY_VERSION`;
  - The dummy release stays published under `staging/ant-node/DUMMY_VERSION/`, so the next test
    will move on to the next patch number. That is intended.
