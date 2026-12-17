# Linux release checklist

[简体中文](release.zh-CN.md) · [Changelog](../../CHANGELOG.md) · [Changeset format](../../.changeset/README.md)

## From pull request to release notes

Add a unique bilingual changeset for each user-visible PR. Explain maintenance-only exemptions in the PR. Use the highest bump in the batch. Document migration, stale caches and rollback for changes to commands, formats or safety defaults.

```sh
python3 .github/scripts/release.py check
python3 .github/scripts/release.py preview
```

Review translations, attribution and version impact manually. Prepare a separate release commit. Update Cargo.toml and Cargo.lock. Insert `## [VERSION] - YYYY-MM-DD` after the Unreleased section in CHANGELOG.md, followed by the preview. Keep unique versions newest first. Remove only archived fragments, not their README. Record prereleases separately; consolidate the cycle’s changes for stable releases.

Run `python3 .github/scripts/release.py notes --version 0.6.1` with the actual version. The first archived version must match and no fragments may remain. GitHub uses this bilingual body from the tagged commit, not an automatic PR summary. The script does not write files, bump versions or publish.

## Verify before tagging

Review the [test matrix](../testing/README.md), CLI version, lockfile and both installation examples. Use a fresh prefix and synthetic data only:

```sh
stage=$(mktemp -d)
PREFIX="$stage/install" sh install.sh
bash .github/scripts/smoke.sh "$stage/install/bin/btrfs-map-recover" "$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.packages[0].version')"
cargo package --locked --list
```

Check the source package includes source, tests, fixtures, examples, license, manifests, lockfile, toolchain, installation scripts, docs, skills, browser and release tooling. Exclude credentials, recovery data, databases and caches. Verify the unpacked package and record SHA256. The CLI includes `browse`; legacy Python viewers require the source tree.

## Publish and verify

| Event | [Linux CI](../../.github/workflows/linux.yml) |
| --- | --- |
| Branch push or PR | Validate notes, run Cargo and browser tests, install and smoke-test. No publication. |
| Manual run | Verify and build both architectures. Artifacts expire after seven days. No publication. |
| New tag pushed | Exact `v` + Cargo version only. Verify, build and publish. |
| Moved or deleted tag | No publication. |

**Pushing a version tag triggers publication.** Restrict tag management, verify CI on the exact commit and obtain explicit approval first. CI never increments the version. Prereleases such as `v0.6.2-rc.1` are not Latest.

Native Linux runners check static musl linkage, unpack both builds and verify installation. The smoke test expects four records, three candidates and two owners. Only the publish job has contents write access. It checks the remote tag still resolves to the build commit and publishes:

- `btrfs-map-recover-v<VERSION>-linux-amd64.tar.gz`
- `btrfs-map-recover-v<VERSION>-linux-arm64.tar.gz`
- `SHA256SUMS`

Download the archives, verify checksums, inspect the CLI, license, bilingual READMEs, changelog, agent guides and screenshots. Test latest and pinned installation with temporary prefixes. Record the exact SHA and results. CI does not validate real disks. If publication fails, inspect logs, drafts and uploaded assets. Never overwrite releases, move tags, force-push or delete drafts automatically.
