<div align="center">

# btrfs-map-recover

**Recover files and folders from a Btrfs image that won’t mount.**

[![Linux](https://img.shields.io/badge/Linux-CLI-334155?style=flat-square)](#quick-start)
[![Rust](https://img.shields.io/badge/Rust-stable-B45309?style=flat-square)](Cargo.toml)
[![SQLite](https://img.shields.io/badge/SQLite-bundled-0369A1?style=flat-square)](Cargo.toml)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-047857?style=flat-square)](LICENSE)

**English** · [简体中文](README.zh-CN.md) · [Quick start](#quick-start) · [Web preview](#web-preview) · [Recovery guide](docs/workflow.md) · [CLI reference](docs/commands.md) · [Changelog](CHANGELOG.md) · [All docs](docs/OVERVIEW.md)

</div>

A damaged directory tree can hide files whose data is still intact. This command-line tool reads surviving Btrfs metadata to find file names, parent folders and data locations. **Browse the reconstructed tree first, then copy the files you choose to separate storage.**

> [!WARNING]
> Prefer a read-only offline image. Keep logs, indexes and exports off the source. This tool does not repair filesystems or rebuild RAID. **A visible filename does not guarantee readable contents.**

## Recommended: work with an agent

An agent can check which recovery steps you’ve already completed, interpret reports and suggest the next command. You decide which source to read and which files to export. The CLI also works on its own.

After installation, paste this into a terminal agent. [Agent recovery guide](docs/agent.md)

```text
Help me recover files with btrfs-map-recover. Start with --version, --help
and guide only. Ask what I need and which artifacts I already have.
Propose one next command, what it reads and writes, and when to stop.
Wait for confirmation before reading my data, scanning or exporting.
Never modify the source or upload recovery data.
```

## Quick start

### 1. Install on Linux

```sh
curl -fsSL https://raw.githubusercontent.com/Coffeiz/btrfs-map-recover/main/install-release.sh | sh
```

Linux amd64 / arm64 · No Rust or sudo required. The [installer](install-release.sh) verifies SHA256 and installs the [latest stable release](https://github.com/Coffeiz/btrfs-map-recover/releases/latest) in `~/.local/bin`.

```sh
export PATH="$HOME/.local/bin:$PATH"
btrfs-map-recover guide
```

<details>
<summary>Other installation options: build from source or pin a release</summary>

**From source** · With stable Rust, Cargo, Git, a C compiler and Make, run from the repository root:

```sh
sh install.sh
export PATH="$HOME/.local/bin:$PATH"
btrfs-map-recover --version
```

Set `PREFIX` to change the install directory. Alternatively, install from Git with Cargo and add `--rev <commit>` to pin a revision:

```sh
cargo install --locked --git https://github.com/Coffeiz/btrfs-map-recover.git btrfs-map-recover
```

**Pin a release** (example):

```sh
curl -fsSL https://raw.githubusercontent.com/Coffeiz/btrfs-map-recover/main/install-release.sh | sh -s -- v0.6.1
```

</details>

<details>
<summary>Manual installation: download the archive and SHA256SUMS from the same release</summary>

| `uname -m` | Hardware | Archive suffix |
| --- | --- | --- |
| `x86_64` | 64-bit Intel / AMD server or NAS | `linux-amd64.tar.gz` |
| `aarch64` | ARM64 server or NAS | `linux-arm64.tar.gz` |

Both builds use static musl and require no system glibc. The installer detects your CPU architecture.

Run in the download directory with the matching `tag`. After verification, this installs or replaces `~/.local/bin/btrfs-map-recover` and opens the CLI guide.

```sh
export PATH="$HOME/.local/bin:$PATH"
(
  set -eu
  tag=v0.6.1
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
  name="btrfs-map-recover-$tag-linux-$arch"
  awk -v f="$name.tar.gz" '$2 == f' SHA256SUMS | sha256sum -c -
  work=$(mktemp -d)
  tar -xzf "$name.tar.gz" -C "$work"
  "$work/$name/btrfs-map-recover" --version
  install -Dm755 "$work/$name/btrfs-map-recover" "$HOME/.local/bin/btrfs-map-recover"
  "$HOME/.local/bin/btrfs-map-recover" guide
)
```

</details>

### 2. Try the sample log

The sample log is in the source tree. No disk image required. Run from the repository root. The example writes only to a new temporary directory.

```sh
work=$(mktemp -d)
btrfs-map-recover metadata-index import --db "$work/index.db" --strict tests/fixtures/sample_scan.log
btrfs-map-recover inventory build --index "$work/index.db" --output "$work/inventory"
cat "$work/inventory/inventory-manifest.json"
```

**Expected: 4 scan records → 3 distinct candidates across 2 trees.** Two records identify copies of the same block. The index keeps both locations; the inventory counts the candidate once. An `owner` identifies a Btrfs tree, not a user account.

### 3. Pick up where you are

| What you have | Next step |
| --- | --- |
| A disk image | [Verify the source and build an index](docs/workflow.md#locate-and-index) |
| An index and candidate list | [Inspect one root and build a file map](docs/workflow.md#inspect-one-root) |
| Several roots or snapshots | [Compare versions and trace missing parent folders](docs/workflow.md#reconstruct-and-review) |
| A combined catalog | [Browse it locally, one directory at a time](docs/commands.md#paged-viewer) |
| A file map and matching chunk map | [Preview and export a file or directory](docs/workflow.md#export-and-verify) |

> [!IMPORTANT]
> The scanner requires the metadata UUID and supports aligned **16 KiB CRC32C** nodes. The guide assumes a single-device image starting at byte zero. Partitions, RAID members and LVM volumes may start elsewhere. Stop if the volume layer, UUID or offset doesn’t match.

## Web preview

```sh
btrfs-map-recover browse ./catalog
```

Point `./catalog` at the compose output directory containing `entries.jsonl`. Open [http://127.0.0.1:8899](http://127.0.0.1:8899) and press `Ctrl+C` to stop. If the port is busy, add `--port 0` and open the address printed by the CLI.

The CLI includes the viewer. No Python required. Search paths, browse folders and click ⓘ to inspect entries, versions, aliases, conflicts and provenance. The viewer shows metadata only; it does not read or export file contents.

![Catalog and file details (synthetic sample)](docs/images/browse-en.png)

The viewer starts in the CLI language. Switch in the top right, pass `--lang en` or `--lang zh`, or set `BMR_LANG=en`. The default follows the system locale. File names and raw records stay unchanged.

## How recovery works

A **file map** (`fs-map`) connects names to file IDs (inodes) and data ranges (extents). If one root contains what you need, select files directly. Build a combined catalog when you need to compare snapshots.

```mermaid
flowchart TD
    I["Read-only Btrfs image"] --> S["Scan metadata and build a SQLite index"]
    S --> M["Walk candidate trees and map each root"]
    M -->|One root| P["Select by path or inode"]
    M -->|Multiple roots| C["Compare snapshots and trace parent folders"]
    C --> R["Browse catalog and review versions"]
    P --> E["Preview and export from the image"]
    R --> E
    E --> D["Verify files on separate storage"]
```

<details>
<summary>Commands and checks at each stage</summary>

1. **Index** · `source-snapshot` records the input context, `scanner` finds metadata blocks and `metadata-index` (also `scan-index`) records their locations.
2. **Reconstruct** · `tree-walk` follows references from a candidate root. `fs-map` reads leaf blocks. Check readable leaves and missing branches even if the walk completed.
3. **Compare** · `pipeline candidate-selection` compares candidates within each tree. `namespace-reconstruct` and `chain-stitch` trace parent links across verified related snapshots. The newest root may not be the most complete.
4. **Review** · `pipeline compose-plan` describes the inputs. `recovery-compose` records paths, sources, aliases, versions and conflicts. Keep uncertain paths separate.
5. **Copy** · `file-export` uses a chunk map to locate file bytes. Select by `--path`, `--inode` or a compatible `--selection` JSONL file. Start with `--dry-run`, then verify the actual files and partial results after export.

For the full workflow in your terminal, run `btrfs-map-recover guide`.

</details>

## Keep names and versions

Matching names, sizes or storage layouts alone don’t prove identical contents across snapshots. Keep disputed versions for review. For multiple names of the **same inode in one root**, choose a `file-export --alias-policy`:

| Policy | Result |
| --- | --- |
| `first` | Keep the first name only (default in selection mode) |
| `hardlink` | Keep all names of a fully exported regular file; edits affect every link |
| `duplicate` | Write independently editable copies |

After export, run this from a separate working directory. It compares equal-size files by SHA-256, lists every path and accounts for hard links. **It never deletes files or decides which path was original.**

```sh
btrfs-map-recover duplicates /path/to/offline-export > duplicates.json
```

## Development

[Linux CI](https://github.com/Coffeiz/btrfs-map-recover/actions/workflows/linux.yml) verifies branch pushes and pull requests. Manual runs build test archives only. Pushing a new `v` tag matching the `Cargo.toml` version publishes both Linux archives (amd64 and arm64) and `SHA256SUMS` after checks pass.

[Contributor guide](AGENTS.md) · [Module map](docs/development/README.md) · [Testing](docs/testing/README.md) · [Linux A/B results](docs/ab-test.md) · [Writing docs](docs/README.md) · [Release checks](docs/ops/release.md)

<details>
<summary>Repository layout and local tests</summary>

The Rust CLI and recovery modules live in `src/`, fixtures and integration tests in `tests/`, a selection benchmark in `examples/`, and the built-in viewer in `src/browse.rs` and `src/browse.html` (legacy viewers in `browser/`).

The six skills in `agentskills/` cover readers, orchestration, export and browsing, testing, documentation and releases. They are contributor instructions, not runtime plugins.

```sh
cargo test --locked --all-targets
python3 -B -m unittest discover -s browser
```

</details>

For bug reports, include the CLI version, a redacted command, the first failing stage and expected vs. actual behavior. Use synthetic samples. Never upload private images, filenames, catalogs or credentials.

---

[GPL-3.0-or-later](LICENSE) · [Back to top](#btrfs-map-recover)
