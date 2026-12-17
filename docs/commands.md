# Command reference

[Workflow](workflow.md) · [中文](commands.zh-CN.md)

Run `btrfs-map-recover <command> --help` for the full parameter contract. Keep an immutable input set per run. Use one output directory per root.

| Task | Commands | What to check |
| --- | --- | --- |
| Source and scan | source-snapshot, scanner | Read permissions, metadata UUID, byte offsets |
| Index | metadata-index import/stats/find/roots, inventory build | Physical copies and strict root identity |
| Diagnose | block-read, block-dump | Header, checksum, decoded items |
| Traverse | tree-walk, fs-map | Branch failures and mapped leaves |
| Select | root-selection score, pipeline candidate-selection, pipeline owner-selection | Roles within an owner, alternatives, quality |
| Related roots | lineage-resolve, family-rank | Evidence and unresolved decisions |
| Rebuild | namespace-reconstruct chain/correlate, chain-stitch | Explicit references and ambiguity |
| Compare | recovery-delta, recovery-correlate, recovery-audit | Shared data, aliases and conflicting versions |
| Review snapshots | directory-snapshot build/assemble, snapshot-merge | Namespace coverage and provenance |
| Orchestrate | recovery-pipeline (alias pipeline) | discover, build-fs-map, build-evidence, compose-plan and run have separate contracts |
| Consolidate | recovery-compose | Review base namespaces and source groups before exporting |
| Recover | file-export, duplicates | Dry run, independent output, checksums and duplicate paths |

## Legacy static viewer

Use trusted compose outputs. From the checkout, with entries under catalog/, run these commands and open http://127.0.0.1:8899. Stop with Ctrl+C. Keep the temporary directory private.

```sh
viewer=$(mktemp -d)
cp browser/index.html "$viewer/"
python3 browser/recovery_browser_add_dataset.py "$viewer" run1 Review --schema compose-v1 --entries catalog/entries.jsonl --versions catalog/versions.jsonl --conflicts catalog/conflicts.jsonl
python3 -m http.server 8899 --bind 127.0.0.1 --directory "$viewer"
```

## Limits

The viewer loads all shards into memory. Export chunk lookup uses binary search on validated sorted intervals. Compose reads JSONL line by line but retains parsed records. Deduplication reads equal-size files in full. Compare scan bytes, peak RSS, resolved path counts, conflicts and verified export hashes on the same input when evaluating performance. No throughput guarantee is implied.

## Paged viewer

```sh
btrfs-map-recover browse ./catalog
```

Point `./catalog` at the compose output directory containing `entries.jsonl`. Open [http://127.0.0.1:8899](http://127.0.0.1:8899) and press `Ctrl+C` to stop. If the port is busy, add `--port 0` and open the address printed by the CLI.

Each run creates a temporary SQLite index. Pages hold 100 rows. Optional JSONL inputs: versions, aliases, conflicts and provenance. Tabs count records, lists show distinct paths, and details retain all records per path. Use only on a trusted single-user machine.

The viewer starts in the CLI language. Switch in the top right, pass `--lang en` or `--lang zh`, or set `BMR_LANG=en`. The default follows the system locale. File names and raw records stay unchanged.

### Legacy Python viewer

Run in the source checkout with Python 3. Use a private writable directory for the index.

```sh
python3 browser/serve.py view.sqlite --build catalog
python3 browser/serve.py view.sqlite --port 8899
```

Open http://127.0.0.1:8899. Build once from entries.jsonl and optional aliases, versions and conflicts JSONL. Rebuild to a new name after changes. Directory and detail pages return at most 100 records. Click ⓘ for original records. Implicit ancestors are for navigation only. Substring search scans paths. Local trusted single-user systems only; do not expose this service.
