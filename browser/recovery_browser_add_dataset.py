#!/usr/bin/env python3
"""Registers one dataset (an entries.jsonl in either compose-v1 or
compose-v2 schema) into the single, persistent recovery-browser at
<browser_root>/. Never touches the browser's own index.html/JS -- only
writes <browser_root>/<dataset_id>/{shards,data}/ and updates
<browser_root>/datasets.json.

Usage:
  recovery_browser_add_dataset.py <browser_root> <dataset_id> <label> \
      --entries <entries.jsonl> --schema compose-v1|compose-v2 \
      [--aliases X.jsonl] [--versions X.jsonl] [--conflicts X.jsonl] \
      [--source-summary X.json]

Read-only against every recovery source. Writes only under <browser_root>.
"""
import argparse
import re
import json
from pathlib import Path

# Keep the catalog split into reasonably sized files, but avoid hundreds of
# script requests for million-entry datasets.  The browser still loads the
# same records and semantics are unchanged.
SHARD_SIZE = 50000

RESOLUTION_TAG = {
    "primary_base": "cur",
    "inode_ref_chain": "chain",
    "shared_unresolved_ancestor_inode_ref_chain": "synth",
    "partial_inode_ref_chain": "synth",
    "cross_snapshot_prefix_recovery": "xsnap",
}


def compact_v1(e):
    r = {
        "p": e["composed_path"], "o": e["owner"], "i": e["inode"],
        "t": e.get("file_type", "unknown"),
        "ma": e.get("resolution_method"), "src": "compose-v1",
        "tag": RESOLUTION_TAG.get(e.get("resolution_method", ""), "other"),
        "cf": e.get("confidence"),
    }
    if e.get("size") is not None:
        r["s"] = e["size"]
    if e.get("synthetic_path_component"):
        r["tag"] = "synth"
    return r


def tag_v2(e):
    if e["merge_action"] == "version":
        return "ver"
    if e.get("current_or_historical") == "historical":
        return "hist"
    ns = e.get("namespace_source") or ""
    if e["source"] == "compose-v1":
        if ns in ("inode_ref_chain", "partial_inode_ref_chain", "shared_unresolved_ancestor_inode_ref_chain"):
            return "chain"
        return "cur"
    if e.get("validation_mode") == "snapshot_shared":
        return "snap"
    return "cur"


def compact_v2(e):
    r = {
        "p": e["path"], "o": e["owner"], "i": e["inode"], "t": e.get("file_type") or "unknown",
        "ma": e["merge_action"], "src": e.get("source"), "tag": tag_v2(e), "eid": e.get("entry_id"),
    }
    if e.get("size") is not None:
        r["s"] = e["size"]
    if e.get("readability_status") is not None:
        r["r"] = e["readability_status"]
    if e.get("validation_mode") is not None:
        r["vm"] = e["validation_mode"]
    if e.get("requested_owner") is not None:
        r["rqo"] = e["requested_owner"]
    if e.get("header_owner") is not None:
        r["ho"] = e["header_owner"]
    if e.get("source_snapshot_owner") is not None:
        r["sso"] = e["source_snapshot_owner"]
    return r


COMPACTORS = {"compose-v1": compact_v1, "compose-v2": compact_v2}


def write_shards(entries_path: Path, shards_dir: Path, compactor):
    shards_dir.mkdir(parents=True, exist_ok=True)
    shard_idx = 0
    buf = []
    total = 0

    def flush():
        nonlocal shard_idx, buf
        if not buf:
            return
        with open(shards_dir / f"shard-{shard_idx}.js", "w") as f:
            f.write("window.CATALOG_SHARDS = window.CATALOG_SHARDS || [];\n")
            f.write("window.CATALOG_SHARDS.push(")
            json.dump(buf, f, ensure_ascii=False, separators=(",", ":"))
            f.write(");\n")
        shard_idx += 1
        buf = []

    with open(entries_path) as f:
        for line in f:
            e = json.loads(line)
            buf.append(compactor(e))
            total += 1
            if len(buf) >= SHARD_SIZE:
                flush()
    flush()

    with open(shards_dir / "manifest.js", "w") as f:
        f.write(f"window.CATALOG_SHARD_COUNT = {shard_idx};\n")
    return total, shard_idx


def jsonl_to_json_array(src, dst):
    records = []
    if src and Path(src).exists():
        with open(src) as f:
            for line in f:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
    with open(dst, "w") as f:
        json.dump(records, f, ensure_ascii=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("browser_root")
    ap.add_argument("dataset_id")
    ap.add_argument("label")
    ap.add_argument("--entries", required=True)
    ap.add_argument("--schema", required=True, choices=list(COMPACTORS.keys()))
    ap.add_argument("--aliases")
    ap.add_argument("--versions")
    ap.add_argument("--conflicts")
    ap.add_argument("--source-summary")
    args = ap.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.dataset_id):
        ap.error("Use only letters, numbers, _ or - for dataset_id")

    browser_root = Path(args.browser_root)
    browser_root.mkdir(parents=True, exist_ok=True)
    dataset_dir = browser_root / args.dataset_id
    data_dir = dataset_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    total, shard_count = write_shards(Path(args.entries), dataset_dir / "shards", COMPACTORS[args.schema])
    jsonl_to_json_array(args.aliases, data_dir / "aliases.json")
    jsonl_to_json_array(args.versions, data_dir / "versions.json")
    jsonl_to_json_array(args.conflicts, data_dir / "conflicts.json")
    if args.source_summary and Path(args.source_summary).exists():
        (data_dir / "source-summary.json").write_text(Path(args.source_summary).read_text())
    else:
        (data_dir / "source-summary.json").write_text("{}")

    registry_path = browser_root / "datasets.json"
    registry = json.loads(registry_path.read_text()) if registry_path.exists() else []
    registry = [d for d in registry if d["id"] != args.dataset_id]
    registry.append({
        "id": args.dataset_id, "label": args.label, "schema": args.schema,
        "entry_count": total, "shard_count": shard_count,
    })
    registry_path.write_text(json.dumps(registry, ensure_ascii=False, indent=2))

    print(json.dumps({"dataset_id": args.dataset_id, "entries": total, "shards": shard_count}, indent=2))


if __name__ == "__main__":
    main()
