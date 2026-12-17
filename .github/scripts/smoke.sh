#!/usr/bin/env bash
set -euo pipefail

tool=$1
version=$2
test "$("$tool" --version)" = "btrfs-map-recover $version"
work=$(mktemp -d)
"$tool" guide --zh
"$tool" --lang en browse --help | grep 'Local HTTP port'
"$tool" --lang zh browse --help | grep '本地端口'
"$tool" metadata-index import --db "$work/index.db" --strict tests/fixtures/sample_scan.log
"$tool" inventory build --index "$work/index.db" --output "$work/inventory"
jq -e '.candidate_count == 3 and .owner_count == 2 and .raw_index_records == 4' \
    "$work/inventory/inventory-manifest.json"
test -s "$work/inventory/candidate-inventory.jsonl"
