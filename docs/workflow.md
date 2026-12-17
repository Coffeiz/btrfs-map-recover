# Recovery workflow

Work on an offline image. Put logs, databases, reports and restored files on independent storage. Never use a source path as an output. Use fresh output directories and avoid --force. Protect reports like the original files.

## Locate and index

Identify the actual Btrfs volume layer first. For a single-device Btrfs image at byte zero, obtain the metadata UUID, nodesize and checksum type from a trusted superblock (btrfs inspect-internal dump-super). The scanner expects aligned 16 KiB CRC32C nodes and the UUID stored in metadata headers. Stop for other layouts. Set IMAGE, FSID and END (exclusive byte limit) yourself. Use separate tags per source. These examples assume base offset zero.

    btrfs-map-recover scanner "$IMAGE" --fsid "$FSID" --base-offset 0 --lv-start 0 --lv-end "$END" --output logs --tag image
    btrfs-map-recover metadata-index import --db index.db --strict logs/scan_image.log
    btrfs-map-recover metadata-index stats --db index.db
    btrfs-map-recover inventory build --index index.db --output inventory

The scanner creates a new log per tag. Zero hits require checking the volume layer, UUID, range and format. The index records physical alternatives. Inventory groups by owner, logical bytenr, generation and level, including leaves. A candidate or a PRI tag alone does not prove root status.

## Inspect one root

Choose a strict identity from inventory/candidate-inventory.jsonl with independent root evidence. Set OWNER, ROOT (logical bytenr), GEN and LEVEL. Preserve the same image and offset for leaf reads.

    btrfs-map-recover tree-walk --db index.db --device "image=$IMAGE" --owner "$OWNER" --root-bytenr "$ROOT" --root-generation "$GEN" --root-level "$LEVEL" --output tree.json
    btrfs-map-recover fs-map --tree tree.json --db index.db --device "image=$IMAGE" --output map.sqlite --report map.json --strict

Review missing branches and mapped leaves before accepting a namespace. A completed walk may contain gaps. Keep older candidates separate. Compare resolved paths, orphan counts and conflicts within each owner.

## Reconstruct and review

Use pipeline candidate-selection --help for batch planning. Use namespace-reconstruct chain for explicit parent links. Supply only independently verified family members to chain-stitch. Conflicting names or parents require review. Preserve unresolved synthetic directories and versions. Snapshot paths, identical inode numbers across owners and generation alone cannot establish file identity.

Use pipeline discover, build-evidence and compose-plan with explicit inputs and policy. Check source identities, evidence coverage and namespace mounts before recovery-compose. Inspect entries.jsonl, provenance.jsonl, versions.jsonl and conflicts.jsonl. A catalog decision can rely on weaker structural evidence. Retain all original maps.

## Export and verify

For one verified single-device image with devid 1, set CHUNKS to the matching chunk map JSON or btrfs inspect-internal dump-tree -t chunk output. Set MAP_PATH to a resolved file. Use --recursive for a directory.

    btrfs-map-recover file-export --map map.sqlite --chunk-map "$CHUNKS" --device "1@image=$IMAGE" --path "$MAP_PATH" --output preview --dry-run
    btrfs-map-recover file-export --map map.sqlite --chunk-map "$CHUNKS" --device "1@image=$IMAGE" --path "$MAP_PATH" --output restored
    btrfs-map-recover duplicates restored > duplicates.json

Check output hashes and partial/error records. Run duplicates on a stable UTF-8 directory. It skips symlinks and special files, compares equal-size files by SHA-256 and counts hard links once per inode. Redundant logical bytes may exceed reclaimable space under compression or shared extents. It never deletes files. Identical bytes cannot tell you which path was original.

## Evidence and aliases

For a nested mount use namespace-reconstruct correlate with parent_owner, child_owner, dirid, name, verified=true and relation_source in mount_relations JSONL. Only mark independently verified ROOT_REF / ROOT_BACKREF evidence. A unique parent map must establish directory type and a resolved path or traceable INODE_REF and directory edges. Missing or conflicting chains stop reconstruction.

Regenerate old fingerprint and comparison reports. Correlation, snapshot comparisons, namespace reconstruction and delta share extent parsing and fingerprinting. Physical layout is not a hash of file bytes. Size and readability alone do not justify folding versions. Never mix evidence for the same owner/inode across unrelated sources.

file-export defaults to first for selection aliases; duplicate makes independent copies. hardlink links only complete regular files with the same inode in one root, never across filesystems or over existing aliases. Edits affect all linked names. Dry runs cannot test destination link support.
