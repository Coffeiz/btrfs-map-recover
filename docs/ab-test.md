# Linux recovery A/B · 0.6.1

Release builds on Linux devserver. A: pre-change 0.6.0 working tree. B: final 0.6.1. Unmounted 128 MiB sparse image created with mkfs.btrfs -r, 1,200 small files and two names for a single 2 MiB random file. Owner 5, root 30457856, generation 7, level 1, 16 KiB CRC32C.

| Metric | A | B |
|---|---:|---:|
| Scanned / imported | 122 / 120 | 122 / 122 |
| Readable blocks / leaves | 40 / 39 | 40 / 39 |
| Inodes / paths / extents | 1204 / 1206 / 1202 | 1204 / 1206 / 1202 |
| /media reported reads / writes MiB | 4 / 4 | 2 / 2 |
| Read operations | 3 | 1 |
| Median wall ms (range) | 72.095 (67.76–106.58) | 47.63 (43.47–70.79) |
| Median peak RSS KiB | 16482 | 16382 |

Ten alternating AB/BA trials per variant on /media only, fresh destinations, default A vs --alias-policy hardlink B. Includes process startup; no cache flush. Median down 33.9%, not whole-disk throughput. Both paths byte-checked each trial. B full export: 9.023 s, 1,202 complete, zero failed. The first full run hit a broken stdout pipe to head after export; path and SHA-256 checks passed and a second unpiped run exited 0.

A failed strict import and rejected two DATA_RELOC_TREE (-9ULL) rows in normal mode. B imported all in strict mode. Separate indexes changed 36 database_id values in tree and source_blocks. With A's index held fixed, both trees and all SQLite rows matched after replacing run-directory prefixes only. Hashes use compact sorted-key JSON and Python tuple repr in rowid order per SQLite table.

```text
image   e05a5bd9f409472e347733976809307f17b4c037fe2a922cff7e2f1067029bf5
A       4614d4653d06100f7137851936025bcbecd71523dffa5a95489bec5038390037
B       ec22d904b51b3292b9d2e6474a019004dceaf3a02ccbff4db57c836124012748
tree    8f3229b21cfb4cea24bb61fe0b9b1e7db675f6725d38220c68744f46218f3d82
SQLite  4ae9816ef4f24fc77440a3ff08bad5fb798d0165f9e8136964943680ecf0a19f
media   75bca9361094394a47ceb4de063298b019e9b9a036a11acacb9e418cccd96bfd
```

Nested mount: real map plus synthetic verified relation (dirid 824032). A rejected it; B produced /media/nested. No damaged disk or automatic ROOT_REF extraction tested. Browser: 1,204 mock catalog rows from paths excluding / and /.., static shard 141,056 bytes vs 33 bytes for the root API. All paged paths matched. Excludes HTML, indexing and rendering, not a latency comparison. No real multi-snapshot false-merge rate measured.
