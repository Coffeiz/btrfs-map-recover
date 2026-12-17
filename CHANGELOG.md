# Changelog · 更新日志

English first, then Simplified Chinese. Each section describes the tagged build, not a guarantee of recovery.

各版本先英文、后简中。以下记录对应标签的功能，不代表实际数据恢复成功率。

## [Unreleased]

[Pending changes · 待发布变更](.changeset/)

## [0.6.1] - 2026-12-17

### What's New

#### New Features

- **First public release.** Btrfs Map Recover helps you recover files and folders from a Btrfs image that won't mount. It reads surviving metadata without repairing or modifying the source.
- **Find surviving files.** Scan the image, index tree blocks and compare candidate roots to find file names, directory relationships and data locations.
- **Reconstruct the directory tree.** Combine evidence from multiple roots and snapshots into a searchable catalog. Inspect versions, aliases, conflicts and the source of each entry.
- **Preview and export.** Run `btrfs-map-recover browse ./catalog` to review the tree locally, then export selected files to separate storage. A visible path does not guarantee readable contents.
- **Get started on Linux.** Verified static builds for amd64 and arm64 include the local viewer and an agent recovery guide. The viewer and CLI guide support English and Simplified Chinese.

### 更新内容

#### 新功能

- **首个公开版本。** Btrfs Map Recover 帮助你从无法挂载的 Btrfs 镜像中找回文件和文件夹。工具只读分析残存的元数据，不修复或修改源盘。
- **查找仍有记录的文件。** 扫描镜像、建立树块索引并比较候选树根，找出文件名、目录关系和数据位置。
- **重建目录树。** 汇集多个树根和快照的证据，生成可搜索的目录，供你核对文件版本、别名、冲突和每个条目的来源。
- **先预览，再导出。** 运行 `btrfs-map-recover browse ./catalog` 在本机查看目录，再将选中的文件导出到独立存储。能看到路径不代表文件内容可读。
- **在 Linux 上使用。** 提供可校验的 amd64 和 arm64 静态构建，内含本地浏览器和 Agent 恢复指南。浏览器和命令行指南支持英文和简体中文。
