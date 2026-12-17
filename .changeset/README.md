# Changesets · 双语变更

For each user-visible change, add a uniquely named Markdown file here. Pick the smallest compatible bump. Maintenance-only PRs can explain the exemption in the PR description.

每项用户可见的改动新增一个独立文件，例如 `.changeset/catalog-search.md`。纯维护改动在 PR 中说明豁免原因。示例仅演示格式：

```md
---
"btrfs-map-recover": patch
---

- Fixes | Keep the current folder when switching languages. | 切换语言时保留当前目录。
```

One bullet per line: English category, English text, Simplified Chinese text. Use exactly two `|` separators. Keep both languages equivalent. No private paths, device IDs or credentials.

每行仅用两个竖线分隔，英文在前，简中在后。描述用户能观察到的行为及升级影响，不粘贴提交日志、真实路径、设备标识或凭据。

| Category / 分类 | Use / 适用范围 |
| --- | --- |
| Breaking Changes | Incompatible changes and migration / 不兼容变更及迁移 |
| New Features | New capabilities / 新功能 |
| Improvements | Existing workflows / 使用体验与性能 |
| Fixes | Corrected behavior / 修复 |
| Security | Public advisories / 已公开的安全更新 |
| Contributors | Approved attribution / 经确认的贡献者 |
| Feedback & Issue Reporters | Approved credits / 经确认的反馈者 |

`patch` = compatible fix / 兼容修复；`minor` = compatible feature / 兼容新增；`major` = incompatible change / 不兼容变更。Use the highest bump per release / 同批取最高级别。

Run from the repository root / 在仓库根目录检查并预览：

```sh
python3 .github/scripts/release.py check
python3 .github/scripts/release.py preview
```

[Release guide](../docs/ops/release.md) · [发布规范](../docs/ops/release.zh-CN.md)
