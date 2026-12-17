---
name: btrfs-release
description: 维护 btrfs-map-recover 的 Linux 安装、Cargo 打包、版本、PR、发布说明和发布验证时使用。
---

# 版本和交付

- 用户可见改动按[条目规范](../../.changeset/README.md)新增双语记录，执行 `python3 .github/scripts/release.py check`。归档前 preview，打标签前用 notes 核对版本与双语正文；禁止绕过校验或回退到自动 PR 摘要。

- 先区分本地验证、制作包、提交、推送和发布。按[发布清单](../../docs/ops/release.md)执行当前获授权的部分；不把验证当作上传授权。
- 核对 Cargo.toml、Cargo.lock、CLI 版本、安装前缀和文档，区分 Cargo 安装的可执行文件与源码附带的 Python 浏览器。发布说明只写可观察变化和必要的迁移风险。
- 以目标 SHA 的实际 CI 结果和包内容为准。脏工作树产物不能标为已发布提交。检查安全默认值、报告兼容性、旧缓存失效方式和回退路径；验证失败先停止，不覆盖旧包或重打已有标签。
- 试构建选手动工作流，不推版本标签。推送新版本标签会自动发布，必须先获得明确的发布授权。核对amd64 和 arm64 两个静态 musl Linux 包、SHA256SUMS 和预发布标记。
