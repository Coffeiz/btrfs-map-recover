# Linux 安装与发布清单

[English](release.md) · [更新日志](../../CHANGELOG.md) · [条目格式](../../.changeset/README.md)

## 从 PR 到发布说明

每项用户可见改动提交独立双语条目，纯维护改动在 PR 说明豁免原因。按同批最高级别升版。涉及命令、产物或安全默认值时写明迁移、旧缓存处理及回退方法。

```sh
python3 .github/scripts/release.py check
python3 .github/scripts/release.py preview
```

发布准备单独提交：人工核对译文、署名和升版幅度，更新 Cargo.toml 与 Cargo.lock。在 CHANGELOG.md 的 Unreleased 区块之后插入 `## [版本号] - YYYY-MM-DD` 和预览正文。新版本在前，版本唯一。移除本批已归档条目，保留 README。预发布单列，转正式版时汇总本周期尚未正式发布的变化。

用 `python3 .github/scripts/release.py notes --version 0.6.1`（替换实际版本）预览 GitHub 正文。标签必须匹配最新归档且无待归档条目。脚本不改文件、不升版、不发布。

## 验证清单

1. 确定要交付的是本地验证包、Git 提交还是正式版本。核对 Cargo.toml、Cargo.lock、二进制 --version 和双语安装示例；检查[测试矩阵](../testing/README.md)。
2. 在临时前缀验证安装，不能覆盖现有安装。以下仅使用合成日志：

```sh
stage=$(mktemp -d)
PREFIX="$stage/install" sh install.sh
tool="$stage/install/bin/btrfs-map-recover"
"$tool" --version
"$tool" guide --zh
"$tool" metadata-index import --db "$stage/index.db" --strict tests/fixtures/sample_scan.log
"$tool" inventory build --index "$stage/index.db" --output "$stage/inventory"
test -s "$stage/inventory/candidate-inventory.jsonl"
```

3. 用 `cargo package --locked --list` 核对 Cargo 包，留意未提交文件。源码包应含双语 README、LICENSE、AGENTS.md、agentskills、docs、Cargo 清单与锁、工具链声明、源码安装脚本 install.sh、二进制安装脚本 install-release.sh、src、tests、examples 和 browser。排除个人配置、构建缓存、运行数据和数据库。解包至新目录再验证并记录 SHA-256。Cargo 安装的 CLI 已内置 browse；旧版 Python 浏览器和技能需源码。
4. 发布说明记录用户可感知的变化、兼容性和迁移风险。授权推送或 PR 后，[Linux CI](../../.github/workflows/linux.yml) 会自动运行；确认对应 SHA 结果。CI 只覆盖工作流列出的步骤，不代表已在真实盘测试。
5. 仅在明确授权后创建版本标签或上传制品。核对来源提交、下载后的校验值和安装版本；失败保留旧版本，不移动已有标签。

## 自动构建和发布

| 事件 | 实际行为 |
| --- | --- |
| 分支 push、PR | Cargo 全目标测试、浏览器单测、安装与合成日志冒烟，不发布 |
| Actions → Linux → Run workflow | 同样验证并上传两个架构的构建产物，保留 7 天；即便选择标签运行也不发布 |
| 新建并推送 v 开头的标签 | 标签必须精确等于 v 加 Cargo 包版本，才会构建并自动发布 |
| 删除或移动已有标签 | 不发布 |

**发布授权边界：推送版本标签就是发布操作。** 在仓库设置中限制 v* 标签的创建、更新和删除权限。先检查目标提交的 CI，确认版本、发布范围与授权后再推送新标签。不要为重试移动旧标签。

1. 当前版本号由 `cargo metadata --locked --no-deps --format-version 1` 中 btrfs-map-recover 的 version 字段确定。流程不会自动升号。例：0.6.1 对应 v0.6.1。带预发布后缀的版本如 v0.6.2-rc.1 标为 Pre-release，不设为 Latest。
2. 使用原生 x86_64 和 ARM64 Linux runner，仅构建静态 musl CLI，不得有 ELF 解释器或动态依赖。包名分别为 `btrfs-map-recover-v<版本>-linux-amd64.tar.gz` 和 `btrfs-map-recover-v<版本>-linux-arm64.tar.gz`。每个压缩包包含 内置 browse 的 CLI、许可证、双语 README 和页面截图；旧版浏览器、示例和开发文档在对应标签源码中。解包后运行[冒烟脚本](../../.github/scripts/smoke.sh)，验证版本及 4 条记录、3 个候选和 2 个 owner。
3. 仅发布任务具备仓库内容写权限。确认远端标签仍指向本次提交，汇总两个 tar.gz 及 SHA256SUMS，使用标签提交中 CHANGELOG.md 的对应双语正文，不使用自动 PR 摘要。缺包、校验失败、权限不足或已有同名 Release 均不覆盖发布。
4. 发布后用有读取权限的账号下载相应包和 SHA256SUMS，按 README 在临时 PREFIX 验证 install-release.sh 的 latest 和指定标签模式并检查 --version。上传中断时先查看草稿和已上传资产；不得自动清除草稿或强推覆盖。
