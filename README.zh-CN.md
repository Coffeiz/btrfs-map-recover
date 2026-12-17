<div align="center">

# btrfs-map-recover

**从无法挂载的 Btrfs 镜像找回文件，尽可能保留原来的目录结构。**

[![Linux](https://img.shields.io/badge/Linux-CLI-334155?style=flat-square)](#快速开始)
[![Rust](https://img.shields.io/badge/Rust-stable-B45309?style=flat-square)](Cargo.toml)
[![SQLite](https://img.shields.io/badge/SQLite-bundled-0369A1?style=flat-square)](Cargo.toml)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-047857?style=flat-square)](LICENSE)

[English](README.md) · **简体中文** · [快速开始](#快速开始) · [网页预览](#网页预览) · [恢复流程](docs/workflow.zh-CN.md) · [命令速查](docs/commands.zh-CN.md) · [更新日志](CHANGELOG.md) · [文档导航](docs/OVERVIEW.md)

</div>

目录损坏后，文件内容可能还在。这个命令行工具从残存的 Btrfs 元数据中查找文件名、父目录和数据位置。你可以**先浏览重建的目录，再把选中的文件导出到另一块盘**。

> [!WARNING]
> 优先使用只读离线镜像，日志、索引和恢复文件都放在独立存储上。工具不修复原盘，也不重建 RAID。**能看到文件名，不代表能读出全部内容。**

## 推荐配合 Agent 使用

Agent 可以帮你判断恢复到了哪一步、解读报告、建议下一条命令。**读哪块盘、导出哪些文件，由你确认。** 也可以独立使用 CLI。

安装后，把下面这段话发给能使用终端的 Agent。[查看 Agent 恢复指南](docs/agent.zh-CN.md)

```text
请用 btrfs-map-recover 帮我恢复文件。先只运行 --version、--help 和 guide --zh，
问我想找回什么、已有何种恢复产物。每次只建议下一条命令，说明会读取什么、
写到哪里、遇到什么情况要停。读取我的数据、扫描或导出前等我确认。
不要修改源盘，也不要上传恢复数据。
```

## 快速开始

### 1. 在 Linux 上安装

```sh
curl -fsSL https://raw.githubusercontent.com/Coffeiz/btrfs-map-recover/main/install-release.sh | sh
```

支持 Linux amd64 / arm64，无需 Rust 或 sudo。[安装脚本](install-release.sh) 会校验 SHA256，并将[最新稳定版](https://github.com/Coffeiz/btrfs-map-recover/releases/latest)安装到 `~/.local/bin`。

```sh
export PATH="$HOME/.local/bin:$PATH"
btrfs-map-recover guide --zh
```

<details>
<summary>其他安装方式：从源码安装或指定版本</summary>

**从源码安装** · 准备稳定版 Rust、Cargo、Git、C 编译器和 Make，在仓库根目录运行：

```sh
sh install.sh
export PATH="$HOME/.local/bin:$PATH"
btrfs-map-recover --version
```

用 `PREFIX` 自定义安装目录。也可用 Cargo 从 Git 安装，加 `--rev <提交>` 固定版本：

```sh
cargo install --locked --git https://github.com/Coffeiz/btrfs-map-recover.git btrfs-map-recover
```

**指定发布版本**（示例）：

```sh
curl -fsSL https://raw.githubusercontent.com/Coffeiz/btrfs-map-recover/main/install-release.sh | sh -s -- v0.6.1
```

</details>

<details>
<summary>手动安装：下载对应架构的压缩包和 SHA256SUMS</summary>

| `uname -m` | 适用设备 | 压缩包文件名后缀 |
| --- | --- | --- |
| `x86_64` | Intel / AMD 64 位服务器或 NAS | `linux-amd64.tar.gz` |
| `aarch64` | ARM64 服务器或 NAS | `linux-arm64.tar.gz` |

两个版本都使用静态链接的 musl，不依赖系统 glibc。安装命令会自动识别 CPU 架构。

在下载目录执行，按实际版本修改 `tag`。校验通过后，命令会安装或替换 `~/.local/bin/btrfs-map-recover`，并显示中文指南。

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
  "$HOME/.local/bin/btrfs-map-recover" guide --zh
)
```

</details>

### 2. 用示例日志试跑

示例日志在源码仓库中，不需要连接硬盘。在仓库根目录运行以下命令，输出只会写入新建的临时目录。

```sh
work=$(mktemp -d)
btrfs-map-recover metadata-index import --db "$work/index.db" --strict tests/fixtures/sample_scan.log
btrfs-map-recover inventory build --index "$work/index.db" --output "$work/inventory"
cat "$work/inventory/inventory-manifest.json"
```

**预期结果：4 条扫描记录 → 3 个不同候选，分属 2 棵树。** 两条记录是同一块的不同副本。索引保留两个位置，候选清单只计一次。这里的 `owner` 是树的编号，不是用户账号。

### 3. 根据手头的数据继续

| 已有数据 | 下一步 |
| --- | --- |
| 只有磁盘镜像 | [确认来源并建立索引](docs/workflow.zh-CN.md#扫描和索引) |
| 元数据索引和候选清单 | [验证一个候选根，生成文件映射](docs/workflow.zh-CN.md#验证单个根) |
| 多个根或快照 | [对照不同版本，找回缺失的上级目录](docs/workflow.zh-CN.md#重建目录) |
| 已合成的目录清单 | [在本地浏览器中分页查看](docs/commands.zh-CN.md#分页浏览器) |
| 文件映射和对应的块地址映射 | [试读并导出指定文件或目录](docs/workflow.zh-CN.md#导出与核验) |

> [!IMPORTANT]
> 扫描器需要元数据 UUID，目前支持对齐的 **16 KiB、CRC32C** 节点。教程假设单设备镜像从第 0 字节开始。分区、RAID 成员盘与 LVM 卷的起点可能不同。设备层、UUID 或偏移不匹配时，请先停止并核对。

## 网页预览

```sh
btrfs-map-recover browse ./catalog
```

把 `./catalog` 换成包含 `entries.jsonl` 的 compose 输出目录。打开 [http://127.0.0.1:8899](http://127.0.0.1:8899)，按 `Ctrl+C` 停止。端口被占用时可加 `--port 0`，然后打开终端显示的地址。

页面内置于 CLI，无需 Python。可以搜索路径、按目录翻页，点击 ⓘ 查看原始条目、版本、别名、冲突和来源。这里只展示元数据，不读取文件内容或执行导出。

![恢复目录与文件详情（合成示例）](docs/images/browse-zh.png)

页面跟随 CLI 语言，右上角可随时切换。用 `--lang zh` 或 `--lang en` 指定语言，或设置 `BMR_LANG=zh`。默认跟随系统语言。文件名和原始记录保持不变。

## 恢复原理

**文件映射（fs-map）** 记录文件名、文件编号（inode）和数据区间（extent）。如果一个根里就能找到需要的文件，可以直接选择它们。只有需要对照多个快照时，才需要合成目录。

```mermaid
flowchart TD
    I["只读 Btrfs 镜像"] --> S["扫描元数据，建立 SQLite 索引"]
    S --> M["遍历候选树，生成每个根的文件映射"]
    M -->|单个根| P["按路径或 inode 选择"]
    M -->|多个根| C["比较快照，追溯父目录"]
    C --> R["浏览合成目录，审核版本"]
    P --> E["从镜像试读并导出"]
    R --> E
    E --> D["在另一块盘上核验文件"]
```

<details>
<summary>查看各阶段的命令和检查点</summary>

1. **建立索引** · `source-snapshot` 记录读取环境，`scanner` 扫描元数据，`metadata-index`（兼容 `scan-index`）记录块的位置。
2. **重建文件映射** · `tree-walk` 沿引用遍历候选树，`fs-map` 读取叶块。检查叶块读取率和缺失分支，不能只看任务是否结束。
3. **对照快照** · `pipeline candidate-selection` 在每棵树内比较候选。`namespace-reconstruct` 和 `chain-stitch` 根据已核实的关系追溯目录。最新的根未必最完整。
4. **合成目录** · `pipeline compose-plan` 列出输入，`recovery-compose` 生成路径、来源、别名、版本和冲突记录。未确定的路径单独保留。
5. **导出文件** · `file-export` 使用块地址映射（chunk map）定位文件内容。用 `--path`、`--inode` 或兼容的 `--selection` JSONL 选择对象。先 `--dry-run` 试读，正式导出后核对内容和部分恢复记录。

终端内查看完整流程：`btrfs-map-recover guide --zh`。

</details>

## 保留文件名和版本

两个快照里的文件即使同名、大小相同或磁盘布局相似，也可能是不同版本。先保留有争议的记录。对于同一根内、同一 inode 的多个名称，使用 `file-export --alias-policy` 指定处理方式：

| 策略 | 结果 |
| --- | --- |
| `first` | 清单选择模式下默认只保留第一个名称 |
| `hardlink` | 为完整导出的普通文件保留多个名称，共享一份内容；修改会同步生效 |
| `duplicate` | 每个名称对应一份可独立编辑的副本 |

导出后，在独立工作目录运行下面的命令。它对同大小文件计算 SHA-256，列出全部路径并单独核算硬链接。**只生成报告，不删除文件，也不判定哪个路径是原始位置。**

```sh
btrfs-map-recover duplicates /path/to/offline-export > duplicates.json
```

## 参与开发

[Linux CI](https://github.com/Coffeiz/btrfs-map-recover/actions/workflows/linux.yml) 会在推送分支或提交 PR 时验证代码。手动运行只构建测试包；推送与 `Cargo.toml` 版本一致的新 `v` 标签后，验证通过才会自动发布 amd64、arm64 两个 Linux 压缩包和 `SHA256SUMS`。

[开发约定](AGENTS.md) · [模块职责](docs/development/README.md) · [测试规范](docs/testing/README.md) · [Linux A/B 实测](docs/ab-test.zh-CN.md) · [文档规范](docs/README.md) · [发布清单](docs/ops/release.zh-CN.md)

<details>
<summary>仓库结构与本地测试</summary>

Rust 命令行和恢复模块在 `src/`，合成样本和集成测试在 `tests/`，候选筛选性能测试在 `examples/`，内置浏览器在 `src/browse.rs` 和 `src/browse.html`，旧版浏览器在 `browser/`。

`agentskills/` 的六项技能覆盖读取、编排、导出与浏览、测试、文档和发布。这些是协作说明，不是运行时插件。

```sh
cargo test --locked --all-targets
python3 -B -m unittest discover -s browser
```

</details>

反馈问题请提供 CLI 版本、脱敏命令、首个失败阶段、预期与实际行为。请使用合成样本，不上传私人镜像、文件名、目录清单或凭据。

---

[GPL-3.0-or-later](LICENSE) · [返回顶部](#btrfs-map-recover)
