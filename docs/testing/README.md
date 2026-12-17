# 测试与验证

从仓库根目录运行。只读说明或导航变更先检查相对链接、锚点、两版命令示例和技能路由；实际代码或打包变更按影响加测。

| 对象 | 最小验证 | 应捕捉的回归 |
| --- | --- | --- |
| 元数据与索引 | `cargo test --locked --test scan_index --test block_read --test block_dump` | 保留 ID、越界拒绝、不同物理副本、头与校验失败 |
| 遍历与映射 | `cargo test --locked --test tree_walk --test fs_map` | 事件顺序、缺块、ROOT_ITEM 哨兵值、有效叶和路径覆盖 |
| 筛选与合成 | `cargo test --locked --lib --test root_selection_cli --test namespace_reconstruct --test assemble --test snapshot_merge` | owner 隔离、路径冲突、版本、孤立 inode 和缺 inode 的路径 |
| 导出 | `cargo test --locked --test chunk_lookup --test file_export` | 偏移、末尾扇区填充、真实缺口、别名、越界路径和符号链接 |
| 分页浏览器 | `python3 -B -m unittest discover -s browser` | Unicode、分页、版本、拒绝覆盖索引 |

## 提交前

```sh
cargo check --locked
cargo test --locked --all-targets
python3 -B -m unittest discover -s browser
```

CLI 和安装变更再执行[隔离安装与冒烟](../ops/release.md)。技能变更检查目录名与 name 一致、description 说明适用任务、SKILL.md 无占位符，并用 skill-creator 的 quick_validate.py 校验。检查示例行为而非锁死实现文本。

## A/B 判读

固定镜像、源坐标、索引、候选和线程数。按相同顺序比较树事件、边、缺失原因，按逻辑主键比较 SQLite 各表和 catalog，比较导出路径、内容 SHA-256 与硬链接关系。只允许记录在案的运行噪声归一化；索引行号变化须解释并用相同索引复测。失败或未决项不可忽略。

正确性通过后再比较性能；区分逻辑字节、实际读写量、峰值 RSS、冷暖状态和耗时分布。分页传输量不是渲染时间。示例见[Linux 验证报告](../ab-test.zh-CN.md)。
