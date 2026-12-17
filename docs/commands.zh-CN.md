# 命令速查

[恢复流程](workflow.zh-CN.md) · [English](commands.md)

完整参数见 `btrfs-map-recover <命令> --help`。每次运行固定输入，每个根单独输出。

| 任务 | 命令 | 核对重点 |
| --- | --- | --- |
| 来源与扫描 | source-snapshot、scanner | 读取权限、元数据 UUID、字节偏移 |
| 索引 | metadata-index import/stats/find/roots、inventory build | 物理副本与根身份 |
| 排查 | block-read、block-dump | 头部、校验和、条目 |
| 遍历 | tree-walk、fs-map | 分支错误与实际映射叶块 |
| 筛选 | root-selection score、pipeline candidate-selection、pipeline owner-selection | 各 owner 内角色、备选和质量 |
| 根关系 | lineage-resolve、family-rank | 证据与未决项 |
| 目录重建 | namespace-reconstruct chain/correlate、chain-stitch | 显式引用与歧义 |
| 比较 | recovery-delta、recovery-correlate、recovery-audit | 共享数据、别名与版本冲突 |
| 快照 | directory-snapshot build/assemble、snapshot-merge | 覆盖与来源 |
| 编排 | recovery-pipeline（别名 pipeline） | discover、build-fs-map、build-evidence、compose-plan、run 分别查看输入契约 |
| 合并 | recovery-compose | 验证基础目录与来源组 |
| 恢复 | file-export、duplicates | 预演、独立输出、校验和、重复路径 |

## 旧版静态浏览器

只使用可信的 compose 输出。在源码目录下准备好 catalog/ 后执行以下命令，访问 http://127.0.0.1:8899，按 Ctrl+C 停止。临时目录含文件名，请勿公开。

```sh
viewer=$(mktemp -d)
cp browser/index.html "$viewer/"
python3 browser/recovery_browser_add_dataset.py "$viewer" run1 Review --schema compose-v1 --entries catalog/entries.jsonl --versions catalog/versions.jsonl --conflicts catalog/conflicts.jsonl
python3 -m http.server 8899 --bind 127.0.0.1 --directory "$viewer"
```

## 性能边界

浏览器仍会加载全部分片。导出在已验证排序的 chunk 表上二分查找。compose 逐行读取 JSONL，解析后的记录仍驻留内存。重复分析需完整读取同大小文件。评估优化效果时，应固定输入，记录扫描字节、峰值内存、已解析路径、冲突和导出哈希。尚无真实磁盘吞吐量结论。

## 分页浏览器

```sh
btrfs-map-recover browse ./catalog
```

把 `./catalog` 换成包含 `entries.jsonl` 的 compose 输出目录。打开 [http://127.0.0.1:8899](http://127.0.0.1:8899)，按 `Ctrl+C` 停止。端口被占用时可加 `--port 0`，然后打开终端显示的地址。

每次启动创建临时 SQLite 索引，每页 100 条。可选输入为 versions、aliases、conflicts、provenance 四份 JSONL。标签数字是记录数，列表按路径去重，详情保留同路径的全部记录。只在可信的单用户本机使用。

页面跟随 CLI 语言，右上角可随时切换。用 `--lang zh` 或 `--lang en` 指定语言，或设置 `BMR_LANG=zh`。默认跟随系统语言。文件名和原始记录保持不变。

### 旧版 Python 分页工具

在源码目录运行，Python 3 标准库即可。选择私有、可写目录存放索引。

```sh
python3 browser/serve.py view.sqlite --build catalog
python3 browser/serve.py view.sqlite --port 8899
```

打开 http://127.0.0.1:8899 。先从 entries.jsonl 和可选的 aliases、versions、conflicts JSONL 建立独立索引；同一索引不会被覆盖。目录及详情每页 100 条，ⓘ 查看原始记录。隐含父目录仅用于导航。搜索子串需要扫描路径。目录变更后请用新索引名重建。仅供可信单用户环境，不要向公网开放。
