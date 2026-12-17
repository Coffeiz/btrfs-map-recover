# 恢复流程

优先使用离线镜像。日志、索引、报告和导出文件都放在独立存储上。输出不能指向源文件。每次使用新目录，避免 --force。报告可能包含完整文件名，请妥善保管。

## 扫描和索引

先确认实际承载 Btrfs 的设备层。以下示例假设单设备镜像从字节 0 开始。可用 btrfs inspect-internal dump-super 核对元数据 UUID、节点大小及校验类型。扫描器仅适用于对齐的 16 KiB CRC32C 节点。自行设置 IMAGE、FSID（树块头中的 UUID）和 END（结束字节，不含）。不同来源使用不同标签。

    btrfs-map-recover scanner "$IMAGE" --fsid "$FSID" --base-offset 0 --lv-start 0 --lv-end "$END" --output logs --tag image
    btrfs-map-recover metadata-index import --db index.db --strict logs/scan_image.log
    btrfs-map-recover metadata-index stats --db index.db
    btrfs-map-recover inventory build --index index.db --output inventory

扫描日志禁止追加。命中为零时先核对设备层、UUID、扫描范围和格式。索引保留各物理副本。清单按 owner、逻辑地址、generation 和 level 分组，包含叶节点。候选记录或 PRI 标签本身无法证明它是根。

## 验证单个根

从 inventory/candidate-inventory.jsonl 中结合独立根证据确定 OWNER、ROOT（逻辑地址）、GEN 和 LEVEL。读取叶块时保持相同镜像及偏移。

    btrfs-map-recover tree-walk --db index.db --device "image=$IMAGE" --owner "$OWNER" --root-bytenr "$ROOT" --root-generation "$GEN" --root-level "$LEVEL" --output tree.json
    btrfs-map-recover fs-map --tree tree.json --db index.db --device "image=$IMAGE" --output map.sqlite --report map.json --strict

查看缺失分支及成功映射的叶块数。遍历完成也可能缺数据。各候选单独保存，在同一个 owner 内比较已解析路径、孤立项与冲突。

## 重建目录

批量规划见 pipeline candidate-selection --help。namespace-reconstruct chain 依据父子引用还原目录。chain-stitch 只接收已经独立确认同一谱系的来源。父目录或名称冲突须人工核对。保留未解析目录及历史版本，不能仅凭快照路径、跨 owner 的同号 inode 或 generation 判定同一文件。

依次查看 pipeline discover、build-evidence 和 compose-plan 的帮助，显式提供证据与策略。运行 recovery-compose 前检查来源、证据覆盖和挂载位置。核对 entries.jsonl、provenance.jsonl、versions.jsonl、conflicts.jsonl。目录合并可能使用较弱的结构证据，请保留所有原始映射。

## 导出与核验

以下假设已经确认单设备 devid 为 1。将 CHUNKS 指向匹配的 chunk map JSON 或 btrfs inspect-internal dump-tree -t chunk 文本。MAP_PATH 指向已解析文件，目录需加 --recursive。

    btrfs-map-recover file-export --map map.sqlite --chunk-map "$CHUNKS" --device "1@image=$IMAGE" --path "$MAP_PATH" --output preview --dry-run
    btrfs-map-recover file-export --map map.sqlite --chunk-map "$CHUNKS" --device "1@image=$IMAGE" --path "$MAP_PATH" --output restored
    btrfs-map-recover duplicates restored > duplicates.json

检查输出哈希、部分恢复及失败记录。duplicates 用于静止的 UTF-8 导出目录，跳过符号链接和特殊文件，仅对同大小文件计算 SHA-256，硬链接按同一 inode 计一次。逻辑重复量不代表压缩或共享 extent 下的实际可释放容量。命令不会删文件。内容相同无法确定哪个路径是原始路径。

## 证据边界与别名

namespace-reconstruct correlate 支持经核实的嵌套挂载。在 mount_relations JSONL 中提供 parent_owner、child_owner、dirid、name、verified=true 和 relation_source。仅在 ROOT_REF / ROOT_BACKREF 已核实时标记 verified。唯一的父 fs-map 必须能证明目录类型并通过已解析路径或 INODE_REF、目录项追溯。冲突或缺失会停止，不能用相似名称补齐。

重新生成旧指纹和比较报告。关联、快照比较、目录重建与 delta 共用 extent 解析与指纹；物理布局不等于文件字节哈希。单有大小和可读性不能折叠版本。对不同来源不要混用相同 owner/inode 的证据。

file-export 默认 first 在 selection 模式仅保留首个名称；duplicate 为多个名称各写一份；hardlink 仅对同根同 inode 的普通文件、成功完整导出后建立链接，不能跨文件系统，也不会替换别名目标。链接共享修改。dry-run 不创建链接，不能证明目标支持硬链接。
