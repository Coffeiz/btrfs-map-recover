---
name: btrfs-core
description: 修改或诊断本仓库 Rust CLI、Btrfs 元数据扫描、设备坐标、块读取、树遍历和 fs-map 时使用。
---

# 从输入定位到叶块

沿 [恢复流程](../../docs/workflow.zh-CN.md) 找到第一个异常产物，不以最终条数猜原因。

1. 对照 src/execution_context.rs 和 source-snapshot 的身份、读权限、实际设备层、扫描区间和 base offset。分区、loop、PV、LV 不可互换；偏移只应用一次。打开失败先报权限或来源问题，不归为校验失败。
2. src/scanner.rs 输出扫描日志，src/scan_index/ 与 src/db.rs 导入索引，src/inventory.rs 生成清单。保留物理副本和 level 0；PRI 不证明是根。按字段处理有符号存储和 Btrfs 保留 ID，禁止全局截断或强转。
3. 使用同一来源的一条已知锚点，逐个核对物理候选、实际读取字节、校验和、头和结构。严格身份为 (owner, bytenr, generation, level)，另核对元数据 UUID、节点大小和来源。读到另一个校验正确的块也必须拒绝。
4. 复用 src/block_read/ 和 src/block_dump/。src/tree_walk/ 保留访问、边及错误顺序。src/fs_map/ 仍需索引和匹配的叶块来源；TreeWalkReport 不是原始叶 payload。检查 referenced、mapped、failed、items、inode 和 resolved paths，空表不能当成功。

改参数时检查 CLI 帮助、独立入口和 pipeline。回归至少包含一个正确样本和一个错层、截断、权限或身份不符的负例；见[测试矩阵](../../docs/testing/README.md)。
