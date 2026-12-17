---
name: btrfs-pipeline
description: 调整候选配额、owner 内 selection、lineage、chain、指纹、证据注册、namespace 重建或 compose 合并规则时使用。
---

# 区分候选选择和目录合成

- 从 src/recovery_pipeline.rs 定位实际入口。规划、执行、打分分开；复用 src/root_selection.rs 的 CandidateMetrics 和 scorer。按 owner 保存选择原因和其他候选；不能按最大 generation、全局路径数或编号指定唯一根。没有结论就保留未决。
- discover 只登记可识别的产物，检查所有 owner 覆盖、输入哈希、环境和来源链。缺失和不匹配分开报告；不得从 strict 静默降到 minimal。不可复用旧环境的结果冒充本次输出。
- 区分 ROOT_ITEM 指针、ROOT_REF / ROOT_BACKREF 挂载证据和 INODE_REF / DIR_ITEM / DIR_INDEX 目录边。chain-stitch 只接受已证实同谱系的来源。嵌套挂载需要唯一父映射和可证的目录引用；歧义保留冲突，不根据前缀补齐。
- 核对 lineage → correlate → chain → source-group → provenance 的实际记录和未决项。相同 inode、大小、可读性或布局均不单独证明跨根字节相同。检查双方 owner/inode 配对、extent 切片、inline 与冲突证据；改变指纹语义须处理旧缓存和报告失效。
- 对照显式策略、base_namespaces 与实际 ingest。owner 内 primary 不等于全盘唯一入口；计划不等于执行。比较 entries、aliases、versions、conflicts、provenance 实际记录，说明哪些路径只作参考、哪些可导出。不能以条目更多或更少作为正确性结论。

命令入口见[速查](../../docs/commands.zh-CN.md)。新增回归覆盖不同版本、同内容多路径、证据缺失或互相矛盾的分支。
