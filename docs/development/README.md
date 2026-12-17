# 开发入口

从[技能路由](../../AGENTS.md)选任务。Rust 实现以 src/lib.rs 暴露的模块为准；src/cli.rs 声明参数，src/main.rs 分派。以下是责任边界，不是要求每次按顺序执行所有命令。

| 产物 | 负责模块（src/ 下） | 不承担 |
| --- | --- | --- |
| 来源与日志 | execution_context、scanner | 推断设备角色或激活卷 |
| 索引与清单 | scan_index、db、inventory | 选择最新 generation 为主根 |
| 可读块和遍历报告 | block_read、block_dump、tree_walk | 将可读性当作命名空间完整度 |
| inode、路径、extent | fs_map | 跨快照合并 |
| 配额与角色 | candidate_selection、selection_orchestration、root_selection、owner_selection | 全局唯一根决策 |
| 关系与候选路径 | lineage_resolver、namespace_reconstruct、chain_stitch、recovery_correlate | 用文件名补造关系 |
| 阶段和目录 | recovery_pipeline 编排，recovery_compose 合成 | 实际文件写出 |
| 文件及核验 | file_export、recovery_audit | 改写来源 |
| 展示 | browser/ 的静态和分页入口 | 根据展示目录回写恢复事实 |

改共享结构时列明生产者、序列化版本、消费者、缓存键与旧样本迁移。新增命令先核对能否复用已有入口。回归与性能要求见[测试规范](../testing/README.md)。
