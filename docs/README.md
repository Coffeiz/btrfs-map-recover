# 文档维护规范

[按任务查阅](OVERVIEW.md) · [文档技能](../agentskills/btrfs-docs/SKILL.md)

## 写在哪里

| 问题 | 唯一维护位置 |
| --- | --- |
| 如何安装和安全试用 | 根 README.md 与 README.zh-CN.md |
| 步骤、输入与停止点 | workflow.md 与 workflow.zh-CN.md |
| 工具职责、别名、浏览器 | commands.md 与 commands.zh-CN.md，完整参数以当前 --help 为准 |
| 模块归属、测试、发版 | [development](development/README.md)、[testing](testing/README.md)、[ops](ops/release.md) |
| 未来要解决什么 | [prds](prds/README.md) |
| 已决定遵守什么约束 | [adr](adr/README.md) |
| 为什么改、怎么修 | [devlog](devlog/README.md) |
| 测到了什么、还不知道什么 | [reports](reports/README.md) |

## 合并前核对

- 对外文档英文为主，对应文件使用同名 .zh-CN.md；维护规范、技能和内部记录使用简体中文。新增用户入口同时更新两版和导航。现有 ab-test 双语报告保留原路径。
- 用仓库相对 Markdown 链接，代码块标注语言；可执行示例和占位模板分开。注明前置条件、输入、写入位置、预期产物、失败时如何停止。避免在示例中使用真实设备或强制覆盖。
- 日期用 YYYY-MM-DD；状态区分提案、实施中、已验证、已取代。仅在有验收证据后声明完成。旧报告保留原版本上下文，用后续记录解释差异。
- 不写入真实用户数据、环境清单、连接参数或原始诊断。配置只写变量名，不在版本库维护机器专用技能。移动文档时同轮修复所有引用。
