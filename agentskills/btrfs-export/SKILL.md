---
name: btrfs-export
description: 修改或排查 file-export、导出校验、重复文件、硬链接、静态及 SQLite 分页目录浏览器时使用。
---

# 区分显示路径与可恢复内容

- 先核对 catalog 路径、owner、inode、来源 fs-map 根、chunk map、devid 和偏移。目录可见不代表 extent 可读；不能将不同快照中同号 inode 当作一个对象。
- 检查 src/file_export/ 的 selection、路径约束、临时写入和最终报告。拒绝路径逃逸、符号链接绕行和冲突覆盖。失败或部分输出必须可追溯，不删除未核实来源的临时文件。dry-run 不证明真实落盘成功。
- first、duplicate、hardlink 按[导出约定](../../docs/workflow.zh-CN.md)测试。硬链接只允许同根同 inode 的完整普通文件；验证两个路径、内容、目标 inode 和实际写入字节。不同版本及独立副本不能因哈希相等被删除。
- duplicates 只报告。区分文件 SHA-256、extent 指纹、元数据 CRC 和实际验证过的 Btrfs 数据校验；不能互相替代。
- 浏览器输入不可信。保护文件名、转义展示，不执行记录里的 HTML。分页索引独立生成，以只读方式打开，只绑定回环。比较所有页路径集合、隐含父目录、同路径详情和版本；不要只检查首屏。优先使用内置 browse，分别验证中英文、临时 SQLite 索引和只读回环 HTTP。区分旧版静态及 Python 分页入口。

用临时目标测试缺块、重名、硬链接失败及安全路径。不要为验证 UI 启动真实恢复或开放公网服务。
