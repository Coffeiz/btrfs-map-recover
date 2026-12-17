# Linux 恢复对照实验 · 0.6.1

devserver，Linux release 构建。A 为修改前 0.6.0 工作树，B 为最终 0.6.1。用 mkfs.btrfs -r 创建 128 MiB 稀疏文件系统镜像，未挂载，不读取生产裸盘。1,200 个小文件和一对共享 2 MiB 随机数据的硬链接。owner 5，根 30457856，generation 7，level 1，16 KiB CRC32C。

| 指标 | A | B |
|---|---:|---:|
| 扫描 / 入库 | 122 / 120 | 122 / 122 |
| 可读块 / 叶块 | 40 / 39 | 40 / 39 |
| Inodes / paths / extents | 1204 / 1206 / 1202 | 1204 / 1206 / 1202 |
| /media 逻辑读取 / 写入 MiB | 4 / 4 | 2 / 2 |
| 读取操作 | 3 | 1 |
| 耗时中位数 ms（范围） | 72.095 (67.76–106.58) | 47.63 (43.47–70.79) |
| 峰值 RSS 中位数 KiB | 16482 | 16382 |

仅计 /media 递归导出，A 默认、B --alias-policy hardlink，交替 AB/BA 各 10 次，新目录，包含进程启动，不清系统缓存。中位数缩短 33.9%，不是整盘加速比。每次两条路径均逐字节对照。B 单独全目录导出 9.023 秒，1,202 成功、0 失败。首次全目录测试在输出报告后因 head 关闭管道触发 broken pipe；逐文件路径和 SHA-256 校验通过，不截断输出复跑退出码 0。

A 严格导入失败，普通导入拒绝两条 DATA_RELOC_TREE (-9ULL)。B 严格导入全收。独立建库后仅 36 个 database_id 改变（tree 与 source_blocks），不宣称两套新旧索引完全一致。固定使用 A 索引时两个版本的 tree 和 SQLite 所有表逐行相等，仅统一运行目录前缀。JSON 键排序紧凑编码，SQLite 表按 rowid 取 Python repr 元组再作同样编码。

```text
image   e05a5bd9f409472e347733976809307f17b4c037fe2a922cff7e2f1067029bf5
A       4614d4653d06100f7137851936025bcbecd71523dffa5a95489bec5038390037
B       ec22d904b51b3292b9d2e6474a019004dceaf3a02ccbff4db57c836124012748
tree    8f3229b21cfb4cea24bb61fe0b9b1e7db675f6725d38220c68744f46218f3d82
SQLite  4ae9816ef4f24fc77440a3ff08bad5fb798d0165f9e8136964943680ecf0a19f
media   75bca9361094394a47ceb4de063298b019e9b9a036a11acacb9e418cccd96bfd
```

目录实验：真实 fs-map + 合成 verified 挂载引用（dirid 824032）。A 拒绝，B 输出 /media/nested。未实测损坏盘或自动发现 ROOT_REF。浏览器使用从路径表转换的 1,204 条模拟 catalog 记录（排除 / 和 /..），旧静态分片 141,056 字节，新根目录 API 33 字节，遍历分页后路径完全匹配。不含 HTML、索引构建或浏览器渲染开销，不是首屏耗时对比。未用真实多快照数据衡量去重误判率。
