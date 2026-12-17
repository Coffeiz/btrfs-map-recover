// SPDX-License-Identifier: GPL-3.0-or-later
use btrfs_map_recover::cli::Cli;
use clap::{CommandFactory, FromArgMatches};

// Help is rendered before clap returns ArgMatches.
pub fn chinese() -> bool {
    let mut args = std::env::args_os().skip(1).take_while(|s| s != "--");
    let explicit = args.by_ref().find_map(|s| {
        let arg = s.to_str()?;
        if arg == "--lang" {
            Some(String::new())
        } else {
            arg.strip_prefix("--lang=").map(String::from)
        }
    });
    let language = match explicit {
        Some(s) if s.is_empty() => args.next().and_then(|s| s.into_string().ok()),
        other => other,
    }
    .or_else(|| {
        ["BMR_LANG", "LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .find(|s| !s.is_empty())
    });
    language.is_some_and(|s| s.to_ascii_lowercase().starts_with("zh"))
}

pub fn parse() -> Cli {
    let mut cmd = Cli::command();
    if chinese() {
        cmd = cmd
            .about("以只读方式分析 Btrfs 元数据，重建目录并恢复文件")
            .mut_arg("lang", |a| {
                a.help("界面语言（默认使用 BMR_LANG 或系统语言）")
            })
            .mut_subcommands(|sub| {
                let label = match sub.get_name() {
                    "browse" => {
                        return sub
                            .about("在本机分页浏览合成目录，不导出文件")
                            .mut_arg("catalog", |a| a.help("包含 entries.jsonl 的目录"))
                            .mut_arg("port", |a| a.help("本地端口，0 表示自动分配"))
                    }
                    "guide" => "查看恢复步骤和安全须知",
                    "duplicates" => "按文件大小和 SHA256 检查重复内容",
                    "recovery-pipeline" => "编排恢复流程并校验输入",
                    "family-rank" => "评估根家族成员",
                    "lineage-resolve" => "解析根之间的历史关系",
                    "metadata-index" => "导入或查询元数据索引",
                    "inventory" => "建立候选清单",
                    "source-snapshot" => "记录只读数据源和执行环境",
                    "scanner" => "扫描 Btrfs 元数据块",
                    "block-read" => "读取并验证元数据块",
                    "block-dump" => "解析元数据块",
                    "tree-walk" => "遍历候选树",
                    "fs-map" => "建立文件、路径和数据区段映射",
                    "file-export" => "将文件导出到独立存储",
                    "directory-snapshot" => "重建目录快照",
                    "snapshot-merge" => "合并目录快照",
                    "namespace-reconstruct" => "重建目录关系",
                    "root-selection" => "评估候选根",
                    "recovery-delta" => "比较快照差异",
                    "recovery-correlate" => "分析跨树关联",
                    "recovery-compose" => "合成恢复目录",
                    "chain-stitch" => "追溯缺失的上级目录",
                    "recovery-audit" => "审计目录和文件可读性",
                    _ => return sub,
                };
                sub.about(label)
            });
    }
    let matches = cmd.try_get_matches().unwrap_or_else(|e| {
        if chinese() && e.kind() == clap::error::ErrorKind::DisplayHelp {
            let mut help = e.to_string();
            for (en, zh) in [
                ("Usage:", "用法："),
                ("Arguments:", "参数："),
                ("Options:", "选项："),
                ("Commands:", "命令："),
                (
                    "Print this message or the help of the given subcommand(s)",
                    "显示帮助或指定子命令的帮助",
                ),
                ("Print help", "显示帮助"),
                ("Print version", "显示版本"),
                ("possible values:", "可选值："),
                ("default:", "默认值："),
            ] {
                help = help.replace(en, zh);
            }
            print!("{help}");
            std::process::exit(0);
        }
        e.exit()
    });
    Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
}
