# 未关闭事项

| ID | 级别 | 问题 | 谁来关闭、需要什么证据 |
|---|---|---|---|
| K01 | P0 | 首次提交不能证明源码归属 | 原作者补齐[来源表](../THIRD_PARTY.md)，对每个外部片段记录授权依据 |
| K02 | P0 | 未核实远端保护规则和私密报告渠道 | 管理员确认默认分支审查、标签保护、手动发布权限及私密报告入口，记录日期和结果 |
| K03 | P1 | 资料表旧速查与主表范围不一致 | 文档维护者归档旧表或补齐可信出处，不把资料当作测试记录 |
| K04 | P1 | CI 引用可变版本；压缩错误可被忽略 | CI 维护者审查第三方依赖固定策略，记录失败处理评审结论 |
| K05 | P1 | 测试脚本有网络副作用，未见隔离报告 | 测试负责人提供环境隔离和清理记录；不得当成普通单元测试自动运行 |
| K06 | P1 | `bin/s.txt` 用途不明 | 原作者说明用途和保留理由，确认前不删除 |

| K07 | P1 | mode 2 EFS-RPC 仅 x64 编译验证，未在目标系统实测（DCE/RPC bind 字段布局、opnum 0 响应码均未验证） | 需要 Windows 测试机 + 具备 SeImpersonate 的账户跑 `potato efs`，记录 `efs: … status=0x…` 与是否有 SYSTEM 令牌 |
| K08 | P2 | x86 产物未在本机验证（缺 i686 交叉工具链） | CI 构建产物与 `nm` 符号检查 |

| K09 | P1 | mode 1 Spooler：`RpcRemoteFindFirstPrinterChangeNotificationEx` 不是 DLL 导出（winspool.drv 198 个导出 / spoolss.dll 209 个导出里都没有；strings 扫 spoolss/winspool/spoolsv/localspl 也没有这个串）。它是 winspool.lib 里的客户端 RPC 桩（MIDL 生成，走 MS-RPRN），所以 GetProcAddress 永远拿不到 → `potato token` 恒报 exports not found | 用本仓库的 DCE/RPC 骨架实现 MS-RPRN：`\pipe\spoolss`、接口 `12345678-1234-abcd-ef00-01234567cffb` v1.0、RpcOpenPrinter 取 PRINTER_HANDLE + opnum 65 RpcRemoteFindFirstPrinterChangeNotificationEx（[MS-RPRN] 3.1.4.10.4） |
| K10 | P1 | EFS-RPC 在打全补丁的机器上被系统堵死：lsarpc 的 EfsRpcOpenFileRaw 返回 ACCESS_DENIED（CVE-2021-36942），efsrpc 要求 RPC_C_AUTHN_LEVEL_PKT_PRIVACY（CVE-2021-43893），我们的 bind 是 auth_len=0 | 需要实现 NTLM(SSPI) + RPC auth_trailer（sec_trailer/签名/加密）才能等价上游 EfsPotato 的兼容性 |

关闭时保留 ID，追加日期、处理人、提交或脱敏证据。安全漏洞走[私密渠道](../SECURITY.md)，不得在本表披露细节。
