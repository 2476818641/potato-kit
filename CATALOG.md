# 土豆家族矩阵（Win7 → 当前）

## 维护约定

下表是资料索引，不是兼容性承诺。**版本范围、仓库收录状态、验证结果分别记录**。缺少来源或实测记录的版本均视为待核实；编译通过不代表运行验证通过。

- 收录状态：`tail` 表示仓库内实现，`vendor` 表示引用外部实现，`todo` 表示尚未收录，`archive` 表示仅作历史参考。`ready` 只用于有对应版本和证据的验证记录。
- 组合条目：SweetPotato 只作组合索引，各 mode 的资料独立记录，不把某一项的结论推广到整个组合。
- 分支条目：独立记录来源、版本和验证结果，不继承关联项目的兼容性或收录状态。

### 分支资料索引

| 名称 | 关联条目 | 资料状态 |
|---|---|---|
| SigmaPotato | GodPotato 的现代化分支 | 待核对上游版本及出处 |
| JuicyPotatoNG | JuicyPotato 的现代分支候选 | 待核对上游版本及出处 |

## 主表

| 变体 | 触发方式 | 影响/适用版本 | 关键前提 | 状态 |
|---|---|---|---|---|
| **PrintSpoofer** | Spooler 管道（`RpcRemoteFindFirstPrinterChangeNotificationEx`） | Win8.1+ / Server 2012+（Spooler 开启） | `SeImpersonate` | `tail`（mode 1，已编译验证） |
| **DCOMPotato / GodPotato** | DCOM 激活 + OXID/IStorage 劫持 | Server 2012 ~ Server 2022 / Win8 ~ Win11 | `SeImpersonate` | `vendor`（参考 `Adaptix-Framework/Extension-Kit` 的 `Elevation-BOF/potato-dcom`，参数 `int,wstr`） |
| **SweetPotato** | 组合触发（EFS / Spooler / RogueWinRM / …） | Win7 ~ Win11（按子触发而定） | `SeImpersonate` | `todo`（拆成多个 mode，逐个搬触发） |
| **JuicyPotato** | RpcSs DCOM + CLSID | Win7 ~ Server 2016（2019 早期部分可用） | `SeImpersonate` | `todo`（需要按 build 选 CLSID 表） |
| **RoguePotato** | OXID resolver 重定向到自建 RPC | Win10 1809+ / Server 2019 | `SeImpersonate` + 可被目标访问的 RPC 监听 | `todo` |
| **SharpEfsPotato / EfsPotato** | MS-EFSRPC（`EfsRpcOpenFileRaw` 等） | Win7 ~ Win11 | `SeImpersonate` | `tail`（mode 2，仅编译验证；未实测） |
| **LocalPotato** | 本地认证相关，非纯 `SeImpersonate` 路径 | Win10 / Win11 / Server 2019+ | 需区分本地认证场景及 [CVE-2023-21746](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21746) 修补状态 | `todo` |
| **PrintNotifyPotato** | PrintNotify（spooler 新接口） | Win10 1909+ / Win11 | `SeImpersonate` + Spooler | `todo` |
| **PetitPotam** | MS-EFSR coerced auth（**非提权本体**，常用于 NTLM relay） | Server 2012+ / Win10+ | 目标可被 coerced | `todo`（归类为 relay 前置，不是本地提权） |
| **HotPotato** | 历史参考 | 旧版 Windows | 不纳入当前兼容性统计 | `archive` |
| **RogueWinRM** | WinRM 触发 BITS 服务 | Win10 / Server 2019 | `SeImpersonate` + WinRM 可用 | `todo` |
| **[MS16-075](https://learn.microsoft.com/zh-cn/security-updates/securitybulletins/2016/ms16-075)** | Microsoft Windows SMB 服务器安全更新（2016 年 6 月） | 旧版 Windows | 公告编号，不是工具名；不纳入当前兼容性统计 | `archive` |

## 旧版速查（待核对，不作为开发依据）

此表与主表存在版本范围冲突，例如 Server 2025 在旧表中出现，但主表对应条目仅列至 Server 2022。保留原表供追溯，不据此扩展支持范围。

| 目标系统 | 首选 | 备选 |
|---|---|---|
| Win7 / 2008 R2 | JuicyPotato（MS16-075 路线） | SweetPotato 的 EFS 触发 |
| Server 2012 / 2016 | JuicyPotato | DCOMPotato |
| Win10 1809 / Server 2019 | RoguePotato | DCOMPotato / PrintSpoofer |
| Win10 1909+ / Win11 21H2+ | **DCOMPotato / GodPotato** | PrintNotifyPotato / PrintSpoofer（Spooler 若开启） |
| Server 2022 / 2025 | DCOMPotato | LocalPotato（本地认证场景） |

## 每个变体要补的记录（模板）

```markdown
### <条目名称 / 子项 ID>
- 资料来源与修订号：<上游链接、版本或提交号、核对日期>
- 版本声明：<客户端与服务器分列；无来源写待核实>
- 收录状态：<tail / vendor / todo / archive>
- 验证状态：<未验证 / 仅编译 / 有实测记录 / 结论冲突>
- 维护记录：<日期、变更原因、证据链接>
- 触发: <DCOM CLSID / RPC 接口 / Spooler / EFS / WinRM / NTLM-reflection>
- 依赖服务: <RpcSs / Spooler / WinRM / EFS>
- 成功判据: <管道客户端身份 = NT AUTHORITY\SYSTEM>
- 实测: <系统版本 + build + 结果 + 证据>
- 移植: <mode 号 / 独立 trigger BOF>
```
