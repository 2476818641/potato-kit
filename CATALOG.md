# 土豆家族矩阵（Win7 → 当前）

图例：**状态** = `ready`（本仓库已可直接用）/ `tail`（尾段已内置触发）/ `vendor`（引用成熟 BOF 实现）/ `todo`（待移植）

| 变体 | 触发方式 | 影响/适用版本 | 关键前提 | 状态 |
|---|---|---|---|---|
| **PrintSpoofer** | Spooler 管道（`RpcRemoteFindFirstPrinterChangeNotificationEx`） | Win8.1+ / Server 2012+（Spooler 开启） | `SeImpersonate` | `tail`（mode 1，已编译验证） |
| **DCOMPotato / GodPotato** | DCOM 激活 + OXID/IStorage 劫持 | Server 2012 ~ Server 2022 / Win8 ~ Win11 | `SeImpersonate` | `vendor`（参考 `Adaptix-Framework/Extension-Kit` 的 `Elevation-BOF/potato-dcom`，参数 `int,wstr`） |
| **SweetPotato** | 组合触发（EFS / Spooler / RogueWinRM / …） | Win7 ~ Win11（按子触发而定） | `SeImpersonate` | `todo`（拆成多个 mode，逐个搬触发） |
| **JuicyPotato** | RpcSs DCOM + CLSID | Win7 ~ Server 2016（2019 早期部分可用） | `SeImpersonate` | `todo`（需要按 build 选 CLSID 表） |
| **RoguePotato** | OXID resolver 重定向到自建 RPC | Win10 1809+ / Server 2019 | `SeImpersonate` + 可被目标访问的 RPC 监听 | `todo` |
| **SharpEfsPotato / EfsPotato** | MS-EFSRPC（`EfsRpcOpenFileRaw` 等） | Win7 ~ Win11 | `SeImpersonate` | `todo` |
| **LocalPotato** | NTLM reflection（本地认证 coerced + 反射） | Win10 / Win11 / Server 2019+ | 本地认证场景 | `todo` |
| **PrintNotifyPotato** | PrintNotify（spooler 新接口） | Win10 1909+ / Win11 | `SeImpersonate` + Spooler | `todo` |
| **PetitPotam** | MS-EFSR coerced auth（**非提权本体**，常用于 NTLM relay） | Server 2012+ / Win10+ | 目标可被 coerced | `todo`（归类为 relay 前置，不是本地提权） |
| **HotPotato** | IIS/UNC（loopback） | 老版本 + IIS | `SeImpersonate` + 可写 UNC | `todo` |
| **RogueWinRM** | WinRM 触发 BITS 服务 | Win10 / Server 2019 | `SeImpersonate` + WinRM 可用 | `todo` |
| **MS16-075（原始土豆）** | RpcSs NTLM relay 到自身 | Win7 ~ Server 2008 R2 | `SeImpersonate` | `todo`（仅历史价值，优先 JuicyPotato） |

## 版本 → 首选变体（速查）

| 目标系统 | 首选 | 备选 |
|---|---|---|
| Win7 / 2008 R2 | JuicyPotato（MS16-075 路线） | SweetPotato 的 EFS 触发 |
| Server 2012 / 2016 | JuicyPotato | DCOMPotato |
| Win10 1809 / Server 2019 | RoguePotato | DCOMPotato / PrintSpoofer |
| Win10 1909+ / Win11 21H2+ | **DCOMPotato / GodPotato** | PrintNotifyPotato / PrintSpoofer（Spooler 若开启） |
| Server 2022 / 2025 | DCOMPotato | LocalPotato（本地认证场景） |

## 每个变体要补的记录（模板）

```markdown
### <变体名>
- 触发: <DCOM CLSID / RPC 接口 / Spooler / EFS / WinRM / NTLM-reflection>
- 依赖服务: <RpcSs / Spooler / WinRM / EFS>
- 成功判据: <管道客户端身份 = NT AUTHORITY\SYSTEM>
- 实测: <系统版本 + build + 结果 + 证据>
- 移植: <mode 号 / 独立 trigger BOF>
```
