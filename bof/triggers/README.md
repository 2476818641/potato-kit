# 触发端移植位（bof/triggers/）

尾段（`bof/potato_tail.c`）已经统一了"拿到管道客户端令牌 → 提权"的所有步骤。
变体之间**只差**下面这一件事：**怎么让一个高权限服务主动连上我们的命名管道**。

## 现有 mode

| mode | 触发 | 文件/函数 | 状态 |
|---|---|---|---|
| 0 | 自检：本进程以当前身份连一次管道 | `TriggerSeImpersonate()` 第一支 | ready |
| 1 | Spooler（PrintSpoofer）：`RpcRemoteFindFirstPrinterChangeNotificationEx` | 同上 | ready |
| 2 | **EFS-RPC**（MS-EFSRPC；opnum 0 `EfsRpcOpenFileRaw`，失败自动试 opnum 1 `EfsRpcEncryptFileSrv`） | `TriggerEfs()` | ready（仅 x64 编译验证；见 [TESTING-WINDOWS](../../docs/TESTING-WINDOWS.md)） |
| 4 | 变体移植位（DCOM / RpcSs / WinRM） | 同上 | 待填 |
| 3 | 外部触发：只建管道并阻塞等待，配合独立的 trigger BOF | 同上 | ready |

## 往 mode 2 里加一个变体要准备什么

1. **触发用的 API 怎么解析**：本项目 COFF 加载器只认 `__imp_<DLL>$<Func>`。
   - 常规 DLL：`ole32$CoCreateInstance`、`rpcrt4$RpcStringBindingComposeW` 这种写法加载器会自动
     `LoadLibraryA("ole32")` + 按 djb2 找导出。
   - 带扩展名又不能写成 C 标识符的库（`winspool.drv`、`efslsaext.dll` 之类）：
     用 `KERNEL32$LoadLibraryA("<dll 全名>")` + `KERNEL32$GetProcAddress`，参考 `mode 1` 的 spooler 分支。
2. **触发点**：变体真正要做的是"让 SYSTEM 身份的组件去连 `\\.\pipe\<随机名>`"，常见三种：
   - **DCOM**：`CoGetInstanceFromIStorage` / OXID 解析指向 127.0.0.1，把管道名塞进 `IStorage` 或
     marshalled 接口里（GodPotato / DCOMPotato 路线）。
   - **RpcSs**：`CoCreateInstanceAsUser`-style 激活 + CLSID 表（JuicyPotato 路线，按 build 选 CLSID）。
   - **EFS-RPC**：`EfsRpcOpenFileRaw` / `EfsRpcEncryptFileSrv` 传
     `\\127.0.0.1@<port>\pipe\<name>`（SharpEfsPotato 路线）。
3. **成功判据**：`ImpersonateNamedPipeClient` 之后 `GetTokenInformation(TokenUser)` 拿到的 SID
   是 `S-1-5-18`（SYSTEM）。尾段里的 `BeaconUseToken`/`CreateProcessWithTokenW` 走的就是这条路径。
4. **别忘前提**：目标进程要有 `SeImpersonatePrivilege`（IIS/MSSQL/计划任务场景常见）。

## 已经有成熟实现的变体（建议直接引用而不是重写）

| 变体 | 参考实现 | 说明 |
|---|---|---|
| DCOMPotato / GodPotato | `Adaptix-Framework/Extension-Kit` → `Elevation-BOF/potato-dcom`（`DCOMPotato.cpp`） | 参数 `int(use_token), wstr(cmd)`，与本仓库尾段同格式；已适配 `execute bof` |
| PrintSpoofer | `Elevation-BOF/printspoofer` | 与本仓库 `mode 1` 同一路线，可互为对照 |
| SweetPotato | 上游 C# 源码 | 拆成多个 trigger，逐个塞 `mode 2` |
| JuicyPotato | 上游 C++ 源码 + CLSID 表 | CLSID 表按 OS build 分组，放进 `triggers/clsid_table.h` |

## 移植检查表（提交前逐条勾）

- [ ] COFF 里没有裸 CRT 调用（`objdump -t … | grep -v __imp_` 为空）
- [ ] `__imp_` 前缀的每个符号都能被加载器解析（`scripts/build.ps1` 会自检）
- [ ] 入口是 `go(char*, int)`，不返回错误码（BOF 没有返回值通道）
- [ ] 失败路径一定 `BeaconPrintf(CALLBACK_ERROR, …)`，否则线上表现为"点了没反应"
- [ ] x86 / x64 各编一份，用 `ax.arch(id)` 选
- [ ] 在 `CATALOG.md` 里更新状态 + 实测系统版本
