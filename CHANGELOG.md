# 版本变更

## 未发布

- 本地实测（host_clr 宿主）：GodPotato.x64.exe（上游 GodPotato-NET4.exe，57344 B）已能经 CLR 内存加载并打印 banner/usage；
  csc 编的 net4 测试 exe 参数传递正确。SweetPotato 上游仓库无 release，需从源码构建。

- 新增 CLR 宿主 BOF `bof/clr_run.c` + `dotnet/ClrRunner`（netstandard2.0）+ axs 命令 `potato asm <name> [args]`：
  CLRCreateInstance → ICLRMetaHost::GetRuntime(v4.0.30319) → ICLRRuntimeInfo::GetInterface → ICLRRuntimeHost::ExecuteInDefaultAppDomain。
- 新增 `bof/pe_run.c`（内存加载并运行上游**原生** EXE：映射段/重定位/解析导入/ExitProcess 改桩为 ExitThread/改写 PEB 命令行/调用入口线程）
  与 axs 命令 `potato up <name> [args]`（读 `bin/upstream/<name>.<arch>.exe`）。不支持 .NET/C# 的 EXE。
- 新增 **mode 2 EFS-RPC 触发**（命令 `potato efs [cmd]`）：在 BOF 里手写 DCE/RPC 5.0
  bind + `EfsRpcOpenFileRaw`（efsrpc 接口 `c681d488-…`），走 `\\.\pipe\lsarpc` / `\\.\pipe\efsrpc`。
  opnum 0 失败时自动再试 opnum 1（`EfsRpcEncryptFileSrv`）。
  状态：**仅 x64 编译验证，运行未实测**；x86 需 CI 的 i686 工具链；测试步骤见 docs/TESTING-WINDOWS.md。
- mode 4 预留给 DCOM / RpcSs / WinRM 触发（当前调用会返回明确错误）。
- `cbca64c`：调整资料分类、历史归档和验证记录规范。
- 新增交接、来源、审查和披露文档，记录构建与发布权限审查建议，补充编辑约定。本次文档提交不包含配置变更。

## 历史标签

依据本地 Git 标签与提交标题回填，描述代码变更，不证明发布成功或兼容性。

| 标签 | 提交 | 相比上个标签的变化 |
|---|---|---|
| v0.3.0 | `8440ae6` | 原生源码调整与 README 同步 |
| v0.2.0 | `3a5818d` | 插件路径、语法及接口调整，原生模块修订 |
| v0.1.0 | `24e0247` | 初始项目、说明修订及自动化工作流 |
