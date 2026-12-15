# potato-kit —— 土豆家族（SeImpersonate 提权）BOF 化工具集

面向 **AdaptixC2 beacon**（`execute bof`，纯内存、目标机零落地）的土豆（Potato）家族收集与移植工程。
范围：**Windows 7 / Server 2008 R2 起，到当前 Win11 / Server 2025**，按「触发端（trigger）」归类，
公共尾段只维护一份，变体靠参数与 `mode` 切换。

```
potato-kit/
├─ README.md                  ← 本文：流程与规范
├─ CATALOG.md                 ← 家族矩阵：原理 / 触发 / 版本 / 前提 / 移植状态
├─ potato_kit.axs             ← Adaptix 插件入口（命令注册）
├─ bof/
│  ├─ potato_tail.c           ← 公共尾段 BOF（已验证编译；mode 选触发）
│  └─ triggers/README.md      ← 各变体触发端落点与参考实现
├─ bin/                       ← 编译产物 *.x64.o / *.x86.o（git 忽略）
└─ scripts/
   ├─ build.sh  build.ps1     ← mingw 交叉编译 COFF（x64 + x86）
   └─ test_bof.py              ← 无 C2 也能验证 BOF 能否被加载执行
```

## 维护入口

接手先读 [交接记录](docs/HANDOVER.md) 和 [路线图](ROADMAP.md)。上方目录为主要文件示意，版本范围是资料整理目标，不是已验证兼容性声明。`bin/` 还跟踪了 `s.txt`；基线未跟踪 `vendor/` 目录。

- 项目管理：[版本记录](CHANGELOG.md) · [已知问题](docs/KNOWN_ISSUES.md) · [来源与许可](THIRD_PARTY.md)
- 评审依据：[架构边界](docs/ARCHITECTURE.md) · [验证模板](docs/TEST_POLICY.md)
- 安全：[初审记录](docs/SECURITY_REVIEW.md) · [私密披露](SECURITY.md) · [CI 工作流](.github/workflows/build.yml)

## 快速开始

```bash
# 1) 编译（Ubuntu/Kali）
sudo apt install g++-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix
./scripts/build.sh          # 产出 bin/potato_tail.x64.o 与 .x86.o
```

```powershell
# Windows (MSYS2 mingw64) 等价写法
.\scripts\build.ps1
```

```text
# 2) 目标机上的用法（通过 Adaptix 客户端）
potato token                      # spooler 触发 -> 直接把 SYSTEM 令牌塞进当前会话
potato run C:\Windows\System32\cmd.exe /c whoami   # spooler 触发 -> 以 SYSTEM 起进程
potato efs                         # EFS-RPC 触发（EfsPotato 路线）-> 直接把 SYSTEM 令牌塞进会话
potato efs cmd.exe /c whoami       # EFS-RPC 触发 -> 以 SYSTEM 起进程
potato up PrintSpoofer -i          # 直接跑上游原生 EXE（内存加载，见 bin/upstream/README.md）
potato up PrintSpoofer -d 1 -c "cmd.exe /c whoami"   # 会话 1 上以 SYSTEM 起进程（实测 OK）
potato asm GodPotato -cmd "cmd /c whoami"       # .NET 程序集（CLR 托管，内存加载）

```

## 与 Adaptix beacon 的接口约定（逐条对齐本项目实现）

| 事项 | 规则 | 出处 |
|---|---|---|
| 执行入口 | BOF 必须导出 `go(char* args, int len)`，x86 下加载器会补 `_go` | `bof_loader.cpp::PrepareEntryName` |
| 参数打包 | `ax.bof_pack("<类型>", [...])`，返回值是 base64；extender 先 base64 解 `param_data` | `bridge_ax.go:556` / `pl_main.go` `case "execute"` |
| 参数解析 | `BeaconDataParse/Int/Short/Extract` | `bof_loader.cpp` 哈希表 |
| 动态 Win32 | `__imp_<DLL>$<Func>`；`<DLL>` 原样交给 `LoadLibraryA`，**没有** `.dll` 补全 | `bof_loader.cpp::FindProcBySymbol` |
| 带扩展名的 DLL | `winspool.drv` 之类不能用 `$` 写法（C 标识符不能带点）→ BOF 内 `KERNEL32$LoadLibraryA("winspool.drv")` + `KERNEL32$GetProcAddress` | 本仓库 `potato_tail.c` |
| CRT | 禁止裸调 CRT（`wsprintfA`/`sprintf` 等）：既不在哈希表也无 `$`，`LoadLibraryA("wsprintfA")` 必失败 → 调用即崩 | 同上 |
| 重定位 | 支持 `ADDR64 / ADDR32NB / REL32..REL32_5`；GCC/minGW 默认产出这些 | `bof_loader.cpp::ProcessRelocations` |
| 输出 | `BeaconPrintf/BeaconOutput` → `[taskId][cmd][type][data]` | `beacon_functions.cpp` |

编译注意：`-Os -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident`
（`-fno-ident` 避免 `.rdata$zzz` 之类的额外段）。

## 移植一个"新土豆"的标准流程

1. **判定变体的触发方式**，写进 `CATALOG.md`：DCOM / RpcSs / Spooler / EFS-RPC / WinRM / NTLM-reflection。
2. **只搬触发端**：在 `bof/potato_tail.c` 的 `TriggerSeImpersonate()` 里加一个 `mode`，
   或者单独编一个 trigger BOF（用 `mode 3` 的"等待外部连接"路径配合）。
3. **不要重写尾段**：`ImpersonateNamedPipeClient → DuplicateTokenEx → CreateProcessWithTokenW / BeaconUseToken`
   已经在尾段里，并且踩过坑（见下）。
4. **编译 + 自测**：`scripts/build.sh` → `python scripts/test_bof.py --bof bin/potato_tail.x64.o --mode 0`。
5. **接进 axs**：在 `potato_kit.axs` 里加一条子命令，`mode` 与参数对上即可。

## 已经踩过的坑（不要重复）

- **BOF 段保护（已修，主仓库 `3fe1057`）**：上游把 `mapFunctions` 在重定位前就设成
  `PAGE_EXECUTE_READ`，并把**所有段**（含 `.data`/`.bss`）统一设成只读执行页 —— 任何 BOF
  写一次自己的全局变量就会访问违例、把 agent 打死。
  现在的规则：可执行段 `PAGE_EXECUTE_READWRITE`、数据段 `PAGE_READWRITE`、`mapFunctions` 保持可写。
- **BOF 回显（未完成）**：`BeaconPrintf` 的 `vsnprintf(NULL,0,…)` 在 msvcrt 旧语义下返回 -1，
  旧代码据此 `return` 丢掉全部输出；已改成栈缓冲重试，但本地验证里 agent 仍只回
  `[size][taskId][cmd=50][0x00]`（无正文）。下一步查 `ExecuteProc` 之后的
  `BofOutputToTask` 路径；在此之前，**BOF 的"执行"可信、"输出"还不完全可信**，
  排障时优先用 BOF 的副作用（起进程 / 换令牌）而不是它的打印。
- **`wsprintfA` / 裸 CRT**：见上表，直接把 BOF 打死。
- **`WINSPOOL$…`**：模块名带 `.drv`，必须动态解析。
- **`BeaconPrintf` 回显 1 字节/为空**：`beacon_functions.cpp` 里 `ApiWin->vsnprintf(NULL, 0, fmt, args)`
  在 MSVCRT 语义下可能返回 -1 后直接 `return`。若你看到 BOF 执行了但没输出，先查这里。

## 前提与安全边界

- 目标进程需持有 `SeImpersonatePrivilege` 或 `SeAssignPrimaryTokenPrivilege`（IIS / MSSQL / 计划任务常见；
  `whoami /priv` 自查）。本工具集不做提权前提的绕过。
- 只在**自有资产、客户授权或靶场**使用；用于未授权系统属违法行为。
- 触发端依赖的本机服务（Spooler / RPC / DCOM）在加固环境里可能已关闭，`CATALOG.md` 里标了依赖。

## 许可

MIT（见 `LICENSE`）。第三方源码（如 `vendor/` 下的实现）保留其原始许可与出处。
