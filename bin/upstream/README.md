# bin/upstream/ — 上游土豆二进制放这里

`potato up <name> [args]` 会读：
    bin/upstream/<name>.<arch>.exe      （<arch> 由 ax.arch(id) 决定：x64 / x86）

本仓库**不收录**第三方 EXE（许可与体积原因），请从各上游项目的 Releases 自行下载，按上面命名放进来。
本目录下的 *.exe 已被 .gitignore 排除。

推荐（原生 C++，能被 pe_run 直接内存执行）：
- PrintSpoofer.exe        itm4n/PrintSpoofer            → 命名 PrintSpoofer.x64.exe
- JuicyPotatoNG.exe       antonioCoco/JuicyPotatoNG     → JuicyPotatoNG.x64.exe
- RoguePotato.exe         antonioCoco/RoguePotato       → RoguePotato.x64.exe

**不支持 .NET(C#) 的 EXE**（pe_run 里没有 CLR 宿主）：
- SweetPotato.exe / GodPotato.exe / SharpEfsPotato.exe  → 需要 execute-assembly 那种 CLR 加载器，另行实现

用法示例（Adaptix 客户端）：
    potato up PrintSpoofer -i
    potato up JuicyPotatoNG -m PrintSpoofer -p <pipe>
