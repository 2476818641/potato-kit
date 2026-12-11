# 交叉编译 potato-kit 的 BOF（COFF）—— Windows / MSYS2 版本
# 用法: .\scripts\build.ps1 [-MingwDir E:\msys64\mingw64\bin]
param(
    [string]$MingwDir = 'E:\msys64\mingw64\bin',
    [string]$Mingw32Dir = 'E:\msys64\mingw32\bin'
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$out  = Join-Path $root 'bin'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$cflags = @('-c','-Os','-fno-builtin','-fno-stack-protector',
            '-fno-asynchronous-unwind-tables','-fno-unwind-tables','-fno-ident','-w')

$targets = @(
    @{ Arch='x64'; Cc=(Join-Path $MingwDir  'x86_64-w64-mingw32-gcc.exe'); Od=(Join-Path $MingwDir  'objdump.exe') },
    @{ Arch='x86'; Cc=(Join-Path $Mingw32Dir 'i686-w64-mingw32-gcc.exe');   Od=(Join-Path $Mingw32Dir 'objdump.exe') }
)

$built = 0
foreach ($src in Get-ChildItem (Join-Path $root 'bof') -Filter *.c) {
    foreach ($t in $targets) {
        if (-not (Test-Path $t.Cc)) { Write-Host "[!] 缺少 $($t.Cc)，跳过 $($src.BaseName).$($t.Arch).o"; continue }
        $obj = Join-Path $out ("{0}.{1}.o" -f $src.BaseName, $t.Arch)
        $p = Start-Process -FilePath $t.Cc -ArgumentList ($cflags + @($src.FullName, '-o', $obj)) -NoNewWindow -Wait -PassThru -RedirectStandardError (Join-Path $out "$($src.BaseName).$($t.Arch).err")
        if ($p.ExitCode -ne 0) {
            Get-Content (Join-Path $out "$($src.BaseName).$($t.Arch).err") | Select-Object -First 10
            throw "compile failed: $($src.Name) [$($t.Arch)]"
        }
        # 自检：只看未定义符号，必须全部是 __imp_...
        $syms = Join-Path $out "$($src.BaseName).$($t.Arch).syms"
        Start-Process -FilePath $t.Od -ArgumentList @('-t', $obj) -NoNewWindow -Wait -RedirectStandardOutput $syms
        $bad = Get-Content $syms | Where-Object { $_ -match '__imp_' } | ForEach-Object { ($_ -split '\s+')[-1] } | Where-Object { $_ -notlike '__imp_*' }
        if ($bad) { throw "$($src.BaseName).$($t.Arch).o 含裸符号: $($bad -join ', ')" }
        $cnt = (Get-Content $syms | Where-Object { $_ -match '__imp_' }).Count
        Write-Host ("  {0,-26} {1,7} bytes  imports={2}" -f (Split-Path $obj -Leaf), (Get-Item $obj).Length, $cnt)
        $built++
    }
}
Write-Host "[+] done, $built object(s) -> $out"
