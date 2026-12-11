#!/usr/bin/env bash
# 交叉编译 potato-kit 的 BOF（COFF），产出 bin/*.x64.o 与 bin/*.x86.o
# 依赖（Ubuntu/Kali）：
#   apt install gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix \
#               gcc-mingw-w64-i686-posix   g++-mingw-w64-i686-posix binutils-mingw-w64
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/bin"
mkdir -p "$OUT"

# BOF 专用编译参数：不引 CRT、不要 .eh_frame/.ident、不要栈保护
CFLAGS=(-c -Os -fno-builtin -fno-stack-protector
        -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident -w)

file_size() { if stat -c%s "$1" >/dev/null 2>&1; then stat -c%s "$1"; else wc -c <"$1" | tr -d ' '; fi; }

build_one() {
    local src="$1" name arch cc od obj bad cnt
    name="$(basename "$src" .c)"
    for arch in x64 x86; do
        if [ "$arch" = "x64" ]; then cc="x86_64-w64-mingw32-gcc"; od="x86_64-w64-mingw32-objdump"
        else                          cc="i686-w64-mingw32-gcc";   od="i686-w64-mingw32-objdump"; fi
        if ! command -v "$cc" >/dev/null 2>&1; then
            echo "[!] $cc 不存在，跳过 $name.$arch.o"
            continue
        fi
        obj="$OUT/$name.$arch.o"
        "$cc" "${CFLAGS[@]}" "$src" -o "$obj"

        # 自检：未定义符号必须全部是 __imp_*（x64 为 __imp_Foo / __imp_KERNEL32$Foo；
        # x86 mingw 会在前面再加一个下划线，属正常）
        cnt=$("$od" -t "$obj" 2>/dev/null | grep -c '__imp_' || true)
        bad=$("$od" -t "$obj" 2>/dev/null \
              | awk '$2=="*UND*"{print $NF}' \
              | grep -v '__imp_' || true)
        printf "  %-26s %7s bytes  imports=%s\n" "$name.$arch.o" "$(file_size "$obj")" "$cnt"
        if [ -n "$bad" ]; then
            echo "[!] $name.$arch.o 含加载器解析不了的裸符号："
            echo "$bad" | sed 's/^/      /'
            exit 1
        fi
    done
}

echo "[*] building BOFs from $ROOT/bof"
for src in "$ROOT"/bof/*.c; do
    [ -e "$src" ] || continue
    build_one "$src"
done
echo "[+] done -> $OUT"
