#!/usr/bin/env bash
# 交叉编译 potato-kit 的 BOF（COFF），产出 bin/*.x64.o 与 bin/*.x86.o
# 依赖：apt install g++-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix
#                    g++-mingw-w64-i686-posix   gcc-mingw-w64-i686-posix
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/bin"
mkdir -p "$OUT"

# BOF 专用编译参数：不引 CRT、不要 .eh_frame/.ident、不要栈保护
CFLAGS=(-c -Os -fno-builtin -fno-stack-protector
        -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident -w)

build_one() {
    local src="$1" name
    name="$(basename "$src" .c)"
    for arch in x64 x86; do
        if [ "$arch" = "x64" ]; then cc="x86_64-w64-mingw32-gcc"; else cc="i686-w64-mingw32-gcc"; fi
        if ! command -v "$cc" >/dev/null 2>&1; then
            echo "[!] $cc 不存在，跳过 $name.$arch.o"
            continue
        fi
        "$cc" "${CFLAGS[@]}" "$src" -o "$OUT/$name.$arch.o"
        printf "  %-28s %6d bytes\n" "$name.$arch.o" "$(stat -c%s "$OUT/$name.$arch.o")"
        # 自检：确保所有未定义符号都是 __imp_<DLL>$<Func> 或 __imp_Beacon* 形式
        bad=$(x86_64-w64-mingw32-objdump -t "$OUT/$name.$arch.o" 2>/dev/null \
              | awk '$2=="*UND*" || $0 ~ /__imp_/ {print $NF}' \
              | grep -v '^__imp_' || true)
        if [ -n "$bad" ]; then
            echo "[!] $name.$arch.o 含加载器无法解析的裸符号：$bad"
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
