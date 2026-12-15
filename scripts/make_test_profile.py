#!/usr/bin/env python3
"""
make_test_profile.py —— 给 test_bof.py 的"假 C2"生成一个本地测试用 agent profile。

产出：一串 \\xNN 形式的字符串（和 Adaptix extender 的 GenerateProfiles 完全一致），
     写进 D:\\Adaptix\\sec2\\.axwork\\beacon\\profile.txt，再用
     tools/build-beacon-local.ps1 编出 agent.x64.exe。
     这个 agent 会向本脚本指定的 127.0.0.1:<port> 心跳，于是 test_bof.py 能直接下发
     BOF 任务、收 BOF 输出 —— 不再需要你手工在客户端点。

参数顺序照 extenders/beacon_agent/pl_main.go 的 GenerateProfiles（http 分支）：
  int watermark, int kill_date, int working_time, int sleep_seconds, int jitter, int l_watermark,
  bool ssl, int c2_count, [string host, int port]*, string method, int uri_count, uri...,
  string hb_header, int ua_count, ua..., string extra_headers, int ans_offset1, int ans_offset2,
  int host_header_count, host_header..., int rotation_mode, int proxy_type,
  string proxy_host, int proxy_port, string proxy_user, string proxy_pass

用法：
  python scripts/make_test_profile.py --out D:\\Adaptix\\sec2\\.axwork\\beacon\\profile.txt \
      --key 00112233445566778899aabbccddeeff --host 127.0.0.1 --port 8443
"""
import argparse
import os
import struct
import sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    sys.exit("需要 cryptography：pip install cryptography")


def pack(items):
    out = bytearray()
    for v in items:
        if isinstance(v, bytes):
            out += v
        elif isinstance(v, str):
            s = v
            if s and not s.endswith("\x00"):
                s += "\x00"
            out += struct.pack("<I", len(s)) + s.encode("utf-8", "surrogatepass")
        elif isinstance(v, bool):
            out += bytes([1 if v else 0])
        elif isinstance(v, int):
            out += struct.pack("<I", v & 0xFFFFFFFF)
        else:
            raise TypeError(type(v))
    return bytes(out)


def build(args):
    key = bytes.fromhex(args.key)
    page = "<<<PAYLOAD_DATA>>>"
    off1 = page.index("<<<PAYLOAD_DATA>>>")
    off2 = len(page) - off1 - len("<<<PAYLOAD_DATA>>>")

    items = [
        args.watermark, 0, 0, args.sleep, args.jitter, args.lwatermark,
        False, 1, args.host, args.port,
        "POST", 1, args.uri,
        args.hb_header, 1, args.ua,
        "", off1, off2,
        0, 0,
        0, "", 0, "", "",
    ]
    packed = pack(items)
    nonce = os.urandom(12)
    ct = nonce + AESGCM(key).encrypt(nonce, packed, None)
    profile = pack([len(ct), ct, key])
    return "".join("\\x%02x" % b for b in profile)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--key", default="00112233445566778899aabbccddeeff")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--uri", default="/api/v1/status")
    ap.add_argument("--hb-header", default="X-Beacon-Id")
    ap.add_argument("--ua", default="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
    ap.add_argument("--sleep", type=int, default=1)
    ap.add_argument("--jitter", type=int, default=0)
    ap.add_argument("--watermark", type=int, default=0x12345678)
    ap.add_argument("--lwatermark", type=int, default=0x11111111)
    a = ap.parse_args()
    s = build(a)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    open(a.out, "w", encoding="ascii").write(s)
    print(f"[+] wrote {a.out} ({len(s)} chars, {len(s)//4} profile bytes)")
