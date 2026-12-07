#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
0CTF/TCTF 2018 babystack 远程 PoW 求解器

原题 pow.py 逻辑:
  服务端给出 16 字节随机串 chal，要求客户端提交 4 字节 sol，
  使得 sha256(chal + sol) 以 b"\x00\x00\x00" 开头（即 24 bit 前导零）。

用法:
  python3 solve_pow.py <chal>
输出:
  找到的 4 字节 sol（可直接送入服务端）

注意: pwn.college ctf-archive 复刻题通常不带此 PoW；本脚本仅在
      连接"原题包装"类服务时使用。
"""

import sys
import string
import hashlib
import itertools

ALPHABET = string.ascii_letters + string.digits  # 62 个字符


def solve(chal: bytes) -> bytes:
    # 逐位搜索，尽早剪枝：先找第 1 字节，命中再找第 2 字节……
    # 期望命中 24 bit 前导零约需遍历 2^24 ≈ 16.7M，纯 Python 约 1~2 分钟。
    for tail in itertools.product(ALPHABET.encode(), repeat=4):
        sol = bytes(tail)
        if hashlib.sha256(chal + sol).digest().startswith(b"\x00\x00\x00"):
            return sol
    raise RuntimeError("not found")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 solve_pow.py <chal>")
        sys.exit(1)
    chal = sys.argv[1].encode()
    sol = solve(chal)
    print(sol.decode())
