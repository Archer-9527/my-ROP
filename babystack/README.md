# babystack (0CTF/TCTF 2018 Quals) —— ret2dlresolve

实验 2A 独立选题。用 **ret2dlresolve** 技术无泄漏打通 32 位 `babystack`。

## 目录结构

| 文件 | 说明 |
| --- | --- |
| `babystack` | 原题二进制（ELF32 i386，已核验 SHA-256 `410c90be...f0c54a`） |
| `pow.py` / `coll.py` | 原题服务端 PoW 包装脚本（仅参考） |
| `exp_babystack.py` | 主利用脚本（本地 + 远程预留） |
| `solve_pow.py` | 远程 PoW 求解器（仅连接原题包装时用） |
| `任务文档.md` | 任务计划与阶段清单 |
| `README.md` | 本文件 |

## 环境准备（WSL / Ubuntu）

```bash
# 32 位运行库 + 调试工具
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install -y libc6:i386 libc6-dev-i386 gdb gdb-multiarch binutils

# pwntools
pip install pwntools
```

验证可运行：

```bash
./babystack
# 等待输入 64 字节后自动退出（alarm(10) 超时）
```

## 运行利用

```bash
# 本地（交互 shell）
python3 exp_babystack.py

# 远程（连接前需在脚本里填 HOST/PORT；若带 PoW 先 solve_pow.py）
python3 exp_babystack.py REMOTE
```

打通后 `io.interactive()` 会给你一个 `system("/bin/sh")` 的 shell。

## 调试要点

- 断点建议：`read@plt` 返回后、跳转 bss 前，确认第二段 payload 已写入 `0x804a020`。
- 若 `_dl_runtime_resolve` 崩溃，优先检查：
  1. `reloc_arg = data_addr - 0x80482b0` 是否指向伪造 Reloc；
  2. 伪造 Sym 的 `st_name` 是否指向 "system" 字符串；
  3. 版本表 `vernum[sym_index]` 越界读（若崩在 `_dl_fixup`，调整 `DATA_ADDR`）。
- 本利用**不依赖 libc 地址**，换 libc 版本一般不影响结果。
