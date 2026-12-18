---
name: HTB Pwn Challenges
description: Solve HTB binary exploitation challenges (ret2libc, ROP, format string, shellcode filters, heap/tcache/FSOP, UAF, type confusion, custom interpreters) with checksec-first triage and pwntools exploitation.
metadata:
  category: htb
  triggers: pwn challenge, binary exploitation, ret2libc, rop, format string, heap, tcache, fsop, shellcode, bof, htb pwn
---

# HTB Pwn Challenges

## When to use
Use when a challenge provides an ELF binary, a remote `nc host port`, source, or a service that takes binary input and the goal is code execution / flag read.

## Triage
```bash
file ./chal
checksec --file=./chal      # or pwntools checksec
strings -n 6 ./chal | head -50
readelf -W -l ./chal | grep -E 'GNU_RELRO|GNU_STACK'
objdump -d ./chal | head
```
Read source if provided. Note: PIE, canary, NX, RELRO, bundled libc version, input offset, interactive/remote protocol.

## Primitive selection

| Evidence | Technique and how to apply it |
|---|---|
| No canary, no PIE, NX, Full/Partial RELRO | **ret2libc ROP**: leak libc via `puts@GOT`; return to `main`; stage 2 `system("/bin/sh")`. |
| 64-bit `system()` crashes on `movaps` | Add one `ret` gadget before the call for 16-byte stack alignment (GLIBC 2.27+). |
| Format string (`printf(buf)`) | Leak stack/GOT with `%p`/`%s`, then `%n` write (GOT/hook/target). Verify offset with `AAAA.%p...`. |
| Executable stack + byte blacklist | Hand-write/xor-encode shellcode; use ORW (`open`/`read`/`write`) when `execve` is filtered. Audit every byte programmatically. |
| `push imm32`/`pop rdi` blocked | Use `push 0; pop reg`, `mov rdi,rsp`, `movabs rax,imm64`, `xchg rax,rdi`; pick XOR key that keeps all encoded bytes off the blacklist. |
| Heap menu + use-after-free | Leak safe-linking pointer (`fd >> 12` gives heap base), tcache poison, overlap chunks, hijack target. |
| glibc 2.37+ (hooks removed) | **FSOP House of Apple 2** on `_IO_list_all`: craft fake `FILE`/wide_data/vtable in a controlled chunk. |
| Double-free detection (`e->key==tcache`) | Don't free the same address twice: carve a fake chunk inside a controlled chunk, free that a single time, then poison its `fd`. |
| Partial overwrite only | Zero/overwrite the low byte of a heap pointer to land on a page/segment-aligned address. |
| Custom interpreter/VM (e.g. Forth) | Enumerate builtins; find one that runs a shell command (`system`/equivalent); drive via menu and send `cat flag.txt`. |
| `off-by-one` / integer issue | Map struct/offset, control adjacent pointer/length/size field. |

## Reference ret2libc skeleton
```python
from pwn import *
elf = ELF('./chal'); libc = ELF('./libc.so.6')
p = remote('host', port)
POP_RDI = ...; RET = ...          # from ROPgadget / pwntools
OFFSET = ...                      # buffer + saved rbp
p.sendline(b'A'*OFFSET + p64(POP_RDI) + p64(elf.got['puts'])
           + p64(elf.plt['puts']) + p64(elf.symbols['main']))
leak = u64(p.recvline().strip().ljust(8, b'\x00'))
libc.address = leak - libc.symbols['puts']
# stage 2: ret (align) -> pop rdi -> "/bin/sh" -> system
```

## Workflow
1. **Local first**: run with bundled libc (`ld-linux`/`pwninit`), confirm offset and mitigations.
2. **Build primitive**: leak -> compute -> write/ROP -> shell. Verify each stage locally with `gdb`.
3. **Write `exploit.py`** with pwntools; use `remote()` for final.
4. **Remote protocol**: handle banners/prompts, retry logic, use long read windows for shells; read `flag.txt`.
5. **Validate** the flag text and preserve the script under `exploit/solve.py`.

## Common pitfalls
- Stack alignment (`ret` before `system`) — missing it crashes in `movaps`.
- GOT overwrite unavailable under Full RELRO; use ret2libc.
- `printf("%s")` leaks stop at NUL bytes; parse known padding to find the real leak.
- Remote uses a different libc than host — always use bundled `libc.so.6` offsets.
- Heap exploits must account for tcache count limits (7) and safe-linking mangling.
- Verify blacklisted shellcode bytes programmatically before sending.
- Services reset between attempts; keep the exploit deterministic and fast.

## Output
Protections, vulnerability, exact offsets/gadgets, solver path, observed flag, confidence.

## Cross-links
`pwntools`, `exploit-development`, `htb-reverse-challenges` (when binary logic is opaque), `evidence-management`.
