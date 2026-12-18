---
name: HTB Pwn Challenges
description: Solve HTB binary exploitation challenges (ret2libc, ROP, format string, shellcode filters, heap/tcache/FSOP, UAF, type confusion) with checksec-first triage and pwntools exploitation.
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

| Evidence | Technique |
|---|---|
| No canary, no PIE, NX, Full/Partial RELRO | `ret2libc` ROP: leak libc via `puts@GOT`, return to `main`, stage 2 `system("/bin/sh")` |
| 64-bit `system()` crashes on `movaps` | add one `ret` gadget for 16-byte stack alignment (GLIBC 2.27+) |
| Format string (`printf(buf)`) | Leak stack/GOT, then `%n` write to GOT/hook target (`r0bob1rd`, `Sandcastle`) |
| Executable stack + byte blacklist | Hand-write/xor-encode shellcode; ORW (`open`/`read`/`write`) when `execve` blocked (`Execute`) |
| Direct `push imm32`/`pop rdi` blocked | `push 0; pop reg`, `mov rdi,rsp`, `movabs`, `xchg`; verify every byte avoids blacklist |
| Heap menu + use-after-free | tcache poisoning, overlap, safe-linking leak via `fd >> 12` (`Threadweaver`, `TicTacToed`) |
| glibc 2.37 (no hook symbols used) | FSOP **House of Apple 2** on `_IO_list_all` (`Magic Scrolls`) |
| Double-free detection (`e->key==tcache`) | Poison fd of a fake chunk carved inside a controlled chunk instead of double-freeing same chunk |
| Custom interpreter/VM (Forth) | Find command builtin (`system`), drive via menu (`Forklifts R Us`) |
| Partial overwrite only | Low-byte zeroing to redirect a heap pointer to page-aligned address |
| `off-by-one` / integer issue | Map struct/offset, control adjacent pointer/length field |

## Workflow
1. **Local first**: run with `pwninit`/patchelf and bundled libc (`./ld-linux ... ./chal`), confirm offset, confirm mitigations.
2. **Build primitive**: leak -> compute -> write/ROP -> shell. Verify each stage locally with `gdb`.
3. **Write `exploit.py`** with pwntools; use `remote()` for final.
4. **Remote protocol**: handle banners/prompts, retry logic, 500s-class read windows for shells; read `flag.txt`.
5. **Validate** the flag text and preserve the script under `exploit/solve.py`.

## Common pitfalls
- Stack alignment (`ret` before `system`) — missing it crashes on `movaps`.
- GOT overwrite unavailable under Full RELRO; use ret2libc.
- `printf("%s")` leaks stop at NUL bytes; parse known padding to find the real leak.
- Remote uses a different libc than host — always use bundled `libc.so.6` offsets.
- Heap exploits must account for tcache count limits (7) and safe-linking mangling.
- Verify blacklisted shellcode bytes programmatically before sending.
- Services can reset between attempts; keep exploit deterministic and fast.

## Output
Protections, vulnerability, exact offsets/gadgets, solver path, observed flag, confidence.

## Cross-links
`pwntools`, `exploit-development`, `htb-reverse-challenges` (when binary logic is opaque), `evidence-management`.
