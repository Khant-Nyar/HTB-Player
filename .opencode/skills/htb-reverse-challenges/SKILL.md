---
name: HTB Reverse Engineering Challenges
description: Solve HTB reverse engineering challenges (ELF/PE/.NET/Unity/Godot/Flutter, packing, anti-debug, VM bytecode, custom ciphers, emulation) with static-first analysis, dynamic confirmation, and Unicorn emulation.
metadata:
  category: htb
  triggers: reverse engineering challenge, rev, crackme, obfuscated, ghidra, radare2, il2cpp, unity, godot, pck, vm, anti-debug
---

# HTB Reverse Engineering Challenges

## When to use
Use when the challenge provides a binary/firmware/bytecode/asset that implements validation, encryption, a VM, or hidden logic and no remote exploit is the primary goal. For Unity/Godot games use `htb-gamepwn-challenges`; for Android use `htb-mobile-challenges`.

## Triage
```bash
file target
strings -n 6 target | head -80
readelf -h -S target 2>/dev/null
objdump -d -M intel target | head
upx -l target 2>/dev/null     # detect UPX packing
```
- Identify architecture (x86-64, ARM, MIPS), packing (UPX), language/runtime (.NET, Go, Rust, Unity IL2CPP, Flutter/Dart, Godot).
- Check packing: `upx -d`, high entropy, missing imports.
- Read embedded constants/strings before decompiling.

## Technique map

| Evidence | Approach |
|---|---|
| Standard ELF crackme | Ghidra decompile `main`/check, recover transform, reimplement inverse in Python. |
| Anti-debug (ptrace check) | Patch the check or emulate with Unicorn skipping it (hook `ptrace` -> 0). |
| Custom VM / opcode dispatcher | Dump opcode table + handlers; write a disassembler / symbolic reimplementation; check all handlers, not only the visible menu. |
| Control-flow flattening / indirect calls | Resolve jump table, follow state machine variables; reconstruct transitions. |
| UPX-packed | `upx -d target -o unpacked`; re-run `file` and decompile unpacked binary. |
| .NET / Unity IL2CPP | Dump with `Il2CppDumper`: `GameAssembly.dll` + `global-metadata.dat` -> `dump.cs`; inspect `Assembly-CSharp` classes/fields. |
| Godot `.pck` | Recover AES-256 key/IV from executable; decrypt PCK; inspect `.gd` scripts and resources. |
| Flutter app | `strings -n 6 libapp.so kernel_blob.bin`; debug builds leak Dart source; search for hardcoded keys/URLs/flags. |
| Self-modifying code | Emulate with Unicorn; log executed instructions and decrypted buffers; dump stages. |
| ARM/MIPS binary | Use QEMU/cross-emulator or Unicorn; cross-gdb; mind endianness. |
| Custom cipher | Extract algorithm + key schedule; reimplement decrypt and verify round-trip. |
| XOR / rolling transform | Recover key static or via known plaintext; verify round-trip. |
| Hidden/dead branches | Read full function, not just entry; check unused returns and callers. |

## Workflow
1. **Static first**: strings, symbols, imports, decompile main/check.
2. **Understand the transform**; write a Python reimplementation.
3. **Dynamic confirm**: GDB/ltrace/Unicorn emulation; watch comparisons, memory, syscalls.
4. **Emulate** when native execution is unsafe/unsupported (Unicorn for shellcode/VM/firmware).
5. **Verify**: recovered input passes the binary's check (local) or produces the required answer.
6. Save solver to `exploit/solve.py`; note the exact transform.

## Pitfalls
- Corrupt/misread offsets in packed files; confirm section/segment base.
- Endianness differences (ARM/MIPS) when decoding constants.
- Hidden branches (commented `return`, dead code) — read the whole function.
- Emulation requires correct memory maps + stack + syscall hooks; start from entry.
- Don't brute force keyspaces when the algorithm is invertible; read the logic first.

## Output
Binary type, protections/packing, key logic, extraction method, solver path, observed result, confidence.

## Cross-links
`ghidra`, `htb-pwn-challenges` (if exploit needed), `htb-gamepwn-challenges`, `htb-mobile-challenges`, `evidence-management`.
