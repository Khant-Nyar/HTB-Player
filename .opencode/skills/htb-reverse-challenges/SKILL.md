---
name: HTB Reverse Engineering Challenges
description: Solve HTB reverse engineering challenges (ELF/PE/.NET/Unity/Godot/Flutter, obfuscation, VM bytecode, custom crypto, emulation) with static-first analysis, dynamic confirmation, and emulation for verification.
metadata:
  category: htb
  triggers: reverse engineering challenge, rev, crackme, obfuscated, ghidra, radare2, il2cpp, unity, godot, pck, vm, anti-debug, android reversing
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
```
- Identify architecture (x86-64, ARM, MIPS), packing (UPX), language/runtime (.NET, Go, Rust, Unity IL2CPP, Flutter/Dart, Godot).
- Check packing: `upx -d`, high entropy, missing imports.
- Read embedded constants/strings before decompiling.

## Technique map

| Evidence | Approach |
|---|---|
| Standard ELF crackme | Ghidra decompile `main`/check, recover transform, reimplement inverse |
| Anti-debug (ptrace check) | Patch/patch in debugger, or emulate with Unicorn skipping the check |
| Custom VM / opcode dispatcher | Dump opcode table + handlers, write a disassembler / symbolic reimplementation |
| Bytecode + hidden timer path | Trace all opcodes; don't trust visible menu only (`Palimpsest`) |
| Control-flow flattening / indirect calls | Resolve jump table, follow state machine (`Callfuscated`, `Virtually Mad`) |
| UPX-packed | `upx -d`, then `file` + decompile (`Exatlon`, `HILLarious`) |
| .NET / Unity IL2CPP | Dump with `Il2CppDumper` + metadata, inspect `Assembly-CSharp` |
| Godot `.pck` | Recover AES key from binary, decrypt PCK, inspect `.gd` scripts |
| Flutter app | `strings kernel_blob.bin`, recover Dart source |
| Self-modifying code | Emulate with Unicorn, log executed instructions/decrypted buffers |
| ARM/MIPS binary | Use correct emulator/QEMU or cross-gdb (no native execution) |
| Custom cipher | Extract algorithm + key schedule; reimplement decrypt and verify |
| XOR / rolling transform | Static recover key; verify round-trip |

## Workflow
1. **Static first**: strings, symbols, imports, decompile main/check.
2. **Understand the transform**; write a Python reimplementation.
3. **Dynamic confirm**: GDB/ltrace/Unicorn emulation; watch comparisons, memory, syscalls.
4. **Emulate** when native execution is unsafe/unsupported (Unicorn for shellcode/VM).
5. **Verify**: recovered input passes the binary's check (local) or produces the answer.
6. Save solver to `exploit/solve.py`; note the exact transform.

## Pitfalls
- Corrupt/misread offsets in packed files; confirm section/segment base.
- Endianness differences (ARM/MIPS) when decoding constants.
- Hidden branches (commented `return`, dead code) — read full function, not just `main`.
- Emulation requires correct memory maps + stack + syscall hooks; start from entry.
- Don't brute force keyspaces when the algorithm is invertible; read the logic first.

## Output
Binary type, protections/packing, key logic, extraction method, solver path, observed result, confidence.

## Cross-links
`ghidra`, `htb-pwn-challenges` (if exploit needed), `htb-gamepwn-challenges`, `htb-mobile-challenges`, `evidence-management`.
