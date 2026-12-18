---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "easy"
status: Documents
date_started: 2026-02-02
date_completed: 2026-02-02
tags:
  - htb
  - challenge
---

# Bypass

## Overview

**Category:** reverse
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-02-02

> [!note] Challenge Scenario
>
> > "The Client is in full control. Bypass the authentication and read the key to get the Flag."
>
> The task provides a Windows executable file (Bypass.exe) — a .NET assembly requiring authentication bypass.

> [!info] Notes
>
> 1. **.NET binaries are easy to reverse** — IL code is high-level and readable
> 2. **Simple checks can be bypassed with a single byte** — changing `ldc.i4.0` to `ldc.i4.1` or inverting a conditional branch
> 3. **Name and description are hints** — "Bypass" + "Client is in full control" clearly point to patching
> 4. **Mono allows running .NET on macOS/Linux** — no Windows needed for testing
>
> - **dnSpy** (Windows) — GUI decompiler with editing capabilities
> - **ILSpy** — decompilation to C# for better logic understanding
> - **de4dot** — if the binary is obfuscated

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### File Identification

```bash
$ file Bypass.exe
Bypass.exe: PE32 executable (console) Intel 80386 Mono/.Net assembly, for MS Windows
```

The file is a .NET assembly, which means IL code can be disassembled.

### Disassembly

Used `monodis` to obtain the IL code:

```bash
monodis --output=bypass.il Bypass.exe
```

### Authentication Structure

The binary contains two checks:

**1. Login Check (Method '0'::'1')**

- Prompts for username and password
- Always returns `false` regardless of input
- Key IL code:

```il
IL_0043: ldc.i4.0    // push 0 (false)
IL_0044: ret         // return
```

**2. Secret Key Check (Method '0'::'2')**

- Prompts for a secret key
- Compares input with stored key via `string::op_Equality`
- Uses `brfalse.s` to jump to "Wrong Key" if comparison fails
- On success, outputs the flag via `string::Concat`

## Exploitation

### Binary Patching

Used Python to patch two locations:

```python
#!/usr/bin/env python3
"""
Bypass.exe patcher
Patches authentication checks in .NET binary
"""

with open('Bypass.exe', 'rb') as f:
    data = bytearray(f.read())

# Patch 1: Bypass Login Check
# Location: Offset 0x2bf
# Change: ldc.i4.0 (0x16) -> ldc.i4.1 (0x17)
# Effect: Login function now always returns true
data[0x2bf] = 0x17

# Patch 2: Bypass Key Check
# Location: Offset 0x2f5
# Change: brfalse.s (0x2c) -> brtrue.s (0x2d)
# Effect: Inverted conditional - shows flag when key is WRONG
data[0x2f5] = 0x2d

with open('Bypass_patched.exe', 'wb') as f:
    f.write(data)

print("Patched successfully!")
```

### IL Opcodes Reference

| Opcode      | Hex  | Description                  |
| ----------- | ---- | ---------------------------- |
| `ldc.i4.0`  | 0x16 | Push 0 (false) onto stack    |
| `ldc.i4.1`  | 0x17 | Push 1 (true) onto stack     |
| `brfalse.s` | 0x2c | Branch if false (short form) |
| `brtrue.s`  | 0x2d | Branch if true (short form)  |

### Execution

```bash
$ echo -e "test\ntest\nwrongkey" | mono Bypass_patched.exe
Enter a username: Enter a password: Please Enter the secret Key: Nice here is the Flag:HTB{REDACTED}
```

> [!info] Tools Used
>
> - `python`
> - `monodis`
> - `mono`
> - `dnfile`

## Flag

`HTB{...}`
