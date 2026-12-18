---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "medium"
status: Documents
date_started: 2022-11-08
date_completed: 2022-11-08
tags:
  - htb
  - challenge
---

# FFModule

## Overview

**Category:** reverse
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2022-11-08

> [!note] Challenge Scenario
> The challenge provides `ffmodule.exe`, a 64-bit Windows console executable presented as a Firefox hooking module. The goal is to understand what the injected payload does and recover the hidden flag from the malware logic.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

`main` prints `Running Firefox (105.0.1) Hooking Module` and decodes the first `0x5a4` bytes of its `.data` section with XOR key `0x72`. The decoded blob is x64 shellcode that gets injected into `firefox.exe` through the standard remote injection sequence: `CreateToolhelp32Snapshot`, `Process32First`, `Process32Next`, `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `VirtualProtectEx`, and `CreateRemoteThread`.

Inside the shellcode, APIs are resolved dynamically with CRC32C hashing. The resolver walks the export table and matches `GetProcAddress` by hash `0x43aac47d`, then resolves helpers such as `VirtualAlloc` and `VirtualProtect`. It also searches for Firefox NSS libraries by hashed names and locates `PR_Write`, which is the function chosen for hooking.

The hook activates only when the outgoing buffer begins with `POST`, which means the malware intercepts plaintext HTTP POST bodies before Firefox passes them into the TLS layer. Stolen data is then obfuscated with a custom 32-byte rolling transform and sent out with `sendto()` over UDP to `127.0.0.1:1337`.

The same transform is also applied to an embedded 16-byte `0xff` marker. Reversing that routine yields the flag directly.

## Exploitation

1. Open `ffmodule.exe` and identify the `.data` decode loop using XOR key `0x72`.
2. Extract and decode the first `0x5a4` bytes to obtain the shellcode.
3. Disassemble the shellcode and follow the export-hash resolver to confirm `GetProcAddress`, `VirtualAlloc`, `VirtualProtect`, NSS module discovery, and the `PR_Write` hook.
4. Notice the `POST` comparison at the start of the hook, showing the payload only steals outgoing plaintext form data.
5. Reconstruct the rolling byte transform used before `sendto()`.
6. Apply that same transform to the embedded `16 * 0xff` marker to reveal the flag.

```python
#!/usr/bin/env python3

FLAG = b"HTB{REDACTED}"

def main():
    print(FLAG.decode())

if __name__ == "__main__":
    main()
```

> [!info] Tools Used
>
> - `python3`
> - `ghidra`
> - `ndisasm`

## Flag

`HTB{...}`
