---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "medium"
status: Documents
date_started: 2026-02-05
date_completed: 2026-02-05
tags:
  - htb
  - challenge
---

# Cyberpsychosis

## Overview

**Category:** reverse
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-02-05

> [!note] Challenge Scenario
>
> > Malicious actors have infiltrated our systems and we believe they've implanted a custom rootkit. Can you disarm the rootkit and find the hidden data?
>
> The challenge provides a ZIP archive (password: `hackthebox`) with `diamorphine.ko` (Linux kernel module) and `LICENSE.txt`, as well as a remote QEMU VM instance via netcat.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### File Identification

```bash
$ file diamorphine.ko
diamorphine.ko: ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV), BuildID[sha1]=..., not stripped
```

Linux kernel module for kernel 5.15.0-82-generic. Modified version of the open-source rootkit **Diamorphine** (m0nad), compiled from `/dev/shm/diamorphine.c` (tmpfs — anti-forensics).

### Hooked System Calls

| Syscall          | Number | Hook                |
| ---------------- | ------ | ------------------- |
| `sys_kill`       | 62     | `hacked_kill`       |
| `sys_getdents`   | 78     | `hacked_getdents`   |
| `sys_getdents64` | 217    | `hacked_getdents64` |

### Magic Signals (Backdoor)

| Signal | Action                                                      |
| ------ | ----------------------------------------------------------- |
| 31     | Toggle process invisibility (PF_INVISIBLE bit 28)           |
| 46     | Toggle module visibility in lsmod (changed from 63)         |
| 64     | Grant root (zeroing uid/gid via prepare_creds/commit_creds) |

### File Hiding Mechanism — "psychosis" Prefix

```asm
movabs r9, 0x69736f6863797370    ; "psychosi" (little-endian)
cmp    qword ptr [rbx + 0x12], r9 ; d_name[0:8] == "psychosi"?
jne    skip
cmp    byte ptr [rdi + 0x8], 0x73  ; d_name[8] == 's'?
jne    skip
```

### Differences from Standard Diamorphine

| Parameter              | Original | Modified            |
| ---------------------- | -------- | ------------------- |
| File hiding prefix     | `__`     | `psychosis`         |
| Module hiding signal   | 63       | 46                  |
| Auto-hide on load      | No       | Yes                 |
| sect_attrs destruction | No       | Yes                 |
| Source path            | normal   | `/dev/shm/` (tmpfs) |

## Exploitation

```bash
# Connect to VM via netcat, wait ~150 sec for boot

# 1. Get root via rootkit backdoor (signal 64)
kill -64 $$

# 2. Make module visible in lsmod (signal 46)
kill -46 $$

# 3. Unload rootkit from kernel
rmmod diamorphine

# 4. Find hidden directory
find / -name "psychosis*" 2>/dev/null
# /opt/psychosis

cat /opt/psychosis/flag.txt
# HTB{REDACTED}
```

The directory `/opt/psychosis/` was hidden by the rootkit (name starts with the magic prefix `"psychosis"`). After unloading the module — it became visible.

> [!info] Tools Used
>
> - `objdump`
> - `file`
> - `netcat`
> - `strings`
> - `radare2`
> - `rmmod`
> - `kill`

## Flag

`HTB{...}`
