---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "medium"
status: Documents
date_started: 2026-05-11
date_completed: 2026-05-11
tags:
  - htb
  - challenge
---

# Kernel Monarch

## Overview

**Category:** reverse
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-05-11

> [!note] Challenge Scenario
>
> > A kernel rootkit intercepts system calls to hide sensitive information. Your mission is to reversing the kernel module, understand its hooking mechanism, and reveal what's hidden.
>
> A ZIP archive (password: `hackthebox`) contains `malware.ko`, a Linux kernel module (rootkit). A remote QEMU VM instance is provided via netcat where the rootkit is already loaded. The goal is to reverse-engineer the hooking mechanism and recover the hidden flag from kernel logs.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### File Identification

```
$ file malware.ko
malware.ko: ELF 64-bit LSB relocatable, x86-64, not stripped, with debug_info
```

The module targets kernel 5.10.0-41-amd64, authored by "matheuz". Being not stripped with debug_info makes static analysis straightforward.

### Symbol Table Reconnaissance

Key symbols discovered via `nm`:

| Symbol                           | Role                                      |
| -------------------------------- | ----------------------------------------- |
| `poop_init`                      | `init_module` — rootkit entry point       |
| `poop_exit`                      | `cleanup_module` — rootkit cleanup        |
| `hide`                           | Self-hides module from lsmod/sysfs        |
| `fh_install_hooks`               | Installs ftrace-based syscall hooks       |
| `fh_remove_hooks`                | Removes hooks on unload                   |
| `fh_ftrace_thunk`                | ftrace callback that redirects execution  |
| `hook_read`                      | Filters content read from specific files  |
| `hook_write`                     | Protects ftrace control files from writes |
| `hook_syslog` / `hook_do_syslog` | Blocks dmesg/syslog access                |

### Decoy Flag

A fake flag exists in plaintext in `.rodata`: `HTB{f4k3_fl4g_f0r_r3v3rs1ng_0nly}` — this is a red herring to mislead reversers who rely solely on `strings`.

### Ftrace-Based Hooking Mechanism

The rootkit uses **ftrace** (Linux kernel's function tracing framework) to hook 6 system calls:

| Original Syscall    | Hook Function      | Purpose                                  |
| ------------------- | ------------------ | ---------------------------------------- |
| `__x64_sys_read`    | `hook_read`        | Filters lines from read output           |
| `__x64_sys_write`   | `hook_write`       | Blocks writes to ftrace control files    |
| `__x64_sys_syslog`  | `hook_syslog`      | Returns -1, blocks dmesg                 |
| `__ia32_sys_syslog` | `hook_ia32_syslog` | Returns -1, blocks dmesg (32-bit compat) |
| `__ia32_sys_write`  | `hook_ia32_write`  | Blocks writes to ftrace (32-bit compat)  |
| `do_syslog`         | `hook_do_syslog`   | Returns -1, blocks syslog internally     |

### hook_read — The Core Filtering Logic

This is the most important hook and the one that hides the flag:

1. **File identification**: Gets the file descriptor via `fget()`, extracts the filename from `file->f_path.dentry->d_name.name`
2. **Filename check**: Compares against a whitelist of monitored files: `kmsg`, `kallsyms`, `enabled_functions`, `touched_functions`
3. **If filename matches**: Calls the original `sys_read`, then copies the buffer from userspace to kernel space
4. **Line-by-line filtering**: Splits output on `\n` delimiters, then for each line calls `strstr(line, "taint")` and `strstr(line, "malware")`
5. **Censorship**: Lines containing either keyword are **dropped** entirely; clean lines are reassembled and copied back to userspace
6. **If filename doesn't match**: Passes through to original `sys_read` unmodified

### hook_write — Ftrace Self-Protection

- Checks if the target filename matches `ftrace_enabled` (15 bytes) or `tracing_on` (11 bytes)
- If matched: silently intercepts the write, preventing anyone from disabling ftrace (which would break all hooks)
- Otherwise: passes through to original write syscall

### hook_syslog / hook_do_syslog — Complete Log Blockade

Both hooks simply return -1, completely blocking `dmesg` and any syslog-based kernel log access. This is a blunt but effective defense layer.

### Module Self-Hiding

The `hide()` function, called during `poop_init`:

- Uses `kobject_del` to remove the module from sysfs (invisible to `lsmod`)
- Sets magic value `0xDEAD000000000100` in module list pointers
- The `/init` script also deletes `malware.ko` from disk after loading

### Remote VM Environment

The QEMU VM's `/init` script reveals the loading sequence:

```sh
echo 1 > /proc/sys/kernel/printk    # suppress console output
insmod /lib/modules/malware.ko       # load rootkit
rm -f /lib/modules/malware.ko        # delete module file from disk
setsid /bin/busybox cttyhack /bin/sh  # drop to interactive shell
```

## Exploitation

### The Vulnerability: Dentry-Based Filename Check

The critical weakness in `hook_read` is that it checks the **dentry filename** (the name of the file as it appears in the directory entry) of the opened file descriptor. It does NOT check the device major:minor numbers or inode.

`/dev/kmsg` is a character device with major 1, minor 11. The hook filters reads from any file named `kmsg` — but if we create a **new device node** pointing to the same device with a **different name**, the filename check fails to match, and the read passes through completely unfiltered.

### The Bypass

```bash
# Create alternate device node for /dev/kmsg (char device major 1, minor 11)
mknod /tmp/mylog c 1 11

# Read kernel messages through the unfiltered path
cat /tmp/mylog
```

Since the filename is `"mylog"` (not `"kmsg"`), `hook_read`'s `strcmp` against the monitored filenames returns false, and the original `sys_read` result is returned without any line filtering.

### Revealed Output

The unfiltered kernel log shows three lines that were previously hidden (they contain "malware" and/or "taint"):

```
4,350,...,-;malware: loading out-of-tree module taints kernel.
5,351,...,-;malware: module verification failed: signature and/or required key missing - tainting kernel
6,352,...,-;HTB{REDACTED}
```

Line 352 contains the real flag, printed by the rootkit module during initialization via `printk`.

> [!info] Tools Used
>
> - `objdump`
> - `file`
> - `netcat`
> - `strings`
> - `nm`
> - `mknod`

## Flag

`HTB{...}`
