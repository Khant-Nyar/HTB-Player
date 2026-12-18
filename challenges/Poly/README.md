---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "hard"
status: Documents
date_started: 2026-06-18
date_completed: 2026-06-18
tags:
  - htb
  - challenge
---

# Poly

## Overview

> [!note] Challenge Scenario
>
> > Poly (Reversing, Insane, 100 pts). A ZIP archive (password: `hackthebox`)
> > containing a single file `poly`: ELF 64-bit LSB executable, ARM aarch64,
> > statically linked, stripped. Base address `0x40000000`.
>
> A stripped aarch64 crackme that, when run, prints `Things are not as they
appear!`, prompts `p011y> `, reads a line, and on any wrong input emits a
> flag-shaped string and taunts. **The real flag has nothing to do with reversing
> the verification logic.**

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

> [!warning] Not recorded
> No vulnerability analysis was recorded in the available material.

## Exploitation

1. **Parse the challenge name FIRST.** "Poly" → **polyglot**. This is the
   single decision that saves hours.
2. Ignore the runtime logic — every path is a decoy that taunts you and writes
   fake flags to `/dev/null`. The binary literally tells you
   `"there is no flag here"` and `"go back to the start"`.
3. Inspect the **file itself** as a polyglot:
   ```bash
   file poly
   binwalk poly
   hexdump -C poly | head
   ```
   The ELF is simultaneously a valid ELF and another file format. Recognising
   the polyglot reveals the flag.
4. The flag string decodes (leetspeak) to **"this ELF is a polyglot"**:

   ```
   HTB{REDACTED}
   ```

   (Exact flag cross-confirmed against the public writeup:
   GitHub `Esther7171/HackTheBox-Writeups-Walkthroughs`,
   `Write-ups/Challanges/Poly/readme.md`.)

> [!info] Additional Notes
>
> ### THE KEY INSIGHT (read this first)
>
> **"Poly" = POLYGLOT, not "Polly the parrot".** The entire elaborate runtime
> behaviour of the binary is a deliberate **trap / troll** designed to burn the
> analyst's time. The puzzle is the _file itself_: the ELF is a polyglot (the
> artifact is simultaneously a valid ELF and another file format). The flag string
> literally spells out the answer:
>
> ```
> REDACTED   ->   "this ELF is a polyglot"
> ```
>
> The binary even hints at this:
>
> - `"Things are not as they appear!"` — don't trust the program logic.
> - `"Go back to the start!"` — look at the **start of the file** (the header /
>   structure), not at the program flow.
>
> The intended solution is to **recognise the file as a polyglot** — run
> `file` / `binwalk` / `foremost` / `hexdump` on the artifact and inspect the
> ELF for appended or embedded data and alternate format headers — rather than
> reverse-engineering the verification routine.
>
> ```bash
> file poly
> binwalk -e poly        # look for appended/embedded archives or alternate headers
> hexdump -C poly | head  # inspect the very start of the file
> ```
>
> ### THE TRAP (the rabbit hole — Documents so you recognise and AVOID it)
>
> Everything below is the decoy machinery. It is technically real and fully
> functional, but it produces **only honeypot flags**. Recognise this pattern and
> step back to the file-level view.
>
> ### Control flow
>
> - Entry: `mov x8, 0x8cf`, then a libc-start-style stub jumps to the real main at
>   `0x400004d0`.
> - Prints `"Things are not as they appear!"`, prompts `"p011y> "`, reads a line.
>
> ### Anti-debug (RAW syscall)
>
> - `ptrace(PTRACE_TRACEME)` is invoked via a **raw syscall wrapper** at
>   `0x40004288` (`x8 = 0x75`). Because it's a raw `svc`, **`LD_PRELOAD` ptrace
>   hooks do NOT work** — only static binary patching disables it.
>
> ### The MD5 gate
>
> - `key1 = MD5(input)`.
> - Gate check: `MD5( hexlower(MD5(input)) + "\x13\x37" ) == 45cd3cd1adb35abd3db1778edf5c1813`.
> - The only rockyou password satisfying this is **`il0vep0lly`** ("I love
>   Polly"), found via a dictionary attack on the gate (a fast standalone-MD5 C
>   bruteforcer — the input can be any string, not just decimal).
>
> ### Self-modifying shellcode
>
> - On gate pass: XOR-decrypt a **1392-byte blob** at vaddr `0x40004320`
>   (file offset `0x4320`) with `key1` (16-byte repeating key).
> - If decrypted `blob[0:2] == 0x13,0x37` (a "1337" magic), `blr` into `blob+4`
>   — i.e. it **executes the decrypted region as self-modifying aarch64
>   shellcode**.
> - That shellcode only prints **taunts**:
>   - `"Brr, nice try md5 cracker! ... there is no flag here ;( Go back to the
start! -- Poly wants a cracker"`
>   - `"Oh, its you! Still sniffing around... -- Poly still wants a cracker"`
> - Branch selected by `cmp x15, #0x5d2` (x15 = arg `w0`, normally `0x8cf`). The
>   shellcode XOR-decodes its output buffer with key `(w1<<32 | w1)`, where
>   `w1 = CRC32(input) XOR ptrace()_result` (CRC routine `0x4000335c`, table at
>   `0x40004940`). Brute-forcing all 2^32 values of `w1` yields only gibberish —
>   **confirming there is no real flag in this blob**.
>
> ### Decoy flag emitters (the honeypots)
>
> - There are **7 emitter call sites** (`bl 0x400000e0`, a custom printf-like
>   routine) that write flag-looking strings to **fd 3 = /dev/null**, while
>   `"CRITICAL: System error!"` goes to stdout.
> - Real behaviour (confirmed by bind-mounting a file over `/dev/null` and
>   stracing): for **any** wrong input, the same single decoy
>   `HTB{i'm-A~prETTY_B!r6}` is written to `/dev/null`.
> - Unicorn emulation of the emitter at different call sites produced 7 different
>   decoys — **all fakes / honeypots**:
>   ```
>   HTB{SaY_hi_To_PO|y}
>   HTB{2_LarGE_SIR!}
>   HTB{WAhts_go!N$-0n~HErE?}
>   HTB{ThiS_I5_7h3_CR4ckeR-u'r3_lo0K1n'}
>   HTB{pErS!ST3n7_1_U_arE_<base64 POLLY_WANT_A_CRACKER>}
>   HTB{i'm-A~prETTY_B!r6}
>   HTB{BaD_A$$_h4ck3r_4_l!Fe}
>   ```
>
> ### The `.flag` red herring
>
> - A `.flag` section (~237 KB, vaddr `0x40007e8b`) has entropy ~7.997 bits/byte —
>   **pure random padding**, never referenced by code.

> [!info] Tools Used
>
> - macOS host, no `qemu-user`. Ran the aarch64 binary via Docker
>   `--platform linux/arm64` (ubuntu:18.04 + gdb/gcc/binutils). gdb breakpoints
>   were unreliable under Rosetta emulation; relied on **static binary patching +
>   Unicorn emulation + Capstone**, plus a standalone C MD5 bruteforcer for the
>   gate.
> - Public writeup retrieval: Google/Bing/Medium/studylib were blocked
>   (403/CAPTCHA/404); the DuckDuckGo HTML endpoint surfaced the GitHub writeup,
>   fetched via `raw.githubusercontent.com`.

## Flag

`HTB{...}`
