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

# Callfuscated

## Overview

**Category:** reverse
**Difficulty:** hard
**Platform:** Hack The Box
**Date:** 2026-06-18

> [!note] Challenge Scenario
> The four pillars of obfuscation: VM (Virtual Machine), MBA (Mixed Boolean-Arithmetic),
> OP (Opaque Predicates), JI (Junk Instructions). Now you're going to defeat them.
>
> A single stripped-looking ELF64 crackme was provided inside a password-protected zip
> (password `hackthebox`). The binary asks for a registration password and, on success,
> prints the flag — which turns out to be the very password the user typed. The goal is to
> recover the one password that the obfuscated checker accepts.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Binary recon

- `crackme`: ELF64 x86-64, LSB, dynamically linked, **non-PIE** (base `0x400000`),
  RWX segments present (the VM is self-modifying). Compiler: GCC 11.4.0
  (Ubuntu 11.4.0-1ubuntu1~22.04). `file` reports "stripped" but `rabin2` shows the user
  functions simply have no local symbols. Entry `@0x401080`, `main @0x409002`.
- Strings: `"Welcome to callfuscated crackme."`, `"To register enter your password: "`,
  the scanf format `%63s`, `"Correct. Validate the challenge using the flag: %s\n"`,
  `"Incorrect flag. Try again"`.
- Imports: `puts, printf, srand, __isoc99_scanf, rand`.
- **Key insight:** the success message prints the _entered_ password back via `%s`. The
  password the user types **is** the flag — so the task is purely to recover the correct
  password. The presence of `srand`/`rand` is the second key hint: the expected password
  is deterministic.

### Obfuscation structure ("Callfuscated")

- **JI — Junk Instructions / "call-fuscation":** every real instruction in `main` is
  followed by `call <junk_target>; pop %r8`. The called stub only adjusts the stack;
  `pop r8` discards the pushed return address. This call-based junk is what gives the
  challenge its name.
- **CFF / VM:** control flow is flattened around a dispatcher at `0x4096ab`. The program
  is a custom **stack VM**: the VM bytecode/program lives in the stack array at
  `-0x950(%rbp)[]` and the VM stack/registers in `-0x18f0(%rbp)[]`. Opcode dispatch is a
  switch on values `0..10` (compares at `0x40952f`, `0x409c48`, `0x40b1b7`, `0x40b9b2`,
  `0x40bd4d`, `0x40bf05`, `0x40c4e5`, …). The main VM loop-bound compare is at `0x40c2da`
  (`cmp -0x1c(%rbp),%eax`, ~586 bytecode steps).
- **MBA + OP:** the per-character math is done by native mixed-boolean-arithmetic helpers
  in `0x401080..0x401f18` and around `0x407xxx`, full of `imul` by large constants and
  `xor/and/or` combinations with opaque predicates (constants like `0x5025d465`,
  `0x290c746c`, `0x77f66f8f`, `0xce823d2e`). They mix an input byte with a rand-derived key.

### The algorithm (recovered dynamically)

- `srand(1337)` (fixed seed) is called once, so the per-position keys come from the
  deterministic glibc `rand()` sequence (192 `rand()` calls total, constant regardless of
  input).
- Input is read into the static buffer at `0x40f080` via `%63s`. Each input byte is loaded
  by the VM at the `movzbl (%rax)` instruction at `0x409c1c` (the "load input byte" op);
  bytes are read sequentially `0,1,2,...` (fixed count, including padding).
- The check processes input in **4-byte blocks**. Within a block the 4 bytes are packed
  into a 32-bit word (observed in VM reg `-0x18f0[1]`: `0x41`, `0x4100`, `0x414200`,
  `0x41424300`, then reset every 4 bytes). Each block's MBA-hash result is **OR-accumulated**
  into VM result register `r0 = -0x18f0[0]`.
- Final decision: a single `test %eax,%eax` at `0x40b537` (the VM's conditional-branch
  opcode used as the final check). `eax` (the accumulated result) must be **0** for
  "Correct"; otherwise the "Incorrect" branch (`leaq 0x40d084` at `0x40b722`) is taken.
  The "Correct" path reads the input array and `printf`s it as the flag.
- **Crucial coupling discovered by differential testing:** input byte `i` maps to output
  byte `(3 - (i mod 4))` of its block's result, but there is **carry propagation between
  bytes (low→high)**. So bytes are _almost_ separable but coupled by carries; a naive
  left-to-right per-lane brute force produces wrong characters for some blocks (early
  attempts gave garbage like `Sliceg\Uq`). The fix: solve each 4-byte block **LSB-first
  (right-to-left within the block)** so that once the lower byte is correct (no carry), the
  higher byte is stable.

## Exploitation

### Tooling / environment note (reusable)

The host is macOS/ARM. Native `gdb`/`ltrace` fail on the amd64 binary under Docker's
Rosetta emulation (`Couldn't get registers: Input/output error`,
`ELF from incompatible architecture`). The reliable approach is to run the binary under
**qemu-user with its gdbstub** and attach a normal gdb to it:

```bash
# inside an amd64 ubuntu:22.04 container with gdb + qemu-user installed
docker run --rm -it --platform linux/amd64 --security-opt seccomp=unconfined \
    -v "$PWD:/w" -w /w cfq2 bash
# cfq2 = ubuntu:22.04 + gdb + qemu-user


qemu-x86_64 -g 1234 ./crackme           # exposes a gdbstub on :1234
```

Then in another shell:

```gdb
gdb -q
set architecture i386:x86-64
target remote localhost:1234
```

qemu's gdbstub gives clean register/memory access where native ptrace-on-Rosetta does not.

### Oracle brute force

1. **Per-position oracle:** break at the final test `*0x40b537` and read `$eax`. For a
   candidate character at position `p`, the correct character zeroes `eax`'s byte lane
   `(3 - p%4)`. (For early blocks one can equivalently break at the input-load `*0x409c1c`
   and read `r0 = -0x18f0[0]` at the start of reading byte `4*block+5`.)
2. Drive the binary repeatedly via the qemu gdbstub: feed `prefix + candidate + filler\n`,
   read the lane byte, pick the char that makes it `0`.
3. Solve **right-to-left within each 4-byte block** to defeat the carry coupling; solve the
   blocks **left-to-right overall**.
4. Flag length is 32; the final block (positions 28..31) resolves to `_Ya}` with `}` at
   position 31. Verify by running the binary: it prints
   `Correct. Validate the challenge using the flag: HTB{REDACTED}`.

### Oracle loop (pseudo-code)

```python
#!/usr/bin/env python3
# Recover the crackme password via the qemu-user gdbstub.
# qemu-x86_64 -g 1234 ./crackme  must be (re)spawned for each probe.
import string, subprocess

FINAL_TEST = 0x40b537          # `test eax,eax` — eax==0 => Correct
CHARSET = (string.ascii_letters + string.digits + "_{}!?@#$%^&*()-+=" )
LEN = 32

def eax_for(candidate: str) -> int:
    """Feed `candidate` (padded), break at the final test, return eax."""
    payload = (candidate + "A" * (LEN - len(candidate)))[:LEN]
    # GDB batch script attached to a fresh `qemu-x86_64 -g 1234 ./crackme`
    gdb = f"""
        set architecture i386:x86-64
        target remote localhost:1234
        break *{FINAL_TEST:#x}
        # stdin "{payload}" is piped into the qemu process
        continue
        printf "EAX=%x\\n", $eax
        kill
        quit
    """
    out = run_gdb_batch(gdb, stdin=payload + "\n")     # helper that spawns qemu+gdb
    return parse_eax(out)


def lane(eax: int, pos: int) -> int:
    # input byte `pos` controls result byte (3 - pos%4)
    shift = 8 * (3 - (pos % 4))
    return (eax >> shift) & 0xff

def solve():
    flag = ["A"] * LEN
    nblocks = LEN // 4
    for b in range(nblocks):
        # LSB-first within the block => right-to-left positions to absorb carries
        for pos in sorted(range(4 * b, 4 * b + 4), reverse=True):
            for c in CHARSET:
                trial = flag[:]
                trial[pos] = c
                if lane(eax_for("".join(trial)), pos) == 0:
                    flag[pos] = c
                    break
    return "".join(flag)


print(solve())   # -> HTB{REDACTED}
```

> [!info] Tools Used
>
> - `python3`
> - `objdump`
> - `docker`
> - `gdb`
> - `rabin2`
> - `qemu-user`

## Flag

`HTB{...}`
