---
type: challenge
platform: Hack The Box
category: "pwn"
difficulty: "hard"
status: Documents
date_started: 2026-08-23
date_completed: 2026-08-23
tags:
  - htb
  - challenge
---

# Last Resort

## Overview

**Category:** pwn
**Difficulty:** hard
**Platform:** Hack The Box
**Date:** 2026-08-23

> [!note] Challenge Scenario
>
> > Original organizer description was not preserved in the task directory. The title and interface strongly point to a sorting challenge built around a fallback path.
>
> The service lets us reduce its address-space limit and repeatedly sort attacker-supplied arrays of 8/16/32/64-bit integers. The intended bug is glibc's qsort allocation-failure fallback going out of bounds when the comparator is non-transitive, with the comparator behavior controlled by truncating subtraction and the fallback forced by attacker-chosen `RLIMIT_AS`.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

`sort_function` places a 1024-byte stack array immediately after stack-resident format-pointer and comparator-pointer tables. At the maximum allowed counts, glibc `qsort` wants exactly 1024 bytes of temporary storage. By lowering `RLIMIT_AS`, we can make that allocation fail and force glibc into the vulnerable allocation-failure fallback path.

The intended primitive is the Qualys-reported glibc `qsort` fallback out-of-bounds behavior with non-transitive comparators. Here the service gives us the needed non-transitivity directly: the 8/16/32-bit comparators use truncated subtraction, so carefully chosen values break ordering assumptions. Once fallback sorting walks before the array base, it corrupts the adjacent pointer tables. Because the `Resort?` loop skips pointer-table reinitialization, corrupted comparator pointers persist and can be reused in later stages.

The verified solve was the reproduced author-supplied unstable exploit, not an alternative route. Its instability came from ASLR-dependent PIE byte patterns: after the probabilistic PIE leak, the exploit only works if the relevant `compar3_dec` / `compar4_dec` bytes are all below `0x80`. Attempts 1-14 failed on that exact constraint, and attempt 15 was the first successful full run.

## Exploitation

The actual successful route was the reproduced author exploit chain below.

1. **Lower memory and prepare the menu state.**
   Set `RLIMIT_AS` to `8096` through the menu, then initialize the sort settings so maximum-size sorts will force glibc into the allocation-failure fallback.

2. **Perform the probabilistic PIE leak.**
   Run the unstable script's 8-bit sort first, then its 64-bit sort. This uses the fallback OOB corruption to move descending-comparator bytes into printed output and leak a comparator pointer.

3. **Parse the leaked comparator pointer and reject bad PIE bases.**
   The script extracts a leaked `compar4_dec` pointer, derives the PIE base, and immediately checks the relevant `compar3_dec` / `compar4_dec` bytes. If those bytes are not all `< 0x80`, the next hijack stage is unreliable and the attempt is abandoned.

4. **Reset the cleanup state.**
   Send `n`, return to the menu, and rebuild the expected state before starting the callback-hijack phase.

5. **Stage `printf@plt` as the comparator.**
   Reapply the 8-bit corruption pattern repeatedly, then run the 64-bit stage with `printf@plt` and its high-bit counterpart so the active comparator becomes `printf`.

6. **Leak libc from printed pointers.**
   Trigger the staged `printf` callback with the verified 16-bit sort sequence. The printed output contains candidate `0x7f...` pointers, and the script selects one that gives a page-aligned libc base using offset `0x216a00`.

7. **Reset again for the shell stage.**
   After the libc leak, send `n` and rebuild the same setup one more time for the final callback installation.

8. **Stage `system` and `mem_reduce_function`.**
   Use the preserved corruption route to install libc `system` and the binary's `mem_reduce_function` as later callbacks.

9. **Invoke `mem_reduce_function`, send `-1`, then invoke `system("/bin/sh")`.**
   First call `mem_reduce_function` via a descending 32-bit sort and answer `-1` to its prompt. Then trigger a descending 64-bit sort whose first element is `/bin/sh\x00`, so the comparator call becomes `system("/bin/sh")`.

10. **Run `cat flag.txt` and recover the flag.**
    With the shell active, send `cat flag.txt` and parse the returned flag.

### Reproduced success

- Attempts 1-14: failed after the PIE leak because the `compar3` / `compar4` byte constraint was not satisfied.
- Attempt 15: the full verified chain succeeded: PIE leak -> `printf@plt` staging -> libc leak -> `mem_reduce_function` / `system` staging -> `/bin/sh` -> `cat flag.txt`.

### Working exploit artifacts

- `/Users/sergeyskorobogatov/Projects/Agents/CTF/tasks/hackthebox/last_resort/reproduce_solution.py` — direct adapted copy of the author-supplied unstable solve used for reproduction.
- `/Users/sergeyskorobogatov/Projects/Agents/CTF/tasks/hackthebox/last_resort/reproduce_solution_improved.py` — hardened retry-capable variant that preserves the exact same exploit path.
- `/Users/sergeyskorobogatov/Projects/Agents/CTF/tasks/hackthebox/last_resort/reproduce_solution_retry.log` — evidence log showing attempts 1-14 failing on bad PIE bases and attempt 15 succeeding with the full chain.
- `/Users/sergeyskorobogatov/Projects/Agents/CTF/tasks/hackthebox/last_resort/reproduce_solution_run.log` — a single failed unstable-script run, useful for documenting the original instability.

### Reference command

```bash
python3 "/Users/sergeyskorobogatov/Projects/Agents/CTF/tasks/hackthebox/last_resort/reproduce_solution_improved.py" HOST PORT --attempts 0
```

The improved script is not a different exploit; it is the same route with bounded per-attempt timeouts, automatic retries, explicit `BadPIE` / `NoLibcLeak` handling, and better operator feedback.

> [!info] Tools Used
>
> - `python3`
> - `docker`
> - `pwntools`

## Flag

`HTB{...}`
