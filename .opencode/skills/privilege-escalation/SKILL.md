---
name: Privilege Escalation
description: Linux/Windows privilege escalation decision workflow with validation and proof requirements.
metadata:
  category: exploitation
---

# Privilege Escalation

## Principles
- Enumerate before exploiting.
- Pick highest-confidence, lowest-risk vector.
- Prove escalation with identity and flag/file access evidence.

## Linux workflow
1. Context: `id`, sudo, OS, kernel, containers.
2. Hunt vectors: sudo rules, SUID/SGID, capabilities, cron/systemd, writable scripts/binaries, creds reuse, NFS/docker/lxd.
3. Validate vector prerequisites.
4. Exploit minimally.
5. Proof: `id; whoami; cat /root/root.txt` (if authorized HTB).

### Linux decision hints
- `sudo -l` NOPASSWD known binary -> GTFOBins pattern.
- Writable root-executed script -> controlled payload.
- `cap_setuid+ep` on interpreter/binary -> escalate via that binary.

## Windows workflow
1. Context: `whoami /all`, OS, services, tasks.
2. Hunt vectors: service misconfigs, unquoted paths, AlwaysInstallElevated, stored creds, token privileges.
3. Validate prerequisites (service stop/start rights, writable paths, token present).
4. Exploit minimally.
5. Proof: `whoami`, admin shell, flag read.

### Windows decision hints
- SeImpersonate + service account -> Potato variant suitable for host.
- Writable service bin -> replace and restart service.
- Saved creds -> `runas` / WinRM / SMB.

## Evidence
Record before/after privilege, exact command/PoC, and proof output.
