---
name: Evidence Management
description: Evidence capture, command logging, and artifact organization for HTB work.
metadata:
  category: documentation
---

# Evidence Management

## Principles
- Evidence before claims.
- Preserve originals; hash important artifacts.
- Separate raw outputs from notes.

## Layout
```text
<target>/
  README.md
  recon/
  evidence/
    commands.log
    screenshots/
    loot/
  exploits/
```

## Command logging
```bash
# manual pattern
echo "[$(date -u +%FT%TZ)] nmap -sVC -p ... <target>" | tee -a evidence/commands.log
```
Capture stdout/stderr to files for key commands:
```bash
nmap -sVC -p 80,443 10.10.10.10 | tee evidence/nmap-services.txt
```

## Artifact handling
- Hash: `sha256sum file > file.sha256`
- Copy before modifying: `cp original.bin analysis/original.bin`
- Note source URL/IP and retrieval time.

## Validation checklist
- [ ] Every finding has evidence path.
- [ ] Flags/creds marked as confirmed.
- [ ] Timestamps present for major steps.
- [ ] No secrets leaked into unrelated notes.

## Output
Evidence index and reproducible command trail.
