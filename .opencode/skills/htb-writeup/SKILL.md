---
name: HTB Writeup
description: Produce Obsidian-compatible HTB writeups with reproducible steps and evidence references.
metadata:
  category: documentation
---

# HTB Writeup

## Structure
1. Metadata (name, type, OS/category, difficulty, date)
2. Summary
3. Recon/triage
4. Exploitation / solution steps
5. Privilege escalation (machines)
6. Flags/answers (confirmed only)
7. Evidence index
8. Lessons learned / remediation

## Obsidian formatting
- Use headings, fenced code blocks, and relative links to evidence files.
- Link related notes: `[[machines/<Name>/README]]`.
- Keep secrets/flags only when user wants them recorded; prefer local-only note if requested.

## Quality bar
- Reproducible commands.
- No invented output.
- Clear distinction: observed vs inferred.
- Include failed paths only if they add value.

## Templates
Use `htb-challenges/templates/challenge-writeup.md` or `htb-machines/templates/machine-writeup.md` as base.
