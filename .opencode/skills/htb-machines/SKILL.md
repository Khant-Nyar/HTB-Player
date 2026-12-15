---
name: HTB Machines
description: Solve HTB machines with structured recon, initial access, post-exploitation, and privilege escalation workflows.
metadata:
  category: htb
  triggers: machine, box, htb machine, foothold, privesc, root flag, user flag
---

# HTB Machines

## When to use
Use for HTB machine engagements (Linux/Windows/AD/web-focused).

## Intake
- Confirm: name, IP, OS hint, VPN connected, scope is HTB-authorized, goal (user/root).
- Create workspace notes under `machines/<Name>/`.

## Baseline workflow
1. **Recon** (`network-enum`, `nmap`)
   - Full TCP ports, then service scan on discovered ports.
   - UDP top ports when warranted.
2. **Service triage** (decision tree below)
3. **Initial access** (validated exploit / creds / misconfig)
4. **Foothold stabilization** and local enumeration (`linux-enum` / `windows-enum` / `ad-enum`)
5. **Privilege escalation** (`privilege-escalation`)
6. **Proof**: capture user/root evidence with command output and file paths.
7. **Document**: timeline, commands, evidence, remediation.

## Decision tree
- 80/443/8000/8080/8443 -> `web-enum` (content, vhosts, tech, auth, source).
- 21 -> anonymous/login, writable dirs, file loot.
- 22 -> only with creds/keys or version-specific vuln evidence.
- 53 -> DNS zone/records/vhost hints.
- 88/389/445/464/636/3268 -> `ad-enum` (domain, users, Kerberos, SMB, LDAP, BloodHound, ADCS).
- 135/445/5985/5986/3389 -> `windows-enum` / SMB/WinRM/RDP paths.
- 3306/5432/6379/27017 -> DB enum with creds/unauth checks; loot for creds.
- NFS/SMB shares -> enumerate shares, permissions, files, creds.
- Found creds -> spray safely against valid services; avoid lockouts.

## Linux post-foothold
- `id`, sudo, SUID/caps, cron/systemd, writable files, configs, creds reuse.
- See `linux-enum`, `privilege-escalation`.

## Windows/AD post-foothold
- `whoami /all`, services, tasks, privileges, token opportunities, domain context.
- BloodHound/Certipy/ACL abuse when domain-joined.
- See `windows-enum`, `ad-enum`, `privilege-escalation`.

## Validation gates
- Shell/access claim includes command output.
- Privesc claim includes before/after identity proof.
- Flags only recorded when actually read.

## References
- `references/machine-workflow.md`
- `templates/machine-writeup.md`
