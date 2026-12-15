---
name: NetExec
description: NetExec (nxc) usage for SMB/LDAP/WinRM enumeration and credential validation in HTB AD labs.
metadata:
  category: tool
---

# NetExec (nxc)

## Common checks
```bash
nxc smb <IP> -u '' -p '' --shares
nxc smb <IP> -u users.txt -p passwords.txt --no-bruteforce
nxc smb <IP> -u <user> -p <pass> --users --groups
nxc ldap <IP> -u <user> -p <pass> --users
nxc winrm <IP> -u <user> -p <pass>
```

## Notes
- Prefer targeted credential validation; avoid blind spraying that causes lockouts.
- Record which hosts accept creds and local admin status (`Pwn3d!`).
- Use `--shares`, `--pass-pol`, `--laps` only when relevant.

## Output
Auth success/failure, shares, users/groups, admin access indicators.
