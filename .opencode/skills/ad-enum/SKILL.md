---
name: AD Enumeration
description: Active Directory enumeration workflow for users, groups, Kerberos, SMB, LDAP, ACLs, and ADCS.
metadata:
  category: enumeration
  domain: active-directory
---

# AD Enumeration

## When to use
When target is domain-joined or DC services (53/88/135/389/445/636/3268/5985) are exposed.

## Baseline
- Confirm domain name, DC hostname/IP, DNS.
```bash
nmap -Pn -sV -p 53,88,135,139,389,445,464,593,636,3268,3269,5985 <DC-IP>
```

## Unauthenticated / low-priv
```bash
nxc smb <DC-IP> -u '' -p '' --shares
nxc smb <DC-IP> -u 'guest' -p '' --shares
rpcclient -U '' -N <DC-IP>
ldapsearch -x -H ldap://<DC-IP> -s base namingContexts
```
If usernames found:
```bash
GetNPUsers.py <DOMAIN>/ -dc-ip <DC-IP> -usersfile users.txt -no-pass
```

## Authenticated
```bash
nxc smb <DC-IP> -u <user> -p <pass> --users --groups --shares
nxc ldap <DC-IP> -u <user> -p <pass> --users
bloodhound-python -u <user> -p <pass> -d <domain> -dc <dc-fqdn> -ns <DC-IP> -c All
GetUserSPNs.py <DOMAIN>/<user>:<pass> -dc-ip <DC-IP> -request
certipy find -u <user>@<domain> -p <pass> -dc-ip <DC-IP> -vulnerable
```

## Decision tree
- AS-REP roast output -> crack offline; test creds.
- Kerberoast hashes -> crack; pivot with service account.
- BloodHound edges (GenericAll/WriteDacl/DCSync/AdminTo) -> shortest controlled path.
- ADCS vulnerable template -> Certipy ESC exploitation (confirm exact ESC).
- Shares contain scripts/configs -> extract creds, map to users/services.

## Validation
- Confirm creds with `nxc`/Kerberos.
- Confirm access level (local admin, WinRM, RDP) before claiming compromise.

## Output
Domain map, users/groups, creds/hashes (evidence), attack paths ranked by confidence.
