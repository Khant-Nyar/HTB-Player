---
name: BloodHound
description: BloodHound collection and attack-path analysis for HTB Active Directory machines.
metadata:
  category: tool
---

# BloodHound

## Purpose
Map AD relationships and identify attack paths (ACL abuse, Kerberoast, delegation, local admin, DCSync).

## Collection
From Linux with creds:
```bash
bloodhound-python -u <user> -p <pass> -d <domain.htb> -dc <dc.domain.htb> -ns <DC-IP> -c All --zip
```
From Windows (SharpHound): run collector appropriate to engagement (avoid noisy/all if constrained).

## Analysis checklist
- Mark owned principals.
- Shortest paths to Domain Admin / DC.
- Kerberoastable users / AS-REP roastable.
- ACL edges: GenericAll, GenericWrite, WriteDacl, WriteOwner, ForceChangePassword, AddMember.
- Delegation (unconstrained/constrained/RBCD).
- Sessions/local admin paths.

## Validation
- Confirm each edge with a real abuse primitive before reporting.
- Note collection time and data source.

## Output
Zip/JSON evidence, high-value edges, proposed attack chain.
