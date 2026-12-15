---
name: Network Enumeration
description: Scoped network and service enumeration for HTB targets using Nmap and follow-up probes.
metadata:
  category: enumeration
  domain: network
---

# Network Enumeration

## Scope first
- Confirm target IP/hostname is in authorized HTB scope.
- Prefer saving all scan output under `recon/`.

## Fast discovery
```bash
mkdir -p recon
nmap -Pn -n -sS --min-rate 1000 -p- -oA recon/alltcp <IP>
```

## Service enumeration
```bash
ports=$(grep -oP '\\d+/open' recon/alltcp.gnmap | cut -d/ -f1 | paste -sd, -)
nmap -Pn -n -sVC -p "$ports" -oA recon/services <IP>
```

## UDP (targeted)
```bash
nmap -Pn -n -sU --top-ports 50 -oA recon/udp50 <IP>
```

## Service follow-ups
- HTTP: `curl -I`, `whatweb`, web-enum.
- SMB: `nxc smb`, `smbclient -L`.
- LDAP: `ldapsearch` base naming contexts.
- DNS: `dig any @<ip> <domain>`.
- SNMP: `snmpwalk -v2c -c public <ip>` (if UDP/161).

## Output
Open ports, service versions, likely attack surface, and next 3-5 actions.
