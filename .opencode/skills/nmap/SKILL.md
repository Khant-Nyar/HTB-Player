---
name: Nmap
description: Practical Nmap usage for HTB recon: discovery, service scans, NSE, and output management.
metadata:
  category: tool
---

# Nmap

## Standard pattern
```bash
mkdir -p recon
nmap -Pn -n -sS --min-rate 1000 -p- -oA recon/alltcp <IP>
ports=$(grep -oP '\\d+/open' recon/alltcp.gnmap | cut -d/ -f1 | paste -sd, -)
nmap -Pn -n -sVC -p "$ports" -oA recon/services <IP>
```

## Useful options
- `-Pn` skip host discovery (common in HTB VPN).
- `-n` no DNS.
- `-sV` versions, `-sC` default scripts.
- `-sU --top-ports N` UDP.
- `-oA` save all formats.

## Targeted NSE
```bash
nmap -Pn -p 445 --script smb-enum-shares,smb-enum-users <IP>
nmap -Pn -p 80 --script http-enum,http-title <IP>
```

## Pitfalls
- Full UDP is slow; start with top ports.
- Re-scan only changed scope/ports.
- Use `--min-rate` cautiously on unstable links.

## Expected output
Open ports, services, versions, script findings, saved evidence files.
