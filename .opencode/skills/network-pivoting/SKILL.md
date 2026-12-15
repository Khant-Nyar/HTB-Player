---
name: Network Pivoting
description: Pivoting and tunneling workflow for reaching internal HTB network services.
metadata:
  category: exploitation
---

# Network Pivoting

## When to use
When foothold host can reach internal networks/services not directly reachable from attacker.

## Discovery
```bash
ip a; ip r; cat /etc/resolv.conf 2>/dev/null
arp -a 2>/dev/null; ss -tulpn 2>/dev/null
```
Windows:
```powershell
ipconfig /all
route print
arp -a
netstat -ano
```

## Choose tunnel
- **SSH available**: local `-L`, remote `-R`, dynamic SOCKS `-D`.
- **No SSH but HTTP egress**: chisel.
- **Need transparent routing**: ligolo-ng (if available).
- **Simple port relay**: socat.

## Examples
```bash
# Local forward: access internal 10.10.10.5:80 on localhost:8080
ssh -L 8080:10.10.10.5:80 user@pivot

# Dynamic SOCKS
ssh -D 1080 user@pivot
# then proxychains nmap -sT -Pn -p 80,445 10.10.10.5
```

## Validation
- Confirm listener/tunnel is up.
- Prove connectivity with targeted request (`curl`, `nc`, `nmap -sT -p`).
- Enumerate only newly reachable authorized targets.

## Documentation
Record: pivot host, source iface, target subnet/host, tunnel type, local/remote ports, cleanup command.
