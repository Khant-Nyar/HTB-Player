# Machine Workflow Reference

## Nmap baseline
```bash
mkdir -p recon
nmap -Pn -sS --min-rate 1000 -p- -oA recon/alltcp <IP>
nmap -Pn -sVC -p <ports> -oA recon/services <IP>
nmap -Pn -sU --top-ports 50 -oA recon/topudp <IP>
```

## Web branch
- Fingerprint: `curl -i`, `whatweb`.
- Content: `ffuf` dirs/files; check robots, sitemap, JS, API.
- Vhosts: `ffuf -H 'Host: FUZZ.domain.htb' ...` filter by size.
- Auth: default creds (only targeted), session behavior, reset flows.
- Vulns: LFI/SQLi/SSTI/SSRF/upload/command injection/IDOR.

## SMB/AD branch
```bash
nxc smb <IP> -u '' -p '' --shares
nxc smb <IP> -u users.txt -p users.txt --no-bruteforce
enum4linux-ng -A <IP>
```
- If domain: collect BloodHound, check Kerberoast/AS-REP roast, AD CS.

## Linux privesc checklist
- sudo -l, SUID, capabilities, cron, writable services/scripts, NFS, docker/lxd, creds in configs, kernel only with strong evidence.

## Windows privesc checklist
- whoami /all privileges, service perms, unquoted paths, AlwaysInstallElevated, scheduled tasks, stored creds, Potato candidates.

## Evidence minimum
- nmap outputs, key enum outputs, exploit request/PoC, shell id, flag proof path+hash/time.
