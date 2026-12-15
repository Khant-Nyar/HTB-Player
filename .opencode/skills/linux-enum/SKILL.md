---
name: Linux Enumeration
description: Systematic Linux post-access enumeration for HTB foothold and privilege escalation.
metadata:
  category: enumeration
  os: linux
---

# Linux Enumeration

## When to use
After gaining shell/SSH access to a Linux host, or when analyzing a Linux foothold.

## Safety
- Read-only first; avoid modifying system files.
- Record commands and outputs.

## Quick triage
```bash
whoami; id; hostname; uname -a; cat /etc/os-release 2>/dev/null
ip a; ip r; ss -tulpn 2>/dev/null
env | sed -n '1,120p'
sudo -l 2>/dev/null
```

## Users & access
```bash
cat /etc/passwd; cat /etc/group
ls -la /home /root /opt /var/www /srv /var/backups 2>/dev/null
find / -name id_rsa -o -name authorized_keys 2>/dev/null
history 2>/dev/null; cat ~/.bash_history 2>/dev/null
```

## Processes/services
```bash
ps auxww
systemctl list-units --type=service --state=running 2>/dev/null
crontab -l 2>/dev/null; ls -la /etc/cron* /var/spool/cron 2>/dev/null
```

## Privilege escalation surface
```bash
find / -perm -4000 -type f 2>/dev/null
find / -perm -2000 -type f 2>/dev/null
getcap -r / 2>/dev/null
find / -writable -type d 2>/dev/null | head
```

## Credential hunting
- Configs: web apps, `.env`, DB configs, service units.
- Files: backups, scripts, notes, git repos (`.git`), password files.
```bash
grep -RIn "password\|PASS\|SECRET\|TOKEN" /var/www /opt /home 2>/dev/null | head
```

## Decision tree
- `sudo -l` shows command -> check GTFOBins / file write / env abuse.
- SUID uncommon binary -> inspect version/behavior/strings.
- Capabilities (setcap) -> `cap_setuid`, `cap_dac_read_search` paths.
- Writable cron/systemd script -> inject controlled command (authorized target only).
- Internal ports -> pivot/tunnel.

## Output
- Current context, interesting files, creds, privesc candidates (with evidence).
