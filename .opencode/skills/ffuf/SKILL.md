---
name: ffuf
description: ffuf usage for directory, vhost, and parameter fuzzing in HTB web enumeration.
metadata:
  category: tool
---

# ffuf

## Directory fuzzing
```bash
ffuf -u http://<host>/FUZZ -w /usr/share/wordlists/dirb/common.txt -ic -c
```

## Vhost fuzzing
```bash
ffuf -u http://<ip>/ -H 'Host: FUZZ.target.htb' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <baseline_size>
```

## Parameter fuzzing
```bash
ffuf -u 'http://<host>/page?FUZZ=test' -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -fs <baseline>
```

## Tips
- Use `-fs/-fc/-fw` to filter noise.
- Save output with `-o recon/ffuf.json -of json`.
- Rate-limit if target unstable: `-rate`.

## Output
Discovered endpoints/vhosts/params with status/size evidence.
