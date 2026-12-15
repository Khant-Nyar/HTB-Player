---
name: Web Enumeration
description: Web application and API enumeration for HTB targets: surface mapping, auth, and vuln discovery.
metadata:
  category: enumeration
  domain: web
---

# Web Enumeration

## Baseline
```bash
curl -i http://<target>/
whatweb http://<target>/
```
Capture: status, redirects, headers, cookies, server, framework, auth endpoints.

## Content discovery
```bash
ffuf -u http://<target>/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc all -fc 404
ffuf -u http://<target>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -mc 200,204,301,302,307,401,403
```
Check: robots.txt, sitemap.xml, .git, backup files, admin panels, API docs.

## Vhost / subdomain
```bash
ffuf -u http://<ip>/ -H 'Host: FUZZ.target.htb' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <default_size>
```

## Auth & session
- Test default/weak creds only if appropriate.
- Inspect cookies/JWTs, role claims, logout/reset flows.
- Look for IDOR by changing IDs with same session.

## Vulnerability hypotheses
- Input reflected/executed -> XSS/SSTI/command injection.
- DB errors/query params -> SQLi.
- File/path params -> LFI/path traversal.
- URL fetch -> SSRF.
- Upload -> RCE via polyglot/extension mishandling.
- Deserialization markers -> unsafe deserializer.

## Decision tree
- 403 on dirs -> try alternate methods/extensions/bypass headers carefully.
- CMS detected -> targeted module/CVE enum (wpscan/droopescan) with evidence.
- API spec found -> test authz and object-level access.

## Output
Endpoint map, interesting params, confirmed vulns, reproduction requests.
