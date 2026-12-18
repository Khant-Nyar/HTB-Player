---
name: HTB OSINT Challenges
description: Solve HTB OSINT challenges by collecting verifiable public evidence across social platforms, WHOIS/DNS, email/username pivots, and submitting answers through the challenge API.
metadata:
  category: htb
  triggers: osint challenge, whois, social media investigation, username, email pivot, public records, htb osint
---

# HTB OSINT Challenges

## When to use
Use when the challenge asks to identify a person/domain/account from public information or answer a multi-question investigation.

## Intake
- Confirm the target identity/username/domain given and the exact questions/answer format.
- Check whether an API endpoint is provided for submitting answers (e.g. a web terminal/quiz API).

## Technique map

| Evidence | Pivot |
|---|---|
| Username/handle | Cross-platform search (same handle), profile metadata, linked accounts; check archived snapshots |
| Email address | Breach/account existence checks (authorized public), domain MX/WHOIS, gravatar |
| Domain | WHOIS registrar/registrant/dates/nameservers, DNS records (A/MX/TXT/SPF) |
| Social profile | Handle, bio, location, timeline posts, photo/header attribution |
| Person name | Cross-reference with domain/email/username, real-world records |
| Multi-part investigation | Build a graph: account -> email -> domain -> person; answer each sub-question with evidence |

## Workflow
1. Collect seed identifiers from prompt.
2. Enumerate linked public records; keep source URLs/timestamps.
3. Cross-validate facts across at least two independent sources.
4. Answer questions via the provided API/UI; capture responses.
5. Record exact answers and flag if returned.

## Useful commands

```bash
whois example.com | grep -Ei 'registrar|created|expir|name server|registrant'
dig example.com MX +short; dig example.com TXT +short
curl -s "https://web.archive.org/cdx/search/cdx?url=example.com*&output=json&limit=50"
```

## Pitfalls
- Do not impersonate/login to private accounts; only public data.
- Account name collisions (same handle, different people) — verify with linked evidence.
- WHOIS date format/registrar names must match exact expected answer strings.
- Case/format mismatches in submitted answers (many checks are exact-match, case-sensitive).
- Several challenges require all sub-answers correct before flag is released.
- Store the source URL + capture time for every claim — answers are graded on exact values.

## Output
Evidence chain (URLs, records), answers submitted, verification response, flag if confirmed, confidence.

## Cross-links
`evidence-management`, `htb-forensics-challenges`, `htb-web-challenges`.
