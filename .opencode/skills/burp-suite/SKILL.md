---
name: Burp Suite
description: Burp Suite workflow for web testing in HTB: proxying, repeater, intruder alternatives, and evidence capture.
metadata:
  category: tool
---

# Burp Suite

## When to use
For manual web testing where request control, replay, and inspection matter.

## Setup
- Set browser proxy to Burp listener (default 127.0.0.1:8080).
- Import Burp CA for HTTPS.
- Define target scope to HTB host only.

## Workflow
1. **Proxy/History**: capture baseline traffic and map endpoints.
2. **Repeater**: iterate on suspicious params/headers/auth.
3. **Decoder/Comparer**: inspect tokens/encodings/diffs.
4. **Intruder (careful)**: targeted fuzzing only; prefer ffuf for large wordlists.

## What to capture
- Request/response pairs proving vuln.
- Payload, parameter, and impact.
- Screenshots or saved Burp item exports in evidence.

## Common test cases
- IDOR: swap object IDs.
- SQLi/SSTI: probe with minimal payloads and observe behavior.
- Auth/session: cookie flags, JWT claims, CSRF, logout.
- File upload: content-type/extension/magic-byte handling.

## Output
Reproducible HTTP evidence and affected endpoints.
