---
name: HTB Web Challenges
description: Solve HTB web challenges (client-side info leak, UPnP/SOAP, Next.js regex/multiline + array-param bypass, Twig SSTI filter bypass, Flask upload traversal/import side effects, React2Shell, Fastify type confusion/XPath, XSS-to-bot, race/cache) with source-first triage.
metadata:
  category: htb
  triggers: web challenge, nextjs, flask, twig, ssti, soap, upnp, xpath, react, xss, ssrf, lfi, htb web
---

# HTB Web Challenges

## When to use
Use when a web challenge provides a URL, source tree, or API. For engaged/authenticated web testing, also load `web-enum`, `burp-suite`, `ffuf`.

## Triage
```bash
curl -i http://target/
curl -s http://target/robots.txt
# if source provided:
find src -type f | head -60
grep -rnE 'eval|exec|system|render|readFile|child_process|includes|test\(|createTemplate' src/
```
Stack fingerprint: Next.js (App Router/pages), Flask/Werkzeug, Symfony/Twig, Fastify/Fastify-Next, React/React2Shell. Map endpoints, params, auth, upload.

## Technique map

| Evidence | Technique |
|---|---|
| Client JS fetches game/config API | Inspect `/api/options` etc. for hidden `secret` command leaked to client (`Flag Command`) |
| UPnP/IGD `rootDesc.xml` | Enumerate SOAP actions; call `GetPassword`/`GetUserName`; use password as header for diagnostic service; inject `TargetHost` command (`Plug & Pray`) |
| Next.js API `/api/*` with regex check | Multiline regex `/^[0-9]+$/m` bypassed with array param containing newline; `Array.prototype.includes` checks elements not substrings; `slice(0,N)` truncates `.png` suffix (`NextPath`) |
| `createTemplate`/user input in template | SSTI; probe `{{7*7}}`; read version; bypass PHP `disable_functions` with Twig `|map("file_put_contents")` + `.htaccess` + CGI (`JerryTok`) |
| Flask upload + `os.path.join` | Filename path traversal `../`; bypass weak extension blacklist; same-request import side effect (`olefile.so` on `sys.path` -> Pillow plugin) (`Resizer`) |
| React2Shell (CVE-2025-55182) | Multipart Flight payload to RSC endpoint; read `/app/flag.txt` (`ReactOOPS`) |
| Fastify query parsing | Duplicate query params -> type confusion (array vs string); XPath/SQLi via param (`TreaPortal`) |
| Express/Next query param injection | Parameter pollution / array coercion; bypass `includes`/regex |
| Reflected/stored input in bot page | XSS with nonce reuse -> force bot report -> referrer leak via policy + meta refresh (`Nomad Notes`) |
| Race / cache conditions | Bot + cache race; synchronize state transitions (`SocratesPanel`) |
| Path traversal / LFI | Read source/config; check wrappers; filter then char-by-char (`NextPath`) |
| Prototype pollution | Inspect merge/assign of JSON/user input; verify sink |
| open redirect / SSRF | Trace URL fetch params; confirm with OOB/response difference |

## Workflow
1. **Map** endpoints/params/tech (curl, ffuf, source review).
2. **Read source** if present; identify the unique sink and validation chain.
3. **Craft minimal payload**; send raw (`curl`/Burp) and capture request/response evidence.
4. **Chain** if needed (leak -> auth -> sink -> flag).
5. **Validate** flag from response; save solver/requests under `exploit/`.

## Pitfalls
- Regex `m` flag changes `^`/`$` to line boundaries; arrays coerce differently in JS.
- `.htacess` typo vs `.htaccess`; `AllowOverride` must be enabled in target.
- Twig callable filters are version-specific; test with a harmless `{{7*7}}` / version probe first.
- Uploaded file execution may be triggered in the same request (`Image.open` -> plugin import).
- Race conditions and bot/XSS chains need timing and a reachable callback/collector; verify leak path.
- Don't report client-side-only "secrets" unless they unlock a real flow.

## Output
Endpoint, vuln class, request/payload, evidence, flag (confirmed), confidence.

## Cross-links
`web-enum`, `burp-suite`, `ffuf`, `htb-crypto-challenges` (cookies/signing), `evidence-management`.
