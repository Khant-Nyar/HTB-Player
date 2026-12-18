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
grep -rnE 'eval|exec|system|render|readFile|child_process|includes|test\(|createTemplate|execSync|require\(' src/
```
Stack fingerprint: Next.js (App Router/pages), Flask/Werkzeug, Symfony/Twig, Fastify/Fastify-Next, React/React2Shell. Map endpoints, params, auth, upload.

## Technique map

| Evidence | Technique |
|---|---|
| Client JS fetches game/config API | Inspect `/api/options` etc. for hidden `secret`/`command` fields leaked to the client; the "win" command may be shipped in JS |
| UPnP/IGD `rootDesc.xml` | Enumerate SOAP actions from the device description; call `GetPassword`/`GetUserName`; use the password as a header for a diagnostic service; inject `TargetHost` as command injection |
| Next.js API `/api/*` with regex check | Multiline regex `/^[0-9]+$/m` bypassed with an array query param containing newline; `Array.prototype.includes` checks elements not substrings; `slice(0,N)` truncates a `.png` suffix (use repeated `id` param to iterate/pick) |
| `createTemplate`/user input in template | SSTI; probe `{{7*7}}`; read engine version; bypass PHP `disable_functions` with Twig `|map("file_put_contents")` + `.htaccess` + CGI script; chain `map("chmod")` before requesting the CGI |
| Flask upload + `os.path.join` | Filename path traversal `../`; bypass weak extension blacklist; same-request import side effect (`olefile.so` on `sys.path` -> Pillow plugin import) |
| React2Shell (CVE-2025-55182) | Multipart Flight payload to the RSC endpoint with `name=1` and value `"$@0"`; read `/app/flag.txt` via response |
| Fastify query parsing | Duplicate query params -> type confusion (array vs string); XPath/SQLi via param; bypass `includes`/`typeof` checks with array coercion |
| Express/Next query param injection | Parameter pollution / array coercion; bypass `includes`/regex with repeated params |
| Reflected/stored input in bot page | XSS with nonce reuse -> force bot report -> referrer leak via injected policy + meta refresh; collector captures the Referer URL |
| Race / cache conditions | Bot + cache race; synchronize state transitions; retry the winning request |
| Path traversal / LFI | Read source/config; check wrappers (`php://filter`, `/proc/self/environ`); encode `../` variants; filter then char-by-char |
| Prototype pollution | Inspect merge/assign of JSON/user input; verify sink (`child_process`/EJS render) |
| open redirect / SSRF | Trace URL fetch params; confirm with OOB/response difference |

## Workflow
1. **Map** endpoints/params/tech (curl, ffuf, source review).
2. **Read source** if present; identify the unique sink and validation chain.
3. **Craft minimal payload**; send raw (`curl`/Burp) and capture request/response evidence.
4. **Chain** if needed (leak -> auth -> sink -> flag).
5. **Validate** flag from response; save solver/requests under `exploit/`.

## Useful commands

```bash
# Twig SSTI probe
curl -s -X POST http://target/ -H 'Content-Type: application/json' \
  -d '{"location":"{{7*7}}"}'          # -> "49" reveals SSTI
# Next.js array param bypass with newline
curl -s 'http://target/api/path?id=1%0A&id=payload.png'
# React2Shell proof
curl -s -X POST 'http://target/' -H 'Content-Type: multipart/form-data; boundary=X' \
  --data-binary $'--X\r\nContent-Disposition: form-data; name="1"\r\n\r\n"$@0"\r\n--X--\r\n'
```

## Pitfalls
- Regex `m` flag changes `^`/`$` to line boundaries; arrays coerce differently in JS.
- `.htacess` typo vs `.htaccess`; `AllowOverride` must be enabled in target.
- Twig callable filters are version-specific; test with a harmless `{{7*7}}` / version probe first.
- Uploaded file execution may be triggered in the same request (`Image.open` -> plugin import).
- Race conditions and bot/XSS chains need timing and a reachable callback/collector; verify leak path.
- Don't report client-side-only "secrets" unless they unlock a real flow.
- Next.js caches/route handlers may normalize query arrays differently across versions; verify with raw requests.

## Output
Endpoint, vuln class, request/payload, evidence, flag (confirmed), confidence.

## Cross-links
`web-enum`, `burp-suite`, `ffuf`, `htb-crypto-challenges` (cookies/signing), `evidence-management`.
