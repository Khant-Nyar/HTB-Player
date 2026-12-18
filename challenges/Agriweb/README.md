---
type: challenge
platform: Hack The Box
category: "web"
difficulty: "medium"
status: Documents
date_started: 2026-02-01
date_completed: 2026-02-01
tags:
  - htb
  - challenge
---

# Agriweb

## Overview

**Category:** web
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-02-01

> [!note] Challenge Scenario
> "Digital farmlands lie ruined as drones spin out of control and greenhouses overheat; the white-hats must infiltrate the corrupted AgriWeb interface and bring the fields back to life."
>
> Target: http://94.237.120.112:57056

> [!info] Notes
>
> 1. Prototype pollution in JavaScript occurs when user input can modify Object.prototype
> 2. Always sanitize keys in recursive merge/deep copy functions
> 3. The dangerous keys to filter are: `__proto__`, `constructor`, `prototype`
> 4. Some CTF challenges require fixing vulnerabilities rather than exploiting them
> 5. Code editor interfaces can expose full application source for analysis

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Initial Reconnaissance

Accessed the target URL and found an "HTB Editor" - a code editor interface with API access to the application source code.

### API Endpoints Discovered

- `/api/directory` - List files
- `/api/file?path=X` - Read file contents
- `/api/create-file` - Create new files
- `/api/delete` - Delete files
- `/api/restart` - Restart application
- `/api/verify` - Verify if vulnerability is patched

### Application Structure

```
app.js              - Main Express application
routes/auth.js      - Authentication routes
routes/profile.js   - Profile update routes (VULNERABLE)
utils/jwt.js        - JWT token handling
utils/database.js   - SQLite database setup
exploit/solver.py   - Hint file showing the attack
```

### Vulnerability: Prototype Pollution in deepMerge

Found in `routes/profile.js`:

```javascript
function deepMerge(target, source) {
  for (let key in source) {
    if (
      source[key] &&
      typeof source[key] === "object" &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

**Problem:** This function doesn't filter dangerous keys (`__proto__`, `constructor`, `prototype`), allowing prototype pollution.

**Impact:** The JWT token generation in `utils/jwt.js` checks `user.role === 'admin'` to set `isAdmin: true`. By polluting the Object prototype with `isAdmin: true`, any user could bypass admin authentication.

### The Twist - Code Patching Challenge

The `/api/verify` endpoint returned: `"Application vulnerability is not patched."`

This revealed the challenge wasn't about exploiting the vulnerability, but **patching it**!

## Exploitation

### Secure Coding Fix

Always filter these keys in recursive merge functions:

- `__proto__` - Direct prototype access
- `constructor` - Access to constructor.prototype
- `prototype` - Direct prototype property

```javascript
// Safe deepMerge implementation
function deepMerge(target, source) {
  const DANGEROUS_KEYS = ["__proto__", "constructor", "prototype"];

  for (let key in source) {
    if (DANGEROUS_KEYS.includes(key)) continue;

    if (
      source[key] &&
      typeof source[key] === "object" &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

### Step 1: Delete the vulnerable file

```bash
curl -X DELETE "http://94.237.120.112:57056/api/delete" \
  -H "Content-Type: application/json" \
  -d '{"path":"routes/profile.js"}'
```

### Step 2: Create patched version with prototype pollution protection

The fix adds a check to skip dangerous prototype pollution keys:

```javascript
function deepMerge(target, source) {
  for (let key in source) {
    // PATCH: Filter dangerous prototype pollution keys
    if (key === "__proto__" || key === "constructor" || key === "prototype")
      continue;
    if (
      source[key] &&
      typeof source[key] === "object" &&
      !Array.isArray(source[key])
    ) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

### Step 3: Upload the patched file

```bash
curl -X POST "http://94.237.120.112:57056/api/create-file" \
  -H "Content-Type: application/json" \
  -d '{"path":"routes/profile.js","content":"<patched code>"}'
```

### Step 4: Restart the application

```bash
curl -X POST "http://94.237.120.112:57056/api/restart"
```

### Step 5: Verify and get flag

```bash
curl "http://94.237.120.112:57056/api/verify"
# Response: {"flag": "HTB{REDACTED}"}
```

> [!info] Tools Used
>
> - `python3`
> - `curl`
> - `browser_devtools`

## Flag

`HTB{...}`
