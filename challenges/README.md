# Challenges

Workspace for Hack The Box **challenge** investigations. Each solved or in-progress challenge gets its own directory with notes, artifacts, and evidence.

## Start Here

- [[challenges/progress|Challenge progress]] — active challenge inventory, solve status, unsolved targets, and exact next actions for humans and agents.

## Current Snapshot

From `progress.md` (refreshed 2026-12-15 via `htb-mcp-server.list_challenges`):

- **198 active / non-retired challenges**
- **195 solved · 3 unsolved**
- Unsolved: **Pell Mell** (Crypto, Insane), **True Length** (Pwn, Medium), **Treecrypt** (Reversing, Easy)

## Directory Layout

```
challenges/
├── README.md              # this file
├── progress.md            # active challenge index + next actions
└── <Challenge Name>/
    ├── README.md          # investigation notes (template-based)
    ├── evidence/          # command logs, screenshots, captures
    ├── exploit/           # solver / PoC scripts
    └── files/             # downloaded challenge artifacts
```

Per-challenge notes follow the structure in `_templates/challenges/README-template.md`:

- Metadata (category, difficulty, status, dates)
- Objective and scenario
- Triage (file types, endpoints, initial observations)
- Analysis (hypotheses and tests)
- Solution steps and commands
- Flag/answer with confirmation
- Evidence index and lessons learned

## Workflow

1. **Pick a target** from `progress.md` (unsolved first) or from a user request.
2. **Classify** the category (web, crypto, pwn, reverse, forensics, hardware, blockchain, gamepwn, mobile, ML, quantum, OSINT, misc/coding).
3. **Load the matching skill** — e.g. `htb-web-challenges`, `htb-crypto-challenges`, `htb-pwn-challenges`; the `htb-challenges` skill covers triage and routing.
4. **Download and inspect** the challenge files (HTB MCP `download_challenge`), preserving originals under `files/`.
5. **Record evidence as you go** — commands, outputs, and artifacts under the challenge directory.
6. **Verify the flag** against the live instance or the HTB API before recording it.
7. **Update `progress.md`** with the result and the recovery path.

## Conventions

- **Evidence first** — every claim references a command output or artifact.
- **No fabricated flags** — placeholders (`HTB{...}`) are never recorded as answers; only verified values are.
- **Preserve artifacts** — downloaded challenge files are kept under `files/`, solver scripts under `exploit/`, and command logs/screenshots under `evidence/`.
- **Separate fact from inference** — hypotheses are labelled as such until validated.
- **Keep secrets out of git** — tokens, credentials, and session artifacts are never committed.

## Related Skills

- `htb-challenges` — triage and routing for any HTB challenge
- `htb-writeup` — produce the final Obsidian-compatible writeup
- `evidence-management` — capture and organize evidence
- Category skills: `htb-web-challenges`, `htb-crypto-challenges`, `htb-pwn-challenges`, `htb-reverse-challenges`, `htb-forensics-challenges`, `htb-hardware-challenges`, `htb-blockchain-challenges`, `htb-gamepwn-challenges`, `htb-mobile-challenges`, `htb-ml-challenges`, `htb-quantum-challenges`, `htb-osint-challenges`, `htb-misc-challenges`
