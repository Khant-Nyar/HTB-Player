# HTB-Player

**A modular, AI-assisted cybersecurity workspace for Hack The Box challenges, machines, and hands-on penetration testing.**

HTB-Player pairs OpenCode agents and skills with a Kali Linux toolchain, a Hack The Box MCP server, and Obsidian-compatible documentation so that investigations are reproducible, evidence-driven, and reusable.

---

## Highlights

- **Orchestrated AI agents** — a central `HTB-Specialist` coordinates classification, planning, delegation, validation, and reporting across 15 specialist agents (recon, web, AD, crypto, pwn, reverse engineering, forensics, etc.).
- **34 reusable skills** — task-focused playbooks for HTB machines and 13 challenge categories (web, crypto, pwn, reverse, forensics, hardware, blockchain, gamepwn, mobile, ML, quantum, OSINT, misc).
- **HTB platform MCP server** — programmatic access to challenges, machines, Sherlocks, downloads, and flag submission without leaving the workspace.
- **Evidence-first workflow** — every claim is tied to command output and artifacts; findings, hypotheses, and confirmed results are kept separate.
- **Structured knowledge base** — validated techniques are promoted to `.agents/knowledge/` so they can be reused across investigations.
- **Obsidian-compatible notes** — investigation notes, templates, and writeups live alongside their artifacts.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                           HTB-Player                                 │
│                                                                      │
│  User request                                                        │
│       │                                                              │
│       ▼                                                              │
│  HTB-Specialist (main orchestrator)                                  │
│       │  classifies target: Challenge · Machine · Sherlock · Pro Lab │
│       │                                                              │
│       ├──► HTB-Challenge-Specialist ──► category specialists         │
│       ├──► HTB-Machine-Specialist ────► recon / web / OS / AD        │
│       └──► Evidence-Specialist ───────► writeups & validation        │
│                                                                      │
│  Skills (.opencode/skills)   Knowledge (.agents/knowledge)           │
│  MCP (HTB API)               Kali Linux toolchain                    │
│  Workspaces (challenges/, machines/)                                 │
└──────────────────────────────────────────────────────────────────────┘
```

- **Agents** live in `.opencode/agents/` and define responsibilities, delegation rules, and expertise.
- **Skills** live in `.opencode/skills/<skill>/SKILL.md` and are loaded on demand by agents.
- **Knowledge** lives in `.agents/knowledge/` and holds reusable, domain-organized methodology references.
- **MCP server** lives in `.opencode/mcps/htb-mcp-server/` and exposes HTB platform operations (list/start/download/submit) as MCP tools.
- **Workspaces** (`challenges/`, `machines/`) hold per-target notes, evidence, and solver scripts.

---

## Repository Layout

| Path | Purpose |
|:---|:---|
| `.opencode/agents/` | Agent definitions (main orchestrator and specialists) |
| `.opencode/skills/` | Skill playbooks (frontmatter + methodology) |
| `.opencode/mcps/` | MCP integration and the Go-based HTB MCP server |
| `.opencode/opencode.jsonc` | OpenCode configuration (default agent, providers, MCP wiring) |
| `.opencode/launch.sh` | Launcher that loads `.env` before starting OpenCode |
| `.agents/knowledge/` | Reusable cybersecurity knowledge and architecture docs |
| `challenges/` | Per-challenge notes, progress tracker, and artifacts |
| `machines/` | Per-machine notes, progress tracker, and artifacts |
| `_templates/` | Challenge and machine note templates |
| `.devcontainer/` | Kali workstation Dev Container definition |
| `AGENTS.md` | Workspace conventions for humans and agents |
| `.env.example` | Template for required environment variables |

---

## Getting Started

### Prerequisites

- [OpenCode](https://opencode.ai)
- A Kali Linux environment (native, VM, or the bundled Dev Container)
- An HTB account with an API token (`https://app.hackthebox.com/profile/settings`)
- Optional: Obsidian for browsing notes and the knowledge base

### Setup

```bash
git clone git@github.com:Khant-Nyar/HTB-Player.git
cd HTB-Player

# Configure local secrets (never commit .env)
cp .env.example .env
# Edit .env and set at least:
#   HTB_TOKEN=<your HTB API token>
#   OMLX_API_KEY=<local model provider key>
```

### Run

```bash
# Starts OpenCode with .env exported and the workspace as the root
./.opencode/launch.sh
```

The default agent is `HTB-Specialist` (`.opencode/opencode.jsonc`). The bundled HTB MCP server is wired in the same configuration and reads `HTB_TOKEN` from the environment.

### Dev Container

Open the repository in a Dev Container (`.devcontainer/`) to get the Kali workstation toolchain without configuring a local environment.

---

## Agents

| Agent | Responsibility |
|:---|:---|
| `HTB-Specialist` | Main orchestrator: classify, plan, delegate, validate, report |
| `HTB-Challenge-Specialist` | Classifies CTF challenges and routes to category specialists |
| `HTB-Machine-Specialist` | Plans the full machine attack path from recon to privesc |
| `Recon-Specialist` | Scoped network and service enumeration |
| `Web-Specialist` | Web application and API security testing |
| `Linux-Specialist` | Linux foothold, enumeration, and credential hunting |
| `Windows-Specialist` | Windows enumeration, tokens, and privilege escalation |
| `AD-Specialist` | Active Directory enumeration and attack paths |
| `Crypto-Specialist` | Cryptographic analysis and recovery |
| `Pwn-Specialist` | Binary exploitation (BOF, ROP, heap, format strings) |
| `Reverse-Engineering-Specialist` | Binary, bytecode, and firmware analysis |
| `Forensics-Specialist` | Disk, memory, PCAP, logs, and stego artifacts |
| `Exploit-Developer` | Safe, reproducible PoC and exploit development |
| `Privilege-Escalation-Specialist` | Linux and Windows privilege escalation paths |
| `Pivoting-Specialist` | Tunneling, port forwarding, and internal pivoting |
| `Evidence-Specialist` | Evidence preservation, validation, and writeups |

---

## Skills

**Core workflows**
- `htb-challenges`, `htb-machines`, `htb-writeup`, `evidence-management`, `exploit-development`

**Challenge categories**
- `htb-web-challenges`, `htb-crypto-challenges`, `htb-pwn-challenges`, `htb-reverse-challenges`, `htb-forensics-challenges`, `htb-osint-challenges`, `htb-hardware-challenges`, `htb-blockchain-challenges`, `htb-gamepwn-challenges`, `htb-mobile-challenges`, `htb-ml-challenges`, `htb-quantum-challenges`, `htb-misc-challenges`

**Enumeration and tooling**
- `nmap`, `network-enum`, `web-enum`, `linux-enum`, `windows-enum`, `ad-enum`, `privilege-escalation`, `network-pivoting`
- `burp-suite`, `ffuf`, `ghidra`, `pwntools`, `impacket`, `netexec`, `bloodhound`, `certipy`

Each skill is self-contained: it contains the methodology, concrete commands, payloads/formulas, validation criteria, and pitfalls needed to apply it without external references.

---

## Knowledge Base

Reusable technique documentation is maintained under `.agents/knowledge/`:

- `architecture.md` — how agents, skills, and MCP fit together
- `agent-skill-mapping.md` — which agents load which skills
- `mcp-agent-mapping.md` — MCP tool coverage per agent
- `workflow-decision-trees.md` — routing logic for target types
- Domain folders for `linux/`, `windows/`, `active-directory/`, `web/`, `networking/`, `exploitation/`, `privilege-escalation/`, `tools/`

Only validated, reusable techniques belong in the knowledge base; target-specific artifacts stay under `challenges/` or `machines/`.

---

## Working with the Workspace

1. **State your goal** — e.g., "solve the HTB challenge *Foo*" or "pwn the HTB machine *Bar*".
2. **The orchestrator classifies and plans** — confirms scope and target type, then delegates.
3. **Specialists investigate in parallel where independent** — each returns findings with evidence, commands, artifacts, and confidence.
4. **The orchestrator validates** — reproduces key claims, checks flag format, separates fact from inference.
5. **Evidence-Specialist documents** — writes reproducible notes using `_templates/`.

Investigation notes live at `challenges/<Challenge Name>/README.md` and `machines/<Machine Name>/README.md`; progress trackers live in `challenges/progress.md` and `machines/progress.md`.

---

## Scope and Safety

- **Authorized targets only.** Use this workspace exclusively against Hack The Box environments or targets you have explicit written authorization to test.
- **Never commit secrets.** `.env`, tokens, keys, and session artifacts are ignored by git; keep them out of notes and reports.
- **No fabrication.** Findings, credentials, and flags must be backed by reproducible evidence.
- **Respect the platform.** Follow HTB terms of service and avoid destructive actions outside your authorized scope.

---

## Contributing

- Agent definitions belong in `.opencode/agents/`; skills belong in `.opencode/skills/<name>/SKILL.md` with YAML frontmatter (`name`, `description`, `metadata.category`, `metadata.triggers`).
- Keep skills focused, concrete, and self-contained; put long-form references in companion files rather than bloating `SKILL.md`.
- Promote validated, reusable techniques into `.agents/knowledge/` and keep target-specific notes in the respective workspace.
- Never commit `.env`, credentials, or secrets.

See `AGENTS.md` for the full set of workspace conventions.
