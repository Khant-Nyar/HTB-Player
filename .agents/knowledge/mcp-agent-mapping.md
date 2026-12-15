# MCP-to-Agent Mapping

## Configured MCP servers (from `.opencode/opencode.jsonc`)

| MCP Server | Type | Command / Endpoint | Status | Notes |
|---|---|---|---|---|
| `htb-mcp-server` | local (stdio) | `/bin/sh -c "set -a; [ -f ./.env ] && . ./.env; exec ./.opencode/mcps/htb-mcp-server/htb-mcp-server"` | Configured (not live-tested in this audit) | Loads `.env` then launches local Go binary. Requires `HTB_TOKEN` for API-backed tools. |

## HTB MCP tool inventory (from source/README)

Source inspected: `.opencode/mcps/htb-mcp-server/internal/tools/registry.go` and README. Actual tool names below.

| Tool | Purpose | Primary agents | Secondary agents |
|---|---|---|---|
| `list_challenges` | List/search challenges with filters | HTB-Specialist, HTB-Challenge-Specialist | Evidence-Specialist |
| `get_challenge_info` | Challenge details/metadata | HTB-Challenge-Specialist | HTB-Specialist |
| `start_challenge` | Start challenge | HTB-Challenge-Specialist | HTB-Specialist |
| `spawn_challenge_container` | Spawn challenge Docker/container, get endpoint | HTB-Challenge-Specialist | Web-Specialist/Pwn-Specialist (as needed) |
| `stop_challenge_container` | Stop challenge container | HTB-Challenge-Specialist | HTB-Specialist |
| `download_challenge` | Get challenge download URL | HTB-Challenge-Specialist | Forensics/Crypto/Rev/Pwn specialists |
| `submit_challenge_flag` | Submit challenge flag | HTB-Specialist | HTB-Challenge-Specialist |
| `list_machines` | List active/retired machines | HTB-Specialist, HTB-Machine-Specialist | Evidence-Specialist |
| `get_machine_info` | Machine details/profile | HTB-Machine-Specialist | HTB-Specialist |
| `start_machine` | Start machine | HTB-Machine-Specialist | HTB-Specialist |
| `reset_machine` | Reset machine | HTB-Machine-Specialist | HTB-Specialist |
| `stop_machine` | Stop machine | HTB-Machine-Specialist | HTB-Specialist |
| `get_machine_ip` | Get active machine IP | HTB-Machine-Specialist, Recon-Specialist | HTB-Specialist |
| `submit_user_flag` | Submit user flag | HTB-Specialist | HTB-Machine-Specialist |
| `submit_root_flag` | Submit root flag | HTB-Specialist | HTB-Machine-Specialist |
| `list_sherlocks` | List Sherlock cases | HTB-Specialist, Forensics-Specialist | Evidence-Specialist |
| `list_sherlock_categories` | Sherlock categories | Forensics-Specialist | HTB-Specialist |
| `get_sherlock_info` | Sherlock details | Forensics-Specialist | HTB-Specialist |
| `get_sherlock_play` | Sherlock play/scenario info | Forensics-Specialist | HTB-Specialist |
| `get_sherlock_tasks` | Sherlock tasks/questions | Forensics-Specialist | HTB-Specialist |
| `get_sherlock_progress` | Sherlock progress | Forensics-Specialist | HTB-Specialist |
| `submit_sherlock_flag` | Submit Sherlock task answer | HTB-Specialist | Forensics-Specialist |
| `download_sherlock` | Sherlock evidence download URL | Forensics-Specialist | Evidence-Specialist |
| `spawn_sherlock_vm` | Spawn Sherlock VM (if supported) | Forensics-Specialist | HTB-Specialist |
| `get_active_virtual_machine` | Active VM info | HTB-Specialist | Forensics/Machine specialists |
| `get_user_profile` | HTB user profile | HTB-Specialist | Evidence-Specialist |
| `get_user_progress` | User progress/solves | HTB-Specialist | Evidence-Specialist |
| `search_content` | Search HTB content | HTB-Specialist | Challenge/Machine specialists |
| `get_server_status` | MCP server health/status | HTB-Specialist | All (diagnostics) |
| `get_vpn_status` | VPN connection status | HTB-Specialist, HTB-Machine-Specialist | Recon-Specialist |
| `get_active_resources` | Active machines/containers | HTB-Specialist | Machine/Challenge specialists |
| `list_challenge_categories` | Challenge categories | HTB-Challenge-Specialist | HTB-Specialist |
| `get_recommended` | Recommended targets | HTB-Specialist | - |

## Agent MCP usage rules
- **HTB-Specialist**: may use HTB MCP for platform coordination (start/stop/status/submit) after validation.
- **HTB-Challenge-Specialist**: use HTB MCP for challenge lifecycle (list/info/start/spawn/download/submit coordination).
- **HTB-Machine-Specialist**: use HTB MCP for machine lifecycle (list/info/start/reset/stop/ip/submit coordination).
- **Recon/Web/Linux/Windows/AD/Crypto/Pwn/Rev/Forensics/Exploit/Pivot/PrivEsc**: prefer local Kali tools/shell for technical investigation; use HTB MCP only when platform metadata/lifecycle is needed.
- **Evidence-Specialist**: uses MCP outputs as evidence only when captured with command/context.

## Fallbacks
- If HTB MCP unavailable: use HTB web UI/API manually (user action) and continue with local notes.
- If MCP tool schema differs at runtime: inspect actual schema before calling; do not guess arguments.
- For network pentesting actions (nmap/ffuf/bloodhound/etc.), use local Kali terminal/tools; HTB MCP does not perform scanning/exploitation.

## Verification status
- Binary present: `.opencode/mcps/htb-mcp-server/htb-mcp-server` (executable).
- Config syntax: valid JSONC after update (parsed).
- Runtime tool handshake: **not executed** here (no live HTB token/session validation performed).
- Go tests: not run (no `go` toolchain checked/installed in this environment during audit).
