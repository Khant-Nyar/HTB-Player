# AGENTS.md

## Repo purpose / layout
- This is an HTB note-taking workspace (no application code, no build/test/lint toolchain).
- Top-level content dirs: `machines/`, `challenges/`, `_templates/` (currently empty). Keep notes/artifacts organized under these.
- Obsidian vault config lives in `.obsidian/` (plugins include Templater, paste-image-rename, local-images-plus, better-export-pdf). Treat `.obsidian/` as user workspace config; don't churn it unless requested.

## OpenCode config
- Repo-local OpenCode config: `.opencode/opencode.jsonc`.
  - `default_agent`: `HTB-Player`.
  - `watcher.ignore`: `**/evidence/**`, `**/recon/**`, `**/analysis/**`, `**/flags.local` (do not assume these paths are indexed/watched).
  - `mcp.servers.htb` is present but commented out/placeholder.
- `.opencode/agents/`, `.opencode/skills/`, `.opencode/mcps/` exist but are empty.
- `.opencode/opencode.jsonc` currently contains a local provider (`omlx`, `http://127.0.0.1:18000/v1`) config including an `apiKey`; do not copy or expose secrets from config files.

## Dev container
- Devcontainer files are under a nonstandard directory name: `. devcontainer/` (leading space). This is easy to miss with normal globbing; quote the path when referencing it.
- `. devcontainer/Dockerfile` is based on `kalilinux/kali-rolling:latest` (skeleton; sets `KALI_*`/install args and env). `. devcontainer/devcontainer.json` only sets `"name": "Kali Workstation"`.

## Working conventions
- No README, CI, package manifests, or runnable project commands were found. Do not invent build/test commands.
- There is no `.git` repo in this workspace; avoid git operations unless the user asks and confirms context.
- Preserve user-authored notes; prefer adding/updating targeted markdown files over broad restructures.
