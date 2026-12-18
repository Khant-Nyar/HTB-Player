# Agent-to-Skill Mapping

This document maps each agent to the skills it should load for HTB work. Agents must load only relevant skills.

## Main Orchestrator

### HTB-Specialist
- `htb-challenges` — classify/route challenge workflows
- `htb-machines` — classify/route machine workflows
- `evidence-management` — enforce evidence standards across agents
- `htb-writeup` — final report structure and Obsidian formatting
- `network-enum` (awareness only when scoping recon)

## Core Coordinators

### HTB-Challenge-Specialist
- `htb-challenges`
- `htb-web-challenges` (web challenges)
- `htb-crypto-challenges` / `htb-quantum-challenges` (crypto/quantum)
- `htb-pwn-challenges` (binary exploitation)
- `htb-reverse-challenges` (reversing)
- `htb-forensics-challenges` (PCAP/memory/disk)
- `htb-hardware-challenges` (logic/PCB/firmware)
- `htb-blockchain-challenges` (Solidity/RPC)
- `htb-gamepwn-challenges` / `htb-mobile-challenges` / `htb-ml-challenges` / `htb-osint-challenges` / `htb-misc-challenges`
- `web-enum` (web challenges)
- `exploit-development` (PoC validation)
- `evidence-management`
- Load only the category skill matching the artifact evidence.

### HTB-Machine-Specialist
- `htb-machines`
- `network-enum`
- `linux-enum`
- `windows-enum`
- `ad-enum`
- `privilege-escalation`
- `evidence-management`

## Technical Specialists

### Recon-Specialist
- `network-enum`
- `nmap`
- `evidence-management`

### Web-Specialist
- `web-enum`
- `burp-suite`
- `ffuf`
- `exploit-development` (when confirming exploit)
- `evidence-management`

### Linux-Specialist
- `linux-enum`
- `privilege-escalation`
- `evidence-management`

### Windows-Specialist
- `windows-enum`
- `privilege-escalation`
- `netexec` (remote validation when applicable)
- `evidence-management`

### AD-Specialist
- `ad-enum`
- `impacket`
- `netexec`
- `bloodhound`
- `certipy`
- `network-pivoting` (when segmented access needed)
- `evidence-management`

### Crypto-Specialist
- `htb-challenges` (triage context)
- `htb-crypto-challenges`
- `htb-quantum-challenges` (when circuits/Qiskit)
- `evidence-management`
- (uses Python/sage tooling via shell; no dedicated crypto tool skill required)

### Pwn-Specialist
- `htb-challenges`
- `htb-pwn-challenges`
- `pwntools`
- `exploit-development`
- `evidence-management`

### Reverse-Engineering-Specialist
- `htb-challenges`
- `htb-reverse-challenges`
- `ghidra`
- `evidence-management`

### Forensics-Specialist
- `htb-challenges`
- `htb-forensics-challenges`
- `evidence-management`
- (uses artifact-specific CLI tools via shell)

### Exploit-Developer
- `exploit-development`
- `pwntools` (binary PoCs)
- `web-enum` (web PoC context when needed)
- `evidence-management`

### Privilege-Escalation-Specialist
- `privilege-escalation`
- `linux-enum`
- `windows-enum`
- `exploit-development` (PoC adaption)
- `evidence-management`

### Pivoting-Specialist
- `network-pivoting`
- `network-enum`
- `nmap` (through tunnel)
- `evidence-management`

### Evidence-Specialist
- `evidence-management`
- `htb-writeup`
- `htb-challenges` (challenge report context)
- `htb-machines` (machine report context)

## Notes
- All agents should include `evidence-management` when producing findings.
- `HTB-Specialist` decides which specialists run in parallel; specialists do not self-delegate outside their scope.
- If a skill is missing or not applicable, agents must state the gap and proceed with documented manual methodology.
