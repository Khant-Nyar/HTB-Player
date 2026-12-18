# Unified

## Metadata
- Platform: Hack The Box
- Type: Machine
- OS: not yet recorded
- Difficulty: not yet recorded
- IP: not yet recorded
- Status: not started (documentation pending)
- Date: —

## Summary
No investigation has been recorded for this machine yet. This directory was created as part
of the workspace scaffold; `exploits/craft/b2root.py` is currently an empty placeholder.

## Recon
Not yet performed.

## Enumeration
Not yet performed.

## Initial Foothold
Not yet recorded.

## Privilege Escalation
Not yet recorded.

## Flags
- User: not recorded
- Root: not recorded

## Evidence Index
- `recon/` — not created yet
- `evidence/` — not created yet
- `exploits/craft/b2root.py` — empty placeholder

## Next Steps
1. Confirm VPN and active resources:
   ```js
   tools["htb-mcp-server"].get_vpn_status({})
   tools["htb-mcp-server"].get_active_resources({})
   ```
2. Start the machine and capture the IP:
   ```js
   tools["htb-mcp-server"].start_machine({ machine_id: <id> })
   tools["htb-mcp-server"].get_machine_ip({ machine_id: <id> })
   ```
3. Run scoped recon and save raw output under `recon/`:
   ```bash
   nmap -sC -sV -oN recon/nmap-initial.txt <IP>
   ```
4. Record each step here as evidence is gathered; keep solver scripts under `exploit/`.

## Lessons Learned
Pending — to be filled after the machine is solved.
