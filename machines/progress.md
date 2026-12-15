---
title: Active HTB Machines
tags: [htb, machines, active, index, agent-actions]
updated: 2026-12-15
source: "htb-mcp-server.list_machines(status=active)"
---

# Active HTB Machines

Current active/non-retired machine set from HackTheBox. This note is the **entry point** for humans and agents: it says what is active, what is still unsolved, and the exact next actions.

## Snapshot

- **20 active machines** (10 Linux / 10 Windows)
- Difficulty: **Easy 7 · Medium 5 · Hard 4 · Insane 4**
- Your progress: **19 fully solved (user + root)**, **1 unsolved**

## Do this first: unsolved target

| ID | Name | OS | Difficulty | Points | Released | Mode | User | Root |
|---:|---|---|---|---:|---|---|---|---|
| 1027 | **Darkness** | Windows | Easy | 20 | 2026-12-12 | Release Arena | no | no |

Details:
- Not spawned yet: `ip: null`, `isSpawned: false`
- Maker: `TheCyberGeek`
- Solves: 509 user / 422 root
- Rating: 4.6 · XP: 585
- User blood: `0H 8M 11S` · Root blood: `0H 23M 15S`

## Next actions (for an agent or human)

```js
// 1. Confirm VPN before touching a machine
tools["htb-mcp-server"].get_vpn_status({})

// 2. Check nothing else is already running
tools["htb-mcp-server"].get_active_resources({})

// 3. Start the target
tools["htb-mcp-server"].start_machine({ machine_id: 1027 })

// 4. Get the IP (you can also omit machine_id for the active machine)
tools["htb-mcp-server"].get_machine_ip({ machine_id: 1027 })

// 5. Submit flags when found
tools["htb-mcp-server"].submit_user_flag({ machine_id: 1027, flag: "HTB{...}" })
tools["htb-mcp-server"].submit_root_flag({ machine_id: 1027, flag: "HTB{...}" })

// 6. Stop when finished
tools["htb-mcp-server"].stop_machine({ machine_id: 1027 })
```

Work notes for this target belong in: `machines/Darkness/README.md`

## Full active list

| ID | Name | OS | Diff | Pts | Released | User | Root | ★ |
|---:|---|---|---|---:|---|---|---|---:|
| 1027 | Darkness | Windows | Easy | 20 | 2026-12-12 | no | no | 4.6 |
| 1024 | Spindle | Linux | Easy | 20 | 2026-12-05 | yes | yes | 3.9 |
| 1017 | Handler | Windows | Insane | 50 | 2026-11-21 | yes | yes | 4.7 |
| 1014 | RedEye | Windows | Hard | 40 | 2026-11-14 | yes | yes | 4.7 |
| 1012 | Unclaimed | Windows | Medium | 30 | 2026-11-07 | yes | yes | 3.6 |
| 1002 | Takeoff | Linux | Hard | 40 | 2026-10-31 | yes | yes | 4.5 |
| 999 | DutyBound | Linux | Medium | 30 | 2026-10-24 | yes | yes | 3.8 |
| 993 | Autopilot | Windows | Insane | 50 | 2026-10-17 | yes | yes | 4.6 |
| 990 | Stream | Linux | Medium | 30 | 2026-10-10 | yes | yes | 2.6 |
| 987 | Touch | Windows | Easy | 20 | 2026-10-03 | yes | yes | 4.3 |
| 984 | Layover | Linux | Medium | 30 | 2026-09-26 | yes | yes | 4.2 |
| 981 | Management | Linux | Easy | 20 | 2026-09-12 | yes | yes | 3.7 |
| 978 | Scaffold | Windows | Hard | 40 | 2026-09-05 | yes | yes | 3.5 |
| 975 | BlockSynergy | Linux | Insane | 50 | 2026-08-29 | yes | yes | 4.0 |
| 963 | TrustFall | Windows | Insane | 50 | 2026-09-11 | yes | yes | 4.8 |
| 936 | DanglingTree | Windows | Medium | 30 | 2026-08-08 | yes | yes | 4.3 |
| 933 | Cohort | Linux | Easy | 20 | 2026-08-01 | yes | yes | 3.8 |
| 930 | DarkZeroReturns | Windows | Hard | 40 | 2026-07-25 | yes | yes | 4.7 |
| 921 | Paperwork | Linux | Easy | 20 | 2026-07-11 | yes | yes | 4.1 |
| 915 | Enigma | Linux | Easy | 20 | 2026-06-27 | yes | yes | 4.4 |

## Refresh this snapshot

```js
tools["htb-mcp-server"].list_machines({ status: "active", page: 1, per_page: 100 })
tools["htb-mcp-server"].list_machines({ status: "active", page: 2, per_page: 100 })
```

The API currently returns the same 20-item active set regardless of `page`; re-run page 1 to refresh after a weekly release.
