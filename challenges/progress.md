---
title: Active HTB Challenges
tags: [htb, challenges, active, index, agent-actions]
updated: 2026-12-15
source: "htb-mcp-server.list_challenges(status=active)"
---

# Active HTB Challenges

Current active/non-retired challenge set from HackTheBox. This note is the **entry point** for humans and agents: what is active, what is still unsolved, and the exact next actions.

## Snapshot

- **198 active / non-retired challenges**
- **3 unsolved** by your account, **195 solved**
- Difficulty mix: **Very Easy 22 · Easy 56 · Medium 75 · Hard 34 · Insane 11**
- Pages returned: page 1 = 100, page 2 = 98, page 3+ = empty

## Do these first: unsolved active challenges

| ID | Name | Category | Difficulty | Points | Released | Solves | Access |
|---:|---|---|---|---:|---|---:|---|
| 1972 | **Pell Mell** | Crypto | Insane | 50 | 2026-12-11 | 179 | Download only |
| 1969 | **True Length** | Pwn | Medium | 30 | 2026-12-04 | 276 | Download + Docker container |
| 1963 | **Treecrypt** | Reversing | Easy | 20 | 2026-11-27 | 506 | Download only |

Notes:
- **Pell Mell** — signature reuse / "older scheme dressed in new clothes". Zip is 5 KB, password `hackthebox`.
- **True Length** — "relay stored one packet length and reported another". Zip is 937 KB, password `hackthebox`, container spawn available.
- **Treecrypt** — licence validator rebuilds its key from input. Zip is 302 KB, password `hackthebox`.

## Next actions (for an agent or human)

```js
// Inspect details first
tools["htb-mcp-server"].get_challenge_info({ challenge_id: 1972 })
tools["htb-mcp-server"].get_challenge_info({ challenge_id: 1969 })
tools["htb-mcp-server"].get_challenge_info({ challenge_id: 1963 })

// Download challenge files
tools["htb-mcp-server"].download_challenge({ challenge_id: 1972 })
tools["htb-mcp-server"].download_challenge({ challenge_id: 1969 })
tools["htb-mcp-server"].download_challenge({ challenge_id: 1963 })

// True Length only: spawn a Docker instance if you need a live service
tools["htb-mcp-server"].spawn_challenge_container({ challenge_id: 1969 })
tools["htb-mcp-server"].stop_challenge_container({ challenge_id: 1969 })

// Submit flags (challenge_id is a string; difficulty is your 1-10 rating)
tools["htb-mcp-server"].submit_challenge_flag({
  challenge_id: "1972",
  difficulty: 9,
  flag: "HTB{...}",
})
```

Work notes belong in:
- `challenges/Pell Mell/README.md`
- `challenges/True Length/README.md`
- `challenges/Treecrypt/README.md`

## Newest 15 active challenges

| Released | ID | Name | Category | Difficulty | Status |
|---|---:|---|---|---|---|
| 2026-12-11 | 1972 | Pell Mell | Crypto | Insane | UNSOLVED |
| 2026-12-04 | 1969 | True Length | Pwn | Medium | UNSOLVED |
| 2026-11-27 | 1963 | Treecrypt | Reversing | Easy | UNSOLVED |
| 2026-11-20 | 1957 | Retention | Misc | Hard | solved |
| 2026-11-13 | 1953 | XO XO Exploit | Web | Very Easy | solved |
| 2026-11-06 | 1944 | Orrery Vault | Coding | Hard | solved |
| 2026-10-30 | 1929 | Detour | Mobile | Hard | solved |
| 2026-10-23 | 1920 | Halfmask | Crypto | Hard | solved |
| 2026-10-16 | 1851 | Last Call | Pwn | Easy | solved |
| 2026-10-09 | 1800 | GroundControl | Hardware | Medium | solved |
| 2026-10-02 | 1749 | TreaPortal | Web | Easy | solved |
| 2026-09-25 | 1689 | Palimpsest | Reversing | Hard | solved |
| 2026-09-18 | 1635 | NestGuard Breach | Hardware | Medium | solved |
| 2026-09-11 | 1578 | ZaZamarin | Mobile | Hard | solved |
| 2026-09-04 | 1527 | Phosphor Ghost | Misc | Medium | solved |

## Category counts

Crypto 27 · Pwn 23 · Reversing 22 · Forensics 16 · Hardware 16 · Web 16 · GamePwn 11 · Misc 11 · Mobile 9 · Satellite 9 · Blockchain 8 · AI/ML 6 · Quantum 6 · ICS 5 · Coding 5 · OSINT 5 · Secure Coding 3

## Refresh this snapshot

```js
tools["htb-mcp-server"].list_challenges({ status: "active", page: 1, per_page: 100 })
tools["htb-mcp-server"].list_challenges({ status: "active", page: 2, per_page: 100 })
```

## Full active list (grouped by category)

<details>
<summary>Show all 198 active challenges</summary>

#### AI/ML (6)

- **756 — Full of Stars** · Hard · 40 pts · solved
- **754 — Like a Glove** · Easy · 20 pts · solved
- **753 — Prometheon** · Medium · 30 pts · solved
- **744 — Spin Glass Brain** · Hard · 40 pts · solved
- **739 — Lost in Hyperspace** · Medium · 30 pts · solved
- **738 — AI SPACE** · Easy · 20 pts · solved

#### Blockchain (8)

- **1338 — Lazarus - Rewind 1** · Hard · 40 pts · solved
- **508 — Locked and Loaded** · Medium · 30 pts · solved
- **507 — Portal Noncense** · Medium · 30 pts · solved
- **506 — False Bidding** · Medium · 30 pts · solved
- **505 — Honor Among Thieves** · Easy · 20 pts · solved
- **504 — Token to Wonderland** · Easy · 20 pts · solved
- **502 — Magic Vault** · Easy · 20 pts · solved
- **501 — Distract and Destroy** · Very Easy · 0 pts · solved

#### Coding (5)

- **1944 — Orrery Vault** · Hard · 40 pts · solved
- **1473 — Conga Curse** · Hard · 40 pts · solved
- **1284 — Chaogen** · Hard · 40 pts · solved
- **1194 — Uplink** · Insane · 50 pts · solved
- **940 — PINsmith** · Easy · 20 pts · solved

#### Crypto (27)

- **1972 — Pell Mell** · Insane · 50 pts · UNSOLVED
- **1920 — Halfmask** · Hard · 40 pts · solved
- **1419 — Noise Codex** · Easy · 20 pts · solved
- **1251 — Surprise Factor** · Hard · 40 pts · solved
- **1156 — MadMath** · Hard · 40 pts · solved
- **1009 — Noncesense Encryption** · Medium · 30 pts · solved
- **896 — Neon Core** · Medium · 30 pts · solved
- **823 — Shambles** · Medium · 30 pts · solved
- **771 — infosekurus query** · Medium · 30 pts · solved
- **639 — POPO** · Medium · 30 pts · solved
- **588 — ReMeeting the Wheel** · Medium · 30 pts · solved
- **550 — Wonky AES** · Insane · 50 pts · solved
- **534 — AliEnS** · Medium · 30 pts · solved
- **497 — Rhome** · Easy · 20 pts · solved
- **449 — YALM** · Medium · 30 pts · solved
- **393 — Twisted Entanglement** · Medium · 30 pts · solved
- **389 — The Last Dance** · Very Easy · 10 pts · solved
- **365 — Baby Time Capsule** · Very Easy · 10 pts · solved
- **364 — Embryonic Plant** · Easy · 20 pts · solved
- **299 — Quantum-Safe** · Easy · 20 pts · solved
- **294 — Shamir's Secret** · Medium · 30 pts · solved
- **289 — Birds of randomness** · Medium · 30 pts · solved
- **250 — Protein Cookies** · Easy · 20 pts · solved
- **243 — mysterybox** · Medium · 30 pts · solved
- **235 — RSAisEasy** · Easy · 20 pts · solved
- **228 — BabyEncryption** · Very Easy · 10 pts · solved
- **195 — Broken Decryptor** · Medium · 30 pts · solved

#### Forensics (16)

- **1245 — Invisible Theft** · Hard · 40 pts · solved
- **766 — The Art of Capture** · Hard · 40 pts · solved
- **746 — Suspicious Threat** · Easy · 20 pts · solved
- **644 — Fishy HTTP** · Easy · 20 pts · solved
- **566 — RedTrails** · Medium · 30 pts · solved
- **446 — TrueSecrets** · Easy · 20 pts · solved
- **360 — Diagnostic** · Easy · 20 pts · solved
- **295 — Masks Off** · Hard · 40 pts · solved
- **293 — Acknowledge the corn** · Hard · 40 pts · solved
- **291 — Red Failure** · Medium · 30 pts · solved
- **226 — PersistenceIsFutile** · Medium · 30 pts · solved
- **188 — emo** · Easy · 20 pts · solved
- **141 — Window's Infinity Edge** · Hard · 40 pts · solved
- **120 — oBfsC4t10n2** · Hard · 40 pts · solved
- **93 — oBfsC4t10n** · Hard · 40 pts · solved
- **84 — Obscure** · Easy · 20 pts · solved

#### GamePwn (11)

- **1036 — SokobanHTB** · Easy · 20 pts · solved
- **991 — FlappyFlopper** · Medium · 30 pts · solved
- **579 — StayInTheBoxCorp** · Hard · 40 pts · solved
- **452 — NoRadar** · Easy · 20 pts · solved
- **444 — NoClip** · Medium · 30 pts · solved
- **397 — NoMap3D** · Medium · 30 pts · solved
- **315 — LightningFast** · Medium · 30 pts · solved
- **305 — CubeMadness2** · Easy · 20 pts · solved
- **307 — InfiniteDoge** · Medium · 30 pts · solved
- **302 — CubeMadness1** · Very Easy · 10 pts · solved
- **122 — Nostalgia** · Medium · 30 pts · solved

#### Hardware (16)

- **1800 — GroundControl** · Medium · 30 pts · solved
- **1635 — NestGuard Breach** · Medium · 30 pts · solved
- **1254 — Espresso** · Very Easy · 20 pts · solved
- **1206 — Plug & Pray** · Medium · 30 pts · solved
- **877 — Defusal** · Medium · 30 pts · solved
- **824 — Low Logic** · Very Easy · 10 pts · solved
- **239 — Wander** · Easy · 20 pts · solved
- **223 — Project Power** · Medium · 30 pts · solved
- **220 — The Needle** · Very Easy · 10 pts · solved
- **221 — Trace** · Medium · 30 pts · solved
- **207 — Debugging Interface** · Very Easy · 10 pts · solved
- **194 — Bare Metal** · Medium · 30 pts · solved
- **145 — Prison Escape** · Medium · 30 pts · solved
- **132 — Mission Pinpossible** · Easy · 20 pts · solved
- **129 — Bounty Head** · Medium · 30 pts · solved
- **128 — Outrun** · Medium · 30 pts · solved

#### ICS (5)

- **1054 — Ether Tag** · Very Easy · 10 pts · solved
- **1111 — Steel Mountain** · Medium · 30 pts · solved
- **1114 — Flow Override** · Medium · 30 pts · solved
- **1117 — Dressrosa Reactor** · Hard · 40 pts · solved
- **222 — Factory** · Easy · 20 pts · solved

#### Misc (11)

- **1957 — Retention** · Hard · 40 pts · solved
- **1527 — Phosphor Ghost** · Medium · 30 pts · solved
- **1293 — Forklifts R Us** · Easy · 20 pts · solved
- **1215 — Utterly Broken Shell** · Medium · 30 pts · solved
- **1180 — Lucky Dice** · Very Easy · 0 pts · solved
- **1150 — PyDome** · Medium · 30 pts · solved
- **952 — Not Posixtive** · Easy · 20 pts · solved
- **883 — Broken Shell** · Easy · 20 pts · solved
- **769 — Secure Server** · Easy · 20 pts · solved
- **701 — ShinyHunter** · Easy · 20 pts · solved
- **451 — Noisy** · Medium · 30 pts · solved

#### Mobile (9)

- **1929 — Detour** · Hard · 40 pts · solved
- **1578 — ZaZamarin** · Hard · 40 pts · solved
- **1141 — Infinity Bank** · Hard · 40 pts · solved
- **1087 — Protected** · Medium · 30 pts · solved
- **1060 — Arno** · Easy · 20 pts · solved
- **1003 — Celestial Scribe** · Medium · 30 pts · solved
- **934 — Jigsaw** · Easy · 20 pts · solved
- **240 — APKey** · Easy · 20 pts · solved
- **115 — Cat** · Easy · 20 pts · solved

#### OSINT (5)

- **977 — The Puppet Master** · Very Easy · 10 pts · solved
- **976 — Follow The Money** · Easy · 20 pts · solved
- **975 — Social Media Investigation Hub** · Very Easy · 10 pts · solved
- **974 — WebVault Time Machine Investigation** · Easy · 20 pts · solved
- **973 — The Suspicious Domain** · Very Easy · 10 pts · solved

#### Pwn (23)

- **1969 — True Length** · Medium · 30 pts · UNSOLVED
- **1851 — Last Call** · Easy · 20 pts · solved
- **1323 — Zigzag** · Medium · 30 pts · solved
- **1227 — Threadweaver** · Hard · 40 pts · solved
- **1188 — Funkynator** · Medium · 30 pts · solved
- **1174 — Sandcastle** · Insane · 50 pts · solved
- **907 — Blinded** · Insane · 50 pts · solved
- **882 — TicTacToed** · Medium · 30 pts · solved
- **853 — portaloo** · Medium · 30 pts · solved
- **837 — r0bob1rd** · Easy · 20 pts · solved
- **836 — Last Resort** · Hard · 40 pts · solved
- **822 — Under the web** · Medium · 30 pts · solved
- **760 — Forks and Knives** · Medium · 30 pts · solved
- **734 — KHP Protocol** · Medium · 30 pts · solved
- **640 — Execute** · Easy · 20 pts · solved
- **634 — Magic Scrolls** · Hard · 40 pts · solved
- **597 — Heapify** · Insane · 50 pts · solved
- **590 — Evil Corp** · Medium · 30 pts · solved
- **400 — Kryptor 2** · Insane · 50 pts · solved
- **359 — CFI++** · Hard · 40 pts · solved
- **313 — NFTDRM** · Insane · 50 pts · solved
- **263 — Arms roped** · Medium · 30 pts · solved
- **200 — Restaurant** · Easy · 20 pts · solved

#### Quantum (6)

- **1365 — Lazarus - Rewind 2** · Hard · 40 pts · solved
- **1185 — Noisy Vault** · Easy · 20 pts · solved
- **1063 — Untrusted Node** · Medium · 30 pts · solved
- **1048 — QLotto** · Easy · 20 pts · solved
- **1018 — Global Hyperlink Zone** · Very Easy · 10 pts · solved
- **1021 — Flagportation** · Very Easy · 10 pts · solved

#### Reversing (22)

- **1963 — Treecrypt** · Easy · 20 pts · UNSOLVED
- **1689 — Palimpsest** · Hard · 40 pts · solved
- **1308 — HILLarious** · Medium · 30 pts · solved
- **1224 — Kernel Monarch** · Hard · 40 pts · solved
- **1177 — GameLoader** · Medium · 30 pts · solved
- **1120 — dudidudida** · Hard · 40 pts · solved
- **928 — Callfuscated** · Insane · 50 pts · solved
- **825 — Rega's Town** · Medium · 30 pts · solved
- **776 — Wayback** · Medium · 30 pts · solved
- **611 — Virtually Mad** · Medium · 30 pts · solved
- **593 — ARMs Race** · Easy · 20 pts · solved
- **536 — Cyberpsychosis** · Easy · 20 pts · solved
- **528 — SEPC** · Medium · 30 pts · solved
- **424 — FFModule** · Medium · 30 pts · solved
- **366 — Simple Encryptor** · Very Easy · 0 pts · solved
- **308 — Coffee Invocation** · Medium · 30 pts · solved
- **306 — Partial Encryption** · Easy · 20 pts · solved
- **301 — Behind the Scenes** · Very Easy · 0 pts · solved
- **231 — RAuth** · Easy · 20 pts · solved
- **121 — Exatlon** · Easy · 20 pts · solved
- **114 — Bypass** · Easy · 20 pts · solved
- **112 — Poly** · Insane · 50 pts · solved

#### Satellite (9)

- **1341 — Antenna Pointing** · Easy · 20 pts · solved
- **1344 — First Contact** · Very Easy · 0 pts · solved
- **1347 — Groundstation Breach** · Medium · 30 pts · solved
- **1350 — Scalped Platform** · Very Easy · 0 pts · solved
- **1353 — Signal from Space** · Medium · 30 pts · solved
- **1356 — Space Ops** · Hard · 40 pts · solved
- **1299 — Echoes in Orbit** · Easy · 20 pts · solved
- **1302 — No Errors** · Easy · 20 pts · solved
- **1305 — Baby Frame** · Very Easy · 0 pts · solved

#### Secure Coding (3)

- **958 — Powergrid** · Easy · 20 pts · solved
- **956 — Phoenix Pipeline** · Medium · 30 pts · solved
- **954 — Agriweb** · Easy · 20 pts · solved

#### Web (16)

- **1953 — XO XO Exploit** · Very Easy · 0 pts · solved
- **1749 — TreaPortal** · Easy · 20 pts · solved
- **1335 — Nomad Notes** · Medium · 30 pts · solved
- **1272 — Bobby's Bistro** · Medium · 30 pts · solved
- **1203 — Resizer** · Hard · 40 pts · solved
- **1147 — SSOS** · Medium · 30 pts · solved
- **1126 — Secure Notes** · Easy · 20 pts · solved
- **1108 — Offlinea** · Easy · 20 pts · solved
- **898 — SocratesPanel** · Hard · 40 pts · solved
- **829 — Interstellar** · Medium · 30 pts · solved
- **775 — NextPath** · Medium · 30 pts · solved
- **735 — ArtificialUniversity** · Insane · 50 pts · solved
- **645 — DoxPit** · Medium · 30 pts · solved
- **642 — ScreenCrack** · Medium · 30 pts · solved
- **638 — JerryTok** · Medium · 30 pts · solved
- **547 — Why Lambda** · Hard · 40 pts · solved

</details>
