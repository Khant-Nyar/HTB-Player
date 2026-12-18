# Workflow Decision Trees

## 1) Request classification (HTB-Specialist)

```text
User request
├─ Has challenge files/URL/category? -> HTB Challenge
│  └─ delegate: HTB-Challenge-Specialist
├─ Has machine IP/name/flags objective? -> HTB Machine
│  └─ delegate: HTB-Machine-Specialist
├─ Asks for DFIR/Sherlock questions/artifacts? -> HTB Sherlock
│  └─ delegate: Forensics-Specialist (+ Evidence-Specialist)
└─ Multi-host/internal network scope? -> Pro Lab / Pivot scenario
   └─ delegate: HTB-Machine-Specialist + Pivoting-Specialist (+ AD/Web as needed)
```

## 2) Recon -> service branch (Recon-Specialist)

| Evidence trigger | Next action | Tool(s) | Expected output | Stop/continue |
|---|---|---|---|---|
| Open 80/443/8080/8443 | Web surface mapping | nmap -sVC, curl, ffuf | Endpoints/tech/auth/vhosts | Continue if interesting endpoint or vuln hypothesis |
| Open 21 | FTP enum | nmap scripts, ftp | anon/login, files | Stop if no files/creds; continue if loot |
| Open 22 | SSH posture check | ssh -V/banner | version/banner only | Do not brute force; continue only with creds/key |
| Open 53/88/135/139/389/445/464/636/3268/5985 | AD/DC enum | nxc, ldapsearch, kerbrute/enum4linux-ng | domain/users/shares/policies | Continue into AD workflow |
| Open 3306/5432/6379 | DB enum | nmap scripts, client tools | auth mode, banners, data exposure | Continue with creds/loot only |
| Unknown high port | Manual banner/protocol probe | nc/curl/telnet | protocol identity | Continue once identified |

## 3) Web branch (Web-Specialist)

```text
HTTP service found
├─ Identify tech/stack (headers, favicon, whatweb)
├─ Map content (ffuf dirs/files) + vhosts
├─ Review source/API docs if available
├─ Test by evidence
│  ├─ Input reflected in template -> SSTI test
│  ├─ DB-like params/errors -> SQLi test
│  ├─ URL fetch param -> SSRF test
│  ├─ File path param -> LFI/path traversal
│  ├─ Upload feature -> file upload bypass/RCE path
│  └─ Auth/session tokens -> IDOR/JWT/session tests
└─ Validate with minimal PoC + evidence
```

## 4) Linux foothold -> privesc (Linux-Specialist / PrivEsc)

| Trigger | Action | Tool | Expected output | Decision |
|---|---|---|---|---|
| `sudo -l` shows NOPASSWD entry | Check GTFOBins/manual abuse | sudo, binary-specific commands | root shell or file read/write | Use if safe/reproducible |
| SUID/capability binary found | Inspect behavior/version | find/getcap/strings | exploit primitive | Use if controlled input/path |
| Writable cron/systemd path | Trace execution context | ls -la, systemctl, cat | root-executed writable target | Abuse with minimal payload |
| DB/web creds found | Reuse test | ssh/su/mysql | valid login | Pivot/lateral/privesc |

## 5) Windows/AD branch (Windows/AD-Specialist)

```text
Windows/AD services found
├─ SMB anonymous?
│  ├─ yes -> list shares/users/files
│  └─ no -> need creds/usernames
├─ Usernames known?
│  ├─ yes -> AS-REP roast / targeted auth checks
│  └─ no -> derive from web/SMB/RPC carefully
├─ Creds valid?
│  ├─ yes -> BloodHound, shares, WinRM/SMB, Kerberoast, ADCS
│  └─ no -> stop spraying; find new evidence
├─ BloodHound/Certipy shows edge
│  ├─ ACL abuse -> execute specific edge
│  ├─ ADCS ESC -> request/authenticate cert path
│  └─ Local admin -> lateral move
└─ Domain admin/system proof -> document & stop
```

## 6) Challenge triage (HTB-Challenge-Specialist)

| Evidence trigger | Category | Skill / specialist / tooling | Expected output |
|---|---|---|---|
| URL/source/web app | Web | `htb-web-challenges` + Web-Specialist + ffuf/burp | vuln/flag |
| Ciphertext + script/params | Crypto | `htb-crypto-challenges` + Crypto-Specialist + python/sage | plaintext/flag |
| Qiskit/circuit/BB84 | Quantum | `htb-quantum-challenges` + qiskit | circuit/flag |
| ELF/remote nc + exploit context | Pwn | `htb-pwn-challenges` + Pwn-Specialist + pwntools | shell/flag |
| Binary requiring logic recovery | Reversing | `htb-reverse-challenges` + RE-Specialist + ghidra/radare2 | key/flag |
| PCAP/image/memory/logs | Forensics | `htb-forensics-challenges` + tshark/volatility/binwalk | artifact/flag |
| Logic capture/PCB/firmware/U-Boot | Hardware | `htb-hardware-challenges` + Saleae/objdump/cast | decoded flag |
| Solidity/RPC/Foundry | Blockchain | `htb-blockchain-challenges` + forge/cast | isSolved/flag |
| Unity/Godot/game assets | GamePwn | `htb-gamepwn-challenges` + asset parsers | state/flag |
| APK/Android/Flutter | Mobile | `htb-mobile-challenges` + jadx/strings | key/flag |
| Distance matrix/embeddings | ML | `htb-ml-challenges` + numpy/visualization | answer/flag |
| Public-intel/identity/domain | OSINT | `htb-osint-challenges` | verified answer |
| Restricted shell/oracle/interpreter | Misc/Coding | `htb-misc-challenges` | exploit/flag |

## 7) Pivoting decision

| Trigger | Action | Tool | Expected output | Continue |
|---|---|---|---|---|
| New internal subnet/interface | Map routes/hosts | ip route/arp/ss | reachable ranges | Yes |
| Internal service only reachable via foothold | Create tunnel | ssh/chisel/ligolo/socat | local port access | Yes |
| Tunnel up | Re-run targeted recon through tunnel | nmap/curl/nxc | internal service map | Yes, scoped only |
