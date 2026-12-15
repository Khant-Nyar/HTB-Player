---
name: Windows Enumeration
description: Systematic Windows post-access enumeration for HTB foothold and privilege escalation.
metadata:
  category: enumeration
  os: windows
---

# Windows Enumeration

## When to use
After gaining access to a Windows host (shell, WinRM, RDP, SMB creds).

## Quick triage
```powershell
whoami /all
hostname
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"
ipconfig /all
net users
net localgroup administrators
```

## Processes/services/tasks
```powershell
tasklist /v
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\\Windows\\"
schtasks /query /fo LIST /v
```

## Privileges and tokens
- Look for `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeManageVolumePrivilege`.
- If impersonation privilege present: evaluate Potato-family options by OS/patch level.

## Files/credentials
```powershell
cmd /c "dir C:\Users /b"
cmd /c "dir C:\ /b"
findstr /SI /M "password" C:\Users\*.txt C:\Users\*.xml C:\Users\*.ini C:\inetpub\* 2>nul
```
Check: PowerShell history, unattend files, web.config, saved creds (`cmdkey /list`), registry autoruns.

## Service misconfig checks
```powershell
# look for writable service binaries/dirs and unquoted paths
wmic service get name,pathname,startmode | findstr /i /v """
```
Use `icacls` on service binary paths.

## Decision tree
- Impersonation privs + service account -> Potato path.
- Writable service binary/path -> service hijack.
- Unquoted service path with writable segment -> path hijack.
- AlwaysInstallElevated -> MSI install escalation.
- Saved/admin creds -> runas/WinRM/SMB reuse.

## Output
Host context, privileges, services/tasks, credential artifacts, ranked privesc vectors.
