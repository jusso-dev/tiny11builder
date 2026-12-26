# Security hardening

This fork adds optional security hardening to Tiny11 Builder. Everything is off
unless you choose it, and the stock Tiny11 and Core presets are unchanged.

> **Test your image in a virtual machine first.** These settings can stop older
> devices, unsigned apps and scripts from working. An image built with them is
> not certified or "CIS compliant".

## Use it

1. Open the builder and choose **Custom**.
2. Click **Load recipe…** and pick [`recipes/hardened.json`](../recipes/hardened.json),
   or set **Show choices** to **Security hardening** and tick what you want.
3. Clear anything that does not suit you, then build as usual.

The recipe uses the Tiny11 app removals plus every hardening option. Unlike the
Tiny11 preset, it keeps Edge, the TPM and Secure Boot checks, and automatic device
encryption. Hardening cannot be combined with Core, which disables Windows Update
and Defender.

## Options

| Option | What it does | What it can break |
| --- | --- | --- |
| Protect credentials | LSASS protection, WDigest off, NTLMv2 only, no anonymous account or share listing | Very old file servers, some sign-in plug-ins |
| Stricter User Account Control | Approval on the secure desktop, remote limits on local administrators, 15-minute lock | Remote administration with local accounts. Opening a command prompt during Windows setup (Shift+F10) also asks for approval |
| Safer network defaults | SMB signing, no SMBv1, guest access or LLMNR, firewall on | Older NAS devices, guest file shares |
| Turn off remote access | Remote Desktop, Remote Assistance, remote shell and printer sharing off | Remote support and administration |
| Stronger Microsoft Defender | Real-time and cloud protection, unwanted-app and dangerous-site blocking | Some download managers and bundled installers |
| Defender attack surface reduction | 14 rules block and 1 (PSExec and WMI) only audits | Office macros, uncommon unsigned apps |
| SmartScreen and AutoPlay | Unrecognized downloads blocked without a bypass, AutoPlay off | Small or unsigned apps you download |
| Virtualization-based security | Memory integrity, plus Credential Guard on Enterprise and Education | Old drivers, some virtualization software |
| PowerShell and command-line logging | Script blocks and process command lines go to the event log | Nothing, but logs can contain secrets |
| Remove PowerShell 2.0 | Removes the old engine where the image still has it | Scripts that ask for version 2 |
| Account lockout and security auditing | 5 failed sign-ins lock an account for 15 minutes; 27 audit categories on; larger logs | Nothing expected |
| Constrained PowerShell | AppLocker script rules, see below | Profile scripts, developer tools, user-level installers |

### Constrained PowerShell

PowerShell runs in Constrained Language Mode unless it was started **as
administrator**. That includes an administrator's normal, non-elevated window.
PowerShell, batch, VBScript and JavaScript files outside Windows and Program Files
are also restricted or blocked for non-elevated users.

This is a layer of defense, not a security boundary: Microsoft
[does not service AppLocker as a security feature](https://learn.microsoft.com/en-us/powershell/scripting/security/security-features).
App Control for Business is stronger, but it applies to administrators too and
needs a policy written for the apps you use, so this fork does not generate one.

## Where the values come from

Registry and audit values follow the CIS Windows 11 Stand-alone Benchmark 5.0.0
and Microsoft's Windows 11 26H2 security baseline, checked against the lists in
[HardeningKitty](https://github.com/0x6d69636b/windows_hardening). No benchmark
text is included. The deliberate differences are:

| Setting | Here | Benchmark | Why |
| --- | --- | --- | --- |
| LSASS protection, memory integrity, Credential Guard | On, no UEFI lock | On, UEFI lock | A bad driver or plug-in can be undone without firmware steps |
| Elevation prompt for standard users | Ask for credentials | Deny | A standard user can still get an administrator's help |
| PowerShell transcription | Not set | On | Transcripts are saved in user folders and can contain secrets |
| Password length, complexity, history and minimum age | Not set | 14 characters, complex, 24 remembered, 1 day | Not tested with account creation during Windows setup |
| User rights, most services, mDNS | Not set | Set | Outside this fork's scope |

## Check an installed PC

Most settings are written into the image. Lockout, auditing and AppLocker rules
are applied by a script during Windows setup. AppLocker rules take effect within a
few minutes of the first start, when a one-time `Tiny11Hardening` task has Windows
compile them, checks the result and removes itself. The log lists every step:

```powershell
Get-Content C:\Windows\Setup\Scripts\Tiny11Hardening.log
$ExecutionContext.SessionState.LanguageMode   # ConstrainedLanguage when not elevated
```

For a full audit, run HardeningKitty with its Windows 11 Stand-alone 25H2 list.
It is on that repository's `master` branch, not in release 0.9.4.

## Undo Constrained PowerShell

In PowerShell opened as administrator, then restart:

```powershell
$empty = "$env:TEMP\empty-applocker.xml"
Set-Content $empty '<AppLockerPolicy Version="1" />'
Set-AppLockerPolicy -XmlPolicy $empty
gpupdate /target:computer /force
Start-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -TaskName PolicyConverter
```

## What has been tested

**Installed from a hardened ISO.** `recipes/hardened.json` was built with the app on
Windows 11 Pro 26H2 (ARM64), then installed in a virtual machine with Secure Boot and
a TPM. After setup and a restart:

- PowerShell is constrained for a standard user and in an administrator's normal
  window, and has full access when run as administrator.
- An account locks after 5 wrong passwords, and sign-in failures, lockouts and process
  command lines are in the event log.
- LSASS runs as a protected process, and Defender blocks Microsoft's network
  protection test site.
- Windows Update installed a monthly security update, and the hardening was still in
  place afterwards.

HardeningKitty's audit agrees with this guide: of the settings the recipe controls, only
the differences listed above do not match the benchmarks.

**In CI on every change.** Tests write every registry value to real offline hives and read
it back. On Windows 11 25H2 (ARM64) and Windows Server 2025, a job runs the setup script as
SYSTEM and confirms what a standard user and an elevated administrator can do.

**Not tested:** an x64 install, a physical PC, and Microsoft account sign-in. The virtual
machine could not run virtualization-based security or automatic device encryption, so
only their configuration was checked.
