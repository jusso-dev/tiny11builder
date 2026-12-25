# Runs the first-boot hardening script the way Windows Setup does (as SYSTEM), then checks what Windows enforces.
# This changes the security settings of the machine it runs on. Use it only on a CI runner or a disposable VM.
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
if ($env:CI -ne 'true' -and !$Force) { throw 'This changes local security settings. Use -Force on a disposable VM.' }

$source = Join-Path (Split-Path $PSScriptRoot -Parent) 'src\Tiny11Builder.Core\Hardening\Tiny11Hardening.ps1'
$scripts = "$env:SystemRoot\Setup\Scripts"
New-Item -ItemType Directory -Path $scripts -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $scripts -Force
$log = "$scripts\Tiny11Hardening.log"
Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue

$arguments = '/c powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SystemRoot%\Setup\Scripts\Tiny11Hardening.ps1" -Audit -ConstrainPowerShell'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $arguments
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'Tiny11HardeningTest' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'Tiny11HardeningTest'
$deadline = (Get-Date).AddSeconds(60)
# 267011 means the task has not run yet and 267009 means it is still running.
do { Start-Sleep -Milliseconds 500; $exit = (Get-ScheduledTaskInfo -TaskName 'Tiny11HardeningTest').LastTaskResult }
while ($exit -in 267011, 267009 -and (Get-Date) -lt $deadline)
Unregister-ScheduledTask -TaskName 'Tiny11HardeningTest' -Confirm:$false
if (!(Test-Path -LiteralPath $log)) {
    $stray = Test-Path "$env:SystemDrive\Tiny11Hardening.log"
    throw "The script wrote no log. Task result: $exit. Log in the drive root: $stray."
}
$lines = Get-Content -LiteralPath $log
$lines | Write-Output
if ($exit -ne 0) { throw "The script returned $exit." }
if ($lines -match 'FAILED') { throw 'The script reported failed settings.' }
if (@($lines -match ' OK ').Count -ne 30) { throw "Expected 30 applied settings, found $(@($lines -match ' OK ').Count)." }

$accounts = (& net.exe accounts) -join "`n"
if ($accounts -notmatch 'Lockout threshold:\s+5\b' -or $accounts -notmatch 'Lockout duration \(minutes\):\s+15\b') { throw "Lockout was not applied.`n$accounts" }
$logon = & auditpol.exe /get '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /r | ConvertFrom-Csv
if ($logon.'Inclusion Setting' -ne 'Success and Failure') { throw "Logon auditing is '$($logon.'Inclusion Setting')'." }

# GitHub's Windows Server image turns off the built-in task that compiles AppLocker rules. Windows 11 leaves it on.
Enable-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -TaskName 'PolicyConverter' | Out-Null
# On an installed PC this runs at the next start.
Start-ScheduledTask -TaskName 'Tiny11Hardening'
$deadline = (Get-Date).AddSeconds(150)
do { Start-Sleep -Seconds 1; $finish = @(Get-Content -LiteralPath $log) -match 'AppLocker enforcement' }
while (!$finish -and (Get-Date) -lt $deadline)
Get-Content -LiteralPath $log -Tail 2 | Write-Output
if (!($finish -match ' OK ')) { throw 'AppLocker enforcement did not finish.' }
Start-Sleep -Seconds 2
if (Get-ScheduledTask -TaskName 'Tiny11Hardening' -ErrorAction SilentlyContinue) { throw 'The startup task was not removed.' }
$effective = @((Get-AppLockerPolicy -Effective).RuleCollections | ForEach-Object { $_ }).Count
Write-Output "AppIDSvc: $((Get-Service AppIDSvc).Status). Effective script rules: $effective"

# A standard user must get Constrained Language Mode; an elevated administrator must keep Full Language Mode.
$work = Join-Path $env:SystemDrive ('t11-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
& icacls.exe $work /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
$name = 't11' + (Get-Random -Maximum 99999)
$password = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser -Name $name -Password $password | Out-Null
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
$credential = [pscredential]::new("$env:COMPUTERNAME\$name", $password)
$probe = "Set-Content '$work\{0}.txt' `$ExecutionContext.SessionState.LanguageMode"
# PowerShell detects AppLocker by testing a script in the temp folder, so the user needs one it can write to.
$env:TEMP = $env:TMP = $work
$powershell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Process $powershell -Credential $credential -LoadUserProfile -WorkingDirectory $work -Wait -ArgumentList '-NoProfile', '-Command', ($probe -f 'user')
    $user = if (Test-Path "$work\user.txt") { (Get-Content "$work\user.txt" -Raw).Trim() } else { 'no output' }
    if ($user -ne 'ConstrainedLanguage') { Start-Sleep -Seconds 2 }
} while ($user -ne 'ConstrainedLanguage' -and (Get-Date) -lt $deadline)
& $powershell -NoProfile -Command ($probe -f 'admin')
$admin = (Get-Content "$work\admin.txt" -Raw).Trim()
Write-Output "Standard user: $user"
Write-Output "Elevated administrator: $admin"
if ($user -ne 'ConstrainedLanguage') {
    Get-AppLockerPolicy -Effective -Xml | Write-Output
    Get-ChildItem "$env:SystemRoot\System32\AppLocker" -ErrorAction SilentlyContinue | Select-Object Name, Length, LastWriteTime | Format-Table | Out-String | Write-Output
    foreach ($channel in 'EXE and DLL', 'MSI and Script') {
        Get-WinEvent -LogName "Microsoft-Windows-AppLocker/$channel" -MaxEvents 10 -ErrorAction SilentlyContinue |
            ForEach-Object { "$($_.TimeCreated.ToString('s')) $($_.Id) $($_.Message)" } | Write-Output
    }
}
if ($user -ne 'ConstrainedLanguage') { throw 'A standard user was not constrained.' }
if ($admin -ne 'FullLanguage') { throw 'An elevated administrator was constrained.' }

# The undo steps from docs/hardening.md.
$empty = "$work\empty-applocker.xml"
Set-Content $empty '<AppLockerPolicy Version="1" />'
Set-AppLockerPolicy -XmlPolicy $empty
& "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force | Out-Null
$deadline = (Get-Date).AddSeconds(60)
do {
    Start-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -TaskName 'PolicyConverter'
    Start-Sleep -Seconds 4
    Remove-Item "$work\user.txt" -ErrorAction SilentlyContinue
    Start-Process $powershell -Credential $credential -LoadUserProfile -WorkingDirectory $work -Wait -ArgumentList '-NoProfile', '-Command', ($probe -f 'user')
    $user = if (Test-Path "$work\user.txt") { (Get-Content "$work\user.txt" -Raw).Trim() } else { 'no output' }
} while ($user -ne 'FullLanguage' -and (Get-Date) -lt $deadline)
Remove-LocalUser -Name $name
Write-Output "Standard user after undo: $user"
if ($user -ne 'FullLanguage') { throw 'The documented undo steps did not lift the restriction.' }
