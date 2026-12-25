# Applies the hardening that cannot be written to an offline registry. Windows Setup runs this once as SYSTEM.
# It always exits with 0: a failed setting must not stop Windows from installing. Failures are in the log.
[CmdletBinding()]
param(
    [switch]$Audit,
    [switch]$ConstrainPowerShell,
    [switch]$FinishAppLocker
)

$ErrorActionPreference = 'Stop'
# Not a parameter default: Windows PowerShell 5.1 leaves $PSScriptRoot empty there when started with -File.
$LogPath = "$PSScriptRoot\Tiny11Hardening.log"

function Write-Log([string]$Message) {
    Add-Content -LiteralPath $LogPath -Value ('{0:s} {1}' -f (Get-Date), $Message)
}

function Invoke-Setting([string]$Name, [scriptblock]$Action) {
    try { & $Action; Write-Log "OK      $Name" }
    catch { Write-Log "FAILED  $Name - $($_.Exception.Message)" }
}

function Invoke-Tool([string]$Tool, [string[]]$Arguments) {
    # Windows PowerShell turns redirected native errors into exceptions, so only the exit code decides here.
    $ErrorActionPreference = 'Continue'
    $output = & "$env:SystemRoot\System32\$Tool" @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$Tool returned $LASTEXITCODE. $output" }
}

if ($Audit) {
    Invoke-Setting 'Account lockout' {
        Invoke-Tool 'net.exe' @('accounts', '/lockoutthreshold:5')
        Invoke-Tool 'net.exe' @('accounts', '/lockoutduration:15', '/lockoutwindow:15')
    }
    # Subcategory GUIDs are the same in every display language; the names are not.
    $both = '/success:enable', '/failure:enable'
    $success = , '/success:enable'
    $failure = , '/failure:enable'
    $subcategories = @(
        @('Credential Validation', '0CCE923F', $both), @('Application Group Management', '0CCE9239', $both),
        @('Security Group Management', '0CCE9237', $success), @('User Account Management', '0CCE9235', $both),
        @('Plug and Play Events', '0CCE9248', $success), @('Process Creation', '0CCE922B', $success),
        @('Account Lockout', '0CCE9217', $failure), @('Group Membership', '0CCE9249', $success),
        @('Logoff', '0CCE9216', $success), @('Logon', '0CCE9215', $both),
        @('Other Logon/Logoff Events', '0CCE921C', $both), @('Special Logon', '0CCE921B', $success),
        @('Detailed File Share', '0CCE9244', $failure), @('File Share', '0CCE9224', $both),
        @('Other Object Access Events', '0CCE9227', $both), @('Removable Storage', '0CCE9245', $both),
        @('Audit Policy Change', '0CCE922F', $success), @('Authentication Policy Change', '0CCE9230', $success),
        @('Authorization Policy Change', '0CCE9231', $success), @('MPSSVC Rule-Level Policy Change', '0CCE9232', $both),
        @('Other Policy Change Events', '0CCE9234', $failure), @('Sensitive Privilege Use', '0CCE9228', $success),
        @('IPsec Driver', '0CCE9213', $both), @('Other System Events', '0CCE9214', $both),
        @('Security State Change', '0CCE9210', $success), @('Security System Extension', '0CCE9211', $success),
        @('System Integrity', '0CCE9212', $both)
    )
    foreach ($item in $subcategories) {
        Invoke-Setting "Audit: $($item[0])" {
            Invoke-Tool 'auditpol.exe' (@('/set', "/subcategory:{$($item[1])-69AE-11D9-BED3-505054503030}") + $item[2])
        }
    }
}

if ($ConstrainPowerShell) {
    Invoke-Setting 'AppLocker script rules' {
        # PowerShell uses Constrained Language Mode when these rules would not allow a script in the user's temp folder.
        # The exceptions are folders below Windows that standard users can write to.
        $policy = @'
<AppLockerPolicy Version="1">
  <RuleCollection Type="Script" EnforcementMode="Enabled">
    <FilePathRule Id="b0a4d9c1-6f0e-4d0c-9a0e-3b7f5d1c2a01" Name="Scripts in Program Files" Description="Tiny11 Builder hardening" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
    </FilePathRule>
    <FilePathRule Id="b0a4d9c1-6f0e-4d0c-9a0e-3b7f5d1c2a02" Name="Scripts in Windows" Description="Tiny11 Builder hardening" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
      <Exceptions>
        <FilePathCondition Path="%WINDIR%\Temp\*" />
        <FilePathCondition Path="%WINDIR%\Tasks\*" />
        <FilePathCondition Path="%WINDIR%\Tracing\*" />
        <FilePathCondition Path="%SYSTEM32%\Tasks\*" />
        <FilePathCondition Path="%SYSTEM32%\Microsoft\Crypto\RSA\MachineKeys\*" />
        <FilePathCondition Path="%SYSTEM32%\spool\drivers\color\*" />
      </Exceptions>
    </FilePathRule>
    <FilePathRule Id="b0a4d9c1-6f0e-4d0c-9a0e-3b7f5d1c2a03" Name="All scripts for administrators" Description="Tiny11 Builder hardening" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions><FilePathCondition Path="*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
'@
        $file = "$PSScriptRoot\Tiny11AppLocker.xml"
        Set-Content -LiteralPath $file -Value $policy -Encoding UTF8
        Import-Module AppLocker
        Set-AppLockerPolicy -XmlPolicy $file
        $rules = @((Get-AppLockerPolicy -Local).RuleCollections | ForEach-Object { $_ })
        if ($rules.Count -ne 3) { throw "Expected 3 script rules, found $($rules.Count)." }
    }
    Invoke-Setting 'AppLocker startup task' {
        # Windows enforces compiled rules only, and does not reliably compile new local rules by itself.
        # This finishes the job after the restart and is removed once it has worked.
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
            -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -FinishAppLocker"
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
        Register-ScheduledTask -TaskName 'Tiny11Hardening' -Action $action -Principal $principal -Settings $settings `
            -Trigger (New-ScheduledTaskTrigger -AtStartup) -Force | Out-Null
    }
}

if ($FinishAppLocker) {
    Invoke-Setting 'AppLocker enforcement' {
        $compiled = "$env:SystemRoot\System32\AppLocker\Script.AppLocker"
        # The service starts automatically on a hardened image, so "already running" is the normal result here.
        & "$env:SystemRoot\System32\sc.exe" start AppIDSvc | Out-Null
        # Right after a clean install Windows keeps its converter task turned off for a minute or two, so errors here
        # are expected and only the compiled file counts.
        $lastError = ''
        for ($attempt = 1; $attempt -le 60 -and !(Test-Path -LiteralPath $compiled); $attempt++) {
            try {
                if (!(Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2\Script')) {
                    Invoke-Tool 'gpupdate.exe' @('/target:computer', '/force')
                }
                Enable-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -TaskName 'PolicyConverter' | Out-Null
                Start-ScheduledTask -TaskPath '\Microsoft\Windows\AppID\' -TaskName 'PolicyConverter'
            }
            catch { $lastError = $_.Exception.Message }
            Start-Sleep -Seconds 5
        }
        if (!(Test-Path -LiteralPath $compiled)) { throw "Windows did not compile the script rules. This is retried at the next start. $lastError" }
        Write-Log "        Compiled after $($attempt - 1) attempt(s)"
        Unregister-ScheduledTask -TaskName 'Tiny11Hardening' -Confirm:$false
    }
}

exit 0
