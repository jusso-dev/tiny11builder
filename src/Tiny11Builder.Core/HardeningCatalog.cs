using System.Reflection;

namespace Tiny11Builder.Core;

/// <summary>
/// Optional security hardening. Registry values follow the CIS Windows 11 Stand-alone and Microsoft security baseline
/// recommendations; deliberate differences are listed in docs/hardening.md. No preset ever selects these options.
/// </summary>
public static class HardeningCatalog
{
    public const string Category = "Security hardening";
    public const string CredentialsOption = "harden-credentials";
    public const string AuditOption = "harden-audit";
    public const string ConstrainedPowerShellOption = "harden-constrained-powershell";
    private const string RestrictAnonymous = "RestrictAnonymous";
    public const string FirstBootScript = @"Windows\Setup\Scripts\Tiny11Hardening.ps1";

    public static IReadOnlyList<CleanupOption> Options { get; } =
    [
        Policy(CredentialsOption, "Protect credentials", "Run LSASS as a protected process, turn off WDigest, refuse LM and NTLMv1, and restrict anonymous access. Very old file servers may stop working."),
        Policy("harden-uac", "Stricter User Account Control", "Always ask for approval on the secure desktop, limit remote use of local administrators, and lock the screen after 15 minutes."),
        Policy("harden-network", "Safer network defaults", "Require SMB signing, turn off SMBv1, guest file access and LLMNR, and keep the firewall on. Older NAS devices may stop working."),
        Policy("harden-remote-access", "Turn off remote access", "Turn off Remote Desktop, Remote Assistance and remote shell access, and stop this PC from sharing its printers."),
        Policy("harden-defender", "Stronger Microsoft Defender", "Keep real-time protection on, block unwanted apps and dangerous sites, and use cloud protection."),
        Policy("harden-attack-surface", "Defender attack surface reduction", "Block common malware techniques in Office, scripts, email and USB drives. Uncommon unsigned apps and macros may be blocked."),
        Policy("harden-smartscreen", "SmartScreen and AutoPlay", "Block unrecognized downloads without a bypass, warn about unsafe password use, and turn off AutoPlay and AutoRun."),
        Policy("harden-virtualization", "Virtualization-based security", "Turn on memory integrity, and Credential Guard where the edition supports it. Incompatible drivers will not load."),
        Policy("harden-powershell-logging", "PowerShell and command-line logging", "Record PowerShell script blocks and process command lines in the event log. Secrets typed into commands can be recorded."),
        new("harden-powershell-v2", "Remove PowerShell 2.0", "Remove the old PowerShell engine that avoids modern logging and restrictions, where this image still has it.",
            Category, OptionKind.Feature, false, false, ["MicrosoftWindowsPowerShellV2", "MicrosoftWindowsPowerShellV2Root"]) { Hardening = true },
        Policy(AuditOption, "Account lockout and security auditing", "Lock accounts for 15 minutes after 5 failed sign-ins and record security events. Applied by a script during Windows setup."),
        Policy(ConstrainedPowerShellOption, "Constrained PowerShell", "Use AppLocker to limit PowerShell to Constrained Language Mode unless it runs as administrator. Also blocks other scripts outside Windows and Program Files.")
    ];

    private static CleanupOption Policy(string id, string title, string description) =>
        new(id, title, description, Category, OptionKind.Policy, false, false, []) { Hardening = true };

    public static bool IsSelected(BuildRecipe recipe) =>
        recipe.SelectedOptions.Any(id => Options.Any(option => option.Id == id));

    public static bool NeedsFirstBoot(BuildRecipe recipe) =>
        recipe.SelectedOptions.Contains(AuditOption) || recipe.SelectedOptions.Contains(ConstrainedPowerShellOption);

    public static void Validate(BuildRecipe recipe)
    {
        if (!IsSelected(recipe)) return;
        if (recipe.Flavor == BuildFlavor.Core)
            throw new InvalidDataException("Security hardening cannot be combined with Core, which disables Windows Update and Defender.");
        if (NeedsFirstBoot(recipe) && recipe.SelectedOptions.Contains("remove-desktop-netfx"))
            throw new InvalidDataException("Account lockout, auditing and Constrained PowerShell need the desktop .NET Framework. Keep it, or clear those hardening options.");
    }

    public static IReadOnlyList<PolicyValue> Policies(string id)
    {
        var values = new List<PolicyValue>();
        void Machine(string key, string name, object value) => values.Add(new(PolicyHive.Software, key, name, value));
        void System(string key, string name, object value) => values.Add(new(PolicyHive.System, @"{ControlSet}\" + key, name, value));
        const string uac = @"Microsoft\Windows\CurrentVersion\Policies\System";
        const string lsa = @"Control\Lsa";
        const string defender = @"Policies\Microsoft\Windows Defender";
        const string terminal = @"Policies\Microsoft\Windows NT\Terminal Services";
        switch (id)
        {
            case CredentialsOption:
                // 2 is protected without the UEFI lock, so an incompatible sign-in plug-in can still be recovered from.
                System(lsa, "RunAsPPL", 2);
                System(lsa, "LimitBlankPasswordUse", 1);
                System(lsa, "RestrictAnonymousSAM", 1);
                System(lsa, RestrictAnonymous, 1);   // Setup resets this one; see SetupCommands.
                System(lsa, "LmCompatibilityLevel", 5);
                System(lsa + @"\MSV1_0", "allownullsessionfallback", 0);
                System(lsa + @"\MSV1_0", "NTLMMinClientSec", 537395200);
                System(lsa + @"\MSV1_0", "NTLMMinServerSec", 537395200);
                System(@"Control\SecurityProviders\WDigest", "UseLogonCredential", 0);
                break;
            case "harden-uac":
                Machine(uac, "EnableLUA", 1);
                Machine(uac, "FilterAdministratorToken", 1);
                Machine(uac, "ConsentPromptBehaviorAdmin", 2);
                // CIS uses 0, which leaves a standard user no way to enter an administrator's credentials.
                Machine(uac, "ConsentPromptBehaviorUser", 1);
                Machine(uac, "PromptOnSecureDesktop", 1);
                Machine(uac, "LocalAccountTokenFilterPolicy", 0);
                Machine(uac, "InactivityTimeoutSecs", 900);
                break;
            case "harden-network":
                System(@"Services\LanmanWorkstation\Parameters", "RequireSecuritySignature", 1);
                System(@"Services\LanmanServer\Parameters", "RequireSecuritySignature", 1);
                System(@"Services\LanmanServer\Parameters", "RestrictNullSessAccess", 1);
                System(@"Services\LanmanServer\Parameters", "SMB1", 0);
                System(@"Services\MrxSmb10", "Start", 4);
                System(@"Services\NetBT\Parameters", "NodeType", 2);
                System(@"Services\Tcpip\Parameters", "DisableIPSourceRouting", 2);
                System(@"Services\Tcpip\Parameters", "EnableICMPRedirect", 0);
                System(@"Services\Tcpip6\Parameters", "DisableIPSourceRouting", 2);
                Machine(@"Policies\Microsoft\Windows\LanmanWorkstation", "AllowInsecureGuestAuth", 0);
                Machine(@"Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0);
                foreach (var profile in new[] { "DomainProfile", "PrivateProfile", "PublicProfile" })
                {
                    Machine(@"Policies\Microsoft\WindowsFirewall\" + profile, "EnableFirewall", 1);
                    Machine(@"Policies\Microsoft\WindowsFirewall\" + profile, "DefaultInboundAction", 1);
                }
                break;
            case "harden-remote-access":
                Machine(terminal, "fDenyTSConnections", 1);
                Machine(terminal, "UserAuthentication", 1);
                Machine(terminal, "fAllowToGetHelp", 0);
                Machine(terminal, "fAllowUnsolicited", 0);
                foreach (var side in new[] { "Client", "Service" })
                {
                    Machine(@"Policies\Microsoft\Windows\WinRM\" + side, "AllowBasic", 0);
                    Machine(@"Policies\Microsoft\Windows\WinRM\" + side, "AllowUnencryptedTraffic", 0);
                }
                Machine(@"Policies\Microsoft\Windows\WinRM\Service", "AllowAutoConfig", 0);
                Machine(@"Policies\Microsoft\Windows\WinRM\Service\WinRS", "AllowRemoteShellAccess", 0);
                Machine(@"Policies\Microsoft\Windows NT\Printers", "RegisterSpoolerRemoteRpcEndPoint", 2);
                Machine(@"Policies\Microsoft\Windows NT\Printers\PointAndPrint", "RestrictDriverInstallationToAdministrators", 1);
                break;
            case "harden-defender":
                Machine(defender, "PUAProtection", 1);
                Machine(defender + @"\Spynet", "SpynetReporting", 2);
                foreach (var name in new[] { "DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning" })
                    Machine(defender + @"\Real-Time Protection", name, 0);
                Machine(defender + @"\Windows Defender Exploit Guard\Network Protection", "EnableNetworkProtection", 1);
                break;
            case "harden-attack-surface":
                Machine(defender + @"\Windows Defender Exploit Guard\ASR", "ExploitGuard_ASR_Rules", 1);
                foreach (var (rule, action) in AttackSurfaceRules)
                    Machine(defender + @"\Windows Defender Exploit Guard\ASR\Rules", rule, action);
                break;
            case "harden-smartscreen":
                Machine(@"Policies\Microsoft\Windows\System", "EnableSmartScreen", 1);
                Machine(@"Policies\Microsoft\Windows\System", "ShellSmartScreenLevel", "Block");
                foreach (var name in new[] { "ServiceEnabled", "NotifyMalicious", "NotifyPasswordReuse", "NotifyUnsafeApp" })
                    Machine(@"Policies\Microsoft\Windows\WTDS\Components", name, 1);
                Machine(@"Policies\Microsoft\Windows\Explorer", "NoAutoplayfornonVolume", 1);
                Machine(@"Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoAutorun", 1);
                Machine(@"Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255);
                Machine(@"Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated", 0);
                break;
            case "harden-virtualization":
                const string deviceGuard = @"Policies\Microsoft\Windows\DeviceGuard";
                Machine(deviceGuard, "EnableVirtualizationBasedSecurity", 1);
                Machine(deviceGuard, "RequirePlatformSecurityFeatures", 1);
                // 2 is enabled without the UEFI lock, so a bad driver does not need firmware-level recovery.
                Machine(deviceGuard, "HypervisorEnforcedCodeIntegrity", 2);
                Machine(deviceGuard, "HVCIMATRequired", 1);
                Machine(deviceGuard, "LsaCfgFlags", 2);
                break;
            case "harden-powershell-logging":
                Machine(@"Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1);
                Machine(@"Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockInvocationLogging", 0);
                Machine(uac + @"\Audit", "ProcessCreationIncludeCmdLine_Enabled", 1);
                break;
            case AuditOption:
                System(lsa, "SCENoApplyLegacyAuditPolicy", 1);
                Machine(@"Policies\Microsoft\Windows\EventLog\Application", "MaxSize", 32768);
                Machine(@"Policies\Microsoft\Windows\EventLog\Security", "MaxSize", 196608);
                Machine(@"Policies\Microsoft\Windows\EventLog\System", "MaxSize", 32768);
                break;
            case ConstrainedPowerShellOption:
                // AppLocker rules are only evaluated while the Application Identity service is running.
                System(@"Services\AppIDSvc", "Start", 2);
                break;
        }
        return values;
    }

    // The rules in Microsoft's Windows 11 security baseline. "1" blocks and "2" only audits.
    internal static IReadOnlyList<(string Rule, string Action)> AttackSurfaceRules { get; } =
    [
        ("56a863a9-875e-4185-98a7-b882c64b5ce5", "1"), // Exploited vulnerable signed drivers
        ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "1"), // Credential stealing from LSASS
        ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "1"), // Persistence through WMI event subscription
        ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "1"), // Adobe Reader child processes
        ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "1"), // Office child processes
        ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "1"), // Executable content from email and webmail
        ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "1"), // Potentially obfuscated scripts
        ("d3e037e1-3eb8-44c8-a917-57927947596d", "1"), // JavaScript or VBScript starting downloads
        ("3b576869-a4ec-4529-8536-b80a7769e899", "1"), // Office creating executable content
        ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "1"), // Office injecting into other processes
        ("26190899-1602-49e8-8b27-eb1d0a1ce869", "1"), // Outlook child processes
        ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "1"), // Untrusted processes from USB
        ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "1"), // Win32 API calls from Office macros
        ("c1db55ab-c21a-4637-bb3f-a12568109d35", "1"), // Advanced ransomware protection
        ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "2")  // PSExec and WMI process creation: audit only
    ];

    /// <summary>The commands Windows Setup runs as SYSTEM in the specialize pass, each with its description.</summary>
    public static IReadOnlyList<(string Description, string Path)> SetupCommands(BuildRecipe recipe)
    {
        var commands = new List<(string, string)>();
        // A clean install applies Windows' default security template (inf\defltbase.inf) just before this pass. Of all the
        // values written offline, that template changes only this one, back to 0.
        if (recipe.SelectedOptions.Contains(CredentialsOption))
            commands.Add(("Restrict anonymous access",
                $@"reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v {RestrictAnonymous} /t REG_DWORD /d 1 /f"));
        if (FirstBootCommand(recipe) is { } script) commands.Add(("Apply Tiny11 security hardening", script));
        return commands;
    }

    private static string? FirstBootCommand(BuildRecipe recipe)
    {
        if (!NeedsFirstBoot(recipe)) return null;
        return @"cmd.exe /c powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""%SystemRoot%\Setup\Scripts\Tiny11Hardening.ps1""" +
            (recipe.SelectedOptions.Contains(AuditOption) ? " -Audit" : "") +
            (recipe.SelectedOptions.Contains(ConstrainedPowerShellOption) ? " -ConstrainPowerShell" : "");
    }

    /// <summary>Adds the first-boot script to the mounted image. The settings it applies cannot be written offline.</summary>
    public static void AddFirstBootScript(string mountDirectory, BuildRecipe recipe, Action<string> log)
    {
        if (!NeedsFirstBoot(recipe)) return;
        var target = Path.Combine(mountDirectory, FirstBootScript);
        var directory = Path.GetDirectoryName(target)!;
        PathSafety.RejectReparsePoints(directory);
        Directory.CreateDirectory(directory);
        using (var output = File.Create(target))
        using (var script = OpenFirstBootScript())
            script.CopyTo(output);
        log($"Hardening: added {FirstBootScript}");
    }

    internal static Stream OpenFirstBootScript() =>
        Assembly.GetExecutingAssembly().GetManifestResourceStream("Tiny11Builder.Core.Hardening.Tiny11Hardening.ps1")
        ?? throw new InvalidOperationException("The hardening script is missing from this build.");
}
