using System.Runtime.Versioning;
using System.Xml.Linq;
using Tiny11Builder.App;
using Tiny11Builder.Core;
using Xunit;
using Xunit.Abstractions;

namespace Tiny11Builder.Core.Tests;

[SupportedOSPlatform("windows")]
public sealed class HardeningTests(ITestOutputHelper output)
{
    private static readonly XNamespace Ns = "urn:schemas-microsoft-com:unattend";
    private static string[] AllIds => HardeningCatalog.Options.Select(option => option.Id).ToArray();
    private static string RecipePath => Path.Combine(AppContext.BaseDirectory, "Recipes", "hardened.json");

    [Fact]
    public void Hardening_is_offered_in_Custom_but_never_added_to_a_preset()
    {
        Assert.NotEmpty(AllIds);
        Assert.All(HardeningCatalog.Options, option =>
        {
            Assert.Contains(option, CleanupCatalog.Options);
            Assert.True(option.Hardening);
            Assert.Equal(HardeningCatalog.Category, option.Category);
        });
        foreach (var preset in Enum.GetValues<CleanupPreset>())
            Assert.Empty(CleanupCatalog.ForPreset(preset).Intersect(AllIds));
        foreach (var mode in Enum.GetValues<BuildMode>())
            Assert.Empty(CleanupCatalog.ForMode(mode).Intersect(AllIds));
    }

    [Fact]
    public void Every_hardening_option_is_refused_with_Core()
    {
        foreach (var id in AllIds)
        {
            var recipe = new BuildRecipe { Mode = BuildMode.Custom, SelectedOptions = [id] };
            recipe.ValidateOptions();
            var error = Assert.Throws<InvalidDataException>((recipe with { Flavor = BuildFlavor.Core, CoreAcknowledged = true }).ValidateOptions);
            Assert.Contains("Core", error.Message);
        }
    }

    [Fact]
    public void Script_options_are_refused_when_the_framework_PowerShell_needs_is_removed()
    {
        BuildRecipe With(string id) => new()
        { Mode = BuildMode.Custom, ExpertAcknowledged = true, SelectedOptions = [id, "remove-desktop-netfx"] };
        Assert.Throws<InvalidDataException>(With(HardeningCatalog.AuditOption).ValidateOptions);
        Assert.Throws<InvalidDataException>(With(HardeningCatalog.ConstrainedPowerShellOption).ValidateOptions);
        With("harden-network").ValidateOptions();
    }

    [Fact]
    public void Every_policy_option_writes_settings_that_no_other_option_contradicts()
    {
        Assert.All(HardeningCatalog.Options.Where(option => option.Kind == OptionKind.Policy),
            option => Assert.NotEmpty(PolicyCatalog.ForOption(option.Id)));
        var all = CleanupCatalog.Options.SelectMany(option => PolicyCatalog.ForOption(option.Id))
            .GroupBy(value => (value.Hive, Key: value.Key.ToLowerInvariant(), Name: value.Name.ToLowerInvariant()));
        Assert.All(all, group => Assert.Single(group.Select(value => value.Value).Distinct()));
    }

    [Fact]
    public void Defender_options_only_turn_protection_on()
    {
        var values = PolicyCatalog.ForOption("harden-defender").Concat(PolicyCatalog.ForOption("harden-attack-surface")).ToArray();
        Assert.All(values.Where(value => value.Name.StartsWith("Disable", StringComparison.Ordinal)), value => Assert.Equal(0, value.Value));
        var rules = values.Where(value => value.Key.EndsWith(@"\ASR\Rules", StringComparison.Ordinal)).ToArray();
        Assert.Equal(rules.Length, rules.Select(rule => rule.Name).Distinct().Count());
        // Defender reads rule actions as text, not numbers.
        Assert.All(rules, rule => { Assert.True(Guid.TryParse(rule.Name, out _)); Assert.True(rule.Value is "1" or "2"); });
    }

    [Fact]
    public void Every_hardening_value_is_written_to_real_offline_hives()
    {
        using var fixture = new BuildFixture();
        var mount = NativeTests.CreateOwnedMount(fixture.Root);
        foreach (var relative in new[] { @"Windows\System32\config\SYSTEM", @"Windows\System32\config\SOFTWARE", @"Users\Default\NTUSER.DAT" })
        {
            var file = Path.Combine(mount, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            if (File.Exists(file)) File.Delete(file);
            NativeTests.SaveFixtureHive(file);
        }
        new OfflineRegistry().Apply(mount, new BuildRecipe { Mode = BuildMode.Custom, SelectedOptions = AllIds }, output.WriteLine);
        using var software = OfflineRegistry.Load(Path.Combine(mount, @"Windows\System32\config\SOFTWARE"), false);
        using var system = OfflineRegistry.Load(Path.Combine(mount, @"Windows\System32\config\SYSTEM"), false);
        foreach (var value in AllIds.SelectMany(PolicyCatalog.ForOption))
        {
            var root = value.Hive == PolicyHive.Software ? software.Root : system.Root;
            using var key = root.OpenSubKey(value.Key.Replace("{ControlSet}", "ControlSet001", StringComparison.Ordinal));
            Assert.Equal(value.Value, key?.GetValue(value.Name));
        }
        using var defender = system.Root.OpenSubKey(@"ControlSet001\Services\WinDefend");
        Assert.Equal(2, defender!.GetValue("Start"));
    }

    [Theory]
    [InlineData("x64", "amd64")]
    [InlineData("arm64", "arm64")]
    public void Setup_runs_the_script_as_SYSTEM_only_when_an_option_needs_it(string architecture, string expected)
    {
        var image = CompatibilityTests.Image(26300, architecture);
        XDocument Create(params string[] ids) => XDocument.Parse(UnattendBuilder.Create(image, new() { SelectedOptions = ids }));
        Assert.Empty(Create("harden-network", "harden-defender").Descendants(Ns + "RunSynchronous"));

        var xml = Create(HardeningCatalog.AuditOption, HardeningCatalog.ConstrainedPowerShellOption);
        var command = Assert.Single(xml.Descendants(Ns + "RunSynchronousCommand"));
        var settings = command.Ancestors(Ns + "settings").Single();
        Assert.Equal("specialize", (string?)settings.Attribute("pass"));
        Assert.Equal(expected, (string?)settings.Element(Ns + "component")!.Attribute("processorArchitecture"));
        Assert.Equal("Never", command.Element(Ns + "WillReboot")!.Value);
        var path = command.Element(Ns + "Path")!.Value;
        Assert.True(path.Length < 259, path);
        Assert.Contains(HardeningCatalog.FirstBootScript[@"Windows\".Length..], path);
        Assert.EndsWith(" -Audit -ConstrainPowerShell", path);
        Assert.EndsWith(" -Audit", Assert.Single(Create(HardeningCatalog.AuditOption).Descendants(Ns + "Path")).Value);
    }

    [Fact]
    public void Setup_restores_the_value_that_the_default_security_template_resets()
    {
        // Found by installing a hardened ISO: a clean install writes RestrictAnonymous=0 over the offline value.
        var xml = XDocument.Parse(UnattendBuilder.Create(CompatibilityTests.Image(26300, "x64"), new() { SelectedOptions = AllIds }));
        var commands = xml.Descendants(Ns + "RunSynchronousCommand").ToArray();
        Assert.Equal(["1", "2"], commands.Select(command => command.Element(Ns + "Order")!.Value));
        Assert.Equal(@"reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RestrictAnonymous /t REG_DWORD /d 1 /f",
            commands[0].Element(Ns + "Path")!.Value);
        Assert.Contains("Tiny11Hardening.ps1", commands[1].Element(Ns + "Path")!.Value);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Build_commits_the_script_only_when_an_option_needs_it(bool needed)
    {
        using var fixture = new BuildFixture();
        bool? present = null;
        fixture.Runner.OnCommand = args =>
        {
            if (!args.Contains("/Unmount-Image") || !args.Contains("/Commit") || present is not null) return;
            var mount = args.Single(arg => arg.StartsWith("/MountDir:", StringComparison.Ordinal))["/MountDir:".Length..];
            present = File.Exists(Path.Combine(mount, HardeningCatalog.FirstBootScript));
        };
        var ids = needed ? AllIds : AllIds.Except([HardeningCatalog.AuditOption, HardeningCatalog.ConstrainedPowerShellOption]).ToArray();
        await fixture.Engine.BuildAsync(fixture.Recipe with { SelectedOptions = ids }, null, CancellationToken.None);
        Assert.Equal(needed, present);
    }

    [Fact]
    public void Embedded_script_is_plain_ASCII_and_never_fails_Windows_Setup()
    {
        // Windows PowerShell reads a script without a byte-order mark in the system code page.
        using var reader = new StreamReader(HardeningCatalog.OpenFirstBootScript());
        var script = reader.ReadToEnd();
        Assert.All(script, character => Assert.True(character < 128));
        Assert.EndsWith("exit 0", script.TrimEnd());
    }

    [Fact]
    public void Bundled_hardened_recipe_keeps_hardware_security_and_selects_every_hardening_option()
    {
        var recipe = RecipeSelection.Read(RecipePath, useCustom: true);
        recipe.ValidateOptions();
        Assert.Equal(BuildMode.Custom, recipe.Mode);
        Assert.Equal(BuildFlavor.Regular, recipe.Flavor);
        Assert.Empty(AllIds.Except(recipe.SelectedOptions));
        Assert.DoesNotContain("hardware-bypass", recipe.SelectedOptions);
        Assert.DoesNotContain("device-encryption", recipe.SelectedOptions);
        Assert.DoesNotContain("edge-files", recipe.SelectedOptions);
    }
}
