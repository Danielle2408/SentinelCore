using SentinelCore.Demon2.Core;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace SentinelCore.Demon2.Service;

[SupportedOSPlatform("windows")]
internal static class Program
{
    private static async Task Main(string[] args)
    {
        var configuredDataDirectory = ParseDataDirectory(args);
        // The user-started test/control process must not require elevation. A real SCM service
        // keeps its shared database under ProgramData and receives a dedicated ACL at deployment.
        var dataRoot = configuredDataDirectory ?? (Environment.UserInteractive
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var root = Path.Combine(dataRoot, "SentinelCore", "Demon2");
        Directory.CreateDirectory(root);
        var previousError = Console.Error;
        using var log = new ServiceErrorLogWriter(Path.Combine(root, "logs"), previousError);
        Console.SetError(log);
        try
        {
            var scriptBlockLogging = EnsurePowerShellScriptBlockLogging();
            Console.WriteLine(scriptBlockLogging);
            var databasePath = Path.Combine(root, "events.sqlite");
            var retentionDays = int.TryParse(Environment.GetEnvironmentVariable("SENTINELCORE_D2_RETENTION_DAYS"), out var configuredDays) ? configuredDays : 7;
            if (retentionDays is < 1 or > 365) throw new InvalidOperationException("SENTINELCORE_D2_RETENTION_DAYS must be between 1 and 365.");
            await using var store = new SqliteEventStore(databasePath, TimeSpan.FromDays(retentionDays));
            await store.InitializeAsync();
            await using var bus = new NamedPipeInterDaemonBus();
            var sysmonBookmark = await store.LoadCursorAsync("Sysmon");
            var defenderBookmark = await store.LoadCursorAsync("WindowsDefender");
            var powerShellBookmark = await store.LoadCursorAsync("PowerShell");
            var powerShellSource = new PowerShellScriptBlockEventSource(powerShellBookmark);
            powerShellSource.SetConfigurationStatus(scriptBlockLogging);
            var source = new CombinedWindowsSecurityEventSource(
                new SysmonEventSource(sysmonBookmark),
                new WindowsProcessStartEventSource(),
                new WindowsDefenderEventSource(defenderBookmark),
                powerShellSource,
                new RemovableMediaProtectionSource(Path.Combine(root, "usb-reports")));
            Console.WriteLine("D2_USB_PROTECTION_READY | surveillance des lecteurs amovibles active; les nouveaux lecteurs détectés sont analysés par Microsoft Defender.");
            var pipeline = new ThreatMonitorPipeline(source, source, new WindowsSecurityEventNormalizer(), store,
                new DetectionEngine(), bus);
            var simulator = new D2SimulationPipe(source, bus);
            try { WindowsServiceDispatcher.Run(token => Task.WhenAll(pipeline.RunAsync(token), simulator.RunAsync(token))); }
            finally { await source.DisposeAsync(); }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Threat Monitor startup or runtime failure: {ex}");
            throw;
        }
        finally { Console.SetError(previousError); }
    }

    private static string EnsurePowerShellScriptBlockLogging()
    {
        if (!Environment.UserInteractive)
            return "POWERSHELL_4104_UNAVAILABLE: D2 runs outside an interactive user session; script-block policy was not changed.";

        const string policySubKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
        using var machinePolicy = Registry.LocalMachine.OpenSubKey(policySubKey, writable: false);
        if (machinePolicy?.GetValue("EnableScriptBlockLogging") is int machineValue)
        {
            if (machineValue == 1) return "POWERSHELL_4104_READY: enabled by computer policy.";
            if (machineValue == 0) return "POWERSHELL_4104_UNAVAILABLE: disabled by computer policy; D2 did not override it.";
        }

        try
        {
            using var userPolicy = Registry.CurrentUser.CreateSubKey(policySubKey, writable: true);
            if (userPolicy is null) return "POWERSHELL_4104_UNAVAILABLE: current-user policy could not be opened.";
            userPolicy.SetValue("EnableScriptBlockLogging", 1, RegistryValueKind.DWord);
            return "POWERSHELL_4104_READY: enabled for the current Windows user. Windows records script-block contents in its native log; D2 stores only indicator categories.";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return $"POWERSHELL_4104_UNAVAILABLE: current-user policy could not be enabled ({ex.GetType().Name}).";
        }
    }

    private static string? ParseDataDirectory(string[] args)
    {
        if (args.Length == 0) return null;
        if (args.Length == 2 && args[0] == "--data-dir" && !string.IsNullOrWhiteSpace(args[1]))
            return Path.GetFullPath(args[1]);
        throw new ArgumentException("Usage : SentinelCore.Demon2.Service.exe [--data-dir <dossier>] pour isoler les données d’un test.");
    }
}
