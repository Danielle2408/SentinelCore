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
            var scriptBlockLogging = ReadPowerShellScriptBlockLoggingStatus();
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

    private static string ReadPowerShellScriptBlockLoggingStatus()
    {
        if (!Environment.UserInteractive)
            return "POWERSHELL_4104_UNCONFIGURED: D2 runs outside an interactive user session; policy remains managed by Windows.";

        const string policySubKey = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
        try
        {
            using var machinePolicy = Registry.LocalMachine.OpenSubKey(policySubKey, writable: false);
            var machineValue = ReadPolicyValue(machinePolicy);
            if (machineValue is not null) return PowerShellScriptBlockPolicy.Classify(machineValue, null);

            using var userPolicy = Registry.CurrentUser.OpenSubKey(policySubKey, writable: false);
            return PowerShellScriptBlockPolicy.Classify(null, ReadPolicyValue(userPolicy));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return PowerShellScriptBlockPolicy.Classify(null, null, accessDenied: true);
        }
    }

    private static bool? ReadPolicyValue(RegistryKey? policy)
        => policy?.GetValue("EnableScriptBlockLogging") is int value ? value == 1 : null;

    private static string? ParseDataDirectory(string[] args)
    {
        if (args.Length == 0) return null;
        if (args.Length == 2 && args[0] == "--data-dir" && !string.IsNullOrWhiteSpace(args[1]))
            return Path.GetFullPath(args[1]);
        throw new ArgumentException("Usage : SentinelCore.Demon2.Service.exe [--data-dir <dossier>] pour isoler les données d’un test.");
    }
}
