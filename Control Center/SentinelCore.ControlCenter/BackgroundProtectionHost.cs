using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using SentinelCore.Demon1.Learning;

namespace SentinelCore.ControlCenter;

/// <summary>Owns the headless user-session protection stack started at Windows logon.</summary>
internal static class BackgroundProtectionHost
{
    private static readonly string DataRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "BackgroundProtection");
    private static readonly string D1Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "Demon1Learning");
    public static string LogPath => Path.Combine(DataRoot, "supervisor.log");
    private static readonly string StopEventName = "Local\\SentinelCore.BackgroundProtection.Stop." +
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName)))[..20];
    private static readonly string MutexName = StopEventName.Replace(".Stop.", ".Instance.", StringComparison.Ordinal);

    private static readonly Dictionary<string, Process> Children = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, (DateTimeOffset NextAttemptUtc, int Failures)> RestartBackoff = new(StringComparer.Ordinal);
    private static readonly object LogGate = new();
    private const long MaximumLogBytes = 5 * 1024 * 1024;
    private static DateTimeOffset _nextD1RestartAtUtc;
    private static uint? _d1IdleStoppedAtInputTick;

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo { public uint Size; public uint Time; }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool GetLastInputInfo(ref LastInputInfo info);

    public static void RequestStop()
    {
        try
        {
            using var stop = EventWaitHandle.OpenExisting(StopEventName);
            stop.Set();
        }
        catch (WaitHandleCannotBeOpenedException) { }
        catch (UnauthorizedAccessException) { }
    }

    public static bool IsRunning()
    {
        try { using var instance = Mutex.OpenExisting(MutexName); return true; }
        catch (WaitHandleCannotBeOpenedException) { return false; }
        catch (UnauthorizedAccessException) { return true; }
    }

    public static async Task<int> RunAsync()
    {
        Directory.CreateDirectory(DataRoot);
        using var instance = new Mutex(initiallyOwned: true, MutexName, out var createdNew);
        if (!createdNew) return 0;
        using var stop = new EventWaitHandle(false, EventResetMode.ManualReset, StopEventName);
        stop.Reset();

        var settings = LoadSettings();
        var root = FindWorkspaceRoot(settings.WorkspaceRoot);
        if (root is null)
        {
            WriteLog("ÉCHEC : fichiers de D1/D2/D3 introuvables; le Centre reste fermé.");
            return 2;
        }

        var paths = ResolveExecutables(root);
        var d1Enabled = File.Exists(Path.Combine(D1Root, "auth.bin"));
        var manager = new OllamaServerManager();
        try
        {
            WriteLog("Protection d’arrière-plan démarrée; aucune fenêtre utilisateur ne sera affichée.");
            var ollamaTask = manager.EnsureRunningAsync(EffectiveModel(settings));
            StartChild("D3", paths.D3, BuildD3Args(settings));
            await Task.Delay(TimeSpan.FromSeconds(1));
            StartChild("D2", paths.D2, []);
            if (d1Enabled)
            {
                StartChild("D1Broker", paths.D1, StartBrokerArgs(paths.D1));
                StartD1Collector(paths.D1);
            }
            else WriteLog("D1 collecte non démarrée : aucun profil propriétaire configuré.");

            var ollama = await ollamaTask;
            WriteLog(ollama.IsServerAvailable
                ? $"Ollama actif; état du modèle {EffectiveModel(settings)} : {ollama.ModelState}."
                : $"Ollama indisponible ({ollama.ReasonCode}); D3 fonctionnera avec ses règles de secours.");

            while (!stop.WaitOne(TimeSpan.FromSeconds(5)))
            {
                EnsureChild("D3", paths.D3, BuildD3Args(settings));
                EnsureChild("D2", paths.D2, []);
                if (d1Enabled)
                {
                    EnsureChild("D1Broker", paths.D1, StartBrokerArgs(paths.D1));
                    if (!IsAlive("D1Collector") && _d1IdleStoppedAtInputTick is uint idleTick
                        && TryGetLastInputTick(out var currentTick) && currentTick != idleTick)
                    {
                        _d1IdleStoppedAtInputTick = null;
                        WriteLog("D1 : activité clavier/souris détectée après l’inactivité; reprise de la collecte.");
                        StartD1Collector(paths.D1);
                    }
                    else if (!IsAlive("D1Collector") && _d1IdleStoppedAtInputTick is null
                        && DateTimeOffset.UtcNow >= _nextD1RestartAtUtc)
                        StartD1Collector(paths.D1);
                }
            }

            WriteLog("Arrêt demandé par le Centre ou par l’administrateur.");
            await StopChildrenAsync();
            return 0;
        }
        catch (Exception ex)
        {
            WriteLog("Erreur du superviseur : " + ex.GetType().Name + " — " + ex.Message);
            await StopChildrenAsync();
            return 1;
        }
        finally
        {
            await manager.StopOwnedServerAsync();
        }
    }

    private static void StartD1Collector(string executable)
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return;
        Directory.CreateDirectory(D1Root);
        var settings = ReadD1Settings();
        var stopPath = Path.Combine(D1Root, "stop.signal");
        try { File.Delete(stopPath); } catch (IOException) { }
        var ticketPath = Path.Combine(D1Root, "auth-ticket-autostart-" + Guid.NewGuid().ToString("N") + ".bin");
        var proof = OneTimeAuthorizationTicket.Create(ticketPath, sid);
        var profile = settings.ActiveProfileId;
        var context = profile + "|LOCAL|DEFAULT_KB|DEFAULT_MOUSE";
        var args = new[]
        {
            "--worker", "collect", "--db", Path.Combine(D1Root, "learning.db"), "--sid", sid,
            "--context", context, "--status", Path.Combine(D1Root, "status.json"), "--stop", stopPath,
            "--auth-ticket", ticketPath, "--auth-proof", proof,
            "--window-seconds", settings.WindowSeconds.ToString(), "--idle-seconds", settings.IdleStopSeconds.ToString(),
            "--context-retention-days", settings.ContextRetentionDays.ToString(), "--ignore-pid", Environment.ProcessId.ToString()
        };
        try { StartChild("D1Collector", executable, args); }
        catch
        {
            try { if (File.Exists(ticketPath)) File.Delete(ticketPath); } catch (IOException) { }
            throw;
        }
        WriteLog($"D1 collecte comportementale relancée pour {profile} selon le profil explicitement mémorisé; caméra désactivée au démarrage.");
    }

    private static IReadOnlyList<string> StartBrokerArgs(string executable)
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("Compte Windows introuvable pour D1.");
        Directory.CreateDirectory(D1Root);
        var ticket = Path.Combine(D1Root, "broker-ticket-autostart-" + Guid.NewGuid().ToString("N") + ".bin");
        var proof = OneTimeAuthorizationTicket.CreateBackgroundBroker(ticket, sid);
        return ["--broker", "--auth-ticket", ticket, "--auth-proof", proof, "--profile", ReadD1Settings().ActiveProfileId];
    }

    private static void EnsureChild(string name, string executable, IReadOnlyList<string> args)
    {
        if (IsAlive(name))
        {
            RestartBackoff.Remove(name);
            return;
        }
        var now = DateTimeOffset.UtcNow;
        if (RestartBackoff.TryGetValue(name, out var state) && now < state.NextAttemptUtc) return;
        var failures = state.Failures + 1;
        var delaySeconds = Math.Min(60, 5 * (1 << Math.Min(failures - 1, 4)));
        RestartBackoff[name] = (now.AddSeconds(delaySeconds), failures);
        WriteLog($"{name} s’est arrêté; tentative de redémarrage automatique (#{failures}, prochain essai différé de {delaySeconds}s si nouvel échec).");
        StartChild(name, executable, args);
    }

    private static bool IsAlive(string name)
    {
        if (!Children.TryGetValue(name, out var process)) return false;
        try { return !process.HasExited; } catch { return false; }
    }

    private static void StartChild(string name, string executable, IReadOnlyList<string> args)
    {
        if (IsAlive(name)) return;
        if (!File.Exists(executable)) throw new FileNotFoundException($"Exécutable {name} introuvable.", executable);
        var start = new ProcessStartInfo(executable)
        {
            WorkingDirectory = Path.GetDirectoryName(executable)!, UseShellExecute = false,
            CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardInput = name is "D2" or "D3",
            RedirectStandardOutput = name is "D1Collector" or "D2" or "D3",
            RedirectStandardError = name is "D1Collector" or "D2" or "D3"
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        var process = new Process { StartInfo = start, EnableRaisingEvents = true };
        if (name is "D1Collector" or "D2" or "D3")
        {
            var label = name == "D1Collector" ? "D1" : name;
            process.OutputDataReceived += (_, item) => { if (item.Data is { Length: > 0 } line) WriteLog(label + ": " + line); };
            process.ErrorDataReceived += (_, item) => { if (item.Data is { Length: > 0 } line) WriteLog(label + " ERREUR: " + line); };
        }
        if (name == "D2")
        {
            process.Exited += (_, _) =>
            {
                try { WriteLog($"D2 arrêté (code {process.ExitCode})."); } catch (InvalidOperationException) { }
            };
        }
        if (name == "D3")
        {
            process.Exited += (_, _) =>
            {
                try { WriteLog($"D3 arrêté (code {process.ExitCode})."); } catch (InvalidOperationException) { }
            };
        }
        if (!process.Start()) { process.Dispose(); throw new InvalidOperationException($"Windows n’a pas lancé {name}."); }
        Children[name] = process;
        if (name is "D1Collector" or "D2" or "D3")
        {
            if (name == "D1Collector") process.Exited += (_, _) =>
            {
                try
                {
                    if (process.ExitCode == 0 && TryGetLastInputTick(out var inputTick))
                    {
                        _d1IdleStoppedAtInputTick = inputTick;
                        WriteLog("D1 : collecte suspendue après sa temporisation d’inactivité; le superviseur attend une nouvelle interaction pour la reprendre.");
                    }
                    else
                    {
                        _nextD1RestartAtUtc = DateTimeOffset.UtcNow.AddSeconds(30);
                        WriteLog($"D1 : collecteur terminé avec le code {process.ExitCode}; nouvelle tentative dans 30 secondes.");
                    }
                }
                catch (InvalidOperationException) { _nextD1RestartAtUtc = DateTimeOffset.UtcNow.AddSeconds(30); }
            };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }
        WriteLog($"{name} lancé en arrière-plan (PID {process.Id}).");
    }

    private static bool TryGetLastInputTick(out uint tick)
    {
        var info = new LastInputInfo { Size = (uint)Marshal.SizeOf<LastInputInfo>() };
        if (GetLastInputInfo(ref info)) { tick = info.Time; return true; }
        tick = 0;
        return false;
    }

    private static async Task StopChildrenAsync()
    {
        var d1Stop = Path.Combine(D1Root, "stop.signal");
        try { File.WriteAllText(d1Stop, "stop"); } catch (IOException) { }
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            try
            {
                using var brokerStop = EventWaitHandle.OpenExisting(
                    "Local\\SentinelCore.D1BrokerStop." + Convert.ToHexString(
                        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sid)))[..24]);
                brokerStop.Set();
            }
            catch (WaitHandleCannotBeOpenedException) { }
            catch (UnauthorizedAccessException) { }
        }

        // Stop D1 and D2 before D3 so D3 persists the final session report cleanly.
        var orderedNames = new[] { "D1Collector", "D1Broker", "D2", "D3" }
            .Concat(Children.Keys.Except(["D1Collector", "D1Broker", "D2", "D3"], StringComparer.Ordinal))
            .ToArray();
        foreach (var name in orderedNames)
        {
            if (!Children.TryGetValue(name, out var process)) continue;
            try
            {
                if (process.HasExited) continue;
                if (name is "D2" or "D3")
                {
                    try { await process.StandardInput.WriteLineAsync("STOP"); await process.StandardInput.FlushAsync(); }
                    catch (IOException) { }
                }
                if (!process.HasExited && !process.WaitForExit(4000)) process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
            { WriteLog($"Arrêt de {name} incomplet : {ex.GetType().Name}."); }
            finally { process.Dispose(); }
        }
        Children.Clear();
    }

    private static string[] BuildD3Args(HostSettings settings)
    {
        var args = new List<string> { "--serve", "--model", EffectiveModel(settings) };
        if (settings.DefenderQuickScanEnabled) args.Add("--enable-defender-scan");
        return args.ToArray();
    }

    private static string EffectiveModel(HostSettings settings)
        => string.IsNullOrWhiteSpace(settings.AiModel) ? "gemma3:1b" : settings.AiModel;

    private static (string D1, string D2, string D3) ResolveExecutables(string root)
    {
        string At(params string[] parts) => Path.Combine([root, .. parts]);
        return (
            At("Demon 1", "Mode_Apprentissage", "src", "SentinelCore.Demon1.Learning.Controller", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon1.Learning.Controller.exe"),
            At("Demon 2", "src", "SentinelCore.Demon2.Service", "bin", "Release", "net10.0", "SentinelCore.Demon2.Service.exe"),
            At("Demon 3", "DEMON 3", "Demon3-Starter", "src", "SentinelCore.Demon3.Cli", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon3.Cli.exe"));
    }

    private static string? FindWorkspaceRoot(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured) && HasModules(configured)) return Path.GetFullPath(configured);
        for (var current = new DirectoryInfo(AppContext.BaseDirectory); current is not null; current = current.Parent)
            if (HasModules(current.FullName)) return current.FullName;
        return null;
    }

    private static bool HasModules(string root)
    {
        var paths = ResolveExecutables(root);
        return File.Exists(paths.D1) && File.Exists(paths.D2) && File.Exists(paths.D3);
    }

    private static HostSettings LoadSettings()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "ControlCenter", "settings.json");
        try { return JsonSerializer.Deserialize<HostSettings>(File.ReadAllText(path)) ?? new(); }
        catch { return new(); }
    }

    private static D1Settings ReadD1Settings()
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(D1Root, "settings.json")));
            var root = doc.RootElement;
            int Read(string name, int fallback, int min, int max)
                => root.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? Math.Clamp(number, min, max) : fallback;
            var profileCount = Read("ProfileCount", 1, 1, 8);
            var profileCandidate = root.TryGetProperty("ActiveProfileId", out var activeProfileValue)
                && activeProfileValue.ValueKind == JsonValueKind.String ? activeProfileValue.GetString() : null;
            var profile = LearningProfileSelection.ResolveActiveProfile(profileCandidate, profileCount);
            return new(Read("WindowSeconds", 15, 10, 60), Read("IdleStopSeconds", 90, 30, 900),
                Read("ContextRetentionDays", 30, 1, 90), profile);
        }
        catch { return new(); }
    }

    private static void WriteLog(string message)
    {
        var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz} {message}{Environment.NewLine}";
        lock (LogGate)
        {
            try
            {
                if (File.Exists(LogPath) && new FileInfo(LogPath).Length >= MaximumLogBytes)
                {
                    var archive = LogPath + ".1";
                    File.Move(LogPath, archive, overwrite: true);
                }
                File.AppendAllText(LogPath, line);
            }
            catch (IOException) { Debug.WriteLine(line); }
        }
    }

    private sealed record HostSettings(string? WorkspaceRoot = null, string? AiModel = null, bool DefenderQuickScanEnabled = true);
    private sealed record D1Settings(int WindowSeconds = 15, int IdleStopSeconds = 90, int ContextRetentionDays = 30,
        string ActiveProfileId = "PROFIL_1");
}
