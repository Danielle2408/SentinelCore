using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using System.Xml;
using System.Xml.Linq;
using SentinelCore.Demon2.Core;

namespace SentinelCore.Demon2.Service;

/// <summary>
/// Detects mounted Windows removable volumes and asks Microsoft Defender to run a custom scan.
/// It never opens, executes, deletes, copies, or quarantines files itself.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class RemovableMediaProtectionSource(string reportDirectory)
    : IEventSource<SysmonRecord>, IEventSourceHealthProvider, IAsyncDisposable
{
    private const int PollSeconds = 4;
    private const int QuarantinePollCount = 15;
    private static readonly TimeSpan QuarantinePollInterval = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan ScanLimit = TimeSpan.FromHours(2);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly Channel<SysmonRecord> _events = Channel.CreateBounded<SysmonRecord>(new BoundedChannelOptions(256)
    {
        FullMode = BoundedChannelFullMode.Wait, SingleReader = true, SingleWriter = false
    });
    private readonly Channel<DriveCandidate> _scanQueue = Channel.CreateBounded<DriveCandidate>(new BoundedChannelOptions(8)
    {
        FullMode = BoundedChannelFullMode.Wait, SingleReader = true, SingleWriter = true
    });
    private readonly CancellationTokenSource _disposeStop = new();
    private Task? _monitorTask;
    private Task? _scannerTask;
    private DateTimeOffset? _startedAtUtc;
    private DateTimeOffset? _lastEventUtc;
    private long _dropped;
    private int _queueDepth;
    private string? _error;
    private bool _started;

    public string Name => "RemovableMedia";

    public async IAsyncEnumerable<SysmonRecord> ReadAllAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Le scan des médias amovibles nécessite Windows.");
        if (_started) throw new InvalidOperationException("La source de médias amovibles ne peut être démarrée qu’une fois.");
        _started = true;
        Directory.CreateDirectory(reportDirectory);
        PruneOldReports();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeStop.Token);
        var monitor = MonitorDrivesAsync(lifetime.Token);
        var scanner = ScanQueueAsync(lifetime.Token);
        _monitorTask = monitor;
        _scannerTask = scanner;
        _startedAtUtc = DateTimeOffset.UtcNow;
        try
        {
            await foreach (var item in _events.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                Interlocked.Decrement(ref _queueDepth);
                yield return item;
            }
        }
        finally
        {
            lifetime.Cancel();
            _scanQueue.Writer.TryComplete();
            try { await Task.WhenAll(monitor, scanner).ConfigureAwait(false); }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        }
    }

    public EventSourceHealth GetHealth()
    {
        var active = _started && _error is null;
        return new(active ? TelemetryState.Available : _started ? TelemetryState.Degraded : TelemetryState.Unavailable,
            Interlocked.Read(ref _dropped), _error, _lastEventUtc, Volatile.Read(ref _queueDepth), _startedAtUtc);
    }

    private async Task MonitorDrivesAsync(CancellationToken token)
    {
        var attached = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(PollSeconds));
        try
        {
            while (!token.IsCancellationRequested)
            {
                var current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    foreach (var drive in DriveInfo.GetDrives())
                    {
                        if (drive.DriveType != DriveType.Removable || !drive.IsReady) continue;
                        var root = drive.RootDirectory.FullName;
                        if (!RemovableMediaEventNormalizer.IsValidDriveRoot(root)) continue;
                        var identity = $"{root}|{SafeDriveFingerprint(drive)}";
                        current[root] = identity;
                        if (attached.TryGetValue(root, out var previous) && previous == identity) continue;

                        var candidate = new DriveCandidate(root, Guid.NewGuid(), DateTimeOffset.UtcNow);
                        await EmitAsync(CreateEvent(1, candidate, "CONNECTED", "Microsoft Defender Antivirus",
                            null, null, "Un support amovible a été détecté; demande de scan Defender mise en file.", null), token);
                        if (!_scanQueue.Writer.TryWrite(candidate))
                            await EmitAsync(CreateEvent(4, candidate, "QUEUE_FULL", "Microsoft Defender Antivirus",
                                null, null, "Le support est détecté mais le scan n’a pas été mis en file; réessaie après libération de la file.",
                                "SCAN_QUEUE_FULL"), token);
                    }
                    attached = current;
                    _error = null;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    _error = $"La surveillance des supports amovibles est dégradée ({ex.GetType().Name}).";
                }
                await timer.WaitForNextTickAsync(token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    private async Task ScanQueueAsync(CancellationToken token)
    {
        try
        {
            await foreach (var candidate in _scanQueue.Reader.ReadAllAsync(token).ConfigureAwait(false))
                await ScanOneAsync(candidate, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    private async Task ScanOneAsync(DriveCandidate candidate, CancellationToken token)
    {
        await EmitAsync(CreateEvent(2, candidate, "STARTING", "Microsoft Defender Antivirus",
            null, null, "D2 demande à Microsoft Defender une analyse personnalisée du lecteur amovible.", null), token);
        DefenderRunResult result;
        try { result = await RunDefenderScanAsync(candidate.DriveRoot, token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            var interruptedAt = DateTimeOffset.UtcNow;
            var interrupted = new RemovableMediaScanReport(Guid.NewGuid(), candidate.ScanId.ToString("N"),
                candidate.StartedAtUtc, interruptedAt, candidate.DriveRoot, "INTERRUPTED", "Microsoft Defender Antivirus",
                null, null, new Dictionary<string, int>(),
                "D2 s’est arrêté avant de confirmer la fin de l’analyse. Le résultat est inconnu; relance un scan du lecteur.",
                "D2_STOPPED_DURING_SCAN");
            try { await SaveReportAsync(interrupted, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
            throw;
        }
        var completedAt = DateTimeOffset.UtcNow;
        var (audit, quarantines) = await AuditDefenderAsync(candidate, completedAt, token).ConfigureAwait(false);
        var detections = audit?.DetectionCount;
        var severityCounts = audit?.Severities ?? new Dictionary<string, int>();
        string status;
        string summary;
        string? errorCode = result.ErrorCode;

        if (result.ExitCode == 0)
        {
            if (detections is null)
            {
                status = "COMPLETED_VERDICT_UNAVAILABLE";
                errorCode = "DEFENDER_RESULT_LOG_UNAVAILABLE";
                summary = "Le scan Defender s’est terminé, mais son journal n’a pas permis de confirmer le verdict.";
            }
            else if (detections > 0)
            {
                status = "COMPLETED_WITH_DETECTIONS";
                summary = $"Defender a terminé le scan et {detections} détection(s) correspondant à ce lecteur ont été enregistrée(s) pendant le scan.";
            }
            else
            {
                status = "COMPLETED_NO_DETECTION_RECORDED";
                summary = "Defender a terminé le scan; aucune détection correspondant à ce lecteur n’a été enregistrée pendant cette période. Cela ne constitue pas une garantie d’absence de menace.";
            }
        }
        else
        {
            status = result.ErrorCode ?? "SCAN_FAILED";
            summary = result.ErrorCode switch
            {
                "DEFENDER_ENGINE_NOT_FOUND" => "Microsoft Defender MpCmdRun.exe est introuvable; le support n’a pas été analysé.",
                "DEFENDER_SCAN_TIMEOUT" => "Le scan Defender a dépassé la durée maximale de deux heures et a été interrompu.",
                "DEFENDER_ACCESS_DENIED" => "Windows a refusé le lancement du scan Defender avec les droits du démon D2.",
                _ => "Microsoft Defender n’a pas confirmé la fin du scan; le lecteur reste à vérifier dans la Sécurité Windows."
            };
        }

        if (quarantines > 0)
            summary += $" Le journal Defender confirme {quarantines} mise(s) en quarantaine.";
        else if (detections > 0)
            summary += " Le journal Defender n’a pas confirmé de mise en quarantaine pour ces détections.";

        var report = new RemovableMediaScanReport(Guid.NewGuid(), candidate.ScanId.ToString("N"),
            candidate.StartedAtUtc, completedAt, candidate.DriveRoot, status, "Microsoft Defender Antivirus",
            result.ExitCode, detections, severityCounts, summary, errorCode, quarantines);
        try { await SaveReportAsync(report, CancellationToken.None).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            errorCode = "REPORT_SAVE_FAILED";
            summary += " Le fichier de rapport local n’a pas pu être enregistré.";
            _error = $"Rapport USB non enregistré ({ex.GetType().Name}).";
        }

        var finishedEventId = result.ExitCode == 0 ? 3 : 4;
        await EmitAsync(CreateEvent(finishedEventId, candidate, status, "Microsoft Defender Antivirus",
            result.ExitCode, detections, summary, errorCode, quarantines), token);
    }

    private static async Task<DefenderRunResult> RunDefenderScanAsync(string driveRoot, CancellationToken token)
    {
        try
        {
            var executable = FindMpCmdRun();
            if (executable is null) return new(null, "DEFENDER_ENGINE_NOT_FOUND");
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = executable,
                    WorkingDirectory = Path.GetDirectoryName(executable)!,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                },
                EnableRaisingEvents = true
            };
            process.StartInfo.ArgumentList.Add("-Scan");
            process.StartInfo.ArgumentList.Add("-ScanType");
            process.StartInfo.ArgumentList.Add("3");
            process.StartInfo.ArgumentList.Add("-File");
            process.StartInfo.ArgumentList.Add(driveRoot);

            if (!process.Start()) return new(null, "DEFENDER_SCAN_START_FAILED");
            var drainOut = DrainAsync(process.StandardOutput, token);
            var drainError = DrainAsync(process.StandardError, token);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(ScanLimit);
            try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                try { await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false); } catch (InvalidOperationException) { }
                try { await Task.WhenAll(drainOut, drainError).ConfigureAwait(false); }
                catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
                return new(null, "DEFENDER_SCAN_TIMEOUT");
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                try { await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false); } catch (InvalidOperationException) { }
                try { await Task.WhenAll(drainOut, drainError).ConfigureAwait(false); }
                catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
                throw;
            }
            await Task.WhenAll(drainOut, drainError).ConfigureAwait(false);
            return process.ExitCode == 0 ? new(0, null)
                : new(process.ExitCode, process.ExitCode is 5 or unchecked((int)0x80070005) ? "DEFENDER_ACCESS_DENIED" : "DEFENDER_SCAN_EXIT_NONZERO");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode is 5 or 740)
        {
            return new(null, "DEFENDER_ACCESS_DENIED");
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException)
        {
            return new(null, "DEFENDER_SCAN_START_FAILED");
        }
    }

    private static async Task DrainAsync(StreamReader reader, CancellationToken token)
    {
        var buffer = new char[2048];
        while (await reader.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false) > 0) { }
    }

    private static string? FindMpCmdRun()
    {
        var platformRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft", "Windows Defender", "Platform");
        if (Directory.Exists(platformRoot))
        {
            var candidates = Directory.EnumerateDirectories(platformRoot)
                .Select(path => (Path: Path.Combine(path, "MpCmdRun.exe"), Version: ParsePlatformVersion(Path.GetFileName(path))))
                .Where(item => item.Version is not null && File.Exists(item.Path))
                .OrderByDescending(item => item.Version)
                .Select(item => item.Path).FirstOrDefault();
            if (candidates is not null) return candidates;
        }
        var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Windows Defender", "MpCmdRun.exe");
        return File.Exists(fallback) ? fallback : null;
    }

    private static Version? ParsePlatformVersion(string folder)
    {
        var versionPart = folder.Split('-', 2)[0];
        return Version.TryParse(versionPart, out var version) ? version : null;
    }

    private static async Task<(RemovableMediaDefenderAudit? Audit, int? Quarantines)> AuditDefenderAsync(
        DriveCandidate candidate, DateTimeOffset completedAtUtc, CancellationToken token)
    {
        var audit = ReadDefenderAudit(candidate, completedAtUtc, completedAtUtc);
        var quarantines = audit?.QuarantineCount;
        if (audit is null) return (null, null);

        try
        {
            // Defender can write the remediation after MpCmdRun exits.
            for (var attempt = 0; attempt < QuarantinePollCount && audit.HasUnconfirmedDetection; attempt++)
            {
                await Task.Delay(QuarantinePollInterval, token).ConfigureAwait(false);
                var refreshed = ReadDefenderAudit(candidate, completedAtUtc, DateTimeOffset.UtcNow);
                if (refreshed is null)
                {
                    if (quarantines == 0) quarantines = null;
                    continue;
                }
                audit = refreshed;
                quarantines = audit.QuarantineCount;
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            if (audit.DetectionCount > 0 && quarantines == 0) quarantines = null;
        }
        return (audit, quarantines);
    }

    private static RemovableMediaDefenderAudit? ReadDefenderAudit(
        DriveCandidate candidate, DateTimeOffset completedAtUtc, DateTimeOffset throughUtc)
    {
        try
        {
            var from = FormatEventTimestamp(candidate.StartedAtUtc);
            var completed = FormatEventTimestamp(completedAtUtc);
            var through = FormatEventTimestamp(throughUtc);
            var xpath = $"*[System[((EventID=1116 and TimeCreated[@SystemTime <= '{completed}']) or EventID=1117)"
                + $" and TimeCreated[@SystemTime >= '{from}' and @SystemTime <= '{through}']]]";
            using var reader = new EventLogReader(new EventLogQuery(WindowsDefenderEventSource.ChannelName, PathType.LogName, xpath));
            var audit = new RemovableMediaDefenderAudit(candidate.DriveRoot);
            for (var read = 0; read < 1000; read++)
            {
                using var record = reader.ReadEvent();
                if (record is null) return audit;
                audit.Record(record.Id, record.ToXml());
            }
            using var excess = reader.ReadEvent();
            return excess is null ? audit : null;
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException
            or XmlException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string FormatEventTimestamp(DateTimeOffset timestamp)
        => timestamp.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static string SafeDriveFingerprint(DriveInfo drive)
    {
        try { return $"{drive.VolumeLabel}|{drive.TotalSize.ToString(CultureInfo.InvariantCulture)}"; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return drive.Name; }
    }

    private async Task SaveReportAsync(RemovableMediaScanReport report, CancellationToken token)
    {
        Directory.CreateDirectory(reportDirectory);
        var fileName = report.ReportId.ToString("N") + ".json";
        var destination = Path.Combine(reportDirectory, fileName);
        var temporary = destination + ".tmp";
        await File.WriteAllTextAsync(temporary, JsonSerializer.Serialize(report, JsonOptions), new UTF8Encoding(false), token);
        File.Move(temporary, destination, overwrite: false);
    }

    private void PruneOldReports()
    {
        foreach (var file in Directory.EnumerateFiles(reportDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddDays(-30)) File.Delete(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private async Task EmitAsync(SysmonRecord record, CancellationToken token)
    {
        Interlocked.Increment(ref _queueDepth);
        try
        {
            await _events.Writer.WriteAsync(record, token).ConfigureAwait(false);
            _lastEventUtc = DateTimeOffset.UtcNow;
        }
        catch
        {
            Interlocked.Decrement(ref _queueDepth);
            Interlocked.Increment(ref _dropped);
            throw;
        }
    }

    private static SysmonRecord CreateEvent(int eventId, DriveCandidate candidate, string status, string scanner,
        int? exitCode, int? detections, string summary, string? errorCode, int? quarantines = null)
    {
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var fields = new (string Name, string Value)[]
        {
            ("ScanId", candidate.ScanId.ToString("D")), ("DriveRoot", candidate.DriveRoot), ("Status", status),
            ("Scanner", scanner), ("ExitCode", exitCode?.ToString(CultureInfo.InvariantCulture) ?? ""),
            ("MatchingDetectionEvents", detections?.ToString(CultureInfo.InvariantCulture) ?? ""),
            ("MatchingQuarantineActions", quarantines?.ToString(CultureInfo.InvariantCulture) ?? ""),
            ("Summary", summary), ("ErrorCode", errorCode ?? "")
        };
        var xml = new XDocument(new XElement(ns + "Event",
            new XElement(ns + "System", new XElement(ns + "Provider", new XAttribute("Name", "SentinelCore.RemovableMedia")),
                new XElement(ns + "EventID", eventId), new XElement(ns + "EventRecordID", DateTime.UtcNow.Ticks),
                new XElement(ns + "TimeCreated", new XAttribute("SystemTime", DateTimeOffset.UtcNow.ToString("O"))),
                new XElement(ns + "Channel", "SentinelCore/RemovableMedia")),
            new XElement(ns + "EventData", fields.Select(field => new XElement(ns + "Data", new XAttribute("Name", field.Name), field.Value)))))
            .ToString(SaveOptions.DisableFormatting);
        return new SysmonRecord(xml, null, SourceName: "RemovableMedia");
    }

    public async ValueTask DisposeAsync()
    {
        _disposeStop.Cancel();
        _scanQueue.Writer.TryComplete();
        _events.Writer.TryComplete();
        var tasks = new[] { _monitorTask, _scannerTask }.Where(x => x is not null).Cast<Task>().ToArray();
        if (tasks.Length > 0)
        {
            try { await Task.WhenAll(tasks).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }
        _disposeStop.Dispose();
    }

    private sealed record DriveCandidate(string DriveRoot, Guid ScanId, DateTimeOffset StartedAtUtc);
    private sealed record DefenderRunResult(int? ExitCode, string? ErrorCode);
}
