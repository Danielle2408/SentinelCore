using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading.Channels;
using System.Xml.Linq;
using SentinelCore.Demon2.Core;

namespace SentinelCore.Demon2.Service;

/// <summary>
/// Least-privilege fallback for process-start visibility. It polls the native Windows
/// process snapshot API, so it does not depend on Sysmon, WMI permissions, or script logging.
/// Short-lived processes can be missed between polls; Defender remains the detection engine.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsProcessStartEventSource : IEventSource<SysmonRecord>, IEventSourceHealthProvider, IAsyncDisposable
{
    private const int QueueCapacity = 2048;
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(1500);
    private readonly Channel<SysmonRecord> _records = Channel.CreateBounded<SysmonRecord>(new BoundedChannelOptions(QueueCapacity)
    {
        FullMode = BoundedChannelFullMode.Wait,
        SingleReader = true,
        SingleWriter = false
    });
    private readonly CancellationTokenSource _disposeStop = new();
    private Task? _watchTask;
    private long _dropped;
    private int _queueDepth;
    private int _started;
    private int _disposed;
    private long _nextRecordId = DateTimeOffset.UtcNow.UtcDateTime.ToFileTimeUtc();
    private volatile string? _error;
    private DateTimeOffset? _startedAtUtc;
    private DateTimeOffset? _lastEventUtc;

    public string Name => "WindowsProcessMonitor";

    public async IAsyncEnumerable<SysmonRecord> ReadAllAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("The process snapshot monitor requires Windows.");
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("The process-start source can only be consumed once.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeStop.Token);
        _watchTask = WatchAsync(linked.Token);
        try
        {
            await foreach (var record in _records.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                Interlocked.Decrement(ref _queueDepth);
                yield return record;
            }
        }
        finally
        {
            linked.Cancel();
            if (_watchTask is not null) await _watchTask.ConfigureAwait(false);
        }
    }

    public EventSourceHealth GetHealth()
    {
        var active = _watchTask is { IsCompleted: false };
        var drops = Interlocked.Read(ref _dropped);
        var error = _error ?? (drops > 0 ? $"Le capteur natif a perdu {drops} événement(s) de démarrage de processus." : null);
        var state = !active ? TelemetryState.Unavailable
            : error is not null ? TelemetryState.Degraded
            : TelemetryState.Available;
        return new(state, drops, error, _lastEventUtc, Volatile.Read(ref _queueDepth), _startedAtUtc);
    }

    private async Task WatchAsync(CancellationToken token)
    {
        HashSet<int>? previous = null;
        while (!token.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
        {
            try
            {
                var current = ReadProcessSnapshot();
                var now = DateTimeOffset.UtcNow;
                if (previous is null)
                {
                    // Establish a baseline; do not report every process already running at D2 startup.
                    previous = current.Select(x => x.ProcessId).ToHashSet();
                    _startedAtUtc ??= now;
                }
                else
                {
                    var known = previous;
                    foreach (var process in current)
                    {
                        if (known.Contains(process.ProcessId)) continue;
                        QueueProcessStart(process, now);
                    }
                    previous = current.Select(x => x.ProcessId).ToHashSet();
                }
                _error = null;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException)
            {
                _error = $"Le relevé natif des processus a échoué ({ex.GetType().Name}).";
                QueueSourceError(_error);
            }

            try { await Task.Delay(PollInterval, token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { break; }
        }
        _records.Writer.TryComplete();
    }

    private void QueueProcessStart(ProcessSnapshot process, DateTimeOffset observedAtUtc)
    {
        var recordId = Interlocked.Increment(ref _nextRecordId);
        var xml = BuildEventXml(observedAtUtc, recordId, process.ProcessName, process.ProcessId,
            process.ParentProcessId, TryGetSessionId(process.ProcessId));
        var record = new SysmonRecord(xml, null, SourceName: Name);
        if (!_records.Writer.TryWrite(record))
        {
            Interlocked.Increment(ref _dropped);
            _error = "La file du capteur natif de processus est pleine.";
            return;
        }
        Interlocked.Increment(ref _queueDepth);
        _lastEventUtc = observedAtUtc;
    }

    private static List<ProcessSnapshot> ReadProcessSnapshot()
    {
        var snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var entry = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            var processes = new List<ProcessSnapshot>(256);
            if (!Process32First(snapshot, ref entry)) throw new Win32Exception(Marshal.GetLastWin32Error());
            do
            {
                var name = entry.szExeFile;
                if (entry.th32ProcessID != 0 && !string.IsNullOrWhiteSpace(name) && !name.Any(char.IsControl))
                    processes.Add(new ProcessSnapshot(checked((int)entry.th32ProcessID), checked((int)entry.th32ParentProcessID), name));
                entry.dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>();
            } while (Process32Next(snapshot, ref entry));
            return processes;
        }
        finally { CloseHandle(snapshot); }
    }

    private static int TryGetSessionId(int processId) =>
        ProcessIdToSessionId((uint)processId, out var sessionId) && sessionId <= int.MaxValue ? (int)sessionId : 0;

    private static string BuildEventXml(DateTimeOffset timestamp, long recordId, string processName,
        int processId, int parentProcessId, int sessionId)
    {
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        return new XDocument(new XElement(ns + "Event",
            new XElement(ns + "System",
                new XElement(ns + "Provider", new XAttribute("Name", "SentinelCore.ProcessSnapshot")),
                new XElement(ns + "EventID", 1),
                new XElement(ns + "EventRecordID", recordId.ToString(CultureInfo.InvariantCulture)),
                new XElement(ns + "TimeCreated", new XAttribute("SystemTime", timestamp.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))),
                new XElement(ns + "Channel", "SentinelCore/ProcessMonitor")),
            new XElement(ns + "EventData",
                new XElement(ns + "Data", new XAttribute("Name", "ProcessId"), processId.ToString(CultureInfo.InvariantCulture)),
                new XElement(ns + "Data", new XAttribute("Name", "ParentProcessId"), parentProcessId.ToString(CultureInfo.InvariantCulture)),
                new XElement(ns + "Data", new XAttribute("Name", "SessionId"), sessionId.ToString(CultureInfo.InvariantCulture)),
                new XElement(ns + "Data", new XAttribute("Name", "Image"), processName),
                new XElement(ns + "Data", new XAttribute("Name", "ProcessName"), processName),
                new XElement(ns + "Data", new XAttribute("Name", "ProcessMonitorMode"), "NativeProcessSnapshot_Polling"))))
            .ToString(SaveOptions.DisableFormatting);
    }

    private void QueueSourceError(string reason)
    {
        var xml = new XDocument(new XElement("SourceError", reason)).ToString(SaveOptions.DisableFormatting);
        if (_records.Writer.TryWrite(new SysmonRecord(xml, null, reason, Name))) Interlocked.Increment(ref _queueDepth);
        else Interlocked.Increment(ref _dropped);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _disposeStop.Cancel();
        _records.Writer.TryComplete();
        try { if (_watchTask is not null) await _watchTask.ConfigureAwait(false); }
        finally { _disposeStop.Dispose(); }
    }

    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }

    private sealed record ProcessSnapshot(int ProcessId, int ParentProcessId, string ProcessName);

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool Process32First(IntPtr snapshot, ref PROCESSENTRY32 entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool Process32Next(IntPtr snapshot, ref PROCESSENTRY32 entry);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
}
