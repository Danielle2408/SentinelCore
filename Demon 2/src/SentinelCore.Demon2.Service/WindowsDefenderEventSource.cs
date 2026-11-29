using System.Diagnostics.Eventing.Reader;
using Microsoft.Win32;
using System.Runtime.Versioning;
using System.Threading.Channels;
using SentinelCore.Demon2.Core;

namespace SentinelCore.Demon2.Service;

[SupportedOSPlatform("windows")]
public sealed class WindowsDefenderEventSource(string? bookmarkXml = null)
    : IEventSource<SysmonRecord>, IEventSourceHealthProvider, IEventCursorSource, IAsyncDisposable
{
    public const string ChannelName = "Microsoft-Windows-Windows Defender/Operational";
    private const string EventFilter = "*[System[(EventID=1116 or EventID=1117 or EventID=1125 or EventID=1126 or EventID=5001 or EventID=5010)]]";
    private readonly Channel<SysmonRecord> _records = Channel.CreateBounded<SysmonRecord>(new BoundedChannelOptions(1024)
    {
        FullMode = BoundedChannelFullMode.Wait,
        SingleReader = true,
        SingleWriter = false
    });
    private readonly CancellationTokenSource _disposeStop = new();
    private EventLogWatcher? _watcher;
    private TaskCompletionSource? _watcherFailure;
    private Task? _watchTask;
    private volatile string? _bookmarkXml = bookmarkXml;
    private long _dropped;
    private int _queueDepth;
    private DateTimeOffset? _lastEventUtc;
    private DateTimeOffset? _startedAtUtc;
    private string? _error;
    private int _disposeStarted;
    private bool _started;
    private volatile bool _disposed;

    public string Name => "WindowsDefender";

    public async IAsyncEnumerable<SysmonRecord> ReadAllAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows Defender Event Log requires Windows.");
        if (_started) throw new InvalidOperationException("A Defender source instance can only be consumed once.");
        _started = true;
        using var watchStop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeStop.Token);
        _watchTask = WatchLoopAsync(watchStop.Token);
        try
        {
            await foreach (var record in _records.Reader.ReadAllAsync(cancellationToken))
            {
                Interlocked.Decrement(ref _queueDepth);
                yield return record;
            }
        }
        finally
        {
            watchStop.Cancel();
            if (_watchTask is not null) await _watchTask.ConfigureAwait(false);
        }
    }

    public EventSourceHealth GetHealth()
    {
        var state = TelemetryHealthMonitor.ClassifySourceState(_watcher?.Enabled == true, _error);
        var detail = _error ?? ReadNetworkProtectionStatus();
        return new(state, Interlocked.Read(ref _dropped), detail, _lastEventUtc,
            Volatile.Read(ref _queueDepth), _startedAtUtc);
    }

    private static string ReadNetworkProtectionStatus()
    {
        try
        {
            const string policyPath = @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection";
            const string defaultPath = @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection";
            using var policy = Registry.LocalMachine.OpenSubKey(policyPath, writable: false);
            using var fallback = policy is null ? Registry.LocalMachine.OpenSubKey(defaultPath, writable: false) : null;
            var configured = policy?.GetValue("EnableNetworkProtection") ?? fallback?.GetValue("EnableNetworkProtection");
            return configured switch
            {
                0 => "Network Protection désactivée : D2 ne recevra pas ses événements web.",
                1 => "Network Protection configurée en mode blocage.",
                2 => "Network Protection configurée en mode audit (les connexions ne sont pas bloquées).",
                _ => "État Network Protection non confirmé par le paramètre Windows local."
            };
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return "État Network Protection illisible (" + ex.GetType().Name + ").";
        }
    }

    private async Task WatchLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && !_disposed)
        {
            try
            {
                var query = new EventLogQuery(ChannelName, PathType.LogName, EventFilter);
                var bookmark = string.IsNullOrWhiteSpace(_bookmarkXml) ? null : new EventBookmark(_bookmarkXml);
                _watcherFailure = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                // First launch observes new alerts only; after a persisted cursor, read events written since it.
                _watcher = new EventLogWatcher(query, bookmark, readExistingEvents: bookmark is not null);
                _watcher.EventRecordWritten += OnEventRecordWritten;
                _watcher.Enabled = true;
                _startedAtUtc = DateTimeOffset.UtcNow;
                _error = null;
                await _watcherFailure.Task.WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                _error = $"Windows Defender Event Log unavailable ({ex.GetType().Name}).";
                _startedAtUtc ??= DateTimeOffset.UtcNow;
                QueueSourceError(_error);
            }
            finally
            {
                if (_watcher is not null)
                {
                    _watcher.EventRecordWritten -= OnEventRecordWritten;
                    _watcher.Dispose();
                    _watcher = null;
                }
            }
            if (!_disposed && !ct.IsCancellationRequested)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }
    }

    private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
    {
        if (e.EventException is not null)
        {
            _error = $"Windows Defender watcher failed ({e.EventException.GetType().Name}).";
            QueueSourceError(_error);
            _watcherFailure?.TrySetResult();
            return;
        }
        if (e.EventRecord is not { } record) return;
        using (record)
        {
            try
            {
                var entry = new SysmonRecord(record.ToXml(), record.Bookmark?.BookmarkXml, SourceName: Name);
                Interlocked.Increment(ref _queueDepth);
                if (_records.Writer.TryWrite(entry))
                {
                    _lastEventUtc = DateTimeOffset.UtcNow;
                    if (_watcher?.Enabled == true) _error = null;
                }
                else
                {
                    Interlocked.Decrement(ref _queueDepth);
                    Interlocked.Increment(ref _dropped);
                    _error = "Windows Defender event queue is full; a telemetry record was dropped.";
                }
            }
            catch (Exception ex)
            {
                Interlocked.Increment(ref _dropped);
                _error = $"Windows Defender event could not be read ({ex.GetType().Name}).";
                QueueSourceError(_error);
            }
        }
    }

    private void QueueSourceError(string message)
    {
        Interlocked.Increment(ref _queueDepth);
        if (!_records.Writer.TryWrite(new SysmonRecord("", null, message, Name)))
            Interlocked.Decrement(ref _queueDepth);
    }

    public void CommitCursor(string cursor) => _bookmarkXml = cursor;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) != 0) return;
        _disposed = true;
        _disposeStop.Cancel();
        _records.Writer.TryComplete();
        _watcher?.Dispose();
        try { if (_watchTask is not null) await _watchTask.ConfigureAwait(false); }
        finally { _disposeStop.Dispose(); }
    }
}
