namespace SentinelCore.Demon2.Core;

/// <summary>Builds a bounded evidence graph from process, parent, file path, and network identities.</summary>
public sealed class TemporalCorrelator
{
    private readonly IEventStore _store;
    private readonly TimeSpan _window;
    private readonly int _maxBufferedEvents;

    public TemporalCorrelator(IEventStore store, TimeSpan? window = null, int maxBufferedEvents = 4096)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _window = window ?? TimeSpan.FromMinutes(10);
        if (_window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBufferedEvents);
        _maxBufferedEvents = maxBufferedEvents;
    }

    public async Task<IReadOnlyList<CanonicalEvent>> GetRelatedEventsAsync(CanonicalEvent current, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        var lowerBound = current.TimestampUtc.Subtract(_window);
        var candidates = await _store.LoadRecentEventsAsync(lowerBound, _maxBufferedEvents, cancellationToken);
        return GetRelatedEvents(current, candidates);
    }

    public IReadOnlyList<CanonicalEvent> GetRelatedEvents(CanonicalEvent current, IReadOnlyCollection<CanonicalEvent> bufferedCandidates)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(bufferedCandidates);
        var lowerBound = current.TimestampUtc.Subtract(_window);
        var upperBound = current.TimestampUtc.Add(_window);
        var currentIdentity = EventIdentity(current);
        var candidates = bufferedCandidates
            .Where(x => x.TimestampUtc >= lowerBound && x.TimestampUtc <= upperBound)
            .DistinctBy(EventIdentity)
            .Select(x => new IndexedCandidate(EventIdentity(x), x, ProcessKeys(x), PathKeys(x), DomainKeys(x)))
            .ToArray();

        var related = new Dictionary<string, CanonicalEvent>(StringComparer.Ordinal)
        {
            [currentIdentity] = current
        };
        var processKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pathKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var domainKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        processKeys.UnionWith(ProcessKeys(current));
        pathKeys.UnionWith(PathKeys(current));
        domainKeys.UnionWith(DomainKeys(current));

        var remaining = new List<IndexedCandidate>(candidates.Length);
        foreach (var candidate in candidates)
            if (!string.Equals(candidate.Identity, currentIdentity, StringComparison.Ordinal))
                remaining.Add(candidate);

        var changed = true;
        while (changed && remaining.Count > 0)
        {
            changed = false;
            for (var i = remaining.Count - 1; i >= 0; i--)
            {
                var candidate = remaining[i];
                if (!candidate.Process.Overlaps(processKeys)
                    && !candidate.Paths.Overlaps(pathKeys)
                    && !candidate.Domains.Overlaps(domainKeys))
                    continue;
                related[candidate.Identity] = candidate.Event;
                processKeys.UnionWith(candidate.Process);
                pathKeys.UnionWith(candidate.Paths);
                domainKeys.UnionWith(candidate.Domains);
                remaining.RemoveAt(i);
                changed = true;
            }
        }

        return related.Values.OrderBy(x => x.TimestampUtc).ThenBy(x => x.Source, StringComparer.Ordinal)
            .ThenBy(x => x.SourceEventId, StringComparer.Ordinal).ToArray();
    }

    private sealed record IndexedCandidate(
        string Identity,
        CanonicalEvent Event,
        HashSet<string> Process,
        HashSet<string> Paths,
        HashSet<string> Domains);

    private static HashSet<string> ProcessKeys(CanonicalEvent item)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Add("guid", item.ProcessGuid);
        Add("pid", item.ProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Add("guid", item.ParentProcessGuid);
        Add("pid", item.ParentProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return keys;

        void Add(string type, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value)) keys.Add(type + ":" + value.Trim());
        }
    }

    private static HashSet<string> PathKeys(CanonicalEvent item)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Add(item.ImagePath);
        Add(item.TargetPath);
        if (item.Fields is not null && item.Fields.TryGetValue("targetObject", out var targetObject)) Add(targetObject);
        return keys;

        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var path = value.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
            if (path.Length > 0) keys.Add("path:" + path);
        }
    }

    private static HashSet<string> DomainKeys(CanonicalEvent item)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Add(item.RemoteHost);
        if (item.Fields is not null)
        {
            Add(item.Fields.GetValueOrDefault("queryName"));
            Add(item.Fields.GetValueOrDefault("destinationHostname"));
        }
        return keys;

        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var host = value.Trim().TrimEnd('.').Trim('[', ']').ToLowerInvariant();
            if (host.Length > 0) keys.Add("host:" + host);
        }
    }

    private static string EventIdentity(CanonicalEvent item) => item.Source + ":" + item.SourceEventId;
}
