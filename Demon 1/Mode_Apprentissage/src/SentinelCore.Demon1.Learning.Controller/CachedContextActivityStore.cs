using System.Collections.Concurrent;

namespace SentinelCore.Demon1.Learning.Controller;

/// <summary>
/// Caches recent DPAPI-decrypted context activity per profile so 15-second telemetry ticks
/// and D3 context requests avoid decrypting 5,000 SQLite rows on every window.
/// </summary>
internal sealed class CachedContextActivityStore(string databasePath, int contextRetentionDays)
{
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromMinutes(10);
    private readonly string _databasePath = Path.GetFullPath(databasePath);
    private readonly int _retentionDays = Math.Clamp(contextRetentionDays, 1, 90);
    private readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.Ordinal);

    public IReadOnlyList<ContextActivityObservation> GetRecent(
        string sid,
        string profileId,
        ContextActivityObservation? latestObservation = null)
    {
        var key = sid + "|" + profileId;
        var now = DateTimeOffset.UtcNow;
        var entry = _entries.GetOrAdd(key, _ => new CacheEntry());
        lock (entry.Gate)
        {
            if (!entry.Loaded || now - entry.LoadedAtUtc >= RefreshInterval)
            {
                using var repository = new SqliteLearningProfileRepository(_databasePath, _retentionDays);
                entry.Rows.Clear();
                entry.Rows.AddRange(repository.ReadRecentContextActivity(sid, profileId, 5000));
                entry.Loaded = true;
                entry.LoadedAtUtc = now;
            }

            if (latestObservation is not null
                && string.Equals(latestObservation.ProfileId, profileId, StringComparison.Ordinal)
                && (entry.Rows.Count == 0 || latestObservation.ObservedAtUtc > entry.Rows[0].ObservedAtUtc))
            {
                entry.Rows.Insert(0, latestObservation);
                if (entry.Rows.Count > 5000) entry.Rows.RemoveRange(5000, entry.Rows.Count - 5000);
            }

            return entry.Rows.ToArray();
        }
    }

    private sealed class CacheEntry
    {
        public object Gate { get; } = new();
        public List<ContextActivityObservation> Rows { get; } = [];
        public bool Loaded { get; set; }
        public DateTimeOffset LoadedAtUtc { get; set; }
    }
}
