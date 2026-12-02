using SentinelCore.Demon3.Core.Decision;
using SentinelCore.Demon3.Core.Reports;
using Xunit;

namespace SentinelCore.Demon3.Tests;

public sealed class RiskReportIncidentUpsertTests
{
    [Fact]
    public async Task RepeatedAndConcurrentSignalsKeepOneReportPerCorrelation()
    {
        var folder = Path.Combine(Path.GetTempPath(), "SentinelCore-D3-upsert-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new RiskReportStore(folder);
            var engine = new RiskDecisionEngine();
            var now = DateTimeOffset.UtcNow;
            var first = new DecisionEvidence("ThreatMonitor", "THREAT_FINDING", "HIGH", 0.91,
                "SUSPICIOUS_DOWNLOAD_CHAIN", ["D2-E1"], now, IsSynthetic: true);
            var firstDecision = engine.Evaluate("one-incident", [first]);
            var created = await store.SaveOrUpdateIncidentAsync(firstDecision, [first]);

            var second = first with { ReasonCode = "SCRIPT_CHAIN_CONFIRMED", EvidenceRefs = ["D2-E1", "D2-E2"], ObservedAtUtc = now.AddSeconds(1) };
            var updatedDecision = engine.Evaluate("one-incident", [first, second]);
            var updated = await store.SaveOrUpdateIncidentAsync(updatedDecision, [first, second]);

            Assert.Equal(created.ReportId, updated.ReportId);
            Assert.Equal(2, updated.Signals.Count);

            var concurrent = Enumerable.Range(0, 8).Select(index =>
            {
                var signal = second with { ReasonCode = $"PARALLEL_{index}", EvidenceRefs = [$"D2-{index}"], ObservedAtUtc = now.AddSeconds(index + 2) };
                var signals = new[] { first, signal };
                return store.SaveOrUpdateIncidentAsync(engine.Evaluate("one-incident", signals), signals);
            });
            await Task.WhenAll(concurrent);

            var reports = await store.ReadRecentAsync();
            Assert.Single(reports);
            Assert.Equal(created.ReportId, reports[0].ReportId);
            Assert.Single(Directory.GetFiles(folder, "*.json"));
            Assert.Single(Directory.GetFiles(folder, "*.txt"));
        }
        finally
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }
}
