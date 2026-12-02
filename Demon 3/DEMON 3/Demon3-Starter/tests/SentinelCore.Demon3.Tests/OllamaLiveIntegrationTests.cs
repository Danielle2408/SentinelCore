using System.Net.Http;
using SentinelCore.Demon3.Core.AI;
using Xunit;
using Xunit.Abstractions;

namespace SentinelCore.Demon3.Tests;

public sealed class OllamaLiveIntegrationTests(ITestOutputHelper output)
{
    [Fact]
    public async Task LocalGemmaAdvisorReturnsValidatedAdviceWhenOptedIn()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("SENTINELCORE_LIVE_OLLAMA"), "1", StringComparison.Ordinal))
            return;

        using var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        var model = Environment.GetEnvironmentVariable("SENTINELCORE_LIVE_OLLAMA_MODEL");
        var options = string.IsNullOrWhiteSpace(model)
            ? OllamaAdvisorOptions.Default
            : OllamaAdvisorOptions.Default with { Model = model };
        var advisor = new OllamaAmbiguousCaseAdvisor(http, options);
        var observedAt = DateTimeOffset.UtcNow;
        var securityCase = new AmbiguousSecurityCase(
            "OLLAMA-LIVE-TEST-001",
            [new SecuritySignalSummary("ThreatMonitor", "THREAT_FINDING", "HIGH", 0.82,
                "Scénario de test local : un processus de script enfant a été observé; aucune action réelle n’est demandée.",
                ["D2-LIVE-TEST-1"], ["suspectProcesses=demo.exe"], observedAt)],
            [ContextRequestKind.D2_THREAT_DETAILS]);

        var outcome = await advisor.AnalyzeAsync(securityCase);
        output.WriteLine($"Modèle={outcome.Model}; statut={outcome.Status}; erreur={outcome.ErrorCode ?? "aucune"}; durée={outcome.DurationMilliseconds:0} ms");
        if (outcome.Advice is { } advice)
            output.WriteLine($"Risque={advice.RiskBand}; mesure={advice.SuggestedMeasure}; résumé={advice.Summary}");

        Assert.Equal(AdvisorStatus.Advised, outcome.Status);
        Assert.NotNull(outcome.Advice);
        Assert.Contains("D2-LIVE-TEST-1", outcome.Advice!.EvidenceRefs);
    }
}
