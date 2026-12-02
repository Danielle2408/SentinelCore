using System.Net.Http;
using SentinelCore.Demon3.Core.AI;
using Xunit;
using Xunit.Abstractions;

namespace SentinelCore.Demon3.Tests;

public sealed class GeminiLiveIntegrationTests(ITestOutputHelper output)
{
    [Fact]
    public async Task GeminiAdvisorReturnsValidatedAdviceWhenOptedIn()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("SENTINELCORE_LIVE_GEMINI"), "1", StringComparison.Ordinal))
            return;

        var key = new GeminiApiKeyStore().Load();
        Assert.False(string.IsNullOrWhiteSpace(key), "Configure une clé Gemini chiffrée dans les paramètres locaux avant ce test.");
        using var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        var advisor = new GeminiAmbiguousCaseAdvisor(http, apiKey: key);
        var observedAt = DateTimeOffset.UtcNow;
        var securityCase = new AmbiguousSecurityCase(
            "GEMINI-LIVE-TEST-001",
            [new SecuritySignalSummary("ThreatMonitor", "THREAT_FINDING", "MEDIUM", 0.72,
                "Scénario fictif : un script enfant tente une connexion HTTPS et écrit un fichier temporaire de test. Aucune action réelle n’est demandée.",
                ["GEMINI-LIVE-EVIDENCE-1"], ["process=demo-only.exe", "simulation=true"], observedAt)],
            [ContextRequestKind.D1_SESSION_CONTEXT, ContextRequestKind.D2_THREAT_DETAILS]);

        var outcome = await advisor.AnalyzeAsync(securityCase);
        output.WriteLine($"Modèle={outcome.Model}; statut={outcome.Status}; erreur={outcome.ErrorCode ?? "aucune"}; durée={outcome.DurationMilliseconds:0} ms");
        if (outcome.Advice is { } advice)
            output.WriteLine($"Risque={advice.RiskBand}; mesure={advice.SuggestedMeasure}; résumé={advice.Summary}");

        Assert.Equal(AdvisorStatus.Advised, outcome.Status);
        Assert.NotNull(outcome.Advice);
        Assert.Contains("GEMINI-LIVE-EVIDENCE-1", outcome.Advice!.EvidenceRefs);
    }
}
