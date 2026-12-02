using SentinelCore.Demon3.Core.AI;
using Xunit;

namespace SentinelCore.Demon3.Tests;

public sealed class HybridAdvisorTests
{
    [Fact]
    public async Task FastValidLocalAdviceDoesNotCallGemini()
    {
        var cloudCalls = 0;
        var local = new StubAdvisor("ollama", (_, _) => Task.FromResult(Advised("ollama")));
        var cloud = new StubAdvisor("gemini", (_, _) =>
        {
            Interlocked.Increment(ref cloudCalls);
            return Task.FromResult(Advised("gemini"));
        });
        var hybrid = new HybridAmbiguousCaseAdvisor(local, cloud, localGracePeriod: TimeSpan.FromSeconds(1));

        var outcome = await hybrid.AnalyzeAsync(CreateCase());

        Assert.Equal("ollama", outcome.Model);
        Assert.Equal(0, cloudCalls);
    }

    [Fact]
    public async Task StartsGeminiWhenLocalHasNotRespondedBeforeGracePeriod()
    {
        var cloudCalls = 0;
        var local = new StubAdvisor("ollama", async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return AdvisorOutcome.Failure(AdvisorStatus.Unavailable, "ollama", "CANCELLED");
        });
        var cloud = new StubAdvisor("gemini", (_, _) =>
        {
            Interlocked.Increment(ref cloudCalls);
            return Task.FromResult(Advised("gemini"));
        });
        var hybrid = new HybridAmbiguousCaseAdvisor(local, cloud, localGracePeriod: TimeSpan.FromMilliseconds(20));

        var outcome = await hybrid.AnalyzeAsync(CreateCase());

        Assert.Equal("gemini", outcome.Model);
        Assert.Equal(1, cloudCalls);
    }

    private static AmbiguousSecurityCase CreateCase()
        => new("HYBRID-TEST-1", [], []);

    private static AdvisorOutcome Advised(string model)
        => new(AdvisorStatus.Advised,
            new RiskAdvice(AdviceRiskBand.GUARDED, 0.75, "Évaluation synthétique.", [], [], [], [], [],
                SuggestedMeasure.CONTINUE_MONITORING, "Mesure de test.", []),
            model, null, DateTimeOffset.UtcNow);

    private sealed class StubAdvisor(string model,
        Func<AmbiguousSecurityCase, CancellationToken, Task<AdvisorOutcome>> analyze) : IAmbiguousCaseAdvisor
    {
        public string Model => model;
        public Task<AdvisorOutcome> AnalyzeAsync(AmbiguousSecurityCase securityCase, CancellationToken cancellationToken = default)
            => analyze(securityCase, cancellationToken);
    }
}
