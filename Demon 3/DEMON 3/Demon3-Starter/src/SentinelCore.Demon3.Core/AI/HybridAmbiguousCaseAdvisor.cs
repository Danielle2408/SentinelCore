namespace SentinelCore.Demon3.Core.AI;

/// <summary>Calls the primary cloud advisor (Gemini) first, and seamlessly falls back to local Ollama if unreachable or rejected.</summary>
public sealed class HybridAmbiguousCaseAdvisor(
    IAmbiguousCaseAdvisor primary,
    IAmbiguousCaseAdvisor fallback,
    Action<string>? notice = null) : IAmbiguousCaseAdvisor
{
    public string Model => $"{primary.Model} (repli {fallback.Model})";

    public async Task<AdvisorOutcome> AnalyzeAsync(AmbiguousSecurityCase securityCase, CancellationToken cancellationToken = default)
    {
        var primaryOutcome = await primary.AnalyzeAsync(securityCase, cancellationToken).ConfigureAwait(false);
        if (primaryOutcome.Status == AdvisorStatus.Advised && primaryOutcome.Advice is not null)
            return primaryOutcome;

        notice?.Invoke($"IA principale ({primary.Model}) indisponible ou écartée ({primaryOutcome.ErrorCode ?? primaryOutcome.Status.ToString()}); bascule sur {fallback.Model}.");
        var fallbackOutcome = await fallback.AnalyzeAsync(securityCase, cancellationToken).ConfigureAwait(false);
        if (fallbackOutcome.Status == AdvisorStatus.Advised && fallbackOutcome.Advice is not null)
            return fallbackOutcome;

        var combinedError = string.IsNullOrWhiteSpace(primaryOutcome.ErrorCode)
            ? fallbackOutcome.ErrorCode
            : $"{primaryOutcome.ErrorCode} -> {fallbackOutcome.ErrorCode ?? fallbackOutcome.Status.ToString()}";
        return fallbackOutcome with { ErrorCode = combinedError };
    }
}
