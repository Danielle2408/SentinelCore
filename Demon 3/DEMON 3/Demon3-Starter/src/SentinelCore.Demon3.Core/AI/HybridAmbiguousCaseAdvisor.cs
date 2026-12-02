namespace SentinelCore.Demon3.Core.AI;

/// <summary>Tries local Ollama first and starts Gemini if no valid local advice arrives within the grace period.</summary>
public sealed class HybridAmbiguousCaseAdvisor(
    IAmbiguousCaseAdvisor localAdvisor,
    IAmbiguousCaseAdvisor cloudFallback,
    Action<string>? notice = null,
    TimeSpan? localGracePeriod = null) : IAmbiguousCaseAdvisor
{
    private readonly TimeSpan _localGracePeriod = localGracePeriod ?? TimeSpan.FromSeconds(2);

    public string Model => $"{localAdvisor.Model} (Gemini après {_localGracePeriod.TotalSeconds:0.#} s)";

    public async Task<AdvisorOutcome> AnalyzeAsync(AmbiguousSecurityCase securityCase, CancellationToken cancellationToken = default)
    {
        using var localCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var localTask = localAdvisor.AnalyzeAsync(securityCase, localCancellation.Token);
        var graceTask = Task.Delay(_localGracePeriod, cancellationToken);
        var first = await Task.WhenAny(localTask, graceTask).ConfigureAwait(false);

        if (first == localTask)
        {
            var localOutcome = await localTask.ConfigureAwait(false);
            if (IsAdvised(localOutcome)) return localOutcome;
            notice?.Invoke($"Ollama local n’a pas fourni d’avis validé ({localOutcome.ErrorCode ?? localOutcome.Status.ToString()}); bascule vers Gemini.");
            var cloudOutcome = await cloudFallback.AnalyzeAsync(securityCase, cancellationToken).ConfigureAwait(false);
            return SelectOutcome(localOutcome, cloudOutcome);
        }

        cancellationToken.ThrowIfCancellationRequested();
        notice?.Invoke($"Ollama local n’a pas répondu en {_localGracePeriod.TotalSeconds:0.#} s; Gemini est sollicité en parallèle.");
        using var cloudCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var cloudTask = cloudFallback.AnalyzeAsync(securityCase, cloudCancellation.Token);
        var winner = await Task.WhenAny(localTask, cloudTask).ConfigureAwait(false);

        if (winner == localTask)
        {
            var localOutcome = await localTask.ConfigureAwait(false);
            if (IsAdvised(localOutcome))
            {
                cloudCancellation.Cancel();
                return localOutcome;
            }
            var cloudOutcome = await cloudTask.ConfigureAwait(false);
            return SelectOutcome(localOutcome, cloudOutcome);
        }

        var firstCloudOutcome = await cloudTask.ConfigureAwait(false);
        if (IsAdvised(firstCloudOutcome))
        {
            localCancellation.Cancel();
            return firstCloudOutcome;
        }
        var delayedLocalOutcome = await localTask.ConfigureAwait(false);
        return SelectOutcome(delayedLocalOutcome, firstCloudOutcome);
    }

    private static bool IsAdvised(AdvisorOutcome outcome)
        => outcome.Status == AdvisorStatus.Advised && outcome.Advice is not null;

    private static AdvisorOutcome SelectOutcome(AdvisorOutcome local, AdvisorOutcome cloud)
    {
        if (IsAdvised(local)) return local;
        if (IsAdvised(cloud)) return cloud;
        var combinedError = string.IsNullOrWhiteSpace(local.ErrorCode)
            ? cloud.ErrorCode
            : $"{local.ErrorCode} -> {cloud.ErrorCode ?? cloud.Status.ToString()}";
        return cloud with { ErrorCode = combinedError };
    }
}
