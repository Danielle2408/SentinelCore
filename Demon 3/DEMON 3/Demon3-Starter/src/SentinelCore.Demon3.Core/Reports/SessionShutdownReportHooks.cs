namespace SentinelCore.Demon3.Core.Reports;

/// <summary>Injectable, time-bounded callbacks used by the Windows session-ending message hook.</summary>
public sealed class SessionShutdownReportHooks
{
    private readonly Func<CancellationToken, Task> _snapshotBeforeShutdown;
    private readonly Func<CancellationToken, Task> _finalizeAfterShutdownAccepted;
    private readonly TimeSpan _waitBudget;

    public SessionShutdownReportHooks(Func<CancellationToken, Task> snapshotBeforeShutdown,
        Func<CancellationToken, Task> finalizeAfterShutdownAccepted, TimeSpan? waitBudget = null)
    {
        _snapshotBeforeShutdown = snapshotBeforeShutdown ?? throw new ArgumentNullException(nameof(snapshotBeforeShutdown));
        _finalizeAfterShutdownAccepted = finalizeAfterShutdownAccepted ?? throw new ArgumentNullException(nameof(finalizeAfterShutdownAccepted));
        _waitBudget = waitBudget ?? TimeSpan.FromSeconds(5);
        if (_waitBudget < TimeSpan.FromMilliseconds(100) || _waitBudget > TimeSpan.FromSeconds(10))
            throw new ArgumentOutOfRangeException(nameof(waitBudget), "Le hook Windows doit laisser l’arrêt continuer dans un délai borné de 100 ms à 10 s.");
    }

    public Task<bool> OnShutdownRequestedAsync(CancellationToken cancellationToken = default)
        => RunBoundedAsync(_snapshotBeforeShutdown, cancellationToken);

    public Task<bool> OnShutdownAcceptedAsync(CancellationToken cancellationToken = default)
        => RunBoundedAsync(_finalizeAfterShutdownAccepted, cancellationToken);

    private async Task<bool> RunBoundedAsync(Func<CancellationToken, Task> callback, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_waitBudget);
        try
        {
            await callback(timeout.Token).WaitAsync(_waitBudget, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested || cancellationToken.IsCancellationRequested) { return false; }
        catch (TimeoutException) { timeout.Cancel(); return false; }
    }
}
