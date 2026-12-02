using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Channels;
using SentinelCore.Demon3.Core.AI;
using SentinelCore.Demon3.Core.Decision;
using SentinelCore.Demon3.Core.Reports;

namespace SentinelCore.Demon3.Core.Notifications;

/// <summary>Queues high-risk reports locally and retries Telegram delivery while D3 is running.</summary>
public sealed class TelegramReportNotifier(RiskReportStore reports, TelegramAlertSettingsStore settings,
    TelegramBotApiClient client, Action<string>? notice = null, TelegramAlertOutboxStore? outbox = null)
{
    private static readonly TimeSpan SimilarIncidentWindow = TimeSpan.FromMinutes(5);
    private readonly Channel<RiskReport> _queue = Channel.CreateBounded<RiskReport>(new BoundedChannelOptions(64)
    {
        FullMode = BoundedChannelFullMode.Wait,
        SingleReader = true,
        SingleWriter = false
    });
    private readonly ConcurrentQueue<string> _urgentAlerts = new();
    private readonly SemaphoreSlim _urgentSignal = new(0, int.MaxValue);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _queuedCases = new(StringComparer.Ordinal);
    private readonly TelegramAlertOutboxStore _outbox = outbox ?? new TelegramAlertOutboxStore();

    public bool QueueIfImportant(RiskReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        // Local simulations exercise D2→D3 and must never leave the machine as Telegram alerts.
        if (report.Signals.Any(signal => signal.IsSynthetic)) return false;
        if (!IsImportant(report)) return false;
        var caseKey = BuildDedupeKey(report) ?? "correlation:" + report.Decision.CorrelationId;
        PruneOldCases();
        if (!TryReserveCase(caseKey, DateTimeOffset.UtcNow)) return false;
        if (_queue.Writer.TryWrite(report)) return true;
        _queuedCases.TryRemove(caseKey, out _);
        notice?.Invoke("Telegram : file d’envoi pleine; le rapport reste enregistré localement.");
        return false;
    }

    public bool QueueSecurityAlert(string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return false;
        if (_urgentAlerts.Count >= 32) return false;
        _urgentAlerts.Enqueue(message.Length <= 4000 ? message : message[..4000]);
        _urgentSignal.Release();
        return true;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        foreach (var entry in _outbox.ReadAll())
            _queuedCases.TryAdd(entry.DedupeKey ?? "correlation:" + entry.CorrelationId, entry.QueuedAtUtc);

        Task<bool>? waitingForInput = null;
        Task? waitingForUrgent = null;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await FlushUrgentAlertsAsync(cancellationToken).ConfigureAwait(false);
            while (_queue.Reader.TryRead(out var incoming))
            {
                var destination = settings.Load();
                if (destination is not { Enabled: true })
                {
                    var key = BuildDedupeKey(incoming) ?? "correlation:" + incoming.Decision.CorrelationId;
                    _queuedCases.TryRemove(key, out _);
                    continue;
                }
                if (!_outbox.TryEnqueue(incoming.ReportId, incoming.Decision.CorrelationId, BuildDedupeKey(incoming)))
                    notice?.Invoke("Telegram : alerte déjà en attente/envoyée, ou file persistante pleine.");
            }

            var currentSettings = settings.Load();
            if (currentSettings is not { Enabled: true })
            {
                _outbox.RemovePending();
            }
            else
            {
                foreach (var pending in _outbox.ReadAll()
                    .Where(x => !x.Delivered && x.NextAttemptAtUtc <= DateTimeOffset.UtcNow))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await DeliverAsync(pending, currentSettings, cancellationToken).ConfigureAwait(false);
                }
            }

            var nextAttempt = _outbox.ReadAll().Where(x => !x.Delivered)
                .Select(x => (DateTimeOffset?)x.NextAttemptAtUtc).Min();
            waitingForInput ??= _queue.Reader.WaitToReadAsync(cancellationToken).AsTask();
            waitingForUrgent ??= _urgentSignal.WaitAsync(cancellationToken);
            if (nextAttempt is null)
            {
                var ready = await Task.WhenAny(waitingForInput, waitingForUrgent).ConfigureAwait(false);
                if (ready == waitingForInput)
                {
                    if (!await waitingForInput.ConfigureAwait(false)) return;
                    waitingForInput = null;
                }
                else
                {
                    await waitingForUrgent.ConfigureAwait(false);
                    waitingForUrgent = null;
                }
                continue;
            }

            var delay = nextAttempt.Value - DateTimeOffset.UtcNow;
            if (delay <= TimeSpan.Zero) continue;
            var delayed = Task.Delay(delay, cancellationToken);
            var completed = await Task.WhenAny(waitingForInput, waitingForUrgent, delayed).ConfigureAwait(false);
            if (completed == waitingForInput)
            {
                if (!await waitingForInput.ConfigureAwait(false)) return;
                waitingForInput = null;
            }
            else if (completed == waitingForUrgent)
            {
                await waitingForUrgent.ConfigureAwait(false);
                waitingForUrgent = null;
            }
            else await delayed.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }
    }

    private async Task FlushUrgentAlertsAsync(CancellationToken cancellationToken)
    {
        if (_urgentAlerts.IsEmpty) return;
        var destination = settings.Load();
        while (_urgentAlerts.TryDequeue(out var text))
        {
            if (destination is not { Enabled: true }) continue;
            var result = await client.SendMessageAsync(destination, text, cancellationToken).ConfigureAwait(false);
            if (!result.Succeeded)
                notice?.Invoke($"Telegram : alerte urgente non remise ({result.ReasonCode}).");
            else
                notice?.Invoke("Telegram : notification de sécurité envoyée.");
        }
    }

    private async Task DeliverAsync(TelegramAlertOutboxEntry pending, TelegramAlertSettings destination, CancellationToken token)
    {
        try
        {
            var report = await reports.ReadByIdAsync(pending.ReportId, token).ConfigureAwait(false);
            if (report is null)
            {
                _outbox.MarkDelivered(pending.ReportId);
                notice?.Invoke($"Telegram : rapport local introuvable ({pending.ReportId:N}); envoi abandonné.");
                return;
            }

            var caption = BuildCaption(report);
            var pdf = await reports.CreatePdfAsync(report.ReportId, token).ConfigureAwait(false);
            TelegramDeliveryResult result;
            if (pdf is { Length: > 0 and <= 10 * 1024 * 1024 })
            {
                try
                {
                    var fileName = $"SentinelCore-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{report.ReportId:N}.pdf";
                    result = await client.SendPdfAsync(destination, caption, pdf, fileName, token).ConfigureAwait(false);
                }
                finally { CryptographicOperations.ZeroMemory(pdf); }
            }
            else
            {
                result = await client.SendMessageAsync(destination, caption, token).ConfigureAwait(false);
            }

            if (result.Succeeded)
            {
                _outbox.MarkDelivered(pending.ReportId);
                notice?.Invoke($"Telegram : alerte {report.Decision.Risk} envoyée; rapport D3 {report.ReportId:N}.");
                return;
            }

            var attempts = pending.Attempts + 1;
            var backoffSeconds = Math.Min(300, 5 * Math.Pow(2, Math.Min(attempts - 1, 6)));
            _outbox.ScheduleRetry(pending.ReportId, attempts, DateTimeOffset.UtcNow.AddSeconds(backoffSeconds));
            notice?.Invoke($"Telegram : envoi non confirmé ({result.ReasonCode}); nouvelle tentative automatique dans {backoffSeconds:0} s. Rapport conservé localement.");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            var attempts = pending.Attempts + 1;
            var backoffSeconds = Math.Min(300, 5 * Math.Pow(2, Math.Min(attempts - 1, 6)));
            _outbox.ScheduleRetry(pending.ReportId, attempts, DateTimeOffset.UtcNow.AddSeconds(backoffSeconds));
            notice?.Invoke($"Telegram : échec temporaire; nouvelle tentative dans {backoffSeconds:0} s. Rapport conservé localement.");
        }
    }

    private static bool IsImportant(RiskReport report)
        => report.Decision.Risk is RiskLevel.HIGH or RiskLevel.CRITICAL
            || ((int)report.Decision.Risk >= (int)RiskLevel.ELEVATED
                && (report.AiAdvice?.Status is AdvisorStatus.Unavailable or AdvisorStatus.InvalidResponse
                    || report.AiAdvice?.Advice?.RiskBand == AdviceRiskBand.UNCERTAIN))
            || report.Decision.ReasonCodes.Any(code => code is "IDENTITY_LOCK_TRIGGERED"
                or "IDENTITY_LOCK_FAILED_OR_EXPIRED" or "OWNER_IDENTITY_DOUBT_HIGH" or "SPOOF_SUSPECTED");

    private static string BuildCaption(RiskReport report)
    {
        var risk = report.Decision.Risk switch
        {
            RiskLevel.CRITICAL => "CRITIQUE", RiskLevel.HIGH => "ÉLEVÉ", RiskLevel.ELEVATED => "IMPORTANT",
            RiskLevel.LOW => "FAIBLE", _ => "INDÉTERMINÉ"
        };
        var decision = report.Decision.Decision switch
        {
            DecisionKind.MONITOR => "Surveillance continue",
            DecisionKind.REQUEST_CONTEXT => "Collecte de contexte complémentaire",
            DecisionKind.REQUIRE_OWNER_CONFIRMATION => "Confirmation du propriétaire requise",
            DecisionKind.RUN_BOUNDED_SCAN => "Analyse Microsoft Defender recommandée",
            DecisionKind.CONTAINMENT_REVIEW => "Revue de confinement requise",
            DecisionKind.CAPABILITY_GAP => "Capacité manquante identifiée",
            DecisionKind.SAFE_DEGRADED => "Posture prudente (télémétrie partielle)",
            _ => "Mesure définie par SentinelCore"
        };
        var sources = report.Signals.Select(signal => signal.SourceDaemon switch
            {
                "HumanBehaviorMonitor" => "Démon 1 (comportement)",
                "ThreatMonitor" => "Démon 2 (menaces techniques)",
                _ => "Démon de sécurité"
            }).Distinct().ToArray();
        var summary = sources.Length == 0
            ? "Incident généré par le moteur de corrélation D3."
            : $"Corrélation issue de : {string.Join(", ", sources)}.";
        if (report.Decision.ReasonCodes.Contains("IDENTITY_LOCK_TRIGGERED", StringComparer.Ordinal))
            summary += " Doute élevé sur l'identité : verrouillage du poste déclenché.";
        if (report.AiAdvice?.Status is AdvisorStatus.Unavailable or AdvisorStatus.InvalidResponse)
            summary += " Analyse IA indisponible : verdict fondé sur les règles D3.";
        var meta = RiskReportPdfWriter.ExtractIncidentMetadata(report);
        var caption = $"SENTINELCORE — RAPPORT D'INCIDENT SOC\nCriticité : {risk}\nDécision : {decision}\n"
            + $"Processus suspect(s) : {meta.SuspectProcesses}\nLancement : {meta.LaunchedAtLocal}\nProfil : {meta.ProfileId}\n"
            + $"Horodatage rapport : {report.CreatedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss}\nDossier : {report.Decision.CorrelationId}\n{summary}";
        return caption.Length <= 1024 ? caption : caption[..1024];
    }

    private void PruneOldCases()
    {
        var cutoff = DateTimeOffset.UtcNow - SimilarIncidentWindow;
        foreach (var item in _queuedCases)
            if (item.Value < cutoff) _queuedCases.TryRemove(item.Key, out _);
    }

    private bool TryReserveCase(string key, DateTimeOffset now)
    {
        while (true)
        {
            if (_queuedCases.TryAdd(key, now)) return true;
            if (!_queuedCases.TryGetValue(key, out var previous)) continue;
            if (now - previous <= SimilarIncidentWindow) return false;
            if (_queuedCases.TryUpdate(key, now, previous)) return true;
        }
    }

    private static string? BuildDedupeKey(RiskReport report)
    {
        var technical = report.Signals
            .Where(signal => signal.SourceDaemon == "ThreatMonitor" && signal.MessageType == "THREAT_FINDING")
            .OrderBy(signal => signal.ReasonCode, StringComparer.Ordinal)
            .FirstOrDefault();
        if (technical is null) return null;

        var suspectProcesses = technical.AiFacts?.FirstOrDefault(fact => fact.StartsWith("suspectProcesses=", StringComparison.Ordinal))
            ?? "suspectProcesses=unknown";
        var launch = technical.AiFacts?.FirstOrDefault(fact => fact.StartsWith("launchedAtUtc=", StringComparison.Ordinal))
            ?? "launchedAtUtc=unknown";
        var signature = string.Join('|', technical.ReasonCode ?? "UNKNOWN", suspectProcesses, launch);
        return Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(signature)));
    }
}
