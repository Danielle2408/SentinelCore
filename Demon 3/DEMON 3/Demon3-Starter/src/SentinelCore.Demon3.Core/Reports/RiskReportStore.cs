using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.IO.Compression;
using Microsoft.Data.Sqlite;
using SentinelCore.Demon3.Core.Actions;
using SentinelCore.Demon3.Core.AI;
using SentinelCore.Demon3.Core.Decision;

namespace SentinelCore.Demon3.Core.Reports;

public sealed record DecisionComparison(string Result, RiskLevel? PreviousRisk, DecisionKind? PreviousDecision,
    string Explanation, string Basis = "NONE");

public sealed record RiskReport(Guid ReportId, DateTimeOffset CreatedAtUtc, RiskDecision Decision,
    IReadOnlyList<DecisionEvidence> Signals, DecisionComparison Comparison, AdvisorOutcome? AiAdvice = null,
    IReadOnlyList<ReportAttachment>? Attachments = null, ActionExecutionResult? ActionResult = null);
public sealed record ReportAttachment(string Type, string EvidenceRef, string EncryptedPath, string Sha256);

/// <summary>Append-only local reports: structured JSON plus a French-readable text copy.</summary>
public sealed class RiskReportStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _directory;
    private string DatabasePath => Path.Combine(_directory, "decision-history.sqlite3");
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _schemaInitialized;
    private int _writesSincePrune;

    public RiskReportStore(string? directory = null)
    {
        _directory = directory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "Demon3", "reports");
    }

    /// <summary>
    /// Routine, familiar D1 context belongs in the session activity journal, not in the
    /// security-decision history. Keep every escalation, uncertainty, technical finding,
    /// synthetic exercise, or proposed response as a risk report.
    /// </summary>
    public static bool ShouldPersistDecision(RiskDecision decision, IReadOnlyList<DecisionEvidence> signals)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(signals);

        if (decision.ProposedAction != ProposedAction.NONE
            || decision.Risk != RiskLevel.LOW
            || decision.Decision != DecisionKind.MONITOR
            || signals.Any(x => x.IsSynthetic))
            return true;

        return !(signals.Count == 1
            && signals[0].SourceDaemon == "HumanBehaviorMonitor"
            && signals[0].MessageType == "USER_CONTEXT"
            && signals[0].Severity == "LOW"
            && signals[0].ReasonCode == "APPLICATION_AND_HOUR_SEEN_IN_PROFILE");
    }

    public async Task<RiskReport> SaveAsync(RiskDecision decision, IReadOnlyList<DecisionEvidence> signals,
        AdvisorOutcome? aiAdvice = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(signals);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await SaveNewIncidentUnderLockAsync(decision, signals, aiAdvice, cancellationToken).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// Saves or refreshes the single current report for an incident correlation. The report ID
    /// stays stable so later evidence, action results, and queued Telegram PDFs refer to the
    /// complete case instead of creating one visible report per incoming signal.
    /// </summary>
    public async Task<RiskReport> SaveOrUpdateIncidentAsync(RiskDecision decision,
        IReadOnlyList<DecisionEvidence> signals, AdvisorOutcome? aiAdvice = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(signals);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(_directory);
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_id, report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            find.Parameters.AddWithValue("$case", decision.CorrelationId);
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                await reader.DisposeAsync().ConfigureAwait(false);
                return await SaveNewIncidentUnderLockAsync(decision, signals, aiAdvice, cancellationToken).ConfigureAwait(false);
            }
            var reportId = reader.GetString(0);
            var json = reader.GetString(1);
            await reader.DisposeAsync().ConfigureAwait(false);
            var current = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions)
                ?? throw new InvalidDataException("Rapport incident enregistré illisible.");
            var patternKey = PatternKey(signals);
            var keepAction = current.Decision.ProposedAction == decision.ProposedAction;
            var actionResult = keepAction ? current.ActionResult : null;
            var updatedDecision = actionResult is null ? decision : decision with { SimulationOnly = actionResult.SimulationOnly };
            var contextChanged = current.Decision.Risk != decision.Risk
                || current.Decision.Decision != decision.Decision
                || current.Decision.ProposedAction != decision.ProposedAction
                || current.Decision.Explanation != decision.Explanation
                || !current.Signals.SequenceEqual(signals);
            var updated = current with
            {
                Decision = updatedDecision,
                Signals = signals.ToArray(),
                Comparison = CompareWithPrevious(current, decision),
                AiAdvice = aiAdvice ?? (contextChanged ? null : current.AiAdvice),
                ActionResult = actionResult
            };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reports SET pattern_key=$pattern, risk=$risk, decision=$decision, report_json=$json WHERE report_id=$id";
            command.Parameters.AddWithValue("$pattern", patternKey);
            command.Parameters.AddWithValue("$risk", decision.Risk.ToString());
            command.Parameters.AddWithValue("$decision", decision.Decision.ToString());
            command.Parameters.AddWithValue("$json", updatedJson);
            command.Parameters.AddWithValue("$id", reportId);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId, updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return updated;
        }
        finally { _gate.Release(); }
    }

    private async Task<RiskReport> SaveNewIncidentUnderLockAsync(RiskDecision decision,
        IReadOnlyList<DecisionEvidence> signals, AdvisorOutcome? aiAdvice, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_directory);
        await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
        var patternKey = PatternKey(signals);
        var previous = await FindPreviousAsync(connection, decision.CorrelationId, patternKey, cancellationToken).ConfigureAwait(false);
        var comparison = CompareWithPrevious(previous, decision);
        var report = new RiskReport(Guid.NewGuid(), DateTimeOffset.UtcNow, decision, signals.ToArray(), comparison, aiAdvice);
        var stem = $"{report.CreatedAtUtc:yyyyMMddTHHmmssfffZ}_{report.ReportId:N}";
        var reportJson = JsonSerializer.Serialize(report, JsonOptions);
        await using (var transaction = await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var command = connection.CreateCommand();
            command.Transaction = (SqliteTransaction)transaction;
            command.CommandText = "INSERT INTO reports(report_id, correlation_id, pattern_key, created_at_utc, risk, decision, report_json) VALUES($id,$case,$pattern,$created,$risk,$decision,$json)";
            command.Parameters.AddWithValue("$id", report.ReportId.ToString("D"));
            command.Parameters.AddWithValue("$case", decision.CorrelationId);
            command.Parameters.AddWithValue("$pattern", patternKey);
            command.Parameters.AddWithValue("$created", report.CreatedAtUtc.ToString("O"));
            command.Parameters.AddWithValue("$risk", decision.Risk.ToString());
            command.Parameters.AddWithValue("$decision", decision.Decision.ToString());
            command.Parameters.AddWithValue("$json", reportJson);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            if (++_writesSincePrune >= 100)
            {
                _writesSincePrune = 0;
                await using var prune = connection.CreateCommand();
                prune.Transaction = (SqliteTransaction)transaction;
                prune.CommandText = "DELETE FROM reports WHERE created_at_utc < $cutoff";
                prune.Parameters.AddWithValue("$cutoff", DateTimeOffset.UtcNow.AddDays(-30).ToString("O"));
                await prune.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        }
        await File.WriteAllTextAsync(Path.Combine(_directory, stem + ".json"), reportJson, new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.Combine(_directory, stem + ".txt"), ToFrenchText(report), new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
        return report;
    }

    public async Task<IReadOnlyList<RiskReport>> ReadRecentAsync(int maximum = 100, CancellationToken cancellationToken = default)
    {
        if (maximum is < 1 or > 1000) throw new ArgumentOutOfRangeException(nameof(maximum));
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!Directory.Exists(_directory)) return [];
            if (!File.Exists(DatabasePath)) return [];
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT report_json FROM reports ORDER BY created_at_utc DESC LIMIT $limit";
            command.Parameters.AddWithValue("$limit", maximum);
            var reports = new List<RiskReport>();
            await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                try { if (JsonSerializer.Deserialize<RiskReport>(reader.GetString(0), JsonOptions) is { } report) reports.Add(report); }
                catch (JsonException) { }
            }
            return reports;
        }
        finally { _gate.Release(); }
    }

    public async Task<RiskReport?> ReadByIdAsync(Guid reportId, CancellationToken cancellationToken = default)
    {
        if (reportId == Guid.Empty) throw new ArgumentException("Identifiant de rapport requis.", nameof(reportId));
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return null;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT report_json FROM reports WHERE report_id=$id";
            command.Parameters.AddWithValue("$id", reportId.ToString("D"));
            var json = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
            if (json is null) return null;
            var report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            return report?.ReportId == reportId ? report : null;
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// Builds a PDF for a saved report in memory. Any attached owner-verification JPEG is
    /// decrypted only for PDF composition; the store never writes an unencrypted photo/PDF copy.
    /// A caller that needs a file must explicitly choose a destination and protect its lifecycle.
    /// </summary>
    public async Task<byte[]?> CreatePdfAsync(Guid reportId, CancellationToken cancellationToken = default)
    {
        if (reportId == Guid.Empty) throw new ArgumentException("Identifiant de rapport requis.", nameof(reportId));
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        byte[]? visualEvidence = null;
        try
        {
            if (!File.Exists(DatabasePath)) return null;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT report_json FROM reports WHERE report_id=$id";
            command.Parameters.AddWithValue("$id", reportId.ToString("D"));
            var json = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
            if (json is null) return null;
            RiskReport? report;
            try { report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions); }
            catch (JsonException) { return null; }
            if (report is null || report.ReportId != reportId) return null;

            visualEvidence = TryReadVisualEvidence(report);
            return RiskReportPdfWriter.Create(report, visualEvidence);
        }
        finally
        {
            if (visualEvidence is not null) CryptographicOperations.ZeroMemory(visualEvidence);
            _gate.Release();
        }
    }

    /// <summary>
    /// Writes a PDF copy to the caller-selected location. If the report has a decryptable
    /// verification JPEG, the exported PDF contains that image in clear form; choose a protected
    /// destination and manage the exported copy's retention explicitly.
    /// </summary>
    public async Task<bool> ExportPdfAsync(Guid reportId, string destinationPath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(destinationPath)) throw new ArgumentException("Destination requise.", nameof(destinationPath));
        var pdf = await CreatePdfAsync(reportId, cancellationToken).ConfigureAwait(false);
        if (pdf is null) return false;
        try
        {
            var fullPath = Path.GetFullPath(destinationPath);
            var directory = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("Destination PDF invalide.", nameof(destinationPath));
            Directory.CreateDirectory(directory);
            await File.WriteAllBytesAsync(fullPath, pdf, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally { CryptographicOperations.ZeroMemory(pdf); }
    }

    /// <summary>
    /// Exports an analyst-ready incident package: the selected report, up to 49 recent
    /// non-synthetic reports with the same normalized signal pattern, a chronological
    /// JSON timeline, a readable summary, a PDF and a SHA-256 manifest.
    /// </summary>
    public async Task<bool> ExportInvestigationPackageAsync(Guid reportId, string destinationPath,
        CancellationToken cancellationToken = default)
    {
        if (reportId == Guid.Empty) throw new ArgumentException("Identifiant de rapport requis.", nameof(reportId));
        if (string.IsNullOrWhiteSpace(destinationPath)) throw new ArgumentException("Destination requise.", nameof(destinationPath));

        RiskReport? selected;
        IReadOnlyList<RiskReport> related;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return false;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT pattern_key, report_json FROM reports WHERE report_id=$id";
            find.Parameters.AddWithValue("$id", reportId.ToString("D"));
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return false;
            var patternKey = reader.GetString(0);
            try { selected = JsonSerializer.Deserialize<RiskReport>(reader.GetString(1), JsonOptions); }
            catch (JsonException) { return false; }
            if (selected?.ReportId != reportId) return false;
            await reader.DisposeAsync().ConfigureAwait(false);

            related = [];
            if (patternKey.Length > 0 && selected.Signals.All(x => !x.IsSynthetic))
            {
                await using var matching = connection.CreateCommand();
                matching.CommandText = "SELECT report_json FROM reports WHERE pattern_key=$pattern AND created_at_utc >= $since ORDER BY created_at_utc DESC LIMIT 200";
                matching.Parameters.AddWithValue("$pattern", patternKey);
                matching.Parameters.AddWithValue("$since", DateTimeOffset.UtcNow.AddDays(-7).ToString("O"));
                var matches = new List<RiskReport>();
                await using var matchReader = await matching.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                while (await matchReader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    try
                    {
                        if (JsonSerializer.Deserialize<RiskReport>(matchReader.GetString(0), JsonOptions) is { } item
                            && !item.Signals.Any(x => x.IsSynthetic)) matches.Add(item);
                    }
                    catch (JsonException) { }
                }
                related = matches.Where(x => x.ReportId != selected.ReportId)
                    .OrderByDescending(x => x.CreatedAtUtc).Take(49).ToArray();
            }
        }
        finally { _gate.Release(); }

        var pdf = await CreatePdfAsync(reportId, cancellationToken).ConfigureAwait(false);
        if (pdf is null) return false;
        var entries = new SortedDictionary<string, byte[]>(StringComparer.Ordinal)
        {
            ["rapport-principal.json"] = JsonSerializer.SerializeToUtf8Bytes(selected, JsonOptions),
            ["rapport-principal.txt"] = Encoding.UTF8.GetBytes(ToFrenchText(selected)),
            ["rapport-principal.pdf"] = pdf,
            ["chronologie.json"] = JsonSerializer.SerializeToUtf8Bytes(
                related.Append(selected).OrderBy(x => x.CreatedAtUtc).Select(x => new
                {
                    x.ReportId,
                    x.CreatedAtUtc,
                    x.Decision.CorrelationId,
                    risk = x.Decision.Risk.ToString(),
                    decision = x.Decision.Decision.ToString(),
                    signals = x.Signals.OrderBy(s => s.ObservedAtUtc).Select(s => new
                    {
                        s.ObservedAtUtc, s.SourceDaemon, s.MessageType, s.Severity, s.ReasonCode,
                        s.EvidenceRefs, s.ContextSummary
                    })
                }), JsonOptions)
        };
        foreach (var (index, report) in related.OrderBy(x => x.CreatedAtUtc).Select((item, index) => (index, item)))
            entries[$"rapports-lies/rapport-{index + 1:D2}.json"] = JsonSerializer.SerializeToUtf8Bytes(report, JsonOptions);

        var manifest = new
        {
            schemaVersion = 1,
            packageType = "SENTINELCORE_D3_INVESTIGATION",
            generatedAtUtc = DateTimeOffset.UtcNow,
            selectedReportId = selected.ReportId,
            selectedCorrelationId = selected.Decision.CorrelationId,
            matchingReportCount = related.Count,
            relationship = "Même empreinte de signaux D1/D2 dans les sept derniers jours; cela indique une forme similaire, pas une identité certaine d’incident.",
            contents = entries.Select(entry => new
            {
                path = entry.Key,
                sizeBytes = entry.Value.Length,
                sha256 = Convert.ToHexString(SHA256.HashData(entry.Value))
            }).ToArray()
        };
        entries["MANIFEST.json"] = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);

        var fullPath = Path.GetFullPath(destinationPath);
        var directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("Destination ZIP invalide.", nameof(destinationPath));
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(directory, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var file = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            using (var archive = new ZipArchive(file, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (path, contents) in entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var entry = archive.CreateEntry(path, CompressionLevel.Optimal);
                    await using var output = entry.Open();
                    await output.WriteAsync(contents, cancellationToken).ConfigureAwait(false);
                }
            }
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporaryPath, fullPath, overwrite: true);
            return true;
        }
        finally
        {
            foreach (var contents in entries.Values)
                CryptographicOperations.ZeroMemory(contents);
            try { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); }
            catch (IOException) { }
        }
    }

    private byte[]? TryReadVisualEvidence(RiskReport report)
    {
        if (!OperatingSystem.IsWindows() || report.Attachments is not { Count: > 0 }) return null;
        var expectedDirectory = Path.GetFullPath(_directory);
        var pathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var entropy = SHA256.HashData(Encoding.UTF8.GetBytes("SentinelCore.Demon3.VisualEvidence.v1"));
        try
        {
            foreach (var attachment in report.Attachments)
            {
                if (!string.Equals(attachment.Type, "OWNER_VERIFICATION_IMAGE", StringComparison.Ordinal)
                    || !IsSafeToken(attachment.EvidenceRef)) continue;

                var referenceHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(attachment.EvidenceRef)));
                var expectedPath = Path.GetFullPath(Path.Combine(expectedDirectory, $"visual_{referenceHash}.jpg.dpapi"));
                string storedPath;
                try { storedPath = Path.GetFullPath(attachment.EncryptedPath); }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { continue; }
                if (!pathComparer.Equals(expectedPath, storedPath)) continue;

                try
                {
                    var attributes = File.GetAttributes(expectedPath);
                    if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                    var info = new FileInfo(expectedPath);
                    if (info.Length is <= 0 or > 10 * 1024 * 1024 + 64 * 1024) continue;
                    var protectedBytes = File.ReadAllBytes(expectedPath);
                    try
                    {
                        var clear = ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.CurrentUser);
                        var hash = Convert.ToHexString(SHA256.HashData(clear));
                        if (clear.Length is > 3 and <= 10 * 1024 * 1024
                            && clear[0] == 0xFF && clear[1] == 0xD8 && clear[2] == 0xFF
                            && hash.Equals(attachment.Sha256, StringComparison.OrdinalIgnoreCase))
                            return clear;
                        CryptographicOperations.ZeroMemory(clear);
                    }
                    finally { CryptographicOperations.ZeroMemory(protectedBytes); }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
                {
                    // A missing, tampered, or other-user DPAPI attachment is omitted from the PDF.
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(entropy); }
        return null;
    }

    public async Task<bool> AttachVisualEvidenceAsync(string correlationId, string evidenceRef, byte[] imageBytes,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("La protection des preuves utilise DPAPI Windows.");
        if (string.IsNullOrWhiteSpace(correlationId) || string.IsNullOrWhiteSpace(evidenceRef) || !IsSafeToken(evidenceRef)
            || imageBytes is not { Length: > 3 and <= 10 * 1024 * 1024 }
            || imageBytes[0] != 0xFF || imageBytes[1] != 0xD8 || imageBytes[2] != 0xFF) return false;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return false;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_id, report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            find.Parameters.AddWithValue("$case", correlationId);
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return false;
            var reportId = reader.GetString(0);
            var json = reader.GetString(1);
            await reader.DisposeAsync().ConfigureAwait(false);
            var report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            if (report is null) return false;

            var refHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(evidenceRef)));
            var encryptedPath = Path.Combine(_directory, $"visual_{refHash}.jpg.dpapi");
            var entropy = SHA256.HashData(Encoding.UTF8.GetBytes("SentinelCore.Demon3.VisualEvidence.v1"));
            var encrypted = ProtectedData.Protect(imageBytes, entropy, DataProtectionScope.CurrentUser);
            await File.WriteAllBytesAsync(encryptedPath, encrypted, cancellationToken).ConfigureAwait(false);
            var attachment = new ReportAttachment("OWNER_VERIFICATION_IMAGE", evidenceRef, encryptedPath,
                Convert.ToHexString(SHA256.HashData(imageBytes)));
            var attachments = (report.Attachments ?? []).Where(x => x.EvidenceRef != evidenceRef).Append(attachment).ToArray();
            var updated = report with { Attachments = attachments };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var update = connection.CreateCommand();
            update.CommandText = "UPDATE reports SET report_json=$json WHERE report_id=$id";
            update.Parameters.AddWithValue("$json", updatedJson);
            update.Parameters.AddWithValue("$id", reportId);
            await update.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId, updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> UpdateLatestAiAdviceAsync(string correlationId, AdvisorOutcome advice, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(advice);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return false;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_id, report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            find.Parameters.AddWithValue("$case", correlationId);
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return false;
            var reportId = reader.GetString(0);
            var json = reader.GetString(1);
            await reader.DisposeAsync().ConfigureAwait(false);
            var report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            if (report is null) return false;
            var updated = report with { AiAdvice = advice };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reports SET report_json=$json WHERE report_id=$id";
            command.Parameters.AddWithValue("$json", updatedJson);
            command.Parameters.AddWithValue("$id", reportId);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId, updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally { _gate.Release(); }
    }

    public async Task<RiskReport?> UpdateLatestDecisionAsync(string correlationId, RiskDecision decision,
        IReadOnlyList<DecisionEvidence> signals, AdvisorOutcome advice, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(signals);
        ArgumentNullException.ThrowIfNull(advice);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return null;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_id, report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            find.Parameters.AddWithValue("$case", correlationId);
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return null;
            var reportId = reader.GetString(0);
            var json = reader.GetString(1);
            await reader.DisposeAsync().ConfigureAwait(false);
            var current = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            if (current is null) return null;
            var patternKey = PatternKey(signals);
            var updated = current with
            {
                Decision = decision,
                Signals = signals.ToArray(),
                AiAdvice = advice,
                Comparison = CompareWithPrevious(current, decision)
            };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reports SET risk=$risk, decision=$decision, pattern_key=$pattern, report_json=$json WHERE report_id=$id";
            command.Parameters.AddWithValue("$risk", decision.Risk.ToString());
            command.Parameters.AddWithValue("$decision", decision.Decision.ToString());
            command.Parameters.AddWithValue("$pattern", patternKey);
            command.Parameters.AddWithValue("$json", updatedJson);
            command.Parameters.AddWithValue("$id", reportId);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId, updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return updated;
        }
        finally { _gate.Release(); }
    }

    public async Task<RiskReport?> ReadLatestForCorrelationAsync(string correlationId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return null;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            command.Parameters.AddWithValue("$case", correlationId);
            var json = await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) as string;
            return json is null ? null : JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
        }
        finally { _gate.Release(); }
    }

    public async Task<bool> UpdateActionResultAsync(Guid reportId, ActionExecutionResult result, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return false;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_json FROM reports WHERE report_id=$id";
            find.Parameters.AddWithValue("$id", reportId.ToString("D"));
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return false;
            var json = reader.GetString(0);
            await reader.DisposeAsync().ConfigureAwait(false);
            var report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            if (report is null) return false;
            var updated = report with { ActionResult = result, Decision = report.Decision with { SimulationOnly = result.SimulationOnly } };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reports SET report_json=$json WHERE report_id=$id";
            command.Parameters.AddWithValue("$json", updatedJson);
            command.Parameters.AddWithValue("$id", reportId.ToString("D"));
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId.ToString("D"), updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally { _gate.Release(); }
    }

    public async Task<RiskReport?> AppendReasonCodeForCorrelationAsync(string correlationId, string reasonCode,
        string? explanationSuffix = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(correlationId) || string.IsNullOrWhiteSpace(reasonCode)) return null;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(DatabasePath)) return null;
            await using var connection = await OpenDatabaseAsync(cancellationToken).ConfigureAwait(false);
            await using var find = connection.CreateCommand();
            find.CommandText = "SELECT report_id, report_json FROM reports WHERE correlation_id=$case ORDER BY created_at_utc DESC LIMIT 1";
            find.Parameters.AddWithValue("$case", correlationId);
            await using var reader = await find.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            if (!await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) return null;
            var reportId = reader.GetString(0);
            var json = reader.GetString(1);
            await reader.DisposeAsync().ConfigureAwait(false);
            var report = JsonSerializer.Deserialize<RiskReport>(json, JsonOptions);
            if (report is null) return null;
            var codes = report.Decision.ReasonCodes.Contains(reasonCode, StringComparer.Ordinal)
                ? report.Decision.ReasonCodes
                : report.Decision.ReasonCodes.Append(reasonCode).Take(32).ToArray();
            var explanation = string.IsNullOrWhiteSpace(explanationSuffix) || report.Decision.Explanation.Contains(explanationSuffix, StringComparison.Ordinal)
                ? report.Decision.Explanation
                : $"{report.Decision.Explanation} {explanationSuffix}";
            var updated = report with { Decision = report.Decision with { ReasonCodes = codes, Explanation = explanation } };
            var updatedJson = JsonSerializer.Serialize(updated, JsonOptions);
            await using var command = connection.CreateCommand();
            command.CommandText = "UPDATE reports SET report_json=$json WHERE report_id=$id";
            command.Parameters.AddWithValue("$json", updatedJson);
            command.Parameters.AddWithValue("$id", reportId);
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            await RewriteReportFilesAsync(reportId, updatedJson, updated, cancellationToken).ConfigureAwait(false);
            return updated;
        }
        finally { _gate.Release(); }
    }

    private async Task RewriteReportFilesAsync(string reportId, string reportJson, RiskReport report, CancellationToken token)
    {
        var suffix = Guid.Parse(reportId).ToString("N");
        var jsonFile = Directory.EnumerateFiles(_directory, $"*_{suffix}.json").FirstOrDefault();
        if (jsonFile is null) return;
        await File.WriteAllTextAsync(jsonFile, reportJson, new UTF8Encoding(false), token).ConfigureAwait(false);
        await File.WriteAllTextAsync(Path.ChangeExtension(jsonFile, ".txt"), ToFrenchText(report), new UTF8Encoding(false), token).ConfigureAwait(false);
    }

    private async Task<SqliteConnection> OpenDatabaseAsync(CancellationToken token)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DatabasePath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString());
        try
        {
            await connection.OpenAsync(token).ConfigureAwait(false);
            if (_schemaInitialized) return connection;

            await using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS reports(report_id TEXT PRIMARY KEY, correlation_id TEXT NOT NULL, created_at_utc TEXT NOT NULL, risk TEXT NOT NULL, decision TEXT NOT NULL, report_json TEXT NOT NULL);";
            await command.ExecuteNonQueryAsync(token).ConfigureAwait(false);
            await using var columns = connection.CreateCommand();
            columns.CommandText = "PRAGMA table_info(reports)";
            await using var reader = await columns.ExecuteReaderAsync(token).ConfigureAwait(false);
            var hasPatternKey = false;
            while (await reader.ReadAsync(token).ConfigureAwait(false))
                if (reader.GetString(1) == "pattern_key") hasPatternKey = true;
            await reader.DisposeAsync().ConfigureAwait(false);
            await using var migration = connection.CreateCommand();
            migration.CommandText = (hasPatternKey ? string.Empty : "ALTER TABLE reports ADD COLUMN pattern_key TEXT NOT NULL DEFAULT ''; ")
                + "CREATE INDEX IF NOT EXISTS ix_reports_correlation_time ON reports(correlation_id, created_at_utc DESC); CREATE INDEX IF NOT EXISTS ix_reports_pattern_time ON reports(pattern_key, created_at_utc DESC);";
            await migration.ExecuteNonQueryAsync(token).ConfigureAwait(false);
            _schemaInitialized = true;
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<RiskReport?> FindPreviousAsync(SqliteConnection connection, string correlationId, string patternKey, CancellationToken token)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT report_json FROM reports WHERE correlation_id=$case OR pattern_key=$pattern ORDER BY CASE WHEN correlation_id=$case THEN 0 ELSE 1 END, created_at_utc DESC LIMIT 1";
        command.Parameters.AddWithValue("$case", correlationId);
        command.Parameters.AddWithValue("$pattern", patternKey);
        var result = await command.ExecuteScalarAsync(token).ConfigureAwait(false);
        return result is string json ? JsonSerializer.Deserialize<RiskReport>(json, JsonOptions) : null;
    }

    private static DecisionComparison CompareWithPrevious(RiskReport? previous, RiskDecision decision)
    {
        if (previous is null)
            return new("FIRST", null, null, "Aucune décision précédente pour cette affaire ou un cas de même forme.");
        var basis = previous.Decision.CorrelationId == decision.CorrelationId ? "SAME_CASE" : "SIMILAR_SIGNAL_PATTERN";
        return previous.Decision.Risk == decision.Risk && previous.Decision.Decision == decision.Decision
            ? new("UNCHANGED", previous.Decision.Risk, previous.Decision.Decision,
                "La nouvelle décision correspond à la précédente.", basis)
            : new("CHANGED", previous.Decision.Risk, previous.Decision.Decision,
                $"La décision a changé de {previous.Decision.Risk}/{previous.Decision.Decision} vers {decision.Risk}/{decision.Decision}. Les règles ne sont pas modifiées automatiquement.", basis);
    }

    private static string PatternKey(IReadOnlyList<DecisionEvidence> signals)
    {
        var normalized = signals.Select(x => $"{x.SourceDaemon}|{x.MessageType}|{x.Severity}|{x.ReasonCode ?? ""}")
            .Order(StringComparer.Ordinal);
        var bytes = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", normalized)));
        return Convert.ToHexString(bytes);
    }

    private static bool IsSafeToken(string value) => value.Length <= 96
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':');

    private static string ToFrenchText(RiskReport report)
    {
        var meta = RiskReportPdfWriter.ExtractIncidentMetadata(report);
        var b = new StringBuilder();
        b.AppendLine("RAPPORT SENTINELCORE — ANALYSE DE SÉCURITÉ");
        b.AppendLine($"Date : {report.CreatedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss} (heure locale)");
        b.AppendLine();
        b.AppendLine("1. SYNTHÈSE");
        b.AppendLine($"Niveau de criticité : {RiskReportPdfWriter.FrenchRisk(report.Decision.Risk.ToString())}");
        b.AppendLine($"Processus suspect(s) : {meta.SuspectProcesses}");
        if (!string.IsNullOrWhiteSpace(meta.ParentProcesses))
            b.AppendLine($"Processus parent(s) : {meta.ParentProcesses}");
        b.AppendLine($"Heure de lancement observée : {meta.LaunchedAtLocal} (heure locale)");
        b.AppendLine($"Profil opérateur concerné : {meta.ProfileId}");
        b.AppendLine(RiskReportPdfWriter.PlainLanguageSummary(report));
        b.AppendLine(FrenchNarrativePolicy.KeepFrench(report.Decision.Explanation,
            "La décision repose sur les constats techniques et comportementaux consolidés."));
        b.AppendLine();
        b.AppendLine("2. CONSTATS OBSERVÉS");
        if (report.Signals.Count == 0) b.AppendLine("Aucun événement n’est rattaché à cet incident.");
        else
        {
            b.AppendLine("Indicateurs remontés par les capteurs SentinelCore (D1/D2) :");
            foreach (var signal in report.Signals.Take(100)) b.AppendLine("- " + RiskReportPdfWriter.ExplainSignal(signal));
        }
        b.AppendLine();
        b.AppendLine("3. DÉCISION ET ACTION");
        b.AppendLine(RiskReportPdfWriter.FrenchDecision(report.Decision.Decision.ToString()));
        b.AppendLine("Action proposée : " + RiskReportPdfWriter.FrenchAction(report.Decision.ProposedAction.ToString()));
        b.AppendLine("Accord du propriétaire requis : " + (report.Decision.RequiresHumanApproval ? "oui" : "non"));
        b.AppendLine(RiskReportPdfWriter.DescribeAction(report));
        if (report.Decision.ReasonCodes.Contains("AI_RISK_CAPPED_WITHOUT_STRONG_TECHNICAL_FINDING", StringComparer.Ordinal))
            b.AppendLine("La criticité suggérée par l’analyse automatique a été ramenée au seuil technique faute d’indicateur D2 critique.");
        if (report.ActionResult is { } action)
        {
            b.AppendLine("Résultat enregistré : " + RiskReportPdfWriter.FrenchActionStatus(action.Status.ToString()));
            b.AppendLine(FrenchNarrativePolicy.KeepFrench(action.Explanation,
                "Le détail de l’action n’est pas disponible en français."));
        }
        b.AppendLine();
        b.AppendLine("4. ANALYSE AUTOMATIQUE");
        if (report.AiAdvice is not { } advice)
            b.AppendLine("Aucune analyse automatique n’est associée à ce dossier.");
        else
        {
            var suggestion = advice.Advice is { } candidate && FrenchNarrativePolicy.IsFrenchAdvice(candidate) ? candidate : null;
            var languageRejected = advice.Advice is not null && suggestion is null;
            b.AppendLine("État : " + (languageRejected ? "texte écarté car il n’était pas entièrement en français" : RiskReportPdfWriter.FrenchAdvisorStatus(advice.Status.ToString())));
            b.AppendLine("Cet avis aide à comprendre les signaux et complète les règles déterministes de SentinelCore.");
            if (advice.DurationMilliseconds is { } elapsed && double.IsFinite(elapsed))
                b.AppendLine($"Durée de l’analyse : {elapsed:F0} ms");
            if (suggestion is null)
                b.AppendLine("Analyse IA indisponible ou non exploitable. Le verdict s’appuie sur les règles déterministes de SentinelCore.");
            else
            {
                b.AppendLine($"Criticité estimée : {RiskReportPdfWriter.FrenchRisk(suggestion.RiskBand.ToString())}.");
                b.AppendLine($"Indice de confiance du modèle : {suggestion.Confidence:P0}.");
                b.AppendLine("Mesure suggérée : " + RiskReportPdfWriter.FrenchAdviceMeasure(suggestion.SuggestedMeasure.ToString()) + ".");
                b.AppendLine("Analyse : " + FrenchNarrativePolicy.KeepFrench(suggestion.Assessment,
                    "Le texte de l’analyse a été écarté car il n’était pas entièrement en français."));
                if (!string.IsNullOrWhiteSpace(suggestion.Summary))
                    b.AppendLine("Résumé : " + FrenchNarrativePolicy.KeepFrench(suggestion.Summary,
                        "Résumé écarté car il n’était pas entièrement en français."));
                AppendFrenchList(b, "Faits retenus", suggestion.KeyFindings);
                AppendFrenchList(b, "Explications bénignes possibles", suggestion.BenignExplanations);
                AppendFrenchList(b, "Hypothèses à vérifier", suggestion.ThreatHypotheses);
                AppendFrenchList(b, "Incertitudes", suggestion.Uncertainties);
                b.AppendLine("Justification : " + FrenchNarrativePolicy.KeepFrench(suggestion.Rationale,
                    "Justification écartée car elle n’était pas entièrement en français."));
                if (!string.IsNullOrWhiteSpace(suggestion.CapabilityGap))
                    b.AppendLine("Limite de capacité : " + FrenchNarrativePolicy.KeepFrench(suggestion.CapabilityGap,
                        "Description écartée car elle n’était pas entièrement en français."));
            }
        }
        var evidenceRefs = report.Decision.EvidenceRefs.Concat(report.Signals.SelectMany(x => x.EvidenceRefs))
            .Distinct(StringComparer.Ordinal).ToArray();
        if (!string.IsNullOrWhiteSpace(report.Decision.CorrelationId) || evidenceRefs.Length > 0)
        {
            b.AppendLine();
            b.AppendLine("ANNEXE — RÉFÉRENCES DE DIAGNOSTIC");
            b.AppendLine("Ces identifiants servent à retrouver les événements dans les journaux techniques.");
            if (!string.IsNullOrWhiteSpace(report.Decision.CorrelationId))
                b.AppendLine("Identifiant du dossier : " + report.Decision.CorrelationId);
            if (evidenceRefs.Length > 0) b.AppendLine(string.Join(", ", evidenceRefs));
        }
        return b.ToString();
    }

    private static void AppendFrenchList(StringBuilder output, string title, IReadOnlyList<string> items)
    {
        if (items.Count == 0) return;
        output.AppendLine(title + " :");
        foreach (var item in items.Take(8))
            output.AppendLine("- " + FrenchNarrativePolicy.KeepFrench(item,
                "Élément écarté car il n’était pas entièrement en français."));
    }
}
