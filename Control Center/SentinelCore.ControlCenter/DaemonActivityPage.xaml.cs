using System.Collections.ObjectModel;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using SentinelCore.Demon2.Core;
using SentinelCore.Demon3.Core.Reports;

namespace SentinelCore.ControlCenter;

/// <summary>Local read-only timeline backed by Demon 2's event store and Demon 3's risk reports.</summary>
public partial class DaemonActivityPage : System.Windows.Controls.UserControl
{
    private static readonly TimeSpan EventLookback = TimeSpan.FromDays(7);
    private const int MaximumEvents = 250;
    private const int MaximumFindings = 250;
    private const int MaximumReports = 100;
    private static readonly JsonSerializerOptions D2JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };
    private static readonly JsonSerializerOptions D3JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly ObservableCollection<ActivityRow> _activityRows = [];
    private readonly DispatcherTimer _refreshTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private bool _isRefreshing;
    private string? _pendingSimulationCorrelation;

    public DaemonActivityPage()
    {
        InitializeComponent();
        DataContext = this;
        SizeChanged += (_, _) => ApplyResponsiveLayout();
        _refreshTimer.Tick += async (_, _) => await RefreshAsync();
        Loaded += Page_Loaded;
        Unloaded += Page_Unloaded;
        IsVisibleChanged += async (_, _) =>
        {
            if (IsVisible)
            {
                _refreshTimer.Start();
                await RefreshAsync();
            }
            else _refreshTimer.Stop();
        };
    }

    private void ApplyResponsiveLayout()
    {
        if (ActualWidth <= 0) return;
        var compact = ActualWidth < 1100;
        ActivityRootGrid.Margin = compact ? new Thickness(12, 14, 12, 14) : new Thickness(30, 24, 30, 26);
        ActivityStatsGrid.Columns = ActualWidth < 720 ? 1 : compact ? 2 : 3;
        LastRefresh.Visibility = ActualWidth < 900 ? Visibility.Collapsed : Visibility.Visible;
        TransportStatus.TextWrapping = TextWrapping.Wrap;

        if (ActivityGrid.Columns.Count < 6) return;
        if (ActualWidth < 720)
        {
            ActivityGrid.Columns[0].Width = new DataGridLength(82);
            ActivityGrid.Columns[1].Width = new DataGridLength(50);
            ActivityGrid.Columns[2].Width = new DataGridLength(88);
            ActivityGrid.Columns[3].Width = new DataGridLength(62);
            ActivityGrid.Columns[4].Width = new DataGridLength(1, DataGridLengthUnitType.Star);
            ActivityGrid.Columns[5].Visibility = Visibility.Collapsed;
        }
        else if (ActualWidth < 1000)
        {
            ActivityGrid.Columns[0].Width = new DataGridLength(108);
            ActivityGrid.Columns[1].Width = new DataGridLength(62);
            ActivityGrid.Columns[2].Width = new DataGridLength(118);
            ActivityGrid.Columns[3].Width = new DataGridLength(76);
            ActivityGrid.Columns[4].Width = new DataGridLength(1, DataGridLengthUnitType.Star);
            ActivityGrid.Columns[5].Visibility = Visibility.Collapsed;
        }
        else
        {
            ActivityGrid.Columns[0].Width = new DataGridLength(145);
            ActivityGrid.Columns[1].Width = new DataGridLength(82);
            ActivityGrid.Columns[2].Width = new DataGridLength(190);
            ActivityGrid.Columns[3].Width = new DataGridLength(105);
            ActivityGrid.Columns[4].Width = new DataGridLength(1, DataGridLengthUnitType.Star);
            ActivityGrid.Columns[5].Width = new DataGridLength(210);
            ActivityGrid.Columns[5].Visibility = Visibility.Visible;
        }
    }

    public ObservableCollection<ActivityRow> ActivityRows => _activityRows;

    public void SetTransportStatus(bool? d1ToD3Acknowledged, bool? d2ToD3Acknowledged,
        bool? d3ListenerReady, DateTimeOffset? lastD2AcknowledgementUtc)
    {
        static string State(bool? value) => value switch
        {
            true => "confirmé",
            false => "en échec",
            null => "inconnu"
        };

        TransportStatus.Text = $"D3 listener : {State(d3ListenerReady)}  ·  D1 → D3 : {State(d1ToD3Acknowledged)}  ·  D2 → D3 : {State(d2ToD3Acknowledged)}"
            + (lastD2AcknowledgementUtc is { } acknowledged ? $"  ·  dernier ACK D2 : {acknowledged.ToLocalTime():HH:mm:ss}" : string.Empty);
        var confirmed = d3ListenerReady == true && d1ToD3Acknowledged == true && d2ToD3Acknowledged == true;
        TransportStatus.Foreground = (System.Windows.Media.Brush)FindResource(confirmed ? "AccentBrush" : "AmberBrush");
    }

    private async void Page_Loaded(object sender, RoutedEventArgs e)
    {
        if (IsVisible)
        {
            _refreshTimer.Start();
            await RefreshAsync();
        }
    }

    private void Page_Unloaded(object sender, RoutedEventArgs e) => _refreshTimer.Stop();

    private void ActivityGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ActivityGrid.SelectedItem is ActivityRow row)
        {
            SelectedActivityDetails.Text = row.Details;
            EmptyState.Visibility = Visibility.Collapsed;
        }
        else
        {
            SelectedActivityDetails.Text = "Sélectionne une ligne pour voir les éléments observés, la décision et les preuves associées.";
            EmptyState.Visibility = _activityRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async void RunSimulation_Click(object sender, RoutedEventArgs e)
    {
        SimulationButton.IsEnabled = false;
        SimulationStatus.Text = "Envoi du scénario fictif à D2…";
        var correlation = Guid.NewGuid();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await using var pipe = new NamedPipeClientStream(".", "SentinelCore.D2.Simulator", PipeDirection.InOut,
                PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            using var writer = new StreamWriter(pipe, new System.Text.UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8, false, 1024, leaveOpen: true);
            var request = JsonSerializer.Serialize(new { type = "RUN_DEMO", scenarioId = "download-script-network", correlationId = correlation.ToString("N") });
            await writer.WriteLineAsync(request.AsMemory(), timeout.Token);
            var line = await reader.ReadLineAsync(timeout.Token);
            var response = JsonSerializer.Deserialize<SimulationResponse>(line ?? "{}",
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (response?.Accepted != true) throw new InvalidOperationException(response?.Error ?? "D2 a refusé la simulation.");
            _pendingSimulationCorrelation = correlation.ToString("N");
            SimulationStatus.Text = $"Acceptée par D2 · corrélation {_pendingSimulationCorrelation} · attente du constat D2 puis du rapport D3.";
            await RefreshAsync();
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or InvalidOperationException or JsonException)
        {
            SimulationStatus.Text = $"Simulation impossible : {ShortError(ex)}. Vérifie que D2 est démarré dans le Centre.";
        }
        finally { SimulationButton.IsEnabled = true; }
    }

    public async Task RefreshAsync()
    {
        if (_isRefreshing) return;
        _isRefreshing = true;
        RefreshButton.IsEnabled = false;
        ActivityStatus.Text = "Lecture des historiques locaux…";

        try
        {
            var d2Task = LoadD2Async();
            var d3Task = LoadD3Async();
            var healthTask = LoadD2SensorHealthAsync();
            await Task.WhenAll(d2Task, d3Task, healthTask);
            var d2 = await d2Task;
            var d3 = await d3Task;
            var sensorHealth = await healthTask;
            SensorCoverageStatus.Text = FormatSensorCoverage(sensorHealth);

            if (_pendingSimulationCorrelation is { } pending)
            {
                if (d3.Reports.Any(x => string.Equals(x.Decision.CorrelationId, pending, StringComparison.OrdinalIgnoreCase)))
                {
                    SimulationStatus.Text = $"Simulation terminée · D2 a détecté le scénario et D3 a archivé son rapport · corrélation {pending}. Mode simulation, aucune action réelle.";
                    _pendingSimulationCorrelation = null;
                }
                else if (d2.Findings.Any(x => string.Equals(x.CorrelationId, pending, StringComparison.OrdinalIgnoreCase)))
                    SimulationStatus.Text = $"D2 a détecté le scénario · le rapport D3 est en attente · corrélation {pending}.";
            }

            D2EventCount.Text = d2.Events.Count.ToString("N0");
            D2FindingCount.Text = d2.Findings.Count.ToString("N0");
            D3ReportCount.Text = d3.Reports.Count.ToString("N0");
            D2EventStatus.Text = d2.Status;
            D2FindingStatus.Text = d2.Status;
            D3ReportStatus.Text = d3.Status;

            var dossierRows = BuildDossierRows(d2, d3, out var dossierCorrelations);
            var standaloneEvents = d2.Events
                .Where(item => !dossierCorrelations.Contains(EventCorrelationKey(item)))
                .Select(ToActivityRow);

            _activityRows.Clear();
            foreach (var row in dossierRows.Concat(standaloneEvents)
                         .OrderByDescending(x => x.SortTimestampUtc)
                         .Take(MaximumEvents + MaximumFindings + MaximumReports))
                _activityRows.Add(row);

            EmptyState.Visibility = _activityRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            LastRefresh.Text = $"Dernière lecture : {DateTimeOffset.Now:HH:mm:ss}";

            var errors = new[] { d2.Error, d3.Error }.Where(x => !string.IsNullOrWhiteSpace(x)).ToArray();
            ActivityStatus.Text = errors.Length == 0
                ? $"Lecture terminée · {_activityRows.Count:N0} activité(s) affichée(s)"
                : $"Lecture partielle · {string.Join(" · ", errors)}";
        }
        catch (Exception ex)
        {
            ActivityStatus.Text = $"Lecture impossible : {ShortError(ex)}";
        }
        finally
        {
            RefreshButton.IsEnabled = true;
            _isRefreshing = false;
        }
    }

    private static async Task<D2Snapshot> LoadD2Async()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SentinelCore", "Demon2", "events.sqlite");
        if (!File.Exists(path)) return new([], [], "Base locale D2 absente", "events.sqlite absent");

        try
        {
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false
            }.ToString());
            await connection.OpenAsync();
            var since = DateTimeOffset.UtcNow.Subtract(EventLookback);
            var events = await ReadPayloadRowsAsync<CanonicalEvent>(connection,
                "SELECT payload_json FROM events WHERE timestamp_utc >= $since ORDER BY timestamp_utc DESC LIMIT $limit",
                D2JsonOptions, ("$since", since.ToUniversalTime().ToString("O")), ("$limit", MaximumEvents));
            var findings = await ReadPayloadRowsAsync<ThreatFinding>(connection,
                "SELECT payload_json FROM findings WHERE expires_utc > $now ORDER BY timestamp_utc DESC LIMIT $limit",
                D2JsonOptions, ("$now", DateTimeOffset.UtcNow.ToString("O")), ("$limit", MaximumFindings));
            return new(events, findings, $"Base lue · {events.Count:N0} événement(s), {findings.Count:N0} signalement(s)", null);
        }
        catch (Exception ex)
        {
            return new([], [], "Lecture D2 indisponible", ShortError(ex));
        }
    }

    private static async Task<D3Snapshot> LoadD3Async()
    {
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SentinelCore", "Demon3", "reports");
        var database = Path.Combine(directory, "decision-history.sqlite3");
        if (!File.Exists(database)) return new([], "Aucun historique D3 dans la base locale", null);

        try
        {
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false
            }.ToString());
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT report_json FROM reports ORDER BY created_at_utc DESC LIMIT $limit";
            command.Parameters.AddWithValue("$limit", MaximumReports);
            var reports = new List<RiskReport>();
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                try
                {
                    if (JsonSerializer.Deserialize<RiskReport>(reader.GetString(0), D3JsonOptions) is { } report)
                        reports.Add(report);
                }
                catch (JsonException) { }
            }
            return new(reports, $"Base lue · {reports.Count:N0} rapport(s)", null);
        }
        catch (Exception ex)
        {
            return new([], "Lecture D3 indisponible", ShortError(ex));
        }
    }

    private static async Task<IReadOnlyList<SourceHealthSnapshot>?> LoadD2SensorHealthAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", "SentinelCore.D2.Simulator", PipeDirection.InOut,
                PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            using var writer = new StreamWriter(pipe, new System.Text.UTF8Encoding(false), 512, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8, false, 2048, leaveOpen: true);
            await writer.WriteLineAsync("{\"type\":\"GET_HEALTH\"}".AsMemory(), timeout.Token);
            var line = await reader.ReadLineAsync(timeout.Token);
            var response = JsonSerializer.Deserialize<SourceHealthResponse>(line ?? "{}", D2JsonOptions);
            return response?.Accepted == true ? response.Sources : null;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or JsonException)
        {
            return null;
        }
    }

    private static string FormatSensorCoverage(IReadOnlyList<SourceHealthSnapshot>? sources)
    {
        if (sources is null) return "CAPTEURS D2 · état indisponible (service ou canal injoignable).";
        if (sources.Count == 0) return "CAPTEURS D2 · aucune source n’est déclarée.";
        var labels = sources.Select(source =>
        {
            var state = source.State switch
            {
                TelemetryState.Available => "disponible",
                TelemetryState.Degraded => "dégradé",
                _ => "indisponible"
            };
            var details = new List<string> { FriendlySourceName(source.SourceName) + " : " + state };
            if (!string.IsNullOrWhiteSpace(source.Error)) details.Add(source.Error);
            if (source.DroppedCount > 0) details.Add($"{source.DroppedCount} perte(s)");
            if (source.LastEventUtc is { } last) details.Add($"dernier événement {last.ToLocalTime():HH:mm:ss}");
            return string.Join(" · ", details);
        });
        return "CAPTEURS D2 · " + string.Join("   |   ", labels)
            + "  ·  état déclaré par les journaux Windows, pas une garantie d’exhaustivité.";
    }

    private static string FriendlySourceName(string name) => name switch
    {
        "Sysmon" => "Sysmon",
        "WindowsDefender" => "Microsoft Defender",
        "RemovableMedia" => "Supports amovibles / scans Defender",
        "PowerShell" => "PowerShell 4104",
        "WindowsProcessMonitor" => "Démarrages de processus (capteur Windows natif)",
        _ => name
    };

    private static ActivityRow ToActivityRow(CanonicalEvent item)
    {
        var image = string.IsNullOrWhiteSpace(item.ImagePath) ? null : Path.GetFileName(item.ImagePath);
        var scanSummary = item.Fields?.GetValueOrDefault("reportSummary");
        var kind = item.EventType switch
        {
            ThreatEventType.REMOVABLE_MEDIA_CONNECTED => "Support amovible détecté",
            ThreatEventType.REMOVABLE_MEDIA_SCAN_STARTED => "Scan Defender démarré",
            ThreatEventType.REMOVABLE_MEDIA_SCAN_COMPLETED => "Scan Defender terminé",
            ThreatEventType.REMOVABLE_MEDIA_SCAN_FAILED => "Échec du scan Defender",
            ThreatEventType.DEFENDER_NETWORK_PROTECTION_AUDIT => "Site web signalé en mode audit",
            ThreatEventType.DEFENDER_NETWORK_PROTECTION_BLOCKED => "Connexion web bloquée par Defender",
            ThreatEventType.SCRIPT_ACTIVITY when item.Source == "WindowsProcessMonitor" => "Hôte de script démarré · contenu non collecté",
            ThreatEventType.PROCESS_STARTED when item.Source == "WindowsProcessMonitor" => "Démarrage de processus observé",
            _ => FriendlyEvent(item.EventType)
        };
        var details = string.Join(" · ", new[]
        {
            scanSummary,
            item.Fields?.GetValueOrDefault("scanStatus"),
            item.Fields?.GetValueOrDefault("webDomain"),
            item.Fields?.GetValueOrDefault("webThreatCategory"),
            item.Fields?.GetValueOrDefault("initiatingApplication"),
            item.Fields?.GetValueOrDefault("networkProtectionMode"),
            image,
            item.TargetPath,
            item.RemoteHost is null ? null : item.RemotePort is null ? item.RemoteHost : $"{item.RemoteHost}:{item.RemotePort}",
            "Source : " + FriendlySourceName(item.Source)
        }.Where(x => !string.IsNullOrWhiteSpace(x)));
        var summary = details.Length == 0 ? "D2 a enregistré un événement de sécurité." : Shorten($"D2 a observé : {kind}. {details}", 220);
        var detailText = $"Événement observé à {item.TimestampUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss}.\n"
            + $"Ce que D2 a vu : {kind}.\n"
            + (details.Length == 0 ? string.Empty : $"Informations : {details}.\n")
            + $"Processus : {image ?? "non précisé"} (PID {item.ProcessId?.ToString() ?? "inconnu"}).\n"
            + $"Identifiant de preuve : {item.EventId}. Source technique : {item.Source}.";
        return new(item.TimestampUtc, item.TimestampUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"), "D2",
            kind, item.EventType is ThreatEventType.REMOVABLE_MEDIA_SCAN_FAILED or ThreatEventType.DEFENDER_NETWORK_PROTECTION_BLOCKED
                ? "À VÉRIFIER" : "OBSERVÉ", summary,
            item.Fields?.GetValueOrDefault("correlationId") ?? item.ProcessGuid ?? item.EventId, detailText);
    }

    private static IReadOnlyList<ActivityRow> BuildDossierRows(D2Snapshot d2, D3Snapshot d3,
        out HashSet<string> dossierCorrelations)
    {
        dossierCorrelations = d2.Findings.Select(x => x.CorrelationId)
            .Concat(d3.Reports.Select(x => x.Decision.CorrelationId))
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var rows = new List<ActivityRow>();
        foreach (var correlation in dossierCorrelations)
        {
            var events = d2.Events.Where(x => string.Equals(EventCorrelationKey(x), correlation,
                    StringComparison.OrdinalIgnoreCase))
                .OrderBy(x => x.TimestampUtc).ToArray();
            var findings = d2.Findings.Where(x => string.Equals(x.CorrelationId, correlation,
                StringComparison.OrdinalIgnoreCase)).ToArray();
            var reports = d3.Reports.Where(x => string.Equals(x.Decision.CorrelationId, correlation,
                StringComparison.OrdinalIgnoreCase)).ToArray();
            var latest = reports.OrderByDescending(x => x.CreatedAtUtc).FirstOrDefault();
            var latestFinding = findings.OrderByDescending(x => x.LastSeenUtc).FirstOrDefault();
            var timestamp = latest?.CreatedAtUtc ?? latestFinding?.LastSeenUtc
                ?? events.LastOrDefault()?.TimestampUtc ?? DateTimeOffset.MinValue;
            var synthetic = events.Any(x => x.Fields?.GetValueOrDefault("synthetic") == "true")
                || reports.Any(x => x.Signals.Any(signal => signal.IsSynthetic));
            var risk = latest?.Decision.Risk.ToString()
                ?? findings.OrderByDescending(x => SeverityRank(x.Severity)).FirstOrDefault()?.Severity.ToString().ToUpperInvariant()
                ?? "OBSERVATION";
            var title = synthetic ? "Simulation" : "Dossier";
            var rowKind = $"{title} · {findings.Length} signalement(s) · {events.Length} événement(s)";
            if (reports.Length > 0) rowKind += $" · {reports.Length} décision(s) D3";

            var chain = new List<string>();
            if (events.Length > 0)
                chain.Add("ÉVÉNEMENTS D2 · ordre temporel; les heures seules ne prouvent pas une causalité :");
            for (var index = 0; index < events.Length; index++)
            {
                var item = events[index];
                var process = Path.GetFileName(item.ImagePath) ?? "processus non précisé";
                var parent = item.ParentProcessGuid is not null ? $"parent {item.ParentProcessGuid}"
                    : item.ParentProcessId is { } parentPid ? $"parent PID {parentPid}" : "parent inconnu";
                var destination = item.TargetPath ?? item.RemoteHost;
                var edge = string.IsNullOrWhiteSpace(destination) ? string.Empty : $" → {destination}";
                var sourceRecord = string.IsNullOrWhiteSpace(item.SourceEventId) ? string.Empty : $" · source {item.SourceEventId}";
                chain.Add($"  {item.TimestampUtc.ToLocalTime():HH:mm:ss} · {FriendlyEvent(item.EventType)} · {process} (PID {item.ProcessId?.ToString() ?? "?"}; {parent}){edge}{sourceRecord} · preuve {item.EventId}");
            }
            if (findings.Length > 0) chain.Add("RÈGLES D2 :");
            foreach (var finding in findings.OrderBy(x => x.FirstSeenUtc))
                chain.Add($"{finding.LastSeenUtc.ToLocalTime():HH:mm:ss} · D2 : {FriendlyRule(finding.RuleId)} · gravité {FriendlySeverity(finding.Severity.ToString())} · {finding.Summary} · preuves : {string.Join(", ", finding.EvidenceRefs)}");
            if (latest is { Signals.Count: > 0 }) chain.Add("SIGNAUX D1/D2 UTILISÉS PAR D3 :");
            foreach (var signal in (latest?.Signals ?? []) .OrderBy(x => x.ObservedAtUtc))
                chain.Add($"{signal.ObservedAtUtc.ToLocalTime():HH:mm:ss} · {FriendlyDaemon(signal.SourceDaemon)} : {FriendlySignal(signal.MessageType)} · niveau {FriendlySeverity(signal.Severity)} · preuves : {string.Join(", ", signal.EvidenceRefs)}" );
            if (latest is not null)
            {
                chain.Add($"{latest.CreatedAtUtc.ToLocalTime():HH:mm:ss} · D3 évalue le risque : {FriendlyRisk(latest.Decision.Risk.ToString())} · décision : {FriendlyDecision(latest.Decision.Decision.ToString())}. {latest.Decision.Explanation}");
                chain.Add($"Preuves de décision D3 : {string.Join(", ", latest.Decision.EvidenceRefs)}");
                if (latest.AiAdvice is { } advice)
                    chain.Add($"Conseiller IA local : {FriendlyAiStatus(advice.Status.ToString())}; {advice.Advice?.Summary ?? "aucun avis exploitable"}");
            }
            var actionResult = reports.Select(x => x.ActionResult).FirstOrDefault(x => x is not null);
            if (actionResult is { } action)
                chain.Add($"Action proposée : {FriendlyAction(action.ActionId.ToString())} · état {action.Status} · simulation={action.SimulationOnly}. {action.Explanation}");
            if (chain.Count == 0) chain.Add("Aucun événement source détaillé n’est associé à cette corrélation.");
            var humanSummary = BuildHumanSummary(events, findings, latest, synthetic);
            rows.Add(new(timestamp, timestamp.ToLocalTime().ToString("dd/MM HH:mm:ss"), "D2 → D3",
                rowKind, synthetic ? "SIMULATION" : FriendlyRisk(risk), humanSummary,
                correlation, string.Join(Environment.NewLine, chain)));
        }
        return rows;
    }

    private static string EventCorrelationKey(CanonicalEvent item)
        => item.Fields?.GetValueOrDefault("correlationId") ?? item.ProcessGuid ?? item.EventId;

    private static ActivityRow ToActivityRow(IReadOnlyList<ThreatFinding> findings, bool synthetic)
    {
        var latest = findings.OrderByDescending(x => x.LastSeenUtc).First();
        var ruleNames = string.Join(", ", findings.Select(x => FriendlyRule(x.RuleId)).Distinct(StringComparer.Ordinal));
        var summary = $"D2 a relevé {findings.Count} élément(s) nécessitant une vérification : {ruleNames}.";
        if (findings.Count == 1) summary = $"D2 a relevé : {FriendlyRule(latest.RuleId)}. {latest.Summary}";
        return new(latest.LastSeenUtc, latest.LastSeenUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"), "D2",
            synthetic ? "Simulation D2" : $"Signalement D2 · {findings.Count} constat(s)",
            synthetic ? "SIMULATION" : FriendlySeverity(findings.OrderByDescending(x => SeverityRank(x.Severity)).First().Severity.ToString()),
            summary, latest.CorrelationId,
            string.Join(Environment.NewLine, findings.Select(x => $"{FriendlyRule(x.RuleId)} · gravité {FriendlySeverity(x.Severity.ToString())} · confiance {x.Confidence:P0}\n{x.Summary}\nPreuves : {string.Join(", ", x.EvidenceRefs)}")));
    }

    private static ActivityRow ToActivityRow(RiskReport item, int updates = 1)
    {
        var synthetic = item.Signals.Any(x => x.IsSynthetic);
        var kind = synthetic ? "Simulation · décision D3" : FriendlyDecision(item.Decision.Decision.ToString());
        var summary = Shorten(BuildHumanSummary([], [], item, synthetic), 220);
        if (updates > 1) summary += $" D3 a actualisé ce dossier {updates} fois.";
        return new(item.CreatedAtUtc, item.CreatedAtUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"), "D3",
            kind, synthetic ? "SIMULATION" : FriendlyRisk(item.Decision.Risk.ToString()), summary,
            item.Decision.CorrelationId, $"Risque évalué : {FriendlyRisk(item.Decision.Risk.ToString())}.\nDécision : {FriendlyDecision(item.Decision.Decision.ToString())}.\n{item.Decision.Explanation}\nSignaux utilisés : {string.Join(Environment.NewLine, item.Signals.Select(x => $"{FriendlyDaemon(x.SourceDaemon)} · {FriendlySignal(x.MessageType)} · {FriendlySeverity(x.Severity)}"))}\nPreuves : {string.Join(", ", item.Decision.EvidenceRefs)}");
    }

    private static string BuildHumanSummary(IReadOnlyList<CanonicalEvent> events, IReadOnlyList<ThreatFinding> findings,
        RiskReport? report, bool synthetic)
    {
        var parts = new List<string>();
        if (events.Count > 0) parts.Add("activité observée : " + string.Join(", ", events.Select(x => FriendlyEvent(x.EventType)).Distinct().Take(3)));
        if (findings.Count > 0) parts.Add("vérifications déclenchées : " + string.Join(", ", findings.Select(x => FriendlyRule(x.RuleId)).Distinct().Take(3)));
        if (report is not null)
            parts.Add($"D3 classe le risque « {FriendlyRisk(report.Decision.Risk.ToString())} » et choisit : {FriendlyDecision(report.Decision.Decision.ToString())}. {report.Decision.Explanation}");
        if (parts.Count == 0) parts.Add("Événement de sécurité enregistré.");
        return (synthetic ? "Simulation bénigne. " : string.Empty) + string.Join(" ", parts);
    }

    private static string FriendlyEvent(ThreatEventType type) => type switch
    {
        ThreatEventType.PROCESS_STARTED => "un programme a démarré",
        ThreatEventType.SCRIPT_ACTIVITY => "une activité de script a été observée",
        ThreatEventType.FILE_CREATED_OR_CHANGED => "un fichier a été créé ou modifié",
        ThreatEventType.DOWNLOAD_OBSERVED => "un téléchargement a été observé",
        ThreatEventType.NETWORK_CONNECTION => "une connexion réseau a été observée",
        ThreatEventType.DOMAIN_QUERY => "un nom de domaine a été demandé",
        ThreatEventType.DOMAIN_REPUTATION => "la réputation d’un domaine a été vérifiée",
        ThreatEventType.IMAGE_LOAD => "un composant logiciel a été chargé",
        ThreatEventType.PROCESS_ACCESS => "un programme a accédé à un autre processus",
        ThreatEventType.PERSISTENCE_CHANGE => "un changement de démarrage automatique a été observé",
        ThreatEventType.DEFENDER_MALWARE_DETECTED => "Microsoft Defender a détecté un élément malveillant ou indésirable",
        ThreatEventType.DEFENDER_ACTION_TAKEN => "Microsoft Defender a appliqué une mesure",
        ThreatEventType.DEFENDER_PROTECTION_DISABLED => "une protection Microsoft Defender a été désactivée",
        ThreatEventType.TELEMETRY_GAP => "une source de surveillance a cessé de transmettre",
        ThreatEventType.REMOVABLE_MEDIA_CONNECTED => "un support USB ou amovible a été connecté",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_STARTED => "l’analyse Defender du support a commencé",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_COMPLETED => "l’analyse Defender du support est terminée",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_FAILED => "l’analyse Defender du support a échoué",
        ThreatEventType.DEFENDER_NETWORK_PROTECTION_AUDIT => "Defender a signalé un site, sans bloquer la connexion",
        ThreatEventType.DEFENDER_NETWORK_PROTECTION_BLOCKED => "Defender a bloqué l’accès à un site ou une adresse réseau",
        _ => "activité de sécurité observée"
    };

    private static string FriendlyRule(string id) => id switch
    {
        "download_chain" => "téléchargement suivi d’une exécution suspecte",
        "script_child" => "script lancé par un programme inattendu",
        "drop_then_persistence" => "fichier déposé puis démarrage automatique modifié",
        "file_burst" => "nombreux fichiers modifiés rapidement",
        "network_corroboration" => "connexion réseau liée à d’autres activités suspectes",
        "repeated_dns" => "demandes répétées vers le même domaine",
        "unusual_image_load" => "composant non signé chargé depuis un emplacement modifiable",
        "suspicious_binary_drop" => "fichier exécutable suspect simulé",
        "defense_tampering" => "modification potentielle d’un réglage de sécurité",
        "defender_malware_detection" => "détection enregistrée par Microsoft Defender",
        "defender_protection_disabled" => "protection Microsoft Defender désactivée",
        "defender_web_protection_audit" => "site signalé par Defender en mode observation",
        "defender_web_protection_blocked" => "site bloqué par Defender",
        "powershell_script_indicators" => "indicateurs suspects dans un script PowerShell",
        "sensitive_process_access" => "accès inhabituel à un processus sensible",
        _ => id.Replace('_', ' ')
    };

    private static string FriendlySeverity(string value) => value.ToLowerInvariant() switch
    {
        "low" or "faible" => "FAIBLE",
        "medium" or "moyen" => "MOYEN",
        "high" or "élevé" => "ÉLEVÉ",
        "critical" or "critique" => "CRITIQUE",
        "unknown" or "inconclusive" => "INDÉTERMINÉ",
        "guarded" => "SURVEILLANCE RENFORCÉE",
        "elevated" => "ÉLEVÉ",
        _ => value.Replace('_', ' ')
    };

    private static string FriendlyRisk(string value) => value switch
    {
        "UNKNOWN" => "INDÉTERMINÉ",
        "LOW" => "FAIBLE",
        "GUARDED" => "SURVEILLANCE RENFORCÉE",
        "ELEVATED" => "ÉLEVÉ",
        "HIGH" => "ÉLEVÉ",
        "CRITICAL" => "CRITIQUE",
        "OBSERVATION" => "OBSERVATION",
        _ => FriendlySeverity(value)
    };

    private static string FriendlyDecision(string value) => value switch
    {
        "MONITOR" => "continuer la surveillance",
        "REQUEST_CONTEXT" => "demander davantage de contexte à D1",
        "REQUIRE_OWNER_CONFIRMATION" => "demander une confirmation du propriétaire",
        "RUN_BOUNDED_SCAN" => "proposer une analyse Defender après autorisation",
        "CONTAINMENT_REVIEW" => "ouvrir une revue de confinement",
        "CAPABILITY_GAP" => "signaler une capacité de surveillance manquante",
        "SAFE_DEGRADED" => "continuer avec les règles de secours",
        _ => value.Replace('_', ' ')
    };

    private static string FriendlyAction(string value) => value switch
    {
        "RUN_DEFENDER_SCAN" => "analyse Microsoft Defender",
        "REQUEST_D1_VISUAL_CHECK" => "vérification visuelle par D1",
        "REQUEST_D1_SESSION_CONTEXT" => "demande de contexte à D1",
        "ISOLATE_FILE_REVIEW" => "revue d’un fichier potentiellement dangereux",
        _ => value.Replace('_', ' ')
    };

    private static string FriendlyDaemon(string value) => value switch
    {
        "HumanBehaviorMonitor" => "D1 · comportement utilisateur",
        "ThreatMonitor" => "D2 · surveillance technique",
        _ => value
    };

    private static string FriendlySignal(string value) => value switch
    {
        "BEHAVIOR_DEVIATION" => "écart par rapport aux habitudes",
        "VISUAL_IDENTITY_RESPONSE" => "résultat de vérification visuelle",
        "THREAT_FINDING" => "signalement technique",
        "TELEMETRY_GAP" => "perte d’une source de surveillance",
        "CONTEXT_RESPONSE" => "contexte d’utilisation transmis",
        _ => value.Replace('_', ' ').ToLowerInvariant()
    };

    private static string FriendlyAiStatus(string value) => value switch
    {
        "UNAVAILABLE" => "indisponible",
        "NOT_REQUESTED" => "non consulté",
        "REJECTED" => "avis écarté",
        "ACCEPTED" => "avis reçu",
        _ => value.Replace('_', ' ').ToLowerInvariant()
    };

    private static string Shorten(string value, int maximum)
        => value.Length <= maximum ? value : value[..(maximum - 1)].TrimEnd() + "…";

    private static int SeverityRank(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.critical => 4,
        ThreatSeverity.high => 3,
        ThreatSeverity.medium => 2,
        _ => 1
    };

    private static string ShortError(Exception exception)
    {
        var message = exception.Message.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return message.Length <= 140 ? message : message[..137] + "…";
    }

    private static async Task<List<T>> ReadPayloadRowsAsync<T>(SqliteConnection connection, string sql,
        JsonSerializerOptions options, params (string Name, object Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value);
        var values = new List<T>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            try
            {
                if (JsonSerializer.Deserialize<T>(reader.GetString(0), options) is { } item)
                    values.Add(item);
            }
            catch (JsonException) { }
        }
        return values;
    }

    private sealed record D2Snapshot(IReadOnlyList<CanonicalEvent> Events, IReadOnlyList<ThreatFinding> Findings,
        string Status, string? Error);
    private sealed record D3Snapshot(IReadOnlyList<RiskReport> Reports, string Status, string? Error);
    private sealed record SourceHealthResponse(bool Accepted, IReadOnlyList<SourceHealthSnapshot>? Sources);

    public sealed record ActivityRow(DateTimeOffset SortTimestampUtc, string Time, string Daemon,
        string Kind, string Severity, string Summary, string CorrelationId, string Details)
    {
        public string CorrelationDisplay => CorrelationId.Length <= 8 ? CorrelationId : CorrelationId[..8];
    }

    private sealed record SimulationResponse(bool Accepted, string? CorrelationId, string? Scenario, string? Error);
}
