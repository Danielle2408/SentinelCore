using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Data.Sqlite;
using SentinelCore.Demon2.Core;

namespace SentinelCore.ControlCenter;

/// <summary>Dedicated, read-only D2 dashboard for telemetry health, detections and removable scans.</summary>
public partial class Demon2Page : System.Windows.Controls.UserControl
{
    private static readonly TimeSpan EventLookback = TimeSpan.FromDays(7);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(5) };
    private bool _refreshing;

    public Demon2Page()
    {
        InitializeComponent();
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) => { if (IsVisible) { _timer.Start(); await RefreshAsync(); } };
        Unloaded += (_, _) => _timer.Stop();
        IsVisibleChanged += async (_, _) =>
        {
            if (IsVisible) { _timer.Start(); await RefreshAsync(); }
            else _timer.Stop();
        };
        SizeChanged += (_, _) => MetricGrid.Columns = ActualWidth < 700 ? 1 : ActualWidth < 1050 ? 2 : 3;
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async Task RefreshAsync()
    {
        if (_refreshing) return;
        _refreshing = true;
        RefreshButton.IsEnabled = false;
        try
        {
            var dbTask = LoadDatabaseAsync();
            var healthTask = LoadHealthAsync();
            var usbTask = LoadUsbReportsAsync();
            await Task.WhenAll(dbTask, healthTask, usbTask);
            var database = await dbTask;
            var health = await healthTask;
            var usb = await usbTask;

            var serviceProcesses = Process.GetProcessesByName("SentinelCore.Demon2.Service");
            ServiceValue.Text = serviceProcesses.Length > 0 ? "Processus détecté" : "Arrêté";
            var processIds = string.Join(", ", serviceProcesses.Select(process => process.Id));
            ServiceDetail.Text = health is null
                ? $"PID {OrDash(processIds)} · canal D2 injoignable; un processus seul ne confirme pas que la surveillance fonctionne."
                : $"PID {OrDash(processIds)} · canal D2 répondant (contrôle GET_HEALTH).";
            ServiceValue.Foreground = (System.Windows.Media.Brush)FindResource(health is null
                ? "AmberBrush" : "AccentBrush");

            EventCount.Text = database.Events.Count.ToString("N0");
            FindingCount.Text = database.Findings.Count.ToString("N0");
            DatabaseStatus.Text = database.Status;
            EventsGrid.ItemsSource = database.Events.Select(ToEventRow).ToArray();
            FindingsGrid.ItemsSource = database.Findings.Select(ToFindingRow).ToArray();
            UsbGrid.ItemsSource = usb.Select(ToUsbRow).ToArray();
            EventsEmpty.Visibility = database.Events.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            FindingsEmpty.Visibility = database.Findings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            UsbEmpty.Visibility = usb.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

            if (health is null)
            {
                HealthSummary.Text = "Canal de santé D2 indisponible. Les événements affichés proviennent uniquement de la base locale.";
                HealthItems.ItemsSource = null;
            }
            else
            {
                var acknowledged = health.Transport?.GuardAcknowledgedAtUtc;
                var relayConfirmed = acknowledged is { } ack && DateTimeOffset.UtcNow - ack <= TimeSpan.FromSeconds(25)
                    && (health.Transport?.GuardFailureAtUtc is null || ack >= health.Transport.GuardFailureAtUtc);
                HealthSummary.Text = $"Réponse du service : {health.Sources.Count} source(s) · D2 → D3 {(relayConfirmed ? $"confirmé à {acknowledged!.Value.ToLocalTime():HH:mm:ss}" : "non confirmé par un ACK récent")} · dernière interrogation {DateTimeOffset.Now:HH:mm:ss}.";
                HealthItems.ItemsSource = health.Sources.Select(source => new HealthRow(FriendlySourceName(source.SourceName), FormatHealth(source))).ToArray();
            }

            var issue = new[] { database.Error }.Where(value => !string.IsNullOrWhiteSpace(value)).ToArray();
            PageStatus.Text = issue.Length == 0
                ? $"Actualisé à {DateTimeOffset.Now:HH:mm:ss} · base, signalements actifs, santé des capteurs et {usb.Count} rapport(s) USB consultés."
                : $"Lecture partielle · {string.Join(" · ", issue)} · les états de santé et du processus sont des indicateurs distincts.";
        }
        catch (Exception ex)
        {
            PageStatus.Text = $"Actualisation partielle ({ex.GetType().Name}) : {ex.Message}";
        }
        finally
        {
            RefreshButton.IsEnabled = true;
            _refreshing = false;
        }
    }

    private static async Task<DatabaseSnapshot> LoadDatabaseAsync()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SentinelCore", "Demon2", "events.sqlite");
        if (!File.Exists(path)) return new([], [], "Base SQLite absente", "events.sqlite introuvable dans le profil courant");
        try
        {
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            await connection.OpenAsync();
            var since = DateTimeOffset.UtcNow.Subtract(EventLookback).ToString("O");
            var now = DateTimeOffset.UtcNow.ToString("O");
            var events = await ReadRowsAsync<CanonicalEvent>(connection,
                "SELECT payload_json FROM events WHERE timestamp_utc >= $since ORDER BY timestamp_utc DESC LIMIT 250",
                ("$since", since));
            var findings = await ReadRowsAsync<ThreatFinding>(connection,
                "SELECT payload_json FROM findings WHERE expires_utc > $now ORDER BY timestamp_utc DESC LIMIT 250",
                ("$now", now));
            return new(events, findings, $"SQLite en lecture seule · période des événements : 7 jours · {path}", null);
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or JsonException)
        { return new([], [], "Base locale D2 illisible", $"{ex.GetType().Name} : {ex.Message}"); }
    }

    private static async Task<List<T>> ReadRowsAsync<T>(SqliteConnection connection, string sql,
        params (string Name, object Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var parameter in parameters) command.Parameters.AddWithValue(parameter.Name, parameter.Value);
        var rows = new List<T>();
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            try
            {
                if (JsonSerializer.Deserialize<T>(reader.GetString(0), JsonOptions) is { } value) rows.Add(value);
            }
            catch (JsonException) { }
        }
        return rows;
    }

    private static async Task<HealthSnapshot?> LoadHealthAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", "SentinelCore.D2.Simulator", PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            using var writer = new StreamWriter(pipe, new System.Text.UTF8Encoding(false), 512, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8, false, 2048, leaveOpen: true);
            await writer.WriteLineAsync("{\"type\":\"GET_HEALTH\"}".AsMemory(), timeout.Token);
            var line = await reader.ReadLineAsync(timeout.Token);
            var response = JsonSerializer.Deserialize<HealthResponse>(line ?? "{}", JsonOptions);
            return response is { Accepted: true, Sources: not null } ? new(response.Sources, response.Transport) : null;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or JsonException)
        { return null; }
    }

    private static async Task<IReadOnlyList<RemovableMediaScanReport>> LoadUsbReportsAsync()
    {
        var directories = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "Demon2", "usb-reports"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SentinelCore", "Demon2", "usb-reports")
        }.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase);
        var files = new List<string>();
        foreach (var directory in directories)
        {
            try { files.AddRange(Directory.EnumerateFiles(directory, "*.json", SearchOption.TopDirectoryOnly)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        var reports = new List<RemovableMediaScanReport>();
        foreach (var file in files.OrderByDescending(File.GetLastWriteTimeUtc).Take(100))
        {
            try
            {
                await using var input = File.OpenRead(file);
                if (await JsonSerializer.DeserializeAsync<RemovableMediaScanReport>(input, JsonOptions) is { } report) reports.Add(report);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        }
        return reports.OrderByDescending(report => report.CompletedAtUtc ?? report.StartedAtUtc).ToArray();
    }

    private static EventRow ToEventRow(CanonicalEvent item)
    {
        var context = item.ImagePath ?? item.TargetPath ?? item.RemoteHost ?? "—";
        if (item.RemotePort is { } port && item.RemoteHost is not null) context += $":{port}";
        return new(item.TimestampUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"), FriendlySourceName(item.Source), FriendlyEventName(item.EventType), context);
    }

    private static FindingRow ToFindingRow(ThreatFinding item) => new(item.LastSeenUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"),
        SeverityLabel(item.Severity.ToString()), FriendlyRule(item.RuleId), $"{item.Confidence:P0}", FriendlyFindingSummary(item));

    private static UsbRow ToUsbRow(RemovableMediaScanReport item) => new(item.StartedAtUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"),
        item.DriveRoot, ScanStatus(item.Status), item.Scanner == "Microsoft Defender" ? "Microsoft Defender" : item.Scanner,
        item.MatchingDetectionEvents?.ToString() ?? "—", item.MatchingQuarantineActions?.ToString() ?? "Non renseigné", item.Summary);

    private static string SeverityLabel(string severity) => severity.ToLowerInvariant() switch
    {
        "low" => "FAIBLE", "medium" => "MOYEN", "high" => "ÉLEVÉ", "critical" => "CRITIQUE", _ => severity
    };

    private static string FriendlyRule(string id) => id switch
    {
        "download_chain" => "Téléchargement puis lancement suspect",
        "script_child" => "Script lancé par un programme inattendu",
        "drop_then_persistence" => "Fichier déposé puis démarrage automatique modifié",
        "file_burst" => "Nombreux fichiers modifiés rapidement",
        "network_corroboration" => "Connexion réseau liée à d’autres signes suspects",
        "repeated_dns" => "Demandes répétées vers un domaine",
        "unusual_image_load" => "Composant non signé chargé depuis un emplacement modifiable",
        "suspicious_binary_drop" => "Fichier exécutable suspect (simulation)",
        "defense_tampering" => "Modification potentielle d’un réglage de sécurité",
        "defender_malware_detection" => "Détection Microsoft Defender",
        "defender_protection_disabled" => "Protection Microsoft Defender désactivée",
        "defender_web_protection_audit" => "Site signalé par Defender (mode observation)",
        "defender_web_protection_blocked" => "Site bloqué par Defender",
        "powershell_script_indicators" => "Indicateurs suspects dans un script PowerShell",
        "sensitive_process_access" => "Accès inhabituel à un processus sensible",
        _ => id.Replace('_', ' ')
    };

    private static string FriendlyFindingSummary(ThreatFinding item) => item.RuleId switch
    {
        "download_chain" => "Un téléchargement a été suivi du lancement d’un programme et d’une autre activité associée. D2 demande une vérification du contexte.",
        "script_child" => "Un interpréteur ou script a été lancé depuis un programme parent inattendu avec un autre indice associé.",
        "drop_then_persistence" => "Une activité de programme a été rapprochée d’un changement de démarrage automatique.",
        "file_burst" => "Un programme a modifié un grand nombre de fichiers en peu de temps; vérifie s’il s’agit d’une opération normale.",
        "network_corroboration" => "Une connexion réseau apparaît en même temps qu’un autre comportement signalé par D2.",
        "repeated_dns" => "Le même programme a demandé plusieurs fois l’adresse du même domaine. Cela ne prouve pas à lui seul que le domaine est dangereux.",
        "unusual_image_load" => "Un composant non signé a été chargé depuis un dossier modifiable, avec un autre indice associé.",
        "suspicious_binary_drop" => "La simulation décrit le dépôt d’un fichier exécutable suspect; son exécution n’a pas été observée.",
        "defense_tampering" => "Un événement indique une modification d’une source ou d’un réglage de sécurité.",
        "defender_malware_detection" => "Microsoft Defender a consigné une détection. Consulte son historique pour voir l’élément et l’action appliquée.",
        "defender_protection_disabled" => "Windows a consigné la désactivation d’une capacité de protection Microsoft Defender.",
        "defender_web_protection_audit" => "Defender a signalé une adresse en mode observation; la connexion n’a pas été bloquée par ce signal.",
        "defender_web_protection_blocked" => "Defender a bloqué une connexion correspondant à une règle de protection réseau.",
        "powershell_script_indicators" => "Le journal PowerShell contient une combinaison d’indicateurs à examiner. Le texte du script n’est pas enregistré par D2.",
        "sensitive_process_access" => "Un programme a accédé à un processus Windows sensible avec un autre indice associé.",
        _ => "D2 a regroupé des éléments de sécurité qui méritent une vérification. Consulte les événements associés pour le détail."
    };

    private static string ScanStatus(string status) => status.ToUpperInvariant() switch
    {
        "COMPLETED" or "SUCCEEDED" => "Terminé",
        "RUNNING" or "STARTED" => "En cours",
        "FAILED" or "ERROR" => "Échec",
        "CANCELLED" => "Annulé",
        _ => status.Replace('_', ' ')
    };

    private static string FriendlyEventName(ThreatEventType type) => type switch
    {
        ThreatEventType.DEFENDER_NETWORK_PROTECTION_AUDIT => "Web · accès audité",
        ThreatEventType.DEFENDER_NETWORK_PROTECTION_BLOCKED => "Web · accès bloqué",
        ThreatEventType.DEFENDER_PROTECTION_DISABLED => "Protection Defender désactivée",
        ThreatEventType.TELEMETRY_GAP => "Source de surveillance interrompue",
        ThreatEventType.FILE_CREATED_OR_CHANGED => "Fichier créé ou modifié",
        ThreatEventType.NETWORK_CONNECTION => "Connexion réseau observée",
        ThreatEventType.DOMAIN_QUERY => "Domaine demandé",
        ThreatEventType.DOMAIN_REPUTATION => "Réputation du domaine vérifiée",
        ThreatEventType.IMAGE_LOAD => "Composant logiciel chargé",
        ThreatEventType.PROCESS_ACCESS => "Accès à un processus observé",
        ThreatEventType.PERSISTENCE_CHANGE => "Démarrage automatique modifié",
        ThreatEventType.DEFENDER_MALWARE_DETECTED => "Malware détecté par Defender",
        ThreatEventType.DEFENDER_ACTION_TAKEN => "Action Defender",
        ThreatEventType.REMOVABLE_MEDIA_CONNECTED => "Support amovible connecté",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_STARTED => "Scan amovible démarré",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_COMPLETED => "Scan amovible terminé",
        ThreatEventType.REMOVABLE_MEDIA_SCAN_FAILED => "Échec du scan amovible",
        ThreatEventType.SCRIPT_ACTIVITY => "Activité de script",
        ThreatEventType.DOWNLOAD_OBSERVED => "Téléchargement observé",
        ThreatEventType.PROCESS_STARTED => "Processus démarré",
        _ => type.ToString().Replace('_', ' ')
    };

    private static string FriendlySourceName(string name) => name switch
    {
        "Sysmon" => "Sysmon · journaux Windows",
        "WindowsDefender" => "Microsoft Defender",
        "RemovableMedia" => "Scans des supports amovibles",
        "PowerShell" => "PowerShell (4104)",
        "WindowsProcessMonitor" => "Démarrages de processus (capteur Windows natif)",
        _ => name
    };

    private static string OrDash(string value) => string.IsNullOrWhiteSpace(value) ? "aucun" : value;

    private static string FormatHealth(SourceHealthSnapshot source)
    {
        var state = source.State switch { TelemetryState.Available => "Disponible", TelemetryState.Degraded => "Dégradé", _ => "Indisponible" };
        var details = new List<string> { state };
        if (!string.IsNullOrWhiteSpace(source.Error)) details.Add(source.Error);
        if (source.DroppedCount > 0) details.Add($"{source.DroppedCount} perte(s)");
        if (source.LastEventUtc is { } last) details.Add($"dernier signal {last.ToLocalTime():HH:mm:ss}");
        if (source.QueueDepth > 0) details.Add($"file {source.QueueDepth}");
        return string.Join(" · ", details);
    }

    private sealed record DatabaseSnapshot(IReadOnlyList<CanonicalEvent> Events, IReadOnlyList<ThreatFinding> Findings, string Status, string? Error);
    private sealed record HealthResponse(bool Accepted, IReadOnlyList<SourceHealthSnapshot>? Sources, D2TransportHealth? Transport = null);
    private sealed record D2TransportHealth(bool GuardConnected, DateTimeOffset? GuardAcknowledgedAtUtc,
        DateTimeOffset? GuardFailureAtUtc, string? GuardLastError);
    private sealed record HealthSnapshot(IReadOnlyList<SourceHealthSnapshot> Sources, D2TransportHealth? Transport);
    private sealed record HealthRow(string Name, string Detail);
    private sealed record EventRow(string Time, string Source, string Type, string Context);
    private sealed record FindingRow(string Time, string Severity, string Rule, string Confidence, string Summary);
    private sealed record UsbRow(string Time, string Drive, string Status, string Scanner, string Detections, string Quarantines, string Summary);
}
