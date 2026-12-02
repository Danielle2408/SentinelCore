using System.Collections.ObjectModel;
using System.IO;
using System.Diagnostics;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using WpfMessageBox = System.Windows.MessageBox;
using WpfSaveFileDialog = Microsoft.Win32.SaveFileDialog;
using SentinelCore.Demon2.Core;
using SentinelCore.Demon3.Core.Reports;

namespace SentinelCore.ControlCenter;

/// <summary>Local viewer for D3 security decisions and D1/D2 session activity snapshots.</summary>
public partial class ReportCenterWindow : Window
{
    private readonly SessionActivityReportService _sessionReports;
    private readonly RiskReportStore _riskReports;
    private readonly ObservableCollection<ReportRow> _rows = [];

    public ReportCenterWindow()
        : this(new SessionActivityReportService(), new RiskReportStore()) { }

    internal ReportCenterWindow(SessionActivityReportService sessionReports, RiskReportStore riskReports)
    {
        _sessionReports = sessionReports ?? throw new ArgumentNullException(nameof(sessionReports));
        _riskReports = riskReports ?? throw new ArgumentNullException(nameof(riskReports));
        InitializeComponent();
        PdfFolderText.Text = $"Emplacement des PDF : {PdfDirectory}";
        ReportsGrid.ItemsSource = _rows;
        Loaded += async (_, _) => await RefreshReportsAsync();
    }

    private async void Generate_Click(object sender, RoutedEventArgs e)
    {
        SetBusy(true, "Création d’un instantané à partir des activités déjà reçues…");
        try
        {
            var result = await _sessionReports.CreateManualSnapshotAsync();
            var report = result.Report;
            await RefreshReportsAsync(report.ReportId);
            var journalNote = result.SessionInitializedForSnapshot
                ? " D3 n’avait pas ouvert le journal d’activité; le suivi repart maintenant. Les anciennes décisions D3 restent dans l’historique de sécurité séparé."
                : string.Empty;
            StatusText.Text = $"Instantané enregistré à {report.CapturedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss}. Il contient {report.TotalActivityCount} activité(s) observée(s).{journalNote}";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Création impossible ({ex.GetType().Name}). Vérifie que D3 a initialisé son espace local.";
        }
        finally { SetBusy(false); }
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshReportsAsync();

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void ReportsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ReportsGrid.SelectedItem is not ReportRow selected)
        {
            ShowEmptyPreview();
            return;
        }

        PreviewTitle.Text = selected.Title;
        PreviewMetadata.Text = selected.Metadata;
        PreviewSummary.Text = selected.Summary;
        ActivityItems.ItemsSource = selected.Activities;
        NoActivitiesText.Visibility = selected.Activities.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ExportPackageButton.IsEnabled = selected.ReportType == "Sécurité";
        ExportPdfButton.IsEnabled = true;
    }

    private static string PdfDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SentinelCore", "Demon3", "reports", "PDF");

    private async void ExportPdf_Click(object sender, RoutedEventArgs e)
    {
        if (ReportsGrid.SelectedItem is not ReportRow selected) return;
        if (selected.ReportType == "Sécurité")
        {
            var confirmation = WpfMessageBox.Show(this,
                "Le PDF de sécurité peut contenir une image de vérification d’identité. Le fichier sera enregistré dans votre dossier local SentinelCore. Continuer ?",
                "Créer le rapport PDF", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (confirmation != MessageBoxResult.Yes) return;
        }

        var fileName = $"SentinelCore-{FileNamePart(selected.ReportType)}-{selected.CreatedAtUtc.ToLocalTime():yyyyMMdd-HHmmss}-{selected.ReportId:N}.pdf";
        var destination = Path.Combine(PdfDirectory, fileName);
        SetBusy(true, "Création du rapport PDF en français…");
        try
        {
            Directory.CreateDirectory(PdfDirectory);
            bool created;
            if (selected.ReportType == "Sécurité")
                created = await _riskReports.ExportPdfAsync(selected.ReportId, destination);
            else
            {
                var details = selected.Activities.Select(item => $"{item.Label} — {item.Detail} ({item.CountLabel})");
                var pdf = RiskReportPdfWriter.CreateSimple(selected.Title, selected.Metadata, selected.Summary, details);
                await File.WriteAllBytesAsync(destination, pdf);
                created = true;
            }

            StatusText.Text = created
                ? $"PDF créé sur ce PC : {destination}"
                : "Création impossible : ce rapport n’est plus disponible.";
            if (created) PdfFolderText.Text = $"PDF enregistré dans : {PdfDirectory}";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Création du PDF impossible ({ex.GetType().Name}). Vérifie l’accès au dossier local.";
        }
        finally { SetBusy(false); }
    }

    private void OpenPdfFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(PdfDirectory);
            Process.Start(new ProcessStartInfo(PdfDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Ouverture du dossier impossible ({ex.GetType().Name}). Emplacement : {PdfDirectory}";
        }
    }

    private static string FileNamePart(string value) => value switch
    {
        "Activité" => "activite", "Sécurité" => "securite", "Antivirus" => "antivirus", _ => "rapport"
    };

    private async void ExportPackage_Click(object sender, RoutedEventArgs e)
    {
        if (ReportsGrid.SelectedItem is not ReportRow { ReportType: "Sécurité" } selected) return;
        var confirmation = WpfMessageBox.Show(this,
            "Le dossier contient les signaux associés, les décisions et leur chronologie. Si le rapport contient une image de vérification, elle sera intégrée au PDF. Enregistre le fichier dans un emplacement protégé. Continuer ?",
            "Exporter un dossier d’incident", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirmation != MessageBoxResult.Yes) return;

        var dialog = new WpfSaveFileDialog
        {
            Title = "Enregistrer le dossier d’incident SentinelCore",
            Filter = "Dossier d’incident ZIP (*.zip)|*.zip",
            FileName = $"SentinelCore-incident-{selected.ReportId:N}.zip",
            AddExtension = true,
            DefaultExt = ".zip",
            OverwritePrompt = true
        };
        if (dialog.ShowDialog(this) != true) return;

        SetBusy(true, "Préparation du dossier d’incident et vérification des empreintes…");
        try
        {
            var exported = await _riskReports.ExportInvestigationPackageAsync(selected.ReportId, dialog.FileName);
            StatusText.Text = exported
                ? $"Dossier d’incident exporté : {dialog.FileName}"
                : "Export impossible : le rapport n’est plus disponible ou son PDF n’a pas pu être créé.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Export impossible ({ex.GetType().Name}). Le rapport local reste conservé.";
        }
        finally { SetBusy(false); }
    }

    private async Task RefreshReportsAsync(Guid? selectReportId = null)
    {
        var wasBusy = GenerateButton.IsEnabled;
        SetBusy(true, "Lecture des rapports locaux…");
        try
        {
            var sessionsTask = _sessionReports.ReadRecentAsync(100);
            var risksTask = _riskReports.ReadRecentAsync(100);
            var removableTask = ReadRecentRemovableReportsAsync(100);
            await Task.WhenAll(sessionsTask, risksTask, removableTask);

            _rows.Clear();
            foreach (var report in await sessionsTask)
                _rows.Add(ReportRow.FromSession(report));
            foreach (var report in await risksTask)
                _rows.Add(ReportRow.FromRisk(report));
            foreach (var report in await removableTask)
                _rows.Add(ReportRow.FromRemovableScan(report));

            var ordered = _rows.OrderByDescending(row => row.CreatedAtUtc).ToArray();
            _rows.Clear();
            foreach (var row in ordered) _rows.Add(row);

            ReportCountText.Text = _rows.Count == 1 ? "1 rapport" : $"{_rows.Count} rapports";
            EmptyState.Visibility = _rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (selectReportId is { } reportId)
                ReportsGrid.SelectedItem = _rows.FirstOrDefault(row => row.ReportId == reportId);
            else if (ReportsGrid.SelectedItem is null && _rows.Count > 0)
                ReportsGrid.SelectedIndex = 0;

            if (ReportsGrid.SelectedItem is null) ShowEmptyPreview();
            StatusText.Text = _rows.Count == 0
                ? "Aucun rapport archivé. Tu peux créer un premier instantané, même sans menace détectée."
                : $"{_rows.Count} rapport(s) local(aux) chargé(s) · activité et décisions de sécurité.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Lecture des rapports impossible ({ex.GetType().Name}).";
        }
        finally { SetBusy(!wasBusy, StatusText.Text); }
    }

    private static async Task<IReadOnlyList<RemovableMediaScanReport>> ReadRecentRemovableReportsAsync(int maximum)
    {
        var directories = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "Demon2", "usb-reports"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SentinelCore", "Demon2", "usb-reports")
        }.Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists).ToArray();
        if (directories.Length == 0) return [];
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };
        var reports = new List<RemovableMediaScanReport>();
        var candidates = new List<string>();
        foreach (var directory in directories)
        {
            try { candidates.AddRange(Directory.EnumerateFiles(directory, "*.json", SearchOption.TopDirectoryOnly)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        foreach (var file in candidates.OrderByDescending(File.GetLastWriteTimeUtc).Take(Math.Clamp(maximum, 1, 500)))
        {
            try
            {
                await using var input = File.OpenRead(file);
                if (await JsonSerializer.DeserializeAsync<RemovableMediaScanReport>(input, options) is { } report)
                    reports.Add(report);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        }
        return reports.OrderByDescending(report => report.CompletedAtUtc ?? report.StartedAtUtc).ToArray();
    }

    private void ShowEmptyPreview()
    {
        PreviewTitle.Text = "Sélectionne un rapport";
        PreviewMetadata.Text = string.Empty;
        PreviewSummary.Text = "Les détails du rapport sélectionné apparaîtront ici.";
        ActivityItems.ItemsSource = null;
        NoActivitiesText.Visibility = Visibility.Collapsed;
    }

    private void SetBusy(bool busy, string? status = null)
    {
        GenerateButton.IsEnabled = !busy;
        RefreshButton.IsEnabled = !busy;
        ExportPackageButton.IsEnabled = !busy && ReportsGrid.SelectedItem is ReportRow { ReportType: "Sécurité" };
        ExportPdfButton.IsEnabled = !busy && ReportsGrid.SelectedItem is ReportRow;
        if (status is not null) StatusText.Text = status;
    }

    private sealed record ActivityRow(string Label, string Detail, string CountLabel);

    private sealed record ReportRow(Guid ReportId, DateTimeOffset CreatedAtUtc, string CreatedAtLocal,
        string ReportType, string TriggerLabel, string Title, string Metadata, string Summary,
        IReadOnlyList<ActivityRow> Activities)
    {
        public static ReportRow FromSession(SessionActivityReport report)
        {
            var created = report.CapturedAtUtc;
            var trigger = TriggerName(report.Trigger);
            var activities = new List<ActivityRow>
            {
                new("Démon 1 · comportement", "Activités et signaux de session reçus par D3.", $"{report.D1ActivityCount:N0}"),
                new("Démon 2 · surveillance technique", "Événements techniques observés et relayés.", $"{report.D2ActivityCount:N0}"),
                new("Présence de D1", LastSeen("D1", report.D1LastSeenAtUtc), $"{report.D1HeartbeatCount:N0} battement(s)"),
                new("Présence de D2", LastSeen("D2", report.D2LastSeenAtUtc), $"{report.D2HeartbeatCount:N0} battement(s)"),
                new("Décisions D3", "Décisions de risque enregistrées pendant cette session.", $"{report.DecisionCount:N0}"),
                new("Menaces signalées", "Constats D2 associés à cette session.", $"{report.ThreatCount:N0}"),
                new("Lacunes de télémétrie", "Sources ou données qui n’étaient pas disponibles.", $"{report.TelemetryGapCount:N0}")
            };
            activities.AddRange(report.RecentActivities
                .OrderByDescending(item => item.ObservedAtUtc)
                .Take(40)
                .Select(item => new ActivityRow(
                    $"{DaemonName(item.SourceDaemon)} · {FrenchCode(item.MessageType)}",
                    $"Niveau : {FrenchCode(item.Severity)}. Type de signal : {FrenchCode(item.MessageType)}.",
                    item.ObservedAtUtc.ToLocalTime().ToString("HH:mm:ss"))));

            var end = report.SessionEndedAtUtc is { } ended
                ? $" · fin {ended.ToLocalTime():dd/MM/yyyy HH:mm:ss}"
                : " · session en cours";
            var metadata = $"Type : rapport d’activité · État : {FrenchCode(report.SessionState)} · Déclencheur : {trigger} · Démarrage PC estimé : {report.ComputerBootAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss} · Début de session : {report.SessionStartedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss}{end} · Capture : {created.ToLocalTime():dd/MM/yyyy HH:mm:ss} · Session : {report.SessionId}";
            var title = report.IsFinal ? "Clôture de session" : report.Trigger == "MANUAL" ? "Instantané manuel" : $"État de session · {trigger}";
            var summary = $"{report.Summary}\n\nTotal : {report.TotalActivityCount:N0} activité(s) observée(s).";
            return new(report.ReportId, created, created.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"),
                "Activité", trigger, title, metadata, summary, activities);
        }

        public static ReportRow FromRisk(RiskReport report)
        {
            var created = report.CreatedAtUtc;
            var activities = report.Signals
                .OrderByDescending(signal => signal.ObservedAtUtc)
                .Take(40)
                .Select(signal => new ActivityRow(
                    $"{DaemonName(signal.SourceDaemon)} · {FrenchCode(signal.MessageType)}",
                    string.Join(" · ", new[] { $"Niveau : {FrenchCode(signal.Severity)}", $"Motif : {FrenchCode(signal.ReasonCode)}" }
                        .Where(value => !string.IsNullOrWhiteSpace(value))),
                    signal.ObservedAtUtc.ToLocalTime().ToString("HH:mm:ss")))
                .ToArray();
            var metadata = $"Type : décision de sécurité · Niveau : {FrenchCode(report.Decision.Risk.ToString())} · Décision : {FrenchCode(report.Decision.Decision.ToString())} · Créé : {created.ToLocalTime():dd/MM/yyyy HH:mm:ss} · Corrélation : {report.Decision.CorrelationId}";
            return new(report.ReportId, created, created.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"),
                "Sécurité", "Signal D1/D2", $"Décision D3 · {FrenchCode(report.Decision.Risk.ToString())}", metadata,
                FrenchRiskSummary(report.Decision.Risk.ToString(), report.Signals.Count), activities);
        }

        public static ReportRow FromRemovableScan(RemovableMediaScanReport report)
        {
            var created = report.CompletedAtUtc ?? report.StartedAtUtc;
            var detections = report.MatchingDetectionEvents is { } count
                ? $"{count:N0} détection(s) Defender associée(s) à ce lecteur pendant le scan."
                : "Le journal Defender n’a pas permis de confirmer le nombre de détections.";
            var quarantines = report.MatchingQuarantineActions switch
            {
                null => "Le rapport ne dispose pas d’un décompte des mises en quarantaine.",
                0 => "Le journal Defender n’a confirmé aucune mise en quarantaine pendant la période observée.",
                { } total => $"{total:N0} mise(s) en quarantaine confirmée(s) par le journal Microsoft Defender."
            };
            var severity = report.SeverityCounts.Count == 0
                ? "Aucun niveau de gravité associé."
                : string.Join(" · ", report.SeverityCounts.OrderByDescending(item => item.Value)
                    .Select(item => $"{item.Key} : {item.Value}"));
            var activities = new[]
            {
                new ActivityRow("Lecteur analysé", report.DriveRoot, report.Scanner),
                new ActivityRow("Résultat Defender", detections, report.Status),
                new ActivityRow("Mises en quarantaine", quarantines, report.MatchingQuarantineActions?.ToString() ?? "non renseigné"),
                new ActivityRow("Niveaux observés", severity, report.ScannerExitCode?.ToString() ?? "code indisponible"),
                new ActivityRow("Conclusion", report.Summary, report.ErrorCode ?? "aucune erreur signalée")
            };
            var title = $"Scan Defender du support amovible · {report.DriveRoot}";
            var metadata = $"Type : rapport d’analyse de média amovible · État : {report.Status} · Moteur : {report.Scanner} · Début : {report.StartedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss} · Fin : {(report.CompletedAtUtc?.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss") ?? "non terminée")} · Rapport : {report.ReportId}";
            return new(report.ReportId, created, created.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"),
                "Antivirus", "Scan USB", title, metadata, report.Summary, activities);
        }

        private static string TriggerName(string trigger) => trigger switch
        {
            "STARTUP" or "SESSION_START" => "Démarrage PC/session",
            "SHUTDOWN" or "SESSION_END" => "Fin de session",
            "PERIODIC" => "Sauvegarde périodique",
            "MANUAL" => "Instantané à la demande",
            _ => trigger
        };

        private static string DaemonName(string value) => value switch
        {
            "HumanBehaviorMonitor" => "Démon 1", "ThreatMonitor" => "Démon 2", "RiskResponseGuard" => "Démon 3", _ => FrenchCode(value)
        };

        private static string FrenchRiskSummary(string risk, int signalCount) => risk.ToUpperInvariant() switch
        {
            "CRITICAL" => $"Risque critique établi à partir de {signalCount} signal(aux). Consulte les motifs et les mesures retenues ci-dessous.",
            "HIGH" => $"Risque élevé établi à partir de {signalCount} signal(aux). Consulte les motifs et les mesures retenues ci-dessous.",
            "ELEVATED" => $"Risque important établi à partir de {signalCount} signal(aux). D3 applique les règles de sécurité configurées.",
            "LOW" => $"Risque faible selon les {signalCount} signal(aux) reçus.",
            _ => $"Niveau de risque indéterminé à partir de {signalCount} signal(aux). Les informations disponibles sont insuffisantes."
        };

        private static string FrenchCode(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return "non précisé";
            var code = value.ToUpperInvariant();
            return code switch
            {
                "LOW" => "Faible", "ELEVATED" => "Important", "HIGH" => "Élevé", "CRITICAL" => "Critique", "UNKNOWN" => "Indéterminé",
                "STARTUP" => "Démarrage", "SHUTDOWN" => "Arrêt", "SESSION_END" => "Fin de session", "INTERRUPTED_AFTER_RESTART" => "Interrompu après redémarrage",
                "THREAT_FINDING" => "Menace détectée", "TELEMETRY_GAP" => "Donnée de surveillance manquante", "RISK_DECISION" => "Décision de risque",
                "VISUAL_IDENTITY_RESPONSE" => "Vérification visuelle d’identité", "CONTEXT_RESPONSE" => "Analyse du contexte", "SAFE_DEGRADED" => "Protection prudente (capacités réduites)",
                "OWNER_VISUALLY_CONFIRMED_LIVE" => "Propriétaire confirmé par vérification visuelle", "NO_RECENT_CONTEXT" => "Aucun contexte récent",
                _ => System.Text.RegularExpressions.Regex.Replace(value.Replace('_', ' ').ToLowerInvariant(), "(^|\\s)\\p{L}", m => m.Value.ToUpperInvariant())
            };
        }

        private static string LastSeen(string daemon, DateTimeOffset? timestamp)
            => timestamp is { } seen
                ? $"Dernier signal {daemon} reçu à {seen.ToLocalTime():dd/MM HH:mm:ss}."
                : $"Aucun signal {daemon} reçu pendant cette session.";
    }
}
