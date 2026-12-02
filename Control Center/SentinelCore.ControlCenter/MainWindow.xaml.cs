using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Windows.Shapes;
using System.Windows.Threading;
using Microsoft.Win32;
using SentinelCore.Demon2.Core;
using SentinelCore.Demon1.Learning.Controller;
using SentinelCore.Demon3.Core.AI;
using SentinelCore.Demon3.Core.Notifications;
using SentinelCore.Demon3.Core.Reports;
using Path = System.IO.Path;
using MessageBox = System.Windows.MessageBox;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;
using Cursors = System.Windows.Input.Cursors;
using Brush = System.Windows.Media.Brush;
using Application = System.Windows.Application;

namespace SentinelCore.ControlCenter;

public partial class MainWindow : Window
{
    private static readonly HttpClient LocalHttp = new() { Timeout = TimeSpan.FromSeconds(3) };
    private static readonly JsonSerializerOptions D2HealthJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
    };
    private readonly ObservableCollection<string> _logs = [];
    private readonly Dictionary<string, Process> _processes = new(StringComparer.Ordinal);
    private readonly AuthStore _auth;
    private readonly OllamaServerManager _ollamaServerManager = new();
    private Demon1LearningControl? _d1Control;
    private readonly DispatcherTimer _refreshTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private DateTimeOffset _nextOllamaStatusRefreshUtc;
    private string? _workspaceRoot;
    private string _selectedAiModel = OllamaAdvisorOptions.Default.Model;
    private string[] _availableAiModels = [];
    private DateTimeOffset? _ollamaInferenceVerifiedAtUtc;
    private bool _defenderQuickScanEnabled;
    private bool _isBusy;
    private bool _settingsLoaded;
    private bool? _guardListenerReady;
    private bool? _d2GuardAcknowledged;
    private bool? _d2ServiceConnected;
    private bool? _d2PowerShellLoggingReady;
    private DateTimeOffset _lastD2HealthProbeUtc = DateTimeOffset.MinValue;
    private bool _d2HealthProbeInProgress;
    private int _d2HealthySourceCount;
    private int _d2SourceCount;
    private DateTimeOffset? _lastD2GuardAcknowledgementUtc;
    private bool _autoStartAtLogon;
    private bool _keepDaemonsRunningOnClose;
    private long _backgroundLogOffset;
    private readonly bool _startProtectionAfterAuth;
    private readonly TelegramAlertSettingsStore _telegramSettingsStore = new();
    private readonly GeminiApiKeyStore _geminiApiKeyStore = new();
    private DateTime _d1StatusWriteUtc;
    private DateTime _d1SettingsWriteUtc;
    private string _d1ProfileLabel = "PROFIL_1";
    private int? _d1CalibrationPct;
    private int _d1InjectedInputs;
    private string? _d1LastApp;
    private bool _d1FaceEnabled;
    private DateTime _d3DbLastWriteUtc;
    private string _latestRiskCode = "NONE";
    private string _latestIdentityLockState = "NONE";
    private DateTimeOffset? _latestReportTimeUtc;
    private bool _telegramEnabled;
    private bool _ollamaOnline;

    public MainWindow(AuthStore auth, bool startProtectionAfterAuth = false)
    {
        _auth = auth ?? throw new ArgumentNullException(nameof(auth));
        _startProtectionAfterAuth = startProtectionAfterAuth;
        InitializeComponent();
        UpdateBuildStamp();
        FitInitialWindowToWorkArea();
        SizeChanged += (_, _) => ApplyResponsiveLayout();
        Loaded += (_, _) => ApplyResponsiveLayout();
        var settings = LoadSettings();
        _workspaceRoot = settings?.WorkspaceRoot;
        if (!string.IsNullOrWhiteSpace(settings?.AiModel) && IsValidModelName(settings.AiModel))
            _selectedAiModel = settings.AiModel;
        _defenderQuickScanEnabled = settings?.DefenderQuickScanEnabled ?? true;
        _autoStartAtLogon = settings?.AutoStartAtLogon == true;
        _keepDaemonsRunningOnClose = settings?.KeepDaemonsRunningOnClose == true;
        AiModelSelector.Text = _selectedAiModel;
        DefenderScanToggle.IsChecked = _defenderQuickScanEnabled;
        AutoStartToggle.IsChecked = _autoStartAtLogon;
        KeepRunningToggle.IsChecked = _keepDaemonsRunningOnClose;
        GeminiApiKeyStatus.Text = _geminiApiKeyStore.Load() is null
            ? "Aucune clé Gemini enregistrée. D3 utilisera Ollama local."
            : "Clé Gemini enregistrée et protégée par Windows. D3 essaiera Ollama pendant 2 s puis lancera Gemini automatiquement si aucun avis local n’arrive.";
        var telegramSettings = _telegramSettingsStore.Load();
        _telegramEnabled = telegramSettings?.Enabled == true;
        TelegramAlertsToggle.IsChecked = _telegramEnabled;
        TelegramChatIdBox.Text = telegramSettings?.ChatId ?? string.Empty;
        TelegramAlertStatus.Text = telegramSettings is null
            ? "Non configuré. Le Bot API exige un jeton de bot et un chat ID."
            : _telegramEnabled ? "Activé : PDF HIGH/CRITICAL/ELEVATED non tranchés + alertes de verrouillage et d’échec auth."
            : "Configuration enregistrée, alertes désactivées.";
        ConfiguredModelText.Text = $"Modèle D3 : {_selectedAiModel}";
        _settingsLoaded = true;
        LogList.ItemsSource = _logs;
        _workspaceRoot ??= DiscoverWorkspaceRoot();
        UpdateWorkspaceLabel();
        _refreshTimer.Tick += async (_, _) =>
        {
            if (WindowState == WindowState.Minimized) return;
            await RefreshD2ConnectionAsync();
            RefreshD1SnapshotIfChanged();
            await RefreshReportsIfDatabaseChangedAsync();
            RefreshProcessCards();
            RefreshBackgroundLog();
            if (DateTimeOffset.UtcNow >= _nextOllamaStatusRefreshUtc)
            {
                _nextOllamaStatusRefreshUtc = DateTimeOffset.UtcNow.AddMinutes(1);
                await RefreshOllamaAsync();
            }
        };
        _refreshTimer.Start();
        Loaded += async (_, _) =>
        {
            Log("Centre de contrôle initialisé après authentification propriétaire.");
            if (BackgroundProtectionHost.IsRunning()) LoadBackgroundHistory();
            await RefreshD2ConnectionAsync(force: true);
            RefreshProcessCards();
            if (_autoStartAtLogon)
            {
                try { SetRunAtLogon(true); }
                catch (Exception ex) { Log("Mise à jour de l’entrée de démarrage : " + ex.Message); }
            }
            await RefreshReportsAsync();
            await RefreshOllamaAsync();
            _nextOllamaStatusRefreshUtc = DateTimeOffset.UtcNow.AddMinutes(1);
            if (_startProtectionAfterAuth)
            {
                Log("Ancien démarrage automatique détecté; bascule vers le superviseur caché.");
                await StartStackAsync();
            }
        };
        Closing += OnWindowClosing;
    }

    private void FitInitialWindowToWorkArea()
    {
        var workArea = SystemParameters.WorkArea;
        if (workArea.Width < 400 || workArea.Height < 300) return;

        MinWidth = Math.Min(840, Math.Max(300, workArea.Width - 24));
        MinHeight = Math.Min(600, Math.Max(240, workArea.Height - 24));
        Width = Math.Min(1500, Math.Max(MinWidth, workArea.Width * 0.94));
        Height = Math.Min(980, Math.Max(MinHeight, workArea.Height * 0.94));
        Left = workArea.Left + Math.Max(0, (workArea.Width - Width) / 2);
        Top = workArea.Top + Math.Max(0, (workArea.Height - Height) / 2);
    }

    private void UpdateBuildStamp()
    {
        try
        {
            var assembly = typeof(MainWindow).Assembly;
            var location = assembly.Location;
            var builtAt = File.Exists(location) ? File.GetLastWriteTime(location) : DateTime.MinValue;
            var version = assembly.GetName().Version?.ToString() ?? "version inconnue";
            SidebarBuildFooter.Text = builtAt == DateTime.MinValue
                ? $"SENTINELCORE • {version}"
                : $"SENTINELCORE • {version} • {builtAt:dd/MM/yyyy HH:mm}";
            SidebarBuildFooter.ToolTip = string.IsNullOrWhiteSpace(location)
                ? "Build de l’application"
                : $"Bibliothèque chargée : {location}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            SidebarBuildFooter.Text = "SENTINELCORE • BUILD LOCAL";
            SidebarBuildFooter.ToolTip = "Build de l’application";
        }
    }

    private void ApplyResponsiveLayout()
    {
        if (!IsInitialized || ActualWidth <= 0 || ActualHeight <= 0) return;
        var width = ActualWidth;
        var compact = width < 1260;
        var contentWidth = Math.Max(0, width - (compact ? 72 : 248));
        var veryCompact = contentWidth < 680;
        var tiny = contentWidth < 500;

        ShellGrid.ColumnDefinitions[0].Width = new GridLength(compact ? 72 : 248);
        SidebarDockPanel.Margin = compact ? new Thickness(8, 16, 8, 12) : new Thickness(22, 24, 18, 18);
        SidebarBranding.Margin = compact ? new Thickness(0, 0, 0, 22) : new Thickness(0, 0, 0, 32);
        SidebarBranding.HorizontalAlignment = compact ? System.Windows.HorizontalAlignment.Center : System.Windows.HorizontalAlignment.Stretch;
        SidebarBrandIcon.Width = compact ? 40 : 42;
        SidebarBrandIcon.Height = compact ? 40 : 42;
        SidebarBrandIcon.Margin = compact ? new Thickness(0) : new Thickness(0, 0, 12, 0);
        SidebarBrandName.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        SidebarWorkspaceLabel.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        SidebarFooter.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        var navLabels = new[] { NavOverviewLabel, NavD1Label, NavActivitiesLabel, NavAiLabel, NavConfigurationLabel };
        foreach (var label in navLabels) label.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
        var navButtons = new[] { NavOverview, NavD1, NavActivities, NavAi, NavConfiguration };
        foreach (var button in navButtons)
        {
            button.HorizontalContentAlignment = compact ? System.Windows.HorizontalAlignment.Center : System.Windows.HorizontalAlignment.Stretch;
            button.Padding = compact ? new Thickness(4, 10, 4, 10) : new Thickness(12, 11, 12, 11);
        }
        var navIcons = new[] { NavOverviewIcon, NavD1Icon, NavActivitiesIcon, NavAiIcon, NavConfigurationIcon };
        foreach (var icon in navIcons) icon.Margin = compact ? new Thickness(0) : new Thickness(0, 0, 10, 0);
        HeaderGrid.Margin = compact ? new Thickness(14, 0, 14, 0) : new Thickness(30, 0, 30, 0);
        PageTitle.FontSize = compact ? 17 : 22;
        PageTitle.TextTrimming = TextTrimming.CharacterEllipsis;
        OverviewContent.Margin = compact ? new Thickness(14, 16, 14, 18) : new Thickness(30, 24, 30, 30);
        LogPanelGrid.Margin = compact ? new Thickness(12, 8, 12, 8) : new Thickness(30, 14, 30, 14);
        MainContentGrid.RowDefinitions[0].Height = new GridLength(veryCompact ? 58 : 76);
        MainContentGrid.RowDefinitions[2].Height = new GridLength(Math.Clamp(ActualHeight * 0.19, ActualHeight < 520 ? 76 : 96, 190));
        LogList.FontSize = ActualHeight < 760 ? 9 : 10;

        MetricsGrid.Columns = contentWidth < 620 ? 1 : contentWidth < 1220 ? 2 : 4;
        DaemonCardsGrid.Columns = contentWidth < 720 ? 1 : contentWidth < 1180 ? 2 : 3;
        ApplyResponsiveReportColumns(contentWidth);
        var stackReports = contentWidth < 1080;
        ReportsAiGrid.ColumnDefinitions[0].Width = new GridLength(1, GridUnitType.Star);
        ReportsAiGrid.ColumnDefinitions[1].Width = stackReports ? new GridLength(0) : new GridLength(0.9, GridUnitType.Star);
        Grid.SetRow(AiPanel, stackReports ? 1 : 0);
        Grid.SetColumn(AiPanel, stackReports ? 0 : 1);
        ReportsPanel.Margin = stackReports ? new Thickness(0, 0, 0, 12) : new Thickness(0, 0, 12, 0);
        OverallStatusPill.Visibility = veryCompact ? Visibility.Collapsed : Visibility.Visible;
        HeaderStartButton.Content = tiny ? "▶" : compact ? "Démarrer" : "Démarrer la protection";
        HeaderStopButton.Content = tiny ? "■" : "Arrêter";
        HeaderStartButton.Padding = compact ? new Thickness(10, 8, 10, 8) : new Thickness(18, 11, 18, 11);
        HeaderStopButton.Padding = compact ? new Thickness(10, 8, 10, 8) : new Thickness(18, 11, 18, 11);
        HeaderStartButton.Margin = tiny ? new Thickness(0, 0, 5, 0) : new Thickness(0, 0, 8, 0);
        AiModelSelector.Width = Math.Clamp(contentWidth * 0.2, 110, 180);
        D1PageHeader.Margin = compact ? new Thickness(14, 14, 14, 10) : new Thickness(30, 20, 30, 14);
        D1Host.Margin = compact ? new Thickness(12, 0, 12, 12) : new Thickness(30, 0, 30, 24);
    }

    private void ApplyResponsiveReportColumns(double contentWidth)
    {
        if (ReportsGrid.Columns.Count < 4) return;

        var (time, risk, decision) = contentWidth switch
        {
            < 450 => (72d, 54d, 86d),
            < 700 => (92d, 66d, 116d),
            < 1000 => (112d, 76d, 145d),
            _ => (135d, 100d, 185d)
        };

        ReportsGrid.Columns[0].Width = new DataGridLength(time);
        ReportsGrid.Columns[1].Width = new DataGridLength(risk);
        ReportsGrid.Columns[2].Width = new DataGridLength(decision);
        ReportsGrid.Columns[3].Width = new DataGridLength(1, DataGridLengthUnitType.Star);
    }

    private async void Build_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        if (!EnsureWorkspace()) return;
        SetBusy(true);
        try
        {
            var built = 0;
            foreach (var solution in SolutionPaths())
            {
                if (ShouldSkipBuildForRunningProcess(solution)) continue;
                if (Path.GetFileName(solution).Equals("SentinelCore.ControlCenter.slnx", StringComparison.OrdinalIgnoreCase))
                {
                    Log("Centre de contrôle déjà ouvert; sa solution n’est pas reconstruite pendant son exécution.");
                    continue;
                }
                Log($"Construction : {Path.GetFileName(solution)}");
                var code = await RunCommandAsync("dotnet", ["build", solution, "--configuration", "Release", "--nologo", "-m:1", "-p:NuGetAudit=false"], _workspaceRoot!);
                if (code != 0) { Log($"ÉCHEC : {Path.GetFileName(solution)} (code {code}). Consulte le journal."); return; }
                built++;
            }
            Log($"Construction terminée : {built} solution(s) construite(s); les processus actifs et le Centre ouvert ont été ignorés.");
        }
        catch (Exception ex) { Log("Erreur de construction : " + ex.Message); }
        finally { SetBusy(false); }
    }

    private async void StartStack_Click(object sender, RoutedEventArgs e) => await StartStackAsync();

    private async Task StartStackAsync()
    {
        if (BackgroundProtectionHost.IsRunning())
        {
            Log("La protection D1/D2/D3 tourne déjà en arrière-plan; aucun doublon n’a été lancé.");
            RefreshProcessCards();
            return;
        }
        if (_isBusy) return;
        SetBusy(true);
        try
        {
            if (!AllBinariesExist())
            {
                if (!EnsureWorkspace()) return;
                Log("Certains modules ne sont pas encore construits; construction avant démarrage.");
                foreach (var solution in SolutionPaths())
                {
                    if (ShouldSkipBuildForRunningProcess(solution)) continue;
                    if (Path.GetFileName(solution).Equals("SentinelCore.ControlCenter.slnx", StringComparison.OrdinalIgnoreCase))
                    {
                        Log("Centre de contrôle déjà ouvert; sa solution n’est pas reconstruite pendant son exécution.");
                        continue;
                    }
                    var code = await RunCommandAsync("dotnet", ["build", solution, "--configuration", "Release", "--nologo", "-m:1", "-p:NuGetAudit=false"], _workspaceRoot!);
                    if (code != 0) { Log($"Construction échouée : {Path.GetFileName(solution)} (code {code})."); return; }
                }
            }
            await EnsureOllamaForSurveillanceAsync();
            StartD3();
            await Task.Delay(1500);
            StartD2();
            await Task.Delay(700);
            EnsureD1Control();
            ShowPage("D1");
            if (_d1Control?.StartAfterHostAuthentication() == true)
                Log("D1 : apprentissage démarré après l’authentification du Centre. La calibration continue en arrière-plan.");
            else
                Log("D1 : apprentissage non démarré. Vérifie l’authentification du Centre et l’état affiché dans l’écran D1.");
        }
        catch (Exception ex) { Log("Démarrage incomplet : " + ex.Message); }
        finally { SetBusy(false); RefreshProcessCards(); }
    }

    private async void StopStack_Click(object sender, RoutedEventArgs e) => await StopAllAsync(confirm: true);
    private void StartD1_Click(object sender, RoutedEventArgs e) => NavigateD1_Click(sender, e);
    private async void StopD1_Click(object sender, RoutedEventArgs e) => await StopD1Async();
    private void StartD2_Click(object sender, RoutedEventArgs e) { try { StartD2(); } catch (Exception ex) { Log("D2 : " + ex.Message); } }
    private async void StartD3_Click(object sender, RoutedEventArgs e)
    {
        if (_isBusy) return;
        SetBusy(true);
        try
        {
            await EnsureOllamaForSurveillanceAsync();
            StartD3();
        }
        catch (Exception ex) { Log("D3 : " + ex.Message); }
        finally { SetBusy(false); RefreshProcessCards(); }
    }
    private async void StopD2_Click(object sender, RoutedEventArgs e) => await StopProcessAsync("D2");
    private async void StopD3_Click(object sender, RoutedEventArgs e)
    {
        await StopProcessAsync("D3");
        await StopOwnedOllamaIfD3StoppedAsync();
    }
    private async void RefreshReports_Click(object sender, RoutedEventArgs e) => await RefreshReportsAsync();
    private async void OpenReportCenter_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new ReportCenterWindow { Owner = this };
        dialog.ShowDialog();
        await RefreshReportsAsync();
    }
    private async void CheckOllama_Click(object sender, RoutedEventArgs e) => await RefreshOllamaAsync(logResult: true);

    private void NavigateOverview_Click(object sender, RoutedEventArgs e) => ShowPage("overview");
    private void NavigateActivities_Click(object sender, RoutedEventArgs e)
    {
        ShowPage("activities");
        _ = ActivityPage.RefreshAsync();
    }
    private void NavigateD2_Click(object sender, RoutedEventArgs e) => ShowPage("D2");
    private void NavigateD1_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            EnsureD1Control();
            ShowPage("D1");
            RefreshProcessCards();
        }
        catch (Exception ex)
        {
            Log("D1 intégré indisponible : " + ex.Message);
            MessageBox.Show("Impossible d’ouvrir le module D1 intégré : " + ex.Message, Title,
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
    private void NavigateAi_Click(object sender, RoutedEventArgs e)
    {
        ShowPage("overview");
        Dispatcher.BeginInvoke(() => AiPanel.BringIntoView(), DispatcherPriority.Loaded);
    }
    private void NavigateConfiguration_Click(object sender, RoutedEventArgs e)
    {
        ShowPage("overview");
        Dispatcher.BeginInvoke(() => ConfigurationPanel.BringIntoView(), DispatcherPriority.Loaded);
    }

    private void ShowPage(string page)
    {
        OverviewPage.Visibility = page == "overview" ? Visibility.Visible : Visibility.Collapsed;
        D1Page.Visibility = page == "D1" ? Visibility.Visible : Visibility.Collapsed;
        ActivityPage.Visibility = page == "activities" ? Visibility.Visible : Visibility.Collapsed;
        Demon2PageControl.Visibility = page == "D2" ? Visibility.Visible : Visibility.Collapsed;
        PageTitle.Text = page switch
        {
            "D1" => "Apprentissage & identité · Démon 1",
            "D2" => "Surveillance des menaces · Démon 2",
            "activities" => "Activités des démons 2 et 3",
            _ => "Vue d’ensemble"
        };
        NavOverview.Background = page == "overview" ? new SolidColorBrush(Color.FromRgb(25, 53, 67)) : Brushes.Transparent;
        NavD1.Background = page == "D1" ? new SolidColorBrush(Color.FromRgb(25, 53, 67)) : Brushes.Transparent;
        NavActivities.Background = page == "activities" ? new SolidColorBrush(Color.FromRgb(25, 53, 67)) : Brushes.Transparent;
        NavD2.Background = page == "D2" ? new SolidColorBrush(Color.FromRgb(25, 53, 67)) : Brushes.Transparent;
        NavAi.Background = Brushes.Transparent;
        NavConfiguration.Background = Brushes.Transparent;
    }

    private void EnsureD1Control()
    {
        if (_d1Control is not null) return;
        var executable = ResolveD1ControllerExecutable();
        if (!File.Exists(executable)) throw new FileNotFoundException("Construis le contrôleur D1 avant de l’intégrer au centre.", executable);
        var control = new Demon1LearningControl(_auth, executable);
        control.SetDialogOwner(new WindowHandleOwner(new System.Windows.Interop.WindowInteropHelper(this).Handle));
        _d1Control = control;
        D1Host.Child = control;
        Log("Interface D1 intégrée. « Démarrer la protection » active l’apprentissage après l’authentification du propriétaire.");
    }

    private void StartD1BackgroundBroker()
    {
        var executable = ResolveD1ControllerExecutable();
        var result = Demon1BackgroundBrokerLauncher.Start(_auth, executable, _d1Control?.SelectedProfileId ?? "PROFIL_1");
        switch (result)
        {
            case BackgroundBrokerStartResult.Started:
                Log("Pont D1 d’arrière-plan lancé : demandes d’identité/contexte D3 disponibles après fermeture du Centre.");
                break;
            case BackgroundBrokerStartResult.AlreadyRunning:
                Log("Pont D1 d’arrière-plan déjà actif.");
                break;
            default:
                Log($"Pont D1 d’arrière-plan non lancé ({result}); les demandes D1 ne seront pas traitées après fermeture.");
                break;
        }
    }

    private string ResolveD1ControllerExecutable()
    {
        return ResolveModuleExecutable("D1");
    }

    private string ResolveModuleExecutable(string key)
    {
        var relativePath = key switch
        {
            "D1" => Path.Combine("Demon 1", "Mode_Apprentissage", "src", "SentinelCore.Demon1.Learning.Controller", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon1.Learning.Controller.exe"),
            "D2" => Path.Combine("Demon 2", "src", "SentinelCore.Demon2.Service", "bin", "Release", "net10.0", "SentinelCore.Demon2.Service.exe"),
            "D3" => Path.Combine("Demon 3", "DEMON 3", "Demon3-Starter", "src", "SentinelCore.Demon3.Cli", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon3.Cli.exe"),
            _ => throw new ArgumentOutOfRangeException(nameof(key), key, "Démon inconnu.")
        };

        foreach (var root in new[] { FindDeploymentRoot(), _workspaceRoot, DiscoverWorkspaceRoot() }
            .Where(root => !string.IsNullOrWhiteSpace(root)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var candidate = Path.GetFullPath(Path.Combine(root!, relativePath));
            if (File.Exists(candidate)) return candidate;
        }

        throw new FileNotFoundException($"Exécutable {key} introuvable dans l’installation SentinelCore ni dans le workspace configuré.", relativePath);
    }

    private static string? FindDeploymentRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            var root = directory.FullName;
            var d1 = Path.Combine(root, "Demon 1", "Mode_Apprentissage", "src", "SentinelCore.Demon1.Learning.Controller", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon1.Learning.Controller.exe");
            var d2 = Path.Combine(root, "Demon 2", "src", "SentinelCore.Demon2.Service", "bin", "Release", "net10.0", "SentinelCore.Demon2.Service.exe");
            var d3 = Path.Combine(root, "Demon 3", "DEMON 3", "Demon3-Starter", "src", "SentinelCore.Demon3.Cli", "bin", "Release", "net10.0-windows10.0.19041.0", "SentinelCore.Demon3.Cli.exe");
            if (File.Exists(d1) && File.Exists(d2) && File.Exists(d3)) return root;
        }
        return null;
    }

    private bool RestartConflictingExternalDaemon(string key, string expectedExecutable)
    {
        var processName = key switch
        {
            "D2" => "SentinelCore.Demon2.Service",
            "D3" => "SentinelCore.Demon3.Cli",
            _ => string.Empty
        };
        if (processName.Length == 0) return false;

        var trackedId = _processes.TryGetValue(key, out var tracked) ? tracked.Id : -1;
        foreach (var candidate in Process.GetProcessesByName(processName))
        {
            using (candidate)
            {
                if (candidate.Id == trackedId || !IsRunning(candidate)) continue;
                string? actualExecutable;
                try { actualExecutable = candidate.MainModule?.FileName; }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { actualExecutable = null; }

                if (string.IsNullOrWhiteSpace(actualExecutable))
                    throw new InvalidOperationException($"{key} est déjà actif, mais Windows ne permet pas de vérifier son chemin. Aucun doublon n’a été lancé.");

                actualExecutable = Path.GetFullPath(actualExecutable);
                if (actualExecutable.Equals(Path.GetFullPath(expectedExecutable), StringComparison.OrdinalIgnoreCase))
                {
                    Log($"{key} est déjà actif à son emplacement attendu; le Centre le retrouve sans lancer de doublon.");
                    return true;
                }

                if (!IsManagedDaemonPath(actualExecutable))
                    throw new InvalidOperationException($"{key} est actif depuis un chemin non géré par SentinelCore ({actualExecutable}); arrêt automatique refusé.");

                Log($"{key} est déjà actif depuis une autre version gérée ({actualExecutable}); le Centre s’y rattache et ne le redémarre pas automatiquement.");
                return true;
            }
        }
        return false;
    }

    private bool IsManagedDaemonPath(string executablePath)
    {
        var candidate = Path.GetFullPath(executablePath);
        var roots = new[] { FindDeploymentRoot(), _workspaceRoot, DiscoverWorkspaceRoot() }
            .Where(root => !string.IsNullOrWhiteSpace(root))
            .Select(root => Path.GetFullPath(root!).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar)
            .Append(Path.GetFullPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "SentinelCore"))
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar);
        return roots.Any(root => candidate.StartsWith(root, StringComparison.OrdinalIgnoreCase));
    }

    private sealed class WindowHandleOwner(IntPtr handle) : System.Windows.Forms.IWin32Window
    {
        public IntPtr Handle { get; } = handle;
    }

    private async void TestOllama_Click(object sender, RoutedEventArgs e)
    {
        var modelOptions = OllamaAdvisorOptions.Default with { Model = _selectedAiModel };
        TestOllamaButton.IsEnabled = false;
        AiSummary.Text = "Test en cours…";
        AiSummary.Foreground = (Brush)FindResource("AmberBrush");
        AiStatus.Text = $"Appel local à {modelOptions.Model}";
        var timer = Stopwatch.StartNew();
        try
        {
            var schema = new
            {
                type = "object",
                properties = new
                {
                    status = new { type = "string", @enum = new[] { "OK" } },
                    confidence = new { type = "number" }
                },
                required = new[] { "status", "confidence" },
                additionalProperties = false
            };
            var body = new
            {
                model = modelOptions.Model,
                messages = new[] { new { role = "user", content = "Retourne uniquement un objet JSON conforme au schéma : status vaut OK et confidence vaut 1." } },
                stream = false,
                format = schema,
                options = new { temperature = 0, num_ctx = modelOptions.ContextWindow, num_predict = 32, num_gpu = 0 },
                keep_alive = "30s"
            };
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(Math.Max(120, modelOptions.Timeout.TotalSeconds)) };
            using var content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
            using var response = await client.PostAsync("http://127.0.0.1:11434/api/chat", content);
            response.EnsureSuccessStatusCode();
            using var reply = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
            var text = reply.RootElement.GetProperty("message").GetProperty("content").GetString();
            using var structured = JsonDocument.Parse(text ?? "{}");
            var root = structured.RootElement;
            var valid = root.ValueKind == JsonValueKind.Object
                && root.TryGetProperty("status", out var status) && status.GetString() == "OK"
                && root.TryGetProperty("confidence", out var confidence) && confidence.TryGetDouble(out var score)
                && double.IsFinite(score) && score is >= 0 and <= 1;
            timer.Stop();
            if (!valid) throw new InvalidDataException("La réponse du modèle ne respecte pas le schéma de test.");
            _ollamaInferenceVerifiedAtUtc = DateTimeOffset.UtcNow;
            AiSummary.Text = "Inférence validée";
            AiSummary.Foreground = (Brush)FindResource("AccentBrush");
            AiStatus.Text = $"JSON structuré · {timer.Elapsed.TotalSeconds:F1} s";
            OllamaDetail.Text = $"{modelOptions.Model} a répondu sur l’API locale en {timer.Elapsed.TotalSeconds:F1} s avec un JSON valide au contexte de {modelOptions.ContextWindow:N0} jetons. Ce test vérifie le modèle et le format de sortie; il ne mesure pas encore une décision de sécurité complète.";
            Log($"Test Ollama réussi : {modelOptions.Model}, contexte {modelOptions.ContextWindow}, JSON valide, {timer.Elapsed.TotalSeconds:F1} s.");
        }
        catch (Exception ex)
        {
            timer.Stop();
            _ollamaInferenceVerifiedAtUtc = null;
            AiSummary.Text = "Inférence indisponible";
            AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "Échec de la sonde locale";
            OllamaDetail.Text = "Ollama n’a pas fourni une réponse structurée valide. D3 doit rester en mode dégradé. Détail : " + ex.Message;
            Log("Test d’inférence Ollama échoué : " + ex.Message);
        }
        finally { TestOllamaButton.IsEnabled = true; }
    }

    private void StartD2()
    {
        var path = ResolveModuleExecutable("D2");
        StartConsoleProcess("D2", path, []);
    }

    private void StartD3()
    {
        if (!IsValidModelName(_selectedAiModel)) throw new InvalidOperationException("Le nom du modèle Ollama est invalide.");
        var path = ResolveModuleExecutable("D3");
        var args = new List<string> { "--serve", "--model", _selectedAiModel };
        if (_defenderQuickScanEnabled) args.Add("--enable-defender-scan");
        StartConsoleProcess("D3", path, args);
    }

    private async Task EnsureOllamaForSurveillanceAsync()
    {
        if (!IsValidModelName(_selectedAiModel))
        {
            Log("Ollama non démarré : le nom du modèle local configuré est invalide. D3 continuera avec ses règles de secours.");
            return;
        }

        AiSummary.Text = "Démarrage d’Ollama…";
        AiStatus.Text = "Vérification du serveur local";
        OllamaDetail.Text = "SentinelCore vérifie l’API locale puis lance ollama.exe serve si nécessaire. Aucun modèle n’est téléchargé automatiquement.";
        var result = await _ollamaServerManager.EnsureRunningAsync(_selectedAiModel);

        if (!result.IsServerAvailable)
        {
            AiSummary.Text = "Mode de secours";
            AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "Ollama indisponible";
            OllamaDetail.Text = $"Le serveur local n’a pas démarré ({result.ReasonCode}). D3 reste disponible avec ses règles déterministes; installe Ollama et réessaie pour activer l’IA.";
            Log($"Ollama indisponible ({result.ReasonCode}); la surveillance continue en mode de secours.");
            return;
        }

        var serverMessage = result.ServerState == OllamaServerState.AlreadyRunning
            ? "Ollama était déjà actif."
            : "Ollama a été démarré automatiquement par SentinelCore.";
        if (result.ModelState == OllamaSelectedModelState.Present)
        {
            AiSummary.Text = "Ollama prêt";
            AiSummary.Foreground = (Brush)FindResource("AccentBrush");
            AiStatus.Text = $"{_selectedAiModel} disponible";
            OllamaDetail.Text = $"{serverMessage} Le modèle local {_selectedAiModel} est installé et prêt pour les cas ambigus.";
            Log($"{serverMessage} Modèle local {_selectedAiModel} détecté.");
        }
        else if (result.ModelState == OllamaSelectedModelState.Absent)
        {
            AiSummary.Text = "Modèle absent";
            AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "Téléchargement manuel requis";
            OllamaDetail.Text = $"{serverMessage} Le serveur est actif, mais {_selectedAiModel} manque. Installe-le manuellement avec « ollama pull {_selectedAiModel} ». SentinelCore ne télécharge aucun poids.";
            Log($"{serverMessage} Modèle {_selectedAiModel} absent; aucun téléchargement lancé.");
        }
        else
        {
            AiSummary.Text = "Ollama actif";
            AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "Modèle à vérifier";
            OllamaDetail.Text = $"{serverMessage} La liste des modèles est indisponible; vérifie que {_selectedAiModel} est installé. Aucun modèle n’a été téléchargé.";
            Log($"{serverMessage} Vérification du modèle impossible ({result.ReasonCode ?? "raison inconnue"}).");
        }
    }

    private void StartConsoleProcess(string key, string exe, IReadOnlyList<string> args)
    {
        if (_processes.TryGetValue(key, out var old) && !old.HasExited) { Log($"{key} est déjà actif."); return; }
        if (RestartConflictingExternalDaemon(key, exe)) { RefreshProcessCards(); return; }
        if (!File.Exists(exe)) throw new FileNotFoundException($"Exécutable introuvable : {exe}. Construis d’abord les modules.");
        if (key == "D3") _guardListenerReady = null;
        if (key == "D2") { _d2GuardAcknowledged = null; _d2PowerShellLoggingReady = null; }
        var start = new ProcessStartInfo(exe)
        {
            WorkingDirectory = Path.GetDirectoryName(exe)!, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        var process = new Process { StartInfo = start, EnableRaisingEvents = true };
        if (!process.Start()) throw new InvalidOperationException($"Windows n’a pas lancé {key}.");
        _processes[key] = process;
        process.OutputDataReceived += (_, data) => { if (data.Data is not null) ObserveDaemonOutput(key, data.Data, isError: false); };
        process.ErrorDataReceived += (_, data) => { if (data.Data is not null) ObserveDaemonOutput(key, data.Data, isError: true); };
        process.Exited += (_, _) => Dispatcher.Invoke(() =>
        {
            if (key == "D3") _guardListenerReady = null;
            if (key == "D2") { _d2GuardAcknowledged = null; _d2PowerShellLoggingReady = null; }
            Log($"{key} arrêté (code {SafeExitCode(process)}).");
            RefreshProcessCards();
        });
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
        Log($"{key} lancé : {Path.GetFileName(exe)} {string.Join(' ', args)}");
        RefreshProcessCards();
    }

    private async Task StopAllAsync(bool confirm)
    {
        var backgroundHostActive = BackgroundProtectionHost.IsRunning();
        if (confirm && backgroundHostActive
            && MessageBox.Show("Arrêter la protection SentinelCore en arrière-plan ?", "Arrêter SentinelCore", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        BackgroundProtectionHost.RequestStop();
        if (backgroundHostActive)
        {
            var deadline = DateTimeOffset.UtcNow.AddSeconds(20);
            while (BackgroundProtectionHost.IsRunning() && DateTimeOffset.UtcNow < deadline)
                await Task.Delay(250);
            Log(BackgroundProtectionHost.IsRunning()
                ? "Le superviseur d’arrière-plan n’a pas confirmé l’arrêt; consulte son journal local."
                : "D1, D2 et D3 ont reçu l’ordre d’arrêt depuis le superviseur d’arrière-plan.");
            RefreshProcessCards();
            return;
        }
        if (confirm && _processes.Values.Any(p => IsRunning(p))
            && MessageBox.Show("Arrêter les processus SentinelCore lancés par ce centre ? D1 peut demander confirmation si une collecte est active.", "Arrêter SentinelCore", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        await StopD1Async();
        if (IsRunning("D1"))
        {
            Log("D2 et D3 restent actifs tant que l’interface D1 n’a pas confirmé sa fermeture.");
            RefreshProcessCards();
            return;
        }
        await StopProcessAsync("D2");
        await StopProcessAsync("D3");
        await StopOwnedOllamaIfD3StoppedAsync();
        RefreshProcessCards();
    }

    private async Task StopOwnedOllamaIfD3StoppedAsync()
    {
        if (IsObservedRunning("D3"))
        {
            Log("Ollama reste actif car un processus D3 est encore détecté.");
            return;
        }

        var result = await _ollamaServerManager.StopOwnedServerAsync();
        if (result == OllamaStopState.Stopped)
            Log("Serveur Ollama arrêté car SentinelCore l’avait démarré et D3 est arrêté.");
        else if (result == OllamaStopState.StopFailed)
            Log("Arrêt du serveur Ollama lancé par SentinelCore impossible; il reste actif.");
    }

    private async Task StopD1Async()
    {
        if (Demon1BackgroundBrokerLauncher.IsRunning())
        {
            if (Demon1BackgroundBrokerLauncher.Stop(_auth))
            {
                var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
                while (Demon1BackgroundBrokerLauncher.IsRunning() && DateTimeOffset.UtcNow < deadline)
                    await Task.Delay(100);
                Log(Demon1BackgroundBrokerLauncher.IsRunning()
                    ? "Arrêt du pont D1 demandé; son processus ne s’est pas confirmé arrêté dans les 5 secondes."
                    : "Pont D1 d’arrière-plan arrêté.");
            }
            else Log("Arrêt du pont D1 refusé : authentification propriétaire absente.");
        }
        if (_d1Control?.IsLearningActive == true)
        {
            _d1Control.StopLearningSafely();
            Log("Collecte D1 arrêtée depuis le centre; les périodes enregistrées sont conservées.");
            RefreshProcessCards();
            return;
        }
        if (!_processes.TryGetValue("D1", out var process) || !IsRunning(process))
        {
            Log(IsExternalProcessRunning("D1") ? "Une ancienne fenêtre autonome D1 est ouverte hors du centre; ferme cette fenêtre pour l’arrêter." : "La collecte D1 est déjà arrêtée.");
            return;
        }
        try
        {
            process.CloseMainWindow();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { Log("D1 n’a pas encore fermé sa fenêtre; traite son dialogue puis réessaie."); }
        }
        catch (Exception ex) { Log("Arrêt D1 : " + ex.Message); }
        RefreshProcessCards();
    }

    private async Task StopProcessAsync(string key)
    {
        if (!_processes.TryGetValue(key, out var process) || !IsRunning(process))
        {
            Log(IsExternalProcessRunning(key) ? $"{key} a été lancé hors du centre; arrête-le depuis son terminal." : $"{key} est déjà arrêté.");
            RefreshProcessCards();
            return;
        }
        try
        {
            if (process.StartInfo.RedirectStandardInput)
            {
                await process.StandardInput.WriteLineAsync("STOP");
                await process.StandardInput.FlushAsync();
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                try { await process.WaitForExitAsync(timeout.Token); }
                catch (OperationCanceledException) { process.Kill(entireProcessTree: true); }
            }
            else process.Kill(entireProcessTree: true);
            Log($"Arrêt demandé pour {key}.");
        }
        catch (Exception ex) { Log($"Arrêt {key} : {ex.Message}"); }
        RefreshProcessCards();
    }

    private async Task RefreshOllamaAsync(bool logResult = false)
    {
        var configuredModel = _selectedAiModel;
        try
        {
            using var response = await LocalHttp.GetAsync("http://127.0.0.1:11434/api/tags");
            response.EnsureSuccessStatusCode();
            using var json = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
            var modelRows = json.RootElement.GetProperty("models").EnumerateArray().ToArray();
            var names = modelRows
                .Where(x => x.TryGetProperty("size", out var size) && size.ValueKind == JsonValueKind.Number && size.GetInt64() > 0)
                .Select(x => x.TryGetProperty("name", out var name) ? name.GetString() : null)
                .Where(name => !OllamaAdvisorOptions.IsCloudModelTag(name))
                .Where(x => x is not null).Cast<string>().ToArray();
            UpdateAiModelChoices(names);
            var selected = names.FirstOrDefault(n => n.Equals(configuredModel, StringComparison.OrdinalIgnoreCase));
            ConfiguredModelText.Text = $"Modèle D3 : {configuredModel}";
            if (selected is not null)
            {
                if (_ollamaInferenceVerifiedAtUtc is { } verifiedAt)
                {
                    AiSummary.Text = "Modèle · testé"; AiSummary.Foreground = (Brush)FindResource("AccentBrush");
                    AiStatus.Text = $"Dernière réponse : {verifiedAt.ToLocalTime():HH:mm:ss}";
                    OllamaDetail.Text = $"Ollama répond sur 127.0.0.1:11434. {configuredModel} a fourni une réponse structurée valide à {verifiedAt.ToLocalTime():HH:mm:ss}.";
                    if (logResult) Log("Ollama répond; la dernière inférence locale a été validée.");
                }
                else
                {
                    AiSummary.Text = "Modèle · installé"; AiSummary.Foreground = (Brush)FindResource("AmberBrush");
                    AiStatus.Text = "Inférence à vérifier"; OllamaDetail.Text = $"Ollama répond sur 127.0.0.1:11434 et {selected} est installé. La présence du modèle ne confirme pas encore qu’il peut répondre sur cette machine.";
                    if (logResult) Log($"Ollama répond et {configuredModel} est installé; l’inférence reste à valider.");
                }
            }
            else
            {
                _ollamaInferenceVerifiedAtUtc = null;
                var localManifestRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ollama", "models", "manifests");
                var localWeightsExist = Directory.Exists(localManifestRoot)
                    && Directory.EnumerateFiles(localManifestRoot, "*", SearchOption.AllDirectories).Any();
                if (names.Length == 0 && localWeightsExist)
                {
                    AiSummary.Text = "Modèles non visibles"; AiSummary.Foreground = (Brush)FindResource("AmberBrush");
                    AiStatus.Text = "Ollama répond, stockage à vérifier";
                    OllamaDetail.Text = $"Des modèles existent dans %USERPROFILE%\\.ollama\\models, mais l’API ne les voit pas. Vérifie que le serveur Ollama utilise ce dossier. Les modèles cloud ne sont pas utilisables par SentinelCore.";
                    if (logResult) Log("Ollama répond mais ne voit pas les manifestes locaux du profil.");
                }
                else
                {
                    AiSummary.Text = "Modèle absent"; AiSummary.Foreground = (Brush)FindResource("AmberBrush");
                    AiStatus.Text = "Ollama actif, modèle local absent";
                    OllamaDetail.Text = "Modèles locaux visibles : " + (names.Length == 0 ? "aucun" : string.Join(", ", names));
                    if (logResult) Log($"Ollama actif, mais {configuredModel} est absent de la liste des modèles locaux.");
                }
            }
            _ollamaOnline = !string.IsNullOrWhiteSpace(selected);
            AiStatus.Text = _ollamaOnline
                ? _ollamaInferenceVerifiedAtUtc is null ? "Ollama local · inférence à tester" : "Ollama local · inférence vérifiée"
                : "Conseiller IA local indisponible · règles D3 actives";
            UpdatePcPostureBanner();
        }
        catch (Exception ex)
        {
            _ollamaOnline = false;
            UpdateAiModelChoices([]);
            ConfiguredModelText.Text = $"Modèle local : {configuredModel}";
            AiSummary.Text = "Conseiller IA local indisponible"; AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "D3 applique ses règles déterministes"; OllamaDetail.Text = "Ollama ne répond pas sur 127.0.0.1:11434. Aucune donnée SentinelCore n’est envoyée à un service cloud; les règles D3 continuent de produire des décisions prudentes.";
            _ollamaInferenceVerifiedAtUtc = null;
            if (logResult) Log("Ollama local indisponible : " + ex.GetType().Name + ". D3 utilise les règles déterministes jusqu’au retour du modèle.");
            UpdatePcPostureBanner();
        }
    }

    private Task RefreshReportsIfDatabaseChangedAsync()
    {
        if (OverviewPage.Visibility != Visibility.Visible) return Task.CompletedTask;
        var dbPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SentinelCore", "Demon3", "reports", "decision-history.sqlite3");
        if (!File.Exists(dbPath)) return Task.CompletedTask;
        var writeUtc = File.GetLastWriteTimeUtc(dbPath);
        return writeUtc > _d3DbLastWriteUtc ? RefreshReportsAsync() : Task.CompletedTask;
    }

    private async Task RefreshReportsAsync()
    {
        try
        {
            var dbPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SentinelCore", "Demon3", "reports", "decision-history.sqlite3");
            if (File.Exists(dbPath)) _d3DbLastWriteUtc = File.GetLastWriteTimeUtc(dbPath);
            var reports = await new RiskReportStore().ReadRecentAsync(50);
            ReportsGrid.ItemsSource = reports.Select(r =>
            {
                var riskCode = r.Decision.Risk.ToString();
                return new ReportRow(
                    r.CreatedAtUtc.ToLocalTime().ToString("dd/MM HH:mm:ss"),
                    RiskLabel(riskCode),
                    RiskBrushFor(riskCode),
                    DecisionLabel(r.Decision.Decision.ToString()),
                    r.AiAdvice?.Advice?.Summary ?? r.Decision.Explanation);
            }).ToArray();
            ReportCount.Text = reports.Count.ToString();
            var latest = reports.FirstOrDefault();
            if (latest is not null)
            {
                _latestRiskCode = latest.Decision.Risk.ToString();
                _latestReportTimeUtc = latest.CreatedAtUtc;
                LatestRisk.Text = RiskLabel(_latestRiskCode);
                LatestRisk.Foreground = RiskBrushFor(_latestRiskCode);
                LatestDecisionSummary.Text = $"{latest.CreatedAtUtc.ToLocalTime():dd/MM HH:mm} · {DecisionLabel(latest.Decision.Decision.ToString())}";
                var lockEvent = reports.FirstOrDefault(r =>
                    r.Decision.ReasonCodes.Any(c => c.StartsWith("IDENTITY_LOCK_", StringComparison.Ordinal)));
                _latestIdentityLockState = lockEvent is null ? "NONE"
                    : lockEvent.Decision.ReasonCodes.Any(c => string.Equals(c, "IDENTITY_LOCK_FAILED_OR_EXPIRED", StringComparison.Ordinal)) ? "FAILED"
                    : lockEvent.Decision.ReasonCodes.Any(c => string.Equals(c, "IDENTITY_LOCK_VERIFIED", StringComparison.Ordinal)) ? "VERIFIED"
                    : lockEvent.Decision.ReasonCodes.Any(c => string.Equals(c, "IDENTITY_LOCK_TRIGGERED", StringComparison.Ordinal)) ? "TRIGGERED"
                    : "NONE";
            }
            else
            {
                _latestRiskCode = "NONE";
                _latestReportTimeUtc = null;
                _latestIdentityLockState = "NONE";
                LatestRisk.Text = "—";
                LatestRisk.Foreground = (Brush)FindResource("TextBrush");
                LatestDecisionSummary.Text = "Aucun incident archivé par D3";
            }
            ReportHint.Text = reports.Count == 0 ? "Aucun rapport enregistré pour le moment." : $"Affichage des {reports.Count} rapports les plus récents depuis le stockage local D3.";
            Log($"Rapports actualisés : {reports.Count}.");
            UpdatePcPostureBanner();
        }
        catch (Exception ex) { ReportHint.Text = "Lecture indisponible : " + ex.Message; Log("Lecture des rapports : " + ex.Message); }
    }

    private Brush RiskBrushFor(string riskCode) => riskCode switch
    {
        "CRITICAL" => (Brush)FindResource("RedBrush"),
        "HIGH" or "ELEVATED" => (Brush)FindResource("AmberBrush"),
        "LOW" => (Brush)FindResource("AccentBrush"),
        "GUARDED" => (Brush)FindResource("BlueBrush"),
        _ => (Brush)FindResource("MutedBrush")
    };

    private static string RiskLabel(string value) => value switch
    {
        "UNKNOWN" => "INDÉTERMINÉ",
        "LOW" => "FAIBLE",
        "GUARDED" => "SURVEILLANCE RENFORCÉE",
        "ELEVATED" or "HIGH" => "ÉLEVÉ",
        "CRITICAL" => "CRITIQUE",
        _ => value
    };

    private static string DecisionLabel(string value) => value switch
    {
        "MONITOR" => "Surveillance continue",
        "REQUEST_CONTEXT" => "Demande de contexte à D1",
        "REQUIRE_OWNER_CONFIRMATION" => "Confirmation du propriétaire requise",
        "RUN_BOUNDED_SCAN" => "Analyse Defender après accord",
        "CONTAINMENT_REVIEW" => "Revue de confinement",
        "CAPABILITY_GAP" => "Capteur ou capacité manquante",
        "SAFE_DEGRADED" => "Mode de secours activé",
        _ => value.Replace('_', ' ')
    };

    private void RefreshProcessCards()
    {
        var d1Collector = _d1Control?.IsLearningActive == true;
        var d1PipeReady = _d1Control?.IsConnectedToDemon3 == true;
        var d1 = d1PipeReady || d1Collector || IsExternalProcessRunning("D1");
        var d2 = IsObservedRunning("D2"); var d3 = IsObservedRunning("D3");
        var d2PipeConfirmed = d2 && _d2GuardAcknowledged == true;
        var d2InstanceConnected = d2 && (_d2ServiceConnected == true || d2PipeConfirmed);
        // A live D1 handshake or a D2 ACK is positive evidence that an external D3
        // listener accepted a real client, even when the Center cannot read its stdout.
        bool? d3ListenerStatus = !d3 ? null
            : d1PipeReady || d2PipeConfirmed ? true
            : _guardListenerReady;
        SetCard(D1Status, D1Dot, d1PipeReady || d1Collector,
            d1PipeReady ? d1Collector ? "Connecté à D3 · collecte active" : "Connecté à D3 · collecte arrêtée"
            : d1Collector ? "Collecte active · canal D3 hors ligne" : IsExternalProcessRunning("D1") ? "Ancien contrôleur autonome détecté" : "Contrôleur intégré · D3 non connecté");
        var powerShellSensorStatus = _d2PowerShellLoggingReady switch
        {
            true => "journal 4104 actif",
            false => "journal 4104 indisponible",
            _ => "journal 4104 non vérifié"
        };
        var d2StatusText = !d2 ? "Arrêté"
            : d2PipeConfirmed ? $"Connecté à l’instance · transfert D2 → D3 confirmé · {_d2HealthySourceCount}/{_d2SourceCount} capteur(s) disponibles"
            : _d2ServiceConnected == true ? $"Connecté à l’instance en cours · transfert D2 → D3 à confirmer · {powerShellSensorStatus}"
            : _d2GuardAcknowledged == false ? "Instance repérée · échec de transfert observé"
            : "Processus repéré · vérification de l’instance en cours";
        SetCard(D2Status, D2Dot, d2InstanceConnected, d2StatusText);
        SetCard(D3Status, D3Dot, d3ListenerStatus == true,
            !d3 ? "Arrêté" : d3ListenerStatus == true ? "Listener Guard confirmé par client" : d3ListenerStatus == false ? "Échec explicite du listener" : "Processus actif · listener non vérifié");
        var active = (d1 ? 1 : 0) + (d2 ? 1 : 0) + (d3 ? 1 : 0);
        ActiveDaemonCount.Text = $"{active} / 3";
        var d2D3Connected = d2PipeConfirmed && d3 && d3ListenerStatus == true;
        var d2CoverageComplete = _d2SourceCount > 0 && _d2HealthySourceCount == _d2SourceCount;
        OverallStatus.Text = d2D3Connected
            ? d2CoverageComplete ? "D2 / D3 CONNECTÉS · CAPTEURS DISPONIBLES" : "D2 / D3 CONNECTÉS · COUVERTURE PARTIELLE"
            : d2InstanceConnected && d3 ? "INSTANCES RETROUVÉES · RELAIS À CONFIRMER"
            : active == 0 ? "PRÊT À DÉMARRER" : "ÉTAT / TRANSPORT À VÉRIFIER";
        OverallStatus.Foreground = d2D3Connected ? (Brush)FindResource("AccentBrush") : (Brush)FindResource("AmberBrush");
        OverallDot.Fill = OverallStatus.Foreground;
        D1StartButton.IsEnabled = true; D2StartButton.IsEnabled = !d2; D3StartButton.IsEnabled = !d3;
        ActivityPage.SetTransportStatus(d1PipeReady ? true : null, d2 ? _d2GuardAcknowledged : null, d3ListenerStatus,
            _lastD2GuardAcknowledgementUtc);
        UpdatePcPostureBanner(d1PipeReady, d1Collector, d2PipeConfirmed, d3 && d3ListenerStatus == true, active);
    }

    private void RefreshD1SnapshotIfChanged()
    {
        try
        {
            var dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SentinelCore", "Demon1Learning");
            var settingsPath = Path.Combine(dataRoot, "settings.json");
            if (File.Exists(settingsPath))
            {
                var settingsWriteUtc = File.GetLastWriteTimeUtc(settingsPath);
                if (settingsWriteUtc > _d1SettingsWriteUtc)
                {
                    _d1SettingsWriteUtc = settingsWriteUtc;
                    using var settingsDoc = JsonDocument.Parse(File.ReadAllBytes(settingsPath));
                    var s = settingsDoc.RootElement;
                    _d1FaceEnabled = s.TryGetProperty("VisualVerificationEnabled", out var vfe)
                        && vfe.ValueKind == JsonValueKind.True;
                    if (s.TryGetProperty("ActiveProfileId", out var pid) && pid.ValueKind == JsonValueKind.String
                        && !string.IsNullOrWhiteSpace(pid.GetString()))
                        _d1ProfileLabel = pid.GetString()!;
                }
            }

            var statusPath = Path.Combine(dataRoot, "status.json");
            if (!File.Exists(statusPath)) return;
            var writeUtc = File.GetLastWriteTimeUtc(statusPath);
            if (writeUtc <= _d1StatusWriteUtc) return;
            _d1StatusWriteUtc = writeUtc;

            using var doc = JsonDocument.Parse(File.ReadAllText(statusPath));
            var root = doc.RootElement;
            if (root.TryGetProperty("CalibrationProgressPercent", out var cal) && cal.TryGetInt32(out var pct))
                _d1CalibrationPct = pct;
            var injectedK = root.TryGetProperty("InjectedKeyboardEvents", out var ik) && ik.TryGetInt32(out var ikv) ? ikv : 0;
            var injectedM = root.TryGetProperty("InjectedMouseEvents", out var im) && im.TryGetInt32(out var imv) ? imv : 0;
            _d1InjectedInputs = injectedK + injectedM;
            if (root.TryGetProperty("latestContext", out var ctx) && ctx.ValueKind == JsonValueKind.Object
                && ctx.TryGetProperty("ApplicationName", out var appEl) && appEl.ValueKind == JsonValueKind.String)
                _d1LastApp = appEl.GetString();
        }
        catch { /* status.json may be transiently rewritten by collector */ }
    }

    private void UpdatePcPostureBanner()
    {
        var d1Collector = _d1Control?.IsLearningActive == true;
        var d1PipeReady = _d1Control?.IsConnectedToDemon3 == true;
        var d1 = d1PipeReady || d1Collector || IsExternalProcessRunning("D1");
        var d2 = IsObservedRunning("D2");
        var d3 = IsObservedRunning("D3");
        var d2PipeConfirmed = d2 && _d2GuardAcknowledged == true;
        bool? d3Listener = !d3 ? null : d1PipeReady || d2PipeConfirmed ? true : _guardListenerReady;
        var active = (d1 ? 1 : 0) + (d2 ? 1 : 0) + (d3 ? 1 : 0);
        UpdatePcPostureBanner(d1PipeReady, d1Collector, d2PipeConfirmed, d3 && d3Listener == true, active);
    }

    private void UpdatePcPostureBanner(bool d1PipeReady, bool d1Collector, bool d2PipeConfirmed, bool d3Ready, int activeDaemons)
    {
        var sensorsText = !IsObservedRunning("D2")
            ? "D2 arrêté · capteurs Windows inactifs"
            : _d2SourceCount > 0
                ? $"{_d2HealthySourceCount}/{_d2SourceCount} capteur(s) actifs · {(_d2PowerShellLoggingReady == true ? "PowerShell 4104 actif" : "4104 limité")}"
                : "Service D2 en cours d’interrogation";
        D2SensorsSummary.Text = sensorsText;

        var faceLabel = _d1FaceEnabled ? "Reconnaissance faciale + mot de passe maître" : "Mot de passe maître (visage non activé)";
        IdentityMetricValue.Text = d1Collector
            ? $"Collecte active · {_d1ProfileLabel}"
            : d1PipeReady ? $"Canal prêt · {_d1ProfileLabel}" : "Collecte en veille";
        IdentityMetricValue.Foreground = (Brush)FindResource(d1Collector ? "AccentBrush" : d1PipeReady ? "BlueBrush" : "AmberBrush");
        var lockNote = _latestIdentityLockState switch
        {
            "TRIGGERED" => "Verrouillage plein écran en cours ou récent !",
            "FAILED" => "Dernier déverrouillage expiré ou refusé.",
            "VERIFIED" => "Dernier verrouillage validé par le propriétaire.",
            _ => _d1InjectedInputs > 0
                ? $"Entrées injectées détectées ({_d1InjectedInputs}) · {faceLabel}"
                : $"{(_d1CalibrationPct is { } p ? $"Calibration {p}% · " : "")}{faceLabel}"
        };
        IdentityMetricDetail.Text = string.IsNullOrWhiteSpace(_d1LastApp) || !d1Collector
            ? lockNote
            : $"{lockNote} · App : {_d1LastApp}";

        TelegramMetricStatus.Text = _telegramEnabled
            ? "Telegram : ACTIVÉ (PDF + alertes verrouillage)"
            : "Telegram : désactivé (stockage local seul)";
        TelegramMetricStatus.Foreground = (Brush)FindResource(_telegramEnabled ? "AccentBrush" : "MutedBrush");

        SidebarProtectionMode.Text = _defenderQuickScanEnabled ? "Défense active encadrée" : "Observation + Verrouillage ID";
        SidebarProtectionDetail.Text = $"{(_defenderQuickScanEnabled ? "Scan Defender autorisé (mdp requis)" : "Scan Defender simulé")} · {(_telegramEnabled ? "Telegram armé" : "Telegram inactif")}.";

        var recentAlert = _latestReportTimeUtc is { } t && DateTimeOffset.UtcNow - t <= TimeSpan.FromHours(12)
            && _latestRiskCode is "HIGH" or "CRITICAL";
        var lockCritical = _latestIdentityLockState is "TRIGGERED" or "FAILED";

        if (lockCritical || _latestRiskCode == "CRITICAL" && recentAlert)
        {
            SetBannerState("ALERTE CRITIQUE SUR LE POSTE", "RedBrush", "#331620", "#6B2738",
                _latestIdentityLockState == "TRIGGERED"
                    ? "Verrouillage plein écran déclenché : doute élevé sur l'identité corrélé à une menace D2."
                    : $"Incident CRITIQUE récent détecté ({_latestReportTimeUtc?.ToLocalTime():HH:mm}) — vérification immédiate requise.",
                $"{sensorsText} · IA : {(_ollamaOnline ? _selectedAiModel : "hors ligne")} · Telegram : {(_telegramEnabled ? "alerte transmise" : "désactivé")}.",
                "Consulter le rapport");
        }
        else if (recentAlert)
        {
            SetBannerState("ALERTE TECHNIQUE RÉCENTE", "AmberBrush", "#2B2214", "#664C22",
                $"Risque ÉLEVÉ relevé à {_latestReportTimeUtc?.ToLocalTime():HH:mm} — analyse et décision archivées par D3.",
                $"{sensorsText} · D1 : {(d1Collector ? "actif" : "en veille")} · IA : {(_ollamaOnline ? _selectedAiModel : "règles D3 seules")}.",
                "Voir les rapports");
        }
        else if (d2PipeConfirmed && d3Ready)
        {
            var fullCoverage = _d2SourceCount > 0 && _d2HealthySourceCount == _d2SourceCount;
            SetBannerState(fullCoverage && d1Collector ? "POSTE PROTÉGÉ" : "SURVEILLANCE PARTIELLE",
                fullCoverage && d1Collector ? "AccentBrush" : "BlueBrush",
                fullCoverage && d1Collector ? "#102825" : "#122035",
                fullCoverage && d1Collector ? "#245C53" : "#2B466E",
                fullCoverage && d1Collector
                    ? "Protection complète opérationnelle : D1, D2 et D3 communiquent sans incident actif."
                    : $"Protection technique active (D2/D3 connectés){(d1Collector ? "" : " · collecte comportementale D1 non démarrée")}.",
                $"{sensorsText} · IA : {(_ollamaOnline ? $"{_selectedAiModel} prête" : "hors ligne (secours déterministe)")} · Verrouillage identité armé.",
                "Rapports et instantané");
        }
        else if (activeDaemons == 0)
        {
            SetBannerState("PROTECTION ARRÊTÉE", "AmberBrush", "#231E14", "#4D4025",
                "Aucun démon de surveillance ne tourne actuellement sur ce poste.",
                "Clique sur « Démarrer la protection » pour activer D1 (identité), D2 (menaces) et D3 (décision & verrouillage).",
                "Démarrer la protection");
        }
        else
        {
            SetBannerState("DÉMARRAGE / LIAISON EN COURS", "AmberBrush", "#231E14", "#4D4025",
                $"{activeDaemons}/3 module(s) détecté(s) — vérification des canaux inter-démons en cours.",
                $"{sensorsText} · Vérifie les cartes ci-dessous si l’état persiste.",
                "Ouvrir les rapports");
        }
    }

    private void SetBannerState(string badge, string brushKey, string bgHex, string borderHex,
        string headline, string detail, string quickActionText)
    {
        var accent = (Brush)FindResource(brushKey);
        PostureDot.Fill = accent;
        PostureBadge.Text = badge;
        PostureBadge.Foreground = accent;
        PcPostureBanner.Background = new SolidColorBrush((Color)System.Windows.Media.ColorConverter.ConvertFromString(bgHex));
        PcPostureBanner.BorderBrush = new SolidColorBrush((Color)System.Windows.Media.ColorConverter.ConvertFromString(borderHex));
        PostureHeadline.Text = headline;
        PostureDetail.Text = detail;
        PostureQuickButton.Content = quickActionText;
    }

    private async void PostureQuickButton_Click(object sender, RoutedEventArgs e)
    {
        var active = (IsObservedRunning("D2") ? 1 : 0) + (IsObservedRunning("D3") ? 1 : 0) + (_d1Control?.IsLearningActive == true ? 1 : 0);
        if (active == 0)
        {
            await StartStackAsync();
            return;
        }
        OpenReportCenter_Click(sender, e);
    }

    private async Task RefreshD2ConnectionAsync(bool force = false)
    {
        if (_d2HealthProbeInProgress || (!force && DateTimeOffset.UtcNow - _lastD2HealthProbeUtc < TimeSpan.FromSeconds(5))) return;
        _d2HealthProbeInProgress = true;
        _lastD2HealthProbeUtc = DateTimeOffset.UtcNow;
        var previous = _d2ServiceConnected;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", "SentinelCore.D2.Simulator", PipeDirection.InOut,
                PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 512, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
            await writer.WriteLineAsync("{\"type\":\"GET_HEALTH\"}".AsMemory(), timeout.Token);
            var line = await reader.ReadLineAsync(timeout.Token);
            var response = JsonSerializer.Deserialize<D2HealthResponse>(line ?? "{}", D2HealthJsonOptions);
            _d2ServiceConnected = response is { Accepted: true, Sources: not null };
            if (_d2ServiceConnected == true)
            {
                _d2SourceCount = response!.Sources!.Count;
                _d2HealthySourceCount = response.Sources.Count(source => source.State == TelemetryState.Available);
                var powershell = response.Sources.FirstOrDefault(source => source.SourceName == "PowerShell");
                _d2PowerShellLoggingReady = powershell?.State == TelemetryState.Available;
                var transport = response.Transport;
                if (transport?.GuardAcknowledgedAtUtc is { } acknowledged
                    && DateTimeOffset.UtcNow - acknowledged <= TimeSpan.FromSeconds(25)
                    && (transport.GuardFailureAtUtc is null || acknowledged >= transport.GuardFailureAtUtc))
                {
                    _d2GuardAcknowledged = true;
                    _lastD2GuardAcknowledgementUtc = acknowledged;
                }
                else if (transport?.GuardFailureAtUtc is { } failed
                    && DateTimeOffset.UtcNow - failed <= TimeSpan.FromSeconds(25))
                    _d2GuardAcknowledged = false;
            }
            else
            {
                _d2SourceCount = 0;
                _d2HealthySourceCount = 0;
            }
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or JsonException)
        {
            _d2ServiceConnected = false;
            _d2SourceCount = 0;
            _d2HealthySourceCount = 0;
        }
        finally
        {
            _d2HealthProbeInProgress = false;
            if (previous != _d2ServiceConnected)
                Log(_d2ServiceConnected == true
                    ? "Centre reconnecté à l’instance D2 déjà active : son canal de santé répond."
                    : "Le canal de santé D2 ne répond pas; un processus seul ne vaut pas une connexion confirmée.");
        }
    }

    private void ObserveDaemonOutput(string daemon, string line, bool isError)
    {
        if (daemon == "D3")
        {
            if (line.Contains("GUARD_PIPE_READY", StringComparison.Ordinal)) _guardListenerReady = true;
            if (line.Contains("GUARD_PIPE_FAILED", StringComparison.Ordinal)) _guardListenerReady = false;
        }
        else if (daemon == "D2")
        {
            if (line.Contains("POWERSHELL_4104_READY", StringComparison.Ordinal)) _d2PowerShellLoggingReady = true;
            if (line.Contains("POWERSHELL_4104_UNAVAILABLE", StringComparison.Ordinal)) _d2PowerShellLoggingReady = false;
            if (line.Contains("GUARD_DELIVERY_OK", StringComparison.Ordinal)
                || line.Contains("GUARD_HEARTBEAT_ACK", StringComparison.Ordinal))
            {
                _d2GuardAcknowledged = true;
                _lastD2GuardAcknowledgementUtc = DateTimeOffset.UtcNow;
            }
            if (line.Contains("GUARD_DELIVERY_FAILED", StringComparison.Ordinal)
                || line.Contains("Guard delivery failed", StringComparison.OrdinalIgnoreCase))
                _d2GuardAcknowledged = false;
        }
        Log($"{daemon}{(isError ? " !" : "  ")} {line}");
        Dispatcher.BeginInvoke(RefreshProcessCards);
    }

    private void LoadBackgroundHistory()
    {
        var path = BackgroundProtectionHost.LogPath;
        try
        {
            if (!File.Exists(path)) return;
            var recent = File.ReadLines(path).TakeLast(1000).ToArray();
            var sessionStart = Array.FindLastIndex(recent,
                line => line.Contains("Protection d’arrière-plan démarrée", StringComparison.Ordinal));
            // A long-running supervisor can push its start marker out of the bounded tail.
            // Replay the tail anyway so recent D2 heartbeats reconnect the UI after relaunch.
            var replayFrom = sessionStart >= 0 ? sessionStart : 0;
            foreach (var line in recent.Skip(replayFrom)) ProcessBackgroundLogLine(line);
            if (sessionStart < 0)
                Log("Historique récent du superviseur relu; le Centre reprend le suivi de l’instance active.");
            _backgroundLogOffset = new FileInfo(path).Length;
        }
        catch (IOException ex) { Log("Lecture du journal du superviseur : " + ex.Message); }
        catch (UnauthorizedAccessException ex) { Log("Accès au journal du superviseur refusé : " + ex.Message); }
    }

    private void RefreshBackgroundLog()
    {
        if (!BackgroundProtectionHost.IsRunning()) return;
        var path = BackgroundProtectionHost.LogPath;
        try
        {
            if (!File.Exists(path)) return;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length < _backgroundLogOffset) _backgroundLogOffset = 0;
            stream.Position = _backgroundLogOffset;
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
            string? line;
            while ((line = reader.ReadLine()) is not null) ProcessBackgroundLogLine(line);
            _backgroundLogOffset = stream.Position;
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private void ProcessBackgroundLogLine(string line)
    {
        foreach (var daemon in new[] { "D1", "D2", "D3" })
        {
            var marker = " " + daemon + ": ";
            var index = line.IndexOf(marker, StringComparison.Ordinal);
            if (index >= 0)
            {
                var message = line[(index + marker.Length)..];
                ObserveDaemonOutput(daemon, message, isError: false);
                return;
            }
            marker = " " + daemon + " ERREUR: ";
            index = line.IndexOf(marker, StringComparison.Ordinal);
            if (index >= 0)
            {
                ObserveDaemonOutput(daemon, line[(index + marker.Length)..], isError: true);
                return;
            }
        }
        Log("Superviseur  " + line);
    }

    private static void SetCard(TextBlock label, Ellipse dot, bool active, string text)
    {
        label.Text = text;
        var brush = (Brush)Application.Current.FindResource(active ? "AccentBrush" : "MutedBrush");
        label.Foreground = brush; dot.Fill = brush;
    }

    private bool IsRunning(string key) => _processes.TryGetValue(key, out var process) && IsRunning(process);
    private bool IsObservedRunning(string key) => IsRunning(key) || IsExternalProcessRunning(key);
    private bool IsExternalProcessRunning(string key)
    {
        var name = key switch
        {
            "D1" => "SentinelCore.Demon1.Learning.Controller",
            "D2" => "SentinelCore.Demon2.Service",
            "D3" => "SentinelCore.Demon3.Cli",
            _ => string.Empty
        };
        if (name.Length == 0) return false;
        var trackedId = _processes.TryGetValue(key, out var tracked) ? tracked.Id : -1;
        foreach (var candidate in Process.GetProcessesByName(name))
        {
            using (candidate)
                if (candidate.Id != trackedId && IsRunning(candidate)) return true;
        }
        return false;
    }
    private static bool IsRunning(Process process) { try { return !process.HasExited; } catch { return false; } }
    private static int SafeExitCode(Process process) { try { return process.ExitCode; } catch { return -1; } }

    private async Task<int> RunCommandAsync(string file, IReadOnlyList<string> args, string workingDirectory)
    {
        var start = new ProcessStartInfo(file) { WorkingDirectory = workingDirectory, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = start };
        process.OutputDataReceived += (_, data) => { if (data.Data is { Length: > 0 } line) Log(line); };
        process.ErrorDataReceived += (_, data) => { if (data.Data is { Length: > 0 } line) Log("! " + line); };
        if (!process.Start()) return -1;
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
        await process.WaitForExitAsync();
        return process.ExitCode;
    }

    private IEnumerable<string> SolutionPaths()
    {
        yield return Path.Combine(_workspaceRoot!, "Demon 1", "SentinelCore.Demon1.slnx");
        yield return Path.Combine(_workspaceRoot!, "Demon 2", "SentinelCore.Demon2.slnx");
        yield return Path.Combine(_workspaceRoot!, "Demon 3", "DEMON 3", "Demon3-Starter", "SentinelCore.Demon3.slnx");
        yield return Path.Combine(_workspaceRoot!, "Control Center", "SentinelCore.ControlCenter.slnx");
    }

    private bool ShouldSkipBuildForRunningProcess(string solution)
    {
        var daemon = Path.GetFileName(solution) switch
        {
            "SentinelCore.Demon1.slnx" => "D1",
            "SentinelCore.Demon2.slnx" => "D2",
            "SentinelCore.Demon3.slnx" => "D3",
            _ => null
        };
        if (daemon is null || !IsObservedRunning(daemon)) return false;

        Log($"Construction de {daemon} ignorée : son processus est déjà actif et verrouille peut-être ses binaires. Pour le mettre à jour, arrête-le depuis son terminal, puis reconstruis et redémarre depuis le Centre.");
        return true;
    }

    private bool AllBinariesExist()
    {
        try { return new[] { "D1", "D2", "D3" }.All(key => File.Exists(ResolveModuleExecutable(key))); }
        catch (FileNotFoundException) { return false; }
    }

    private void ChooseWorkspace_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Sélectionner le dossier SentinelCore", Multiselect = false };
        if (dialog.ShowDialog(this) != true) return;
        var candidate = dialog.FolderName;
        if (!IsWorkspaceRoot(candidate)) { MessageBox.Show("Ce dossier ne contient pas les solutions D1, D2 et D3.", Title, MessageBoxButton.OK, MessageBoxImage.Warning); return; }
        _workspaceRoot = candidate; SaveSettings(); UpdateWorkspaceLabel(); Log("Workspace configuré : " + candidate);
    }

    private bool EnsureWorkspace()
    {
        if (_workspaceRoot is not null && IsWorkspaceRoot(_workspaceRoot)) return true;
        MessageBox.Show("Sélectionne le dossier racine SentinelCore dans Configuration.", Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        return false;
    }

    private void UpdateWorkspaceLabel() => WorkspacePath.Text = _workspaceRoot ?? "Dossier du projet introuvable — sélectionne-le ci-dessous.";
    private void SetBusy(bool value) { _isBusy = value; Cursor = value ? Cursors.Wait : Cursors.Arrow; }

    private void Log(string message)
    {
        Dispatcher.Invoke(() =>
        {
            _logs.Add($"{DateTime.Now:HH:mm:ss}  {message}");
            while (_logs.Count > 250) _logs.RemoveAt(0);
            LogCount.Text = $"  •  {_logs.Count} événements";
            if (LogList.Items.Count > 0) LogList.ScrollIntoView(LogList.Items[^1]);
        });
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e) => _logs.Clear();

    private void OnWindowClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_keepDaemonsRunningOnClose)
        {
            try { StartD1BackgroundBroker(); }
            catch (Exception ex) { Log("Le pont D1 d’arrière-plan n’a pas démarré : " + ex.Message); }
            Log("Fermeture du Centre : les démons restent actifs; D1 reprend son lien D1↔D3 dans son processus d’arrière-plan.");
            _refreshTimer.Stop();
            return;
        }
        if (_d1Control is not null && !_d1Control.ConfirmHostClosing())
        {
            e.Cancel = true;
            return;
        }
        if (_processes.Values.Any(IsRunning))
        {
            var choice = MessageBox.Show("Des composants sont encore actifs. Arrêter ceux lancés par ce centre avant de quitter ?", Title, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
            if (choice == MessageBoxResult.Cancel) { e.Cancel = true; return; }
            if (choice == MessageBoxResult.Yes) { e.Cancel = true; _ = StopAllThenCloseAsync(); return; }
        }
        _refreshTimer.Stop();
    }

    private async Task StopAllThenCloseAsync()
    {
        Closing -= OnWindowClosing;
        await StopAllAsync(confirm: false);
        if (_processes.Values.Any(IsRunning))
        {
            Closing += OnWindowClosing;
            Log("Le centre reste ouvert : au moins un démon n’a pas pu être arrêté proprement.");
            return;
        }
        _refreshTimer.Stop();
        Close();
    }

    private static string? DiscoverWorkspaceRoot()
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
            for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
                if (IsWorkspaceRoot(directory.FullName)) return directory.FullName;
        return null;
    }

    private static bool IsWorkspaceRoot(string path)
        => File.Exists(Path.Combine(path, "Demon 1", "SentinelCore.Demon1.slnx"))
            && File.Exists(Path.Combine(path, "Demon 2", "SentinelCore.Demon2.slnx"))
            && File.Exists(Path.Combine(path, "Demon 3", "DEMON 3", "Demon3-Starter", "SentinelCore.Demon3.slnx"));

    private static string ConfigPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "ControlCenter", "settings.json");
    private ControlSettings? LoadSettings()
    {
        try { return JsonSerializer.Deserialize<ControlSettings>(File.ReadAllText(ConfigPath)); }
        catch { return null; }
    }
    private void SaveSettings()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(new ControlSettings(_workspaceRoot, _selectedAiModel, _defenderQuickScanEnabled, _autoStartAtLogon, _keepDaemonsRunningOnClose), new JsonSerializerOptions { WriteIndented = true }));
    }

    private void DefenderScanToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!_settingsLoaded) return;
        var enabled = DefenderScanToggle.IsChecked == true;
        if (_defenderQuickScanEnabled == enabled) return;
        _defenderQuickScanEnabled = enabled;
        SaveSettings();
        UpdatePcPostureBanner();
        Log(enabled
            ? "Analyse rapide Defender activée pour le prochain démarrage de D3 : lancement automatique après un signal D2 élevé confirmé."
            : "Analyse rapide Defender désactivée pour le prochain démarrage de D3.");
    }

    private void SaveGeminiApiKey_Click(object sender, RoutedEventArgs e)
    {
        var key = GeminiApiKeyBox.Password.Trim();
        if (!GeminiApiKeyStore.IsValid(key))
        {
            GeminiApiKeyStatus.Text = "Clé refusée : vérifie qu’il s’agit d’une clé API Gemini complète.";
            return;
        }
        if (!_geminiApiKeyStore.Save(key))
        {
            GeminiApiKeyStatus.Text = "Échec d’enregistrement chiffré de la clé Gemini.";
            return;
        }
        GeminiApiKeyBox.Clear();
        GeminiApiKeyStatus.Text = "Clé enregistrée chiffrée pour ce compte Windows. D3 essaiera Ollama pendant 2 s puis Gemini automatiquement si aucun avis local n’arrive.";
        Log("Clé Gemini enregistrée dans le stockage DPAPI local; elle n’est pas écrite dans les journaux ni le dépôt.");
    }

    private async void TestGemini_Click(object sender, RoutedEventArgs e)
    {
        var key = _geminiApiKeyStore.Load();
        if (string.IsNullOrWhiteSpace(key))
        {
            GeminiApiKeyStatus.Text = "Enregistre d’abord une clé Gemini valide.";
            return;
        }
        GeminiApiKeyStatus.Text = "Test Gemini en cours avec un cas fictif…";
        AiSummary.Text = "Test Gemini en cours…";
        AiSummary.Foreground = (Brush)FindResource("AmberBrush");
        var observedAt = DateTimeOffset.UtcNow;
        var securityCase = new AmbiguousSecurityCase(
            "GEMINI-CONSOLE-SYNTHETIC-TEST",
            [new SecuritySignalSummary("ThreatMonitor", "THREAT_FINDING", "MEDIUM", 0.72,
                "Cas fictif : un processus de script enfant effectue une connexion HTTPS puis crée un fichier temporaire de test; aucune action réelle n’est demandée.",
                ["GEMINI-LOCAL-CONSOLE-TEST"], ["process=test-only-script.exe", "simulation=true"], observedAt)],
            [ContextRequestKind.D1_SESSION_CONTEXT, ContextRequestKind.D2_THREAT_DETAILS]);
        try
        {
            using var client = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
            var advisor = new GeminiAmbiguousCaseAdvisor(client, apiKey: key);
            var outcome = await advisor.AnalyzeAsync(securityCase);
            if (outcome.Status != AdvisorStatus.Advised || outcome.Advice is null)
                throw new InvalidOperationException(outcome.ErrorCode ?? outcome.Status.ToString());
            AiSummary.Text = "Gemini répond correctement";
            AiSummary.Foreground = (Brush)FindResource("AccentBrush");
            AiStatus.Text = $"{outcome.Model} · {outcome.DurationMilliseconds / 1000:F1} s";
            GeminiApiKeyStatus.Text = $"Test réussi : avis structuré et validé en {outcome.DurationMilliseconds / 1000:F1} s. Cet essai a envoyé uniquement un scénario fictif à Google.";
            Log($"Test Gemini réussi : avis structuré validé en {outcome.DurationMilliseconds / 1000:F1} s sur un cas fictif.");
        }
        catch (Exception ex)
        {
            AiSummary.Text = "Test Gemini échoué";
            AiSummary.Foreground = (Brush)FindResource("AmberBrush");
            AiStatus.Text = "Gemini indisponible ou réponse refusée";
            GeminiApiKeyStatus.Text = $"Échec du test Gemini : {ex.Message}";
            Log($"Test Gemini échoué : {ex.GetType().Name}.");
        }
        finally { key = string.Empty; }
    }

    private void ForgetGeminiApiKey_Click(object sender, RoutedEventArgs e)
    {
        if (!_geminiApiKeyStore.Delete())
        {
            GeminiApiKeyStatus.Text = "Impossible d’effacer le fichier protégé Gemini.";
            return;
        }
        GeminiApiKeyBox.Clear();
        GeminiApiKeyStatus.Text = "Clé Gemini effacée; D3 utilisera Ollama local au prochain démarrage.";
        Log("Clé Gemini effacée.");
    }

    private void SaveTelegram_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var settings = ReadTelegramSettings();
            if (!_telegramSettingsStore.Save(settings))
            {
                SetTelegramStatus("Chat ID ou jeton invalide. Vérifie le format des deux valeurs.", success: false);
                return;
            }
            TelegramBotTokenBox.Clear();
            _telegramEnabled = settings.Enabled;
            SetTelegramStatus(settings.Enabled
                ? "Alertes activées. D3 enverra un PDF pour les risques HIGH / CRITICAL, les cas ELEVATED non tranchés, ainsi que les alertes de verrouillage et d’échec auth."
                : "Configuration enregistrée; les alertes sont désactivées.", success: true);
            UpdatePcPostureBanner();
            Log(settings.Enabled ? "Canal d’alertes Telegram enregistré et protégé localement." : "Alertes Telegram désactivées.");
        }
        catch (Exception ex)
        {
            SetTelegramStatus("Impossible d’enregistrer la configuration Telegram : " + ex.Message, success: false);
            Log("Enregistrement Telegram impossible : " + ex.GetType().Name);
        }
    }

    private async void TestTelegram_Click(object sender, RoutedEventArgs e)
    {
        TelegramDeliveryResult result;
        try
        {
            var settings = ReadTelegramSettings();
            if (!TelegramAlertSettingsStore.IsValidBotToken(settings.BotToken)
                || !TelegramAlertSettingsStore.IsValidChatId(settings.ChatId))
            {
                SetTelegramStatus("Saisis un jeton BotFather et un chat ID valides avant le test.", success: false);
                return;
            }
            if (!_telegramSettingsStore.Save(settings))
            {
                SetTelegramStatus("La configuration Telegram n’a pas pu être protégée.", success: false);
                return;
            }
            TelegramBotTokenBox.Clear();
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
            result = await new TelegramBotApiClient(client).SendTestMessageAsync(settings);
        }
        catch (Exception ex)
        {
            SetTelegramStatus("Test Telegram impossible : " + ex.GetType().Name, success: false);
            Log("Test Telegram impossible : " + ex.GetType().Name);
            return;
        }

        SetTelegramStatus(result.Succeeded
            ? "Message de test envoyé au chat configuré."
            : "Échec du test : " + result.ReasonCode + ". Vérifie le bot, le chat ID et la connexion.", result.Succeeded);
        Log(result.Succeeded ? "Test du canal Telegram réussi." : "Test du canal Telegram échoué : " + result.ReasonCode);
    }

    private void ForgetTelegram_Click(object sender, RoutedEventArgs e)
    {
        if (!_telegramSettingsStore.Delete())
        {
            SetTelegramStatus("Impossible d’effacer le fichier protégé Telegram.", success: false);
            return;
        }
        TelegramAlertsToggle.IsChecked = false;
        _telegramEnabled = false;
        TelegramChatIdBox.Clear();
        TelegramBotTokenBox.Clear();
        SetTelegramStatus("Configuration Telegram effacée.", success: true);
        UpdatePcPostureBanner();
        Log("Configuration Telegram effacée.");
    }

    private TelegramAlertSettings ReadTelegramSettings()
    {
        var previous = _telegramSettingsStore.Load();
        var token = string.IsNullOrWhiteSpace(TelegramBotTokenBox.Password)
            ? previous?.BotToken ?? string.Empty
            : TelegramBotTokenBox.Password.Trim();
        return new TelegramAlertSettings(TelegramAlertsToggle.IsChecked == true,
            TelegramChatIdBox.Text.Trim(), token);
    }

    private void SetTelegramStatus(string message, bool success)
    {
        TelegramAlertStatus.Text = message;
        TelegramAlertStatus.Foreground = (Brush)FindResource(success ? "AccentBrush" : "AmberBrush");
    }

    private void AutoStartToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!_settingsLoaded) return;
        var enabled = AutoStartToggle.IsChecked == true;
        if (_autoStartAtLogon == enabled) return;
        try
        {
            SetRunAtLogon(enabled);
            _autoStartAtLogon = enabled;
            SaveSettings();
            Log(enabled
                ? "Démarrage en arrière-plan activé pour D1, D2, D3 et Ollama; la caméra reste inactive au démarrage."
                : "Démarrage à l’ouverture de session désactivé.");
        }
        catch (Exception ex)
        {
            AutoStartToggle.IsChecked = _autoStartAtLogon;
            Log("Impossible de modifier le démarrage de session : " + ex.Message);
            MessageBox.Show("Impossible de configurer le démarrage automatique : " + ex.Message, Title,
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static void SetRunAtLogon(bool enabled)
    {
        const string runKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string valueName = "SentinelCoreControlCenter";
        using var runKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(runKeyPath, writable: true)
            ?? throw new InvalidOperationException("La clé de démarrage utilisateur Windows est indisponible.");
        if (!enabled)
        {
            runKey.DeleteValue(valueName, throwOnMissingValue: false);
            return;
        }

        var executable = Path.Combine(AppContext.BaseDirectory, "SentinelCore.ControlCenter.exe");
        if (!File.Exists(executable))
            throw new FileNotFoundException("Le Centre doit être publié avant d’activer son démarrage automatique.", executable);
        runKey.SetValue(valueName, $"\"{executable}\" --background-protection", Microsoft.Win32.RegistryValueKind.String);
    }

    private void KeepRunningToggle_Changed(object sender, RoutedEventArgs e)
    {
        if (!_settingsLoaded) return;
        var enabled = KeepRunningToggle.IsChecked == true;
        if (_keepDaemonsRunningOnClose == enabled) return;
        _keepDaemonsRunningOnClose = enabled;
        SaveSettings();
        Log(enabled
            ? "Maintien en arrière-plan activé : fermer le Centre laissera les processus démarrés tourner. Le canal D1↔D3 du Centre se déconnectera."
            : "Maintien en arrière-plan désactivé : la fermeture demandera si les processus doivent être arrêtés.");
    }

    private void AiModel_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_settingsLoaded || AiModelSelector.SelectedItem is not string model) return;
        SetSelectedAiModel(model);
    }

    private void AiModel_LostKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
        => SetSelectedAiModel(AiModelSelector.Text);

    private void SetSelectedAiModel(string? model)
    {
        var candidate = model?.Trim();
        if (candidate is null || !IsValidModelName(candidate))
        {
            AiModelSelector.Text = _selectedAiModel;
            Log("Nom de modèle ignoré : seuls les identifiants de modèles Ollama locaux sont acceptés.");
            return;
        }
        if (_selectedAiModel.Equals(candidate, StringComparison.Ordinal)) return;
        _selectedAiModel = candidate;
        ConfiguredModelText.Text = $"Modèle D3 : {_selectedAiModel}";
        _ollamaInferenceVerifiedAtUtc = null;
        SaveSettings();
        Log($"Modèle local configuré : {_selectedAiModel}. Le changement s’appliquera au prochain démarrage de D3.");
        _ = RefreshOllamaAsync();
    }

    private void UpdateAiModelChoices(IEnumerable<string> names)
    {
        var next = names.Where(IsValidModelName).Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToArray();
        if (_availableAiModels.SequenceEqual(next, StringComparer.OrdinalIgnoreCase)) return;
        _availableAiModels = next;
        AiModelSelector.Items.Clear();
        foreach (var name in next) AiModelSelector.Items.Add(name);
        AiModelSelector.Text = _selectedAiModel;
    }

    private static bool IsValidModelName(string? model)
        => !string.IsNullOrWhiteSpace(model) && model.Length <= 120
            && !OllamaAdvisorOptions.IsCloudModelTag(model)
            && model.All(c => char.IsAsciiLetterOrDigit(c) && c <= 127 || c is ':' or '_' or '-' or '.' or '/');

    private sealed record ControlSettings(string? WorkspaceRoot, string? AiModel, bool DefenderQuickScanEnabled = true, bool AutoStartAtLogon = false, bool KeepDaemonsRunningOnClose = false);
    private sealed record ReportRow(string Time, string Risk, Brush RiskBrush, string Decision, string Summary);
    private sealed record D2HealthResponse(bool Accepted, IReadOnlyList<D2SourceHealth>? Sources, D2TransportHealth? Transport = null);
    private sealed record D2TransportHealth(bool GuardConnected, DateTimeOffset? GuardAcknowledgedAtUtc,
        DateTimeOffset? GuardFailureAtUtc, string? GuardLastError);
    private sealed record D2SourceHealth(string SourceName, TelemetryState State, string? Error, long DroppedCount,
        DateTimeOffset? LastEventUtc, int QueueDepth, DateTimeOffset? StartedAtUtc);
}
