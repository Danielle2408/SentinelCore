using System.Net.Http;
using System.Windows;
using SentinelCore.Demon1.Learning.Controller;
using SentinelCore.Demon3.Core.Notifications;
using MessageBox = System.Windows.MessageBox;

namespace SentinelCore.ControlCenter;

public partial class App : System.Windows.Application
{
    private CancellationTokenSource? _demonstrationStop;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args.Any(arg => string.Equals(arg, "--background-protection", StringComparison.Ordinal)
            || string.Equals(arg, "--start-protection-after-auth", StringComparison.Ordinal)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var exitCode = await BackgroundProtectionHost.RunAsync();
                Shutdown(exitCode);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine("SentinelCore background protection failed: " + ex);
                Shutdown(-1);
            }
            return;
        }

        if (!ControlCenterSingleInstance.TryBecomePrimary())
        {
            Shutdown();
            return;
        }
        ControlCenterSingleInstance.ListenForActivation(() =>
        {
            if (MainWindow is not { } window) return;
            if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
            if (!window.IsVisible) window.Show();
            window.Activate();
            window.Topmost = true;
            window.Topmost = false;
            window.Focus();
        });

        var failedAttempts = new AuthenticationFailureAlertGate(2);
        Task? authenticationAlert = null;
        try
        {
            void OnAuthenticationFailure()
            {
                if (failedAttempts.RecordFailure()) authenticationAlert = SendAuthenticationFailureAlertAsync();
            }

            var auth = Demon1AuthenticationFacade.AuthenticateOwner(onFailedAttempt: OnAuthenticationFailure);
            if (auth is null)
            {
                if (authenticationAlert is not null) await authenticationAlert;
                Shutdown();
                return;
            }

            var startProtectionAfterAuth = e.Args.Any(arg => string.Equals(arg, "--start-protection-after-auth", StringComparison.Ordinal));
            var window = new MainWindow(auth, startProtectionAfterAuth);
            MainWindow = window;
            window.Show();
            _demonstrationStop = new CancellationTokenSource();
            var demonstration = new ControlCenterDemonstration(window, auth);
            _ = RunDemonstrationListenerAsync(demonstration, _demonstrationStop.Token);
        }
        catch (Exception ex)
        {
            if (authenticationAlert is not null) await authenticationAlert;
            MessageBox.Show("L’authentification de SentinelCore a échoué : " + ex.Message,
                "SentinelCore — authentification", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(-1);
        }
    }

    private static async Task RunDemonstrationListenerAsync(ControlCenterDemonstration demonstration, CancellationToken token)
    {
        try { await demonstration.ListenAsync(token).ConfigureAwait(false); }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine("Canal de démonstration SentinelCore indisponible : " + ex.GetType().Name);
        }
    }

    private static async Task SendAuthenticationFailureAlertAsync()
    {
        try
        {
            var settings = new TelegramAlertSettingsStore().Load();
            if (settings is not { Enabled: true }) return;
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
            var result = await new TelegramBotApiClient(http).SendMessageAsync(settings,
                "SENTINELCORE — AVERTISSEMENT AUTHENTIFICATION\nDeux tentatives d’authentification propriétaire (mot de passe maître incorrect ou visage rejeté) ont échoué sur ce poste.");
            System.Diagnostics.Trace.WriteLine(result.Succeeded
                ? "Alerte d’échecs d’authentification envoyée par Telegram."
                : "Alerte Telegram d’authentification non envoyée : " + result.ReasonCode);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine("Alerte Telegram d’authentification indisponible : " + ex.GetType().Name);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _demonstrationStop?.Cancel();
        _demonstrationStop?.Dispose();
        ControlCenterSingleInstance.Stop();
        base.OnExit(e);
    }
}
