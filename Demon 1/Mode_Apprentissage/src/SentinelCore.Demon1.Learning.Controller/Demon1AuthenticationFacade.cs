namespace SentinelCore.Demon1.Learning.Controller;

/// <summary>
/// Shared D1 owner-authentication entry point for the standalone controller and trusted hosts.
/// The returned AuthStore is non-null only after setup or successful face/password verification.
/// </summary>
public static class Demon1AuthenticationFacade
{
    private static readonly string DataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SentinelCore", "Demon1Learning");
    private static readonly object InitializationLock = new();
    private static bool _formsInitialized;

    /// <summary>
    /// Shows the existing D1 first-run master-password setup, or the existing face/password
    /// sign-in dialog. Returns null when the owner closes or cancels authentication.
    /// Call before creating the D1 control or showing the host's main window.
    /// </summary>
    public static AuthStore? AuthenticateOwner(IWin32Window? dialogOwner = null, Action? onFailedAttempt = null)
    {
        EnsureWindowsFormsInitialized();
        var auth = new AuthStore();
        if (!auth.IsConfigured)
        {
            using var setup = new MasterPasswordDialog(isSetup: true);
            if (ShowDialog(setup, dialogOwner) != DialogResult.OK || string.IsNullOrEmpty(setup.Password)) return null;
            auth.SetPassword(setup.Password);
            return auth;
        }

        using var authentication = new StartupAuthDialog(auth, DataRoot, LearningSettings.Load(DataRoot), onFailedAttempt);
        return ShowDialog(authentication, dialogOwner) == DialogResult.OK ? auth : null;
    }

    public static (bool Confirmed, bool Cancelled) ConfirmDemonstrationOwner(AuthStore auth, CancellationToken token,
        IWin32Window? dialogOwner = null)
    {
        EnsureWindowsFormsInitialized();
        if (token.IsCancellationRequested) return (false, true);
        if (!auth.IsConfigured) return (false, false);
        using var confirmation = new MasterPasswordDialog(isSetup: false,
            purpose: "démonstration du verrouillage plein écran pendant au plus 90 secondes et envoi d’un message marqué comme démonstration au chat Telegram configuré si les alertes sont activées")
        {
            Text = "SentinelCore — Autoriser la démonstration des réponses"
        };
        _ = confirmation.Handle;
        using var cancellation = token.Register(() =>
        {
            try { confirmation.BeginInvoke(new Action(confirmation.Close)); }
            catch (InvalidOperationException) { }
        });
        if (ShowDialog(confirmation, dialogOwner) != DialogResult.OK || token.IsCancellationRequested)
            return (false, true);
        return (confirmation.Password is { } password && auth.VerifyPassword(password), false);
    }

    public static bool ShowDemonstrationLock(AuthStore auth, DateTimeOffset deadline, CancellationToken token,
        Action onShown, IWin32Window? dialogOwner = null)
    {
        EnsureWindowsFormsInitialized();
        if (!auth.IsConfigured || token.IsCancellationRequested || deadline <= DateTimeOffset.UtcNow) return false;
        using var form = new IdentityLockScreenForm(auth, DataRoot, LearningSettings.Load(DataRoot), deadline, token,
            isDemonstration: true);
        form.Shown += (_, _) => onShown();
        return ShowDialog(form, dialogOwner) == DialogResult.OK && form.Unlocked;
    }

    private static DialogResult ShowDialog(Form dialog, IWin32Window? owner)
        => owner is null ? dialog.ShowDialog() : dialog.ShowDialog(owner);

    private static void EnsureWindowsFormsInitialized()
    {
        if (_formsInitialized) return;
        lock (InitializationLock)
        {
            if (_formsInitialized) return;
            ApplicationConfiguration.Initialize();
            _formsInitialized = true;
        }
    }
}
