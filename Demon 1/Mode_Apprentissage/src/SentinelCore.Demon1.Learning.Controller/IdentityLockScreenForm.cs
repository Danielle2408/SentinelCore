using System.Windows.Forms;
using SentinelCore.Demon1.VisualVerification;

namespace SentinelCore.Demon1.Learning.Controller;

internal sealed class IdentityLockScreenForm : Form
{
    private const int PasswordAttemptsBeforePause = 3;
    private static readonly TimeSpan RetryPause = TimeSpan.FromSeconds(20);
    private readonly AuthStore _auth;
    private readonly string _dataRoot;
    private readonly LearningSettings _settings;
    private readonly DateTimeOffset _deadline;
    private readonly CancellationToken _cancellationToken;
    private readonly Action? _onFailedAttempt;
    private readonly List<Form> _secondaryCovers = [];
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, Width = 360, Font = new Font("Segoe UI", 11F) };
    private readonly Button _unlockPassword = new() { Text = "Déverrouiller (Mot de passe maître)", Height = 42, Width = 360, Cursor = Cursors.Hand };
    private readonly Button _unlockFace = new() { Text = "Reconnaissance faciale locale", Height = 42, Width = 360, Cursor = Cursors.Hand };
    private readonly Label _status = new() { AutoSize = true, MaximumSize = new Size(460, 0), ForeColor = Color.FromArgb(254, 202, 202), Font = new Font("Segoe UI", 9.5F) };
    private readonly Label _countdown = new() { AutoSize = true, ForeColor = Color.FromArgb(148, 163, 184), Font = new Font("Consolas", 9.5F) };
    private readonly System.Windows.Forms.Timer _tickTimer = new() { Interval = 1000 };
    private CancellationTokenRegistration _cancelRegistration;
    private int _failedAttempts;
    private DateTimeOffset? _retryAt;
    private bool _unlocked;
    private bool _timedOutOrCancelled;
    private bool _verifying;

    public bool Unlocked => _unlocked;

    public IdentityLockScreenForm(AuthStore auth, string dataRoot, LearningSettings settings, DateTimeOffset deadline,
        CancellationToken cancellationToken, Action? onFailedAttempt = null, bool isDemonstration = false)
    {
        _auth = auth;
        _dataRoot = dataRoot;
        _settings = settings;
        _deadline = deadline;
        _cancellationToken = cancellationToken;
        _onFailedAttempt = onFailedAttempt;

        Text = "SentinelCore — Verrouillage de sécurité";
        TopMost = true;
        FormBorderStyle = FormBorderStyle.None;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        KeyPreview = true;
        var primary = Screen.PrimaryScreen?.Bounds ?? new Rectangle(0, 0, 1280, 720);
        Bounds = primary;
        BackColor = Color.FromArgb(11, 17, 32);

        BuildUi(isDemonstration);
        _tickTimer.Tick += (_, _) => UpdateCountdownAndBounds();
        _cancelRegistration = cancellationToken.Register(() =>
        {
            if (IsDisposed) return;
            try { BeginInvoke(new Action(ForceCloseExpiredOrCancelled)); }
            catch (InvalidOperationException) { }
        });
    }

    private void BuildUi(bool isDemonstration)
    {
        var card = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = Color.FromArgb(22, 30, 48),
            Padding = new Padding(32),
            ColumnCount = 1
        };

        var badge = new Label
        {
            Text = isDemonstration ? "DÉMONSTRATION SENTINELCORE — POSTE VERROUILLÉ"
                : "ALERTE IDENTITÉ SENTINELCORE — POSTE VERROUILLÉ",
            AutoSize = true,
            ForeColor = Color.FromArgb(248, 113, 113),
            Font = new Font("Segoe UI", 13F, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 10)
        };
        var details = new Label
        {
            Text = (isDemonstration ? "Ce verrouillage fait partie de la démonstration des réponses de SentinelCore.\n"
                : "Un écart critique d'identité ou comportemental coïncide avec une alerte technique.\n")
                + "Confirme ton identité avec le mot de passe maître ou par reconnaissance faciale locale.",
            AutoSize = true,
            MaximumSize = new Size(460, 0),
            ForeColor = Color.FromArgb(226, 232, 240),
            Font = new Font("Segoe UI", 10F),
            Margin = new Padding(0, 0, 0, 18)
        };
        var pwdLabel = new Label
        {
            Text = "Mot de passe maître :",
            AutoSize = true,
            ForeColor = Color.FromArgb(203, 213, 225),
            Font = new Font("Segoe UI", 9.5F, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 6)
        };

        _password.BackColor = Color.FromArgb(15, 23, 42);
        _password.ForeColor = Color.White;
        _password.BorderStyle = BorderStyle.FixedSingle;
        _password.Margin = new Padding(0, 0, 0, 10);

        _unlockPassword.FlatStyle = FlatStyle.Flat;
        _unlockPassword.FlatAppearance.BorderSize = 0;
        _unlockPassword.BackColor = Color.FromArgb(37, 99, 235);
        _unlockPassword.ForeColor = Color.White;
        _unlockPassword.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
        _unlockPassword.Margin = new Padding(0, 0, 0, 10);
        _unlockPassword.Click += (_, _) => TryUnlockWithPassword();

        _unlockFace.FlatStyle = FlatStyle.Flat;
        _unlockFace.FlatAppearance.BorderColor = Color.FromArgb(71, 85, 105);
        _unlockFace.BackColor = Color.FromArgb(30, 41, 59);
        _unlockFace.ForeColor = Color.White;
        _unlockFace.Font = new Font("Segoe UI", 10F, FontStyle.Bold);
        _unlockFace.Margin = new Padding(0, 0, 0, 14);
        _unlockFace.Enabled = _settings.VisualVerificationEnabled;
        _unlockFace.Click += async (_, _) => await TryUnlockWithFaceAsync();

        _status.Text = _settings.VisualVerificationEnabled
            ? "Choisis le mot de passe maître ou la reconnaissance faciale pour reprendre la session."
            : "Reconnaissance faciale désactivée ou non configurée : utilise le mot de passe maître.";
        _status.Margin = new Padding(0, 0, 0, 12);
        _countdown.Margin = new Padding(0);

        card.Controls.Add(badge);
        card.Controls.Add(details);
        card.Controls.Add(pwdLabel);
        card.Controls.Add(_password);
        card.Controls.Add(_unlockPassword);
        card.Controls.Add(_unlockFace);
        card.Controls.Add(_status);
        card.Controls.Add(_countdown);

        var centerWrapper = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            RowCount = 3,
            BackColor = Color.Transparent
        };
        centerWrapper.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        centerWrapper.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        centerWrapper.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        centerWrapper.RowStyles.Add(new RowStyle(SizeType.Percent, 50F));
        centerWrapper.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        centerWrapper.RowStyles.Add(new RowStyle(SizeType.Percent, 50F));
        centerWrapper.Controls.Add(card, 1, 1);
        Controls.Add(centerWrapper);

        AcceptButton = _unlockPassword;
        UpdateCountdownText();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        CreateSecondaryCovers();
        _tickTimer.Start();
        Activate();
        _password.Focus();

        // Safe fallback: if neither master password nor facial verification was ever initialized,
        // avoid deadlocking the machine permanently.
        if (!_auth.IsConfigured && !_settings.VisualVerificationEnabled)
        {
            _status.Text = "Aucune méthode d'authentification configurée. Fermeture de secours du verrouillage.";
            _timedOutOrCancelled = true;
            DialogResult = DialogResult.Cancel;
            Close();
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_unlocked && !_timedOutOrCancelled && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            return;
        }
        base.OnFormClosing(e);
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _tickTimer.Stop();
        _tickTimer.Dispose();
        _cancelRegistration.Dispose();
        foreach (var cover in _secondaryCovers)
        {
            try { cover.Close(); cover.Dispose(); }
            catch { }
        }
        _secondaryCovers.Clear();
        base.OnFormClosed(e);
    }

    private void CreateSecondaryCovers()
    {
        var primary = Screen.PrimaryScreen;
        foreach (var screen in Screen.AllScreens)
        {
            if (primary is not null && string.Equals(screen.DeviceName, primary.DeviceName, StringComparison.Ordinal))
                continue;
            var cover = new Form
            {
                TopMost = true,
                FormBorderStyle = FormBorderStyle.None,
                ShowInTaskbar = false,
                StartPosition = FormStartPosition.Manual,
                Bounds = screen.Bounds,
                BackColor = Color.FromArgb(11, 17, 32)
            };
            cover.FormClosing += (_, args) =>
            {
                if (!_unlocked && !_timedOutOrCancelled && args.CloseReason == CloseReason.UserClosing)
                    args.Cancel = true;
            };
            cover.Show(this);
            _secondaryCovers.Add(cover);
        }
    }

    private void UpdateCountdownAndBounds()
    {
        if (IsDisposed) return;
        var now = DateTimeOffset.UtcNow;
        if (_cancellationToken.IsCancellationRequested || now >= _deadline)
        {
            ForceCloseExpiredOrCancelled();
            return;
        }
        TopMost = true;
        if (_retryAt is { } retryAt)
        {
            if (now >= retryAt)
            {
                _retryAt = null;
                _status.Text = _settings.VisualVerificationEnabled
                    ? "Tu peux réessayer avec le mot de passe maître ou la reconnaissance faciale."
                    : "Tu peux réessayer avec le mot de passe maître.";
                SetInputsEnabled(true);
                _password.Focus();
            }
            else
            {
                var seconds = (int)Math.Ceiling((retryAt - now).TotalSeconds);
                _status.Text = $"Trois mots de passe incorrects. Nouvelle tentative dans {seconds} s.";
            }
        }
        UpdateCountdownText();
    }

    private void UpdateCountdownText()
    {
        var remaining = _deadline - DateTimeOffset.UtcNow;
        if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
        _countdown.Text = $"Expiration automatique du verrou de sécurité dans : {remaining:mm\\:ss}";
    }

    private void ForceCloseExpiredOrCancelled()
    {
        if (IsDisposed) return;
        _timedOutOrCancelled = true;
        DialogResult = DialogResult.Cancel;
        Close();
    }

    private void TryUnlockWithPassword()
    {
        if (_verifying || _retryAt is not null) return;
        _verifying = true;
        SetInputsEnabled(false);
        try
        {
            var candidate = _password.Text;
            if (!_auth.IsConfigured)
            {
                _status.Text = "Aucun mot de passe maître enregistré. Utilise la reconnaissance faciale si configurée.";
                return;
            }
            if (_auth.VerifyPassword(candidate))
            {
                _unlocked = true;
                DialogResult = DialogResult.OK;
                Close();
                return;
            }

            _failedAttempts++;
            _password.Clear();
            ReportFailedAttempt();
            if (_failedAttempts >= PasswordAttemptsBeforePause)
            {
                _failedAttempts = 0;
                _retryAt = DateTimeOffset.UtcNow + RetryPause;
                _status.Text = $"Trois mots de passe incorrects. Nouvelle tentative dans {RetryPause.TotalSeconds:0} s.";
            }
            else
            {
                _status.Text = _settings.VisualVerificationEnabled
                    ? "Mot de passe maître incorrect. Réessaie ou utilise la reconnaissance faciale."
                    : "Mot de passe maître incorrect. Réessaie.";
            }
        }
        catch (Exception ex)
        {
            _status.Text = "Erreur de vérification du mot de passe : " + ex.Message;
            ReportFailedAttempt();
        }
        finally
        {
            _verifying = false;
            if (!IsDisposed && !_unlocked && _retryAt is null)
            {
                SetInputsEnabled(true);
                _password.Focus();
            }
        }
    }

    private async Task TryUnlockWithFaceAsync()
    {
        if (_verifying || _retryAt is not null || !_settings.VisualVerificationEnabled) return;
        _verifying = true;
        SetInputsEnabled(false);
        VisualVerificationService? verifier = null;
        try
        {
            verifier = CreateVerifier();
            if (!verifier.HasEnrolledProfiles)
            {
                _status.Text = "Aucun visage enrôlé dans SentinelCore. Déverrouille avec le mot de passe maître.";
                return;
            }
            _status.Text = "Analyse biométrique locale en cours : regarde la caméra (jusqu'à 60 s)...";
            var result = await verifier.VerifyAlertAsync(Guid.NewGuid().ToString("D"), _cancellationToken);
            VisualCheckReportStore.Append(_dataRoot, "IDENTITY_LOCK_FACE_AUTH", result, verifier.LastCaptureDiagnostics);
            if (result.Match == VisualMatch.MATCH && result.Liveness == LivenessResult.LIVE && result.ProfileId is not null)
            {
                _auth.MarkOwnerAuthenticated();
                _unlocked = true;
                DialogResult = DialogResult.OK;
                Close();
                return;
            }
            _status.Text = $"Reconnaissance faciale non validée ({result.ReasonCode}). Réessaie ou saisis le mot de passe maître.";
            if (result.Match == VisualMatch.NO_MATCH || result.Liveness == LivenessResult.SPOOF_SUSPECTED)
                ReportFailedAttempt();
        }
        catch (OperationCanceledException)
        {
            ForceCloseExpiredOrCancelled();
        }
        catch (Exception ex)
        {
            _status.Text = "Caméra ou reconnaissance faciale indisponible (" + ex.Message + "). Utilise le mot de passe maître.";
        }
        finally
        {
            verifier?.Dispose();
            _verifying = false;
            if (!IsDisposed) SetInputsEnabled(true);
        }
    }

    private VisualVerificationService CreateVerifier()
    {
        var modelRoot = Path.Combine(_dataRoot, "models");
        return new VisualVerificationService(new VisualVerificationOptions(
            Path.Combine(modelRoot, "face_detection_yunet_2023mar.onnx"),
            Path.Combine(modelRoot, "face_recognition_sface_2021dec.onnx"),
            Path.Combine(modelRoot, "MiniFASNetV2.onnx"),
            Path.Combine(_dataRoot, "visual"),
            CameraIndex: _settings.VisualCameraIndex,
            CaptureSeconds: 5,
            MaximumWaitSeconds: 60,
            Enabled: _settings.VisualVerificationEnabled,
            AlternativeLivenessModelPath: Path.Combine(modelRoot, "Facenox-MiniFASNetV2-SE.onnx")));
    }

    private void SetInputsEnabled(bool enabled)
    {
        _password.Enabled = enabled;
        _unlockPassword.Enabled = enabled;
        _unlockFace.Enabled = enabled && _settings.VisualVerificationEnabled;
    }

    private void ReportFailedAttempt()
    {
        try { _onFailedAttempt?.Invoke(); }
        catch { }
    }
}
