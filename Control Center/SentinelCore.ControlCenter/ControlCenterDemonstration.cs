using System.IO;
using System.IO.Pipes;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using SentinelCore.Demon1.Learning.Controller;
using SentinelCore.Demon3.Core.Notifications;

namespace SentinelCore.ControlCenter;

internal sealed class ControlCenterDemonstration
{
    private static readonly TimeSpan ClientTimeout = TimeSpan.FromSeconds(175);
    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(90);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly MainWindow _window;
    private readonly AuthStore _auth;
    private readonly string _pipeName;

    public ControlCenterDemonstration(MainWindow window, AuthStore auth)
    {
        _window = window;
        _auth = auth;
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? throw new InvalidOperationException("SID de session Windows indisponible.");
        var sidHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sid)))[..20];
        _pipeName = "SentinelCore.ControlCenter.Demonstration." + sidHash;
    }

    public async Task ListenAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await using var pipe = new NamedPipeServerStream(_pipeName, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                await HandleClientAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
            catch (OperationCanceledException) { }
            catch (IOException)
            {
                if (cancellationToken.IsCancellationRequested) break;
                await Task.Delay(100).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        using var clientTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        clientTimeout.CancelAfter(ClientTimeout);
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(clientTimeout.Token);
        handshake.CancelAfter(TimeSpan.FromSeconds(5));
        using var reader = new StreamReader(pipe, Encoding.UTF8, false, 256, leaveOpen: true);
        var command = await ReadCommandAsync(reader, handshake.Token).ConfigureAwait(false);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 256, leaveOpen: true);
        if (command is "PING")
        {
            await WriteResponseAsync(writer, "READY", clientTimeout.Token).ConfigureAwait(false);
            return;
        }

        if (command is not { Length: 37 } || !command.StartsWith("DEMO ", StringComparison.Ordinal)
            || !Guid.TryParseExact(command.AsSpan(5), "N", out var correlationId) || correlationId == Guid.Empty)
        {
            await WriteResponseAsync(writer, JsonSerializer.Serialize(new DemonstrationResult(null, "INVALID_REQUEST"), JsonOptions),
                clientTimeout.Token).ConfigureAwait(false);
            return;
        }

        var result = await _window.Dispatcher.InvokeAsync(() => RunDemoAsync(correlationId, clientTimeout.Token),
            System.Windows.Threading.DispatcherPriority.Normal, clientTimeout.Token).Task.Unwrap().ConfigureAwait(false);
        await WriteResponseAsync(writer, JsonSerializer.Serialize(result, JsonOptions), clientTimeout.Token).ConfigureAwait(false);
    }

    private static async Task<string?> ReadCommandAsync(StreamReader reader, CancellationToken token)
    {
        const int maxLength = 38; // The fixed DEMO command is 37 characters, plus optional CR.
        var command = new char[maxLength];
        var next = new char[1];
        var length = 0;
        while (await reader.ReadAsync(next.AsMemory(), token).ConfigureAwait(false) == 1)
        {
            if (next[0] == '\n')
            {
                if (length > 0 && command[length - 1] == '\r') length--;
                return new string(command, 0, length);
            }
            if (length == command.Length) return null;
            command[length++] = next[0];
        }
        return null;
    }

    private static async Task WriteResponseAsync(StreamWriter writer, string response, CancellationToken token)
    {
        await writer.WriteLineAsync(response.AsMemory(), token).ConfigureAwait(false);
        await writer.FlushAsync(token).ConfigureAwait(false);
    }

    private async Task<DemonstrationResult> RunDemoAsync(Guid correlationId, CancellationToken token)
    {
        var id = correlationId.ToString("N");
        try
        {
            if (token.IsCancellationRequested) return new(id, "FAILED");
            if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
            _window.Activate();
            var owner = new FormsOwner(new WindowInteropHelper(_window).Handle);
            var confirmation = Demon1AuthenticationFacade.ConfirmDemonstrationOwner(_auth, token, owner);
            if (!confirmation.Confirmed) return new(id, confirmation.Cancelled ? "DECLINED" : "AUTHENTICATION_REQUIRED");

            var settings = new TelegramAlertSettingsStore().Load();
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
            return await RunActionsAsync(id, settings, new TelegramBotApiClient(http), onShown =>
                Demon1AuthenticationFacade.ShowDemonstrationLock(_auth, DateTimeOffset.UtcNow + LockTimeout,
                    token, onShown, owner), token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            System.Diagnostics.Trace.WriteLine("Démonstration SentinelCore en échec : " + ex.GetType().Name);
            return new(id, "FAILED");
        }
    }

    internal static async Task<DemonstrationResult> RunActionsAsync(string id, TelegramAlertSettings? settings,
        TelegramBotApiClient telegram, Func<Action, bool> showLock, CancellationToken token)
    {
        var lockDisplayed = false;
        Task<TelegramDeliveryResult>? delivery = null;
        var ownerAuthenticated = showLock(() =>
        {
            if (lockDisplayed) return;
            lockDisplayed = true;
            if (settings is { Enabled: true } && !token.IsCancellationRequested)
                delivery = telegram.SendMessageAsync(settings,
                    $"SENTINELCORE — DÉMONSTRATION\nLe verrouillage plein écran de démonstration est affiché.\nRéférence : {id}.",
                    token);
        });

        var telegramStatus = lockDisplayed && settings is not { Enabled: true } ? "DISABLED" : "NOT_ATTEMPTED";
        string? telegramReason = null;
        if (delivery is not null)
        {
            var result = await delivery.ConfigureAwait(false);
            telegramStatus = result.Status.ToString();
            telegramReason = result.ReasonCode;
        }
        return new(id, lockDisplayed ? "COMPLETED" : "FAILED", lockDisplayed, ownerAuthenticated, telegramStatus, telegramReason);
    }

    private sealed record FormsOwner(IntPtr Handle) : System.Windows.Forms.IWin32Window;

    internal sealed record DemonstrationResult(string? CorrelationId, string Status, bool LockDisplayed = false,
        bool OwnerAuthenticated = false, string TelegramStatus = "NOT_ATTEMPTED", string? TelegramReason = null);
}
