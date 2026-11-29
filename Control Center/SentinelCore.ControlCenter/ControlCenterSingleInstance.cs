using System.IO.Pipes;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Windows;

namespace SentinelCore.ControlCenter;

/// <summary>Ensures that opening SentinelCore focuses the existing user interface.</summary>
internal static class ControlCenterSingleInstance
{
    private static Mutex? _instanceMutex;
    private static CancellationTokenSource? _stop;
    private static string? _pipeName;

    public static bool TryBecomePrimary()
    {
        var identity = WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName;
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..20];
        _pipeName = "SentinelCore.ControlCenter.Activate." + key;
        _instanceMutex = new Mutex(initiallyOwned: false, "Local\\SentinelCore.ControlCenter." + key, out var createdNew);
        if (createdNew) return true;

        _instanceMutex.Dispose();
        _instanceMutex = null;
        SignalPrimary(_pipeName);
        return false;
    }

    public static void ListenForActivation(Action activate)
    {
        if (_pipeName is null || _instanceMutex is null) return;
        _stop = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    await using var server = new NamedPipeServerStream(_pipeName, PipeDirection.In, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await server.WaitForConnectionAsync(_stop.Token).ConfigureAwait(false);
                    using var reader = new StreamReader(server, Encoding.UTF8, false, 256, leaveOpen: true);
                    var command = await reader.ReadLineAsync(_stop.Token).ConfigureAwait(false);
                    if (string.Equals(command, "ACTIVATE", StringComparison.Ordinal))
                        _ = System.Windows.Application.Current.Dispatcher.BeginInvoke(activate);
                }
                catch (OperationCanceledException) { break; }
                catch (IOException)
                {
                    if (_stop.IsCancellationRequested) break;
                    await Task.Delay(250).ConfigureAwait(false);
                }
                catch (ObjectDisposedException) { break; }
            }
        });
    }

    public static void Stop()
    {
        _stop?.Cancel();
        _stop?.Dispose();
        _stop = null;
        _instanceMutex?.Dispose();
        _instanceMutex = null;
    }

    private static void SignalPrimary(string pipeName)
    {
        _ = Task.Run(async () =>
        {
            for (var attempt = 0; attempt < 6; attempt++)
            {
                try
                {
                    await using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.Asynchronous);
                    using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                    await client.ConnectAsync(timeout.Token).ConfigureAwait(false);
                    await using var writer = new StreamWriter(client, new UTF8Encoding(false), 256, leaveOpen: true) { AutoFlush = true };
                    await writer.WriteLineAsync("ACTIVATE").ConfigureAwait(false);
                    return;
                }
                catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
                {
                    await Task.Delay(150).ConfigureAwait(false);
                }
            }
        });
    }
}
