using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Runtime.Versioning;
using System.Xml.Linq;
using SentinelCore.Demon2.Core;

namespace SentinelCore.Demon2.Service;

/// <summary>Accepts only two fixed, harmless fixtures from the same Windows user; it never accepts commands or event XML.</summary>
[SupportedOSPlatform("windows")]
internal sealed class D2SimulationPipe(CombinedWindowsSecurityEventSource source, NamedPipeInterDaemonBus bus)
{
    public const string PipeName = "SentinelCore.D2.Simulator";
    public const string DownloadScriptNetworkScenario = "download-script-network";
    public const string RapidFileChangeBurstScenario = "rapid-file-change-burst";
    private static readonly IReadOnlySet<string> AllowedScenarios = new HashSet<string>(StringComparer.Ordinal)
    {
        DownloadScriptNetworkScenario,
        RapidFileChangeBurstScenario
    };

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        Console.WriteLine("D2_SIMULATOR_READY | scénarios : download-script-network, rapid-file-change-burst | fixtures synthétiques; aucun fichier ni programme réel créé.");
        while (!cancellationToken.IsCancellationRequested)
        {
            await using var pipe = new NamedPipeServerStream(PipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            using var clientTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            clientTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            using var reader = new StreamReader(pipe, Encoding.UTF8, false, 1024, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
            try
            {
                var line = await ReadBoundedLineAsync(reader, 1024, clientTimeout.Token).ConfigureAwait(false);
                var request = JsonSerializer.Deserialize<SimulationRequest>(line,
                    new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (request is { Type: "GET_HEALTH", ScenarioId: null, CorrelationId: null })
                {
                    var health = JsonSerializer.Serialize(new
                    {
                        accepted = true,
                        sources = source.GetSourceHealthSnapshot(),
                        transport = new
                        {
                            guardConnected = bus.IsConnected,
                            guardAcknowledgedAtUtc = bus.LastAcknowledgedAtUtc,
                            guardFailureAtUtc = bus.LastDeliveryFailureAtUtc,
                            guardLastError = bus.LastDeliveryError
                        }
                    });
                    await writer.WriteLineAsync(health).ConfigureAwait(false);
                    continue;
                }
                if (request is not { Type: "RUN_DEMO", ScenarioId: { } scenarioId }
                    || !AllowedScenarios.Contains(scenarioId)
                    || !Guid.TryParse(request.CorrelationId, out var correlationId))
                {
                    Console.WriteLine("D2_SIMULATOR_REJECTED | requête hors du scénario autorisé.");
                    await writer.WriteLineAsync("{\"accepted\":false,\"error\":\"REQUEST_NOT_ALLOWED\"}").ConfigureAwait(false);
                    continue;
                }

                var records = CreateFixture(correlationId, scenarioId);
                await source.InjectSyntheticAsync(records, cancellationToken).ConfigureAwait(false);
                Console.WriteLine($"D2_SIMULATOR_ACCEPTED | scenario={scenarioId} | correlationId={correlationId:N} | events={records.Count} | synthetic=true.");
                var response = JsonSerializer.Serialize(new { accepted = true, correlationId = correlationId.ToString("N"), scenario = scenarioId, synthetic = true });
                await writer.WriteLineAsync(response).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is JsonException or IOException or ArgumentException)
            {
                await writer.WriteLineAsync("{\"accepted\":false,\"error\":\"INVALID_OR_UNAVAILABLE\"}").ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                Console.WriteLine("D2_SIMULATOR_REJECTED | délai client dépassé; écoute maintenue.");
            }
        }
    }

    private static async Task<string> ReadBoundedLineAsync(StreamReader reader, int maxCharacters, CancellationToken token)
    {
        var buffer = new StringBuilder();
        while (buffer.Length <= maxCharacters)
        {
            var c = await ReadOneAsync(reader, token).ConfigureAwait(false);
            if (c < 0 || c == '\n') return buffer.ToString().TrimEnd('\r');
            buffer.Append((char)c);
        }
        throw new IOException("Request exceeds the pipe limit.");
    }

    private static async Task<int> ReadOneAsync(StreamReader reader, CancellationToken token)
    {
        var one = new char[1];
        var read = await reader.ReadAsync(one.AsMemory(), token).ConfigureAwait(false);
        return read == 0 ? -1 : one[0];
    }

    internal static IReadOnlyList<SysmonRecord> CreateFixture(Guid correlationId, string scenarioId)
        => scenarioId switch
        {
            DownloadScriptNetworkScenario => CreateDownloadScriptNetworkFixture(correlationId),
            RapidFileChangeBurstScenario => CreateRapidFileChangeBurstFixture(correlationId),
            _ => throw new ArgumentOutOfRangeException(nameof(scenarioId), "Scénario D2 absent de la liste autorisée.")
        };

    private static IReadOnlyList<SysmonRecord> CreateDownloadScriptNetworkFixture(Guid correlationId)
    {
        var now = DateTimeOffset.UtcNow;
        var processGuid = correlationId.ToString("N");
        var processId = Random.Shared.Next(40_000, 60_000);
        var fictionalPath = $@"C:\SentinelCore-Simulation\{correlationId:N}.ps1";
        return
        [
            MakeEvent(15, now.AddSeconds(-2), $"{fictionalPath}:Zone.Identifier", null, null, null, processGuid, processId,
                "simulation locale bénigne : téléchargement fictif suivi d’un script et d’une connexion fictive"),
            MakeEvent(1, now.AddSeconds(-1), null, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                @"C:\Windows\explorer.exe", null, processGuid, processId,
                "simulation locale bénigne : téléchargement fictif suivi d’un script et d’une connexion fictive"),
            MakeEvent(3, now, null, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                null, "simulation.invalid", processGuid, processId,
                "simulation locale bénigne : téléchargement fictif suivi d’un script et d’une connexion fictive")
        ];
    }

    private static IReadOnlyList<SysmonRecord> CreateRapidFileChangeBurstFixture(Guid correlationId)
    {
        var now = DateTimeOffset.UtcNow;
        var processGuid = correlationId.ToString("N");
        var processId = Random.Shared.Next(40_000, 60_000);
        var description = "simulation locale bénigne : rafale synthétique de 30 changements de fichiers, sans écriture réelle";
        return Enumerable.Range(0, 30)
            .Select(index => MakeEvent(11, now.AddMilliseconds(index * 150),
                $@"C:\SentinelCore-Simulation\fichier-inoffensif-{index:D2}.txt",
                @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                @"C:\Windows\explorer.exe", null, processGuid, processId, description))
            .ToArray();
    }

    private static SysmonRecord MakeEvent(int eventId, DateTimeOffset timestamp, string? targetFilename,
        string? image, string? parentImage, string? destinationHost, string processGuid, int processId,
        string fixtureDescription)
    {
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var fields = new List<(string Name, string Value)>
        {
            ("ProcessGuid", processGuid), ("ProcessId", processId.ToString()), ("FixtureSynthetic", "true"),
            ("FixtureDescription", fixtureDescription)
        };
        if (targetFilename is not null) fields.Add(("TargetFilename", targetFilename));
        if (image is not null) fields.Add(("Image", image));
        if (parentImage is not null) fields.Add(("ParentImage", parentImage));
        if (destinationHost is not null)
        {
            fields.Add(("DestinationHostname", destinationHost));
            fields.Add(("DestinationPort", "443"));
            fields.Add(("Protocol", "tcp"));
        }

        var xml = new XDocument(new XElement(ns + "Event",
            new XElement(ns + "System", new XElement(ns + "Provider", new XAttribute("Name", "Sysmon")),
                new XElement(ns + "EventID", eventId), new XElement(ns + "EventRecordID", DateTime.UtcNow.Ticks + eventId),
                new XElement(ns + "TimeCreated", new XAttribute("SystemTime", timestamp.ToString("O"))),
                new XElement(ns + "Channel", "Microsoft-Windows-Sysmon/Operational")),
            new XElement(ns + "EventData", fields.Select(f => new XElement(ns + "Data", new XAttribute("Name", f.Name), f.Value)))))
            .ToString(SaveOptions.DisableFormatting);
        return new SysmonRecord(xml, null, null, "Sysmon");
    }

    private sealed record SimulationRequest(string Type, string? ScenarioId, string? CorrelationId);
}
