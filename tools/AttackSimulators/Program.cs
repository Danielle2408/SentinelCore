using System.IO.Pipes;
using System.Text.Json;

internal static class Program
{
    private const string PipeName = "SentinelCore.D2.Simulator";
    private const string ScenarioId = "download-script-network";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

#if SIM_FAIBLE
    private const string TierName = "FAIBLE";
    private const int Runs = 1;
    private static readonly TimeSpan Pause = TimeSpan.Zero;
#elif SIM_MODERE
    private const string TierName = "MODÉRÉE";
    private const int Runs = 3;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(900);
#elif SIM_ELEVE
    private const string TierName = "ÉLEVÉE";
    private const int Runs = 6;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(300);
#elif SIM_CRITIQUE
    private const string TierName = "TRÈS ÉLEVÉE";
    private const int Runs = 12;
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(150);
#else
    private const string TierName = "FAIBLE (configuration par défaut)";
    private const int Runs = 1;
    private static readonly TimeSpan Pause = TimeSpan.Zero;
#endif

    private static async Task<int> Main()
    {
        Console.Title = $"SentinelCore — Simulation bénigne {TierName}";
        Console.WriteLine($"SIMULATION BÉNIGNE — intensité {TierName}");
        Console.WriteLine("Le scénario envoie uniquement des événements synthétiques à D2.");
        Console.WriteLine("Aucun fichier n’est téléchargé, aucun script n’est exécuté et aucun site n’est contacté.");
        Console.WriteLine($"Volume prévu : {Runs} chaîne(s) fictive(s) de téléchargement, lancement et réseau.");
        Console.WriteLine();

        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            var health = await SendAsync("GET_HEALTH", null, null, timeout.Token);
            if (!health.Accepted)
            {
                Console.WriteLine("D2 n’accepte pas les simulations pour le moment.");
                Console.WriteLine("Démarre la protection SentinelCore puis relance ce simulateur.");
                WaitForClose();
                return 2;
            }

            Console.WriteLine("D2 est joignable. Envoi des événements de test...");
            for (var index = 1; index <= Runs; index++)
            {
                var correlation = Guid.NewGuid().ToString("D");
                var result = await SendAsync("RUN_DEMO", ScenarioId, correlation, timeout.Token);
                if (!result.Accepted)
                {
                    Console.WriteLine($"Échec contrôlé à l’essai {index}: {result.Error ?? "D2 a refusé la requête"}.");
                    WaitForClose();
                    return 3;
                }

                Console.WriteLine($"[{index}/{Runs}] D2 a accepté la simulation — dossier {result.CorrelationId ?? correlation}.");
                if (index < Runs && Pause > TimeSpan.Zero)
                    await Task.Delay(Pause, timeout.Token);
            }

            Console.WriteLine();
            Console.WriteLine("Terminé. Consulte Activités D2/D3 dans SentinelCore pour suivre les constats synthétiques.");
            Console.WriteLine("Ces essais ne représentent pas une mesure de protection contre une vraie attaque.");
            WaitForClose();
            return 0;
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("Délai dépassé : D2 n’a pas répondu à temps. Aucun autre essai ne sera lancé.");
            WaitForClose();
            return 4;
        }
        catch (IOException)
        {
            Console.WriteLine("Le canal de simulation D2 est indisponible. Vérifie que la protection est démarrée.");
            WaitForClose();
            return 5;
        }
    }

    private static async Task<SimulationReply> SendAsync(string type, string? scenarioId, string? correlationId,
        CancellationToken cancellationToken)
    {
        await using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(2000, cancellationToken);
        using var writer = new StreamWriter(pipe, new System.Text.UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8, false, 1024, leaveOpen: true);
        var request = JsonSerializer.Serialize(new SimulationRequest(type, scenarioId, correlationId), JsonOptions);
        await writer.WriteLineAsync(request.AsMemory(), cancellationToken);
        var line = await reader.ReadLineAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(line) || line.Length > 16_384)
            throw new IOException("Réponse D2 absente ou trop volumineuse.");
        return JsonSerializer.Deserialize<SimulationReply>(line, JsonOptions)
            ?? throw new IOException("Réponse D2 invalide.");
    }

    private static void WaitForClose()
    {
        if (!Console.IsInputRedirected)
        {
            Console.WriteLine("Appuie sur Entrée pour fermer cette fenêtre.");
            Console.ReadLine();
        }
    }

    private sealed record SimulationRequest(string Type, string? ScenarioId, string? CorrelationId);
    private sealed record SimulationReply(bool Accepted, string? CorrelationId = null, string? Scenario = null,
        string? Error = null, JsonElement? Sources = null);
}
