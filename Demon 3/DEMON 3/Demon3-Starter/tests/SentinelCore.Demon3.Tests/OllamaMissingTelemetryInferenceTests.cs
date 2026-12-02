using System.Text.Json;
using SentinelCore.Demon3.Core.AI;
using Xunit;

namespace SentinelCore.Demon3.Tests;

public sealed class OllamaMissingTelemetryInferenceTests
{
    [Fact]
    public void RejectsRaisingThreatProbabilityBasedOnlyOnMissingTelemetry()
    {
        var securityCase = new AmbiguousSecurityCase("missing-telemetry-test",
            [new SecuritySignalSummary("ThreatMonitor", "THREAT_FINDING", "HIGH", .8,
                "Chaîne de téléchargement signalée; contexte incomplet.", ["D2-E1"],
                ["missing=parentProcess,signerStatus,destinationReputation"])],
            [ContextRequestKind.D2_THREAT_DETAILS]);
        const string response = """
            {
              "riskBand":"HIGH",
              "confidence":0.8,
              "assessment":"L'absence du processus parent augmente la probabilité d'une activité malveillante.",
              "keyFindings":["Une chaîne de téléchargement a été signalée."],
              "benignExplanations":[],
              "threatHypotheses":["Un téléchargement peut précéder une exécution."],
              "uncertainties":["Le processus parent n'est pas renseigné."],
              "summary":"La chaîne est à examiner avec les informations actuellement disponibles.",
              "requestedContext":["D2_THREAT_DETAILS"],
              "suggestedMeasure":"REQUEST_D1_CONTEXT",
              "rationale":"Recueillir des détails supplémentaires avant de conclure.",
              "evidenceRefs":["D2-E1"],
              "capabilityGap":"",
              "playbookDraft":""
            }
            """;

        var outcome = OllamaAmbiguousCaseAdvisor.BuildValidatedOutcome(response, "gemma3:4b", securityCase, "OLLAMA");

        Assert.Equal(AdvisorStatus.InvalidResponse, outcome.Status);
        Assert.Equal("OLLAMA_UNSUPPORTED_SYSTEM_COMPONENT_INFERENCE", outcome.ErrorCode);
    }
}
