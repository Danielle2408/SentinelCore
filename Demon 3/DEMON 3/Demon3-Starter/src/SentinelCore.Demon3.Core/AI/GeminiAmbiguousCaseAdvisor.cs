using System.Diagnostics;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SentinelCore.Demon3.Core.AI;

public sealed class GeminiAmbiguousCaseAdvisor(
    HttpClient httpClient,
    string model = GeminiAmbiguousCaseAdvisor.DefaultModel,
    TimeSpan? timeout = null,
    Uri? endpointRoot = null,
    string? apiKey = null) : IAmbiguousCaseAdvisor
{
    public const string DefaultModel = "gemini-3.5-flash-lite";
    private static readonly Uri DefaultEndpointRoot = new("https://generativelanguage.googleapis.com/v1beta/models/", UriKind.Absolute);
    private const int MaximumResponseBytes = 128 * 1024;
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(25);
    private readonly Uri _endpointRoot = endpointRoot ?? DefaultEndpointRoot;
    private readonly string? _apiKey = apiKey is null
        ? FirstConfigured(Environment.GetEnvironmentVariable("GEMINI_API_KEY"), Environment.GetEnvironmentVariable("GOOGLE_API_KEY"))
        : apiKey.Trim();

    private static readonly JsonElement OpenApiResponseSchema = JsonDocument.Parse("""
    {
      "type":"OBJECT",
      "properties":{
        "riskBand":{"type":"STRING","enum":["LOW","GUARDED","ELEVATED","HIGH","CRITICAL","UNCERTAIN"]},
        "confidence":{"type":"NUMBER"},
        "assessment":{"type":"STRING"},
        "keyFindings":{"type":"ARRAY","items":{"type":"STRING"}},
        "benignExplanations":{"type":"ARRAY","items":{"type":"STRING"}},
        "threatHypotheses":{"type":"ARRAY","items":{"type":"STRING"}},
        "uncertainties":{"type":"ARRAY","items":{"type":"STRING"}},
        "summary":{"type":"STRING"},
        "requestedContext":{"type":"ARRAY","items":{"type":"STRING","enum":["D1_SESSION_CONTEXT","D2_THREAT_DETAILS","D1_VISUAL_IDENTITY"]}},
        "suggestedMeasure":{"type":"STRING","enum":["CONTINUE_MONITORING","REQUEST_D1_CONTEXT","REQUEST_OWNER_CONFIRMATION","RUN_DEFENDER_QUICK_SCAN","CONTAINMENT_REVIEW","CAPABILITY_GAP","NO_RECOMMENDATION"]},
        "rationale":{"type":"STRING"},
        "evidenceRefs":{"type":"ARRAY","items":{"type":"STRING"}},
        "capabilityGap":{"type":"STRING"},
        "playbookDraft":{"type":"STRING"}
      },
      "required":["riskBand","confidence","assessment","keyFindings","benignExplanations","threatHypotheses","uncertainties","summary","requestedContext","suggestedMeasure","rationale","evidenceRefs","capabilityGap","playbookDraft"]
    }
    """).RootElement.Clone();

    public string Model => model;
    public bool IsConfigured => !string.IsNullOrWhiteSpace(_apiKey);

    public async Task<AdvisorOutcome> AnalyzeAsync(AmbiguousSecurityCase securityCase, CancellationToken cancellationToken = default)
    {
        var startedTimestamp = Stopwatch.GetTimestamp();
        AdvisorOutcome Complete(AdvisorOutcome result)
            => result with { DurationMilliseconds = Stopwatch.GetElapsedTime(startedTimestamp).TotalMilliseconds };

        ArgumentNullException.ThrowIfNull(securityCase);
        if (!OllamaAmbiguousCaseAdvisor.ValidateInput(securityCase))
            return Complete(AdvisorOutcome.Failure(AdvisorStatus.InvalidInput, model, "AI_INPUT_REJECTED"));
        if (!IsConfigured || string.IsNullOrWhiteSpace(model) || !_endpointRoot.IsAbsoluteUri)
            return Complete(AdvisorOutcome.Failure(AdvisorStatus.Unavailable, model, "GEMINI_CONFIGURATION_REJECTED"));

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        try
        {
            var body = new
            {
                systemInstruction = new { parts = new[] { new { text = OllamaAmbiguousCaseAdvisor.SharedSystemPrompt } } },
                contents = new[]
                {
                    new
                    {
                        role = "user",
                        parts = new[] { new { text = JsonSerializer.Serialize(securityCase, OllamaAmbiguousCaseAdvisor.SharedWebJson) } }
                    }
                },
                generationConfig = new
                {
                    temperature = 0.0,
                    maxOutputTokens = 2048,
                    responseMimeType = "application/json",
                    responseSchema = OpenApiResponseSchema
                }
            };

            // The colon in `model:generateContent` makes Uri treat the relative text as a
            // custom URI scheme. Compose from the absolute endpoint string to retain the base path.
            var uri = new Uri(_endpointRoot.AbsoluteUri + Uri.EscapeDataString(model) + ":generateContent", UriKind.Absolute);
            using var request = new HttpRequestMessage(HttpMethod.Post, uri)
            {
                Content = JsonContent.Create(body, options: OllamaAmbiguousCaseAdvisor.SharedWebJson)
            };
            request.Headers.TryAddWithoutValidation("x-goog-api-key", _apiKey);

            using var response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return Complete(AdvisorOutcome.Failure(AdvisorStatus.Unavailable, model, "GEMINI_HTTP_ERROR_" + (int)response.StatusCode));

            var bytes = await OllamaAmbiguousCaseAdvisor.ReadBoundedAsync(response.Content, MaximumResponseBytes, deadline.Token)
                .ConfigureAwait(false);
            if (bytes is null)
                return Complete(AdvisorOutcome.Failure(AdvisorStatus.InvalidResponse, model, "GEMINI_RESPONSE_TOO_LARGE"));

            var parsed = JsonSerializer.Deserialize<GeminiGenerateResponse>(Encoding.UTF8.GetString(bytes), OllamaAmbiguousCaseAdvisor.SharedWebJson);
            var text = parsed?.Candidates?.FirstOrDefault()?.Content?.Parts?.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p.Text))?.Text;
            if (string.IsNullOrWhiteSpace(text))
                return Complete(AdvisorOutcome.Failure(AdvisorStatus.InvalidResponse, model, "GEMINI_RESPONSE_EMPTY"));

            return Complete(OllamaAmbiguousCaseAdvisor.BuildValidatedOutcome(text, model, securityCase, "GEMINI"));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return Complete(AdvisorOutcome.Failure(AdvisorStatus.Unavailable, model, "GEMINI_TIMEOUT")); }
        catch (HttpRequestException) { return Complete(AdvisorOutcome.Failure(AdvisorStatus.Unavailable, model, "GEMINI_UNAVAILABLE")); }
        catch (IOException) { return Complete(AdvisorOutcome.Failure(AdvisorStatus.Unavailable, model, "GEMINI_IO_FAILED")); }
        catch (JsonException) { return Complete(AdvisorOutcome.Failure(AdvisorStatus.InvalidResponse, model, "GEMINI_INVALID_JSON")); }
    }

    private sealed record GeminiGenerateResponse(IReadOnlyList<GeminiCandidate>? Candidates);
    private sealed record GeminiCandidate(GeminiContent? Content);
    private sealed record GeminiContent(IReadOnlyList<GeminiPart>? Parts);
    private sealed record GeminiPart(string? Text);

    private static string? FirstConfigured(params string?[] candidates)
        => candidates.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value))?.Trim();
}
