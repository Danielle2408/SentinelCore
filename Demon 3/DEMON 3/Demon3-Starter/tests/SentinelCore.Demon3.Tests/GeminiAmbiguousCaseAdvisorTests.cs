using System.Net;
using System.Text;
using SentinelCore.Demon3.Core.AI;
using Xunit;

namespace SentinelCore.Demon3.Tests;

public sealed class GeminiAmbiguousCaseAdvisorTests
{
    [Fact]
    public async Task UsesCurrentFlashLiteModelAndExpectedApiRequest()
    {
        var handler = new RecordingHandler();
        using var client = new HttpClient(handler);
        var advisor = new GeminiAmbiguousCaseAdvisor(client, endpointRoot: new Uri("https://example.invalid/v1beta/models/"),
            apiKey: "test-only-not-a-real-key");

        var result = await advisor.AnalyzeAsync(CreateCase());

        Assert.Equal("gemini-3.5-flash-lite", advisor.Model);
        Assert.True(advisor.IsConfigured);
        Assert.Equal(AdvisorStatus.Unavailable, result.Status);
        Assert.Equal("GEMINI_HTTP_ERROR_429", result.ErrorCode);
        Assert.Equal(HttpMethod.Post, handler.Method);
        Assert.Equal("https://example.invalid/v1beta/models/gemini-3.5-flash-lite:generateContent", handler.RequestUri?.ToString());
        Assert.Equal("test-only-not-a-real-key", handler.ApiKeyHeader);
        Assert.Contains("responseSchema", handler.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DoesNotMakeNetworkRequestWhenApiKeyIsNotConfigured()
    {
        var handler = new RecordingHandler();
        using var client = new HttpClient(handler);
        var advisor = new GeminiAmbiguousCaseAdvisor(client, endpointRoot: new Uri("https://example.invalid/v1beta/models/"), apiKey: "");

        var result = await advisor.AnalyzeAsync(CreateCase());

        Assert.False(advisor.IsConfigured);
        Assert.Equal(AdvisorStatus.Unavailable, result.Status);
        Assert.Equal("GEMINI_CONFIGURATION_REJECTED", result.ErrorCode);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public void ApiKeyStoreProtectsTheKeyForTheCurrentWindowsUser()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Path.Combine(Path.GetTempPath(), "SentinelCore-GeminiKey-" + Guid.NewGuid().ToString("N"));
        var file = Path.Combine(folder, "gemini.dpapi");
        const string key = "TEST_ONLY_GEMINI_KEY_0123456789";
        try
        {
            var store = new GeminiApiKeyStore(file);
            Assert.True(store.Save(key));
            Assert.DoesNotContain(key, Encoding.UTF8.GetString(File.ReadAllBytes(file)), StringComparison.Ordinal);
            Assert.Equal(key, store.Load());
            Assert.True(store.Delete());
            Assert.Null(store.Load());
        }
        finally
        {
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void ApiKeyStoreAcceptsGoogleKeyWithDotPrefix()
        => Assert.True(GeminiApiKeyStore.IsValid("AQ.example-test_key-0123456789"));

    private static AmbiguousSecurityCase CreateCase()
        => new("GEMINI-REQUEST-TEST",
            [new SecuritySignalSummary("ThreatMonitor", "THREAT_FINDING", "HIGH", .9,
                "Constat de simulation D2", ["D2-TEST-1"])],
            []);

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }
        public HttpMethod? Method { get; private set; }
        public Uri? RequestUri { get; private set; }
        public string? ApiKeyHeader { get; private set; }
        public string Body { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            Method = request.Method;
            RequestUri = request.RequestUri;
            ApiKeyHeader = request.Headers.GetValues("x-goog-api-key").Single();
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            {
                Content = new StringContent("quota test response")
            };
        }
    }
}
