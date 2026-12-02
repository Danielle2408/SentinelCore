using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace SentinelCore.Demon2.Core;

/// <summary>Routes allowlisted Windows security providers to their dedicated, privacy-minimized parsers.</summary>
public sealed class WindowsSecurityEventNormalizer : IEventNormalizer<SysmonRecord>
{
    private readonly SysmonEventNormalizer _sysmon = new();
    private readonly DefenderOperationalEventNormalizer _defender = new();
    private readonly PowerShellScriptBlockEventNormalizer _powerShell = new();

    public bool TryNormalize(SysmonRecord input, out CanonicalEvent? result, out string? rejectionReason)
        => input.SourceName switch
        {
            "Sysmon" or "WindowsProcessMonitor" => _sysmon.TryNormalize(input, out result, out rejectionReason),
            "WindowsDefender" => _defender.TryNormalize(input, out result, out rejectionReason),
            "PowerShell" => _powerShell.TryNormalize(input, out result, out rejectionReason),
            "RemovableMedia" => RemovableMediaEventNormalizer.TryNormalize(input, out result, out rejectionReason),
            _ => Reject("Unknown Windows telemetry source.", out result, out rejectionReason)
        };

    private static bool Reject(string message, out CanonicalEvent? result, out string? reason)
    {
        result = null;
        reason = message;
        return false;
    }
}

/// <summary>Accepts only bounded, category-based reports emitted by D2's removable-media monitor.</summary>
public static class RemovableMediaEventNormalizer
{
    private const int MaxXmlCharacters = 32_768;
    private static readonly HashSet<string> AllowedFields = new(StringComparer.Ordinal)
    {
        "ScanId", "DriveRoot", "Status", "Scanner", "ExitCode", "MatchingDetectionEvents", "MatchingQuarantineActions",
        "Summary", "ErrorCode"
    };

    public static bool TryNormalize(SysmonRecord record, out CanonicalEvent? result, out string? rejectionReason)
    {
        result = null;
        rejectionReason = null;
        try
        {
            if (record.SourceName != "RemovableMedia" || string.IsNullOrWhiteSpace(record.Xml)
                || record.Xml.Length > MaxXmlCharacters || record.BookmarkXml is not null)
                return Reject("Invalid removable-media event source or size.", out rejectionReason);

            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = MaxXmlCharacters, MaxCharactersFromEntities = 0 };
            using var reader = XmlReader.Create(new StringReader(record.Xml), settings);
            var document = XDocument.Load(reader, LoadOptions.None);
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            var system = document.Root?.Element(ns + "System");
            if (!int.TryParse((string?)system?.Element(ns + "EventID"), NumberStyles.None, CultureInfo.InvariantCulture, out var eventId)
                || eventId is < 1 or > 4
                || !long.TryParse((string?)system?.Element(ns + "EventRecordID"), NumberStyles.None, CultureInfo.InvariantCulture, out var recordId)
                || !DateTimeOffset.TryParse((string?)system?.Element(ns + "TimeCreated")?.Attribute("SystemTime"), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var timestamp))
                return Reject("Removable-media event is missing a valid ID or timestamp.", out rejectionReason);

            var data = document.Descendants(ns + "Data").Where(x => x.Attribute("Name") is not null)
                .ToDictionary(x => (string)x.Attribute("Name")!, x => x.Value.Trim(), StringComparer.Ordinal);
            if (data.Keys.Any(key => !AllowedFields.Contains(key))
                || !Guid.TryParse(data.GetValueOrDefault("ScanId"), out var scanId)
                || !IsValidDriveRoot(data.GetValueOrDefault("DriveRoot")))
                return Reject("Removable-media event contains unsupported or malformed fields.", out rejectionReason);

            var status = Limit(data.GetValueOrDefault("Status"), 64);
            var scanner = Limit(data.GetValueOrDefault("Scanner"), 64);
            var summary = Limit(data.GetValueOrDefault("Summary"), 512);
            var errorCode = Limit(data.GetValueOrDefault("ErrorCode"), 96);
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["correlationId"] = scanId.ToString("N"),
                ["scanStatus"] = status,
                ["scanner"] = scanner,
                ["reportSummary"] = summary
            };
            if (int.TryParse(data.GetValueOrDefault("ExitCode"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var exitCode))
                fields["scannerExitCode"] = exitCode.ToString(CultureInfo.InvariantCulture);
            if (int.TryParse(data.GetValueOrDefault("MatchingDetectionEvents"), NumberStyles.None, CultureInfo.InvariantCulture, out var count)
                && count is >= 0 and <= 10_000)
                fields["matchingDetectionEvents"] = count.ToString(CultureInfo.InvariantCulture);
            if (int.TryParse(data.GetValueOrDefault("MatchingQuarantineActions"), NumberStyles.None, CultureInfo.InvariantCulture, out var quarantines)
                && quarantines is >= 0 and <= 10_000)
                fields["matchingQuarantineActions"] = quarantines.ToString(CultureInfo.InvariantCulture);
            if (!string.IsNullOrEmpty(errorCode)) fields["errorCode"] = errorCode;

            var eventType = eventId switch
            {
                1 => ThreatEventType.REMOVABLE_MEDIA_CONNECTED,
                2 => ThreatEventType.REMOVABLE_MEDIA_SCAN_STARTED,
                3 => ThreatEventType.REMOVABLE_MEDIA_SCAN_COMPLETED,
                _ => ThreatEventType.REMOVABLE_MEDIA_SCAN_FAILED
            };
            var sourceEventId = $"{scanId:N}:{eventId}";
            var idBytes = SHA256.HashData(Encoding.UTF8.GetBytes("RemovableMedia|" + sourceEventId));
            result = new CanonicalEvent(Convert.ToHexString(idBytes).ToLowerInvariant(), timestamp.ToUniversalTime(),
                "RemovableMedia", sourceEventId, Environment.MachineName, eventType,
                TargetPath: data["DriveRoot"], Fields: fields);
            return true;
        }
        catch (Exception ex) when (ex is XmlException or FormatException or ArgumentException or InvalidOperationException)
        {
            return Reject($"Invalid removable-media event XML ({ex.GetType().Name}).", out rejectionReason);
        }
    }

    public static bool IsValidDriveRoot(string? value)
        => value is { Length: 3 } && char.IsAsciiLetter(value[0]) && value[1] == ':' && value[2] == '\\';

    private static string Limit(string? value, int maximum)
        => string.IsNullOrWhiteSpace(value) ? string.Empty : value.Length <= maximum ? value : value[..maximum];

    private static bool Reject(string reason, out string? rejectionReason)
    {
        rejectionReason = reason;
        return false;
    }
}

/// <summary>
/// Reads only high-signal Defender Operational events. It intentionally stores neither detection paths,
/// threat names, user names nor raw XML in the canonical event.
/// </summary>
public sealed class DefenderOperationalEventNormalizer : IEventNormalizer<SysmonRecord>
{
    public const int MaxEventXmlCharacters = 1_048_576;
    public const int MaxBookmarkCharacters = 65_536;

    public bool TryNormalize(SysmonRecord record, out CanonicalEvent? result, out string? rejectionReason)
    {
        result = null;
        rejectionReason = null;
        try
        {
            if (record.SourceName != "WindowsDefender") return Reject("Record is not from Windows Defender.", out rejectionReason);
            if (string.IsNullOrWhiteSpace(record.Xml) || record.Xml.Length > MaxEventXmlCharacters)
                return Reject("Defender event XML is empty or exceeds the ingestion limit.", out rejectionReason);
            if (record.BookmarkXml?.Length > MaxBookmarkCharacters)
                return Reject("Defender bookmark exceeds the ingestion limit.", out rejectionReason);

            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxEventXmlCharacters,
                MaxCharactersFromEntities = 0
            };
            using var reader = XmlReader.Create(new StringReader(record.Xml), settings);
            var document = XDocument.Load(reader, LoadOptions.None);
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            var system = document.Root?.Element(ns + "System");
            if (!int.TryParse((string?)system?.Element(ns + "EventID"), NumberStyles.None, CultureInfo.InvariantCulture, out var eventId)
                || !long.TryParse((string?)system?.Element(ns + "EventRecordID"), NumberStyles.None, CultureInfo.InvariantCulture, out var recordId)
                || recordId < 0
                || !DateTimeOffset.TryParse((string?)system?.Element(ns + "TimeCreated")?.Attribute("SystemTime"),
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var timestamp))
                return Reject("Defender event is missing a valid ID, record number or UTC timestamp.", out rejectionReason);

            var eventType = eventId switch
            {
                1116 => ThreatEventType.DEFENDER_MALWARE_DETECTED,
                1117 => ThreatEventType.DEFENDER_ACTION_TAKEN,
                1125 => ThreatEventType.DEFENDER_NETWORK_PROTECTION_AUDIT,
                1126 => ThreatEventType.DEFENDER_NETWORK_PROTECTION_BLOCKED,
                5001 or 5010 => ThreatEventType.DEFENDER_PROTECTION_DISABLED,
                _ => (ThreatEventType?)null
            };
            if (eventType is null) return Reject($"Defender event ID {eventId} is outside the allowlist.", out rejectionReason);

            var data = document.Descendants(ns + "Data")
                .Where(x => x.Attribute("Name") is not null)
                .GroupBy(x => NormalizeName((string)x.Attribute("Name")!), StringComparer.Ordinal)
                .ToDictionary(x => x.Key, x => x.Last().Value.Trim(), StringComparer.Ordinal);

            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["providerEventId"] = eventId.ToString(CultureInfo.InvariantCulture),
                ["eventCategory"] = eventType.Value switch
                {
                    ThreatEventType.DEFENDER_MALWARE_DETECTED => "malware_detection",
                    ThreatEventType.DEFENDER_ACTION_TAKEN => "defender_action",
                    _ => "protection_disabled"
                }
            };
            if (eventId == 1116)
                fields["defenderSeverity"] = NormalizeSeverity(First(data, "severityname", "threatseverity", "severity"));
            if (eventId is 5001 or 5010)
                fields["protectionFeature"] = eventId == 5001 ? "real_time_protection" : "antispyware_scanning";
            if (eventId is 1125 or 1126)
            {
                fields["networkProtectionMode"] = eventId == 1125 ? "audit" : "block";
                var category = First(data, "responsecategory", "threatcategory", "category");
                if (category is not null) fields["webThreatCategory"] = NormalizeWebThreatCategory(category);
                var host = NormalizeWebHost(First(data, "remoteurl", "url", "website", "domain"));
                if (host is not null) fields["webDomain"] = host;
                var process = First(data, "initiatingprocessfilename", "processname", "application");
                if (process is not null && process.Length <= 128 && !process.Contains('\\') && !process.Contains('/'))
                    fields["initiatingApplication"] = process;
            }

            var stable = Encoding.UTF8.GetBytes($"WindowsDefender|{recordId.ToString(CultureInfo.InvariantCulture)}");
            result = new CanonicalEvent(Convert.ToHexString(SHA256.HashData(stable)).ToLowerInvariant(),
                timestamp.ToUniversalTime(), "WindowsDefender", recordId.ToString(CultureInfo.InvariantCulture),
                Environment.MachineName, eventType.Value, Fields: fields, SchemaVersion: 1, SourceCursor: record.BookmarkXml);
            return true;
        }
        catch (Exception ex) when (ex is XmlException or FormatException or ArgumentException or InvalidOperationException)
        {
            return Reject($"Invalid Defender event XML ({ex.GetType().Name}).", out rejectionReason);
        }
    }

    private static string NormalizeName(string value)
        => new(value.Where(char.IsAsciiLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    private static string? First(IReadOnlyDictionary<string, string> values, params string[] keys)
        => keys.Select(key => values.GetValueOrDefault(key)).FirstOrDefault(value => !string.IsNullOrWhiteSpace(value));

    private static string NormalizeSeverity(string? value)
    {
        if (value?.Contains("severe", StringComparison.OrdinalIgnoreCase) == true) return "critical";
        if (value?.Contains("high", StringComparison.OrdinalIgnoreCase) == true) return "high";
        if (value?.Contains("low", StringComparison.OrdinalIgnoreCase) == true) return "low";
        if (value?.Contains("moderate", StringComparison.OrdinalIgnoreCase) == true
            || value?.Contains("medium", StringComparison.OrdinalIgnoreCase) == true) return "medium";
        return "unknown";
    }

    private static string NormalizeWebThreatCategory(string value)
    {
        if (value.Contains("phish", StringComparison.OrdinalIgnoreCase)) return "phishing";
        if (value.Contains("malicious", StringComparison.OrdinalIgnoreCase)) return "malicious";
        if (value.Contains("custom", StringComparison.OrdinalIgnoreCase)) return "custom_policy";
        if (value.Contains("casb", StringComparison.OrdinalIgnoreCase)) return "cloud_app_policy";
        if (value.Contains("web", StringComparison.OrdinalIgnoreCase)) return "web_threat";
        return "other_or_unknown";
    }

    private static string? NormalizeWebHost(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 4096) return null;
        if (!Uri.TryCreate(value.Contains("://", StringComparison.Ordinal) ? value : "https://" + value,
                UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.UserInfo)) return null;
        var host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        return host.Length is > 0 and <= 253 ? host : null;
    }

    private static bool Reject(string message, out string? rejectionReason)
    {
        rejectionReason = message;
        return false;
    }
}
