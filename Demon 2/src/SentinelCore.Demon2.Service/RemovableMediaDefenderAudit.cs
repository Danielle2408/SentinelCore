using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace SentinelCore.Demon2.Service;

internal sealed class RemovableMediaDefenderAudit(string driveRoot)
{
    private static readonly Regex ResourceDrivePattern = new(
        @"^\s*(?:[a-z]+:_)?(?:\\\\[?.]\\)?([a-z]:\\)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly char[] ResourceSeparators = [';', '\r', '\n'];
    private readonly HashSet<Guid> _detected = [];
    private readonly HashSet<Guid> _quarantined = [];
    private readonly Dictionary<string, int> _severities = new(StringComparer.OrdinalIgnoreCase);
    private int _detectionsWithoutId;

    public int DetectionCount { get; private set; }
    public int QuarantineCount => _quarantined.Count(_detected.Contains);
    public bool HasUnconfirmedDetection => _detected.Count + _detectionsWithoutId > QuarantineCount;
    public IReadOnlyDictionary<string, int> Severities => _severities;

    public void Record(int eventId, string xml)
    {
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        var fields = XDocument.Parse(xml).Root?.Element(ns + "EventData")?.Elements(ns + "Data");
        if (fields is null) return;

        var path = ReadField(fields, "Path");
        var hasDetectionId = Guid.TryParse(ReadField(fields, "Detection ID"), out var detectionId)
            && detectionId != Guid.Empty;
        if (eventId == 1116 && IsOnDrive(path))
        {
            DetectionCount++;
            if (hasDetectionId) _detected.Add(detectionId);
            else _detectionsWithoutId++;
            var severity = NormalizeSeverity(ReadField(fields, "Severity Name"));
            _severities[severity] = _severities.GetValueOrDefault(severity) + 1;
        }
        else if (eventId == 1117 && hasDetectionId
            && (string.IsNullOrEmpty(path) || IsOnDrive(path))
            && ReadField(fields, "Action ID") == "2"
            && IsSuccessful(ReadField(fields, "Error Code")))
        {
            _quarantined.Add(detectionId);
        }
    }

    private bool IsOnDrive(string? value) =>
        value is not null && value.Split(ResourceSeparators, StringSplitOptions.RemoveEmptyEntries)
            .Any(resource => ResourceDrivePattern.Match(resource).Groups[1].Value
                .Equals(driveRoot, StringComparison.OrdinalIgnoreCase));

    private static string? ReadField(IEnumerable<XElement> fields, string name) =>
        fields.FirstOrDefault(field => string.Equals((string?)field.Attribute("Name"), name, StringComparison.OrdinalIgnoreCase))
            ?.Value.Trim();

    private static bool IsSuccessful(string? code) =>
        code is not null && (code.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            ? uint.TryParse(code.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hResult) && hResult == 0
            : uint.TryParse(code, NumberStyles.None, CultureInfo.InvariantCulture, out var decimalCode) && decimalCode == 0);

    private static string NormalizeSeverity(string? value) => value?.ToLowerInvariant() switch
    {
        "severe" or "critical" or "grave" or "critique" => "critique",
        "high" or "élevé" or "élevée" => "élevée",
        "moderate" or "medium" or "modéré" or "modérée" or "moyen" => "moyenne",
        "low" or "faible" => "faible",
        _ => "inconnue"
    };
}
