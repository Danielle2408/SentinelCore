using System.Text.RegularExpressions;

namespace SentinelCore.Demon3.Core.AI;

internal static class FrenchNarrativePolicy
{
    private static readonly Regex EnglishMarkers = new(
        @"\b(the|and|or|but|with|without|from|into|because|therefore|this|that|these|those|is|are|was|were|has|have|had|will|would|could|should|must|may|might|not|no|yes|unknown|unavailable|missing|lack|detected|observed|threat|attack|risk|evidence|finding|network|process|file|credential|suspicious|unauthorized|compromise|exfiltration|high|medium|low|critical|browser|login|alert|system)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool IsFrench(string? text) => string.IsNullOrWhiteSpace(text) || !EnglishMarkers.IsMatch(text);
    public static string KeepFrench(string? text, string fallback)
        => string.IsNullOrWhiteSpace(text) || !IsFrench(text) ? fallback : text;

    public static string? FirstNonFrenchField(RiskAdvice advice)
    {
        if (!IsFrench(advice.Assessment)) return "ASSESSMENT";
        if (!IsFrench(advice.Summary)) return "SUMMARY";
        if (!IsFrench(advice.Rationale)) return "RATIONALE";
        if (advice.KeyFindings.Any(x => !IsFrench(x))) return "KEY_FINDINGS";
        if (advice.BenignExplanations.Any(x => !IsFrench(x))) return "BENIGN_EXPLANATIONS";
        if (advice.ThreatHypotheses.Any(x => !IsFrench(x))) return "THREAT_HYPOTHESES";
        if (advice.Uncertainties.Any(x => !IsFrench(x))) return "UNCERTAINTIES";
        if (!IsFrench(advice.CapabilityGap)) return "CAPABILITY_GAP";
        if (!IsFrench(advice.PlaybookDraft)) return "PLAYBOOK_DRAFT";
        return null;
    }

    public static bool IsFrenchAdvice(RiskAdvice advice) => FirstNonFrenchField(advice) is null;
}
