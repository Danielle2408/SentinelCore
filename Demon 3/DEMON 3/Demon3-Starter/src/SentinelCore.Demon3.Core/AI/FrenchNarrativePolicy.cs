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

    public static bool IsFrenchAdvice(RiskAdvice advice)
        => IsFrench(advice.Assessment) && IsFrench(advice.Summary) && IsFrench(advice.Rationale)
            && advice.KeyFindings.All(IsFrench) && advice.BenignExplanations.All(IsFrench)
            && advice.ThreatHypotheses.All(IsFrench) && advice.Uncertainties.All(IsFrench)
            && IsFrench(advice.CapabilityGap) && IsFrench(advice.PlaybookDraft);
}
