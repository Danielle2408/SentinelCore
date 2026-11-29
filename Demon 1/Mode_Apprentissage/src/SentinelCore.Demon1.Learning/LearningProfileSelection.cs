namespace SentinelCore.Demon1.Learning;

/// <summary>Validates the explicitly selected learning profile shared by D1 and the background host.</summary>
public static class LearningProfileSelection
{
    public static string ResolveActiveProfile(string? profileId, int profileCount)
        => IsConfiguredProfile(profileId, profileCount) ? profileId! : "PROFIL_1";

    public static bool IsConfiguredProfile(string? profileId, int profileCount)
        => profileId is { Length: 8 or 9 }
            && profileId.StartsWith("PROFIL_", StringComparison.Ordinal)
            && int.TryParse(profileId.AsSpan(7), out var number)
            && number >= 1 && number <= Math.Clamp(profileCount, 1, 8);
}
