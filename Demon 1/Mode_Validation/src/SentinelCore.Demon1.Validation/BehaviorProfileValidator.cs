using SentinelCore.Demon1.Learning;
using System.Text.Json.Serialization;

namespace SentinelCore.Demon1.Validation;

public enum OperatorAssessment { OWNER_CONSISTENT, BEHAVIOR_DIFFERENT, INCONCLUSIVE }

public sealed record FeatureDeviation(string Feature, double ExpectedMedian, double CurrentValue, double RobustDistance, double DeviationIndex);

public sealed record BehaviorAssessment(
    DateTimeOffset ObservedAtUtc,
    OperatorAssessment OperatorAssessment,
    double? DeviationPercent,
    double Confidence,
    LearningState CalibrationState,
    bool IsEmpiricallyValidated,
    bool ShouldNotifyDemon3,
    IReadOnlyList<string> ReasonCodes,
    IReadOnlyList<FeatureDeviation> FeatureResults);

public sealed record BehaviorDeviationSignals(
    [property: JsonPropertyName("keyboardDeviationPercent")] double? KeyboardDeviationPercent,
    [property: JsonPropertyName("mouseDeviationPercent")] double? MouseDeviationPercent,
    [property: JsonPropertyName("keyboardFeatureCount")] int KeyboardFeatureCount,
    [property: JsonPropertyName("mouseFeatureCount")] int MouseFeatureCount,
    [property: JsonPropertyName("visualMatch")] string VisualMatch = "NOT_IMPLEMENTED",
    [property: JsonPropertyName("liveness")] string Liveness = "NOT_IMPLEMENTED",
    [property: JsonPropertyName("inputOrigin")] string InputOrigin = "NOT_PROVIDED",
    [property: JsonPropertyName("sessionType")] string SessionType = "NOT_PROVIDED",
    [property: JsonPropertyName("rawKeystrokesStored")] bool RawKeystrokesStored = false,
    [property: JsonPropertyName("applicationContext")] ApplicationContextSignal? ApplicationContext = null);

public sealed record ApplicationContextSignal(
    [property: JsonPropertyName("profileId")] string ProfileId,
    [property: JsonPropertyName("observedAtUtc")] DateTimeOffset ObservedAtUtc,
    [property: JsonPropertyName("ageSeconds")] int AgeSeconds,
    [property: JsonPropertyName("foregroundApplication")] string ForegroundApplication,
    [property: JsonPropertyName("foregroundSeconds")] int ForegroundSeconds,
    [property: JsonPropertyName("localHour")] int LocalHour,
    [property: JsonPropertyName("localDayOfWeek")] int LocalDayOfWeek,
    [property: JsonPropertyName("seenInLearnedHistory")] bool? SeenInLearnedHistory,
    [property: JsonPropertyName("hourCommonForApplication")] bool? HourCommonForApplication,
    [property: JsonPropertyName("cpuPercent")] double? CpuPercent,
    [property: JsonPropertyName("memoryMiB")] double? MemoryMiB,
    [property: JsonPropertyName("systemMemoryUsedPercent")] double? SystemMemoryUsedPercent,
    [property: JsonPropertyName("sampleCount")] int SampleCount,
    [property: JsonPropertyName("cpuBaselineMedianPercent")] double? CpuBaselineMedianPercent,
    [property: JsonPropertyName("memoryBaselineMedianMiB")] double? MemoryBaselineMedianMiB,
    [property: JsonPropertyName("resourceSampleCount")] int ResourceSampleCount,
    [property: JsonPropertyName("cpuAboveApplicationHabit")] bool? CpuAboveApplicationHabit,
    [property: JsonPropertyName("memoryAboveApplicationHabit")] bool? MemoryAboveApplicationHabit,
    [property: JsonPropertyName("reasonCode")] string ReasonCode);

/// <summary>Payload only; the Demon 3 host adds the common message envelope/IDs and transports it.</summary>
public sealed record BehaviorDeviationPayload(
    [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
    [property: JsonPropertyName("observedAtUtc")] DateTimeOffset ObservedAtUtc,
    [property: JsonPropertyName("sid")] string Sid,
    [property: JsonPropertyName("sessionId")] string SessionId,
    [property: JsonPropertyName("operatorAssessment")] string OperatorAssessment,
    [property: JsonPropertyName("deviationPercent")] double? DeviationPercent,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("calibrationState")] string CalibrationState,
    [property: JsonPropertyName("signals")] BehaviorDeviationSignals Signals,
    [property: JsonPropertyName("reasonCodes")] IReadOnlyList<string> ReasonCodes,
    [property: JsonPropertyName("evidenceRefs")] IReadOnlyList<string> EvidenceRefs,
    [property: JsonPropertyName("expiresAtUtc")] DateTimeOffset ExpiresAtUtc,
    [property: JsonPropertyName("profileId")] string? ProfileId = null);

public sealed record UserContextPayload(
    [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
    [property: JsonPropertyName("observedAtUtc")] DateTimeOffset ObservedAtUtc,
    [property: JsonPropertyName("sessionId")] string SessionId,
    [property: JsonPropertyName("applicationContext")] ApplicationContextSignal ApplicationContext,
    [property: JsonPropertyName("expiresAtUtc")] DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Compares one aggregated observation with an already learned owner profile.
/// The score is a divergence index, never a probability or a named-user identity claim.
/// </summary>
public sealed class BehaviorProfileValidator
{
    public const double AlertThreshold = 60.0;
    public const double MinimumQuality = 0.80;
    public const int MinimumFeatureSamples = 8;
    public const double FastTypingBurstRateThreshold = 420.0;
    public const double FastTypingFlightMsThreshold = 55.0;
    private const int ExpectedKeyboardFeatures = 4;
    private const int ExpectedMouseFeatures = 4;
    private const int SamplesForFullMaturity = 60;

    public BehaviorDeviationPayload? ToDemon3Payload(BehaviorAssessment assessment, string sid, string sessionId,
        IReadOnlyList<ContextActivityObservation>? recentContext = null, string inputOrigin = "NOT_PROVIDED",
        string? profileId = null)
    {
        ArgumentNullException.ThrowIfNull(assessment);
        if (!assessment.ShouldNotifyDemon3) return null;
        var keyboard = assessment.FeatureResults.Where(x => x.Feature.StartsWith("typing.", StringComparison.Ordinal)).ToArray();
        var mouse = assessment.FeatureResults.Where(x => x.Feature.StartsWith("mouse.", StringComparison.Ordinal)).ToArray();
        double? keyboardScore = keyboard.Length == 0 ? null : keyboard.Average(x => x.DeviationIndex);
        double? mouseScore = mouse.Length == 0 ? null : mouse.Average(x => x.DeviationIndex);
        var contextSignal = BuildApplicationContextSignal(recentContext);
        var resolvedProfileId = contextSignal?.ProfileId ?? profileId;
        return new BehaviorDeviationPayload(1, assessment.ObservedAtUtc, sid, sessionId,
            assessment.OperatorAssessment.ToString(), assessment.DeviationPercent, assessment.Confidence,
            assessment.IsEmpiricallyValidated ? "VALIDATED" : "UNVALIDATED",
            new BehaviorDeviationSignals(keyboardScore, mouseScore, keyboard.Length, mouse.Length, InputOrigin: inputOrigin, ApplicationContext: contextSignal),
            assessment.ReasonCodes, [], assessment.ObservedAtUtc.AddSeconds(30), resolvedProfileId);
    }

    public static BehaviorAssessment BuildInjectedInputAssessment(LearningState state, DateTimeOffset? observedAtUtc = null)
    {
        var at = observedAtUtc ?? DateTimeOffset.UtcNow;
        return new(at, OperatorAssessment.INCONCLUSIVE, null, 0, state, false, true,
            ["SYNTHETIC_INPUT_DETECTED", "INPUT_ORIGIN_NOT_HUMAN"], []);
    }

    /// <summary>Summarizes foreground activity against recent learned samples. This is context, not a safety verdict.</summary>
    public static ApplicationContextSignal? BuildApplicationContextSignal(IReadOnlyList<ContextActivityObservation>? observations)
    {
        if (observations is null || observations.Count == 0) return null;
        var now = DateTimeOffset.UtcNow;
        var ordered = observations.Where(x => x.ObservedAtUtc <= now).OrderByDescending(x => x.ObservedAtUtc).ToArray();
        if (ordered.Length == 0) return null;
        // The newest row is the observation being described. Never use it to establish its own familiarity.
        var latest = ordered[0];
        if (now - latest.ObservedAtUtc > TimeSpan.FromMinutes(5)) return null;
        var history = ordered.Skip(1).Where(x => latest.ObservedAtUtc - x.ObservedAtUtc <= TimeSpan.FromDays(90)).ToArray();
        var appHistory = history.Where(x => StringComparer.OrdinalIgnoreCase.Equals(x.ApplicationName, latest.ApplicationName)).ToArray();
        var cpuHistory = appHistory.Where(x => x.ForegroundCpuPercent is { } value && double.IsFinite(value)).Select(x => x.ForegroundCpuPercent!.Value).ToArray();
        var memoryHistory = appHistory.Where(x => x.ForegroundMemoryMiB is { } value && double.IsFinite(value)).Select(x => x.ForegroundMemoryMiB!.Value).ToArray();
        var cpuMedian = Median(cpuHistory);
        var memoryMedian = Median(memoryHistory);
        var cpuAboveHabit = CompareAboveRobustBaseline(latest.ForegroundCpuPercent, cpuHistory, 20, 25, .75);
        var memoryAboveHabit = CompareAboveRobustBaseline(latest.ForegroundMemoryMiB, memoryHistory, 20, 256, .50);
        var matureProfile = history.Length >= 30;
        var seenInHistory = appHistory.Length > 0 ? true : matureProfile ? false : (bool?)null;
        var hourCount = appHistory.Count(x => Math.Abs(x.LocalHour - latest.LocalHour) <= 1
            || Math.Abs(x.LocalHour - latest.LocalHour) >= 23);
        var commonHour = appHistory.Length >= 3 ? hourCount >= Math.Ceiling(appHistory.Length * 0.25) : (bool?)null;
        var reason = cpuAboveHabit == true || memoryAboveHabit == true ? "APPLICATION_RESOURCE_USAGE_ABOVE_HABIT"
            : !matureProfile ? "APPLICATION_HISTORY_INSUFFICIENT"
            : seenInHistory == false ? "APPLICATION_NOT_SEEN_IN_PROFILE"
            : appHistory.Length < 3 ? "APPLICATION_HOUR_HISTORY_INSUFFICIENT"
            : commonHour == true ? "APPLICATION_AND_HOUR_SEEN_IN_PROFILE" : "APPLICATION_SEEN_AT_UNUSUAL_HOUR";
        return new(latest.ProfileId, latest.ObservedAtUtc, Math.Max(0, (int)(now - latest.ObservedAtUtc).TotalSeconds), latest.ApplicationName,
            latest.ForegroundSeconds, latest.LocalHour, latest.LocalDayOfWeek, seenInHistory, commonHour,
            latest.ForegroundCpuPercent, latest.ForegroundMemoryMiB, latest.SystemMemoryUsedPercent, history.Length,
            cpuMedian, memoryMedian, Math.Min(cpuHistory.Length, memoryHistory.Length), cpuAboveHabit, memoryAboveHabit, reason);
    }

    private static bool? CompareAboveRobustBaseline(double? current, double[] history, int minimumSamples,
        double absoluteFloor, double relativeFloor)
    {
        if (current is null || !double.IsFinite(current.Value) || history.Length < minimumSamples) return null;
        var median = Median(history);
        var mad = Median(history.Select(x => Math.Abs(x - median)).ToArray());
        var robustSpread = 1.4826 * Math.Max(0, mad);
        var tolerance = Math.Max(absoluteFloor, Math.Max(robustSpread * 3, Math.Abs(median) * relativeFloor));
        return current.Value > median + tolerance;
    }

    private static double Median(double[] values)
    {
        if (values.Length == 0) return 0;
        var sorted = values.Order().ToArray();
        return sorted.Length % 2 == 1 ? sorted[sorted.Length / 2]
            : (sorted[sorted.Length / 2 - 1] + sorted[sorted.Length / 2]) / 2;
    }

    public static UserContextPayload? ToUserContextPayload(IReadOnlyList<ContextActivityObservation>? recentContext, string sessionId)
    {
        var signal = BuildApplicationContextSignal(recentContext);
        if (signal is null || string.IsNullOrWhiteSpace(sessionId)) return null;
        var now = DateTimeOffset.UtcNow;
        return new(1, signal.ObservedAtUtc, sessionId, signal, now.AddSeconds(30));
    }

    public BehaviorAssessment Assess(
        LearningReport baseline,
        IReadOnlyDictionary<string, double> observation,
        double quality,
        DateTimeOffset? observedAtUtc = null)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(observation);
        var at = observedAtUtc ?? DateTimeOffset.UtcNow;

        var rows = new List<FeatureDeviation>();
        foreach (var (key, value) in observation)
        {
            if (!double.IsFinite(value) || !baseline.Features.TryGetValue(key, out var stats) || stats.Count < MinimumFeatureSamples) continue;
            var scaleFloor = key.EndsWith("_ratio", StringComparison.Ordinal) ? 0.01 : 1.0;
            var scale = Math.Max(Math.Max(1.4826 * Math.Max(0, stats.Mad), Math.Max(0, stats.Iqr) / 1.349), Math.Max(Math.Abs(stats.Median) * 0.01, scaleFloor));
            var distance = Math.Abs(value - stats.Median) / scale;
            var index = Math.Clamp((distance - 1.0) / 3.0 * 100.0, 0.0, 100.0);
            rows.Add(new(key, stats.Median, value, distance, index));
        }

        // Fast-typing / burst anomaly detector: fires even before 7 days of calibration
        // and even if the user writes rapidly without moving the mouse.
        var hasRate = observation.TryGetValue("typing.rate", out var typingRate) && double.IsFinite(typingRate);
        var hasFlight = observation.TryGetValue("typing.flight_median_ms", out var flightMs) && double.IsFinite(flightMs) && flightMs > 0;
        if ((hasRate && typingRate >= FastTypingBurstRateThreshold)
            || (hasFlight && flightMs <= FastTypingFlightMsThreshold && hasRate && typingRate >= 260.0))
        {
            var burstDeviation = Math.Clamp(
                Math.Max(hasRate ? (typingRate - 220.0) / 2.5 : 75.0, hasFlight ? (90.0 - flightMs) * 1.6 : 75.0),
                75.0, 100.0);
            var burstReasons = new List<string> { "BEHAVIOR_DIVERGENCE_OVER_60", "TYPING_BURST_ULTRA_FAST", "KEYBOARD_DYNAMICS_OUTSIDE_BASELINE" };
            var burstConfidence = Math.Clamp(Math.Max(quality, 0.72), 0.70, 1.0);
            if (!rows.Any(x => x.Feature == "typing.rate") && hasRate)
                rows.Add(new("typing.rate", 220.0, typingRate, Math.Max(4.0, (typingRate - 220.0) / 50.0), burstDeviation));
            return new(at, OperatorAssessment.BEHAVIOR_DIFFERENT, burstDeviation, burstConfidence,
                baseline.State, false, true, burstReasons, rows);
        }

        if (baseline.State is not (LearningState.READY or LearningState.PROVISIONAL) && baseline.KeyboardWindows < MinimumFeatureSamples && baseline.MouseWindows < MinimumFeatureSamples)
            return Inconclusive(at, baseline.State, "PROFILE_NOT_READY", rows);
        if (!double.IsFinite(quality) || (quality < MinimumQuality && !(hasRate && typingRate >= 280.0)))
            return Inconclusive(at, baseline.State, "SENSOR_QUALITY_LOW", rows, notify: true);

        var keyboard = rows.Where(x => x.Feature.StartsWith("typing.", StringComparison.Ordinal)).ToArray();
        var mouse = rows.Where(x => x.Feature.StartsWith("mouse.", StringComparison.Ordinal)).ToArray();
        if (keyboard.Length < 2 && mouse.Length < 2)
            return Inconclusive(at, baseline.State, "INSUFFICIENT_MODALITY_COVERAGE", rows);

        // Evaluate available modalities without diluting strong single-modality spikes.
        double? keyboardScore = keyboard.Length >= 2 ? keyboard.Average(x => x.DeviationIndex) : null;
        double? mouseScore = mouse.Length >= 2 ? mouse.Average(x => x.DeviationIndex) : null;
        var deviation = (keyboardScore, mouseScore) switch
        {
            ({ } kb, { } ms) => Math.Max((kb + ms) / 2.0, Math.Max(kb, ms) * 0.85),
            ({ } kb, null) => kb,
            (null, { } ms) => ms,
            _ => 0.0
        };
        var featureCoverage = (keyboard.Length >= 2 ? Math.Min(1.0, keyboard.Length / (double)ExpectedKeyboardFeatures) : 0.0)
            + (mouse.Length >= 2 ? Math.Min(1.0, mouse.Length / (double)ExpectedMouseFeatures) : 0.0);
        if (keyboardScore.HasValue && mouseScore.HasValue) featureCoverage *= 0.5;
        var maturity = rows.Count == 0 ? 0.0 : Math.Min(1.0, rows.Min(x => baseline.Features[x.Feature].Count) / (double)SamplesForFullMaturity);
        var confidence = Math.Clamp(quality * Math.Clamp(featureCoverage, 0.5, 1.0) * Math.Max(maturity, 0.65), 0.0, 1.0);
        var reasons = new List<string>();
        if (keyboardScore > 0) reasons.Add("KEYBOARD_DYNAMICS_OUTSIDE_BASELINE");
        if (mouseScore > 0) reasons.Add("MOUSE_DYNAMICS_OUTSIDE_BASELINE");
        if (confidence < 0.55) reasons.Add("PROFILE_OR_SENSOR_CONFIDENCE_LOW");

        var assessment = confidence < 0.55 ? OperatorAssessment.INCONCLUSIVE
            : deviation > AlertThreshold ? OperatorAssessment.BEHAVIOR_DIFFERENT
            : OperatorAssessment.OWNER_CONSISTENT;
        if (assessment == OperatorAssessment.BEHAVIOR_DIFFERENT) reasons.Insert(0, "BEHAVIOR_DIVERGENCE_OVER_60");
        if (reasons.Count == 0) reasons.Add("BEHAVIOR_WITHIN_OWNER_BASELINE");
        return new(at, assessment, deviation, confidence, baseline.State, false,
            deviation > AlertThreshold || (confidence < 0.55 && assessment == OperatorAssessment.INCONCLUSIVE), reasons, rows);
    }

    private static BehaviorAssessment Inconclusive(DateTimeOffset at, LearningState state, string reason, IReadOnlyList<FeatureDeviation>? rows = null, bool notify = false)
        => new(at, OperatorAssessment.INCONCLUSIVE, null, 0, state, false, notify, [reason], rows ?? []);
}
