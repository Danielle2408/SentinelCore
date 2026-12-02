using System.Globalization;
using System.Text;
using SentinelCore.Demon3.Core.AI;
using SentinelCore.Demon3.Core.Decision;

namespace SentinelCore.Demon3.Core.Reports;

/// <summary>
/// Creates a small self-contained PDF without introducing another runtime dependency.
/// The only image format accepted is a bounded JPEG supplied by the report store.
/// </summary>
public static class RiskReportPdfWriter
{
    private const int MaximumLines = 10_000;
    private const int LinesPerPage = 38;
    private const int MaximumTextLength = 2_000;

    public static byte[] Create(RiskReport report, byte[]? visualEvidence)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (visualEvidence is { Length: > 10 * 1024 * 1024 }) visualEvidence = null;
        var image = visualEvidence is { Length: > 3 } ? JpegInfo.TryRead(visualEvidence) : null;
        var lines = BuildLines(report, image is not null);
        if (lines.Count > MaximumLines) lines = lines.Take(MaximumLines).Append("Contenu tronqué : limite du rapport atteinte.").ToList();
        var chunks = lines.Chunk(LinesPerPage).ToArray();
        var textPages = chunks.Select((chunk, index) => BuildTextPage(
            index == 0 ? chunk : ["## SUITE DU RAPPORT", .. chunk], index + 1, chunks.Length)).ToList();
        if (textPages.Count == 0) textPages.Add(BuildTextPage(["Rapport vide."]));
        var pages = textPages.Select(x => new PdfPage(x, null)).ToList();
        if (image is not null) pages.Add(new PdfPage(BuildImagePage(), image));
        return WritePdf(pages);
    }

    /// <summary>Creates a French, text-only PDF for activity or removable-media reports.</summary>
    public static byte[] CreateSimple(string title, string metadata, string summary, IEnumerable<string> details)
    {
        var lines = new List<string>
        {
            "# RAPPORT SENTINELCORE",
            FrenchNarrativePolicy.KeepFrench(title, "Rapport de surveillance"),
            FrenchNarrativePolicy.KeepFrench(metadata, "Renseignements complémentaires non disponibles en français."),
            "",
            "## SYNTHÈSE",
            FrenchNarrativePolicy.KeepFrench(summary, "Résumé non disponible en français."),
            "",
            "## DÉTAILS"
        };
        lines.AddRange(details.Take(300).Select(item => "- " + FrenchNarrativePolicy.KeepFrench(item,
            "Détail non disponible en français.")));
        var chunks = lines.SelectMany(WrapLine).Take(MaximumLines).Chunk(LinesPerPage).ToArray();
        var pages = chunks.Select((chunk, index) => new PdfPage(BuildTextPage(
            index == 0 ? chunk : ["## SUITE DU RAPPORT", .. chunk], index + 1, chunks.Length), null)).ToList();
        return WritePdf(pages.Count == 0 ? [new PdfPage(BuildTextPage(["Aucun detail disponible."]), null)] : pages);
    }

    private static List<string> BuildLines(RiskReport report, bool hasImage)
    {
        var meta = ExtractIncidentMetadata(report);
        var lines = new List<string>
        {
            "# RAPPORT D’ANALYSE DE SÉCURITÉ",
            $"Date : {report.CreatedAtUtc.ToLocalTime():dd/MM/yyyy HH:mm:ss} (heure locale)",
            "",
            "## 1. SYNTHÈSE",
            $"Niveau de criticité : {FrenchRisk(report.Decision.Risk.ToString())}",
            $"Processus suspect(s) : {meta.SuspectProcesses}",
            $"Heure de lancement observée : {meta.LaunchedAtLocal} (heure locale)",
            $"Profil opérateur concerné : {meta.ProfileId}",
            PlainLanguageSummary(report),
            FrenchNarrativePolicy.KeepFrench(report.Decision.Explanation,
                "La décision repose sur les constats techniques et comportementaux consolidés ci-dessous."),
            "",
            "## 2. CONSTATS OBSERVÉS",
            report.Signals.Count == 0 ? "Aucun événement n’est rattaché à cet incident." :
                "Indicateurs remontés par les capteurs SentinelCore (D1/D2) :"
        };
        if (!string.IsNullOrWhiteSpace(meta.ParentProcesses))
            lines.Insert(8, $"Processus parent(s) : {meta.ParentProcesses}");
        foreach (var signal in report.Signals.Take(100)) lines.Add("- " + ExplainSignal(signal));
        lines.AddRange([
            "",
            "## 3. DÉCISION ET ACTION",
            FrenchDecision(report.Decision.Decision.ToString()),
            DescribeAction(report),
            $"Action proposée : {FrenchAction(report.Decision.ProposedAction.ToString())}",
            $"Accord du propriétaire requis : {(report.Decision.RequiresHumanApproval ? "oui" : "non")}",
            $"Preuve visuelle : {(hasImage ? "incluse en annexe" : "aucune preuve visuelle jointe")}",
            "",
            "## 4. ANALYSE AUTOMATIQUE"
        ]);

        if (report.ActionResult is { } action)
        {
            lines.Add(""); lines.Add("Résultat de l’action : " + FrenchActionStatus(action.Status.ToString()));
            lines.Add(FrenchNarrativePolicy.KeepFrench(action.Explanation,
                "Le détail de cette action n’est pas disponible en français."));
        }

        if (report.AiAdvice is { } advice)
        {
            var suggestion = advice.Advice is { } candidate && FrenchNarrativePolicy.IsFrenchAdvice(candidate) ? candidate : null;
            var languageRejected = advice.Advice is not null && suggestion is null;
            lines.Add(""); lines.Add("Avis : " + (languageRejected ? "texte écarté car il n’était pas entièrement en français" : FrenchAdvisorStatus(advice.Status.ToString())));
            lines.Add(suggestion is null
                ? "Analyse IA indisponible ou non exploitable. Le verdict s'appuie sur le moteur de règles déterministe de SentinelCore."
                : "Synthèse issue du moteur d'analyse locale (IA), consolidée avec les règles de décision ci-dessus.");
            if (report.Decision.ReasonCodes.Contains("AI_RISK_CAPPED_WITHOUT_STRONG_TECHNICAL_FINDING", StringComparer.Ordinal))
                lines.Add("La criticité suggérée par l'analyse automatique a été ramenée au seuil technique faute d'indicateur D2 critique.");
            if (advice.DurationMilliseconds is { } duration && double.IsFinite(duration))
                lines.Add($"Durée de l’analyse : {duration.ToString("F0", CultureInfo.InvariantCulture)} ms");
            if (suggestion is not null)
            {
                lines.Add($"Criticité estimée : {FrenchRisk(suggestion.RiskBand.ToString())}.");
                lines.Add($"Indice de confiance du modèle : {suggestion.Confidence:P0}.");
                lines.Add("Mesure suggérée : " + FrenchAdviceMeasure(suggestion.SuggestedMeasure.ToString()) + ".");
                lines.Add("Analyse : " + FrenchNarrativePolicy.KeepFrench(suggestion.Assessment,
                    "Le texte de l’analyse n’a pas été retenu car il n’était pas entièrement en français."));
                if (!string.IsNullOrWhiteSpace(suggestion.Summary)) lines.Add("Résumé : " + FrenchNarrativePolicy.KeepFrench(suggestion.Summary,
                    "Résumé écarté : texte non entièrement en français."));
                AddAiList(lines, "Faits retenus", suggestion.KeyFindings);
                AddAiList(lines, "Explications bénignes possibles", suggestion.BenignExplanations);
                AddAiList(lines, "Hypothèses à vérifier", suggestion.ThreatHypotheses);
                AddAiList(lines, "Incertitudes", suggestion.Uncertainties);
                lines.Add("Justification : " + FrenchNarrativePolicy.KeepFrench(suggestion.Rationale,
                    "Justification écartée : texte non entièrement en français."));
                if (!string.IsNullOrWhiteSpace(suggestion.CapabilityGap))
                    lines.Add("Limite de capacité : " + FrenchNarrativePolicy.KeepFrench(suggestion.CapabilityGap,
                        "Description écartée : texte non entièrement en français."));
            }
        }
        if (report.Decision.EvidenceRefs.Count > 0 || !string.IsNullOrWhiteSpace(report.Decision.CorrelationId))
        {
            lines.Add(""); lines.Add("## ANNEXE — RÉFÉRENCES DE DIAGNOSTIC");
            lines.Add("Ces identifiants servent uniquement à retrouver les événements dans les journaux techniques.");
            if (!string.IsNullOrWhiteSpace(report.Decision.CorrelationId))
                lines.Add("Identifiant du dossier : " + Limit(report.Decision.CorrelationId, 96));
            if (report.Decision.EvidenceRefs.Count > 0)
                lines.Add(Limit(string.Join(", ", report.Decision.EvidenceRefs), 600));
        }
        return lines.SelectMany(WrapLine).Take(MaximumLines + 1).ToList();
    }

    internal static string PlainLanguageSummary(RiskReport report)
    {
        var hasTechnicalFinding = report.Signals.Any(x => x.SourceDaemon == "ThreatMonitor" && x.MessageType == "THREAT_FINDING");
        var hasTelemetryGap = report.Signals.Any(x => x.MessageType == "TELEMETRY_GAP");
        var hasBehaviorDeviation = report.Signals.Any(x => x.SourceDaemon == "HumanBehaviorMonitor" && x.MessageType == "BEHAVIOR_DEVIATION");
        var hasVisualMismatch = report.Signals.Any(x => x.MessageType == "VISUAL_IDENTITY_RESPONSE" && x.ReasonCode is "NO_PROFILE_OVER_CALIBRATED_THRESHOLD" or "SPOOF_SUSPECTED");
        var hasIdentityLock = report.Decision.ReasonCodes.Contains("IDENTITY_LOCK_TRIGGERED", StringComparer.Ordinal);
        var parts = new List<string>();
        if (hasTechnicalFinding)
            parts.Add("Le module technique D2 a relevé un indicateur d'activité suspecte ou malveillante nécessitant une réponse.");
        else if (hasTelemetryGap)
            parts.Add("Une interruption ou perte partielle de télémétrie D2 a été enregistrée ; la visibilité de surveillance est réduite sur cette séquence.");
        else
            parts.Add("Aucun indicateur technique de menace critique n'est enregistré dans ce dossier.");
        if (hasBehaviorDeviation)
            parts.Add("Le module comportemental D1 signale une rupture significative par rapport au profil de référence de l'opérateur.");
        if (hasVisualMismatch)
            parts.Add("La vérification biométrique faciale n'a validé aucun profil propriétaire autorisé.");
        if (hasIdentityLock)
            parts.Add("Doute élevé sur l'identité : verrouillage plein écran du poste déclenché avec demande de mot de passe maître ou de reconnaissance faciale.");
        if (report.Signals.Any(x => x.ReasonCode is "NO_RECENT_CONTEXT" or "D2_THREAT_CONTEXT_EMPTY"))
            parts.Add("Certains attributs de contexte n'étaient pas disponibles lors de la capture.");
        return string.Join(" ", parts);
    }

    internal static string DescribeAction(RiskReport report)
    {
        if (report.ActionResult is { } result)
        {
            if (result.Status == SentinelCore.Demon3.Core.Actions.ActionExecutionStatus.SIMULATED)
                return "Aucune action réelle n’a été exécutée : le résultat indique une simulation.";
            if (result.Status == SentinelCore.Demon3.Core.Actions.ActionExecutionStatus.NOT_REQUIRED)
                return "Aucune action système n’était nécessaire selon la décision prise.";
            if (result.Status == SentinelCore.Demon3.Core.Actions.ActionExecutionStatus.BLOCKED_POLICY)
                return "L’action n’a pas été exécutée car la politique ou une autorisation l’a bloquée.";
            if (result.Status == SentinelCore.Demon3.Core.Actions.ActionExecutionStatus.FAILED)
                return "L’action a échoué; aucune exécution réussie n’est confirmée.";
            if (result.Status == SentinelCore.Demon3.Core.Actions.ActionExecutionStatus.DUPLICATE)
                return "L’action n’a pas été relancée car une exécution liée à ce dossier existe déjà.";
            return "Action terminée : " + FrenchNarrativePolicy.KeepFrench(result.Explanation,
                "Le détail de l’action n’est pas disponible en français.");
        }

        return report.Decision.ProposedAction switch
        {
            ProposedAction.NONE => "Aucune action système n’était prévue. Le rapport consigne une observation ou une demande de vérification.",
            ProposedAction.RUN_DEFENDER_SCAN => "Une analyse Microsoft Defender est proposée, mais aucun résultat d’exécution n’est joint. Elle exige une autorisation explicite.",
            ProposedAction.REQUEST_D1_VISUAL_CHECK => "Une vérification d’identité par le démon 1 est proposée. Elle ne lance pas d’analyse antivirus et ne modifie pas l’ordinateur.",
            ProposedAction.REQUEST_D1_SESSION_CONTEXT => "Une demande de contexte au démon 1 est proposée. Elle ne lance pas d’analyse antivirus et ne modifie pas l’ordinateur.",
            ProposedAction.ISOLATE_FILE_REVIEW => "Une étude de confinement est proposée; ce rapport n’indique aucune mise en quarantaine.",
            _ => "Aucun résultat d’exécution n’est joint à ce rapport."
        };
    }

    internal sealed record IncidentMetadata(string SuspectProcesses, string? ParentProcesses, string LaunchedAtLocal, string ProfileId);

    internal static IncidentMetadata ExtractIncidentMetadata(RiskReport report)
    {
        var allFacts = report.Signals.SelectMany(s => s.AiFacts ?? []).ToArray();
        string? FindFact(string key)
            => allFacts.FirstOrDefault(f => f.StartsWith(key + "=", StringComparison.Ordinal))?[(key.Length + 1)..];

        var suspectProcesses = FindFact("suspectProcesses");
        if (string.IsNullOrWhiteSpace(suspectProcesses))
        {
            var fgApp = FindFact("foregroundApp");
            suspectProcesses = string.IsNullOrWhiteSpace(fgApp)
                ? "Non remonté par les capteurs"
                : $"{fgApp} (application active observée)";
        }
        var parentProcesses = FindFact("parentProcesses");
        var launchedAtUtcText = FindFact("launchedAtUtc");
        var launchedAt = DateTimeOffset.TryParse(launchedAtUtcText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedLaunch)
            ? parsedLaunch
            : report.Signals.OrderBy(s => s.ObservedAtUtc).Select(s => (DateTimeOffset?)s.ObservedAtUtc).FirstOrDefault() ?? report.CreatedAtUtc;
        var profileId = FindFact("profileId") ?? "Session Windows locale (profil D1 non précisé)";
        return new(suspectProcesses, parentProcesses, launchedAt.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss", CultureInfo.InvariantCulture), profileId);
    }

    internal static string ExplainSignal(DecisionEvidence signal)
    {
        var reason = signal.ReasonCode switch
        {
            "defender_malware_detection" => "Microsoft Defender a détecté un logiciel malveillant ou potentiellement indésirable.",
            "defender_protection_disabled" => "Désactivation ou altération d'une protection Windows Defender détectée.",
            "defender_web_protection_blocked" => "Connexion réseau suspecte bloquée par Microsoft Defender.",
            "powershell_script_indicators" => "Indicateurs sensibles détectés dans un script PowerShell.",
            "download_chain" => "Chaîne de téléchargement suivie d'une exécution et d'une activité suspecte.",
            "script_child" => "Lancement d'un interpréteur de script depuis un processus parent inhabituel.",
            "drop_then_persistence" => "Activité de processus suivie d'une modification de persistance.",
            "file_burst" => "Modification massive de fichiers par un processus dans une fenêtre courte.",
            "network_corroboration" => "Connexion réseau corrélée à une activité inhabituelle de processus ou script.",
            "repeated_dns" => "Requêtes DNS répétées d'un processus vers un même domaine.",
            "sensitive_process_access" => "Accès détecté vers un processus système sensible.",
            "TELEMETRY_GAP" => "Rupture ou perte partielle du flux de télémétrie sur un capteur.",
            "D2_THREAT_CONTEXT_EMPTY" => "Contexte technique complémentaire indisponible auprès de D2.",
            "NO_RECENT_CONTEXT" => "Aucun contexte récent de session disponible auprès de D1.",
            "APPLICATION_AND_HOUR_SEEN_IN_PROFILE" => "Application et plage horaire conformes au profil comportemental appris.",
            "D1_BEHAVIOR_DEVIATION_CORROBORATES_CASE" => "Écart comportemental significatif corrélé à l'alerte technique.",
            "TYPING_BURST_ULTRA_FAST" => "Frappe clavier ultra rapide détectée au-delà du seuil normal.",
            "BEHAVIOR_DIFFERENT" or "BEHAVIOR_DIVERGENCE_OVER_60" => "Comportement clavier/souris incompatible avec le profil habituel du propriétaire.",
            "SYNTHETIC_INPUT_DETECTED" => "Entrées clavier/souris injectées ou automatisées détectées sur le poste.",
            "DIVERGENCE_OVER_60" => "Indice de divergence comportementale supérieur au seuil d'alerte.",
            "NO_PROFILE_OVER_CALIBRATED_THRESHOLD" => "Échec de correspondance biométrique : aucun visage propriétaire reconnu.",
            "SPOOF_SUSPECTED" => "Anomalie de vivacité faciale détectée (tentative d'usurpation possible).",
            "FACE_NOT_DETECTED" => "Aucun visage exploitable capturé lors de la vérification.",
            _ => "Signal technique ou comportemental transmis pour corrélation (voir annexe)."
        };
        var details = new List<string> { $"horodatage {signal.ObservedAtUtc.ToLocalTime():HH:mm:ss}" };
        var facts = signal.AiFacts ?? [];
        var proc = facts.FirstOrDefault(f => f.StartsWith("suspectProcesses=", StringComparison.Ordinal))?["suspectProcesses=".Length..];
        if (!string.IsNullOrWhiteSpace(proc)) details.Add("processus : " + proc);
        var prof = facts.FirstOrDefault(f => f.StartsWith("profileId=", StringComparison.Ordinal))?["profileId=".Length..];
        if (!string.IsNullOrWhiteSpace(prof)) details.Add("profil : " + prof);
        return $"{FrenchDaemon(signal.SourceDaemon)} · {FrenchSeverity(signal.Severity)} · {reason} ({string.Join(" ; ", details)})";
    }

    internal static string FrenchRisk(string value) => value.ToUpperInvariant() switch
    {
        "LOW" => "Faible", "GUARDED" => "Vigilance", "ELEVATED" => "Important", "HIGH" => "Élevé",
        "CRITICAL" => "Critique", "UNKNOWN" or "UNCERTAIN" => "Indéterminé", _ => "Indéterminé"
    };
    internal static string FrenchDecision(string value) => value.ToUpperInvariant() switch
    {
        "ALLOW" => "Activité autorisée selon les règles", "BLOCK" => "Activité bloquée selon les règles", "QUARANTINE" => "Mise en quarantaine demandée", "ALERT" => "Alerte transmise",
        "SAFE_DEGRADED" => "Surveillance prudente : données insuffisantes", "REQUIRE_APPROVAL" or "REQUIRE_OWNER_CONFIRMATION" => "Confirmation du propriétaire demandée",
        "REQUEST_CONTEXT" => "Contexte complémentaire demandé", "RUN_BOUNDED_SCAN" => "Analyse Microsoft Defender proposée sous conditions",
        "CONTAINMENT_REVIEW" => "Étude de confinement demandée", "CAPABILITY_GAP" => "Capacité de protection indisponible",
        "MONITOR" => "Surveillance maintenue; aucune action système", _ => "Décision de surveillance"
    };
    internal static string FrenchAction(string value) => value.ToUpperInvariant() switch
    {
        "NONE" => "Aucune action", "ALERT" => "Transmettre une alerte", "BLOCK_PROCESS" => "Bloquer le processus",
        "QUARANTINE_FILE" => "Mettre le fichier en quarantaine", "RUN_DEFENDER_SCAN" => "Analyse rapide Microsoft Defender",
        "REQUEST_D1_VISUAL_CHECK" => "Vérification d’identité par le démon 1", "REQUEST_D1_SESSION_CONTEXT" => "Demande de contexte au démon 1",
        "ISOLATE_FILE_REVIEW" => "Étude de confinement du fichier", "ISOLATE_NETWORK" => "Isoler l’ordinateur du réseau", _ => "Action non répertoriée"
    };
    internal static string FrenchAdviceMeasure(string value) => value.ToUpperInvariant() switch
    {
        "CONTINUE_MONITORING" => "poursuivre la surveillance", "RUN_DEFENDER_QUICK_SCAN" => "proposer une analyse rapide Microsoft Defender",
        "REQUEST_D1_CONTEXT" => "demander du contexte au démon 1", "REQUEST_OWNER_CONFIRMATION" => "demander l’accord du propriétaire",
        "CONTAINMENT_REVIEW" => "proposer une étude de confinement", "CAPABILITY_GAP" => "signaler une capacité manquante",
        "NO_RECOMMENDATION" => "ne proposer aucune mesure", _ => "aucune mesure exploitable"
    };
    internal static string FrenchDaemon(string value) => value switch
    {
        "HumanBehaviorMonitor" => "Démon 1", "ThreatMonitor" => "Démon 2", "RiskResponseGuard" => "Démon 3", _ => "Surveillance SentinelCore"
    };
    internal static string FrenchSeverity(string value) => value.ToUpperInvariant() switch
    {
        "INFO" or "LOW" => "Faible", "MEDIUM" => "Modérée", "HIGH" => "Élevée", "CRITICAL" => "Critique", _ => "Inconnue"
    };

    internal static string FrenchActionStatus(string value) => value.ToUpperInvariant() switch
    {
        "COMPLETED" => "terminée", "SIMULATED" => "simulée", "NOT_REQUIRED" => "non nécessaire",
        "BLOCKED_POLICY" => "bloquée par la politique", "FAILED" => "en échec", "DUPLICATE" => "déjà exécutée",
        _ => "état indéterminé"
    };

    internal static string FrenchAdvisorStatus(string value) => value.ToUpperInvariant() switch
    {
        "ADVISED" => "analyse reçue", "UNAVAILABLE" => "analyse indisponible", "INVALID_INPUT" => "données rejetées",
        "INVALID_RESPONSE" => "réponse rejetée", _ => "état indéterminé"
    };

    private static void AddAiList(List<string> lines, string title, IReadOnlyList<string> items)
    {
        if (items.Count == 0) return;
        lines.Add(title + " :");
        foreach (var item in items.Take(8)) lines.Add("- " + FrenchNarrativePolicy.KeepFrench(item,
            "Élément écarté : texte non entièrement en français."));
    }

    private static string Limit(string? value, int maximum = MaximumTextLength)
    {
        if (string.IsNullOrWhiteSpace(value)) return "non précisé";
        var normalized = value.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return normalized.Length <= maximum ? normalized : normalized[..maximum] + "…";
    }

    private static IEnumerable<string> WrapLine(string line)
    {
        const int max = 102;
        if (string.IsNullOrWhiteSpace(line))
        {
            yield return string.Empty;
            yield break;
        }
        var text = Limit(line);
        while (text.Length > max)
        {
            var cut = text.LastIndexOf(' ', max, max);
            if (cut <= 0) cut = max;
            yield return text[..cut];
            text = text[cut..].TrimStart();
        }
        yield return text;
    }

    private static byte[] BuildTextPage(IReadOnlyList<string> lines, int pageNumber = 1, int pageCount = 1)
    {
        var builder = new StringBuilder("q\n0.08 0.18 0.32 rg\n0 744 612 48 re f\nQ\n");
        builder.Append("BT\n/F2 14 Tf\n1 1 1 rg\n54 760 Td\n(SENTINELCORE - RAPPORT DE SÉCURITÉ) Tj\nET\n");
        var y = 714;
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line)) { y -= 7; continue; }
            var heading = line.StartsWith("## ", StringComparison.Ordinal);
            var title = line.StartsWith("# ", StringComparison.Ordinal);
            var text = heading || title ? line[(heading ? 3 : 2)..] : line;
            if (heading || title)
            {
                y -= 3;
                builder.Append("BT\n/F2 ").Append(title ? "14" : "11").Append(" Tf\n")
                    .Append(title ? "0.08 0.18 0.32 rg\n" : "0.10 0.34 0.52 rg\n")
                    .Append("54 ").Append(y.ToString(CultureInfo.InvariantCulture)).Append(" Td\n(")
                    .Append(EscapePdfText(text)).Append(") Tj\nET\n");
                y -= title ? 20 : 17;
            }
            else
            {
                builder.Append("BT\n/F1 10 Tf\n0 0 0 rg\n54 ").Append(y.ToString(CultureInfo.InvariantCulture))
                    .Append(" Td\n(").Append(EscapePdfText(text)).Append(") Tj\nET\n");
                y -= 13;
            }
        }
        builder.Append("BT\n/F1 8 Tf\n0.35 0.35 0.35 rg\n54 28 Td\n(Page ")
            .Append(pageNumber.ToString(CultureInfo.InvariantCulture)).Append(" sur ")
            .Append(pageCount.ToString(CultureInfo.InvariantCulture)).Append(" - Rapport de surveillance SentinelCore) Tj\nET\n");
        return Encoding.Latin1.GetBytes(builder.ToString());
    }

    private static byte[] BuildImagePage()
    {
        const string content = "BT\n/F1 10 Tf\n54 750 Td\n(Preuve visuelle associee a la verification d'identite) Tj\nET\nq\n460 0 0 345 67 350 cm\n/Im0 Do\nQ\n";
        return Encoding.Latin1.GetBytes(content);
    }

    private static string EscapePdfText(string value)
    {
        var result = new StringBuilder(Math.Min(value.Length, 512));
        foreach (var c in value.Normalize(NormalizationForm.FormC))
        {
            var safe = c switch { '’' or '‘' => '\'', '–' or '—' => '-', '…' => '.', _ => c };
            if (safe > 255) safe = '?';
            if (safe is '\\' or '(' or ')') result.Append('\\');
            if (safe >= ' ') result.Append(safe);
            if (result.Length >= 480) break;
        }
        return result.ToString();
    }

    private static byte[] WritePdf(IReadOnlyList<PdfPage> pages)
    {
        var objects = new List<byte[]?> { null };
        int AddObject(byte[] data) { objects.Add(data); return objects.Count - 1; }
        var catalogId = AddObject([]);
        var pagesId = AddObject([]);
        var fontId = AddObject(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
        var boldFontId = AddObject(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
        var imageId = pages.Select(x => x.Image).FirstOrDefault(x => x is not null) is { } visual
            ? AddObject(CreateImageObject(visual)) : 0;

        var pageIds = new List<int>();
        foreach (var page in pages)
        {
            var pageId = AddObject([]);
            var contentId = AddObject(CreateStreamObject(page.Content));
            var resources = imageId == 0
                ? $"/Font << /F1 {fontId} 0 R /F2 {boldFontId} 0 R >>"
                : $"/Font << /F1 {fontId} 0 R /F2 {boldFontId} 0 R >> /XObject << /Im0 {imageId} 0 R >>";
            objects[pageId] = Ascii($"<< /Type /Page /Parent {pagesId} 0 R /MediaBox [0 0 612 792] /Resources << {resources} >> /Contents {contentId} 0 R >>");
            pageIds.Add(pageId);
        }

        objects[pagesId] = Ascii($"<< /Type /Pages /Kids [{string.Join(' ', pageIds.Select(id => $"{id} 0 R"))}] /Count {pageIds.Count} >>");
        objects[catalogId] = Ascii($"<< /Type /Catalog /Pages {pagesId} 0 R >>");

        using var output = new MemoryStream();
        WriteAscii(output, "%PDF-1.4\n% SentinelCore - rapport\n");
        var offsets = new long[objects.Count];
        for (var id = 1; id < objects.Count; id++)
        {
            offsets[id] = output.Position;
            WriteAscii(output, $"{id} 0 obj\n");
            output.Write(objects[id] ?? throw new InvalidOperationException("PDF object was not initialized."));
            WriteAscii(output, "\nendobj\n");
        }

        var xrefOffset = output.Position;
        WriteAscii(output, $"xref\n0 {objects.Count}\n0000000000 65535 f \n");
        for (var id = 1; id < offsets.Length; id++)
            WriteAscii(output, offsets[id].ToString("D10", CultureInfo.InvariantCulture) + " 00000 n \n");
        WriteAscii(output, $"trailer\n<< /Size {objects.Count} /Root {catalogId} 0 R >>\nstartxref\n{xrefOffset.ToString(CultureInfo.InvariantCulture)}\n%%EOF\n");
        return output.ToArray();
    }

    private static byte[] CreateImageObject(JpegInfo image)
    {
        var header = Ascii($"<< /Type /XObject /Subtype /Image /Width {image.Width} /Height {image.Height} /ColorSpace {(image.Components == 1 ? "/DeviceGray" : "/DeviceRGB")} /BitsPerComponent 8 /Filter /DCTDecode /Length {image.Bytes.Length} >>\nstream\n");
        var footer = Ascii("\nendstream");
        var result = new byte[header.Length + image.Bytes.Length + footer.Length];
        Buffer.BlockCopy(header, 0, result, 0, header.Length);
        Buffer.BlockCopy(image.Bytes, 0, result, header.Length, image.Bytes.Length);
        Buffer.BlockCopy(footer, 0, result, header.Length + image.Bytes.Length, footer.Length);
        return result;
    }

    private static byte[] CreateStreamObject(byte[] stream)
    {
        var header = Ascii($"<< /Length {stream.Length} >>\nstream\n");
        var footer = Ascii("\nendstream");
        var result = new byte[header.Length + stream.Length + footer.Length];
        Buffer.BlockCopy(header, 0, result, 0, header.Length);
        Buffer.BlockCopy(stream, 0, result, header.Length, stream.Length);
        Buffer.BlockCopy(footer, 0, result, header.Length + stream.Length, footer.Length);
        return result;
    }

    private static byte[] Ascii(string value) => Encoding.ASCII.GetBytes(value);
    private static void WriteAscii(Stream output, string value) => output.Write(Ascii(value));

    private sealed record PdfPage(byte[] Content, JpegInfo? Image);

    private sealed record JpegInfo(byte[] Bytes, int Width, int Height, int Components)
    {
        private static readonly HashSet<byte> StartOfFrameMarkers = [
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF];

        public static JpegInfo? TryRead(byte[] bytes)
        {
            if (bytes.Length is < 8 or > 10 * 1024 * 1024 || bytes[0] != 0xFF || bytes[1] != 0xD8) return null;
            var offset = 2;
            while (offset + 3 < bytes.Length)
            {
                if (bytes[offset++] != 0xFF) continue;
                while (offset < bytes.Length && bytes[offset] == 0xFF) offset++;
                if (offset >= bytes.Length) return null;
                var marker = bytes[offset++];
                if (marker is 0xD8 or 0xD9 or 0x01 or >= 0xD0 and <= 0xD7) continue;
                if (offset + 1 >= bytes.Length) return null;
                var segmentLength = (bytes[offset] << 8) | bytes[offset + 1];
                if (segmentLength < 2 || offset + segmentLength > bytes.Length) return null;
                if (StartOfFrameMarkers.Contains(marker))
                {
                    if (segmentLength < 8) return null;
                    var height = (bytes[offset + 3] << 8) | bytes[offset + 4];
                    var width = (bytes[offset + 5] << 8) | bytes[offset + 6];
                    var components = bytes[offset + 7];
                    return width > 0 && height > 0 && components is 1 or 3 ? new(bytes, width, height, components) : null;
                }
                offset += segmentLength;
            }
            return null;
        }
    }
}
