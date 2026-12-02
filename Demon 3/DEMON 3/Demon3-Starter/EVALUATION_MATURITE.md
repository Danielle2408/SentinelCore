# Évaluation de maturité — Démon 3

État du code évalué le 29 novembre 2026.

## Notes distinctes

- **Maturité de l’implémentation D3 dans SentinelCore : 75/100.** La note porte sur le transport, la fusion des faits, les rapports, le conseil Ollama borné et les garde-fous d’action. C’est une estimation de revue du code, pas un résultat de détection.
- **Exactitude décisionnelle d’Ollama : non établie.** Les essais synthétiques consignés dans `src/SentinelCore.Demon3.Core/AI/README.md` révèlent déjà des réponses trop affirmatives et des demandes de contexte manquées. Les 50 fixtures sont insuffisamment annotées pour calculer une précision, des faux positifs ou des faux négatifs fiables.
- **Équivalence fonctionnelle avec un EDR/SOAR mature : 32/100.** Le dossier ZIP donne maintenant un début de paquet d’investigation avec rapports apparentés, chronologie et manifeste d’empreintes. D3 sait aussi relier les signaux par corrélation, demander du contexte et produire une décision auditable. Il ne possède toujours ni télémétrie EDR complète, ni moteur de détection indépendant, ni investigation/remédiation automatique, ni quarantaine ou isolement d’appareil.

## Améliorations appliquées

- Le verdict Ollama ne peut pas abaisser la sévérité d’un constat technique D2 au-delà de la réduction déjà permise par une vérification D1 récente, vivante et conforme. Le choix et l’autorisation de mesure restent cohérents avec ce plancher.
- Un état déterministe `UNKNOWN` dû à une dégradation de télémétrie ne peut pas devenir `LOW` ou `GUARDED` sur le seul texte du modèle. La décision garde le statut inconnu et sa réponse de repli.
- La réévaluation d’un signal D1 seul reste possible après réception d’un contexte utile; cela laisse à l’IA son rôle de raisonnement sur les cas ambigus sans lui permettre d’effacer un signal D2 fort.
- Ollama traite une seule affaire à la fois et huit affaires au maximum attendent en file. En surcharge, D3 consigne `AI_QUEUE_CAPACITY_REACHED`, conserve la décision déterministe et n’accumule pas un nombre illimité d’inférences.
- Une annulation pendant l’attente d’un créneau IA libère désormais l’état d’affaire et ne bloque pas les analyses futures.
- Les signaux D1 sur une consommation CPU/mémoire inhabituelle par rapport à l’application sont intégrés aux faits bornés présentés à l’IA.
- Un rapport de sécurité peut être exporté depuis le Centre sous forme de dossier ZIP : décision, signaux, chronologie des événements de même forme sur sept jours, PDF et manifeste SHA-256. Les rapprochements par forme de signal restent des pistes d’investigation et ne prouvent pas que les événements ont la même cause.

## Comparaison de rôle

Microsoft Defender Antivirus demeure le moteur de protection local. Defender for Endpoint expose des actions comme l’isolation d’un appareil, la collecte d’un paquet d’investigation et l’investigation automatisée; Wazuh documente entre autres la collecte de journaux, l’intégrité des fichiers, l’inventaire, la détection de vulnérabilités et la réponse active. Le nouveau ZIP de SentinelCore reprend une petite partie du flux de remise d’un dossier à un analyste, mais il ne collecte pas ces données supplémentaires et n’exécute pas ces réponses. D3 apporte une couche locale de corrélation des habitudes humaines D1 et des événements techniques D2, avec rapports et consultation Ollama. Son avantage visé est ce contexte combiné; son gain par rapport à Defender seul n’a pas encore été mesuré sur un corpus indépendant. La comparaison et ses sources sont dans [COMPARAISON_ETAT_SECURITE.md](../../../COMPARAISON_ETAT_SECURITE.md).

Ollama utilise l’API de chat locale et une sortie structurée. Le JSON contraint la forme des champs, pas la justesse du raisonnement; l’avis de confiance du modèle n’est donc pas un score calibré. D3 ne transforme jamais un brouillon ou une commande IA en action. [API Ollama](https://docs.ollama.com/api/chat), [sorties structurées](https://docs.ollama.com/capabilities/structured-outputs).

## Prochaines améliorations pour réduire l’écart

1. **Cycle de vie d’incident** : regrouper dans un dossier stable les signaux D1/D2 liés par des identifiants de processus, empreintes de fichiers et fenêtre temporelle; proposer les états ouvert, pris en charge, résolu et réouvert. Le rapprochement ne doit pas reposer seulement sur un nom de règle, et le modèle ne doit jamais fusionner les incidents.
2. **Collecte d’enquête Windows en lecture seule** : ajouter un collecteur explicitement autorisé pour les événements Defender et Windows pertinents, l’arbre parent/enfant, le hash du fichier et les connexions liées au processus. Chaque source doit avoir un indicateur de santé et les champs absents doivent apparaître comme une lacune, pas comme une preuve négative.
3. **Réponses réversibles graduelles** : formaliser une file de mesures avec préconditions, approbation, délai d’expiration, résultat observé et procédure d’annulation. Commencer par des actions Defender disponibles localement; ne pas inventer une API de quarantaine ou d’isolation si le produit Windows installé ne l’expose pas.
4. **Qualité mesurée** : annoter les scénarios avec la décision attendue, les preuves disponibles et l’action autorisée; mesurer faux positifs/négatifs, temps de détection, latence, disponibilité des sources et réussite des retours arrière. Comparer ensuite ces résultats à Defender avec le même corpus et les mêmes scénarios.

Les actions d’isolation, Live Response, paquets d’investigation et investigations automatiques de Defender for Endpoint dépendent de l’offre et de l’appareil intégré au service. Wazuh documente, de son côté, la collecte de journaux, l’intégrité des fichiers, l’inventaire, les vulnérabilités et une réponse active configurée. SentinelCore n’a pas ces quatre capacités d’enquête et de réponse complètes : les étapes ci-dessus sont donc un plan de développement, pas des fonctions déjà présentes. Voir [actions d’investigation Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/investigate-machines), [investigation et remédiation automatisées Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/automation-levels) et [capacités de l’agent Wazuh](https://documentation.wazuh.com/current/user-manual/agent/index.html).

## Vérification de cette évolution

La solution D3 et le Centre de contrôle ont été compilés en Release le 29 novembre 2026 avec 0 avertissement et 0 erreur. Les tests automatisés, l’inférence Ollama et les actions Defender n’ont pas été exécutés pendant cette évolution. La compilation ne mesure ni la justesse des avis IA ni les performances réelles. Le manifeste du dossier d’incident fournit des sommes SHA-256 pour vérifier les fichiers exportés; il ne signe pas le dossier et ne prouve pas son origine si l’archive est modifiée.
