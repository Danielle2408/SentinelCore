# SentinelCore — plan itératif et journal d’audit

## Objectif de travail

Faire avancer SentinelCore par lots courts et observables. Après chaque lot : compiler, lancer les vérifications adaptées, observer les données réellement écrites et les échanges entre démons, noter les limites trouvées, corriger le plan avant de poursuivre. Ne pas annoncer de taux de protection sans mesure sur un jeu d’essais défini.

Les évolutions visées dans les rapports de conception sont : graphe causal des événements, santé et couverture des capteurs, contexte comportemental multi-profils, décisions expliquées par leurs preuves, rapports reliés aux sources, réponses limitées aux autorisations, Ollama consultatif et piste séparée pour les agents IA.

## Lot 1 — démarrage protégé en arrière-plan

### Changements réalisés

- L’option Windows démarre un superviseur caché; le Centre ne s’affiche pas au démarrage.
- Le superviseur lance D3, D2, D1 quand un profil propriétaire existe, et vérifie/lance Ollama sans télécharger de modèle.
- Les sorties des trois démons sont enregistrées sous `%LocalAppData%\SentinelCore\BackgroundProtection\supervisor.log`.
- D1 respecte sa temporisation d’inactivité; après une suspension normale, le superviseur attend une nouvelle activité clavier/souris avant de reprendre.
- L’arrêt du Centre peut signaler au superviseur d’arrêter les processus enfants.
- Aucune caméra n’est lancée au démarrage.
- La page du Centre récupère les accusés D2/D3 et les ajoute au journal local.
- Correction D2 : une alerte native hors fenêtre de corrélation conserve son événement comme preuve au lieu d’indexer une liste vide.

### Audit et preuves observées

- Compilation Release du Centre : réussie, 0 avertissement et 0 erreur.
- D1 : suite existante réussie; le collecteur a affiché `CAPTURE_ACTIVE` et le statut local a montré la collecte active.
- D2 : suite existante réussie, 19 groupes de vérification; les 50 scénarios de fixture ont réussi, avec le nouveau cas de date hors fenêtre.
- Exécution cachée réelle : D3 a annoncé `GUARD_PIPE_READY`; D2 a produit un `GUARD_DELIVERY_OK` puis des `GUARD_HEARTBEAT_ACK`; D1 et Ollama ont démarré. Des rapports D3 de session ont été écrits.
- Limite observée sur ce poste : D2 ne peut pas activer la journalisation PowerShell 4104 avec les droits/politiques actuels. Le système reste actif mais la couverture de cette source est dégradée.
- Le superviseur fonctionne après la connexion Windows de l’utilisateur. Il ne s’agit pas d’un service système avant connexion.

### Révision après audit

Le premier test a révélé une relance trop rapide du collecteur D1 après une sortie. Le superviseur a ensuite été modifié pour distinguer la suspension normale d’une erreur, attendre une nouvelle activité avant la reprise, et consigner les sorties des démons afin de vérifier les ACK. La première erreur D2 détectée concernait un événement Defender hors fenêtre; elle est couverte par un scénario de régression désormais réussi.

## Lot 2 — simulation bénigne du vrai parcours D2 → D3

### Changements réalisés

- Le Centre propose **Lancer une simulation bénigne** dans la page Activités D2/D3.
- Le bouton contacte un pipe local réservé au compte Windows courant. Le service D2 accepte seulement un type de requête et un identifiant de scénario prédéfinis; le client ne peut transmettre ni XML, ni commande, ni chemin arbitraire.
- D2 fabrique trois événements Sysmon fictifs (marqueur `synthetic=true`, chemin de démonstration et domaine `.invalid`) et les injecte dans la même file que ses sources Windows. Ils passent par normalisation, détection, SQLite, file de sortie durable, pipe D2→D3 et moteur de décision.
- D3 ne demande pas la caméra ou le contexte D1 pour une affaire synthétique. Toute mesure résultante est forcée en mode simulation. Le notifier Telegram refuse les rapports dont les signaux portent le marqueur synthétique.
- L’interface relit les historiques toutes les cinq secondes et affiche l’identifiant de corrélation, le passage constaté par D2 puis le rapport D3.

### Audit et preuves observées

- Compilation Release D2, D3 Core et Centre : 0 avertissement, 0 erreur.
- D2 : 19 groupes de vérification, 50 scénarios réussis; mesure de charge 256 événements, 1 rejet contrôlé, aucun événement perdu dans ce run.
- D3 : 68 tests réussis, dont un cas qui interdit l’envoi Telegram pour un signal synthétique à risque critique.
- Test d’intégration exécuté contre la pile en arrière-plan : D2 a accepté `90b15e21cafd4a4dbaf90fc9e2d961f7` et a enregistré 3 événements et 5 constats; D3 a produit des rapports corrélés `HIGH` avec 5 signaux synthétiques. Le rapport final de ce dossier contient `SimulationOnly=true` et l’action `RUN_DEFENDER_QUICK_SCAN` est consignée `SIMULATED` : aucun scan Defender réel n’a été lancé.
- D2 a acquitté les messages sur le pipe D3 durant le test. Ollama était actif avec `gemma3:1b`. D1 a démarré, puis sa collecte s’est suspendue après son délai d’inactivité; la caméra est restée désactivée.
- Vérification ultérieure après reconstruction : le scénario `8b693a6a7c664b1895b64a295c626c29` a de nouveau créé 3 événements et 6 constats D2. D3 a reçu les constats corrélés et a évalué le cas `HIGH` avec `SimulationOnly=true`.

### Révision après audit

Le premier contrôle du notifier montrait qu’un mauvais critère (le mode général de mesures) aurait pu bloquer aussi les alertes réelles. Il a été remplacé par la provenance des signaux : seuls les rapports contenant un signal marqué synthétique sont exclus de Telegram. Les 68 tests D3 ont confirmé que les alertes réelles restent éligibles et les rapports synthétiques ne sont pas mis en file.

Le scénario produit plusieurs constats corrélés, donc D3 conserve plusieurs mises à jour successives du même dossier. L’ouverture visuelle du Centre n’a pas été validée : l’outil a signalé une interaction utilisateur sur la fenêtre d’authentification. Aucun mot de passe n’a été saisi; le lancement du bouton demeure à vérifier par l’utilisateur ou dans une session sans interaction manuelle.

## Lot 3 — regrouper les activités par dossier corrélé

### Changements réalisés

- Les constats D2 partageant le même identifiant de corrélation apparaissent comme une seule ligne résumant le nombre de règles constatées.
- Les rapports D3 partageant une corrélation apparaissent comme une seule ligne, basée sur la décision la plus récente et indiquant le nombre de mises à jour du dossier.
- Les événements D2 affichent le `ProcessGuid` lorsqu’aucune corrélation explicite n’existe; les entrées synthétiques sont visuellement marquées `SIMULATION` / `TEST`.
- Les compteurs restent des nombres d’événements, de constats et de rapports enregistrés; seul l’affichage de la chronologie regroupe les dossiers.

### Audit

- Compilation Release du Centre après le regroupement : réussie, 0 avertissement et 0 erreur.
- La base réelle confirme que les scénarios intégrés génèrent plusieurs constats et rapports D3 sous une seule corrélation; le regroupement se fait en lecture, sans changer les données conservées.
- Limite : le clic UI reste non vérifié après l’interruption de contrôle sur l’authentification. La compilation et les données en base ne prouvent pas que le bouton est utilisable à l’écran; ne pas l’affirmer avant un test visuel.
- Le choix de corrélation D2 repose souvent sur l’identité du processus. Plusieurs séquences du même processus peuvent rester regroupées; une séparation temporelle/causale plus fine nécessite le prochain graphe d’événements.

### Révision après audit

Le regroupement réduit les répétitions évidentes dans la chronologie mais ne constitue pas encore un graphe causal. La preuve présente seulement une clé de corrélation et un résumé; elle ne décrit pas encore le lien entre téléchargement, démarrage de processus, script, réseau et décision. Le lot suivant doit enrichir la traçabilité des preuves, et distinguer couverture disponible, absente et non mesurée pour chaque capteur.

## Lot 4 — état observable des capteurs D2

### Changements réalisés

- Le pipe local de contrôle D2 expose `GET_HEALTH` avec les états de chaque source, les pertes, le dernier événement et la cause d’erreur éventuelle.
- La page Activités interroge ces états pendant son actualisation et distingue disponible, dégradé et indisponible. Elle précise que l’état déclaré par un journal ne garantit pas une couverture exhaustive.
- D2 inclut désormais l’état de configuration PowerShell 4104 dans la santé de la source. Une stratégie externe qui empêche son activation apparaît comme couverture dégradée, même si la surveillance du journal peut démarrer.
- Un test D2 vérifie que la raison `POWERSHELL_4104_UNAVAILABLE` remonte dans la santé.

### Audit et preuves

- Compilation Release D2 et Centre : réussie sans avertissements ni erreurs.
- Suite D2 : 20 groupes de vérification réussis, dont les 50 scénarios et le nouveau cas de santé PowerShell.
- Interrogation de l’endpoint local sur la pile active : `Sysmon=Unavailable`, `WindowsDefender=Available`, `PowerShell=Degraded`; la raison PowerShell était `POWERSHELL_4104_UNAVAILABLE ... UnauthorizedAccessException`.
- Le Centre ouvert par le propriétaire était l’exécutable installé sous `%LOCALAPPDATA%\Programs`, pas le binaire reconstruit du workspace. L’arbre d’accessibilité a montré l’écran d’ensemble et les boutons de navigation, mais l’automatisation n’a pas pu cliquer; son aperçu affichait le chat au lieu de la fenêtre. Le bouton de simulation n’a donc pas été validé visuellement.

### Révision après audit

La santé des capteurs est maintenant observable sans confondre « processus actif » et « source effectivement configurée ». L’état visuel de la page est compilé mais reste à valider dans le binaire lancé; avant d’annoncer cette fonction à l’écran, tester le workspace reconstruit dans une session où la fenêtre cible peut être contrôlée. Le prochain lot doit ajouter les références de preuve et le graphe temporel/causal, sans traiter une absence de télémétrie comme preuve d’innocuité.

## Lot 5 — dossier de preuves D2 → D3

### Changements réalisés

- La chronologie rassemble les événements D2, les règles qui les ont cités, les signaux de chaque démon présents dans le rapport D3, la décision, ses références et le résultat d’action disponible sous une seule ligne par corrélation.
- Les événements affichent l’heure, le type, le processus, son parent quand il est connu, la destination, l’identifiant source du journal et l’identifiant exact de la preuve conservée.
- Les rapports répétés du même dossier deviennent une mise à jour du dossier; l’infobulle contient la chaîne complète et l’action simulée ou réelle telle qu’enregistrée.
- La ligne distingue explicitement un ordre temporel d’une causalité prouvée. Les événements non liés à un constat/rapport restent consultables à part.

### Audit et preuves

- Compilation Release du Centre : réussie, 0 avertissement, 0 erreur.
- D2 : 20 groupes de tests réussis, dont les 50 scénarios et la vérification de l’état PowerShell 4104.
- Exécution après reconstruction : simulation `4589bfa26b3842e39fee7bafdb8e0269` acceptée par D2; le rapport D3 a le risque `HIGH`, `SimulationOnly=true`, 5 signaux et 3 références de décision. Le résultat est cohérent avec la mesure en mode simulation; aucune action Windows réelle n’a été demandée.
- Validation UI après ouverture du Centre par le propriétaire : navigation vers « Activités D2 / D3 » et actualisation réussies. L’écran installé lit 88 événements D2, 5 signalements et 100 rapports D3; il affiche toutefois `D3 listener : inconnu · D1 → D3 : inconnu · D2 → D3 : inconnu`.
- Écart identifié pendant cette validation : le Centre visible est l’exécutable installé sous `%LOCALAPPDATA%\Programs\SentinelCore`, tandis que la pile de protection contrôlée tourne depuis le workspace. Le journal du superviseur confirme `GUARD_PIPE_READY`, `GUARD_DELIVERY_OK` et des `GUARD_HEARTBEAT_ACK` répétés, mais l’écran ouvert ne les reflète pas. Sa chronologie montre encore des rapports D3 séparés au lieu du regroupement du lot 5. La validation confirme donc l’accès aux historiques, pas le nouveau rendu ni le statut du transport dans le binaire installé.
- Pour éviter cette confusion aux prochains tests, le pied de page du Centre affiche maintenant la version et l’horodatage de la bibliothèque effectivement chargée; son infobulle expose le chemin local de cette bibliothèque. Compilation Release après cette modification : 0 avertissement, 0 erreur. Le rendu de cette nouvelle indication attend l’authentification du build ouvert.
- Audit préparatoire D1 : l’interface et `LearningSettings` autorisent 1 à 8 profils, mais le superviseur choisit littéralement `PROFIL_1` pour la collecte cachée au démarrage. La réponse du broker sait lire un profil demandé par D3, mais la collecte cachée n’apprend qu’un profil à la fois. Le nombre de profils configuré ne prouve donc pas encore une classification fiable des utilisateurs partageant le même compte Windows.
- Une série visible de décisions `LOW / MONITOR` apparaît à intervalles d’environ 15 secondes dans les historiques lus. Cela semble coïncider avec la télémétrie D1 périodique, mais la cause n’est pas encore confirmée sur un build identifié. Au prochain audit D3, mesurer le volume par type de message et séparer clairement journal de session, instantané périodique et rapport de risque; ne pas supprimer les événements utiles à l’historique demandé.

### Révision après audit

Le regroupement par identifiant améliore la lecture dans le code reconstruit, mais n’est pas encore présent dans l’application installée ouverte. Les liens entre étapes restent une reconstruction à partir du même identifiant et de l’ordre; SentinelCore n’a pas encore un graphe causal explicite avec confiance par lien ou jonction parent/enfant vérifiée. Le contrôle UI a révélé une priorité avant le multi-profil : faire afficher au Centre installé les acquittements réels du superviseur, puis tester le build reconstruit dans l’interface. Ensuite, rapprocher les capacités D1 d’apprentissage multi-profils et les signaux de contexte attendus par D3, puis ajouter leur provenance au dossier.

## Prompt de travail révisé — lot suivant

> Continue SentinelCore par lots courts. Priorité immédiate : valider la publication exacte du Centre dans `artifacts/control-center-validation-20261125` après authentification, vérifier si son pied de page identifie bien le build et si `GUARD_PIPE_READY` / les ACKs apparaissent; ne pas utiliser une ancienne instance pour conclure. Si la publication actuelle échoue, comparer sa bibliothèque chargée au journal du superviseur et corriger le transport/status jusqu’à ce que le Centre distingue « processus vivant », « pipe prêt » et « ACK récent ». Ne ferme pas l’instance que le propriétaire utilise et ne saisis pas son mot de passe. Après cette validation, auditer le débit D3 : des décisions `LOW / MONITOR` ont été observées toutes les ~15 s; confirme la source, distingue les signaux de session des rapports de risque et préserve les activités/snapshots nécessaires sans noyer l’historique. Puis reprendre l’apprentissage multi-profils D1. Vérifie explicitement le décalage trouvé : `ProfileCount` accepte plusieurs profils et l’interface D1 permet d’en sélectionner un pour apprendre, mais `BackgroundProtectionHost.StartD1Collector` fixe actuellement la collecte cachée à `PROFIL_1`. Détermine comment l’utilisateur/profil actif est choisi au démarrage et comment un autre profil peut être appris sans mélanger les échantillons; ne devine jamais le profil à partir d’un compte Windows partagé. Relie le profil réellement sélectionné aux demandes D3, à l’identité visuelle, aux événements de contexte et aux rapports, avec une réponse UNKNOWN si aucun profil n’est établi. Ne transmettre à D3 ni texte saisi ni biométrie inutile; ne jamais laisser D1 annuler une preuve technique D2. Tester deux profils, données manquantes et capteur arrêté sans prétendre à une précision non mesurée. Préserver les simulations sans effet réel. Après chaque lot, comparer les résultats aux exigences et réécrire le prompt avant de continuer.

## Limites encore ouvertes

- Le lancement caché n’est pas un service Windows pré-session et ne surveille pas un PC avant l’ouverture de session.
- La disponibilité du canal PowerShell dépend de la stratégie/droits Windows; SentinelCore ne doit pas modifier silencieusement une politique imposée.
- La collecte visuelle n’est pas demandée au démarrage; elle reste un parcours séparé.
- Les tests de fixtures ne mesurent pas la précision face à des menaces réelles ni le taux de faux positifs d’un antivirus de production.
- Le scénario ajouté exerce un seul motif de chaîne d’événements; il ne prouve pas l’efficacité globale de détection.
- Le pipe de simulation n’est destiné qu’au compte Windows courant. Une future publication packagée devra préserver cette restriction.

## Point de contrôle — profils D1 mémorisés (25/11/2026)

### Travail effectué

- Le profil choisi dans l’interface D1 est enregistré et réutilisé par la collecte de fond du Centre.
- Le broker D1 utilise ce profil mémorisé lorsqu’une demande de contexte ne précise pas de profil.
- Une sélection inconnue ou hors de la plage configurée retombe sur `PROFIL_1`; aucun profil n’est déduit du compte Windows.
- Les réglages anciens sans identifiant de profil restent compatibles.

### Vérifications

- Tests D1 : réussite, y compris persistance du profil, compatibilité des anciens réglages, profils valides et rejet des identifiants invalides.
- Compilation Release du Centre : réussite, 0 avertissement et 0 erreur, dans un dossier de validation isolé.
- Le contrôle visuel du build exact n’est pas encore conclu; il nécessite l’authentification du propriétaire. Les anciennes fenêtres ne servent pas de preuve pour ce build.

### Nouveau prompt après ce point de contrôle

> Le correctif de sélection du profil D1 est compilé et testé. Ne le réimplémente pas. Étape suivante : comparer le binaire de validation exact avec le Centre visible après authentification, confirmer l’affichage du profil réellement repris et contrôler que D1 n’associe pas automatiquement un utilisateur lorsque plusieurs personnes partagent le même compte Windows. Puis mesurer la cadence et la provenance des rapports D3 répétés observés précédemment, sans supprimer l’historique de session. À chaque étape, consigner la preuve, les limites, et ajuster ce prompt avant de continuer.

## Point de contrôle — réduire les faux rapports de risque périodiques (25/11/2026)

### Constat mesuré

- La base locale D3 contenait des rapports espacés d’environ 15 secondes.
- Les derniers rapports inspectés avaient chacun une seule preuve `HumanBehaviorMonitor/USER_CONTEXT/LOW/APPLICATION_AND_HOUR_SEEN_IN_PROFILE`, avec une décision `LOW/MONITOR` et aucune action. Cela correspond au contexte appris habituel, pas à une menace détectée.
- Le code enregistrait jusque-là chaque message comme rapport de risque. Les activités de session sont déjà journalisées dans une base distincte.

### Changement

- `RiskReportStore.ShouldPersistDecision` écarte uniquement le cas strict d’un unique `USER_CONTEXT` D1 de faible niveau, reconnu comme application et heure habituelles, avec décision `LOW/MONITOR` sans action.
- D3 conserve l’événement dans le journal d’activité de session, mais ne crée plus un rapport de risque répétitif pour ce cas.
- Les signaux techniques D2, écarts/inconnus D1, exercices synthétiques, changements de niveau ou mesures proposées restent admissibles au rapport de risque.

### Vérification et limites

- Tests D3 : 69 réussis, 0 échec. Le test ajouté vérifie que le contexte habituel est filtré alors qu’un contexte incertain et une preuve technique sont conservés.
- Compilation Release intégrée du Centre après les changements D1+D3 : réussie, 0 avertissement, 0 erreur.
- Les tests valident la règle et son appel dans le chemin de traitement; la pile de fond encore active utilise son ancien binaire. Le nouveau comportement n’est donc pas encore prouvé sur la pile en exécution ni dans l’écran du build exact.
- Cette réduction concerne les rapports de risque seulement; le journal des activités reste la source de l’historique normal de session.

### Prompt révisé

> Le profil D1 mémorisé et le filtrage strict du contexte D1 habituel sont implémentés; les tests D1/D3 et la compilation intégrée sont réussis. Ne répète pas ces changements. Prochaine étape : publier le Centre/D3 à partir de `artifacts/center-d1d3-report-filter-bin`, faire authentifier et afficher exactement ce build par le propriétaire, puis vérifier la version chargée, la continuité D1/D2/D3 et que des activités `USER_CONTEXT` continuent d’alimenter le rapport de session sans produire un rapport de risque toutes les 15 secondes. Ensuite, auditer le déclenchement des rapports d’arrêt et la protection contre l’arrêt brutal, avec une simulation contrôlée qui n’éteint pas Windows. Garder toute alerte D2, incertitude D1 et évolution de décision dans l’historique de risque. Réviser le prompt après observation runtime; ne jamais considérer la compilation comme preuve que l’écran ou les démons en cours ont changé.

### Vérification runtime isolée — filtrage des rapports de routine

- Un test d’intégration Windows démarre le vrai `Demon3Host` avec un pipe nommé unique, un dépôt temporaire et les clients D1/D2 réels. Il publie les battements D1 et D2, puis un `USER_CONTEXT` habituel.
- Résultat : l’événement apparaît dans un instantané du journal d’activité de session et aucun rapport de risque n’est créé. Le test n’accède ni à la caméra ni aux actions système.
- Premier essai de ce test : D1 n’avait pas encore envoyé son battement périodique; D3 a donc correctement classé la santé comme dégradée et conservé un rapport `UNKNOWN`. Le test a été corrigé pour simuler explicitement l’état sain des deux démons; le comportement conservateur de D3 a été gardé.
- Suite D3 complète après ce test d’intégration : 70 réussis, 0 échec.

### Prompt révisé après preuve runtime

> Le filtre D3 est maintenant validé par un vrai pipe isolé : avec battements D1/D2 présents, `USER_CONTEXT` habituel reste visible dans le journal de session et ne crée aucun rapport de risque. La suite complète D3 compte 70 tests réussis; le Centre intégré compile sans avertissement. Le processus installé n’a pas été remplacé et aucune validation visuelle du nouveau binaire n’est acquise. Prochain contrôle : comparer le branchement réel `WindowsShutdownMonitor` du binaire D3 lancé par le Centre, la création automatique du rapport `STARTUP`, l’instantané `SHUTDOWN_REQUEST`, puis le rapport final à l’arrêt normal. Simuler l’arrêt de D3 dans un test isolé; ne pas éteindre la machine et ne pas toucher à la pile active. Vérifier aussi le cas d’arrêt brutal au redémarrage (rapport `INTERRUPTED_AFTER_RESTART`). Corriger seulement si le parcours réel diverge des tests de `SessionActivityReportService`. Réviser ensuite le prompt à partir des preuves obtenues.

## Point de contrôle — cycle de vie des rapports D3 (25/11/2026)

### Vérification

- Relecture du branchement CLI : `Demon3Host.RunAsync` crée le rapport `STARTUP`, produit des instantanés toutes les cinq minutes et finalise la session à son arrêt. `WindowsShutdownMonitor` appelle un instantané `SHUTDOWN_REQUEST` sur `WM_QUERYENDSESSION`, puis annule D3 à `WM_ENDSESSION` confirmé.
- Le traitement de Windows dispose d’un délai borné (4 secondes pour l’instantané pré-arrêt, 4 secondes d’attente de l’hôte). Si l’instantané échoue, Windows n’est pas bloqué et le journal console reçoit un avertissement.
- Les tests déjà présents vérifient les instantanés de démarrage, la finalisation idempotente, la récupération `INTERRUPTED_AFTER_RESTART` et la conservation des activités sans menace.
- Un nouveau test d’intégration démarre le vrai hôte D3 sur un pipe temporaire, constate `STARTUP`, demande un arrêt normal puis constate le rapport final `SESSION_END` de la même session.
- Suite D3 : 71 réussis, 0 échec. Le système Windows n’a pas été arrêté ni redémarré.

### Limite/runtime

- La diffusion réelle de `WM_QUERYENDSESSION`/`WM_ENDSESSION` vers la fenêtre cachée n’a pas encore été simulée. La logique du hook est inspectée; le test vérifie le cycle de vie de l’hôte, pas la réception du message Windows par une application publiée.
- La pile actuelle reste sur les anciens processus déjà lancés; ces nouveaux tests ne remplacent pas leur binaire.

### Prompt révisé

> Les rapports de démarrage et de fin sont testés sur le cycle de vie réel de `Demon3Host`; la récupération d’une session interrompue est déjà testée. Le nouveau lot ne doit pas modifier la règle de rapport sans écart observé. Priorité : vérifier, dans une session de test isolée, que le moniteur Win32 caché reçoit `WM_QUERYENDSESSION` et déclenche un instantané avant arrêt, puis `WM_ENDSESSION` et finalise D3 sans arrêter Windows. Ensuite, vérifier le démarrage automatique en arrière-plan et l’identité du binaire réellement chargé dans le Centre. Garde l’interface centrale fermée au démarrage. N’ajoute pas de capture de caméra silencieuse; relève explicitement le parcours visible et les conditions qui bloquent la reconnaissance au lieu de simuler une capture non consentie. Après ces observations, reprends le graphe causal et la couverture multi-capteurs, en conservant les alertes réelles et les simulations bénignes.

## Point d’arrêt propre — hook Windows et arrêt D3 (25/11/2026)

### Correction

- Le moniteur Windows de D3 est armé avant le lecteur de console et le notifier Telegram.
- La commande console `STOP` reste prise en charge sur l’entrée standard redirigée, utilisée par `BackgroundProtectionHost`.
- Le lecteur console est isolé sur un thread de fond et D3 ne l’attend qu’une seconde à la fermeture, afin qu’une entrée inactive ne bloque pas la sortie.

### Preuves finales de ce lot

- Publication Windows x64 Release du CLI D3 réussie avec `e_sqlite3.dll` présent; le dossier court évite l’erreur de chemin de la compilation isolée.
- Simulation Win32 réelle sur un D3 de test isolé : `WM_QUERYENDSESSION` a retourné 1, le rapport `SHUTDOWN_REQUEST` a été écrit, `WM_ENDSESSION` a déclenché le rapport final `SESSION_END/FINAL`, et le processus D3 s’est terminé avec code 0. Aucun arrêt Windows n’a été lancé.
- Simulation d’un `STOP` sur stdin redirigé : D3 a écrit `SESSION_END/FINAL` puis s’est terminé avec code 0.
- Suite D3 après les derniers changements : 71 tests réussis, 0 échec. D1 : tests de profils réussis. Compilation Release du Centre : 0 avertissement, 0 erreur.
- Les démons installés/en cours n’ont pas été remplacés. Les tests de fermeture ont utilisé des processus, pipes et dossiers temporaires séparés.

### Reprise ultérieure

> À la reprise, ne répète pas le correctif du lecteur console ni les simulations de fermeture validées. Vérifie le binaire D3 effectivement utilisé par le superviseur et, après authentification du propriétaire, le build exact du Centre. Puis reprends l’objectif global : graphe causal et provenance des preuves, couverture capteurs, validation du démarrage en arrière-plan, simulations intégrées et parcours de caméra visible. Le build UI reste à vérifier dans l’interface; la reconnaissance visuelle silencieuse au démarrage n’a pas été ajoutée. Continue par lots vérifiables, avec audit et prompt révisé après chaque lot.

**État : chantier incomplet, mis en pause à la demande du propriétaire.**
