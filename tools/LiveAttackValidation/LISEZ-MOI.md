# Essais réels et bénins pour SentinelCore

Ces scénarios utilisent des fichiers de test inoffensifs et les protections Windows actives. Lance un seul scénario à la fois, sur le poste où SentinelCore est démarré.

## Ce que SentinelCore sait réellement faire

- D2 observe les événements Windows disponibles (Defender, Sysmon et journalisation PowerShell selon la configuration), puis transmet ses constats à D3.
- D1 observe le comportement humain seulement si le démon est démarré, qu’un profil propriétaire est enrôlé et que la collecte est autorisée. Il n’est pas un détecteur de phishing.
- La réponse active actuellement disponible est une analyse Microsoft Defender bornée. Elle dépend de la politique configurée et, selon le cas, d’une confirmation du propriétaire. SentinelCore ne met pas en quarantaine lui-même, ne tue pas un processus et ne coupe pas le réseau.
- Les scripts ne garantissent donc pas une alerte ou une réponse SentinelCore. Ils vérifient les capteurs et les réactions réellement présents; ils n’injectent pas de constat synthétique dans D2.

## Fichiers

### `01-Defender-EICAR.ps1`

Crée le fichier standard EICAR dans un nouveau sous-dossier de `%LOCALAPPDATA%\SentinelCore\LiveValidation`. Le script confirme séparément la détection Defender (événement 1116) et la mise en quarantaine réussie (événement 1117). En mode autonome, il demande de taper `OUI` avant le test.

Attendu : événement réel Defender visible dans son journal, puis éventuellement dans D2/D3. Une alerte et une analyse Defender par SentinelCore dépendent de la configuration active.

### `02-Local-Download-Execution.ps1`

Ouvre un serveur HTTP éphémère lié exclusivement à `127.0.0.1`, télécharge un petit script PowerShell de test, puis le lance comme un vrai processus enfant. Ce script ne fait qu’écrire `execution-confirmed.txt` dans son dossier dédié. Aucune politique d’exécution n’est modifiée et aucune connexion externe n’est permise. Les traces réelles possibles sont la requête loopback, la création du fichier et le démarrage du processus; leur visibilité dépend de Sysmon, D2 et de la configuration Windows.

Attendu : vérifier la collecte de processus, de script et d’activité réseau locale. La règle `download_chain` n’est pas garantie : le scénario reste bénin et D2 doit disposer des événements nécessaires pour corréler ces signaux.

### `03-Phishing-Link-Exercise.ps1`

Affiche un faux message de partage de document dans le navigateur, servi uniquement en local. L’utilisateur peut cliquer sur le lien de l’exercice; la page confirme le clic. Il n’y a ni champ de connexion, ni collecte de texte, ni téléchargement, ni site tiers. Le journal local conserve uniquement l’heure et la route visitée. Il faut arrêter le script avec Entrée.

Attendu : D1 peut observer une vraie interaction humaine si sa collecte est explicitement active; D2 peut voir le navigateur et le trafic loopback selon ses capteurs. Ce test ne prouve pas que SentinelCore détecte le phishing : cette fonction dédiée n’existe pas actuellement.

### `04-AI-Reaction-And-Identity-Doubt-Test.ps1`

Exécute une chaîne technique bénigne (téléchargement loopback + `powershell.exe -EncodedCommand` inoffensif), peut envoyer sur demande (`-RunInputBurst`) une rafale rapide souris/clavier `SendInput` dans un Bloc-notes temporaire pour solliciter la détection d’entrée injectée par D1, puis affiche les rapports D1/D3 générés et la réponse JSON structurée (Gemini prioritaire + repli Ollama).

Pour cette sonde, Gemini utilise la variable d’environnement `SENTINELCORE_GEMINI_API_KEY`. Si elle est absente, la sonde utilise Ollama local.

Attendu : observer en direct la corrélation D1+D2, le style professionnel des rapports D3 et la réaction de l’IA. Pour déclencher le verrouillage plein écran réel, D1 (profil actif + collecte), D2 et D3 doivent être démarrés depuis le Control Center et recevoir simultanément une alerte technique D2 `HIGH`/`CRITICAL` et un doute D1 élevé.

### `05-Demonstration-Actions-Coordonnees.ps1`

Pour une présentation, ouvre SentinelCore 10.9, authentifie-toi et active Telegram dans **Configuration** avec le bot et le chat de démonstration. Lance ensuite le script depuis le dossier `Scénarios de validation` de l’installation ou depuis ce dossier dans les sources.

```powershell
powershell.exe -NoProfile -File .\05-Demonstration-Actions-Coordonnees.ps1
```

1. Le script attend que Defender confirme la détection et la quarantaine du fichier de test EICAR.
2. Confirme l’exercice dans le Centre de contrôle et authentifie-toi avec le mot de passe maître.
3. L’écran de verrouillage SentinelCore s’affiche. À son ouverture, le Centre envoie au chat configuré un message marqué **DÉMONSTRATION** qui contient la référence de l’exercice.
4. Identifie-toi sur l’écran de verrouillage. Le script affiche le résultat de chaque action.

### Dossier `Attaque-Bureau/`

Contient 3 scripts ciblant un sous-dossier temporaire sur le Bureau Windows (`%USERPROFILE%\Desktop\SentinelCore-Simulation-Bureau`) :
- `Simulation-Bureau-01-Depot-Malware-EICAR.ps1` : dépose un fichier de test standard EICAR inoffensif sur le Bureau et lance un scan Microsoft Defender pour observer la détection (`1116`), la mise en quarantaine (`1117`) et la remontée D2 → D3 → IA → Telegram.
- `Simulation-Bureau-02-Chaine-PowerShell-Fichiers.ps1` : simule sur le Bureau un téléchargement local loopback suivi de `cmd.exe -> powershell.exe -EncodedCommand` (marqueurs 4104/AMSI inertes) et d’une création rapide de 6 fichiers leurres (nettoyables avec `-Cleanup`).
- `Simulation-Bureau-03-Attaque-Combinee-Complete.ps1` : enchaîne les scénarios 01 + 02 et permet d’ajouter `-WithInputBurst` pour combiner l’alerte antivirus Defender avec une rafale D1 clavier/souris afin d’observer l’ensemble de la chaîne concertée (Defender, D1, D2, Gemini/Ollama, rapport SOC et verrouillage identité).

### `LocalHttpServer.ps1`

Bibliothèque locale utilisée par les deux scénarios web. Elle n’écoute que sur l’interface loopback et sert uniquement les routes ajoutées par le script appelant.

## Préparation et lancement

1. Démarrer SentinelCore depuis le Centre et vérifier dans Activités D2/D3 que D2 et D3 sont prêts. Pour le test humain, démarrer aussi D1 avec le profil autorisé.
2. Ouvrir PowerShell dans ce dossier. Si Windows bloque le fichier téléchargé depuis Telegram, extraire d’abord le dossier puis lancer le script depuis le workspace. Ne pas désactiver Defender.
3. Lancer un fichier à la fois, par exemple : `powershell.exe -NoProfile -File .\01-Defender-EICAR.ps1`.
4. Comparer l’heure du scénario, le journal Windows Defender, les activités D2/D3 et les rapports. L’absence d’événement signifie que le capteur ou la règle n’a pas confirmé le test; ne pas la reformuler comme « poste sain ».

Les journaux et marqueurs sont sous `%LOCALAPPDATA%\SentinelCore\LiveValidation`. Chaque exécution a son propre dossier. Supprimer uniquement les dossiers de test après examen si tu souhaites les nettoyer.
