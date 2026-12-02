# Évaluation de maturité — Démon 1

État du code évalué le 29 novembre 2026.

## Note

**Maturité de l’implémentation fonctionnelle : 75/100.** Cette note mesure la couverture des mécanismes prévus, la protection du profil, les échanges avec D3 et la lisibilité des états. Elle ne représente ni 75 % de reconnaissance d’un utilisateur ni 75 % de détection d’attaques.

**Fiabilité mesurée sur des utilisateurs et attaques réels : non établie.** Il manque un protocole indépendant avec plusieurs personnes, des jours différents, des tâches distinctes, de l’automatisation, de l’assistance à distance et des essais d’usurpation visuelle. Aucun score de précision, taux de faux rejet ou taux de fausse acceptation ne peut être annoncé aujourd’hui.

## Éléments désormais couverts

- Résumé local des habitudes clavier/souris sans conserver le texte saisi ni les coordonnées de la souris.
- Mesure du programme au premier plan, de l’heure, de la durée, et de ses consommations CPU/mémoire.
- Référence CPU/mémoire distincte par application; les valeurs atypiques sont signalées après au moins vingt mesures utilisables de cette application.
- Utilisation des indicateurs Windows `LLKHF_INJECTED` et `LLMHF_INJECTED` pour compter certaines entrées générées par logiciel. Seuls des compteurs et un état sont conservés.
- Exclusion des entrées marquées comme injectées et mise en quarantaine des fenêtres dont l’origine est inconnue ou dont l’évaluation devient inconclusive/divergente après calibration.
- Transmission à D3 des divergences et de la catégorie d’origine `HUMAN`, `AUTOMATION` ou `UNKNOWN`; D3 ne peut plus utiliser un contexte d’application familier pour atténuer un signal D1 inconclusif.
- Affichage du fonctionnement des hooks et de leur erreur dans l’interface D1.
- Reconnaissance visuelle locale existante avec les modèles déjà présents dans le dépôt; elle reste indépendante et ne transforme pas un signal comportemental en identité certaine.

## Pourquoi le code utilise les API Windows existantes

Windows fournit directement l’information d’injection dans les structures de ses hooks clavier et souris. Un paquet GitHub supplémentaire n’ajouterait pas une preuve plus fiable que le marqueur fourni par le système, et créerait une nouvelle dépendance à maintenir. D1 garde son calcul local et explicable avec des médianes et des écarts robustes; aucun modèle tiers ne peut produire une identification fiable sans données étiquetées représentatives de plusieurs personnes.

Des solutions commerciales d’authentification comportementale existent, par exemple TypingDNA. Elles sont des services spécialisés et reconnaissent elles-mêmes la possibilité de faux rejets et de fausses acceptations. Elles ne sont pas des moteurs antivirus Windows directement interchangeables avec D1. Les sources et la comparaison sont dans [COMPARAISON_SOLUTIONS.md](../COMPARAISON_SOLUTIONS.md).

## Limites bloquantes pour une note de performance supérieure

1. Les marqueurs d’injection Windows identifient certaines entrées issues d’API logicielles, pas toutes les automatisations, les périphériques matériels programmables ou toutes les voies d’administration distante.
2. La session est authentifiée au démarrage de la collecte; cela ne prouve pas qui est devant le PC quinze minutes plus tard. La comparaison de comportement et la vérification visuelle à la demande servent de signaux séparés.
3. Le comportement clavier/souris n’est pas encore validé statistiquement avec plusieurs propriétaires, plusieurs profils partagés ou plusieurs claviers/souris.
4. La reconnaissance faciale n’a pas un jeu de tests indépendant de faux accords/faux rejets et d’attaques par photo/écran suffisamment large.
5. Le contexte D2 n’est pas une étiquette d’entraînement en temps réel communiquée à chaque fenêtre D1. Un constat technique est transmis à D3; D1 doit encore recevoir un état de menace explicite si le profil doit être gelé dès un constat D2 confirmé.

## Compilation

Les solutions D1 et D3 ont été compilées en configuration Release le 29 novembre 2026 : 0 avertissement, 0 erreur. Les tests automatisés et les essais caméra n’ont pas été lancés dans cette étape; la compilation confirme que le code s’assemble, pas son taux de détection réel.
