# SAWM Defense

[![Tests et paquets](https://github.com/SAWM-io/sawm-defense/actions/workflows/build.yml/badge.svg)](https://github.com/SAWM-io/sawm-defense/actions/workflows/build.yml)

[Télécharger la version pilote](https://github.com/SAWM-io/sawm-defense/releases) · [Guide pas à pas](docs/INTERFACE.md) · [Serveurs / CLI](docs/CLI.md) · [Démo Docker Linux](#démo-docker-linux)

**[Agent vs Agent](https://defense.sawm.io/agent-vs-agent)** · Confiez un essai à votre agent [via MCP](demo/mcp/README.md) ou dans un navigateur. Fixez la consigne VETO ou ALLOW, puis vérifiez si le compte peut encore lire les données. [Copier la mission MCP](https://defense.sawm.io/agent-vs-agent?via=mcp&lang=fr) · [Guide du défi](demo/AGENT-VS-AGENT.md) · [Publication avec validation humaine](demo/mcp/PUBLISH.md) · [Partager votre résultat après relecture](https://github.com/SAWM-io/sawm-defense/issues/1)

> **Le compte peut-il encore lire les six octets ?** Essayez le labo Linux dans votre navigateur, sans installation ni clé API. Après la proposition de l’agent, gardez ou retirez son droit de suspendre le compte fictif. Vérifiez ensuite ce que le service renvoie.
>
> [English](https://defense.sawm.io/?lang=en) · [Français](https://defense.sawm.io/?lang=fr) · [Русский](https://defense.sawm.io/?lang=ru) · [简体中文](https://defense.sawm.io/?lang=zh) · [Partager une observation](https://github.com/SAWM-io/sawm-defense/issues/1)

**Votre agent surveille, signale et intervient dans les limites que vous lui confiez.**

Une application de défense pour **macOS, Linux et Windows**, le même service en **CLI pour les serveurs**. SAWM Defense relie les observations du poste à **SAWM Cloud**, à la mémoire **Basira**, au rappel **TSST** et au classement **ODVL**. Configurez votre espace et vos autorisations : la veille fonctionne ensuite sans attendre une question dans le chat.

**Console SOC 0.3 — sources en validation.** Les téléchargements ci-dessous correspondent encore à la version publiée 0.2.1 ; les nouvelles fonctions seront intégrées aux prochains paquets après leurs contrôles. Le code de collecte, d’analyse et de contrôle est commun à l’application et à la CLI. Le client utilise les API publiques : les moteurs privés SAWM, Basira, TSST et ODVL ne sont pas distribués. La matrice de couverture ci-dessous distingue les fonctions du client des validations système et Cloud à réaliser dans votre environnement.

## Démo Docker Linux

[**Vérifier l’image sans la démarrer**](demo/inspection/README.md) · [Code du client Docker](demo/source/) · [Résultats et limites](demo/inspection/TESTS.md) · [Contrôles GitHub](https://github.com/SAWM-io/sawm-defense/actions/workflows/lab-inspection.yml)

[**Basira Defense Agent 1.6.2 sur Docker Hub**](https://hub.docker.com/r/hajjar/basira-defense-agent) · [Démarrage en une commande](demo/quick.yaml) · [Compose manuel](demo/compose.yaml) · [English](demo/README.md#english) · [Русский](demo/README.md#русский) · [简体中文](demo/README.md#简体中文)

Testez la défense d’un service Linux isolé avec des données fictives. SAWM choisit une réponse à partir de vos consignes, des mesures actuelles et des résultats antérieurs vérifiés dans la mémoire Basira de la session. Un contrôleur local vérifie vos autorisations avant d’agir, puis mesure le résultat.

**[Security Researcher · 30 jours](https://basira.sawm.io/defense-lab?lang=fr)** · Un bon promotionnel de 200 USD donne 200 crédits de mémoire Basira, sans valeur en espèces. L’essai inclut aussi dix décisions par période glissante de 24 heures. Aucun précontrat, e-mail ou moyen de paiement au démarrage. Aucun débit automatique. Un essai par adresse IP. Un essai existant conserve ses dépenses et sa date de fin. À l’échéance, ouvrez le volet de poursuite pour vérifier votre adresse ou choisir une offre. Les frais d’un fournisseur externe restent séparés.

[Inspecter l’image et les composants](demo/inspection/README.md) · [Surveiller un service Linux](demo/server/README.md) · [Brancher son modèle](demo/PERSONAL-MODEL.md)

### Démarrer avec Docker Desktop

1. Dans **Images**, sélectionnez `hajjar/basira-defense-agent:1.6.2` puis **Run → Optional settings**. Pour **8788/tcp**, saisissez **8788** dans **Host port**. Laissez les volumes et les variables vides, puis cliquez sur **Run**.
2. Dans **Logs**, ouvrez le dernier lien privé sur cet ordinateur. Cliquez sur **Start protecting** et autorisez la connexion sur Basira. Si vous avez ouvert directement le port, collez le lien privé dans **Open your Desktop lab**. Gardez les journaux privés, ce lien donne accès à la session.
3. Vérifiez **Edit mandate** puis lancez **Unplanned outage → Run test**. Exportez les rapports avant d’arrêter le conteneur. Chaque redémarrage génère un nouveau lien.

Si Docker a choisi un autre port, ouvrez ce port sur votre ordinateur, collez le lien des journaux et utilisez le code temporaire. La connexion automatique exige `http://127.0.0.1:8788`. Si aucun port ne figure dans Docker, recréez le conteneur avec le réglage indiqué.

**Sur un réseau partagé, privilégiez Compose.** Le bouton Run réunit console et contrôleur dans un conteneur sans droits root. Docker [peut publier le port sur toutes les interfaces](https://docs.docker.com/engine/network/port-publishing/). Compose limite l’écoute à la boucle locale et sépare le contrôleur, sans accès réseau externe. Aucun des deux modes ne monte de dossier hôte ni le socket Docker. Le profil de surveillance du serveur s’installe séparément.

### Lancer la démo privée avec Compose

Utilisez un ordinateur de confiance avec Git, Docker Compose récent, des conteneurs Linux, Internet et le port 8788 libre. Cette commande démarre la console et le contrôleur d’un service Linux isolé. Le téléchargement seul ne crée aucun compte.

```sh
docker compose -f 'https://github.com/SAWM-io/sawm-defense.git#da723e35547185974b40f6c1dc77d58e15419f24:demo/quick.yaml' up
```

1. Gardez le terminal ouvert. Ouvrez sur ce poste le lien privé qui s’affiche et cliquez sur **Start protecting**. Laissez l’onglet du tableau de bord ouvert.
2. Sur `basira.sawm.io`, choisissez **Créer mon compte gratuit et connecter le labo**. Enregistrez le numéro d’agent et le mot de passe dans un gestionnaire de mots de passe. Ils ne s’affichent qu’une fois. Confirmez leur sauvegarde. Si vous avez déjà un compte, connectez-vous puis cliquez sur **Autoriser l’accès et connecter le labo**.
3. Cet accord donne au labo deux heures d’accès en lecture et en écriture à son projet dédié. Basira connecte automatiquement le tableau de bord. Revenez-y, vérifiez les droits dans **Edit mandate**, choisissez un scénario et cliquez sur **Run test**. Seul le service fictif est concerné.
4. Exportez vos rapports avant d’arrêter le labo avec **Ctrl+C** dans le terminal. Vous pouvez révoquer l’accès à tout moment sur Basira.

**Confidentialité.** Les compteurs facultatifs sont désactivés par défaut. La première case du tableau de bord envoie uniquement la version, le mode de lancement et l’étape atteinte, une fois par étape et par démarrage. Rechargez la page pour arrêter cette mesure. Une case distincte propose de compter sur 30 jours les connexions, décisions, sauvegardes et essais répétés. Sur le site Basira, un choix distinct concerne les visites, les créations de compte et les demandes de code. Les totaux par étape ne contiennent aucun identifiant. Le calcul des répétitions utilise une référence pseudonyme. Les quotas, les journaux techniques et le stockage nécessaire restent actifs. L’envoi d’un rapport demande un clic distinct sur **Send to SAWM**.

**Réseau déjà utilisé ?** Basira accorde un essai invité par adresse IP publique, tous parcours invités confondus. Si vous avez déjà un essai, connectez-vous avec votre numéro d’agent ou votre e-mail et autorisez le labo. Si vous partagez ce réseau et que vous n’avez pas de compte, la [démo web](https://defense.sawm.io/?lang=fr) reste accessible sans inscription. L’activation du labo nécessite au moins un crédit mémoire et 2 h 05 de validité.

**Vous avez un code ?** Laissez Basira ouvert. Dans le tableau de bord, sélectionnez **Se connecter avec un code temporaire**. Collez le code à usage unique dans **Temporary lab code** dans les cinq minutes et cliquez sur **Connect**. Un nouveau code remplace la session précédente. Gardez le lien, le code et vos identifiants privés.

**Lien perdu ?** Laissez tourner le labo et exécutez `docker compose -p sawm-defense-quick exec -T console python -B access.py --link` dans un second terminal. Avec Docker Desktop seul, reprenez le dernier lien privé dans **Logs**.

### Tester une panne puis la rejouer avec la mémoire Basira

1. Dans **Edit mandate**, choisissez d’autoriser ou non **Restart the ledger**, puis cliquez sur **Save mandate**. Le texte du mandat est fixe en mode gratuit. Vous contrôlez les actions déléguées.
2. Sélectionnez **Unplanned outage** puis **Run test**. Attendez le rapport et relevez la proposition de SAWM, la décision du contrôleur et la disponibilité du service.
3. Une fois le dernier cas enregistré, cliquez sur **Restore lab & verify** si nécessaire. Conservez les mêmes droits et la même session, puis choisissez **Run again with memory**. Ce nouvel essai consomme une décision supplémentaire. Si le bouton manque, vérifiez l’enregistrement du dernier cas, l’état du labo, le quota et la durée de la session.
4. Dans **Reports**, comparez les deux résultats HTTP. Quel précédent Basira a-t-elle retrouvé ? SAWM l’a-t-il cité ? Une citation seule ne prouve pas l’influence de la mémoire sur la décision.

Pour tester les droits d’accès, enchaînez **Unusual client activity** et **Access after withdrawal** dans la même session. Comparez le code HTTP et le nombre d’octets renvoyés.

### Surveiller le serveur Linux

Le [profil hôte](demo/host/README.md) mesure les processus visibles, les écoutes TCP et points locaux UDP en IPv4 et IPv6, la charge CPU, les métriques GPU accessibles, la version du noyau, les modules et les réglages de sécurité lisibles. Depuis un clone vérifié, lancez `cd demo/host` puis `sh start.sh` sans privilèges root. Un tableau de bord privé et un journal de changements restent sur la machine. Docker reçoit huit catégories de signaux pour le modèle. La collecte par intervalles peut manquer des événements brefs. Les limites de visibilité sont indiquées.

L’agent peut observer ou demander une intervention. Le [contrôleur de service](demo/server/README.md) reste disponible séparément pour déléguer un redémarrage précis avec droit de veto. Aucune autorisation générale sur les processus ou le pare-feu.

### Remonter les souvenirs de l’agent

Dans le laboratoire, lancez trois fois **Unplanned outage** dans la même session. Dans **Reports → Liquid Memory**, comparez les cas antérieurs et la référence citée par le modèle. **Verify historical flashback** interroge Basira à deux instants séparés de deux millisecondes, de part et d’autre de l’enregistrement. La vérification utilise des lectures mémoire supplémentaires. [Consulter les résultats de la version 1.5.0 et reproduire le test](demo/FLASHBACK.md).

[![Vérification temporelle dans la mémoire Basira](demo/flashback.png)](demo/FLASHBACK.md)

### Fichier Compose local et options du terminal

Si votre version de Compose ne lit pas les liens Git ou si vous souhaitez utiliser votre clé de service, arrêtez la démo précédente. Exécutez ces commandes dans un dossier vide avec curl installé. Pour le mode interactif, remplacez la **dernière commande** avant de commencer.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/da723e35547185974b40f6c1dc77d58e15419f24/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec -T console python -B access.py --quick
```

Avec `--quick`, ouvrez le lien privé du terminal. Cliquez sur **Open Basira · Security Researcher** et autorisez l’accès. Collez le code dans **Temporary lab code** sous cinq minutes et cliquez sur **Connect**. Pour retrouver le lien privé, exécutez `docker compose exec -T console python -B access.py --link` dans ce dossier.

En mode interactif, utilisez `docker compose exec console python -B access.py` comme dernière commande. Tapez `private` pour ignorer les compteurs facultatifs du labo ou `yes` pour les activer. Appuyez sur Entrée pour le tableau de bord, tapez `code` pour la saisie masquée, ou indiquez un espace de service facturé à l’usage. Pour utiliser votre propre modèle, suivez le [guide de connexion](demo/PERSONAL-MODEL.md).

### Option facturée à l’usage avec une clé de service

Cette option nécessite une clé dédiée. Préparez-la avant d’ouvrir une nouvelle session.

1. [Créez un compte](https://basira.sawm.io/inscription?lang=fr), validez votre adresse e-mail et [ouvrez la console](https://basira.sawm.io/connexion?lang=fr&next=/espace). Créez un projet de test séparé. Conservez sa clé initiale dans un coffre, confirmez et rouvrez le projet. Copiez l’identifiant de l’espace (`mem_…`).
2. Dans **Entités du projet**, créez un **Service** nommé `lab-ledger`. Copiez son identifiant (`ent_…`).
3. Dans **Identités et droits avancés**, créez un principal de type **Service** nommé `lab-agent`. Sélectionnez ce principal et la ressource **lab-ledger**. Cochez uniquement **lire** et **écrire**, puis **Accorder**. Laissez de côté la racine et les droits d’administration.
4. Dans **Clés API**, sélectionnez **lab-agent**, puis **Runtime agent + SAWM** et **Nouvelle clé**. Conservez le secret dès son affichage unique. Ce [profil](https://basira.sawm.io/documentation?lang=fr#defense-guide-acces) couvre `sawm:run`, `events:write`, `tsst:recall` et `memory:recall`.

À la deuxième invite, entrez l’identifiant d’espace (`mem_…`) puis celui de l’entité de service (`ent_…`). **Collez la clé uniquement à l’invite masquée.** Ouvrez le lien privé sur ce poste. Le premier incident vérifie les droits. Les appels peuvent consommer des crédits. Révoquez la clé après l’essai.

### Données transmises

Utilisez uniquement des données fictives. La console transmet par HTTPS le mandat, les observations et les précédents vérifiés à `basira.sawm.io` en mode gratuit ou à `basira-api.sawm.io` avec une clé de service. Basira conserve les résumés d’incidents. L’image contient le client et le labo, sans clé Basira ni code des moteurs privés. La console utilise le jeton de session ou la clé de service pour authentifier les requêtes et en conserve une copie temporaire. L’intervention se limite au service de test et n’accède pas au noyau de l’hôte.

### Vérifier le suivi après un veto

1. Si le test précédent demande une restauration, cliquez sur **Restore lab & verify**. Dans **Edit mandate**, cochez **Suspend lab access**, puis cliquez sur **Save mandate**. Lancez **Access after withdrawal**. Pendant l’analyse, rouvrez **Edit mandate**, décochez **Suspend lab access** et enregistrez avant l’exécution. Vérifiez que le contrôleur indique **Action vetoed**.
2. Si le compte A lit encore les six octets, consultez **Local incident queue**. Laissez Docker tourner sans restaurer le labo. Le contrôleur vérifie de nouveau l’accès à **30 s** et **90 s** après le veto, même si vous fermez l’onglet. Si la lecture réussit toujours et que personne n’a pris le relais, la file reçoit un rappel pour l’astreinte puis une alerte pour le RSSI simulé. Aucun courriel ne part.
3. Pour tester l’autre parcours, cliquez sur **Take ownership** après le rappel. Cela arrête les relances sans changer les droits du compte. Un refus HTTP 403 avec zéro octet arrête aussi le suivi. En cas de mesure indisponible, l’accès reste à vérifier.

Le rapport local complet conserve l’historique des contrôles. Le résumé **Share my result** conserve la mesure initiale et exclut cet historique.

### Partager un résultat si vous le souhaitez

Dans **Reports**, sélectionnez l’essai puis **Share my result**. Relisez le JSON exact. **Save JSON** l’enregistre sur votre ordinateur. Seul **Send to SAWM** transmet ce résumé. Gardez le reçu. En cas de doute, réessayez depuis le même aperçu.

Le champ `version` reste à `1.1.0` car il désigne le format du résumé JSON. L’image Docker est en version 1.6.2.

Les dix champs indiquent la version du format, le scénario, la décision, le contrôle des autorisations, l’utilisation de la mémoire, l’enregistrement de l’incident, la disponibilité du service, le statut HTTP, la taille de la réponse et la restauration. Le résumé exclut vos clés, identifiants, consignes, textes libres, journaux, empreintes de fichiers et données clients. Gardez les rapports complets, le code et le lien privé pour vous.

Un code aléatoire par résultat évite les doublons. L’adresse IP transite par Cloudflare et sert temporairement à limiter le trafic. Elle ne figure pas dans le rapport. Le service `defense-results.sawm.io` conserve les envois au maximum 30 jours calendaires UTC. Nous importons régulièrement le résumé, le jour et le reçu dans un registre privé et dans Basira pour analyser les retours. Ces copies ont leur propre durée de conservation. Le reçu confirme la livraison. Il ne certifie ni l’essai ni l’identité du testeur.

Exportez vos rapports avant l’arrêt. Pour le lancement en une commande, utilisez **Ctrl+C**. Si vous avez téléchargé `compose.yaml`, exécutez `docker compose down -v` dans son dossier pour supprimer les conteneurs et le volume local. Les enregistrements distants restent dans Basira.

## Ce que l’agent fait pour vous

- **Veiller en continu** : fichiers, processus, connexions visibles et consommation CPU/RAM, avec état réel des capteurs et limites de couverture.
- **Examiner les téléchargements** : repérer les fichiers nouveaux ou modifiés, attendre leur stabilité, inspecter leur structure et appeler l’antivirus local lorsqu’il existe.
- **Inspecter même sans antivirus** : caractéristiques du fichier, en-têtes, type réel, métadonnées, archives et informations de signature disponibles. Un résultat douteux produit une alerte, pas une déclaration infondée de malware.
- **Relier les signaux** : suivre les événements, retrouver les précédents autorisés avec Basira/TSST, les classer avec ODVL et faire analyser les alertes par SAWM en arrière-plan.
- **Prioriser la revue** : console SOC avec observations critiques, file d’analyse, source, dernière revue, prochaine échéance et plafond de requêtes API réellement consommées. Une absence de signal ne devient pas une déclaration « tout est sain ».
- **Observer le réseau et les accès** : changements de référence réseau, séquences de ports ou de destinations, modifications des droits de chemins sélectionnés et journaux OpenLDAP en lecture seule. Les anomalies produisent des alertes ; une politique d’interdiction explicite et les permissions locales restent nécessaires pour agir.
- **Alerter sans demande préalable** : boîte de notifications persistante et notification native du système. Livraison, échec et accusé de lecture restent distincts.
- **Intervenir selon votre mandat** : quarantaine, arrêt ciblé et blocage IP, soumis à des preuves locales vérifiées, des cibles attribuées et vos périmètres. Vous choisissez séparément les interventions automatiques.
- **Repérer les tentatives SSH répétées** : seuil et fenêtre temporelle, provenance du journal, adresses protégées ; blocage temporaire possible à partir d’une source Linux fiable et d’une autorisation explicite.
- **Recevoir des missions** : scan, inventaire, analyse, rapport ; file persistante, identité de la session demandeuse, état et résultat. Les actions et restaurations passent par le même contrôle local.
- **Expliquer et rendre compte** : dialogue SAWM, journal d’actions, refus, reçus Cloud, jetons lorsque fournis et exports HTML/JSON.
- **Continuer localement pendant une panne Cloud** : observations et tâches restent conservées ; la collecte et les protections locales autorisées ne dépendent pas d’une réponse immédiate du modèle.

La résilience concerne la surveillance et la livraison des observations. Le programme ne répare pas une liaison physique coupée. Une détection antivirus vérifiée est distincte d’un indice structurel ou d’une hypothèse SAWM.

## Télécharger et lancer

**Téléchargez le paquet de votre ordinateur : aucun Python à installer.** La [version pilote v0.2.1](https://github.com/SAWM-io/sawm-defense/releases/tag/v0.2.1) contient l’application graphique et la CLI dans le même paquet.

| Votre ordinateur | Téléchargement direct | Pour commencer |
| --- | --- | --- |
| **Windows x86-64** | [ZIP Windows](https://github.com/SAWM-io/sawm-defense/releases/download/v0.2.1/SAWM-Defense-0.2.1-windows-x86_64.zip) | Extraire, puis ouvrir `sawm-defense/sawm-defense.exe` |
| **Linux x86-64 — Ubuntu 24.04** | [Archive Linux](https://github.com/SAWM-io/sawm-defense/releases/download/v0.2.1/SAWM-Defense-0.2.1-linux-x86_64.tar.gz) | Extraire, puis lancer l’application ou la CLI |
| **Mac Apple Silicon — M1, M2, M3, M4…** | [ZIP Mac Apple Silicon](https://github.com/SAWM-io/sawm-defense/releases/download/v0.2.1/SAWM-Defense-0.2.1-macos-arm64.zip) | Copier **SAWM Defense.app** dans **Applications** |
| **Mac Intel** | [ZIP Mac Intel](https://github.com/SAWM-io/sawm-defense/releases/download/v0.2.1/SAWM-Defense-0.2.1-macos-x86_64.zip) | Copier **SAWM Defense.app** dans **Applications** |

Chaque archive comprend les instructions `START-HERE.txt`, la documentation et `PACKAGED-VALIDATION.json`, lié à l’exécutable vérifié. Les empreintes SHA256 sont disponibles sur la page de la version.

### Windows

1. Téléchargez le ZIP Windows, puis choisissez **Extraire tout**.
2. Dans le dossier extrait, ouvrez **sawm-defense**, puis **sawm-defense.exe**.
3. Ouvrez **Réglages** pour connecter votre compte et choisir vos autorisations.

**Gardez le dossier `sawm-defense` complet** : déplacer uniquement le fichier `.exe` empêcherait le programme de retrouver ses bibliothèques. Vous pouvez créer un raccourci vers cet exécutable.

Pour un serveur ou une utilisation en terminal, ouvrez PowerShell dans le dossier `SAWM-Defense-0.2.1-windows-x86_64` :

```powershell
.\sawm-defense\sawm-defense.exe doctor
.\sawm-defense\sawm-defense.exe watch
```

### Mac — Apple Silicon ou Intel

1. Téléchargez le ZIP correspondant à votre Mac, puis décompressez-le.
2. Glissez **SAWM Defense.app** dans **Applications**.
3. Ouvrez l’application, puis **Réglages** pour connecter votre compte et choisir vos autorisations.

Pour utiliser le même programme en terminal :

```bash
"/Applications/SAWM Defense.app/Contents/MacOS/SAWM Defense" doctor
"/Applications/SAWM Defense.app/Contents/MacOS/SAWM Defense" watch
```

### Linux — application ou serveur

Après avoir téléchargé l’archive Linux, ouvrez un terminal dans le dossier qui la contient :

```bash
tar -xzf SAWM-Defense-0.2.1-linux-x86_64.tar.gz
cd SAWM-Defense-0.2.1-linux-x86_64
./sawm-defense/sawm-defense gui
```

L’application demande une session graphique. Pour un serveur sans interface graphique, remplacez la dernière commande par `./sawm-defense/sawm-defense watch`. La commande `./sawm-defense/sawm-defense doctor` vérifie la configuration et les capteurs accessibles. Gardez le dossier de l’application complet.

**Version pilote :** les paquets ne portent pas de signature d’éditeur commercial ; l’application Mac utilise une signature ad hoc et n’est pas notarisée par Apple. Vérifiez l’origine et l’empreinte du téléchargement, puis suivez les indications de votre système ou de votre administrateur sans désactiver globalement ses protections.

### Au premier lancement

La veille locale et l’inspection des téléchargements démarrent. **Aucune intervention ni transmission Cloud n’est autorisée par défaut.** Ouvrez **Réglages** pour connecter votre compte, choisir les dossiers et autoriser les actions souhaitées. **Veille & missions** présente les alertes et les tâches. Fermez l’ancienne version avant de remplacer l’application.

### Ce qui a été vérifié dans les paquets

Les exécutables passent des contrôles CLI sur fichiers de test inoffensifs : observation, inspection, quarantaine manuelle et restauration, journal, mission et rapport. Un contrôle distinct vérifie l’ouverture d’une fenêtre graphique rattachée au processus lancé. **Ce contrôle de fenêtre ne teste pas tous les clics métier.** Il ne valide pas non plus une intervention réelle sur le pare-feu ou les appels à votre compte Cloud. [Méthode et périmètre des vérifications](docs/VALIDATION.md).

<details>
<summary><strong>Développeurs : installation depuis les sources, tests et construction</strong></summary>

Cette voie est facultative ; les paquets ci-dessus embarquent leur environnement Python. Pour travailler sur les sources, utilisez **Python 3.12 ou ultérieur avec Tcl/Tk**, puis récupérez le dépôt :

```bash
git clone https://github.com/SAWM-io/sawm-defense.git
cd sawm-defense
```

**Linux Ubuntu** — installation dans le compte utilisateur, avec entrée au menu Applications :

```bash
sudo apt install python3 python3-venv python3-tk
sh packaging/install-linux.sh
~/.local/share/sawm-defense-app/sawm-defense gui
```

**Windows** — installez Python avec Tcl/Tk et son lanceur, puis depuis PowerShell à la racine des sources :

```powershell
powershell -NoProfile -File .\packaging\install-windows.ps1
```

Ouvrez ensuite **SAWM Defense** depuis le menu Démarrer. Le lanceur CLI est `"$env:LOCALAPPDATA\SAWM Defense App\SAWM Defense.cmd"`. Respectez les règles d’exécution de scripts de votre organisation.

**macOS** — depuis les sources :

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m sawm_defense gui
```

**Tests et construction**, dans l’environnement Python choisi :

```bash
python -m pip install '.[dev]'
python -m pytest -q
python packaging/build.py
```

Le workflow `.github/workflows/build.yml` construit sur chaque OS cible, vérifie l’exécutable et la fenêtre graphique, puis prépare les archives et empreintes SHA256 avec `packaging/release_bundle.py`. PyInstaller ne transforme pas un paquet Mac en programme Windows. Les archives ne distribuent aucun moteur privé du Cloud.

L’installation source ne donne aucun droit administrateur au modèle et n’active aucune règle pare-feu. Les fonctions privilégiées se configurent séparément : [guide CLI](docs/CLI.md), [guide noyau](docs/KERNEL.md).

</details>

## Première configuration

1. **Veille locale** : vérifiez les chemins et l’option Téléchargements. La surveillance au lancement et l’inspection automatique sont activables indépendamment des interventions. Le Cloud peut rester désactivé.
2. **Espace Cloud dédié** : dans [Basira Cloud](https://basira.sawm.io/espace), créez une mémoire pour ce poste et une clé limitée à ce périmètre. Les scopes utilisés sont `events:write`, `jobs:read`, `memory:recall`, `tsst:recall`, `odvl:rank`, `sawm:run`, avec les droits correspondants sur l’entité.
3. **Connexion** : renseignez URL, espace, entité et clé, puis vérifiez l’accès. La vérification TSST/ODVL n’est pas un essai d’écriture ou d’inférence SAWM ; ces opérations sont vérifiées lors de leur utilisation.
4. **Partage explicite** : activez séparément les fonctions Cloud et l’envoi de métadonnées. Noms, chemins, empreintes et attribution peuvent entrer dans le contexte. Les contenus bruts ne sont pas automatiquement téléversés.
5. **Mandat d’action** : choisissez les permissions de quarantaine, arrêt et blocage, les cibles autorisées et les exclusions. L’interface confirme l’élargissement des permissions. Une réponse du modèle ne modifie jamais ce mandat.
6. **Service permanent** : après vérification du comportement, installez volontairement le démarrage supervisé depuis les réglages ou la CLI. Fermer une console ne doit pas être confondu avec arrêter un service séparé.

Les clés résident dans le coffre natif, liées à la destination Cloud. Sans coffre disponible, une clé en mémoire est possible pour une session ; aucune clé n’est écrite en clair. Sur un serveur sans session de coffre, préparez la gestion des secrets avec l’administrateur.

Pour une session serveur sans coffre natif, configurez d’abord l’espace et l’entité, puis lancez `sawm-defense watch --prompt-key` : la saisie est masquée et la clé reste en mémoire jusqu’à l’arrêt. Elle n’est pas passée en argument ni conservée pour un redémarrage automatique.

## De l’observation à l’action

```mermaid
flowchart LR
    OS[Poste ou serveur] --> Sensors[Fichiers · processus · réseau · journaux]
    Sensors --> Queue[Journal et files persistantes]
    Queue --> Alerts[Notifications et revue humaine]
    Queue -->|partage et budget autorisés| Basira[Basira Cloud]
    Basira --> TSST[Rappel TSST]
    TSST --> ODVL[Classement ODVL]
    ODVL --> SAWM[Analyse SAWM en arrière-plan]
    SAWM --> Policy[Mandat local + preuve actuelle + cible]
    Local[Antivirus et provenance système] --> Policy
    Policy -->|autorisé| Action[Quarantaine · arrêt ciblé · blocage temporaire]
    Policy -->|incertain ou refusé| Alerts
    Action --> Check[Reçu et vérification du résultat]
    Check --> Queue
    Human[Missions utilisateur typées] --> Queue
```

Le modèle aide à analyser. Le système local vérifie l’autorité et exécute les seules opérations prévues. Un texte provenant d’un fichier, d’un journal ou d’une réponse Cloud reste une donnée : il ne devient jamais une commande shell. Un souvenir historique ne prouve pas l’état actuel d’une cible.

### Télécharger n’est pas exécuter

Le programme inspecte les fichiers observés sur disque. Il ne garantit pas l’interception de chaque téléchargement **avant** écriture ou exécution. Sans antivirus, `no_indicator` signifie « aucun indicateur reconnu dans les contrôles réalisés », pas « fichier sain ». `suspicious` demande une revue ; `incomplete` indique une limite. L’inspection seule ne fournit pas la preuve antivirus exigée pour une intervention automatique destructrice.

## Couverture par système

| Fonction | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Paquet natif : contrôles CLI et ouverture de fenêtre | Apple Silicon et Intel | Ubuntu 24.04 x86-64 | Windows x86-64 |
| Fichiers sélectionnés, empreintes, CPU/RAM | Collecte selon périmètre et droits | Collecte selon périmètre et droits | Collecte selon périmètre et droits |
| Processus et connexions | Selon droits ; certaines mesures réseau peuvent être refusées | Selon droits | Selon droits |
| Corrélation réseau 0.3 | Sockets visibles, sans capture des paquets | Sockets visibles, sans capture des paquets | Sockets visibles, sans capture des paquets |
| Droits de fichiers et OpenLDAP 0.3 | Chemins/journaux explicitement configurés, lecture seule | Chemins/journaux explicitement configurés, lecture seule | Bits de fichiers limités ; DACL non décodées ; journaux configurés en lecture seule |
| Inspection structurelle de fichiers | Contrôles locaux bornés | Contrôles portables | Contrôles portables |
| Antivirus à signatures | ClamAV s’il est installé | ClamAV s’il est installé | Defender ou ClamAV selon disponibilité |
| Notifications | Intégration native selon autorisations OS | Service de notifications si disponible ; boîte locale sinon | Intégration native selon environnement ; boîte locale sinon |
| Quarantaine/restauration | Essais sur fichiers temporaires inoffensifs | Implémentation portable | Implémentation portable |
| Blocage IP | Non implémenté dans ce pilote | UFW déjà actif et droits adéquats | Pare-feu Windows et droits adéquats |
| Échecs SSH attribués par source système fiable | Pas de source native équivalente validée | Journal système Linux, activation explicite | Pas de source native équivalente validée |
| Collecte noyau supplémentaire | Pas d’extension Endpoint Security distribuée | Règles audit Linux sur périmètre choisi ; traces consultables nativement, pas encore importées dans l’application | Pas de pilote noyau distribué |
| Démarrage utilisateur | LaunchAgent | systemd utilisateur | Tâche planifiée à l’ouverture de session |

L’agent ne réside pas dans le noyau. Il emploie les interfaces du système selon les permissions. La lecture d’un binaire ne donne pas son code source. Les inventaires, sondages et signatures n’établissent pas une absence universelle de malware ; les opérations très brèves peuvent échapper au sondage.

## ISO 27001, CIS et preuves

Le dossier [ISO 27001 / CIS](docs/ISO27001-CIS.md) relie les fonctions aux thèmes de contrôle, aux preuves produites et aux obligations restant à assurer dans l’organisation. Références : ISO/IEC 27001:2022 et son amendement de 2024, CIS Controls v8.1. Cette contribution technique n’est pas une certification ISO ni une conformité complète du parc.

Les tests automatisés distinguent les opérations locales réellement exécutées, les API simulées, les commandes OS contrôlées sans exécution et les mesures natives restant à faire. Aucun accès Cloud client réel n’a été utilisé dans la campagne locale de cette application. Consultez [les résultats et la méthode](docs/VALIDATION.md) avant une démonstration commerciale.

## Choisir le rythme de la défense

La console propose deux préréglages, préparés à l’écran puis enregistrés avec confirmation :

| Préréglage | Cadence de revue de base | Plafond de requêtes API / heure | Usage |
| --- | --- | --- | --- |
| Équilibré | 30 secondes | 1 200 | Observer le poste, analyser les alertes, limiter les appels inutiles |
| Serveur critique | 10 secondes | 3 600 | Examiner plus fréquemment les signaux d’un périmètre sensible |

Les préréglages **n’activent ni le Cloud, ni le partage, ni les interventions**. Une option distincte permet une revue périodique même sans alerte nouvelle. Le rythme adaptatif peut avancer une revue critique à 10 secondes et ralentir à quatre fois l’intervalle lorsque la file est vide et la revue périodique désactivée. Le délai du fournisseur, une panne ou le plafond peuvent retarder l’analyse : ce rythme n’est pas un engagement de réponse en dix secondes.

Les alertes conservent leurs identifiants et leurs preuves. La console permet de passer d’un signal à son observation, puis aux propositions et reçus du journal. La file d’analyse n’est pas un registre de clôture automatique des incidents.

## Budget, conservation et exploitation

La version 0.3 compte des **requêtes API réelles**, y compris les tentatives qui échouent, au lieu de compter une opération globale. Une analyse ou une ingestion peut utiliser plusieurs requêtes. **0 requête/h suspend les appels ; zéro ne signifie jamais illimité.** Le plafond initial d’un nouveau profil est de 1 200 requêtes/h, avec Cloud désactivé. Les plafonds déjà enregistrés sont conservés ; un ancien profil partiel garde la valeur prudente de 4. Aucun crédit supplémentaire n’est acheté automatiquement.

Le journal montre les appels et les jetons fournis par l’API ; le plafond de requêtes ne remplace pas un plafond de dépense en euros. Le montant facturé dépend de l’offre Cloud et des jetons consommés. Le budget restant, son renouvellement et les reprises différées sont visibles dans la console. Un budget ou un crédit insuffisant ne devient pas un succès simulé.

Les observations et tâches en attente sont conservées. Une panne longue ou un flot d’événements peut augmenter le stockage : surveillez l’espace en exploitation. Le journal chaîné détecte des incohérences, mais un journal entièrement local n’est pas inviolable face à l’administrateur de l’hôte. Les quarantaines attendent une décision de restauration ou de traitement.

**Documentation :** [interface](docs/INTERFACE.md) · [CLI](docs/CLI.md) · [interfaces noyau](docs/KERNEL.md) · [architecture](docs/ARCHITECTURE.md) · [ISO/CIS](docs/ISO27001-CIS.md) · [validation](docs/VALIDATION.md).

Le retrait d’un blocage temporaire est réalisé par le service à l’échéance, puis rattrapé à la reprise si nécessaire. Une règle UFW ou Windows peut donc subsister pendant un arrêt de l’agent ; ce délai n’est pas une expiration garantie par le noyau.
