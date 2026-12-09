# Journal des versions

[English version](CHANGELOG.md)

## OIDC Login (`os-oidclogin`)

### 0.1.1 (en cours de développement)
Correctifs de sécurité après un audit. Mise à jour recommandée.
- Un utilisateur créé à la connexion est retiré de tout groupe que ce fournisseur ne donne pas. Le cœur laisse
  l'identifiant d'un utilisateur supprimé dans ses groupes et donne le même identifiant au prochain utilisateur créé :
  un nouvel utilisateur de l'authentification unique pouvait hériter des groupes d'un utilisateur supprimé, jusqu'au
  groupe des administrateurs.
- Une liaison appartient maintenant à un utilisateur local, pas à son nom. Après la suppression de l'utilisateur, ou
  sa suppression puis sa recréation, la liaison est « orpheline » : le compte du fournisseur est refusé tant qu'un
  administrateur ne supprime pas la liaison ou ne l'enregistre pas de nouveau. Les liaisons enregistrées par la 0.1.0
  sont complétées à la prochaine connexion de leur utilisateur : vérifiez la liste des utilisateurs liés après la
  mise à jour.
- Les groupes synchronisés doivent porter exactement le nom du groupe du claim, casse comprise (comme les groupes
  requis).
- Les clés du fournisseur sont relues quand une signature est fausse (clé remplacée sous le même identifiant de
  clé), au plus une fois par minute.
- Un sujet ou un nom d'utilisateur qui se termine par un retour à la ligne est refusé.
- Test du fournisseur : avertissements pour le HTTP non chiffré et pour les groupes qui donnent tous les privilèges.

### 0.1.0 (2026-12-07)
Première version.
- Connexion à l'interface web avec des fournisseurs OpenID Connect (flux « authorization code » avec PKCE), plusieurs
  fournisseurs, chacun étant un serveur d'authentification de Système > Paramètres > Administration (à y
  sélectionner pour apparaître sur la page de connexion).
- Vérification du jeton d'identité : RS256/384/512, ES256/384/512 par défaut, HS256/384/512 seulement si choisis ;
  émetteur, audience, expiration, nonce ; changement de clés ; paramètre `iss` (RFC 9207).
- Association des utilisateurs : claim du nom d'utilisateur avec transformation facultative, domaines e-mail
  acceptés, adresses e-mail vérifiées, groupes requis, liaison de chaque utilisateur local à son compte chez le
  fournisseur (enregistrée à la première connexion ou ajoutée à l'avance par un administrateur), comptes système
  refusés par défaut.
- Création facultative des utilisateurs et synchronisation des groupes depuis le claim des groupes (même code que la
  synchronisation des groupes LDAP du cœur).
- HTTPS obligatoire, CA de confiance facultative (épinglée) par fournisseur, secret client en écriture seule,
  modification des réglages réservée aux administrateurs complets, cache réservé à root.
- Garde-fous : un fournisseur qui est la seule méthode de connexion de l'interface ne peut pas être supprimé ni
  désactivé ; la désinstallation retire les fournisseurs des serveurs d'authentification de l'interface.
- Page de réglages avec un test du fournisseur, liste des utilisateurs liés ; anglais et français.

## Proxy Policies (`os-proxypolicies`)

### 0.6.0 (2026-12-05)
Version de robustesse et de durcissement (deuxième partie de l'audit du code). Aucun nouveau réglage.
- Crochets : chaque crochet du plugin (règles du pare-feu, démarrage, changement d'adresse) intercepte ses propres
  erreurs et les journalise. Un problème dans le plugin, ou une fonction du cœur modifiée par une mise à jour
  d'OPNsense, ne peut plus arrêter un rechargement du filtre ni le démarrage. Les crochets n'utilisent plus les
  anciennes fonctions shell du cœur.
- Appliquer : si une étape échoue après que Squid a accepté les nouveaux fichiers (PAC, alias, option DHCP, serveur
  WPAD), Squid et le pare-feu sont quand même rechargés, et un rechargement qui n'a pas pu se faire est fait par
  l'Appliquer suivant même si les fichiers n'ont pas changé. Avant, Squid pouvait garder l'ancienne configuration
  sans aucune modification en attente.
- Configuration générée : les longues ACL (beaucoup de noms, d'adresses ou de réseaux dans une exception ou une
  règle) sont écrites sur plusieurs lignes. Squid lit au plus 1023 caractères par ligne et refusait la configuration
  au-delà d'environ 45 noms.
- Tableau de bord : un changement d'adresse du firewall n'affiche plus « modifications en attente ».
- Listes de domaines depuis une URL : un téléchargement raté est retenté à l'exécution horaire suivante (avant :
  après tout l'intervalle de rafraîchissement, jusqu'à 30 jours). Les téléchargements vers le firewall lui-même et
  vers les adresses de bouclage ou de lien local sont refusés, les redirections sont limitées (5, HTTPS seulement),
  et l'interface affiche une raison courte au lieu de la sortie brute de curl.
- Désinstallation : le nom du compte ordinateur créé par la jonction Active Directory est conservé, pour qu'une
  jonction après réinstallation réutilise le compte au lieu de le refuser comme « pas créé par ce firewall ».
- Privilèges : avec le privilège « policy », la page de la configuration générée n'affiche plus la configuration
  Kerberos, la page de blocage ni la configuration du serveur WPAD.
- Durcissement : les valeurs finissant par un retour à la ligne sont refusées par tous les champs ; le keytab écrit
  par la jonction n'est jamais lisible par les autres utilisateurs, même un instant ; la jonction refuse un nom
  d'utilisateur commençant par « - » ; une demande de jonction laissée par un plantage est supprimée ; le script du
  service WPAD vérifie que son fichier pid désigne bien son serveur web ; l'assistant de vérification des noms
  refuse une entrée mal formée.
- Suppression du point d'API inutilisé `service/fix`.
- Documentation : noms des pages et libellés alignés sur l'interface.

### 0.5.3 (2026-12-04)
- Sécurité : le privilège « policy » pouvait atteindre les réglages généraux, la page de blocage et Active Directory
  en appelant `settings/get_` ou `settings/set_` (la correction de la 0.4.1 était incomplète). Le privilège liste
  maintenant chaque point d'accès par élément, et les deux points d'accès du modèle entier vérifient eux-mêmes le
  privilège complet. Ces deux points d'accès étaient aussi atteignables par les contrôleurs de l'assistant et des
  catégories (`wizard/get`, `categories/set`…) : tous les contrôleurs liés au modèle partagent maintenant cette
  vérification, et le privilège ne liste plus que `wizard/apply`, `categories/list` et `categories/add`.
- Correction : le changement quotidien du mot de passe de l'ordinateur ne génère plus la configuration Squid (il
  appliquait des réglages enregistrés mais jamais appliqués, sans les règles du pare-feu). Il recharge seulement
  Squid pour le nouveau keytab, et réessaie au contrôle quotidien suivant si ce rechargement échoue.
- L'adresse MAC d'exemple d'un message de validation est maintenant une adresse réservée à la documentation.
- Textes : la configuration générée cite le menu Proxy, l'aide du WPAD cite le port du serveur web WPAD (8008 par
  défaut, pas 80), les messages citent les pages (Réglages > Général, Réglages > Active Directory, Objets > Adresses
  du proxy explicite) au lieu des onglets de l'ancienne page unique. Traduction française ajoutée pour deux messages
  Active Directory.

### 0.5.2 (2026-12-04)
- Correction pour OPNsense 26.7.10, qui a supprimé l'ancienne fonction `mwexec()` : le hook de démarrage (lancement
  du serveur WPAD) et celui du changement d'adresse (rechargement de Squid) échouaient avec « Call to undefined
  function mwexec() ». Ils utilisent maintenant `mwexecf()`.

### 0.5.1 (2026-12-04)
- Correction : le serveur web WPAD ne s'arrête plus après un redémarrage. Une génération de la configuration hors
  Appliquer (le changement quotidien du mot de passe de l'ordinateur) supprimait la configuration du serveur WPAD,
  rangée dans le même dossier : le serveur continuait de tourner jusqu'au redémarrage suivant, puis ne démarrait plus.
  Le générateur ne touche plus à ce fichier.

### 0.5.0 (2026-12-04)
- **Joindre le domaine Active Directory** comme compte ordinateur (Réglages > Active Directory) : le firewall crée son
  compte ordinateur et son keytab avec `msktutil` (nouvelle dépendance), à l'aide d'un compte autorisé à ajouter des
  ordinateurs dont le mot de passe n'est jamais enregistré. Vérifications avant (nom d'ordinateur non utilisé par une
  autre machine, noms de service libres) et après (le keytab fonctionne). Vérification quotidienne du mot de passe
  de l'ordinateur (changé tous les 30 jours). Quitter le domaine supprime le compte.
- Le test Kerberos utilise le compte ordinateur quand le keytab en contient un ; la clé la plus récente de chaque
  principal est affichée.
- Les textes venant de l'API ne sont plus échappés deux fois (`&lt;` affiché au lieu de `<`) : OPNsense échappe déjà
  les réponses de l'API.
- L'icône du menu Proxy est alignée avec les autres entrées du menu.
- Un nouveau keytab (jonction, envoi, changement de mot de passe) compte comme une modification, l'Apply recharge
  donc Squid : ses helpers Kerberos gardent le keytab en mémoire. Le changement de mot de passe quotidien recharge
  Squid lui-même.

### 0.4.2 (2026-12-04)
- Traduction ajoutée pour le message du testeur sur les clients donnés par adresse MAC.
- Paquets indépendants de la version (`PLUGIN_NO_ABI`) : un seul paquet pour toutes les versions d'OPNsense.
- Dépôt de paquets signé sur GitHub Pages, vérifications CI et construction sous Linux.
- Installé ou supprimé en ligne de commande, le plugin est inscrit dans (retiré de) la liste des plugins du firmware :
  plus de « misconfigured » dans Système > Firmware > Plugins.

### 0.4.1 (2026-11-27)
- Sécurité : les adresses du pare-feu lui-même refusées via le proxy comprennent maintenant les adresses réelles des
  interfaces (IPv4 en DHCP / PPPoE, toutes les adresses IPv6), dans un fichier mis à jour à chaque changement
  d'adresse (hook newwanip).
- Sécurité : le droit « politique » n'accède plus aux réglages généraux, de page de blocage et Active Directory
  (`settings/get`, `settings/set`) : seulement aux endpoints par élément (réseaux, règles, objets…).

### 0.4.0 (2026-11-27)
Première version publiée dans ce dépôt. Les versions sont renumérotées : les versions internes précédentes
(numérotées de 1.x à 4.0) n'ont jamais été publiées.
- Paquet `os-proxypolicies` construit avec l'outillage officiel des plugins ; dépend d'os-squid. La suppression du
  paquet efface tout ce que le plugin a généré (config Squid, règles du pare-feu, option DHCP WPAD, entrées PAC, alias,
  données, keytab) ; les réglages restent dans config.xml.
- Aucun fichier du paquet n'est modifié pendant le fonctionnement : les libellés français du menu et le masquage du
  menu os-squid vont dans une surcouche de menu générée.
- Catalogue : listes intégrées « Windows essentiels » (test de connexion, vérification des certificats, SmartScreen,
  ajoutée comme exception pour tous les réseaux), « Windows Update et Microsoft Edge », « Connexion Microsoft 365 ».
- Testeur : en transparent, un nom qui a la même adresse qu'un hôte d'une exception « Direct » est signalé direct.
- Fonctions principales (des versions internes) : mode du proxy par réseau (transparent, explicite, les deux) et
  action par défaut, une seule liste de règles ordonnée, groupes de clients, listes de domaines et catégories
  téléchargeables, horaires, exceptions (via le proxy ou directes), options anti-contournement, authentification unique
  Active Directory (Kerberos) avec règles par groupe, adresse partagée du proxy explicite, WPAD (option DHCP 252 et un
  petit serveur web), accès temporaire, journal en direct et connexions ouvertes, rapports, testeur de politique,
  export / import, assistant de mise en place, traduction française ; le plugin pilote les réglages os-squid dont il a
  besoin et l'Apply est transactionnel (Squid vérifie la configuration avant tout changement).

## Amorçage du dépôt (`techone-repo`)

### 0.2.3 (2026-12-05)
- La deuxième clé de signature s'appelle maintenant `tech-one-2026-backup` (`tech-one-pkg2` dans la 0.2.2). Même clé,
  seul le nom de son fichier d'empreinte change.

### 0.2.2 (2026-12-05)
- Deuxième clé de signature de confiance (`tech-one-pkg2`, gardée hors ligne) : le dépôt peut encore être signé, et
  la première clé révoquée, si la clé utilisée par la publication est perdue ou volée.

### 0.2.1 (2026-12-04)
- Plus de fichier de version du firmware : une resynchronisation de la liste des plugins (par exemple pendant une mise
  à jour d'OPNsense) enregistrait le paquet comme plugin, affiché dans Système > Firmware > Plugins comme
  « techone-repo (missing) » avec un bouton d'installation. L'installation de la 0.2.1 le retire de la liste.

### 0.2.0 (2026-12-04)
- Renommé depuis `os-techone-repo` : ce n'est plus un plugin, il apparaît dans Packages (sans bouton de suppression).
- Adresse du dépôt `https://opnsense-pkg.tech-one.ch/repo` (l'ancienne adresse GitHub Pages y redirige).

### 0.1.0 (2026-12-03)
- Première version : configuration du dépôt signé Tech-One et empreinte de la clé de signature 2026.
