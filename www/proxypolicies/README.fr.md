[English version](README.md)

# Proxy Policies (os-proxypolicies) — référence technique

Proxy Policies est un plugin OPNsense qui pilote le proxy web Squid (`os-squid`) depuis un seul ensemble de pages : un
mode de proxy par réseau (transparent et/ou explicite), une seule liste ordonnée de règles pour les deux modes,
l'authentification unique Active Directory, la publication WPAD/PAC, les accès temporaires, les journaux et les rapports.

- Paquet `os-proxypolicies` (versions : voir le [journal des modifications](../../CHANGELOG.fr.md)) : un travail en cours, pas un produit fini. Le modèle et les pages
  peuvent encore changer avant la 1.0.
- Le HTTPS n'est jamais déchiffré : les décisions sur le HTTPS utilisent le nom annoncé (SNI pour le trafic intercepté,
  l'hôte du `CONNECT` pour le proxy explicite).
- Guide utilisateur : [GUIDE.fr.md](GUIDE.fr.md). Notes de version : [CHANGELOG.fr.md](../../CHANGELOG.fr.md).

## Prérequis
- OPNsense 26.7 avec `os-squid` (dépendance du paquet). IPv4 uniquement.
- Une autorité de certification choisie dans les réglages du plugin quand le HTTPS transparent est utilisé (Squid en a
  besoin pour un listener ssl-bump même si rien n'est déchiffré ; ne jamais l'installer sur les clients).
- Pour Active Directory : un compte autorisé à ajouter un ordinateur au domaine (jonction, recommandé) ou un keytab de service Kerberos pour `HTTP/<nom DNS du proxy>`, et des clients qui joignent le proxy par ce nom.

## Modèle de configuration
Stocké dans `config.xml` sous `//OPNsense/proxypolicies` (version du modèle : voir `ProxyPolicies.xml`), il fait donc partie des sauvegardes
OPNsense. Le keytab Active Directory n'est **pas** dans le modèle (ni dans les sauvegardes, ni dans l'export/import).

| Nœud | Contenu |
|---|---|
| `general` | activation, port explicite (3128 par défaut), gestion du PAC, CA pour l'interception HTTPS, port WPAD (8008 par défaut), affichage du menu os-squid, textes de la page de blocage |
| `auth` | realm Kerberos, contrôleurs de domaine (vide = recherche DNS SRV), cache des groupes (minutes) |
| `networks` | interface, mode (`transparent`, `explicit`, `both`), action par défaut (refuser, autoriser, autoriser et journaliser = apprentissage), options anti-contournement, limites de débit, authentification (`none`/`kerberos`) et groupes de clients exemptés, adresse explicite |
| `rules` | séquence, action autoriser/refuser, mode (les deux/transparent/explicite), sources (réseaux, groupes de clients, groupes AD), destinations (listes de domaines ou toute destination), horaire facultatif |
| `bypasses` | exceptions : *via le proxy* (noms, jamais inspectés) ou *direct* (sans proxy, règle de passage pare-feu + NAT facultatifs) |
| `clients` | groupes de clients : IP/CIDR, adresses MAC, hôtes statiques Dnsmasq, alias hôte/réseau du pare-feu |
| `domainlists` | une entrée par ligne (`.example.lan` = le domaine et ses sous-domaines, `example.lan` = hôte exact, `#` commentaires), URL de téléchargement et intervalle de rafraîchissement facultatifs |
| `addresses` | adresses partagées du proxy explicite : IPv4 du pare-feu (adresse d'interface ou IP virtuelle), port, nom DNS |
| `schedules` | jours et plage horaire (passage de minuit autorisé) |

## Pages (menu **Proxy**)
Tableau de bord (vérification des prérequis, modifications en attente, activité),
Réseaux, Règles (avec les exceptions et le testeur de règles), Objets (groupes de clients, listes de domaines,
catalogue, horaires, adresses partagées), Accès temporaire, Journal (journal en direct, connexions ouvertes, liste
d'apprentissage), Rapports, Réglages (général, page de blocage, Active Directory, moteur Squid, export/import,
configuration générée), Assistant de mise en place. URL : `/ui/proxypolicies/` et `/ui/proxypolicies/index/<page>`.

## Ordre de décision
Chaque requête, explicite ou transparente, est décidée dans cet ordre (la première correspondance l'emporte) :

1. Contrôles de sécurité : gestionnaire de cache de Squid, adresses du pare-feu lui-même, autres réseaux, `CONNECT` vers des ports non SSL, ports dangereux.
2. Blocage du DNS sur HTTPS (liste intégrée de noms et d'adresses de résolveurs), s'il est activé sur le réseau.
3. Transparent uniquement : vérification nom/adresse (le nom doit se résoudre vers l'adresse contactée), si elle est activée.
4. Exceptions *via le proxy* (les exceptions *directes* agissent avant Squid : pas de redirection, `DIRECT` dans le fichier PAC).
5. Blocage des destinations internes (adresses privées, CGNAT et link-local), s'il est activé.
6. Authentification Active Directory pour les clients explicites des réseaux Kerberos (pas de ticket valide = `407`), sauf les clients exemptés.
7. Accès temporaires accordés.
8. Règles, par séquence.
9. Action par défaut du réseau du client, puis refus.

Le testeur de règles (`Generator::simulate()`) et le générateur (`Generator::build()`) suivent le même plan de décision
(`Generator::plan()`) : le testeur montre donc l'exception, la règle ou l'action par défaut que Squid appliquera.

## Fonctionnement
**Appliquer** (`POST /api/proxypolicies/service/reconfigure`) écrit les valeurs os-squid dont le plugin a besoin,
recharge le template os-squid, puis lance `configctl proxypolicies apply` : les fichiers actuels du plugin sont
sauvegardés, les nouveaux écrits, et toute la configuration Squid est vérifiée avec `squid -k parse`. En cas d'erreur,
les fichiers du plugin et les valeurs os-squid sont restaurés et rien n'est rechargé. Si la vérification passe, il
synchronise les entrées PAC, les alias, le WPAD et le menu, enregistre un instantané (`/var/proxypolicies/applied.json`)
et ne recharge Squid et le pare-feu que si quelque chose a changé. Rien ne change sur le pare-feu avant Appliquer.

**Configuration Squid générée** : `/usr/local/etc/squid/pre-auth/60-proxypolicies.conf` plus un fichier de domaines
par règle dans `/usr/local/etc/squid/proxypolicies/`.
- Explicite : un `http_port <ip>:<port>` par point d'écoute (adresse d'interface ou adresse partagée), sans ssl-bump :
  le HTTPS est un tunnel `CONNECT` et un refus est un vrai `403`. Les requêtes FTP des clients explicites suivent les
  mêmes règles.
- HTTP transparent : le listener d'interception d'os-squid sur `127.0.0.1:3128`.
- HTTPS transparent : le plugin écrit son propre `https_port 127.0.0.1:<port> intercept ssl-bump` avec `peek` à
  l'étape 1, puis chaque règle en `splice` (autorisé) ou `terminate` (refusé). L'inspection SSL d'os-squid doit être
  désactivée.
- Toutes les ACL `dstdomain` utilisent `-n` (pas de résolution inverse des URL en IP). Les noms internationalisés sont
  convertis en punycode.
- Groupes de clients : IP → `src`, MAC → `arp` (clients directement connectés uniquement), hôtes Dnsmasq et alias
  résolus en adresses au moment d'Appliquer (un changement de leur côté nécessite un nouvel Appliquer).
- Horaires → ACL `time` de Squid ; débit → delay pools de classe 3 (ignoré avec un avertissement si os-squid utilise
  déjà des delay pools).
- Page de blocage : `ERR_PROXYPOLICIES_BLOCKED` écrite dans le répertoire des erreurs de Squid (HTTP et HTTP
  transparent uniquement ; les navigateurs n'affichent jamais de page du proxy pour un `CONNECT` refusé).

**Règles du pare-feu** (hook `proxypolicies_firewall()` dans `/usr/local/etc/inc/plugins.inc.d/proxypolicies.inc`).
Le hook ne charge que le plan pf enregistré au dernier Appliquer : un rechargement du filtre lancé ailleurs n'applique
donc jamais des modifications en attente.
- Transparent : `rdr pass` TCP 80 (et 443 quand une CA est choisie) depuis le réseau vers tout sauf le pare-feu.
- Explicite : passage depuis le réseau vers son adresse et son port de proxy.
- Exceptions directes : `no rdr`, plus une règle de passage et un NAT sortant facultatifs.
- Anti-contournement : blocage de QUIC (UDP 80/443) et du DNS sur TLS (TCP/UDP 853) depuis le réseau.

**Réglages os-squid pilotés par Appliquer** (`OsSquid.php`, affichés sur le Tableau de bord ; rien n'est touché tant
que le plugin est désactivé) : Squid activé, proxy HTTP transparent actif (s'il existe un réseau transparent),
inspection SSL d'os-squid désactivée, « SSL no bump sites » vide, la CA choisie dans le plugin, interfaces explicites
gérées retirées des interfaces du Forward Proxy d'os-squid. Modifier les réglages os-squid depuis Appliquer
nécessite le privilège de la page os-squid. Le menu Squid d'origine est masqué par défaut
(option `general.show_squid_menu`) ; `/ui/proxy` fonctionne toujours.

**PAC / WPAD** : les entrées PAC marquées `proxypolicies` dans os-squid sont réécrites à l'application seulement
lorsqu'elles diffèrent. Serveur WPAD facultatif (`Wpad.php`, `scripts/proxypolicies/wpad.sh`, service
`proxypolicies-wpad`) : un second lighttpd sur `<adresse du proxy>:<port wpad>` qui ne sert que `wpad.dat` /
`proxy.pac`, l'option DHCP 252 dans Dnsmasq et une règle de passage du pare-feu. Le WPAD par DNS (port 80) n'est pas
pris en charge.

**Active Directory / Kerberos** (clients explicites uniquement) :
- **Jonction** (0.5.0, `scripts/proxypolicies/adjoin.php`, `msktutil`, une dépendance du paquet) : avec un compte
  autorisé à ajouter des ordinateurs, le firewall crée son compte ordinateur (`--computer-name`, par défaut le nom
  d'hôte, `--base` OU facultatif), les principaux de service `HTTP/<chaque nom DNS du proxy explicite>`, clés AES
  uniquement, et le keytab. Avant : refus si le nom d'ordinateur est le compte d'une autre machine ou si un nom de
  service appartient à un autre compte (recherche LDAP avec le ticket de l'utilisateur). Après : `kinit -k` en tant
  que `NOM$` et `kvno -k` du service. Toutes les étapes utilisent un seul contrôleur de domaine (réglages, sinon DNS
  SRV). Les identifiants vont à configd dans un fichier lisible par root seul, supprimé aussitôt ; le mot de passe
  n'atteint `kinit` que par un pipe. Cron quotidien `adrotate` (`msktutil auto-update` : nouveau mot de passe après
  30 jours, clés précédentes conservées). `ad_leave` supprime le compte ordinateur et le keytab.
- Keytab envoyé dans l'interface vers `/usr/local/etc/squid/proxypolicies.keytab` (mode 640, root:squid). L'interface
  n'affiche que les principaux et le kvno. « Tester » lance `kinit -k`, `kvno` et une recherche de groupe avec les
  réglages enregistrés.
- `proxypolicies/krb5.conf` généré, utilisé uniquement par les helpers (`/etc/krb5.conf` n'est jamais touché),
  `negotiate_kerberos_auth` (Negotiate uniquement, jamais Basic), et un `ext_kerberos_ldap_group_acl` par règle de
  groupe (LDAP via le keytab de service, groupes imbriqués suivis).
- Les clients doivent utiliser le proxy par son nom DNS (un ticket pour `HTTP/proxy.example.lan`) ; par adresse IP, ils
  reçoivent `407` indéfiniment. Une adresse explicite partagée (par exemple une IP virtuelle /32 sur la loopback)
  permet à tous les réseaux d'utiliser le même nom, donc un seul keytab.
- Échec fermé : realm ou keytab manquant → les clients explicites des réseaux Kerberos sont refusés (sauf les clients
  exemptés).

**Accès temporaire** : les accès accordés (IP du client ou nom d'utilisateur, nom cible ou `*`, expiration) sont dans
`/var/proxypolicies/grants.json`, vérifiés par le helper `temp_check.py` ; actifs en 10 s environ, sans Appliquer. Les
accès expirés sont purgés par cron.

**Listes téléchargées** : `configctl proxypolicies fetch [force]`, cron à la minute 17. HTTP/HTTPS uniquement, 120 s,
50 Mo, formats texte brut / fichier hosts / AdBlock `||nom^`, 2 000 000 entrées au maximum. Stockées dans
`/usr/local/etc/squid/proxypolicies-remote/<uuid>.domains` ; un téléchargement ne nécessite qu'un
`squid -k reconfigure` (vérifié d'abord, fichier précédent restauré en cas d'erreur). Un téléchargement en échec ou
vide conserve la liste précédente.

**Catalogue** : listes de blocage toutes faites (StevenBlack, HaGeZi, UT1) ajoutées comme listes de domaines
téléchargées, et trois listes d'autorisation intégrées : *Windows essentials* (test de connectivité, révocation des
certificats, mises à jour des certificats racine, SmartScreen ; ajoutée comme exception *via le proxy* pour chaque
réseau, car Windows récupère ces noms sans l'authentification Kerberos de l'utilisateur), *Windows Update and Microsoft
Edge*, *Microsoft 365 sign-in* (pour les règles d'autorisation).

**Journaux et rapports** : chaque ligne de décision marque la transaction (`annotate_transaction`) avec une référence
(`allow:r_<id>`, `deny:safety`, `deny:doh`, `deny:auth`, `allow:n_<if>`...). Journal propre
`/var/log/squid/proxypolicies.log` (listeners du plugin uniquement, nom d'utilisateur inclus), rotation quotidienne,
14 fichiers conservés. Les connexions ouvertes viennent du gestionnaire Squid sur `127.0.0.1:3127`. Les rapports
(24 h / 7 j / 30 j) agrègent le journal courant et les journaux archivés.

## Installer, mettre à jour, supprimer (paquet)
```sh
pkg add /tmp/os-proxypolicies-<version>.pkg   # install or update, then press Apply in the GUI
pkg delete os-proxypolicies               # remove
```
- Scripts standard des plugins (`plugins.mk`) : redémarrer configd, lancer les migrations du modèle, vider les caches
  de l'interface.
- `+POST_INSTALL` : redémarrer cron, générer la surcouche du menu, redémarrer le serveur WPAD s'il est configuré. Squid
  et les règles du pare-feu ne sont réécrits que par Appliquer.
- `+PRE_DEINSTALL` / `+POST_DEINSTALL` (suppression uniquement, ignorés lors des mises à jour) : arrêter le serveur
  WPAD ; supprimer les fichiers Squid générés, `/var/proxypolicies` (sauf `adjoin.json`, le nom du compte
  ordinateur créé par la jonction, pour qu'une jonction ultérieure reconnaisse son propre compte), les listes téléchargées, les pages de blocage, la
  surcouche du menu et le **keytab** ; supprimer les entrées marquées `proxypolicies` dans les autres composants
  (option 252 de Dnsmasq, entrées PAC, alias du pare-feu) ; recharger cron, Squid, Dnsmasq et le pare-feu. Squid
  tourne alors avec la seule configuration os-squid ; les valeurs os-squid réglées par le plugin restent telles quelles.
- Les réglages restent dans `config.xml` (`//OPNsense/proxypolicies`), comme pour tout plugin : une réinstallation +
  Appliquer restaure tout sauf le keytab : rejoindre le domaine (le compte ordinateur est toujours dans Active
  Directory et est réutilisé), ou renvoyer le keytab.
- Aucun fichier du paquet n'est modifié à l'exécution (`pkg check -s os-proxypolicies` reste propre) : les changements
  du menu (libellés traduits, menu os-squid masqué) vont dans une surcouche générée
  `models/OPNsense/ProxyPoliciesMenu/Menu/Menu.xml`.
- Installé depuis le dépôt signé Tech-One, le paquet apparaît et se met à jour dans Système > Firmware > Plugins
  (voir le README du dépôt). Installé depuis un fichier avec `pkg add`, il est affiché comme venant d'un dépôt inconnu.

## Construire le paquet
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies   # -> dist/os-proxypolicies-<version>.pkg
```
Le plugin suit l'arborescence d'`opnsense/plugins` (`Makefile` avec `PLUGIN_*`, `pkg-descr`, `src/`, scripts `+*`).
`build-pkg.sh` télécharge `Mk/`, `Templates/` et `Scripts/` d'`opnsense/plugins` à un commit fixe dont la somme est vérifiée (tag 26.7)
et lance `make package` sur l'hôte de construction (un hôte OPNsense/FreeBSD avec pkg, make et os-squid). Seul
`/tmp/opnsense-plugin-build` y est utilisé et rien n'est installé. `MAKE_ARGS="PLUGIN_REVISION=1"` construit une
révision.

## Installation de développement (sans paquet)
```sh
SSH_CMD="ssh root@firewall" dev/install.sh     # back up config.xml, copy src/, restart configd, run migrations; then Apply
SSH_CMD="ssh root@firewall" dev/uninstall.sh   # remove files and generated Squid files, reload Squid and the firewall
```
`dev/uninstall.sh` conserve les réglages et laisse les entrées PAC, les alias et l'option DHCP 252 marqués
`proxypolicies` (à supprimer dans l'interface) ; il supprime le keytab. Convertir une installation de développement en
paquet laisse des copies `.pkgsave` des fichiers qui différaient : supprimez-les.

## API (base `/api/proxypolicies/`)
| Contrôleur | Points d'accès |
|---|---|
| `settings` | `get`, `set` ; `{search,get,add,set,del,toggle}_{network,rule,bypass,client,domain_list,schedule,address}` ; `add_to_list` (POST `list`, `entries`) |
| `service` | `reconfigure` (POST, Appliquer), `status`, `fix` (POST), `show` (fichiers générés), `osquid`, `create_ca`, `log`, `learned`, `stats`, `test` (POST `client`, `url`, `mode`, utilisateur AD facultatif), `lists`, `fetch` (POST), `keytab`, `keytab_upload` (POST, base64), `kerberos_test` (POST), `ad_status`, `ad_join` / `ad_leave` (POST `user`, `password`) |
| `log` | `tail`, `active` (connexions ouvertes) |
| `reports` | `get` |
| `temp` | `search`, `add`, `del` |
| `categories` | `list`, `add` |
| `backup` | `export`, `import` (JSON du modèle, keytab exclu) |
| `wizard` | `apply` |

Actions configd : `proxypolicies apply|log|fetch|tail|active|report|temp` et `proxypolicieswpad start|stop|restart|status`.

## Fichiers sur le pare-feu
| Chemin | Rôle |
|---|---|
| `/usr/local/opnsense/mvc/app/{models,controllers,views}/OPNsense/ProxyPolicies/` | modèle, générateur, traductions, API, pages |
| `/usr/local/opnsense/scripts/proxypolicies/` | scripts configd, helpers Squid (`sni_check.py`, `temp_check.py`), WPAD, rapports |
| `/usr/local/etc/inc/plugins.inc.d/proxypolicies.inc` | hook du pare-feu, service WPAD, tâches cron |
| `/usr/local/etc/squid/pre-auth/60-proxypolicies.conf` | configuration Squid générée |
| `/usr/local/etc/squid/proxypolicies/` | fichiers de domaines des règles, `krb5.conf`, page de blocage, fichiers WPAD |
| `/usr/local/etc/squid/proxypolicies-remote/` | listes téléchargées (`<uuid>.domains` + statut `.json`) |
| `/usr/local/etc/squid/proxypolicies.keytab` | keytab Kerberos (secret, pas dans config.xml) |
| `/var/proxypolicies/` | sauvegarde et instantané d'Appliquer, accès temporaires, cache des rapports |
| `/var/log/squid/proxypolicies.log` | journal des décisions (`/usr/local/etc/newsyslog.conf.d/proxypolicies`) |

## Privilèges
| Privilège | Portée |
|---|---|
| `page-services-proxypolicies` | toutes les pages et API (réglages, keytab, export/import) |
| `page-proxypolicies-policy` | réseaux, règles, objets, assistant, testeur, Appliquer (endpoints par élément seulement : pas les réglages généraux, de page de blocage ni Active Directory) |
| `page-proxypolicies-log` | journal et rapports, en lecture seule |
| `page-proxypolicies-temporary` | accès temporaire uniquement |

Appliquer peut créer des règles de pare-feu (exceptions directes avec passage + NAT, destinations internes
débloquées) : ne donnez les privilèges de politique qu'aux personnes à qui vous confiez les règles du pare-feu.

## Limites connues
- Sans la vérification nom/adresse, les clients transparents peuvent annoncer un nom autorisé et joindre une autre
  adresse. Avec elle, les sites derrière un CDN dont les réponses DNS changent rapidement peuvent être refusés.
- Le HTTPS n'est pas déchiffré : pas de filtrage sur le chemin de l'URL, pas d'exception à l'intérieur d'un joker, le
  domain fronting et l'Encrypted Client Hello sont invisibles (les noms externes ECH sont refusés sauf s'ils sont
  autorisés).
- Le mode transparent redirige uniquement TCP 80/443 et l'IPv4 ; bloquez le trafic web IPv6 dans les règles du
  pare-feu (le Tableau de bord avertit).
- Un site HTTPS refusé via le proxy explicite affiche la page d'erreur du navigateur, pas la page de blocage.
- Les règles de groupe AD dépendent de la joignabilité des contrôleurs de domaine (une erreur du helper vaut « pas de
  correspondance ») : préférez des règles d'autorisation par groupe avec un refus par défaut plutôt que des règles de
  refus par groupe.
- Inspection SSL d'os-squid activée : mode dégradé, les règles de refus HTTPS et les actions par défaut « autoriser » ne
  sont pas appliquées (avertissement sur le Tableau de bord).
- Traductions : anglais et français uniquement.

## Traductions
OPNsense ne traduit que les plugins officiels : le plugin embarque donc ses propres textes (`L10n.php`, `L10nFr.php`,
`L10nView.php`), indexés par le texte anglais. Français si la langue de l'interface de l'utilisateur (sinon la langue
du système) commence par `fr`, anglais sinon. Pour ajouter un texte, l'utiliser en anglais et ajouter le texte français
dans `L10nFr::strings()` :
```sh
tools/i18n.py missing          # English strings without a French translation
tools/i18n.py add fr.json      # merge {"English": "Français", ...} into L10nFr.php
```

## Test de parité
`tests/parity.py` compare, pour chaque cas, la décision du testeur de règles avec la décision que Squid journalise
réellement après une vraie requête depuis un client. À lancer après toute modification du générateur. Copiez
`tests/cases.example.txt` et adaptez-le à vos réseaux et à vos règles (`client_var client_ip mode url [ad_user]`).
```sh
API=https://firewall/api API_KEY=... API_SECRET=... PROXY=http://proxy.example.lan:3128 \
CLIENT_A="ssh root@client-a" CLIENT_B="ssh root@client-b" tests/parity.py tests/cases.txt
```
Code de sortie 1 quand un cas diffère.

Licence : AGPL-3.0, voir [LICENSE](../../LICENSE).
