[English version](GUIDE.md)

# Guide d'utilisation — Proxy Policies (plugin OPNsense)

Menu **Proxy** (paquet `os-proxypolicies`). L'interface est en français si la langue OPNsense de l'utilisateur est le français,
sinon en anglais. Détails techniques : [README.fr.md](README.fr.md).

Rien n'est appliqué tant qu'on n'a pas cliqué sur **Appliquer** (bandeau orange « non appliqué » sur chaque page). L'Apply
vérifie toute la config Squid (`squid -k parse`) : si Squid la refuse, rien ne change (ni Squid, ni le pare-feu, ni
les réglages Squid d'origine) et l'erreur s'affiche.

---

## 0. Installer / mettre à jour / enlever
1. Installer d'abord le plugin **os-squid** (Système > Firmware > Plugins).
2. Copier le paquet `os-proxypolicies-<version>.pkg` sur le pare-feu (ex. `scp` dans `/tmp`).
3. Installer (ou mettre à jour) en SSH : `pkg add /tmp/os-proxypolicies-<version>.pkg`.
4. Ouvrir **Proxy** et cliquer sur **Appliquer** (rien ne change avant).
5. Enlever : `pkg delete os-proxypolicies`. Tout ce que le plugin avait généré disparaît (config Squid, règles pare-feu,
   option DHCP WPAD, entrées PAC, alias, keytab). Les **réglages restent** dans config.xml : une réinstallation +
   Appliquer remet tout, sauf le keytab AD : rejoignez le domaine, ou renvoyez le keytab.
6. Ou depuis le dépôt de paquets signé Tech-One : une fois ajouté au firewall (voir le README du dépôt), le plugin s'installe et se met à jour depuis Système > Firmware > Plugins.

## 1. Prérequis (une seule fois)

1. Plugin **os-squid** installé (Système > Firmware > Plugins). C'est tout : **le plugin pilote Squid lui-même**.
   À l'Apply, il active Squid, le mode transparent, coupe l'« inspection SSL » d'os-squid, copie la CA choisie et
   retire ses réseaux des « Proxy interfaces » d'os-squid. Réglages > **Moteur Squid** montre ces valeurs.
2. Si un réseau est en **transparent** : une **CA** (Réglages > Général), ou bouton **« Créer une CA »**. Rien n'est
   déchiffré : la CA sert seulement à Squid pour lire le nom du site (SNI). Elle n'est jamais installée sur les clients.
3. Le menu d'origine « Services > Proxy Web Squid » est **masqué** (pour ne pas modifier les mêmes réglages à deux
   endroits). Pour les réglages avancés (cache, ICAP, proxy parent…) : Réglages > Moteur Squid > lien « Réglages avancés
   de Squid », ou case « Afficher le menu Squid d'origine ».

Le plus simple pour démarrer : **Proxy > Assistant** (interface, mode, liste blanche/noire, AD, WPAD).

## 2. Pages du menu Proxy

| Page | À quoi elle sert |
|---|---|
| Tableau de bord | Une carte par réseau, prérequis (avec lien vers la page qui corrige), compteurs du jour, connexions ouvertes, accès temporaires |
| Réseaux | Un réseau = une interface : mode, action par défaut, anti-contournement, débit, adresse explicite, authentification, WPAD |
| Règles | UNE liste de règles (flèches pour l'ordre), les Exceptions, et le Testeur |
| Objets | Groupes de clients, listes de domaines (+ **catalogue** de catégories), horaires, adresses du proxy explicite |
| Accès temporaire | Ouvrir un site (ou tout) à un client ou un utilisateur AD pour une durée, sans Apply |
| Journal | En direct, connexions ouvertes, mode apprentissage ; « + » ajoute un nom à une liste, « 1 h » ouvre temporairement |
| Rapports | Sites, refus, utilisateurs, clients, par réseau, par heure (24 h / 7 j / 30 j) |
| Réglages | Général (CA, WPAD, menu Squid), page de blocage, Active Directory, moteur Squid, sauvegarde (export/import), configuration générée |
| Assistant | Mise en place d'un réseau en 4 étapes |

Droits (Système > Accès > Groupes) : « Proxy: all pages » (tout), « Proxy: policy » (réseaux, règles, objets, Apply),
« Proxy: log and reports » (lecture seule), « Proxy: temporary access » (helpdesk). Un Apply qui doit changer les
réglages Squid / Dnsmasq demande aussi le droit sur ces pages.

## 3. Mettre un réseau derrière le proxy

Réseaux > **+** :
1. **Interface** : le réseau (avec une IPv4 statique).
2. **Mode** :
   - **Transparent uniquement** : rien à régler sur les clients. Le HTTP et le HTTPS (ports 80/443) passent par le proxy.
     Pas d'authentification possible.
   - **Explicite uniquement** : les clients utilisent le proxy (réglé à la main, par PAC ou par WPAD).
   - **Transparent et explicite** : les clients configurés utilisent le proxy explicite, les autres sont redirigés.
3. **Action par défaut** : ce qui arrive quand aucune règle ne correspond.
   - **Refuser** = liste blanche (recommandé) ;
   - **Autoriser** ;
   - **Autoriser et journaliser** = mode apprentissage : le Journal liste les sites vus, pour construire une liste avant
     de passer à « Refuser ».
4. **Anti-contournement** (laisser coché) :
   - **QUIC, DNS over TLS, DNS over HTTPS** : bloqués ;
   - **Vérifier les noms** : en transparent, empêche un client d'annoncer un nom autorisé pour joindre un autre serveur ;
   - **Bloquer les destinations internes** : le proxy ne doit pas ouvrir les autres réseaux internes que le pare-feu ferme.
5. **Débit** (facultatif) : limite en Mbit/s pour le réseau entier et/ou par client.

## 4. Écrire des règles

Règles > **+**. Une règle = **action** (Autoriser / Refuser) + **mode** (transparent, explicite ou les deux) + **sources**
+ **destinations**, et en option un **horaire** et des **groupes AD**.
- **Sources** : des réseaux et/ou des groupes de clients (Objets). Vide = tous les réseaux gérés.
- **Destinations** : des listes de domaines, ou « Toutes destinations ».
  - `.example.com` = le domaine et tous ses sous-domaines ;
  - `www.example.com` = ce nom exact.
- **Ordre** : du plus petit numéro (séquence) au plus grand. La première règle qui correspond décide.
- Avant de cliquer sur Appliquer, vérifiez avec **Règles > Testeur de règles**.

Objets :
- **Groupes de clients** : adresses IP ou réseaux, adresses MAC, hôtes DHCP (réservations dnsmasq), alias du pare-feu.
- **Listes de domaines** : un nom par ligne, `#` pour un commentaire. Les noms accentués sont acceptés (`zürich.ch`).
  En option, une **URL** de liste à télécharger (formats : un nom par ligne, fichier hosts, AdBlock `||nom^`),
  mise à jour toutes les N heures. Si un téléchargement échoue, l'ancienne liste est gardée et l'erreur est affichée.
- **Horaires** : jours + heures. « 22:00 à 06:00 » passe minuit : du soir jusqu'au lendemain matin.

## 5. Exceptions

- **Via le proxy** (des noms seulement) : toujours autorisé pour les réseaux choisis, avant toutes les règles.
- **Direct** : pas de proxy du tout. En transparent, ce trafic n'est pas redirigé ; en explicite, le PAC renvoie
  `DIRECT`. En option, « accès direct » ajoute la règle pare-feu et le NAT. Attention : ça fonctionne **par IP**, donc les
  autres sites hébergés sur les mêmes IP (CDN) passent aussi en direct.

## 6. Adresse partagée du proxy explicite

Par défaut, chaque réseau utilise l'IP de sa propre interface (ex. `192.0.2.1:3128`). Pour donner **un seul nom de
proxy** à plusieurs réseaux (obligatoire pour l'authentification Active Directory) :
1. Objets > **Adresses du proxy explicite** > **+** :
   - nom (ex. `Proxy_AD`) ;
   - adresse choisie dans la liste des IP du pare-feu ;
   - port ;
   - **nom DNS** (ex. `proxy.example.lan`), qui doit correspondre à un enregistrement A dans le DNS / l'AD.
2. Dans chaque réseau concerné : **Adresse du proxy explicite** = cette adresse.
3. Appliquer. Le PAC donne alors `PROXY <nom DNS>:<port>`, et le pare-feu autorise chaque réseau vers cette adresse.

Pour une adresse dédiée, créez d'abord une IP virtuelle (Interfaces > IP virtuelles, type « IP Alias », interface
« Loopback », ex. `198.51.100.1/32`). Les réseaux situés derrière un autre routeur ont besoin d'une route vers elle.
Les règles décident toujours selon l'adresse du client : chaque réseau garde sa politique, même avec une adresse commune.

## 7. Active Directory (authentification unique Kerberos)

Ce que ça fait : un PC Windows joint au domaine utilise le proxy **sans saisir de mot de passe**. Squid sait quel
utilisateur navigue (il apparaît dans le Journal), et les règles peuvent viser des **groupes AD**.
Ça ne marche qu'en **explicite** : en transparent, le proxy ne peut pas demander d'identification.

### 7.0 Le plus simple : joindre le domaine (compte ordinateur)
Depuis la 0.5.0, le firewall peut rejoindre Active Directory comme un membre Windows : il crée **son propre compte
ordinateur** et son keytab, rien n'est à préparer sur un contrôleur de domaine (les points 2 et 3 de la section 7.1
ne sont alors pas nécessaires).
1. **DNS** : un enregistrement A pour le nom du proxy, ex. `proxy.example.lan`, et les réseaux réglés sur Active
   Directory utilisent une adresse explicite partagée avec ce nom (Objets > Adresses du proxy explicite).
2. Réglages > **Active Directory** : **Realm**, éventuellement **Nom de l'ordinateur** (par défaut : le nom d'hôte
   du firewall ; il doit être unique dans le domaine) et **Unité d'organisation** (ex. `OU=Firewalls`), Enregistrer.
3. **Joindre le domaine** : indiquer un compte autorisé à ajouter des ordinateurs (par défaut, tout utilisateur du
   domaine peut en ajouter 10) et son mot de passe. Le mot de passe ne sert qu'à cette opération, il n'est jamais
   enregistré.
4. Le plugin vérifie que le nom d'ordinateur et le nom de service `HTTP/proxy.example.lan` sont libres, crée le compte
   ordinateur, écrit le keytab, le vérifie, puis affiche les étapes. Cliquer sur **Appliquer**.
5. Le mot de passe du compte ordinateur est changé tous les 30 jours (vérification quotidienne), comme pour un membre
   Windows ; les clés précédentes restent dans le keytab, les utilisateurs ne sont pas dérangés.

Si le nom de service appartient déjà à un autre compte (par exemple le compte de service de la section 7.1), la
jonction s'arrête et dit lequel : retirer d'abord ce nom de ce compte sur un contrôleur de domaine
(`setspn -D HTTP/proxy.example.lan svc-proxy`), puis joindre. **Quitter le domaine** supprime le compte ordinateur
(un compte autorisé à le supprimer est demandé) et le keytab.

### 7.1 Côté Active Directory (sur un contrôleur de domaine, PowerShell en administrateur du domaine)
1. **DNS** : un enregistrement A pour le nom du proxy, ex. `proxy.example.lan` → l'adresse du proxy explicite.
2. **Compte de service** : un utilisateur normal, ex. `svc-proxy`, avec un mot de passe qui n'expire pas, et dans
   « Compte » la case « Ce compte prend en charge le chiffrement AES 256 bits » cochée.
3. **SPN + keytab** (une seule commande ; le realm en MAJUSCULES) :
   ```
   ktpass -princ HTTP/proxy.example.lan@EXAMPLE.LAN -mapuser EXAMPLE\svc-proxy -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out C:\temp\proxy.keytab
   ```
   Vérifier : `setspn -L svc-proxy` doit afficher `HTTP/proxy.example.lan`.
4. **Groupes** : créer les groupes utilisés dans les règles, ex. `Proxy-Internet`.

Le keytab est un secret, au même titre qu'un mot de passe : ne jamais le laisser traîner, ne jamais le mettre dans git.

### 7.2 Dans le plugin
1. Réglages > **Active Directory** :
   - **Realm** = `EXAMPLE.LAN` ;
   - **Contrôleurs de domaine** : vide = trouvés par DNS ;
   - Enregistrer.
2. **Keytab** : « Choisir le fichier » > **Envoyer**. Le fichier est stocké sur le pare-feu avec les bons droits ; il
   **n'est pas** dans `config.xml` ni dans ses sauvegardes.
3. **Tester** :
   - sans rien saisir, ça vérifie le ticket du service et la version de clé ;
   - avec un utilisateur et un groupe, ça vérifie en plus l'appartenance au groupe.
   Tout doit être vert.
4. **Adresse partagée** (Objets, section 6) avec le nom DNS du keytab, choisie dans le réseau.
5. Réseau > **Authentification** = « Active Directory ».
   - **Clients sans authentification** : groupes de clients jamais sollicités (imprimantes, serveurs, PC hors domaine).
     Seules les règles par adresse s'appliquent à eux.
   - Tous les autres clients explicites du réseau **doivent** s'authentifier, sinon ils sont refusés.
6. Règles : champ **Groupes Active Directory** (ex. `Proxy-Internet`). La règle ne s'applique qu'aux membres d'au moins
   un de ces groupes (groupes imbriqués compris).
7. **Appliquer**.

Côté PC : le navigateur doit utiliser le proxy **par son nom** (PAC/WPAD du plugin, ou réglage manuel
`proxy.example.lan:3128`). Avec l'IP à la place du nom, Kerberos ne marche pas.

Test sous Linux (paquet `krb5-user`) :
```
kinit utilisateur@EXAMPLE.LAN
curl --proxy-negotiate -U : -x http://proxy.example.lan:3128 -I https://example.com
```
(attention : c'est bien `--proxy-negotiate`, pas `--negotiate`)

### 7.3 Pièges connus
- **Contrôleurs de domaine sans PTR** (DNS inverse) : géré par le plugin (`LDAPSASL_NOCANON`). Sans ça, la lecture des
  groupes échoue avec « Local error ».
- **Heure** : le pare-feu doit être à l'heure, à 5 minutes près (NTP).
- **Cache DNS** : un nom interrogé avant d'avoir été créé reste « inexistant » jusqu'à 1 h dans Unbound
  → `unbound-control flush <nom>`.
- **Réplication AD** : un enregistrement créé sur un DC peut manquer sur l'autre → `repadmin /syncall /AdeP`.
- **`ktpass -pass *` change le mot de passe du compte** : utilisez un compte dédié au proxy.
- **Un seul nom par compte** (ktpass en AES).
- **Changement de groupe** : il est pris en compte après au plus « Cache des groupes » minutes (5 par défaut).
- **Règles de groupe « Refuser »** : si l'AD est injoignable, elles ne s'appliquent plus. Préférez une liste blanche :
  règles de groupe « Autoriser » + action par défaut « Refuser ».
- **Réinstallation du plugin** : rejoignez le domaine, ou renvoyez le keytab (la désinstallation supprime le keytab ;
  le compte ordinateur reste dans Active Directory et la jonction le réutilise).
- **Si le keytab ou le realm manque**, les clients explicites des réseaux AD sont **refusés** (erreur sur le tableau de
  bord) : rien n'est ouvert par erreur.

## 8. WPAD (configuration automatique des navigateurs)
Réseau > **« Publier le proxy par WPAD »** (réseaux explicites). À l'Apply :
- un petit serveur web du plugin sert **uniquement** `wpad.dat` sur `http://<adresse du proxy>:8008/` (port réglable
  dans Réglages > Général). L'interface web d'OPNsense reste fermée aux clients ;
- l'option DHCP 252 est publiée sur le réseau (Dnsmasq). Supprimez une option 252 créée à la main (le tableau de
  bord le signale).
Windows (« Détecter automatiquement les paramètres ») et les navigateurs qui suivent le système l'utilisent. Le WPAD par
DNS (`wpad.domaine`) n'est pas géré (il exige le port 80, pris par l'interface web).

## 9. Accès temporaire
Accès temporaire > **+** : **qui** (adresse IP du client, ou nom d'utilisateur AD), **quoi** (`*` = tout, ou un nom :
`.example.com` = le domaine et ses sous-domaines), **durée**. Actif en 10 s, **sans Apply**, et retiré tout seul à la fin.
Depuis le Journal, le bouton **« 1 h »** d'une ligne refusée fait la même chose en un clic. Les contrôles de sécurité
(pare-feu lui-même, destinations internes, DoH, authentification AD) passent toujours avant.

## 10. Catégories, sauvegarde
- Objets > Listes de domaines > **Catalogue** : 59 listes publiques (UT1, StevenBlack, HaGeZi : publicité, malware,
  réseaux sociaux, jeux d'argent…). Ajouter = une liste téléchargée chaque 24 h, à utiliser dans une règle Refuser.
  Les très grosses listes (> 500 000 noms) ralentissent l'Apply.
- Le catalogue a aussi trois **listes intégrées** à autoriser (rien à télécharger) :
  - **Windows essentiels** : test de connexion Internet de Windows (sinon « Pas d'accès Internet »), vérification des
    certificats, SmartScreen. L'ajouter crée aussi une **exception** pour tous les réseaux, car Windows fait ces requêtes
    sans la connexion AD de l'utilisateur. À ajouter sur tout réseau avec des PC Windows.
  - **Windows Update et Microsoft Edge**, **Connexion Microsoft 365** : à utiliser dans une règle Autoriser.
- Un site HTTPS refusé via le proxy explicite affiche la page d'erreur du navigateur, pas la page de blocage : les
  navigateurs n'affichent pas la réponse du proxy pour le HTTPS. Le Journal montre quand même le refus.
- Réglages > **Sauvegarde** : export de toute la politique (fichier JSON, sans le keytab) et import (remplace tout ;
  config.xml est sauvegardé avant dans `/conf/backup/manual/`). Utile pour passer d'un pare-feu de test à la production.

## 11. Dépannage
1. **Tableau de bord** : prérequis et avertissements.
2. **Règles > Testeur** : client + site + mode → la décision, étape par étape (pour les règles de groupe AD, saisissez
   un nom d'utilisateur : l'appartenance est vérifiée dans Active Directory).
3. **Journal** : filtrer par client, site ou utilisateur. La colonne « Décidé par » donne la règle ou le contrôle.
   Références courantes :
   - `safety` = le pare-feu lui-même ou un port interdit ;
   - `internal` = destination interne bloquée ;
   - `doh` = service DNS over HTTPS bloqué ;
   - `sni` = nom faux ;
   - `auth` = non authentifié ;
   - `temp` = accès temporaire.
4. **Réglages > Configuration générée** : ce que Squid reçoit réellement.
5. **Un site HTTPS autorisé n'apparaît pas tout de suite dans le Journal** : Squid écrit la ligne à la **fermeture** de
   la connexion (un navigateur garde souvent une seule connexion ouverte plusieurs minutes pour tout un site). Pendant
   ce temps, elle est visible dans Journal > **Connexions ouvertes**.
