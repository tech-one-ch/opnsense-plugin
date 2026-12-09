# OIDC Login (`os-oidclogin`)

[English version](README.md)

Connexion à l'interface web d'OPNsense avec un fournisseur d'identité OpenID Connect (authentification unique) :
authentik, Keycloak, Microsoft Entra ID, ou tout fournisseur qui gère la découverte OpenID Connect et le flux
« authorization code ».

Version 0.1.1 : en cours de développement. À tester d'abord sur un pare-feu de test.

## Fonctionnement
- OPNsense (26.x) a un point d'accroche pour l'authentification unique : chaque fournisseur activé de ce plugin
  devient un **serveur d'authentification** de l'interface web, listé dans **Système > Paramètres > Administration >
  Authentification > Serveur**, à côté de « Local Database » et des serveurs LDAP / RADIUS.
- Une fois le fournisseur sélectionné là, la page de connexion affiche un lien « Login using *fournisseur* » sous le
  formulaire du mot de passe.
- Le lien lance le flux « authorization code » avec PKCE (`/oidc_login.php`). Après la connexion chez le
  fournisseur, le pare-feu échange le code, vérifie le jeton d'identité (signature, émetteur, audience, expiration,
  nonce) et associe l'utilisateur à un **utilisateur local** (Système > Accès > Utilisateurs). Les droits sont ceux
  de l'utilisateur local et de ses groupes, comme pour les utilisateurs LDAP.
- Chaque connexion (réussie ou refusée, avec la raison) est écrite dans le journal d'audit (Système > Journaux >
  Audit).

## Installation
Depuis le dépôt Tech-One (voir le [README du dépôt](../../README.fr.md)) : Système > Firmware > Plugins,
`os-oidclogin`. Puis **Système > Accès > OIDC Login**.

## Configurer un fournisseur
1. Chez le fournisseur d'identité, créer une application OpenID Connect (client confidentiel, flux
   « authorization code ») :
   - URI de redirection : `https://<pare-feu>/oidc_login.php`, exactement comme le navigateur atteint l'interface
     (nom ou adresse, et le port s'il n'est pas 443). La page de réglages du plugin affiche l'URL pour l'hôte que
     vous utilisez. Enregistrez chaque nom par lequel vous atteignez l'interface.
   - scopes : `openid`, plus ceux qui donnent le nom d'utilisateur et les groupes (`profile`, `email`, un scope de
     groupes).
   - signature du jeton d'identité : RS256 (ou ES256). Notez l'ID client et le secret client.
2. Dans **Système > Accès > OIDC Login**, ajouter un fournisseur : nom (affiché sur la page de connexion), URL de
   l'émetteur, ID client, secret client, scopes. Appuyer sur le bouton prise (**Test**) de sa ligne : il lit le
   document de découverte et les clés du fournisseur et affiche l'URL de retour à enregistrer.
3. Choisir comment les utilisateurs sont associés (section suivante).
4. Dans **Système > Paramètres > Administration**, *Authentification*, *Serveur* : sélectionner le fournisseur **et
   garder « Local Database »**, puis enregistrer. La page de connexion affiche alors le lien.

Exemples d'URL d'émetteur :
| Fournisseur | Émetteur |
|---|---|
| authentik | `https://auth.example.com/application/o/<slug de l'application>/` (avec la barre finale) |
| Keycloak | `https://sso.example.com/realms/<realm>` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<id du tenant>/v2.0` |

### Notes par fournisseur
- **authentik** : le mapping par défaut du scope `profile` donne `preferred_username`, `email` et un claim `groups`
  (liste de noms de groupes). Le `sub` est un hachage : associer les utilisateurs avec `preferred_username`.
  authentik envoie `email_verified: false`.
- **Keycloak** : ajouter un mapper « Group Membership » (claim `groups`, chemin complet désactivé) à un scope client
  que le client reçoit. Choisir RS256 ou ES256 pour le jeton d'identité : Keycloak signe les jetons HS256 avec sa
  propre clé, pas avec le secret client, donc HS256 ne fonctionne pas.
- **Microsoft Entra ID** : claim du nom d'utilisateur `preferred_username` ou `upn` (un nom en forme d'adresse
  e-mail : renseigner les domaines e-mail acceptés et une transformation si les utilisateurs locaux ont des noms
  courts). Préférer `upn` (défini par les administrateurs du tenant) et cocher « Faire confiance aux adresses e-mail
  non vérifiées » ; ne jamais utiliser le claim `email` d'Entra ID, que les utilisateurs peuvent changer. Les groupes
  sont envoyés sous forme d'identifiants d'objets, sauf si l'application est configurée pour envoyer les noms.

## Association des utilisateurs
Le **claim du nom d'utilisateur** (par défaut `preferred_username`) donne le nom de l'utilisateur local, avec une
transformation facultative (minuscules, sans la partie `@domaine`). Ensuite :

| Réglage | Effet |
|---|---|
| Domaines e-mail acceptés | Le claim doit être une adresse e-mail (exactement un `@`) dans l'un de ces domaines. Obligatoire quand la partie `@domaine` est retirée (sinon `alice@autre.example` se connecterait comme `alice`). |
| Faire confiance aux adresses e-mail non vérifiées | Désactivé : quand le nom d'utilisateur est une adresse e-mail, ce doit être le claim `email` du compte et le fournisseur doit envoyer `email_verified: true`. |
| Groupes requis | Le claim des groupes doit contenir au moins une de ces valeurs (correspondance exacte, casse comprise). |
| Créer les utilisateurs | L'utilisateur local est créé à la première connexion (mot de passe aléatoire, inutilisable pour une connexion par mot de passe). Nécessite des groupes requis ou des domaines e-mail acceptés, et la liaison ci-dessous. |
| Groupes synchronisés | Groupes locaux dont l'appartenance suit le claim des groupes à chaque connexion (exactement le même nom, casse comprise). Les autres groupes locaux ne sont jamais modifiés, sauf pour un utilisateur créé à cette connexion : il est retiré de tout autre groupe (le cœur peut laisser l'identifiant d'un utilisateur supprimé dans un groupe et donner cet identifiant au nouvel utilisateur). |
| Groupes par défaut | Groupes locaux toujours attribués. |
| Lier les utilisateurs à leur compte chez le fournisseur | Activé par défaut : le compte du fournisseur (`sub`) qui se connecte en premier comme un utilisateur local est enregistré ; les connexions suivantes comme cet utilisateur doivent venir du même compte. Renommer un compte chez le fournisseur ne peut pas donner accès à un autre utilisateur local. Les liaisons sont listées sous les fournisseurs ; en supprimer une autorise un autre compte. Une liaison appartient à un utilisateur local, pas à son nom : quand l'utilisateur est supprimé (ou supprimé puis recréé), la liaison est affichée « orpheline » et le compte du fournisseur est refusé tant que la liaison n'est pas supprimée, ou enregistrée de nouveau par un administrateur. |
| Utilisateurs locaux existants | Utilisateurs locaux qui existent avant leur première connexion par ce fournisseur (créés à la main). « Seulement avec une liaison ajoutée par un administrateur » (par défaut) : ajouter d'abord la liaison dans la grille des liaisons (fournisseur, `sub` du compte, utilisateur local). « Liés à leur première connexion » : le premier compte du fournisseur avec ce nom d'utilisateur obtient l'utilisateur local (seulement si les utilisateurs ne peuvent pas choisir leur nom d'utilisateur chez le fournisseur). Un utilisateur lié par un fournisseur est refusé par un autre fournisseur tant qu'une liaison n'est pas ajoutée pour celui-ci. |
| Autoriser les comptes système | Désactivé par défaut : `root` et les autres comptes système ne peuvent pas se connecter par un fournisseur. |
| Algorithme du jeton d'identité (Avancé) | Par défaut : les algorithmes asymétriques annoncés par le fournisseur (RS256 s'il n'en annonce aucun). HS256/384/512 (secret client comme clé) seulement si choisis ici. |

Le claim du nom d'utilisateur doit être un claim que les utilisateurs ne peuvent pas changer chez le fournisseur (ou
que seul un administrateur peut changer) : sinon, avant la première connexion d'un utilisateur local, quelqu'un
d'autre pourrait prendre ce nom. Le bouton **Test** liste les réglages qui affaiblissent l'association.

Sans « Créer les utilisateurs » et sans groupes, l'utilisateur local doit déjà exister (créé à la main, avec ses
groupes). Un utilisateur qui se retrouve sans aucun droit (aucun groupe) est refusé.

## Authentification unique seulement
Si « Local Database » n'est **pas** sélectionné dans Système > Paramètres > Administration, le formulaire du mot de
passe n'accepte plus aucun utilisateur : l'interface web n'est accessible que par les fournisseurs. Le plugin refuse
de supprimer ou de désactiver un fournisseur qui est la seule méthode de connexion sélectionnée. Gardez une porte de
sortie si le fournisseur est en panne : la console fonctionne toujours, et désinstaller le paquet depuis le shell de
la console (`pkg delete os-oidclogin`) retire les fournisseurs de la sélection et remet « Local Database » quand
aucun autre serveur ne reste.

## Sécurité
- Flux « authorization code » avec PKCE (S256), state (usage unique, 10 minutes, lié à la session du navigateur) et
  nonce.
- Jeton d'identité : RS256/384/512, ES256/384/512 (annoncés par le fournisseur, ou celui choisi), HS256/384/512
  seulement si choisis (secret client de 32/48/64 octets ou plus) ; `none` et tout autre algorithme sont refusés ;
  clés RSA de 2048 bits ou plus avec un exposant valide ; émetteur,
  audience / partie autorisée, expiration, date d'émission, « pas avant », nonce et sujet vérifiés ; les clés sont
  relues quand le fournisseur les change (au plus une fois par minute).
- HTTPS obligatoire (HTTP en clair seulement avec « Autoriser HTTP », pour les tests) ; TLS toujours vérifié ; avec
  une « CA de confiance », seule cette autorité est acceptée pour le fournisseur ; aucune redirection HTTP suivie ;
  réponses limitées à 1 Mo.
- Le secret client est en écriture seule dans l'interface et l'API (jamais renvoyé, même pas dans les données de la
  grille). Il est stocké dans `config.xml`, comme les mots de passe des serveurs LDAP : protégez les sauvegardes de
  la configuration. Désinstaller le paquet garde les réglages (secrets compris) dans `config.xml`.
- Modifier les réglages demande les droits d'administrateur complets (le droit « System: OIDC Login » seul ne permet
  que de les lire) : qui configure un fournisseur peut se connecter comme n'importe quel utilisateur local.
- Le document de découverte et les clés sont mis en cache dans `/var/cache/oidclogin` (root seulement ; ignoré si
  son propriétaire ou ses droits sont mauvais). Un fournisseur qui ne répond pas est réessayé au plus tôt 30 secondes
  après.
- RFC 9207 : le paramètre `iss` du retour est vérifié, et exigé quand le fournisseur l'annonce.
- Les valeurs venant du fournisseur sont nettoyées avant d'être écrites dans le journal d'audit et échappées dans les
  grilles.
- Le retour n'accepte que les noms d'hôte que la page de connexion du cœur accepte (contrôle anti « DNS rebind »).
- La redirection après la connexion ne va que vers une page locale de l'interface.
- La session est celle de l'interface du cœur (nouvel identifiant de session après la connexion).

## Limites (0.1.1)
- Pas de déconnexion chez le fournisseur : la déconnexion de l'interface ne termine que la session du pare-feu.
- Pas de jetons d'identité chiffrés (JWE), pas de signatures PS256 / EdDSA.
- Les noms de groupes contenant une virgule ne peuvent pas être synchronisés (la synchronisation du cœur découpe sur
  les virgules).
- La page de réglages et les messages sont en anglais et en français.

## Développement
- Tests unitaires de la vérification des jetons (sans OPNsense) : `php security/oidclogin/tests/run.php`.
- Test navigateur contre un pare-feu et un fournisseur (Playwright) : voir l'en-tête de `tests/e2e.js`.
- Textes français : `tools/i18n.py missing` / `tools/i18n.py add strings.json`.
- Paquet : `./build-pkg.sh security/oidclogin` (voir le [README du dépôt](../../README.fr.md)).
