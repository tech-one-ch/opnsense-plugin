# Plugins OPNsense de Tech-One

[English version](README.md)

Plugins pour [OPNsense](https://opnsense.org/) maintenus par Tech-One. Ce n'est pas un dépôt officiel d'OPNsense.

| Plugin | Paquet | Version | Description |
|---|---|---|---|
| Amorçage du dépôt (`vendor/techone-repo`) | `techone-repo` | 0.2.3 | Ajoute le dépôt de paquets signé Tech-One à un firewall |
| [Proxy Policies](www/proxypolicies/README.fr.md) | `os-proxypolicies` | 0.6.0 (en cours de développement) | Politiques du proxy web Squid : mode transparent / explicite par réseau, une seule liste de règles, authentification unique Active Directory, WPAD |
| [OIDC Login](security/oidclogin/README.fr.md) | `os-oidclogin` | 0.1.1 (en cours de développement) | Connexion à l'interface web avec des fournisseurs OpenID Connect (authentik, Keycloak, Entra ID) : authentification unique, association des utilisateurs, synchronisation des groupes |

## Organisation
Le dépôt suit l'organisation de l'arborescence officielle [opnsense/plugins](https://github.com/opnsense/plugins) :
un dossier par plugin, `<catégorie>/<plugin>/`, avec :
- `Makefile` (`PLUGIN_NAME`, `PLUGIN_VERSION`, `PLUGIN_DEPENDS`…), `pkg-descr` ;
- `src/` : les fichiers installés sous `/usr/local` (`opnsense/mvc`, `opnsense/scripts`, `opnsense/service`, `etc`…) ;
- `+POST_INSTALL.post`, `+PRE_DEINSTALL.pre`, `+POST_DEINSTALL.post` : scripts du paquet ajoutés à ceux générés ;
- `README.md`, `GUIDE.md` (et leurs versions françaises `*.fr.md`), `dev/`, `tests/`, `tools/`.

## Installer
Ajouter le dépôt de paquets Tech-One une fois par firewall, en root (console ou SSH) :
```sh
pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg && pkg update -f -r TechOne && pkg install -fy -r TechOne techone-repo
```
Les trois commandes, lancées l'une après l'autre (`&&` : chacune seulement si la précédente a réussi) :
1. `pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg` télécharge et installe le paquet d'amorçage, qui
   ajoute le dépôt et les empreintes de ses clés de signature. Ce premier téléchargement n'est protégé que par le
   HTTPS : un fichier de paquet installé avec `pkg add` n'est pas vérifié par la signature d'un dépôt.
2. `pkg update -f -r TechOne` télécharge le catalogue du nouveau dépôt et vérifie sa signature avec ces empreintes.
   Une erreur ici veut dire que le dépôt n'est pas utilisable (réseau, proxy, clé) : la corriger avant de continuer.
3. `pkg install -fy -r TechOne techone-repo` réinstalle le même paquet d'amorçage, cette fois depuis le dépôt signé.
   Rien ne change sur le firewall, sauf que le paquet est maintenant vérifié et rattaché au dépôt `TechOne`
   (Système > Firmware affiche « unknown-repository » pour un paquet installé avec `pkg add`).

La troisième commande est facultative : les mises à jour de `techone-repo` fonctionnent sans elle. Sans la deuxième,
un problème de dépôt n'apparaît que plus tard, dans Système > Firmware.

Puis dans **Système > Firmware > Plugins**, vérifier les mises à jour : les plugins de ce dépôt apparaissent avec
les officiels, et s'installent et se mettent à jour depuis là. Le dépôt est signé : le paquet d'amorçage
`techone-repo` installe sa configuration (`/usr/local/etc/pkg/repos/TechOne.conf`) et les empreintes des clés de
signature (`/usr/local/etc/pkg/fingerprints/TechOne`), avec une priorité plus basse que le dépôt OPNsense. Ce n'est pas un plugin (pas de préfixe `os-`) : il apparaît
dans **Packages**, sans bouton de suppression, pour ne pas être supprimé par erreur. Pour retirer le dépôt :
`pkg delete techone-repo`. Un firewall qui avait installé l'ancien `os-techone-repo` (0.1.0) passe au nouveau avec
`pkg delete -y os-techone-repo && pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg`.

Un fichier de paquet peut aussi s'installer directement : `pkg add /tmp/os-proxypolicies-<version>.pkg`.

## Construire un paquet
Sous Linux (plugins faits uniquement de scripts, `PLUGIN_NO_ABI`), avec `bmake` et l'outil `pkg` de FreeBSD compilé pour Linux :
```sh
export PKG="$(tools/build-pkg-tool.sh)"      # compile pkg une fois (dépendances Debian / Ubuntu : voir le script)
./build-pkg.sh www/proxypolicies              # -> dist/os-proxypolicies-<version>.pkg
```
Ou sur une machine OPNsense / FreeBSD en SSH (nécessaire pour les plugins avec des parties compilées) :
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies
```
`build-pkg.sh` utilise `Mk/`, `Templates/` et `Scripts/` d'opnsense/plugins à un commit fixe (tag 26.7) et refuse le
téléchargement si son SHA-256 diffère (`PLUGINS_COMMIT`, `PLUGINS_SHA256` dans le script : changer les deux ensemble).

## CI et publication
- **CI** (`.github/workflows/ci.yml`, à chaque push et pull request) : `tools/ci-checks.sh` (syntaxe PHP et Python,
  auto-tests, shellcheck, XML, traductions françaises complètes, liens Markdown), puis une construction de test de
  tous les paquets (artefact `packages`).
- **Publication** (`.github/workflows/pages.yml`, push sur `main` qui modifie un paquet), en jobs séparés : `build`
  construit tous les paquets sans aucun secret ; `sign` ne construit rien et signe le catalogue du dépôt avec le
  secret `PKG_SIGNING_KEY` de l'environnement `signing` (`SIGN_ONLY=1 tools/build-repo.sh`, `tools/sign.sh` : la clé
  est un fichier lu par la seule commande de signature, et l'outil pkg de ce job est compilé dans le job) ; `deploy`
  met le résultat sur GitHub Pages. Les actions sont figées par commit. Un client ne
  voit une nouvelle version que si `PLUGIN_VERSION` change. Tant que le repo GitHub est privé, le dépôt est construit et signé mais pas
  déployé (Pages demande un repo public avec le plan gratuit).
- **Releases** (`tools/release.sh`, après chaque publication) : une release GitHub par nouvelle version de plugin,
  tag `<plugin>-v<version>` (ex. `proxypolicies-v0.4.2`), titre et notes repris de CHANGELOG.md, le paquet et son
  SHA-256 joints. Une release existante n'est jamais modifiée et n'est jamais une pre-release ; « Latest » va à la
  release de plugin la plus récente. Le paquet d'amorçage (`techone-repo`) n'a pas de release (depuis la 0.2.1) : il se
  télécharge sur le site.
- **Clés de signature** : clés publiques dans `keys/`, leurs empreintes dans `vendor/techone-repo`
  (`tools/add-key.sh`). La construction refuse de publier avec une clé que le paquet d'amorçage ne connaît pas ou liste
  comme révoquée, et vérifie que chaque empreinte a sa clé publique dans `keys/`. Pour changer de clé : ajouter la
  nouvelle clé publique avec `tools/add-key.sh`, monter la version de `vendor/techone-repo`, publier, puis changer le
  secret. Pour révoquer une clé : déplacer son fichier de `fingerprints/TechOne/trusted/` vers `revoked/` (sa clé
  publique reste dans `keys/`), monter la version de `vendor/techone-repo` et publier avec une autre clé de confiance ;
  un firewall refuse la clé révoquée dès qu'il a ce nouveau paquet d'amorçage.

## Branches
- `dev` : développement ; tout changement arrive d'abord ici (la CI tourne à chaque push).
- `main` : protégée, modifiée seulement par une pull request depuis `dev` une fois la CI passée. Un push sur `main`
  qui modifie un paquet publie le dépôt signé.

## Versions
Les plugins restent en `0.x` tant que ce ne sont pas des produits finis. Voir [CHANGELOG.fr.md](CHANGELOG.fr.md).

## Licence
Copyright (C) 2026 Tech-One. Les plugins de ce dépôt sont des logiciels libres sous
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0) : vous pouvez les utiliser, les étudier, les modifier et
les partager ; une version modifiée que vous distribuez, ou que vous faites utiliser par d'autres à travers un réseau
(par exemple son interface web), doit être publiée sous la même licence. Seul le texte anglais de la licence fait foi.
