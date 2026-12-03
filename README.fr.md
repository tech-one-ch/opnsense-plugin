# Plugins OPNsense de Tech-One

[English version](README.md)

Plugins pour [OPNsense](https://opnsense.org/) maintenus par Tech-One. Ce n'est pas un dépôt officiel d'OPNsense.

| Plugin | Paquet | Version | Description |
|---|---|---|---|
| [Proxy Policies](www/proxypolicies/README.fr.md) | `os-proxypolicies` | 0.4.1 (en cours de développement) | Politiques du proxy web Squid : mode transparent / explicite par réseau, une seule liste de règles, authentification unique Active Directory, WPAD |

## Organisation
Le dépôt suit l'organisation de l'arborescence officielle [opnsense/plugins](https://github.com/opnsense/plugins) :
un dossier par plugin, `<catégorie>/<plugin>/`, avec :
- `Makefile` (`PLUGIN_NAME`, `PLUGIN_VERSION`, `PLUGIN_DEPENDS`…), `pkg-descr` ;
- `src/` : les fichiers installés sous `/usr/local` (`opnsense/mvc`, `opnsense/scripts`, `opnsense/service`, `etc`…) ;
- `+POST_INSTALL.post`, `+PRE_DEINSTALL.pre`, `+POST_DEINSTALL.post` : scripts du paquet ajoutés à ceux générés ;
- `README.md`, `GUIDE.md` (et leurs versions françaises `*.fr.md`), `dev/`, `tests/`, `tools/`.

## Installer
Pour l'instant, un plugin s'installe depuis son fichier de paquet, en SSH sur le firewall :
```sh
pkg add /tmp/os-proxypolicies-0.4.1.pkg
```
Un dépôt de paquets signé est prévu : une fois ajouté à un firewall, les plugins de ce dépôt apparaîtront dans
**Système > Firmware > Plugins** et s'installeront et se mettront à jour depuis là.

## Construire un paquet
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies     # -> dist/os-proxypolicies-<version>.pkg
```
`build-pkg.sh` télécharge `Mk/`, `Templates/` et `Scripts/` du tag `PLUGINS_TAG` d'opnsense/plugins (26.7 par défaut),
les copie avec le plugin dans `/tmp` sur la machine de construction et y lance `make package`. Cette machine est un
OPNsense ou un FreeBSD avec `pkg` et `make`, où les dépendances du plugin sont installées (os-squid pour Proxy
Policies). Rien n'y est installé.

## Versions
Les plugins restent en `0.x` tant que ce ne sont pas des produits finis. Voir [CHANGELOG.fr.md](CHANGELOG.fr.md).

## Licence
Copyright (C) 2026 Tech-One. Les plugins de ce dépôt sont des logiciels libres sous
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0) : vous pouvez les utiliser, les étudier, les modifier et
les partager ; une version modifiée que vous distribuez, ou que vous faites utiliser par d'autres à travers un réseau
(par exemple son interface web), doit être publiée sous la même licence. Seul le texte anglais de la licence fait foi.
