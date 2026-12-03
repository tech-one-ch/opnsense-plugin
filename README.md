# Tech-One OPNsense plugins

[Version française](README.fr.md)

Plugins for [OPNsense](https://opnsense.org/) maintained by Tech-One. This is not an official OPNsense repository.

| Plugin | Package | Version | Description |
|---|---|---|---|
| [Proxy Policies](www/proxypolicies/README.md) | `os-proxypolicies` | 0.4.1 (work in progress) | Squid web proxy policies: per-network transparent / explicit mode, one rule list, Active Directory single sign-on, WPAD |

## Layout
The repository follows the layout of the official [opnsense/plugins](https://github.com/opnsense/plugins) tree:
one directory per plugin, `<category>/<plugin>/`, with:
- `Makefile` (`PLUGIN_NAME`, `PLUGIN_VERSION`, `PLUGIN_DEPENDS`...), `pkg-descr`;
- `src/`: the files installed under `/usr/local` (`opnsense/mvc`, `opnsense/scripts`, `opnsense/service`, `etc`...);
- `+POST_INSTALL.post`, `+PRE_DEINSTALL.pre`, `+POST_DEINSTALL.post`: package scripts added to the generated ones;
- `README.md`, `GUIDE.md` (and their French versions `*.fr.md`), `dev/`, `tests/`, `tools/`.

## Install
For now a plugin is installed from its package file, over SSH on the firewall:
```sh
pkg add /tmp/os-proxypolicies-0.4.1.pkg
```
A signed package repository is planned: once it is added to a firewall, the plugins of this repository will be
listed in **System > Firmware > Plugins** and installed and updated from there.

## Build a package
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies     # -> dist/os-proxypolicies-<version>.pkg
```
`build-pkg.sh` downloads `Mk/`, `Templates/` and `Scripts/` of the opnsense/plugins tag `PLUGINS_TAG` (default 26.7),
copies them with the plugin to `/tmp` on the build host and runs `make package` there. The build host is an OPNsense
or FreeBSD machine with `pkg` and `make`, where the plugin's dependencies are installed (os-squid for Proxy Policies).
Nothing is installed on the build host.

## Versions
Plugins stay in `0.x` while they are not finished products. See [CHANGELOG.md](CHANGELOG.md).

## License
Copyright (C) 2026 Tech-One. The plugins of this repository are free software under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0): you may use, study, modify and share them; a modified
version you distribute, or let other people use over a network (for example its web interface), must be published
under the same license.
