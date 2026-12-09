# Tech-One OPNsense plugins

[Version française](README.fr.md)

Plugins for [OPNsense](https://opnsense.org/) maintained by Tech-One. This is not an official OPNsense repository.

| Plugin | Package | Version | Description |
|---|---|---|---|
| Repository bootstrap (`vendor/techone-repo`) | `techone-repo` | 0.2.3 | Adds the signed Tech-One package repository to a firewall |
| [Proxy Policies](www/proxypolicies/README.md) | `os-proxypolicies` | 0.6.0 (work in progress) | Squid web proxy policies: per-network transparent / explicit mode, one rule list, Active Directory single sign-on, WPAD |
| [OIDC Login](security/oidclogin/README.md) | `os-oidclogin` | 0.1.1 (work in progress) | Web GUI login with OpenID Connect providers (authentik, Keycloak, Entra ID): single sign-on, user mapping, group synchronization |

## Layout
The repository follows the layout of the official [opnsense/plugins](https://github.com/opnsense/plugins) tree:
one directory per plugin, `<category>/<plugin>/`, with:
- `Makefile` (`PLUGIN_NAME`, `PLUGIN_VERSION`, `PLUGIN_DEPENDS`...), `pkg-descr`;
- `src/`: the files installed under `/usr/local` (`opnsense/mvc`, `opnsense/scripts`, `opnsense/service`, `etc`...);
- `+POST_INSTALL.post`, `+PRE_DEINSTALL.pre`, `+POST_DEINSTALL.post`: package scripts added to the generated ones;
- `README.md`, `GUIDE.md` (and their French versions `*.fr.md`), `dev/`, `tests/`, `tools/`.

## Install
Add the Tech-One package repository once per firewall, as root (console or SSH):
```sh
pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg && pkg update -f -r TechOne && pkg install -fy -r TechOne techone-repo
```
The three commands, run one after the other (`&&`: each one only if the previous one worked):
1. `pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg` downloads and installs the bootstrap package, which
   adds the repository and the fingerprints of its signing keys. This first download is protected by HTTPS only: a
   package file installed with `pkg add` is not checked against a repository signature.
2. `pkg update -f -r TechOne` downloads the catalogue of the new repository and checks its signature with those
   fingerprints. An error here means the repository cannot be used (network, proxy, key): fix it before going on.
3. `pkg install -fy -r TechOne techone-repo` installs the same bootstrap package again, this time from the signed
   repository. Nothing changes on the firewall, except that the package is now verified and known as coming from
   `TechOne` (System > Firmware shows "unknown-repository" for a package installed with `pkg add`).

The third command is optional: updates of `techone-repo` work without it. Without the second one, a problem with the
repository only shows later, in System > Firmware.

Then in **System > Firmware > Plugins**, check for updates: the plugins of this repository are listed with the
official ones and are installed and updated from there. The repository is signed: the bootstrap package
`techone-repo` installs its configuration (`/usr/local/etc/pkg/repos/TechOne.conf`) and the fingerprints of the
signing keys (`/usr/local/etc/pkg/fingerprints/TechOne`), and has a lower priority than the OPNsense repository. It is not a plugin (no `os-` prefix): it is listed under
**Packages**, without a remove button, so that it is not removed by mistake. To remove the repository:
`pkg delete techone-repo`. A firewall that installed the former `os-techone-repo` (0.1.0) switches with
`pkg delete -y os-techone-repo && pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg`.

A package file can also be installed directly: `pkg add /tmp/os-proxypolicies-<version>.pkg`.

## Build a package
On Linux (plugins made of scripts only, `PLUGIN_NO_ABI`), with `bmake` and the FreeBSD `pkg` tool built for Linux:
```sh
export PKG="$(tools/build-pkg-tool.sh)"      # builds pkg once (Debian / Ubuntu build dependencies: see the script)
./build-pkg.sh www/proxypolicies              # -> dist/os-proxypolicies-<version>.pkg
```
Or on an OPNsense / FreeBSD host over SSH (needed for plugins with compiled parts):
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies
```
`build-pkg.sh` uses `Mk/`, `Templates/` and `Scripts/` of opnsense/plugins at a fixed commit (tag 26.7) and refuses
the download if its SHA-256 differs (`PLUGINS_COMMIT`, `PLUGINS_SHA256` in the script: change both together).

## CI and publishing
- **CI** (`.github/workflows/ci.yml`, every push and pull request): `tools/ci-checks.sh` (PHP and Python syntax,
  self-tests, shellcheck, XML, French translations complete, Markdown links), then a test build of every package
  (artifact `packages`).
- **Publishing** (`.github/workflows/pages.yml`, push to `main` that changes a package), in separate jobs: `build`
  builds every package without any secret; `sign` builds nothing and signs the repository catalogue with the secret
  `PKG_SIGNING_KEY` of the environment `signing` (`SIGN_ONLY=1 tools/build-repo.sh`, `tools/sign.sh`: the key is a
  file read by the signing command only, and the pkg tool of this job is compiled in the job); `deploy` puts the
  result on GitHub Pages. The actions are pinned by commit. A client only sees a
  new version when `PLUGIN_VERSION` changes. While the GitHub repository is private the repository is built and signed but
  not deployed (Pages needs a public repository on the free plan).
- **Releases** (`tools/release.sh`, after each publication): one GitHub release per new plugin version, tag
  `<plugin>-v<version>` (e.g. `proxypolicies-v0.4.2`), title and notes from CHANGELOG.md, the package and its SHA-256
  attached. An existing release is never changed and is never a pre-release; "Latest" goes to the newest plugin release.
  The repository bootstrap (`techone-repo`) has no release (since 0.2.1): it is downloaded from the site.
- **Signing keys**: public keys in `keys/`, their fingerprints in `vendor/techone-repo` (`tools/add-key.sh`).
  The build refuses to publish with a key the bootstrap package does not trust or lists as revoked, and checks
  that every fingerprint has its public key in `keys/`. To change the key: add the new public key with
  `tools/add-key.sh`, bump `vendor/techone-repo`, publish, then change the secret. To revoke a key: move its file
  from `fingerprints/TechOne/trusted/` to `revoked/` (its public key stays in `keys/`), bump `vendor/techone-repo`
  and publish with another trusted key; a firewall refuses the revoked key once it has this new bootstrap package.

## Branches
- `dev`: development; every change lands here first (CI runs on every push).
- `main`: protected, changed only through a pull request from `dev` once the CI passes. A push to `main` that
  changes a package publishes the signed repository.

## Versions
Plugins stay in `0.x` while they are not finished products. See [CHANGELOG.md](CHANGELOG.md).

## License
Copyright (C) 2026 Tech-One. The plugins of this repository are free software under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0): you may use, study, modify and share them; a modified
version you distribute, or let other people use over a network (for example its web interface), must be published
under the same license.
