[Version française](README.fr.md)

# Proxy Policies (os-proxypolicies) — technical reference

Proxy Policies is an OPNsense plugin that drives the Squid web proxy (`os-squid`) from one set of pages: a proxy
mode per network (transparent and/or explicit), one ordered rule list for both modes, Active Directory single
sign-on, WPAD/PAC publication, temporary access, logs and reports.

- Package `os-proxypolicies` (versions: see the [changelog](../../CHANGELOG.md)): a work in progress, not a finished product. Expect changes in the
  model and the pages before 1.0.
- HTTPS is never decrypted: decisions on HTTPS use the announced name (SNI for intercepted traffic, the `CONNECT`
  host for the explicit proxy).
- User guide: [GUIDE.md](GUIDE.md). Release notes: [CHANGELOG.md](../../CHANGELOG.md).

## Requirements
- OPNsense 26.7 with `os-squid` (package dependency). IPv4 only.
- A certificate authority selected in the plugin settings when transparent HTTPS is used (Squid needs one for an
  ssl-bump listener even though nothing is decrypted; never install it on clients).
- For Active Directory: an account allowed to add a computer to the domain (join, recommended) or a Kerberos service keytab for `HTTP/<proxy DNS name>`, and clients that reach the proxy by that name.

## Configuration model
Stored in `config.xml` under `//OPNsense/proxypolicies` (model version: see `ProxyPolicies.xml`), so it is part of the OPNsense backups.
The Active Directory keytab is **not** in the model (not in backups, not in export/import).

| Node | Content |
|---|---|
| `general` | enable, explicit port (default 3128), manage PAC, CA for the HTTPS intercept, WPAD port (default 8008), show the os-squid menu, block page texts |
| `auth` | Kerberos realm, domain controllers (empty = DNS SRV lookup), group cache (minutes) |
| `networks` | interface, mode (`transparent`, `explicit`, `both`), default action (deny, allow, allow and log = learning), anti-bypass options, bandwidth limits, authentication (`none`/`kerberos`) and exempt client groups, explicit address |
| `rules` | sequence, action allow/deny, mode (both/transparent/explicit), sources (networks, client groups, AD groups), destinations (domain lists or any), optional schedule |
| `bypasses` | exceptions: *via the proxy* (names, never inspected) or *direct* (no proxy, optional firewall pass + NAT) |
| `clients` | client groups: IPs/CIDR, MAC addresses, Dnsmasq static hosts, firewall host/network aliases |
| `domainlists` | one entry per line (`.example.lan` = domain and subdomains, `example.lan` = exact host, `#` comments), optional download URL and refresh interval |
| `addresses` | shared explicit proxy addresses: firewall IPv4 (interface address or virtual IP), port, DNS name |
| `schedules` | days and time range (overnight allowed) |

## Pages (menu **Proxy**)
Dashboard (prerequisite checks, pending changes, activity), Networks, Rules (with
exceptions and the policy tester), Objects (client groups, domain lists, catalog, schedules, shared addresses),
Temporary access, Log (live log, open connections, learning list), Reports, Settings (general, block page, Active
Directory, Squid engine, export/import, generated configuration), Setup wizard. URLs: `/ui/proxypolicies/` and
`/ui/proxypolicies/index/<page>`.

## Decision order
Every request, explicit or transparent, is decided in this order (first match wins):

1. Safety checks: Squid cache manager, the firewall's own addresses, other networks, `CONNECT` to non-SSL ports, unsafe ports.
2. DNS over HTTPS block (built-in list of names and resolver addresses), if enabled on the network.
3. Transparent only: name/address check (the name must resolve to the contacted address), if enabled.
4. Exceptions *via the proxy* (*direct* exceptions act before Squid: no redirect, `DIRECT` in the PAC file).
5. Internal destinations block (private, CGNAT and link-local addresses), if enabled.
6. Active Directory sign-in for explicit clients of Kerberos networks (no valid ticket = `407`), except exempt clients.
7. Temporary access grants.
8. Rules by sequence.
9. Default action of the client's network, then deny.

The policy tester (`Generator::simulate()`) and the generator (`Generator::build()`) follow the same decision plan
(`Generator::plan()`), so the tester shows the exception, rule or default that Squid will apply.

## How it works
**Apply** (`POST /api/proxypolicies/service/reconfigure`) writes the os-squid values the plugin needs, reloads the
os-squid template, then runs `configctl proxypolicies apply`: the current plugin files are backed up, the new ones
written and the whole Squid configuration is checked with `squid -k parse`. On error, the plugin files and the
os-squid values are restored and nothing is reloaded. When the check passes it syncs PAC entries, aliases, WPAD and
the menu, stores a snapshot (`/var/proxypolicies/applied.json`) and reloads Squid and the firewall only if something
changed. Nothing changes on the firewall before Apply.

**Generated Squid configuration**: `/usr/local/etc/squid/pre-auth/60-proxypolicies.conf` plus one domain file per
rule in `/usr/local/etc/squid/proxypolicies/`.
- Explicit: one `http_port <ip>:<port>` per endpoint (interface address or shared address), no ssl-bump: HTTPS is a
  `CONNECT` tunnel and a refusal is a real `403`. FTP requests of explicit clients follow the same rules.
- Transparent HTTP: os-squid's intercept listener on `127.0.0.1:3128`.
- Transparent HTTPS: the plugin writes its own `https_port 127.0.0.1:<port> intercept ssl-bump` with `peek` at step 1,
  then every rule as `splice` (allowed) or `terminate` (refused). os-squid's SSL inspection must be off.
- All `dstdomain` ACLs use `-n` (no reverse lookup of IP URLs). Internationalised names are converted to punycode.
- Client groups: IPs → `src`, MACs → `arp` (directly connected clients only), Dnsmasq hosts and aliases resolved to
  addresses at Apply time (a change there needs a new Apply).
- Schedules → Squid `time` ACLs; bandwidth → delay pools class 3 (skipped with a warning if os-squid already uses delay pools).
- Block page: `ERR_PROXYPOLICIES_BLOCKED` written in Squid's error directory (HTTP and transparent HTTP only; browsers
  never show a proxy page for a refused `CONNECT`).

**Firewall rules** (hook `proxypolicies_firewall()` in `/usr/local/etc/inc/plugins.inc.d/proxypolicies.inc`). The hook
only loads the pf plan stored at the last Apply, so a filter reload started elsewhere never applies pending changes.
- Transparent: `rdr pass` TCP 80 (and 443 when a CA is selected) from the network to anything but the firewall.
- Explicit: pass from the network to its proxy address and port.
- Direct exceptions: `no rdr`, plus an optional pass rule and outbound NAT.
- Anti-bypass: block QUIC (UDP 80/443) and DNS over TLS (TCP/UDP 853) from the network.

**os-squid settings driven by Apply** (`OsSquid.php`, shown on the Dashboard; nothing is touched while the plugin is
disabled): Squid enabled, transparent HTTP proxy on (if a transparent network exists), os-squid SSL inspection off,
"SSL no bump sites" empty, the CA selected in the plugin, managed explicit interfaces removed from the os-squid
Forward Proxy interfaces. Changing os-squid settings from Apply requires the os-squid page
privilege. The original Squid menu is hidden by default (option `general.show_squid_menu`); `/ui/proxy` still works.

**PAC / WPAD**: PAC entries tagged `proxypolicies` in os-squid are rewritten on Apply only when they differ. Optional
WPAD server (`Wpad.php`, `scripts/proxypolicies/wpad.sh`, service `proxypolicies-wpad`): a second lighttpd on
`<proxy address>:<wpad port>` serving only `wpad.dat` / `proxy.pac`, DHCP option 252 in Dnsmasq and a firewall pass
rule. WPAD through DNS (port 80) is not supported.

**Active Directory / Kerberos** (explicit clients only):
- **Join** (0.5.0, `scripts/proxypolicies/adjoin.php`, `msktutil`, a dependency of the package): with an account
  allowed to add computers, the firewall creates its computer account (`--computer-name`, default the host name,
  optional `--base` OU), the service principals `HTTP/<every DNS name of the explicit proxy>`, AES keys only, and the
  keytab. Before: refused when the computer name is an account of another machine or a service name belongs to
  another account (LDAP search with the user's ticket). After: `kinit -k` as `NAME$` and `kvno -k` of the service.
  Every step uses one domain controller (settings, else DNS SRV). The credentials go to configd in a root-only file
  deleted at once; the password reaches `kinit` through a pipe only. Daily cron `adrotate` (`msktutil auto-update`:
  new password after 30 days, previous keys kept). `ad_leave` deletes the computer account and the keytab.
- Keytab uploaded in the GUI to `/usr/local/etc/squid/proxypolicies.keytab` (mode 640, root:squid). The GUI shows only
  principals and kvno. "Test" runs `kinit -k`, `kvno` and a group lookup with the saved settings.
- Generated `proxypolicies/krb5.conf` used by the helpers only (`/etc/krb5.conf` is never touched),
  `negotiate_kerberos_auth` (Negotiate only, never Basic), and one `ext_kerberos_ldap_group_acl` per group rule
  (LDAP through the service keytab, nested groups followed).
- Clients must use the proxy by its DNS name (a ticket for `HTTP/proxy.example.lan`); by IP address they get `407`
  forever. A shared explicit address (for example a /32 virtual IP on the loopback) lets every network use the same
  name, hence one keytab.
- Fail closed: realm or keytab missing → explicit clients of Kerberos networks are refused (except exempt clients).

**Temporary access**: grants (client IP or user name, target name or `*`, expiry) in `/var/proxypolicies/grants.json`,
checked by the helper `temp_check.py`; active within about 10 s, no Apply needed. Expired grants are purged by cron.

**Downloaded lists**: `configctl proxypolicies fetch [force]`, cron at minute 17. HTTP/HTTPS only, 120 s, 50 MB,
formats plain / hosts file / AdBlock `||name^`, max 2,000,000 entries. Stored in
`/usr/local/etc/squid/proxypolicies-remote/<uuid>.domains`; a download only needs `squid -k reconfigure` (checked
first, previous file restored on error). A failed or empty download keeps the previous list.

**Catalog**: ready-made block lists (StevenBlack, HaGeZi, UT1) added as downloaded domain lists, and three built-in
allow lists: *Windows essentials* (connectivity test, certificate revocation, root certificate updates, SmartScreen;
added as an exception *via the proxy* for every network because Windows fetches these names without the user's
Kerberos sign-in), *Windows Update and Microsoft Edge*, *Microsoft 365 sign-in* (for allow rules).

**Logs and reports**: every decision line tags the transaction (`annotate_transaction`) with a reference
(`allow:r_<id>`, `deny:safety`, `deny:doh`, `deny:auth`, `allow:n_<if>`...). Own log `/var/log/squid/proxypolicies.log`
(plugin listeners only, user name included), rotated daily, 14 files kept. Open connections come from the Squid
manager on `127.0.0.1:3127`. Reports (24 h / 7 d / 30 d) aggregate the current and rotated logs.

## Install, update, remove (package)
```sh
pkg add /tmp/os-proxypolicies-<version>.pkg   # install or update, then press Apply in the GUI
pkg delete os-proxypolicies               # remove
```
- Standard plugin scripts (`plugins.mk`): restart configd, run the model migrations, flush the GUI caches.
- `+POST_INSTALL`: restart cron, generate the menu overlay, restart the WPAD server if configured. Squid and the
  firewall rules are only rewritten by Apply.
- `+PRE_DEINSTALL` / `+POST_DEINSTALL` (removal only, skipped on upgrades): stop the WPAD server; delete the generated
  Squid files, `/var/proxypolicies` (except `adjoin.json`, the name of the computer account created by the join, so
  that a later join still recognises its own account), the downloaded lists, the block pages, the menu overlay and
  the **keytab**;
  delete the entries tagged `proxypolicies` in other components (Dnsmasq option 252, PAC entries, firewall aliases);
  reload cron, Squid, Dnsmasq and the firewall. Squid then runs the os-squid configuration alone; the os-squid
  values set by the plugin stay as they are.
- The settings stay in `config.xml` (`//OPNsense/proxypolicies`), as for every plugin: a reinstall + Apply restores
  everything except the keytab: join the domain again (the computer account is still in Active Directory and is
  reused), or upload the keytab again.
- No package file is modified at run time (`pkg check -s os-proxypolicies` stays clean): menu changes (translated
  labels, hidden os-squid menu) go to a generated overlay `models/OPNsense/ProxyPoliciesMenu/Menu/Menu.xml`.
- Installed from the signed Tech-One repository, the package is listed and updated in System > Firmware > Plugins
  (see the repository README). Installed from a file with `pkg add`, it is shown as coming from an unknown repository.

## Building the package
```sh
SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies   # -> dist/os-proxypolicies-<version>.pkg
```
The plugin follows the `opnsense/plugins` layout (`Makefile` with `PLUGIN_*`, `pkg-descr`, `src/`, `+*` scripts).
`build-pkg.sh` downloads `Mk/`, `Templates/` and `Scripts/` of `opnsense/plugins` at a fixed, checksummed commit (tag 26.7)
and runs `make package` on the build host (an OPNsense/FreeBSD host with pkg, make and os-squid). Only
`/tmp/opnsense-plugin-build` is used there and nothing is installed. `MAKE_ARGS="PLUGIN_REVISION=1"` builds a revision.

## Development install (no package)
```sh
SSH_CMD="ssh root@firewall" dev/install.sh     # back up config.xml, copy src/, restart configd, run migrations; then Apply
SSH_CMD="ssh root@firewall" dev/uninstall.sh   # remove files and generated Squid files, reload Squid and the firewall
```
`dev/uninstall.sh` keeps the settings and leaves the PAC entries, aliases and DHCP option 252 tagged `proxypolicies`
(delete them in the GUI); it deletes the keytab. Converting a development install to the package leaves `.pkgsave`
copies of the files that differed: delete them.

## API (base `/api/proxypolicies/`)
| Controller | Endpoints |
|---|---|
| `settings` | `get`, `set`; `{search,get,add,set,del,toggle}_{network,rule,bypass,client,domain_list,schedule,address}`; `add_to_list` (POST `list`, `entries`) |
| `service` | `reconfigure` (POST, Apply), `status`, `fix` (POST), `show` (generated files), `osquid`, `create_ca`, `log`, `learned`, `stats`, `test` (POST `client`, `url`, `mode`, optional AD user), `lists`, `fetch` (POST), `keytab`, `keytab_upload` (POST, base64), `kerberos_test` (POST), `ad_status`, `ad_join` / `ad_leave` (POST `user`, `password`) |
| `log` | `tail`, `active` (open connections) |
| `reports` | `get` |
| `temp` | `search`, `add`, `del` |
| `categories` | `list`, `add` |
| `backup` | `export`, `import` (JSON of the model, keytab excluded) |
| `wizard` | `apply` |

configd actions: `proxypolicies apply|log|fetch|tail|active|report|temp` and `proxypolicieswpad start|stop|restart|status`.

## Files on the firewall
| Path | Purpose |
|---|---|
| `/usr/local/opnsense/mvc/app/{models,controllers,views}/OPNsense/ProxyPolicies/` | model, generator, translations, API, pages |
| `/usr/local/opnsense/scripts/proxypolicies/` | configd scripts, Squid helpers (`sni_check.py`, `temp_check.py`), WPAD, reports |
| `/usr/local/etc/inc/plugins.inc.d/proxypolicies.inc` | firewall hook, WPAD service, cron jobs |
| `/usr/local/etc/squid/pre-auth/60-proxypolicies.conf` | generated Squid configuration |
| `/usr/local/etc/squid/proxypolicies/` | rule domain files, `krb5.conf`, block page, WPAD files |
| `/usr/local/etc/squid/proxypolicies-remote/` | downloaded lists (`<uuid>.domains` + `.json` status) |
| `/usr/local/etc/squid/proxypolicies.keytab` | Kerberos keytab (secret, not in config.xml) |
| `/var/proxypolicies/` | Apply backup and snapshot, temporary grants, report cache |
| `/var/log/squid/proxypolicies.log` | decision log (`/usr/local/etc/newsyslog.conf.d/proxypolicies`) |

## Privileges
| Privilege | Scope |
|---|---|
| `page-services-proxypolicies` | all pages and APIs (settings, keytab, export/import) |
| `page-proxypolicies-policy` | networks, rules, objects, wizard, tester, Apply (item endpoints only: not the general, block page or Active Directory settings) |
| `page-proxypolicies-log` | log and reports, read only |
| `page-proxypolicies-temporary` | temporary access only |

Apply can create firewall rules (direct exceptions with pass + NAT, internal destinations unblocked): give the
policy privileges only to people trusted with firewall rules.

## Known limitations
- Without the name/address check, transparent clients can announce an allowed name and reach another address. With
  it, CDN sites with fast rotating DNS answers may be refused.
- HTTPS is not decrypted: no URL path filtering, no exception inside a wildcard, domain fronting and Encrypted Client
  Hello cannot be seen (ECH outer names are refused unless allowed).
- Transparent mode redirects TCP 80/443 and IPv4 only; block IPv6 web traffic in the firewall rules (the Dashboard warns).
- A refused HTTPS site through the explicit proxy shows the browser's own error page, not the block page.
- AD group rules depend on the domain controllers being reachable (a helper error is "no match"): prefer group allow
  rules with a default deny over group deny rules.
- os-squid SSL inspection on: fallback mode, HTTPS deny rules and "allow" defaults are not applied (Dashboard warning).
- Translations: English and French only.

## Translations
OPNsense only translates official plugins, so the plugin carries its own strings (`L10n.php`, `L10nFr.php`,
`L10nView.php`), keyed by the English text. French when the user's GUI language (else the system language) starts
with `fr`, English otherwise. To add a string, use it in English and add the French text to `L10nFr::strings()`:
```sh
tools/i18n.py missing          # English strings without a French translation
tools/i18n.py add fr.json      # merge {"English": "Français", ...} into L10nFr.php
```

## Parity test
`tests/parity.py` compares, for each case, the decision of the policy tester with the decision Squid really logs
after a real request from a client. Run it after any change of the generator. Copy `tests/cases.example.txt` and
adapt it to your networks and rules (`client_var client_ip mode url [ad_user]`).
```sh
API=https://firewall/api API_KEY=... API_SECRET=... PROXY=http://proxy.example.lan:3128 \
CLIENT_A="ssh root@client-a" CLIENT_B="ssh root@client-b" tests/parity.py tests/cases.txt
```
Exit code 1 when a case differs.

License: AGPL-3.0, see [LICENSE](../../LICENSE).
