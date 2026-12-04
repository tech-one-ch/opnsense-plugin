# Changelog

[Version française](CHANGELOG.fr.md)

## Proxy Policies (`os-proxypolicies`)

### 0.5.3 (2026-12-04)
- Security: the "policy" privilege could reach the general, block page and Active Directory settings by calling
  `settings/get_` or `settings/set_` (the fix of 0.4.1 was incomplete). The privilege now lists each per-item
  endpoint, and the two whole-model endpoints check the full privilege themselves. The same two endpoints were
  also reachable through the wizard and categories controllers (`wizard/get`, `categories/set`...): every
  controller bound to the model now shares that check, and the privilege only lists `wizard/apply`,
  `categories/list` and `categories/add`.
- Fix: the daily computer password change no longer generates the Squid configuration (it applied saved settings
  that were never applied, without the firewall rules). It only reloads Squid for the new keytab, and tries again
  on the next daily check when that reload fails.
- The example MAC address in a validation message is now one reserved for documentation.
- Texts: the generated configuration names the Proxy menu, the WPAD help names the port of the WPAD web server
  (8008 by default, not 80), the messages name the pages (Settings > General, Settings > Active Directory, Objects >
  Explicit proxy addresses) instead of the tabs of the former single page. French translation added for two
  Active Directory messages.

### 0.5.2 (2026-12-04)
- Fix for OPNsense 26.7.10, which removed the legacy `mwexec()` function: the boot hook (start of the WPAD web
  server) and the address change hook (reload of Squid) failed with "Call to undefined function mwexec()". They
  use `mwexecf()` now.

### 0.5.1 (2026-12-04)
- Fix: the WPAD web server no longer stops after a reboot. Generating the configuration outside Apply (the daily
  computer password change) deleted the WPAD server configuration, kept in the same directory: the running server
  kept working until the next reboot, then could not start. The generator now leaves that file alone.

### 0.5.0 (2026-12-04)
- **Join the Active Directory domain** as a computer account (Settings > Active Directory): the firewall creates its
  computer account and its keytab with `msktutil` (new dependency), using an account allowed to add computers whose
  password is never stored. Checks before (computer name not used by another machine, service names free) and after
  (keytab works). Daily check of the computer password (changed every 30 days). Leave the domain deletes the account.
- The Kerberos test uses the computer account when the keytab has one; the newest key version of each principal is shown.
- Texts from the API are no longer escaped twice (`&lt;` shown instead of `<`): OPNsense already escapes API answers.
- The Proxy menu icon is aligned with the other menu entries.
- A new keytab (join, upload, password change) counts as a change, so Apply reloads Squid: its Kerberos helpers keep
  the keytab in memory. The daily password change reloads Squid itself.

### 0.4.2 (2026-12-04)
- Translation added for the tester message about clients given by MAC address.
- Packages are ABI-independent (`PLUGIN_NO_ABI`): one package for every OPNsense version.
- Signed package repository on GitHub Pages, CI checks and Linux build.
- Installed or removed from the command line, the plugin is registered in (removed from) the firmware plugin list:
  no more "misconfigured" in System > Firmware > Plugins.

### 0.4.1 (2026-11-27)
- Security: the firewall's own addresses refused through the proxy now include the addresses the interfaces really
  have (DHCP / PPPoE IPv4, every IPv6 address), kept in a file refreshed when an address changes (newwanip hook).
- Security: the "policy" privilege no longer reaches the general, block page and Active Directory settings
  (`settings/get`, `settings/set`): only the per-item endpoints (networks, rules, objects...).

### 0.4.0 (2026-11-27)
First version published in this repository. Versions are renumbered: earlier internal builds (numbered 1.x to 4.0)
were never released.
- Package `os-proxypolicies` built with the official plugin tooling; depends on os-squid. Removing the package deletes
  everything the plugin generated (Squid configuration, firewall rules, WPAD DHCP option, PAC entries, aliases, data,
  keytab); the settings stay in config.xml.
- No package file is modified at run time: French menu labels and the hidden os-squid menu are written to a generated
  menu overlay.
- Catalog: built-in lists "Windows essentials" (connectivity test, certificate revocation, SmartScreen, added as an
  exception for every network), "Windows Update and Microsoft Edge", "Microsoft 365 sign-in".
- Tester: in transparent mode, a name on the same address as a "Direct" exception host is reported as direct.
- Main features (from the internal builds): per-network proxy mode (transparent, explicit, both) and default action,
  one ordered rule list, client groups, domain lists and downloadable categories, schedules, exceptions (via the proxy
  or direct), anti-bypass options, Active Directory single sign-on (Kerberos) with rules by group, shared explicit
  proxy address, WPAD (DHCP option 252 and a small web server), temporary access, live log and open connections,
  reports, policy tester, export / import, setup wizard, French translation; the plugin drives the os-squid settings
  it needs and Apply is transactional (Squid checks the configuration before anything changes).

## Repository bootstrap (`techone-repo`)

### 0.2.1 (2026-12-04)
- No firmware version file any more: a resync of the firmware plugin list (for example during an OPNsense update)
  registered the package as a plugin, shown in System > Firmware > Plugins as "techone-repo (missing)" with an
  install button. Installing 0.2.1 takes it out of the plugin list.

### 0.2.0 (2026-12-04)
- Renamed from `os-techone-repo`: not a plugin any more, listed under Packages (no remove button).
- Repository address `https://opnsense-pkg.tech-one.ch/repo` (the former GitHub Pages address redirects to it).

### 0.1.0 (2026-12-03)
- First version: configuration of the signed Tech-One repository and fingerprint of the 2026 signing key.
