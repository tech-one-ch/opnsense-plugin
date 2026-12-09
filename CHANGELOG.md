# Changelog

[Version française](CHANGELOG.fr.md)

## OIDC Login (`os-oidclogin`)

### 0.1.1 (work in progress)
Security fixes after an audit. Updating is recommended.
- A user created at login is removed from every group this provider does not give. The core leaves the id of a
  deleted user in its groups and gives the same id to the next user created: a new single sign-on user could inherit
  the groups of a deleted user, up to the administrators group.
- A binding now belongs to one local user, not to its name. After the user is deleted, or deleted and created
  again, the binding is "orphaned": the provider account is refused until an administrator deletes the binding or
  saves it again. Bindings recorded by 0.1.0 are completed at the next login of their user: check the list of
  bound users after the update.
- Synchronized groups must have exactly the name of the group in the claim, case included (as required groups).
- The provider keys are fetched again when a signature is wrong (key replaced under the same key id), at most once
  a minute.
- A subject or a user name ending with a line break is refused.
- Provider test: warnings for plain HTTP and for groups that give every privilege.

### 0.1.0 (2026-12-07)
First version.
- Web GUI login with OpenID Connect providers (authorization code flow with PKCE), several providers, each one an
  authentication server of System > Settings > Administration (selected there to appear on the login page).
- ID token verification: RS256/384/512, ES256/384/512 by default, HS256/384/512 only when chosen; issuer, audience,
  expiry, nonce; key rotation; RFC 9207 `iss` parameter.
- User mapping: user name claim with optional transformation, accepted e-mail domains, verified e-mail addresses,
  required groups, binding of each local user to its provider account (recorded at the first login or added by an
  administrator in advance), system accounts refused by default.
- Optional user creation and group synchronization from the groups claim (same code as the LDAP group sync of the
  core).
- HTTPS required, optional trusted CA (pinned) per provider, write-only client secret, settings changes for full
  administrators only, root-only cache.
- Safeguards: a provider that is the only web GUI login method cannot be deleted or disabled; uninstalling removes
  the providers from the web GUI authentication servers.
- Settings page with a provider test, list of bound users; English and French.

## Proxy Policies (`os-proxypolicies`)

### 0.6.0 (2026-12-05)
Robustness and hardening release (second part of the code audit). No new setting.
- Hooks: every hook of the plugin (firewall rules, boot, address change) catches its own errors and logs them. A
  problem in the plugin, or a core function changed by an OPNsense update, can no longer stop a filter reload or
  the boot. The hooks no longer use the legacy shell helpers of the core.
- Apply: when a step fails after Squid accepted the new files (PAC, aliases, DHCP option, WPAD server), Squid and
  the firewall are still reloaded, and a reload that could not be done is done by the next Apply even when the
  files did not change. Before, Squid could keep running the previous configuration without any pending change.
- Generated configuration: long ACLs (many names, addresses or networks in one exception or rule) are written on
  several lines. Squid reads at most 1023 characters per line and refused the configuration beyond about 45 names.
- Dashboard: an address change of the firewall no longer shows "pending changes".
- Domain lists from a URL: a failed download is tried again at the next hourly run (before: after the whole
  refresh interval, up to 30 days). Downloads to the firewall itself, loopback and link-local addresses are
  refused, redirects are limited (5, HTTPS only), and the GUI shows a short reason instead of the raw curl output.
- Uninstall: the name of the computer account created by the Active Directory join is kept, so that a join after a
  reinstall reuses the account instead of refusing it as "not created by this firewall".
- Privileges: with the "policy" privilege, the generated configuration page no longer shows the Kerberos
  configuration, the block page and the WPAD server configuration.
- Hardening: values ending with a line break are refused by every field; the keytab written by the join is never
  readable by other users, even for a moment; the join refuses a user name starting with "-"; a join request left
  behind by a crash is deleted; the WPAD service script checks that its pid file names its own web server; the
  name check helper refuses malformed input.
- Removed the unused API endpoint `service/fix`.
- Documentation: page names and labels brought in line with the GUI.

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

### 0.2.3 (2026-12-05)
- The second signing key is now named `tech-one-2026-backup` (it was `tech-one-pkg2` in 0.2.2). Same key, only the
  name of its fingerprint file changes.

### 0.2.2 (2026-12-05)
- Second signing key trusted (`tech-one-pkg2`, kept offline): the repository can still be signed, and the first
  key revoked, if the key used by the publication is lost or stolen.

### 0.2.1 (2026-12-04)
- No firmware version file any more: a resync of the firmware plugin list (for example during an OPNsense update)
  registered the package as a plugin, shown in System > Firmware > Plugins as "techone-repo (missing)" with an
  install button. Installing 0.2.1 takes it out of the plugin list.

### 0.2.0 (2026-12-04)
- Renamed from `os-techone-repo`: not a plugin any more, listed under Packages (no remove button).
- Repository address `https://opnsense-pkg.tech-one.ch/repo` (the former GitHub Pages address redirects to it).

### 0.1.0 (2026-12-03)
- First version: configuration of the signed Tech-One repository and fingerprint of the 2026 signing key.
