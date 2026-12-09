# OIDC Login (`os-oidclogin`)

[Version française](README.fr.md)

Log in to the OPNsense web GUI with an OpenID Connect identity provider (single sign-on): authentik, Keycloak,
Microsoft Entra ID, or any provider that implements OpenID Connect discovery and the authorization code flow.

Version 0.1.1: work in progress. Test it on a lab firewall first.

## How it works
- OPNsense (26.x) has a single sign-on hook: each enabled provider of this plugin becomes an **authentication
  server** of the web GUI, listed in **System > Settings > Administration > Authentication > Server** next to
  "Local Database" and the LDAP / RADIUS servers.
- Once a provider is selected there, the login page shows a "Login using *provider*" link under the password form.
- The link starts the authorization code flow with PKCE (`/oidc_login.php`). After the login at the provider, the
  firewall exchanges the code, verifies the ID token (signature, issuer, audience, expiry, nonce) and maps the user to
  a **local user** (System > Access > Users). The privileges are those of the local user and its groups, as for
  LDAP users.
- Every login (success or refusal, with the reason) is written to the audit log (System > Log Files > Audit).

## Install
From the Tech-One repository (see the [repository README](../../README.md)): System > Firmware > Plugins,
`os-oidclogin`. Then **System > Access > OIDC Login**.

## Set up a provider
1. At the identity provider, create an OpenID Connect application (confidential client, authorization code flow):
   - redirect URI: `https://<firewall>/oidc_login.php`, exactly as the browser reaches the GUI (name or address, and
     the port if not 443). The settings page of the plugin shows the URL for the host you use. Register each name
     you use to reach the GUI.
   - scopes: `openid`, plus what gives the user name and the groups (`profile`, `email`, a groups scope).
   - ID token signature: RS256 (or ES256). Note the client ID and the client secret.
2. In **System > Access > OIDC Login**, add a provider: name (shown on the login page), issuer URL, client ID,
   client secret, scopes. Press the plug button (**Test**) on its line: it reads the discovery document and the keys
   of the provider and shows the callback URL to register.
3. Choose how users are mapped (next section).
4. In **System > Settings > Administration**, *Authentication*, *Server*: select the provider **and keep "Local
   Database"**, then save. The login page now shows the link.

Examples of issuer URLs:
| Provider | Issuer |
|---|---|
| authentik | `https://auth.example.com/application/o/<application slug>/` (with the trailing slash) |
| Keycloak | `https://sso.example.com/realms/<realm>` |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` |

### Provider notes
- **authentik**: the default `profile` scope mapping gives `preferred_username`, `email` and a `groups` claim (list
  of group names). The `sub` is a hash: map users with `preferred_username`. authentik sends `email_verified: false`.
- **Keycloak**: add a "Group Membership" mapper (claim `groups`, full group path off) to a client scope that the
  client gets. Choose RS256 or ES256 for the ID token: Keycloak signs HS256 tokens with its own key, not the client
  secret, so HS256 does not work.
- **Microsoft Entra ID**: user name claim `preferred_username` or `upn` (an e-mail-like name: set the accepted
  e-mail domains and a transformation if the local users have short names). Prefer `upn` (set by the tenant
  administrators) and check "Trust unverified e-mail addresses"; never use the `email` claim of Entra ID, which users
  can change. Groups are sent as object IDs unless the application is configured to send names.

## User mapping
The **user name claim** (default `preferred_username`) gives the local user name, optionally transformed (lower
case, without the `@domain` part). Then:

| Setting | Effect |
|---|---|
| Accepted e-mail domains | The claim must be an e-mail address (exactly one `@`) in one of these domains. Required when the `@domain` part is removed (else `alice@other.example` would log in as `alice`). |
| Trust unverified e-mail addresses | Off: when the user name is an e-mail address, it must be the `email` claim of the account and the provider must send `email_verified: true`. |
| Required groups | The groups claim must contain at least one of these values (exact match, case included). |
| Create users | The local user is created at the first login (random password, unusable for a password login). Needs required groups or accepted e-mail domains, and the binding below. |
| Synchronized groups | Local groups whose membership follows the groups claim at each login (exactly the same name, case included). Other local groups are never changed, except for a user created at this login: it is removed from any other group (the core can leave the id of a deleted user in a group and give that id to the new user). |
| Default groups | Local groups always given. |
| Bind users to their provider account | On by default: the provider account (`sub`) that logs in first as a local user is recorded; later logins as this user must come from the same account. Renaming an account at the provider cannot give access to another local user. Bindings are listed under the providers; delete one to allow another account. A binding belongs to one local user, not to its name: when the user is deleted (or deleted and created again), the binding is shown as "orphaned" and the provider account is refused until the binding is deleted, or saved again by an administrator. |
| Existing local users | Local users that exist before their first login with this provider (created by hand). "Only with a binding added by an administrator" (default): add the binding in the bindings grid first (provider, `sub` of the account, local user). "Bound at their first login": the first provider account with this user name gets the local user (only when users cannot choose their user name at the provider). A user bound through one provider is refused through another provider until a binding is added for it. |
| Allow system accounts | Off by default: `root` and other system accounts cannot log in with a provider. |
| ID token algorithm (Advanced) | Default: the asymmetric algorithms announced by the provider (RS256 when it announces none). HS256/384/512 (client secret as key) only when chosen here. |

The user name claim must be one that users cannot change at the provider (or only an administrator can):
otherwise, before the first login of a local user, someone else could take that name. The **Test** button lists
the settings that weaken the mapping.

Without "Create users" and without groups, the local user must already exist (created by hand, with its groups).
A user that ends up with no privilege (no group) is refused.

## Single sign-on only
If "Local Database" is **not** selected in System > Settings > Administration, the password form no longer accepts
any user: the web GUI can only be reached through the providers. The plugin refuses to delete or disable a provider
that is the only selected login method. Keep a way back in if the provider is down: the console still works, and
removing the package from the console shell (`pkg delete os-oidclogin`) removes the providers from the selection
and puts "Local Database" back when no other server is left.

## Security
- Authorization code flow with PKCE (S256), state (single use, 10 minutes, bound to the browser session) and nonce.
- ID token: RS256/384/512, ES256/384/512 (announced by the provider, or the one chosen), HS256/384/512 only when
  chosen (client secret of 32/48/64 bytes or more); `none` and every other algorithm are refused; RSA keys of 2048
  bits or more with a valid exponent; issuer, audience / authorized
  party, expiry, issue time, not-before, nonce and subject checked; the keys are fetched again when the provider
  rotates them (at most once a minute).
- HTTPS required (plain HTTP only with "Allow HTTP", for tests); TLS always verified; with a "Trusted CA", only
  that authority is trusted for the provider; no HTTP redirects followed; responses limited to 1 MB.
- The client secret is write-only in the GUI and the API (never sent back, not even in the grid data). It is stored
  in `config.xml`, like the passwords of LDAP servers: protect the configuration backups. Removing the package keeps
  the settings (secrets included) in `config.xml`.
- Changing the settings needs full administrator rights (the "System: OIDC Login" privilege alone can only read
  them): whoever configures a provider can log in as any local user.
- Discovery document and keys are cached in `/var/cache/oidclogin` (root only; ignored if its owner or mode is
  wrong). A provider that does not answer is retried after 30 seconds at the earliest.
- RFC 9207: the `iss` parameter of the callback is checked, and required when the provider announces it.
- Values from the provider are cleaned before they are written to the audit log and escaped in the grids.
- The callback only accepts the host names the core login page accepts (DNS rebind check).
- The redirect after login only goes to a local page of the GUI.
- The login session is the GUI session of the core (new session id after login).

## Limitations (0.1.1)
- No logout at the provider: the GUI logout ends the firewall session only.
- No encrypted ID tokens (JWE), no PS256 / EdDSA signatures.
- Group names with a comma cannot be synchronized (the core group sync splits on commas).
- The settings page and the messages are in English and French.

## Development
- Unit tests of the token verification (no OPNsense needed): `php security/oidclogin/tests/run.php`.
- Browser test against a firewall and a provider (Playwright): see the header of `tests/e2e.js`.
- French strings: `tools/i18n.py missing` / `tools/i18n.py add strings.json`.
- Package: `./build-pkg.sh security/oidclogin` (see the [repository README](../../README.md)).
