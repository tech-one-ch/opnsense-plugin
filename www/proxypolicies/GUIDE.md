[Version française](GUIDE.fr.md)

# User guide — Proxy Policies (OPNsense plugin)

**Proxy** menu (package `os-proxypolicies`). The GUI is in French when the user's OPNsense language is
French, in English otherwise. Technical details: [README.md](README.md).

Nothing takes effect until you press **Apply** (orange "not applied yet" banner on every page). Apply checks the whole
Squid configuration (`squid -k parse`): if Squid rejects it, nothing changes (not Squid, not the firewall, not the
original Squid settings) and the error is shown.

---

## 0. Install / upgrade / remove
1. Install the **os-squid** plugin first (System > Firmware > Plugins).
2. Copy the package `os-proxypolicies-<version>.pkg` to the firewall (e.g. `scp` to `/tmp`).
3. Install (or upgrade) over SSH: `pkg add /tmp/os-proxypolicies-<version>.pkg`.
4. Open **Proxy** and press **Apply** (nothing changes before that).
5. Remove: `pkg delete os-proxypolicies`. Everything the plugin generated is removed (Squid configuration, firewall
   rules, WPAD DHCP option, PAC entries, aliases, keytab). The **settings stay** in config.xml: reinstalling + Apply
   brings everything back, except the AD keytab: join the domain again, or upload the keytab again.
6. Or from the signed Tech-One package repository: once it is added to the firewall (see the repository README), the plugin is installed and updated from System > Firmware > Plugins.

## 1. Prerequisites (once)

1. The **os-squid** plugin installed (System > Firmware > Plugins). That is all: **the plugin drives Squid itself**.
   On Apply, it enables Squid and transparent mode, turns off os-squid's "SSL inspection", copies the chosen CA and
   removes its networks from os-squid's "Proxy interfaces". Settings > **Squid engine** shows these values.
2. If a network uses **transparent** mode: a **CA** (Settings > General), or the **"Create a CA"** button. Nothing is
   decrypted: the CA is only used by Squid to read the site name (SNI). It is never installed on the clients.
3. The original "Services > Squid Web Proxy" menu is **hidden** (so the same settings are not changed in two places).
   For advanced settings (cache, ICAP, parent proxy...): Settings > Squid engine > "Advanced Squid settings (original
   pages)" link, or the "Show the original Squid menu" checkbox.

The easiest way to start: **Proxy > Setup wizard** (interface, mode, allow list / block list, AD, WPAD).

## 2. Pages of the Proxy menu

| Page | What it is for |
|---|---|
| Dashboard | One card per network, prerequisites (with a link to the page that fixes them), today's counters, open connections, temporary access |
| Networks | One network = one interface: mode, default action, anti-bypass, bandwidth, explicit address, authentication, WPAD |
| Rules | ONE list of rules (arrows to reorder), the Exceptions, and the Policy tester |
| Objects | Client groups, domain lists (+ **catalog** of categories), schedules, explicit proxy addresses |
| Temporary access | Open a site (or everything) to a client or an AD user for a given time, without Apply |
| Log | Live view, open connections, learning mode; "+" adds a name to a list, "1 h" opens it temporarily |
| Reports | Sites, refusals, users, clients, per network, per hour (24 h / 7 d / 30 d) |
| Settings | General (CA, WPAD, Squid menu), block page, Active Directory, Squid engine, backup (export/import), generated configuration |
| Setup wizard | Set up a network in 4 steps |

Privileges (System > Access > Groups): "Proxy: all pages" (everything), "Proxy: policy" (networks, rules, objects,
Apply), "Proxy: log and reports" (read only), "Proxy: temporary access" (helpdesk). An Apply that has to change the
Squid / Dnsmasq settings also needs the privilege for those pages.

## 3. Put a network behind the proxy

Networks > **+**:
1. **Interface**: the network (with a static IPv4 address).
2. **Proxy mode**:
   - **Transparent only**: nothing to set on the clients. HTTP and HTTPS (ports 80/443) go through the proxy.
     No authentication possible.
   - **Explicit only**: the clients use the proxy (set by hand, by PAC or by WPAD).
   - **Transparent and explicit**: configured clients use the explicit proxy, the others are redirected.
3. **Default action**: what happens when no rule matches.
   - **Deny** = allow list (recommended);
   - **Allow**;
   - **Allow and log (learning mode)**: the Log lists the sites seen, so you can build a list before switching to
     "Deny".
4. **Anti-bypass** (leave ticked):
   - **QUIC, DNS over TLS, DNS over HTTPS**: blocked;
   - **Check names against addresses**: in transparent mode, stops a client announcing an allowed name to reach another
     server;
   - **Block internal destinations**: the proxy must not open the other internal networks that the firewall closes.
5. **Bandwidth** (optional): limit in Mbit/s for the whole network and/or per client.

## 4. Write rules

Rules > **+**. A rule = **action** (Allow / Deny) + **proxy mode** (transparent, explicit or both) + **sources** +
**destinations**, and optionally a **schedule** and **AD groups**.
- **Sources**: networks and/or client groups (Objects). Empty = every managed network.
- **Destinations**: domain lists, or "Any destination".
  - `.example.com` = the domain and all its subdomains;
  - `www.example.com` = this exact name.
- **Order**: from the lowest number (sequence) to the highest. The first matching rule decides.
- Before pressing Apply, check with **Rules > Policy tester**.

Objects:
- **Client groups**: IP addresses or networks, MAC addresses, DHCP hosts (dnsmasq reservations), firewall aliases.
- **Domain lists**: one name per line, `#` for a comment. Accented names are accepted (`zürich.ch`).
  Optionally, a **URL** of a list to download (formats: one name per line, hosts file, AdBlock `||name^`),
  refreshed every N hours. If a download fails, the previous list is kept and the error is shown.
- **Schedules**: days + hours. "22:00 to 06:00" crosses midnight: from the evening until the next morning.

## 5. Exceptions

- **Via the proxy** (names only): always allowed for the chosen networks, before every rule.
- **Direct**: no proxy at all. In transparent mode this traffic is not redirected; in explicit mode the PAC file
  returns `DIRECT`. Optionally, "Allow direct access" adds the firewall rule and the NAT. Beware: this works **by IP**,
  so other sites hosted on the same IPs (CDN) go direct too.

## 6. Shared explicit proxy address

By default, each network uses the IP of its own interface (e.g. `192.0.2.1:3128`). To give **a single proxy name** to
several networks (required for Active Directory authentication):
1. Objects > **Explicit proxy addresses** > **+**:
   - name (e.g. `Proxy_AD`);
   - address chosen from the list of firewall IPs;
   - port;
   - **DNS name** (e.g. `proxy.example.lan`), which must match an A record in DNS / AD.
2. In each network concerned: **Explicit proxy address** = this address.
3. Apply. The PAC file then returns `PROXY <DNS name>:<port>`, and the firewall allows each network to this address.

For a dedicated address, first create a virtual IP (Interfaces > Virtual IPs, type "IP Alias", interface "Loopback",
e.g. `198.51.100.1/32`). Networks behind another router need a route to it.
Rules still decide by client address: each network keeps its own policy, even with a shared address.

## 7. Active Directory (Kerberos single sign-on)

What it does: a domain-joined Windows PC uses the proxy **without typing a password**. Squid knows which user is
browsing (shown in the Log), and rules can target **AD groups**.
It only works in **explicit** mode: in transparent mode the proxy cannot ask for credentials.

### 7.0 Simplest: join the domain (computer account)
Since 0.5.0 the firewall can join Active Directory like a Windows member: it creates **its own computer account** and
its keytab, so nothing has to be prepared on a domain controller (sections 7.1 points 2 and 3 are then not needed).
1. **DNS**: an A record for the proxy name, e.g. `proxy.example.lan`, and the networks set to Active Directory use a
   shared explicit address with that name (Objects > Explicit proxy addresses).
2. Settings > **Active Directory**: **Realm**, optionally **Computer name** (default: the host name of the firewall;
   it must be unique in the domain) and **Organizational unit** (e.g. `OU=Firewalls`), Save.
3. **Join the domain**: give an account allowed to add computers (by default any domain user can add up to 10) and
   its password. The password is only used for this operation and never stored.
4. The plugin checks that the computer name and the service name `HTTP/proxy.example.lan` are free, creates the
   computer account, writes the keytab, checks it, then shows the steps. Click **Apply**.
5. The password of the computer account is changed every 30 days (daily check), like a Windows member; the previous
   keys stay in the keytab, users are not disturbed.

If the service name already belongs to another account (for example the service account of section 7.1), the join
stops and says which one: remove the name from that account first on a domain controller
(`setspn -D HTTP/proxy.example.lan svc-proxy`), then join. **Leave the domain** deletes the computer account (an
account allowed to delete it is asked) and the keytab.

### 7.1 Active Directory side (on a domain controller, PowerShell as a domain administrator)
1. **DNS**: an A record for the proxy name, e.g. `proxy.example.lan` → the explicit proxy address.
2. **Service account**: a normal user, e.g. `svc-proxy`, with a password that never expires, and on the "Account" tab
   the box "This account supports Kerberos AES 256 bit encryption" ticked.
3. **SPN + keytab** (one command; the realm in CAPITALS):
   ```
   ktpass -princ HTTP/proxy.example.lan@EXAMPLE.LAN -mapuser EXAMPLE\svc-proxy -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out C:\temp\proxy.keytab
   ```
   Check: `setspn -L svc-proxy` must show `HTTP/proxy.example.lan`.
4. **Groups**: create the groups used in the rules, e.g. `Proxy-Internet`.

The keytab is a secret, just like a password: never leave it lying around, never put it in git.

### 7.2 In the plugin
1. Settings > **Active Directory**:
   - **Realm** = `EXAMPLE.LAN`;
   - **Domain controllers**: empty = found through DNS;
   - Save.
2. **Keytab**: choose the file > **Upload**. The file is stored on the firewall with the right permissions; it is
   **not** in `config.xml` nor in its backups.
3. **Test**:
   - with nothing filled in, it checks the service ticket and the key version;
   - with a user and a group, it also checks the group membership.
   Everything must be green.
4. **Shared address** (Objects, section 6) with the DNS name of the keytab, chosen in the network.
5. Network > **Authentication** = "Active Directory".
   - **Clients without authentication**: client groups that are never asked (printers, servers, PCs outside the
     domain). Only the rules by address apply to them.
   - Every other explicit client of the network **must** authenticate, otherwise it is refused.
6. Rules: **Active Directory groups** field (e.g. `Proxy-Internet`). The rule only applies to members of at least one
   of these groups (nested groups included).
7. **Apply**.

On the PC: the browser must use the proxy **by its name** (the plugin's PAC/WPAD, or a manual setting
`proxy.example.lan:3128`). With the IP instead of the name, Kerberos does not work.

Test from Linux (package `krb5-user`):
```
kinit user@EXAMPLE.LAN
curl --proxy-negotiate -U : -x http://proxy.example.lan:3128 -I https://example.com
```
(note: it really is `--proxy-negotiate`, not `--negotiate`)

### 7.3 Known pitfalls
- **Domain controllers without PTR** (reverse DNS): handled by the plugin (`LDAPSASL_NOCANON`). Without it, reading the
  groups fails with "Local error".
- **Time**: the firewall clock must be right, within 5 minutes (NTP).
- **DNS cache**: a name queried before it was created stays "non-existent" for up to 1 h in Unbound
  → `unbound-control flush <name>`.
- **AD replication**: a record created on one DC may be missing on the other → `repadmin /syncall /AdeP`.
- **`ktpass -pass *` changes the account password**: use an account dedicated to the proxy.
- **One name per account** (ktpass with AES).
- **Group change**: taken into account after at most "Group cache (minutes)" minutes (5 by default).
- **"Deny" group rules**: if AD cannot be reached, they no longer apply. Prefer an allow list: "Allow" group rules +
  default action "Deny".
- **Reinstalling the plugin**: join the domain again, or upload the keytab again (uninstalling removes the keytab;
  the computer account stays in Active Directory and is reused by the join).
- **If the keytab or the realm is missing**, explicit clients of AD networks are **refused** (error on the Dashboard):
  nothing is opened by mistake.

## 8. WPAD (automatic browser configuration)
Network > **"Publish the proxy with WPAD"** (explicit networks). On Apply:
- a small web server of the plugin serves **only** `wpad.dat` on `http://<proxy address>:8008/` (port configurable in
  Settings > General). The OPNsense web GUI stays closed to the clients;
- DHCP option 252 is published on the network (Dnsmasq). Remove any option 252 created by hand (the Dashboard
  reports it).
Windows ("Automatically detect settings") and browsers that follow the system settings use it. WPAD through DNS
(`wpad.domain`) is not supported (it requires port 80, used by the web GUI).

## 9. Temporary access
Temporary access > **+**: **who** (client IP address, or AD user name), **what** (`*` = everything, or a name:
`.example.com` = the domain and its subdomains), **duration**. Active within 10 s, **without Apply**, and removed
automatically at the end. From the Log, the **"1 h"** button on a refused line does the same in one click. The safety
checks (the firewall itself, internal destinations, DoH, AD authentication) always come first.

## 10. Categories, backup
- Objects > Domain lists > **Catalog**: 59 public lists (UT1, StevenBlack, HaGeZi: ads, malware, social networks,
  gambling...). Adding one = a list downloaded every 24 h, to use in a Deny rule.
  Very large lists (> 500,000 names) slow down Apply.
- The catalog also has three **built-in lists** to allow (nothing to download):
  - **Windows essentials**: Windows Internet connectivity test (otherwise "No Internet access"), certificate checks,
    SmartScreen. Adding it also creates an **exception** for every network, because Windows makes these requests
    without the user's AD sign-in. Add it on every network with Windows PCs.
  - **Windows Update and Microsoft Edge**, **Microsoft 365 sign-in**: to use in an Allow rule.
- An HTTPS site refused through the explicit proxy shows the browser's error page, not the block page: browsers do not
  display the proxy's response for HTTPS. The Log still shows the refusal.
- Settings > **Backup**: export of the whole policy (JSON file, without the keytab) and import (replaces everything;
  config.xml is backed up first to `/conf/backup/manual/`). Useful to move from a test firewall to production.

## 11. Troubleshooting
1. **Dashboard**: prerequisites and warnings.
2. **Rules > Policy tester**: client + site + mode → the decision, step by step (for AD group rules, enter a user
   name: the membership is checked in Active Directory).
3. **Log**: filter by client, site or user. The "Decided by" column gives the rule or the check.
   Common references:
   - `safety` = the firewall itself or a forbidden port;
   - `internal` = internal destination blocked;
   - `doh` = DNS over HTTPS service blocked;
   - `sni` = false name;
   - `auth` = not authenticated;
   - `temp` = temporary access.
4. **Settings > Generated configuration**: what Squid really receives.
5. **An allowed HTTPS site does not show up in the Log right away**: Squid writes the line when the connection
   **closes** (a browser often keeps a single connection open for several minutes for a whole site). Meanwhile, it is
   visible in Log > **Open connections**.
