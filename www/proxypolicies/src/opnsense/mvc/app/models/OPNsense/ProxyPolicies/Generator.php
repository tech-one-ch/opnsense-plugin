<?php

/*
 * Proxy Policies: Squid configuration generator.
 *
 * Builds /usr/local/etc/squid/pre-auth/60-proxypolicies.conf (+ one domain file per rule) from the model.
 * Runs as root through configd ("proxypolicies apply"): writes the files, checks the whole Squid configuration
 * with "squid -k parse" and restores the previous files when the check fails.
 *
 * Decision order, same for both modes (first match wins):
 *   1. safety (explicit listener: own networks only, CONNECT to SSL ports only, safe ports only)
 *   2. bypass "via the proxy" entries
 *   3. rules, by sequence
 *   4. default action of the client's network
 *   5. deny
 * Transparent HTTPS (plugin TLS intercept): the same rules are written as "ssl_bump splice|terminate <src> <SNI>".
 */

namespace OPNsense\ProxyPolicies;

use OPNsense\Core\Config;

class Generator
{
    const CONF = '/usr/local/etc/squid/pre-auth/60-proxypolicies.conf';
    const LIST_DIR = '/usr/local/etc/squid/proxypolicies';
    const BACKUP_DIR = '/var/proxypolicies/backup';
    const SQUID_CONF = '/usr/local/etc/squid/squid.conf';
    const LOG = '/var/log/squid/proxypolicies.log';
    const BLOCK_PAGE = '/usr/local/etc/squid/proxypolicies/block.html';
    /** deny_info pages are looked up by name in Squid's error_directory: the page is copied there under this name */
    const BLOCK_NAME = 'ERR_PROXYPOLICIES_BLOCKED';
    /** downloaded domain lists (one normalised file + one status file per list) */
    const REMOTE_DIR = '/usr/local/etc/squid/proxypolicies-remote';
    const SNI_HELPER = '/usr/local/opnsense/scripts/proxypolicies/sni_check.py';
    /** Active Directory: service keytab (uploaded in the GUI, never in config.xml) and generated Kerberos configuration */
    const KEYTAB = '/usr/local/etc/squid/proxypolicies.keytab';
    const KRB5_CONF = '/usr/local/etc/squid/proxypolicies/krb5.conf';
    const NEGOTIATE_HELPER = '/usr/local/libexec/squid/negotiate_kerberos_auth';
    const GROUP_HELPER = '/usr/local/libexec/squid/ext_kerberos_ldap_group_acl';
    /** well-known DNS over HTTPS endpoints (refused when "Block DNS over HTTPS" is ticked) */
    const DOH = [
        'dns.google', 'dns.google.com', 'dns64.dns.google', '.cloudflare-dns.com', 'one.one.one.one', '1dot1dot1dot1.cloudflare-dns.com',
        '.dns.quad9.net', 'dns.quad9.net', 'doh.opendns.com', 'doh.familyshield.opendns.com', '.dns.nextdns.io',
        'dns.nextdns.io', '.dns.adguard-dns.com', '.dns.adguard.com', 'doh.cleanbrowsing.org', 'doh.mullvad.net',
        'dns.mullvad.net', 'doh.libredns.gr', 'dns.controld.com', '.controld.com', 'doh.dns.sb', 'dns.twnic.tw',
        'doh.xfinity.com', 'chrome.cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'doh.applied-privacy.net',
        'dns.digitale-gesellschaft.ch', 'dns.switch.ch', 'doh.ffmuc.net', 'dns0.eu', '.dns0.eu', 'dns.alidns.com',
        'doh.pub', 'doh.360.cn', 'dns.brahma.world', 'freedns.controld.com',
        // outer SNI of Encrypted Client Hello (Cloudflare): the real name is hidden inside
        'cloudflare-ech.com',
    ];
    /** addresses of public DNS resolvers (DNS over HTTPS by IP address, no name to match) */
    const DOH_IPS = [
        '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
        '9.9.9.10', '149.112.112.10', '9.9.9.11', '149.112.112.11', '94.140.14.14', '94.140.15.15', '94.140.14.140',
        '94.140.14.141', '208.67.222.222', '208.67.220.220', '208.67.222.123', '208.67.220.123', '45.90.28.0/24',
        '45.90.30.0/24', '185.228.168.9', '185.228.169.9', '185.228.168.168', '185.228.169.168', '76.76.2.0/24',
        '76.76.10.0/24', '194.242.2.0/24', '9.9.9.12', '193.110.81.0', '185.253.5.0', '149.112.121.10',
    ];
    /** internal destinations ("Block internal destinations"): private, CGNAT, link-local */
    const INTERNAL_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'];
    const DOMAIN_RE = '/^\.?([a-z0-9_]([a-z0-9_\-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$/';

    /** @var string[] output lines */
    private $lines = [];
    /** @var array file name => content (written to LIST_DIR) */
    private $files = [];
    /** @var string[] */
    private $warnings = [];
    /** @var array annotation ACLs already defined */
    private $tags = [];
    /** @var string|null deny_info target for refused requests */
    private $blockPage = null;

    /**
     * Name of the ACL that marks the transaction with "proxypolicies=<verdict>:<id>" (written in proxypolicies.log, shown in the
     * log viewer). Defined on first use; for "deny", the custom block page is attached to it (deny_info uses the last
     * ACL of the denying line, which is always this one). Must be the LAST ACL of a line: it always matches.
     */
    /** @var array schedule ACLs already defined */
    private $schedAcls = [];

    /** schedule day letters in week order (Squid "time" ACL letters) */
    const DAYS = ['M', 'T', 'W', 'H', 'F', 'A', 'S'];

    /**
     * Days shifted by one (overnight ranges: the part after midnight belongs to the next day).
     */
    private static function nextDays(array $days)
    {
        return array_values(array_map(function ($d) {
            return self::DAYS[(array_search($d, self::DAYS) + 1) % 7];
        }, array_filter($days, function ($d) {
            return in_array($d, self::DAYS);
        })));
    }

    /**
     * Squid "time" ACL of a schedule (defined once). Overnight ranges (Friday 22:00-06:00) become two lines:
     * start-24:00 on the selected days and 00:00-end on the following days (Friday night until Saturday 06:00).
     */
    private function scheduleAcl(array $sched)
    {
        $name = 'sacl_s_' . self::id($sched['uuid']);
        if (!isset($this->schedAcls[$name])) {
            $this->schedAcls[$name] = true;
            $days = implode('', $sched['days']);
            $end = $sched['end'] == '24:00' ? '23:59' : $sched['end'];
            if (strcmp($sched['start'], $sched['end']) < 0) {
                $this->add("acl {$name} time {$days} {$sched['start']}-{$end}");
            } else {
                $this->add("acl {$name} time {$days} {$sched['start']}-23:59");
                $this->add("acl {$name} time " . implode('', self::nextDays($sched['days'])) . " 00:00-{$end}");
            }
        }
        return $name;
    }

    /** @var array group ACLs already defined */
    private $groupAcls = [];

    /**
     * External ACL "user is a member of one of these AD groups" (LDAP through the service keytab, nested groups
     * followed). Group names are passed hex encoded (-t): no quoting problem with spaces or accents.
     */
    private function groupAcl(array $groups, array $ad)
    {
        sort($groups);
        $name = 'sacl_g_' . substr(sha1(implode("\n", $groups)), 0, 12);
        if (!isset($this->groupAcls[$name])) {
            $this->groupAcls[$name] = true;
            $list = implode(':', array_map(function ($g) {
                return bin2hex($g) . '@';
            }, $groups));
            $this->add('# AD groups: ' . self::oneLine(implode(', ', $groups)));
            $this->add("external_acl_type {$name} ttl={$ad['ttl']} negative_ttl={$ad['ttl']} children-max=5 children-startup=1 %un "
                . '/usr/bin/env LDAPSASL_NOCANON=on KRB5_CONFIG=' . self::KRB5_CONF . ' KRB5_KTNAME=FILE:' . self::KEYTAB
                . " KRB5CCNAME=MEMORY:{$name} " . self::GROUP_HELPER . " -t {$list} -D {$ad['realm']}");
            $this->add("acl {$name} external {$name}");
        }
        return $name;
    }

    /**
     * Kerberos client configuration of the helpers (never /etc/krb5.conf: only Squid's helpers use it).
     * No domain controller given: found through the DNS SRV records of the realm.
     */
    public static function krb5Conf(array $ad)
    {
        $domain = strtolower($ad['realm']);
        $out = "# Generated by the Proxy Policies plugin (Active Directory settings)\n[libdefaults]\n"
            . " default_realm = {$ad['realm']}\n dns_lookup_realm = false\n dns_lookup_kdc = "
            . (empty($ad['kdcs']) ? 'true' : 'false') . "\n rdns = false\n default_keytab_name = FILE:" . self::KEYTAB . "\n";
        if (!empty($ad['kdcs'])) {
            $out .= "[realms]\n {$ad['realm']} = {\n";
            foreach ($ad['kdcs'] as $kdc) {
                $out .= "  kdc = {$kdc}\n";
            }
            $out .= "  admin_server = {$ad['kdcs'][0]}\n }\n";
        }
        return $out . "[domain_realm]\n .{$domain} = {$ad['realm']}\n {$domain} = {$ad['realm']}\n";
    }

    private function tag($verdict, $id)
    {
        $name = "sacl_t_{$verdict}_{$id}";
        if (!isset($this->tags[$name])) {
            $this->tags[$name] = true;
            $this->add("acl {$name} annotate_transaction proxypolicies={$verdict}:{$id}");
            if ($verdict == 'deny' && $this->blockPage !== null) {
                $this->add("deny_info {$this->blockPage} {$name}");
            }
        }
        return $name;
    }

    /**
     * Normalised entries of a domain text (one per line; commas, spaces and "#" comments accepted).
     */
    public static function parseDomains($text, $validOnly = false)
    {
        $result = [];
        foreach (preg_split('/[\r\n]+/', (string)$text) as $line) {
            $line = trim(preg_replace('/#.*$/', '', $line));
            foreach (preg_split('/[\s,]+/', $line) as $item) {
                $item = strtolower(trim($item));
                if ($item !== '' && preg_match('/[^\x00-\x7f]/', $item)) {
                    // internationalised name (zürich.ch): Squid compares the ASCII form (xn--zrich-kva.ch)
                    $item = self::idnToAscii($item);
                }
                // validOnly (generator): never write an entry the validation would refuse (imported / migrated data)
                if ($item !== '' && (!$validOnly || (strlen($item) <= 253 && preg_match(self::DOMAIN_RE, $item)))) {
                    $result[$item] = true;
                }
            }
        }
        return array_map('strval', array_keys($result));
    }

    /**
     * Internationalised domain name -> ASCII (punycode, RFC 3492), label by label. The intl extension is not part of
     * OPNsense, hence this small encoder. Invalid UTF-8 is returned unchanged (the validation then refuses it).
     */
    public static function idnToAscii($name)
    {
        if (!mb_check_encoding($name, 'UTF-8')) {
            return $name;
        }
        $labels = explode('.', mb_strtolower($name, 'UTF-8'));
        foreach ($labels as $i => $label) {
            if ($label === '' || !preg_match('/[^\x00-\x7f]/', $label)) {
                continue;
            }
            $cps = array_map(function ($ch) {
                return mb_ord($ch, 'UTF-8');
            }, mb_str_split($label, 1, 'UTF-8'));
            $out = '';
            foreach ($cps as $cp) {
                if ($cp < 0x80) {
                    $out .= chr($cp);
                }
            }
            $b = $h = strlen($out);
            if ($b > 0) {
                $out .= '-';
            }
            $n = 128;
            $delta = 0;
            $bias = 72;
            $digit = function ($d) {
                return chr($d < 26 ? $d + 97 : $d + 22);
            };
            while ($h < count($cps)) {
                $m = min(array_filter($cps, function ($c) use ($n) {
                    return $c >= $n;
                }));
                $delta += ($m - $n) * ($h + 1);
                $n = $m;
                foreach ($cps as $c) {
                    if ($c < $n) {
                        $delta++;
                    } elseif ($c == $n) {
                        $q = $delta;
                        for ($k = 36;; $k += 36) {
                            $t = $k <= $bias ? 1 : ($k >= $bias + 26 ? 26 : $k - $bias);
                            if ($q < $t) {
                                break;
                            }
                            $out .= $digit($t + ($q - $t) % (36 - $t));
                            $q = intdiv($q - $t, 36 - $t);
                        }
                        $out .= $digit($q);
                        // bias adaptation
                        $d = $h == $b ? intdiv($delta, 700) : intdiv($delta, 2);
                        $d += intdiv($d, $h + 1);
                        for ($k = 0; $d > 455; $k += 36) {
                            $d = intdiv($d, 35);
                        }
                        $bias = $k + intdiv(36 * $d, $d + 38);
                        $delta = 0;
                        $h++;
                    }
                }
                $delta++;
                $n++;
            }
            $labels[$i] = 'xn--' . $out;
        }
        return implode('.', $labels);
    }

    /**
     * Drop names covered by a ".domain" of the same set (Squid refuses or warns about overlaps).
     * Linear in the number of names (checks each parent suffix), usable on large downloaded lists.
     */
    public static function dedup(array $names)
    {
        $set = [];
        foreach ($names as $n) {
            $n = strtolower(trim($n));
            if ($n !== '') {
                $set[$n] = true;
            }
        }
        $out = [];
        foreach ($set as $n => $unused) {
            $labels = explode('.', ltrim($n, '.'));
            $covered = false;
            for ($i = 0, $c = count($labels); $i < $c; $i++) {
                $suffix = '.' . implode('.', array_slice($labels, $i));
                if ($suffix !== $n && isset($set[$suffix])) {
                    $covered = true;
                    break;
                }
            }
            if (!$covered) {
                $out[] = (string)$n;
            }
        }
        sort($out);
        return $out;
    }

    /**
     * IPv4 addresses / networks of a firewall alias of type host or network, nested aliases resolved.
     * Host names (FQDN) and ranges are skipped (Squid needs addresses; resolve them in the alias instead).
     */
    public static function aliasAddresses($name, array $aliases, array &$skipped, array $seen = [])
    {
        if (!isset($aliases[$name]) || in_array($name, $seen)) {
            return [];
        }
        $seen[] = $name;
        $out = [];
        foreach ($aliases[$name]['content'] as $entry) {
            if (preg_match(ProxyPolicies::IPV4_RE, $entry)) {
                $out[] = $entry;
            } elseif (isset($aliases[$entry])) {
                $out = array_merge($out, self::aliasAddresses($entry, $aliases, $skipped, $seen));
            } else {
                $skipped[] = "{$name}: {$entry}";
            }
        }
        return array_values(array_unique($out));
    }

    private static function id($uuid)
    {
        return substr(str_replace('-', '', $uuid), 0, 12);
    }

    private static function oneLine($text)
    {
        return trim(preg_replace('/\s+/', ' ', (string)$text));
    }

    /** Squid reads configuration lines of 1023 characters at most: the rest becomes a new, invalid line */
    const LINE_MAX = 900;

    private function add($line = '')
    {
        if (strlen($line) <= self::LINE_MAX) {
            $this->lines[] = $line;
        } elseif ($line[0] === '#') {
            $this->lines[] = substr($line, 0, self::LINE_MAX - 4) . ' ...';
        } elseif (preg_match('/^(acl \S+ (?!all-of |external )\S+ (?:-\S+ )*)(.+)$/', $line, $m)) {
            // the values of one ACL can be spread over several lines with the same name and type
            $chunk = '';
            foreach (explode(' ', $m[2]) as $value) {
                if ($chunk !== '' && strlen($m[1]) + strlen($chunk) + 1 + strlen($value) > self::LINE_MAX) {
                    $this->lines[] = $m[1] . $chunk;
                    $chunk = '';
                }
                $chunk .= ($chunk === '' ? '' : ' ') . $value;
            }
            $this->lines[] = $m[1] . $chunk;
        } else {
            $this->lines[] = $line;
            if (strlen($line) > 1000) {
                $this->warnings[] = 'A generated line is too long for Squid (too many Active Directory groups in one rule?): split the rule in several rules.';
            }
        }
    }

    /**
     * Everything the generator needs, resolved from the model and os-squid settings.
     */
    public static function context()
    {
        $mdl = new ProxyPolicies();
        $cfg = Config::getInstance()->object();
        $fwd = $cfg->OPNsense->proxy->forward ?? null;
        $ctx = [
            'enabled' => (string)$mdl->general->enabled == '1',
            'squid_on' => !empty($cfg->OPNsense->proxy) && (string)$cfg->OPNsense->proxy->general->enabled == '1',
            'fwd_ifs' => $fwd !== null ? array_filter(explode(',', (string)$fwd->interfaces)) : [],
            'fwd_port' => ($fwd !== null && (string)$fwd->port !== '') ? (string)$fwd->port : '3128',
            'tls_port' => ($fwd !== null && (string)$fwd->sslbumpport !== '') ? (string)$fwd->sslbumpport : '3129',
            'transparent_ok' => $fwd !== null && (string)$fwd->transparentMode == '1',
            'osquid_tls' => $fwd !== null && (string)$fwd->sslbump == '1',
            'ca' => $fwd !== null ? (string)$fwd->sslcertificate : '',
            'explicit_port' => (string)$mdl->general->explicit_port,
            'ad' => [
                'realm' => strtoupper(trim((string)$mdl->auth->realm)),
                'kdcs' => array_values(array_filter(array_map('trim', explode(',', (string)$mdl->auth->kdcs)))),
                'ttl' => max(1, (int)(string)$mdl->auth->group_ttl) * 60,
                'keytab' => is_file(self::KEYTAB) && filesize(self::KEYTAB) > 0,
            ],
            'block' => [
                'enabled' => (string)$mdl->general->block_page == '1',
                'title' => trim((string)$mdl->general->block_title),
                'message' => trim((string)$mdl->general->block_message),
                'contact' => trim((string)$mdl->general->block_contact),
            ],
            'networks' => [],
            'clients' => [],
            'lists' => [],
            'rules' => [],
            'bypasses' => [],
        ];
        // os-squid settings driven by the plugin: use the values Apply enforces (preview = what Apply produces)
        $want = OsSquid::desired($mdl);
        if (isset($want['forward.transparentMode'])) {
            $ctx['transparent_ok'] = $want['forward.transparentMode'][0] == '1';
        }
        if (isset($want['forward.sslbump'])) {
            $ctx['osquid_tls'] = $want['forward.sslbump'][0] == '1';
        }
        if (isset($want['forward.sslcertificate'])) {
            $ctx['ca'] = $want['forward.sslcertificate'][0];
        }
        if (isset($want['forward.interfaces'])) {
            $ctx['fwd_ifs'] = array_filter(explode(',', $want['forward.interfaces'][0]));
        }
        if (isset($want['general.enabled'])) {
            $ctx['squid_on'] = true;
        }
        $ctx['own_tls'] = !$ctx['osquid_tls'] && $ctx['ca'] !== '';
        // explicit proxy endpoint of each network (interface address or shared address) and os-squid's own listeners
        $ctx['endpoints'] = $mdl->explicitEndpoints();
        $ctx['fwd_eps'] = ProxyPolicies::forwardEndpoints();
        // every IPv4 address of the firewall (interfaces + virtual IPs): never reachable through the proxy
        $self = [];
        foreach ($cfg->interfaces->children() as $if) {
            if (filter_var((string)$if->ipaddr, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos((string)$if->ipaddr, '127.') !== 0) {
                $self[] = (string)$if->ipaddr;
            }
        }
        foreach ($cfg->virtualip->vip ?? [] as $vip) {
            if (filter_var((string)$vip->subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $self[] = (string)$vip->subnet;
            }
        }
        // plus the addresses the interfaces really have (DHCP / PPPoE IPv4, every IPv6 address), refreshed on
        // address changes by the newwanip hook (selfFile)
        $ctx['self'] = array_values(array_unique(array_merge($self, self::runtimeAddresses())));

        foreach ($mdl->networks->network->iterateItems() as $uuid => $net) {
            $info = ProxyPolicies::interfaceNet((string)$net->interface);
            $ctx['networks'][$uuid] = [
                'uuid' => $uuid,
                'enabled' => (string)$net->enabled == '1' && $info !== null,
                'if' => (string)$net->interface,
                'label' => (string)$net->description !== '' ? self::oneLine($net->description) : (string)$net->interface,
                'mode' => (string)$net->mode,
                'default' => in_array((string)$net->default_action, ['allow', 'learn']) ? (string)$net->default_action : 'deny',
                'block_quic' => (string)$net->block_quic == '1',
                'block_dot' => (string)$net->block_dot == '1',
                'block_doh' => (string)$net->block_doh == '1',
                'strict' => (string)$net->strict_names == '1',
                'block_internal' => (string)$net->block_internal == '1',
                'limit_total' => (int)(string)$net->limit_total,
                'limit_client' => (int)(string)$net->limit_client,
                'auth' => (string)$net->auth == 'kerberos',
                'auth_exempt' => array_filter(explode(',', (string)$net->auth_exempt)),
                'ip' => $info['ip'] ?? null,
                'cidr' => $info['net'] ?? null,
            ];
        }
        // firewall aliases (host / network) and dnsmasq static hosts, for the client groups
        $aliases = [];
        foreach ($cfg->OPNsense->Firewall->Alias->aliases->alias ?? [] as $alias) {
            if (in_array((string)$alias->type, ['host', 'network']) && (string)$alias->enabled != '0') {
                $aliases[(string)$alias->name] = [
                    'uuid' => (string)$alias->attributes()->uuid,
                    'content' => array_values(array_filter(array_map('trim', preg_split('/[\n,]+/', (string)$alias->content)))),
                ];
            }
        }
        $alias_by_uuid = [];
        foreach ($aliases as $name => $a) {
            $alias_by_uuid[$a['uuid']] = $name;
        }
        $dhcp = [];
        foreach ($cfg->dnsmasq->hosts ?? [] as $host) {
            $ips = [];
            foreach (array_map('trim', explode(',', (string)$host->ip)) as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $ips[] = $ip;
                }
            }
            $dhcp[(string)$host->attributes()->uuid] = [
                'name' => (string)$host->host, 'ips' => $ips, 'mac' => strtolower(trim((string)$host->hwaddr)),
            ];
        }
        $ctx['skipped'] = [];
        foreach ($mdl->clients->client->iterateItems() as $uuid => $client) {
            $src = array_values(array_filter(array_map('trim', explode(',', (string)$client->networks))));
            $macs = array_values(array_filter(array_map(function ($m) {
                return strtolower(str_replace('-', ':', trim($m)));
            }, explode(',', (string)$client->macs))));
            foreach (array_filter(explode(',', (string)$client->dhcp_hosts)) as $huuid) {
                if (!isset($dhcp[$huuid])) {
                    continue;
                }
                if (!empty($dhcp[$huuid]['ips'])) {
                    $src = array_merge($src, $dhcp[$huuid]['ips']);
                } elseif ($dhcp[$huuid]['mac'] !== '') {
                    // dynamic lease (no fixed IP): match the MAC address instead
                    $macs[] = $dhcp[$huuid]['mac'];
                }
            }
            foreach (array_filter(explode(',', (string)$client->aliases)) as $auuid) {
                if (isset($alias_by_uuid[$auuid])) {
                    $src = array_merge($src, self::aliasAddresses($alias_by_uuid[$auuid], $aliases, $ctx['skipped']));
                }
            }
            $ctx['clients'][$uuid] = [
                'enabled' => (string)$client->enabled == '1',
                'name' => (string)$client->name,
                'src' => array_values(array_unique($src)),
                'macs' => array_values(array_unique($macs)),
            ];
        }
        foreach ($mdl->domainlists->domainlist->iterateItems() as $uuid => $dl) {
            $url = trim((string)$dl->url);
            $ctx['lists'][$uuid] = [
                'enabled' => (string)$dl->enabled == '1',
                'name' => (string)$dl->name,
                'domains' => self::parseDomains((string)$dl->domains, true),
                'url' => $url,
                'refresh' => (int)(string)$dl->refresh,
                'wildcard' => (string)$dl->wildcard == '1',
                'remote' => $url !== '' ? self::REMOTE_DIR . "/{$uuid}.domains" : null,
            ];
        }
        $ctx['schedules'] = [];
        foreach ($mdl->schedules->schedule->iterateItems() as $uuid => $sch) {
            $ctx['schedules'][$uuid] = [
                'uuid' => $uuid,
                'enabled' => (string)$sch->enabled == '1',
                'name' => (string)$sch->name,
                'days' => array_filter(explode(',', (string)$sch->days)),
                'start' => (string)$sch->start,
                'end' => (string)$sch->end,
            ];
        }
        foreach ($mdl->rules->rule->iterateItems() as $uuid => $rule) {
            $ctx['rules'][] = [
                'uuid' => $uuid,
                'enabled' => (string)$rule->enabled == '1',
                'sequence' => (int)(string)$rule->sequence,
                'action' => (string)$rule->action == 'deny' ? 'deny' : 'allow',
                'mode' => (string)$rule->mode,
                'networks' => array_filter(explode(',', (string)$rule->networks)),
                'clients' => array_filter(explode(',', (string)$rule->clients)),
                'domainlists' => array_filter(explode(',', (string)$rule->domainlists)),
                'any_destination' => (string)$rule->any_destination == '1',
                'schedule' => (string)$rule->schedule,
                'groups' => array_values(array_filter(array_map('trim', explode(',', (string)$rule->groups)))),
                'description' => self::oneLine($rule->description),
            ];
        }
        usort($ctx['rules'], function ($a, $b) {
            return $a['sequence'] <=> $b['sequence'];
        });
        $ctx['bypasses'] = $mdl->bypassEntries();
        return $ctx;
    }

    /**
     * Resolve the sources of a rule: list of src tokens, labels; null when nothing selected (= any source).
     * Returns false when sources were selected but none is usable (rule skipped).
     */
    public static function ruleSources(array $ctx, array $rule)
    {
        if (empty($rule['networks']) && empty($rule['clients'])) {
            return null;
        }
        $src = [];
        $macs = [];
        $labels = [];
        foreach ($rule['networks'] as $nuuid) {
            $net = $ctx['networks'][$nuuid] ?? null;
            if ($net !== null && $net['enabled']) {
                $src[] = $net['cidr'];
                $labels[] = $net['label'];
            }
        }
        foreach ($rule['clients'] as $cuuid) {
            $client = $ctx['clients'][$cuuid] ?? null;
            if ($client !== null && $client['enabled'] && (!empty($client['src']) || !empty($client['macs']))) {
                $src = array_merge($src, $client['src']);
                $macs = array_merge($macs, $client['macs']);
                $labels[] = $client['name'];
            }
        }
        if (empty($src) && empty($macs)) {
            return false;
        }
        return ['src' => array_values(array_unique($src)), 'macs' => array_values(array_unique($macs)), 'labels' => $labels];
    }

    /**
     * Resolve the destinations of a rule: domains (deduplicated) and list names; null = any destination.
     * Returns false when no usable destination (rule skipped).
     */
    public static function ruleDestinations(array $ctx, array $rule)
    {
        if ($rule['any_destination']) {
            return null;
        }
        $domains = [];
        $remote = [];
        $labels = [];
        foreach ($rule['domainlists'] as $luuid) {
            $list = $ctx['lists'][$luuid] ?? null;
            if ($list !== null && $list['enabled'] && (!empty($list['domains']) || $list['remote'] !== null)) {
                $domains = array_merge($domains, $list['domains']);
                if ($list['remote'] !== null) {
                    $remote[] = $list['remote'];
                }
                $labels[] = $list['name'];
            }
        }
        if (empty($domains) && empty($remote)) {
            return false;
        }
        return ['domains' => self::dedup($domains), 'remote' => $remote, 'labels' => $labels];
    }

    /**
     * Build the snippet and the domain files.
     * @return array ['conf' => string, 'files' => [name => content], 'warnings' => []]
     */
    /**
     * Which proxy modes have at least one usable network: explicit = an enabled Explicit/Both network with a usable
     * explicit address, transparent = an enabled Transparent/Both network. Same test for the generator and the tester.
     * @return array [has_exp, has_int]
     */
    public static function modesPresent(array $ctx)
    {
        $exp = false;
        $int = false;
        foreach ($ctx['networks'] as $uuid => $net) {
            if (!$net['enabled']) {
                continue;
            }
            $exp = $exp || (in_array($net['mode'], ['explicit', 'both']) && ($ctx['endpoints'][$uuid] ?? null) !== null);
            $int = $int || in_array($net['mode'], ['transparent', 'both']);
        }
        return [$exp, $int];
    }

    /**
     * Active Directory authentication usable: some explicit network requires it, realm and keytab present.
     * @return array [required (bool), ready (bool)]
     */
    public static function authState(array $ctx)
    {
        list($has_exp, ) = self::modesPresent($ctx);
        $required = false;
        foreach ($ctx['networks'] as $nuuid => $net) {
            $required = $required || ($net['enabled'] && $net['auth'] && ($ctx['endpoints'][$nuuid] ?? null) !== null);
        }
        $required = $required && $has_exp;
        return [$required, $required && $ctx['ad']['realm'] !== '' && $ctx['ad']['keytab']];
    }

    /**
     * Decision plan, computed ONCE and followed by both the generated configuration (build) and the tester
     * (simulate): which networks each check applies to, the exceptions with their scope, the authentication sets and
     * the resolved rules. Order of the checks (both sides): firewall itself -> DNS over HTTPS -> (name check) ->
     * exceptions -> internal destinations -> Active Directory login -> temporary access -> rules -> network default.
     */
    public static function plan(array $ctx)
    {
        list($has_exp, $has_int) = self::modesPresent($ctx);
        $p = ['has_exp' => $has_exp, 'has_int' => $has_int, 'strict_nets' => [], 'doh_nets' => [], 'int_src' => [],
            'int_tr' => [], 'exceptions' => [], 'direct' => []];
        $all_ifs = [];
        foreach ($ctx['networks'] as $net) {
            if (!$net['enabled']) {
                continue;
            }
            $all_ifs[$net['if']] = $net['cidr'];
            if ($net['block_internal']) {
                $p['int_src'][] = $net['cidr'];
                if (in_array($net['mode'], ['transparent', 'both'])) {
                    $p['int_tr'][] = $net['cidr'];
                }
            }
            if ($net['strict'] && in_array($net['mode'], ['transparent', 'both'])) {
                $p['strict_nets'][] = $net['cidr'];
            }
            if ($net['block_doh']) {
                $p['doh_nets'][] = $net['cidr'];
            }
        }
        foreach ($ctx['bypasses'] as $bp) {
            $scope = [];
            foreach ($bp['interfaces'] as $if) {
                if (isset($all_ifs[$if])) {
                    $scope[] = $all_ifs[$if];
                }
            }
            $scope = array_values(array_unique($scope));
            if (empty($scope)) {
                continue;
            }
            if ($bp['method'] == 'direct') {
                // handled before Squid (no redirect, DIRECT in the PAC file)
                $p['direct'][] = ['bp' => $bp, 'id' => self::id($bp['uuid']), 'scope' => $scope];
            } elseif (!empty($bp['names'])) {
                $p['exceptions'][] = ['bp' => $bp, 'id' => self::id($bp['uuid']), 'scope' => $scope,
                    'names' => self::dedup($bp['names'])];
            }
        }
        // Active Directory: one set of networks and ONE set of exempt clients (union of the networks' choices)
        $auth_nets = [];
        $exempt = [];
        foreach ($ctx['networks'] as $nuuid => $net) {
            if ($net['enabled'] && $net['auth'] && ($ctx['endpoints'][$nuuid] ?? null) !== null) {
                $auth_nets[$nuuid] = $net;
                $exempt = array_merge($exempt, $net['auth_exempt']);
            }
        }
        list($required, $ready) = self::authState($ctx);
        $p['auth'] = ['nets' => $auth_nets, 'required' => $required, 'ready' => $ready,
            'exempt' => self::ruleSources($ctx, ['networks' => [], 'clients' => array_values(array_unique($exempt))])];
        $p['rules'] = self::resolveRules($ctx);
        return $p;
    }

    /**
     * The enabled rules in evaluation order, resolved ONCE for the generator and the tester: sources, destinations,
     * schedule, the modes the rule really applies to, or why it is skipped.
     * @return array list of [rule, id, src, dst, sched, on_exp, on_int, skip (string|null), notes (string[])]
     */
    public static function resolveRules(array $ctx)
    {
        list($has_exp, $has_int) = self::modesPresent($ctx);
        list(, $auth_ok) = self::authState($ctx);
        $out = [];
        foreach ($ctx['rules'] as $rule) {
            if (!$rule['enabled']) {
                continue;
            }
            $r = ['rule' => $rule, 'id' => self::id($rule['uuid']), 'src' => self::ruleSources($ctx, $rule),
                'dst' => self::ruleDestinations($ctx, $rule), 'sched' => null, 'skip' => null, 'notes' => [],
                'on_exp' => $has_exp && in_array($rule['mode'], ['explicit', 'both']),
                'on_int' => $has_int && in_array($rule['mode'], ['transparent', 'both'])];
            if ($r['src'] === false || $r['dst'] === false) {
                $r['skip'] = 'no enabled source or destination left';
            } elseif (!$r['on_exp'] && !$r['on_int']) {
                $r['skip'] = 'no network in this mode';
            } elseif ($rule['schedule'] !== '') {
                $r['sched'] = $ctx['schedules'][$rule['schedule']] ?? null;
                if ($r['sched'] === null || !$r['sched']['enabled'] || empty($r['sched']['days'])) {
                    $r['skip'] = 'its schedule is disabled or missing';
                }
            }
            if ($r['skip'] === null && !empty($rule['groups'])) {
                if (!$auth_ok) {
                    $r['skip'] = 'needs Active Directory authentication (no network set to it, or realm/keytab missing)';
                } else {
                    if ($r['on_int']) {
                        // %un is empty for intercepted clients: a group rule can only match explicit clients
                        $r['notes'][] = 'transparent clients cannot authenticate: this rule applies to explicit clients only';
                        $r['on_int'] = false;
                    }
                    if (!$r['on_exp']) {
                        $r['skip'] = 'no explicit network';
                    }
                }
            }
            $out[] = $r;
        }
        return $out;
    }

    /** @var array|null context of the last build() */
    public $ctx = null;

    /**
     * Grants of temporary access (read by the temp_check helper, managed by the Temporary access page).
     */
    const GRANTS = '/var/proxypolicies/grants.json';
    const TEMP_HELPER = '/usr/local/opnsense/scripts/proxypolicies/temp_check.py';
    /** local listener for the cache manager (open connections in the Log page), localhost only */
    const MGR_PORT = '127.0.0.1:3127';

    public function build()
    {
        $ctx = self::context();
        $this->ctx = $ctx;
        $this->add('#');
        $this->add('# Generated by the Proxy Policies plugin (Proxy menu).');
        $this->add('# Do not edit: changes are overwritten. Source: config.xml //OPNsense/proxypolicies');
        $this->add('# Included by squid.conf via pre-auth/*.conf, before the os-squid ACLs.');
        $this->add('#');
        if (!$ctx['enabled']) {
            $this->add('# plugin disabled: nothing generated');
            return $this->result();
        }
        if (!$ctx['squid_on']) {
            $this->add('# Squid is disabled: nothing generated');
            return $this->result();
        }

        // listeners and network sets
        $exp_names = [];
        $exp_nets = [];
        $int_nets = [];
        foreach ($ctx['networks'] as $uuid => $net) {
            if (!$net['enabled']) {
                continue;
            }
            if (in_array($net['mode'], ['explicit', 'both'])) {
                $ep = $ctx['endpoints'][$uuid] ?? null;
                if ($ep === null) {
                    if ($net['ip'] !== null) {
                        $this->warn("{$net['if']}: its shared explicit address is disabled or is no longer an address of the "
                            . 'firewall: no explicit proxy for this network.');
                    }
                } else {
                    // one listener per address:port, shared by every network using it (rules decide by client address)
                    $key = "{$ep['ip']}:{$ep['port']}";
                    if (isset($ctx['fwd_eps'][$key])) {
                        if (!isset($exp_names[$key])) {
                            $this->warn("{$key} is also a listener of the Squid \"Forward Proxy\" page: own listener skipped, "
                                . 'the rules apply to the os-squid listener (fail closed).');
                        }
                        $exp_names[$key] = $key;
                    } elseif (!isset($exp_names[$key])) {
                        $name = 'proxypolicies_explicit_' . str_replace(['.', ':'], '_', $key);
                        $this->add("http_port {$key} name={$name}");
                        $exp_names[$key] = $name;
                    }
                    $exp_nets[] = $net['cidr'];
                }
            }
            if (in_array($net['mode'], ['transparent', 'both'])) {
                $int_nets[] = $net['cidr'];
            }
        }
        $exp_names = array_values($exp_names);
        $has_exp = !empty($exp_names);
        $has_int = !empty($int_nets);
        $own_tls = $has_int && $ctx['own_tls'];
        $fallback_tls = $has_int && $ctx['osquid_tls'];
        $nobump = [];

        if ($has_int && !$ctx['transparent_ok']) {
            $this->warn('"Transparent HTTP proxy" is disabled in the Squid page: no redirect is created.');
        }
        if ($own_tls) {
            $this->add();
            $this->add('# HTTPS intercept run by this plugin ("SSL inspection" is off in the Squid page): connections are never');
            $this->add('# decrypted, only the SNI is read; allowed names are tunnelled untouched, everything else is closed.');
            $this->add("https_port 127.0.0.1:{$ctx['tls_port']} intercept ssl-bump cert=/var/squid/ssl/ca.pem "
                . 'dynamic_cert_mem_cache_size=10MB generate-host-certificates=on');
            $this->add('sslcrtd_program /usr/local/libexec/squid/security_file_certgen -s /var/squid/ssl_crtd -M 4MB');
            $this->add('sslcrtd_children 5');
            $this->add('tls_outgoing_options options=NO_TLSv1 cipher=HIGH:MEDIUM:!RC4:!aNULL:!eNULL:!LOW:!3DES:!MD5:!EXP:!PSK:!SRP:!DSS');
        } elseif ($fallback_tls) {
            $this->warn('"SSL inspection" is enabled in the Squid page: os-squid runs the HTTPS intercept, HTTPS allow-lists are '
                . 'shared by all transparent networks and HTTPS deny rules are not possible. Disable it to get per-network HTTPS.');
        } elseif ($has_int) {
            $this->warn('No CA selected in the Squid page: transparent HTTPS is not redirected.');
        }

        // custom block page (explicit and transparent HTTP; HTTPS refusals cannot show a page)
        $page = self::blockPageHtml($ctx);
        if ($page !== null) {
            $this->files['block.html'] = $page;
            $this->blockPage = self::BLOCK_NAME;
        }

        // listener ACLs + safety
        $this->add();
        $this->add('# listeners');
        // cache manager for the plugin's own pages (open connections): localhost only, nothing else on this port
        $this->add('http_port ' . self::MGR_PORT . ' name=proxypolicies_mgr');
        $this->add('acl proxypolicies_mgr myportname proxypolicies_mgr');
        $this->add('acl sacl_mgr_src src 127.0.0.1/32');
        $this->add('http_access allow proxypolicies_mgr manager sacl_mgr_src');
        $this->add('http_access deny proxypolicies_mgr');
        if ($has_exp) {
            $this->add('acl proxypolicies_explicit myportname ' . implode(' ', $exp_names));
            $this->add('acl proxypolicies_explicit_nets src ' . implode(' ', $exp_nets));
            $t = $this->tag('deny', 'safety');
            $this->add("http_access deny proxypolicies_explicit !proxypolicies_explicit_nets {$t}");
            $this->add("http_access deny proxypolicies_explicit CONNECT !SSL_ports {$t}");
            $this->add("http_access deny proxypolicies_explicit !Safe_ports {$t}");
        }
        $ports = $has_exp ? $exp_names : [];
        if ($has_int) {
            $ports = array_merge($ports, ["127.0.0.1:{$ctx['fwd_port']}", "[::1]:{$ctx['fwd_port']}",
                "127.0.0.1:{$ctx['tls_port']}", "[::1]:{$ctx['tls_port']}"]);
        }
        if (!empty($ports)) {
            // the os-squid rules that protect the firewall (manager, to_localhost) come after this file: repeat them
            $this->add('acl proxypolicies_ports myportname ' . implode(' ', $ports));
            // every address of the firewall, in a file the newwanip hook refreshes when an address changes
            $this->files[self::SELF_FILE] = self::selfList($ctx['self']);
            $this->add('acl sacl_fw_self dst "' . self::LIST_DIR . '/' . self::SELF_FILE . '"');
            $t = $this->tag('deny', 'safety');
            $this->add("http_access deny proxypolicies_ports manager {$t}");
            $this->add("http_access deny proxypolicies_ports to_localhost {$t}");
            $this->add("http_access deny proxypolicies_ports sacl_fw_self {$t}");
        }
        if ($has_int) {
            $p = $ctx['fwd_port'];
            $t = $ctx['tls_port'];
            $this->add("acl proxypolicies_intercept myportname 127.0.0.1:{$p} [::1]:{$p} 127.0.0.1:{$t} [::1]:{$t}");
            $this->add("acl proxypolicies_intercept_tls myportname 127.0.0.1:{$t} [::1]:{$t}");
            $this->add('acl proxypolicies_intercept_nets src ' . implode(' ', $int_nets));
            $t = $this->tag('deny', 'safety');
            $this->add("http_access deny proxypolicies_intercept !proxypolicies_intercept_nets {$t}");
            $this->add('# intercepted HTTPS: the first check only knows the destination IP; the SNI decides below (ssl_bump)');
            $t = $this->tag('allow', 'tls');
            $this->add("http_access allow proxypolicies_intercept_tls CONNECT {$t}");
            if ($own_tls) {
                $this->add('acl proxypolicies_step1 at_step SslBump1');
                $this->add('ssl_bump peek proxypolicies_step1');
            }
        }
        if (!$has_exp && !$has_int) {
            $this->add('# no enabled network with a static IPv4 address');
            return $this->result();
        }
        $this->add();
        $this->add('# own log: decision of each request (proxypolicies=<verdict>:<rule>), read by the log viewer');
        $this->add('logformat proxypolicies %ts.%03tu %>a %Ss/%>Hs %rm %ru %{proxypolicies}note %ssl::>sni %<st %un');
        $this->add('access_log stdio:' . self::LOG . ' logformat=proxypolicies proxypolicies_ports');

        // anti-bypass: name <-> address check (transparent), DNS over HTTPS refused
        $plan = self::plan($ctx);
        $strict_nets = $plan['strict_nets'];
        $doh_nets = $plan['doh_nets'];
        $int_src = $plan['int_src'];
        $int_tr = $plan['int_tr'];
        if ((!empty($strict_nets) || !empty($int_tr)) && $has_int) {
            $this->add();
            // own helper: the OPNsense Squid build skips the Host header verification (host_verify_strict has no effect)
            $this->add('# names must resolve (firewall DNS) to the contacted address: no fake SNI / Host');
            $this->add('external_acl_type proxypolicies_sni ttl=60 negative_ttl=10 children-max=10 children-startup=2 %ssl::>sni %DST %>la '
                . self::SNI_HELPER);
            $this->add('acl sacl_sni_ok external proxypolicies_sni');
        }
        if (!empty($int_src)) {
            // explicit: address of the requested name (dst); intercepted: address really contacted (localip, not the Host header)
            $this->add('acl sacl_int_src src ' . implode(' ', $int_src));
            $this->add('acl sacl_int_dst dst ' . implode(' ', self::INTERNAL_NETS));
            $this->add('acl sacl_int_orig localip ' . implode(' ', self::INTERNAL_NETS));
        }
        if (!empty($strict_nets) && $has_int) {
            $this->add('acl sacl_strict_src src ' . implode(' ', $strict_nets));
            $t = $this->tag('deny', 'sni');
            // HTTP (port 3128): Host header vs original destination; HTTPS: SNI, checked in ssl_bump below
            $this->add("acl sacl_intercept_http myportname 127.0.0.1:{$ctx['fwd_port']} [::1]:{$ctx['fwd_port']}");
            $this->add("http_access deny sacl_intercept_http sacl_strict_src !sacl_sni_ok {$t}");
            if ($own_tls) {
                $this->add("ssl_bump terminate sacl_strict_src !sacl_sni_ok {$t}");
            }
        }
        if ($fallback_tls && (!empty($strict_nets) || !empty($doh_nets))) {
            $this->warn('"Check names against addresses" and "Block DNS over HTTPS" do NOT apply to transparent HTTPS while '
                . '"SSL inspection" is enabled in the Squid page (only to HTTP and explicit clients). Disable it.');
        }
        if (!empty($doh_nets)) {
            $this->files['doh.domains'] = implode("\n", self::dedup(self::DOH)) . "\n";
            $doh_file = '"' . self::LIST_DIR . '/doh.domains"';
            $this->add();
            $this->add('# DNS over HTTPS services refused (they hide the names and enable Encrypted Client Hello)');
            $this->add('acl sacl_doh_src src ' . implode(' ', $doh_nets));
            $this->add("acl sacl_doh_dst dstdomain -n {$doh_file}");
            $t = $this->tag('deny', 'doh');
            // explicit: address of the requested name (dst); intercepted: address really contacted (localip)
            $this->add('acl sacl_doh_ip dst ' . implode(' ', self::DOH_IPS));
            $this->add('acl sacl_doh_orig localip ' . implode(' ', self::DOH_IPS));
            $this->add("http_access deny proxypolicies_ports sacl_doh_src sacl_doh_dst {$t}");
            if ($has_exp) {
                $this->add("http_access deny proxypolicies_explicit sacl_doh_src sacl_doh_ip {$t}");
            }
            if ($has_int) {
                $this->add("http_access deny proxypolicies_intercept sacl_doh_src sacl_doh_orig {$t}");
            }
            if ($own_tls) {
                $this->add("acl sacl_doh_sni ssl::server_name {$doh_file}");
                $this->add("ssl_bump terminate sacl_doh_src sacl_doh_sni {$t}");
                $this->add("ssl_bump terminate sacl_doh_src sacl_doh_orig {$t}");
            }
        }

        if (!empty($int_tr) && $has_int) {
            $this->add();
            $this->add('# intercepted connection to an internal address: its name must really resolve there (no fake SNI / Host');
            $this->add('# to reach an internal server through an exception below)');
            $t = $this->tag('deny', 'internal');
            $this->add("http_access deny proxypolicies_intercept sacl_int_src sacl_int_orig !sacl_sni_ok {$t}");
            if ($own_tls) {
                $this->add("ssl_bump terminate sacl_int_src sacl_int_orig !sacl_sni_ok {$t}");
            }
        }

        // bypass "via the proxy"
        $bp_header = false;
        foreach ($plan['exceptions'] as $ex) {
            $bp = $ex['bp'];
            $scope = $ex['scope'];
            if (!$bp_header) {
                $this->add();
                $this->add('# bypass "via the proxy": always allowed for the networks in scope, never inspected');
                $bp_header = true;
            }
            $id = $ex['id'];
            $names = $ex['names'];
            $this->add('# ' . self::oneLine($bp['label']));
            $this->add("acl sacl_bp_{$id}_src src " . implode(' ', $scope));
            $this->add("acl sacl_bp_{$id}_dst dstdomain -n " . implode(' ', $names));
            $t = $this->tag('allow', "e_{$id}");
            if ($has_exp) {
                $this->add("http_access allow proxypolicies_explicit sacl_bp_{$id}_src sacl_bp_{$id}_dst {$t}");
            }
            if ($has_int) {
                $this->add("http_access allow proxypolicies_intercept sacl_bp_{$id}_src sacl_bp_{$id}_dst {$t}");
                if ($own_tls) {
                    $this->add("acl sacl_bp_{$id}_sni ssl::server_name " . implode(' ', $names));
                    $this->add("ssl_bump splice sacl_bp_{$id}_src sacl_bp_{$id}_sni {$t}");
                } elseif ($fallback_tls) {
                    $nobump = array_merge($nobump, $names);
                }
            }
        }

        // internal destinations: the proxy must not open what the firewall rules close between networks
        if (!empty($int_src)) {
            $this->add();
            $this->add('# internal destinations refused (other networks, firewall rules apply); exceptions above can allow names');
            $t = $this->tag('deny', 'internal');
            if ($has_exp) {
                $this->add("http_access deny proxypolicies_explicit sacl_int_src sacl_int_dst {$t}");
            }
            if ($has_int) {
                $this->add("http_access deny proxypolicies_intercept sacl_int_src sacl_int_orig {$t}");
            }
            if ($own_tls) {
                $this->add("ssl_bump terminate sacl_int_src sacl_int_orig {$t}");
            }
        }

        // Active Directory authentication (explicit clients of the networks set to Kerberos)
        $auth_ok = $plan['auth']['ready'];
        $auth_src = $plan['auth']['nets'];
        if ($plan['auth']['required']) {
            $ad = $ctx['ad'];
            $this->add();
            $this->add('# Active Directory: explicit clients of ' . implode(', ', array_map(function ($n) {
                return $n['label'];
            }, $auth_src)) . ' must authenticate (Kerberos), except the clients without authentication');
            $ex = $plan['auth']['exempt'];
            $excond = '';
            if (is_array($ex)) {
                $who = [];
                if (!empty($ex['src'])) {
                    $this->add('acl sacl_auth_ex_src src ' . implode(' ', $ex['src']));
                    $who[] = 'sacl_auth_ex_src';
                }
                if (!empty($ex['macs'])) {
                    $this->add('acl sacl_auth_ex_mac arp ' . implode(' ', $ex['macs']));
                    $who[] = 'sacl_auth_ex_mac';
                }
                if (count($who) > 1) {
                    $this->add('acl sacl_auth_ex any-of ' . implode(' ', $who));
                    $excond = ' !sacl_auth_ex';
                } else {
                    $excond = ' !' . $who[0];
                }
            }
            $this->add('acl sacl_auth_src src ' . implode(' ', array_map(function ($n) {
                return $n['cidr'];
            }, $auth_src)));
            $t = $this->tag('deny', 'auth');
            if (!$auth_ok) {
                $this->warn('Active Directory authentication is not ready (realm or keytab missing): explicit clients of the networks '
                    . 'set to Active Directory are refused, except the clients without authentication (fail closed).');
                $this->add("http_access deny proxypolicies_explicit sacl_auth_src{$excond} {$t}");
            } else {
                $this->files['krb5.conf'] = self::krb5Conf($ad);
                // the Kerberos helpers keep the keytab in memory: a new keytab (join, upload, password change) must
                // count as a change, so that Apply reloads Squid. Date and size only, never the content.
                clearstatcache(true, self::KEYTAB);
                $this->files['keytab.stamp'] = is_file(self::KEYTAB)
                    ? filemtime(self::KEYTAB) . ' ' . filesize(self::KEYTAB) . "\n" : "none\n";
                $env = '/usr/bin/env KRB5_CONFIG=' . self::KRB5_CONF . ' KRB5_KTNAME=FILE:' . self::KEYTAB;
                // -r: user name without the realm (jdoe, not jdoe@REALM); GSS_C_NO_NAME: any principal of the keytab
                $this->add("auth_param negotiate program {$env} " . self::NEGOTIATE_HELPER . ' -r -s GSS_C_NO_NAME');
                $this->add('auth_param negotiate children 20 startup=2 idle=2');
                $this->add('auth_param negotiate keep_alive on');
                $this->add('acl sacl_authed proxy_auth REQUIRED');
                // no valid ticket: 407 challenge (proxy_auth is evaluated without credentials), then refused
                $this->add("http_access deny proxypolicies_explicit sacl_auth_src{$excond} !sacl_authed {$t}");
            }
        }

        // temporary access (Temporary access page): grants read by a helper, no Apply needed to add or remove one
        $this->add();
        $this->add('# temporary access: client address or AD user, all or one site, until the grant expires');
        $this->add('external_acl_type sacl_temp ttl=10 negative_ttl=10 children-max=3 children-startup=1 %>a %un %DST %ssl::>sni '
            . self::TEMP_HELPER);
        $this->add('acl sacl_temp external sacl_temp');
        $t = $this->tag('allow', 'temp');
        if ($has_exp) {
            $this->add("http_access allow proxypolicies_explicit sacl_temp {$t}");
        }
        if ($has_int) {
            $this->add("http_access allow proxypolicies_intercept sacl_temp {$t}");
            if ($own_tls) {
                $this->add("ssl_bump splice sacl_temp {$t}");
            }
        }

        // rules
        $this->add();
        $this->add('# rules (first match wins)');
        foreach ($plan['rules'] as $res) {
            $rule = $res['rule'];
            $id = $res['id'];
            $src = $res['src'];
            $dst = $res['dst'];
            $sched = $res['sched'];
            $on_exp = $res['on_exp'];
            $on_int = $res['on_int'];
            $title = "rule {$rule['sequence']}: {$rule['action']} "
                . '[' . ($src === null ? 'any' : ($src === false ? '-' : implode(', ', $src['labels']))) . '] -> '
                . '[' . ($dst === null ? 'any' : ($dst === false ? '-' : implode(', ', $dst['labels']))) . '] '
                . "({$rule['mode']})" . (!empty($rule['groups']) ? ' [AD groups: ' . self::oneLine(implode(', ', $rule['groups'])) . ']' : '')
                . ($rule['description'] !== '' ? " {$rule['description']}" : '');
            if ($res['skip'] !== null) {
                $this->add("# skipped {$title}: {$res['skip']}");
                continue;
            }
            $this->add("# {$title}" . ($sched !== null ? " [schedule {$sched['name']}]" : ''));
            foreach ($res['notes'] as $note) {
                $this->add("# {$note}");
            }
            $cond = '';
            if ($src !== null) {
                $who = [];
                if (!empty($src['src'])) {
                    $this->add("acl sacl_r_{$id}_src src " . implode(' ', $src['src']));
                    $who[] = "sacl_r_{$id}_src";
                }
                if (!empty($src['macs'])) {
                    $this->add("acl sacl_r_{$id}_mac arp " . implode(' ', $src['macs']));
                    $who[] = "sacl_r_{$id}_mac";
                }
                if (count($who) > 1) {
                    $this->add("acl sacl_r_{$id}_who any-of " . implode(' ', $who));
                    $cond .= " sacl_r_{$id}_who";
                } else {
                    $cond .= ' ' . $who[0];
                }
            }
            if ($sched !== null) {
                $cond .= ' ' . $this->scheduleAcl($sched);
            }
            $dcond = '';
            $dfiles = '';
            if ($dst !== null) {
                $paths = $dst['remote'];
                if (!empty($dst['domains'])) {
                    $this->files["rule_{$id}.domains"] = implode("\n", $dst['domains']) . "\n";
                    array_unshift($paths, self::LIST_DIR . "/rule_{$id}.domains");
                }
                $dfiles = implode(' ', array_map(function ($p) {
                    return "\"{$p}\"";
                }, $paths));
                $this->add("acl sacl_r_{$id}_dst dstdomain -n {$dfiles}");
                $dcond = " sacl_r_{$id}_dst";
            }
            $gcond = '';
            if (!empty($rule['groups'])) {
                // %un = authenticated user name (never triggers a challenge: clients without authentication do not match)
                $gcond = ' ' . $this->groupAcl($rule['groups'], $ctx['ad']);
            }
            $t = $this->tag($rule['action'], "r_{$id}");
            if ($on_exp) {
                $this->add("http_access {$rule['action']} proxypolicies_explicit{$cond}{$dcond}{$gcond} {$t}");
            }
            if ($on_int) {
                $this->add("http_access {$rule['action']} proxypolicies_intercept{$cond}{$dcond} {$t}");
                if ($own_tls) {
                    $scond = '';
                    if ($dst !== null) {
                        $this->add("acl sacl_r_{$id}_sni ssl::server_name {$dfiles}");
                        $scond = " sacl_r_{$id}_sni";
                    }
                    $verb = $rule['action'] == 'allow' ? 'splice' : 'terminate';
                    $acls = trim($cond . $scond);
                    $this->add("ssl_bump {$verb} " . ($acls !== '' ? $acls : 'all') . " {$t}");
                } elseif ($fallback_tls) {
                    if ($rule['action'] == 'allow' && $dst !== null) {
                        $nobump = array_merge($nobump, $dst['domains']);
                    } else {
                        $this->add('# WARNING: not applied to transparent HTTPS while "SSL inspection" is enabled');
                    }
                }
            }
        }

        // network defaults
        $this->add();
        $this->add('# default action of each network');
        foreach ($ctx['networks'] as $net) {
            if (!$net['enabled']) {
                continue;
            }
            $on_exp = $has_exp && in_array($net['mode'], ['explicit', 'both']);
            $on_int = $has_int && in_array($net['mode'], ['transparent', 'both']);
            $this->add("# {$net['label']} ({$net['if']}, {$net['cidr']}): {$net['default']}");
            $this->add("acl sacl_n_{$net['if']} src {$net['cidr']}");
            // "learn" = allow, marked so that the log viewer can propose the names seen
            $access = $net['default'] == 'deny' ? 'deny' : 'allow';
            $t = $this->tag($net['default'], "n_{$net['if']}");
            if ($on_exp) {
                $this->add("http_access {$access} proxypolicies_explicit sacl_n_{$net['if']} {$t}");
            }
            if ($on_int) {
                $this->add("http_access {$access} proxypolicies_intercept sacl_n_{$net['if']} {$t}");
                if ($own_tls) {
                    $this->add('ssl_bump ' . ($access == 'allow' ? 'splice' : 'terminate') . " sacl_n_{$net['if']} {$t}");
                } elseif ($fallback_tls && $access == 'allow') {
                    $this->add('# WARNING: default "allow" is not applied to transparent HTTPS while "SSL inspection" is enabled');
                }
            }
        }

        // bandwidth limits (delay pools, class 3: network aggregate + per client address, exact up to /16)
        $pools = [];
        foreach ($ctx['networks'] as $net) {
            if ($net['enabled'] && ($net['limit_total'] > 0 || $net['limit_client'] > 0)) {
                $pools[] = $net;
            }
        }
        if (!empty($pools)) {
            $squid_conf = is_readable(self::SQUID_CONF) ? file_get_contents(self::SQUID_CONF) : '';
            if (preg_match('/^\s*delay_pools\s/m', $squid_conf)) {
                $this->warn('Bandwidth limits ignored: the Squid page already uses delay pools (Traffic Management).');
            } else {
                $this->add();
                $this->add('# bandwidth limits (bytes/s; -1 = unlimited)');
                $this->add('delay_pools ' . count($pools));
                foreach ($pools as $i => $net) {
                    $n = $i + 1;
                    $agg = $net['limit_total'] > 0 ? $net['limit_total'] * 125000 : -1;
                    $ind = $net['limit_client'] > 0 ? $net['limit_client'] * 125000 : -1;
                    $this->add("# {$net['label']}: network " . ($net['limit_total'] ?: '-') . ' Mbit/s, client '
                        . ($net['limit_client'] ?: '-') . ' Mbit/s');
                    $this->add("delay_class {$n} 3");
                    $this->add("delay_parameters {$n} {$agg}/{$agg} -1/-1 {$ind}/{$ind}");
                    $this->add("delay_access {$n} allow sacl_n_{$net['if']}");
                    $this->add("delay_access {$n} deny all");
                }
            }
        }

        $this->add();
        $this->add('# everything else');
        $t = $this->tag('deny', 'final');
        if ($has_exp) {
            $this->add("http_access deny proxypolicies_explicit {$t}");
        }
        if ($has_int) {
            $this->add("http_access deny proxypolicies_intercept {$t}");
        }
        if ($own_tls) {
            $this->add("ssl_bump terminate all {$t}");
        }
        if ($has_exp) {
            $this->add();
            $this->add('# ftp:// requests of explicit clients: os-squid allows them before this file ("http_access allow ftp"),');
            $this->add('# so the same decisions are repeated in adapted_http_access (evaluated after http_access).');
            $this->add('# Last line = deny: requests not matched here keep the default (allow) of adapted_http_access.');
            $this->add('acl sacl_ftp proto FTP');
            foreach ($this->lines as $line) {
                if (preg_match('/^http_access (allow|deny) (proxypolicies_explicit|proxypolicies_ports)\b(.*)$/', $line, $m)) {
                    // FTP requests skipped http_access (no authentication happened): no FTP for clients that must authenticate
                    $this->add("adapted_http_access {$m[1]} sacl_ftp {$m[2]}" . str_replace(' !sacl_authed', '', $m[3]));
                }
            }
        }
        if (!empty($nobump)) {
            $this->add();
            $this->add('# "SSL inspection" enabled: HTTPS to these names is tunnelled for ALL transparent networks');
            $this->add('acl bump_nobumpsites ssl::server_name ' . implode(' ', self::dedup($nobump)));
        }
        return $this->result();
    }

    private function warn($text)
    {
        $this->warnings[] = $text;
        $this->add("# WARNING: {$text}");
    }

    private function result()
    {
        $conf = implode("\n", $this->lines) . "\n";
        return ['conf' => $conf, 'files' => $this->files, 'warnings' => $this->warnings, 'ctx' => $this->ctx];
    }

    /**
     * True when $ip (IPv4) is inside $cidr (a.b.c.d or a.b.c.d/n).
     */
    public static function ipInCidr($ip, $cidr)
    {
        if (strpos($ip, ':') !== false || strpos($cidr, ':') !== false) {
            // IPv6 (or mixed: never inside)
            if (strpos($ip, ':') === false || strpos($cidr, ':') === false) {
                return false;
            }
            list($net, $bits) = array_pad(explode('/', $cidr), 2, '128');
            $a = @inet_pton($ip);
            $b = @inet_pton($net);
            if ($a === false || $b === false || !ctype_digit((string)$bits) || (int)$bits > 128) {
                return false;
            }
            $bits = (int)$bits;
            $bytes = intdiv($bits, 8);
            if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
                return false;
            }
            if ($bits % 8 == 0) {
                return true;
            }
            $mask = (0xff << (8 - $bits % 8)) & 0xff;
            return (ord($a[$bytes]) & $mask) == (ord($b[$bytes]) & $mask);
        }
        if (strpos($cidr, '/') === false) {
            $cidr .= '/32';
        }
        list($net, $bits) = explode('/', $cidr);
        $ipl = ip2long($ip);
        $netl = ip2long($net);
        if ($ipl === false || $netl === false || !ctype_digit($bits) || (int)$bits > 32) {
            return false;
        }
        $mask = (int)$bits == 0 ? 0 : ((~((1 << (32 - (int)$bits)) - 1)) & 0xffffffff);
        return ($ipl & $mask) == ($netl & $mask);
    }

    /**
     * Squid dstdomain / ssl::server_name semantics: ".example.com" = the domain and its subdomains, else exact.
     * @return string|null the matching entry
     */
    public static function hostMatch($host, array $entries)
    {
        $host = strtolower(rtrim($host, '.'));
        foreach ($entries as $e) {
            if ($e === '') {
                continue;
            }
            if ($e[0] == '.') {
                if ($host === substr($e, 1) || substr($host, -strlen($e)) === $e) {
                    return $e;
                }
            } elseif ($host === $e) {
                return $e;
            }
        }
        return null;
    }

    /**
     * True when a schedule is active at $ts (firewall local time), same semantics as the generated "time" ACL.
     */
    public static function scheduleActive(array $sched, $ts)
    {
        $day = ['S', 'M', 'T', 'W', 'H', 'F', 'A'][(int)date('w', $ts)];
        $now = date('H:i', $ts);
        $end = $sched['end'] == '24:00' ? '23:59' : $sched['end'];
        if (strcmp($sched['start'], $sched['end']) < 0) {
            return in_array($day, $sched['days']) && strcmp($now, $sched['start']) >= 0 && strcmp($now, $end) <= 0;
        }
        // overnight: evening of a selected day, or morning of the day after one
        return (in_array($day, $sched['days']) && strcmp($now, $sched['start']) >= 0)
            || (in_array($day, self::nextDays($sched['days'])) && strcmp($now, $end) <= 0);
    }

    /**
     * Policy tester: which decision would a client get for a host, step by step (same order as the generated config).
     * @param string $ip client IPv4 address
     * @param string $host destination host name (or IP)
     * @param string $mode transparent|explicit
     * @return array verdict (allow|deny|direct|none), ref (decision reference as in the log), steps (text lines)
     */
    public static function simulate(array $ctx, $ip, $host, $mode, $user = '', callable $member = null)
    {
        // AD user (lower case, without @REALM) and group lookup (callable(groups) -> bool|null)
        $user = strtolower(explode('@', trim((string)$user))[0]);
        $member = $member ?? function ($groups) use ($ctx, $user) {
            return self::groupMember($ctx['ad'], $user, $groups);
        };
        $steps = [];
        $net = null;
        foreach ($ctx['networks'] as $n) {
            if ($n['enabled'] && $n['cidr'] !== null && self::ipInCidr($ip, $n['cidr'])) {
                $net = $n;
                break;
            }
        }
        if (!$ctx['enabled']) {
            return ['verdict' => 'none', 'ref' => '', 'steps' => [L10n::t('The plugin is disabled: the proxy is not used.')]];
        }
        if ($net === null) {
            return ['verdict' => 'none', 'ref' => '', 'steps' => [sprintf(
                L10n::t('%s is in no enabled network of the Networks page: the proxy is not used for it.'), $ip)]];
        }
        $mode_labels = ['transparent' => 'Transparent only', 'explicit' => 'Explicit only', 'both' => 'Transparent and explicit'];
        $default_labels = ['deny' => 'Deny', 'allow' => 'Allow', 'learn' => 'Allow and log (learning mode)'];
        $steps[] = sprintf(L10n::t('Client network: %s (%s), mode %s, default action %s.'), $net['label'], $net['cidr'],
            L10n::t($mode_labels[$net['mode']] ?? $net['mode']), L10n::t($default_labels[$net['default']] ?? $net['default']));
        $modes = $net['mode'] == 'both' ? ['transparent', 'explicit'] : [$net['mode']];
        if (!in_array($mode, $modes)) {
            $steps[] = $mode == 'transparent'
                ? L10n::t('This network is not in transparent mode: its traffic is not redirected (direct access is refused by the firewall unless another rule allows it).')
                : L10n::t('This network has no explicit proxy: a client configured with a proxy cannot use it.');
            return ['verdict' => 'none', 'ref' => '', 'steps' => $steps];
        }
        $is_ip = filter_var($host, FILTER_VALIDATE_IP) !== false;
        // addresses: the IP itself, else what the firewall DNS answers for the name
        $addrs = $is_ip ? [$host] : (@gethostbynamel($host) ?: []);
        $in_any = function (array $nets) use ($addrs) {
            foreach ($addrs as $a) {
                foreach ($nets as $c) {
                    if (self::ipInCidr($a, $c)) {
                        return $a;
                    }
                }
            }
            return null;
        };
        if ($host === 'localhost' || ($hit = $in_any(array_merge($ctx['self'], ['127.0.0.0/8', '::1']))) !== null) {
            $steps[] = L10n::t('The firewall itself is never reachable through the proxy: refused.');
            return ['verdict' => 'deny', 'ref' => 'safety', 'steps' => $steps];
        }
        if ($ctx['osquid_tls'] && $mode == 'transparent' && ($net['strict'] || $net['block_doh'])) {
            $steps[] = L10n::t('Warning: "SSL inspection" is enabled in the Squid page: the name check and the DNS over HTTPS block are not applied to transparent HTTPS.');
        }
        if ($net['strict'] && $mode == 'transparent') {
            $steps[] = L10n::t('Name check is on: the name must resolve to the contacted address (not simulated here).');
        }
        // from here, the same decision plan as the generated configuration
        $plan = self::plan($ctx);
        $ip_in = function (array $cidrs) use ($ip) {
            foreach ($cidrs as $c) {
                if (self::ipInCidr($ip, $c)) {
                    return true;
                }
            }
            return false;
        };
        if ($ip_in($plan['doh_nets'])) {
            if (!$is_ip && ($hit = self::hostMatch($host, self::DOH)) !== null) {
                $steps[] = sprintf(L10n::t('%s is a known DNS over HTTPS service and "Block DNS over HTTPS" is on for this network: refused.'), $host);
                return ['verdict' => 'deny', 'ref' => 'doh', 'steps' => $steps];
            }
            if (($hit = $in_any(self::DOH_IPS)) !== null) {
                $steps[] = sprintf(L10n::t('%s is the address of a public DNS resolver and "Block DNS over HTTPS" is on for this network: refused.'), $hit);
                return ['verdict' => 'deny', 'ref' => 'doh', 'steps' => $steps];
            }
        }
        // "Direct" exceptions act before Squid (no redirect / DIRECT in the PAC file), then "via the proxy" ones
        $dest_hit = function ($bp) use ($host, $is_ip) {
            if (!$is_ip) {
                return self::hostMatch($host, array_merge($bp['hosts'], $bp['domains']));
            }
            foreach ($bp['nets'] as $c) {
                if (self::ipInCidr($host, $c)) {
                    return $c;
                }
            }
            return null;
        };
        foreach ($plan['direct'] as $ex) {
            if ($ip_in($ex['scope']) && ($hit = $dest_hit($ex['bp'])) !== null) {
                $steps[] = sprintf(L10n::t('Exception "%s" (Direct) matches %s: the proxy is not used (transparent: not redirected; explicit: DIRECT in the PAC file).'), $ex['bp']['label'], $hit);
                return ['verdict' => 'direct', 'ref' => 'e_' . $ex['id'], 'steps' => $steps];
            }
        }
        // transparent: the firewall skips the redirect by ADDRESS (alias of the exception's host names, its networks),
        // so another name on the same address (www.example.com and example.com on one server) goes direct as well
        if ($mode == 'transparent' && !$is_ip && !empty($addrs)) {
            foreach ($plan['direct'] as $ex) {
                if (!$ip_in($ex['scope'])) {
                    continue;
                }
                $bp_nets = $ex['bp']['nets'];
                foreach ($ex['bp']['hosts'] as $h) {
                    foreach (@gethostbynamel($h) ?: [] as $a) {
                        $bp_nets[] = "{$a}/32";
                    }
                }
                if (($hit = $in_any($bp_nets)) !== null) {
                    $steps[] = sprintf(L10n::t('%s has the address %s, also used by exception "%s" (Direct): the firewall does not redirect this address, so the proxy is not used.'), $host, $hit, $ex['bp']['label']);
                    return ['verdict' => 'direct', 'ref' => 'e_' . $ex['id'], 'steps' => $steps];
                }
            }
        }
        foreach ($plan['exceptions'] as $ex) {
            if ($ip_in($ex['scope']) && !$is_ip && ($hit = self::hostMatch($host, $ex['names'])) !== null) {
                $steps[] = sprintf(L10n::t('Exception "%s" (via the proxy) matches %s: allowed.'), $ex['bp']['label'], $hit);
                return ['verdict' => 'allow', 'ref' => 'e_' . $ex['id'], 'steps' => $steps];
            }
        }
        if ($ip_in($plan['int_src']) && ($hit = $in_any(self::INTERNAL_NETS)) !== null) {
            $steps[] = sprintf(L10n::t('%s is an internal address and "Block internal destinations" is on for this network: refused (the firewall rules decide between networks; an exception can allow a name).'), $hit);
            return ['verdict' => 'deny', 'ref' => 'internal', 'steps' => $steps];
        }
        // Active Directory: explicit clients of the AD networks must authenticate, except the clients without
        // authentication (one set for all AD networks, as in Squid)
        $authed = false;
        $auth_cidrs = array_map(function ($n) {
            return $n['cidr'];
        }, $plan['auth']['nets']);
        if ($plan['auth']['required'] && $mode == 'explicit' && $ip_in($auth_cidrs)) {
            $ex = $plan['auth']['exempt'];
            if (is_array($ex) && $ip_in($ex['src'])) {
                $steps[] = L10n::t('This client is a client without authentication: no Active Directory login, only the rules by address apply.');
            } elseif (!$plan['auth']['ready']) {
                $steps[] = L10n::t('Active Directory authentication is not ready (realm or keytab missing): refused.');
                return ['verdict' => 'deny', 'ref' => 'auth', 'steps' => $steps];
            } elseif ($user === '') {
                $steps[] = L10n::t('This network requires an Active Directory login: without a user (no Kerberos ticket) the request is refused. Enter a user to test with one.');
                return ['verdict' => 'deny', 'ref' => 'auth', 'steps' => $steps];
            } else {
                $authed = true;
                $steps[] = sprintf(L10n::t('Authenticated as %s (assumed: the tester does not check the ticket).'), $user);
            }
            if (is_array($ex) && !empty($ex['macs'])) {
                $steps[] = L10n::t('Some clients without authentication are given by MAC address: not tested here (the tester only knows the IP address).');
            }
        } elseif ($user !== '') {
            $steps[] = L10n::t('This network does not use Active Directory in this mode: the user is ignored.');
            $user = '';
        }
        if (($g = self::tempGrant($ip, $user, $host)) !== null) {
            $steps[] = sprintf(L10n::t('Temporary access for %s to %s until %s: allowed.'), $g['who'], $g['target'],
                date('Y-m-d H:i', (int)$g['expires']));
            return ['verdict' => 'allow', 'ref' => 'temp', 'steps' => $steps];
        }
        // same rule list, order and skip reasons as the generated configuration
        foreach ($plan['rules'] as $res) {
            $rule = $res['rule'];
            if ($res['skip'] !== null || !($mode == 'explicit' ? $res['on_exp'] : $res['on_int'])) {
                continue;
            }
            $src = $res['src'];
            $dst = $res['dst'];
            if (!empty($rule['groups']) && !$authed) {
                // %un empty: a group rule never matches a client that did not authenticate
                continue;
            }
            if ($src !== null) {
                $in = false;
                foreach ($src['src'] as $c) {
                    if (self::ipInCidr($ip, $c)) {
                        $in = true;
                        break;
                    }
                }
                if (!$in) {
                    if (!empty($src['macs'])) {
                        $steps[] = sprintf(L10n::t('Rule %s also matches MAC addresses: not tested here (the tester only knows the IP address).'), $rule['sequence']);
                    }
                    continue;
                }
            }
            if ($res['sched'] !== null) {
                $sch = $res['sched'];
                if (!self::scheduleActive($sch, time())) {
                    $steps[] = sprintf(L10n::t('Rule %s is outside its schedule now: skipped.'), $rule['sequence']);
                    continue;
                }
            }
            $hit = $dst === null ? '*' : ($is_ip ? null : self::hostMatch($host, $dst['domains']));
            if ($hit === null && $dst !== null && !$is_ip) {
                // downloaded lists (files written by the list download)
                foreach ($dst['remote'] as $file) {
                    $entries = is_readable($file) ? preg_split('/\n/', trim(file_get_contents($file))) : [];
                    if (($hit = self::hostMatch($host, $entries)) !== null) {
                        break;
                    }
                }
            }
            if ($hit === null) {
                continue;
            }
            if (!empty($rule['groups'])) {
                $ok = $member($rule['groups']);
                $names = implode(', ', $rule['groups']);
                if ($ok === null) {
                    $steps[] = sprintf(L10n::t('Rule %s: group lookup failed (Active Directory unreachable?): the rule does not match, as in Squid.'), $rule['sequence']);
                    continue;
                }
                if (!$ok) {
                    $steps[] = sprintf(L10n::t('Rule %s: %s is not a member of %s: skipped.'), $rule['sequence'], $user, $names);
                    continue;
                }
                $steps[] = sprintf(L10n::t('Rule %s: %s is a member of %s.'), $rule['sequence'], $user, $names);
            }
            $steps[] = sprintf(L10n::t('Rule %s (%s%s) matches %s: %s.'), $rule['sequence'],
                L10n::t($rule['action'] == 'allow' ? 'Allow' : 'Deny'),
                $rule['description'] !== '' ? ', ' . $rule['description'] : '', $hit === '*' ? L10n::t('any destination') : $hit,
                $rule['action'] == 'allow' ? L10n::t('allowed') : L10n::t('refused'));
            return ['verdict' => $rule['action'], 'ref' => 'r_' . self::id($rule['uuid']), 'steps' => $steps];
        }
        $steps[] = L10n::t('No exception and no rule matches: default action of the network.');
        foreach ($ctx['bypasses'] as $bp) {
            if ($bp['method'] == 'direct' && !empty($bp['hosts']) && in_array($net['if'], $bp['interfaces'])) {
                $steps[] = L10n::t('Note: "Direct" exceptions work by IP address: a name hosted on the same IP addresses as one of them (CDN, shared hosting) is not proxied either. The tester only compares names.');
                break;
            }
        }
        $verdict = $net['default'] == 'deny' ? 'deny' : 'allow';
        if ($mode == 'transparent' && $is_ip) {
            $steps[] = L10n::t('Note: a request to an IP address has no name (no SNI / Host name): only "Any destination" rules and the default action can match it.');
        }
        return ['verdict' => $verdict, 'ref' => 'n_' . $net['if'], 'steps' => $steps];
    }

    /**
     * HTML of the block page (Squid error page template: %U = URL, %i = client IP, %T = time,
     * @Squid{%{proxypolicies}note} = decision reference), or null when disabled. Language: system GUI language.
     */
    public static function blockPageHtml(array $ctx)
    {
        if (!$ctx['block']['enabled']) {
            return null;
        }
        // Squid expands "%x" codes in error pages: escape the admin texts (HTML, then "%" -> "%%")
        $esc = function ($text) {
            return str_replace('%', '%%', htmlspecialchars($text, ENT_QUOTES, 'UTF-8'));
        };
        $title = $ctx['block']['title'] !== '' ? $ctx['block']['title'] : L10n::t('Access denied');
        $message = $ctx['block']['message'] !== '' ? $ctx['block']['message']
            : L10n::t('This site is blocked by the web access policy of this network.');
        $contact = $ctx['block']['contact'];
        $rows = [
            [L10n::t('Address'), '%U'],
            [L10n::t('Your device'), '%i'],
            [L10n::t('Time'), '%T'],
            [L10n::t('Reference'), '@Squid{%{proxypolicies}note}'],
        ];
        $html = "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            . '<title>' . $esc($title) . '</title><style>'
            . 'body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;color:#222;margin:0}'
            . '.box{max-width:640px;margin:8vh auto;background:#fff;border-radius:10px;padding:32px 36px;box-shadow:0 2px 12px rgba(0,0,0,.08)}'
            . 'h1{font-size:1.5em;margin:0 0 .6em;color:#b3261e}p{line-height:1.5;white-space:pre-line}'
            . 'table{border-collapse:collapse;margin-top:1.2em;font-size:.9em;width:100%}td{padding:4px 8px 4px 0;vertical-align:top}'
            . 'td:first-child{color:#666;white-space:nowrap;width:1%}code{word-break:break-all}.c{margin-top:1.4em;color:#444}'
            . '</style></head><body><div class="box"><h1>' . $esc($title) . '</h1><p>' . $esc($message) . '</p><table>';
        foreach ($rows as $row) {
            $html .= '<tr><td>' . $esc($row[0]) . '</td><td><code>' . $row[1] . '</code></td></tr>';
        }
        $html .= '</table>';
        if ($contact !== '') {
            $html .= '<p class="c">' . $esc($contact) . '</p>';
        }
        return $html . "</div></body></html>\n";
    }

    /**
     * Principals of a keytab ("klist -k"): names and key versions only, never the keys.
     * @return array of ['principal' => ..., 'kvno' => int]
     */
    public static function keytabPrincipals($file = self::KEYTAB)
    {
        $out = [];
        exec('/usr/bin/timeout 10 /usr/local/bin/klist -k ' . escapeshellarg('FILE:' . $file) . ' 2>/dev/null', $out);
        $res = [];
        foreach ($out as $line) {
            // several key versions of a principal (computer password changed, old keys kept): the newest one
            if (preg_match('/^\s*(\d+)\s+(\S+@\S+)\s*$/', $line, $m)
                && (!isset($res[$m[2]]) || (int)$m[1] > $res[$m[2]]['kvno'])) {
                $res[$m[2]] = ['principal' => $m[2], 'kvno' => (int)$m[1]];
            }
        }
        return array_values($res);
    }

    /**
     * Active Directory test with the SAVED settings (no Apply needed): 1. ticket of the service from the keytab
     * (kinit -k), 2. key version of the keytab = the one in AD (kvno -k), 3. optionally, membership of a user in a group
     * through the same LDAP helper as Squid. @return array status, steps [ok, text, detail]
     */
    public static function kerberosTest($user = '', $group = '')
    {
        $ad = self::context()['ad'];
        $steps = [];
        $done = function ($steps) {
            $ok = true;
            foreach ($steps as $st) {
                $ok = $ok && $st['ok'];
            }
            return ['status' => $ok ? 'ok' : 'failed', 'steps' => $steps];
        };
        if ($ad['realm'] === '') {
            $steps[] = ['ok' => false, 'text' => L10n::t('Set the Active Directory realm and save.'), 'detail' => ''];
            return $done($steps);
        }
        $principals = self::keytabPrincipals();
        if (empty($principals)) {
            $steps[] = ['ok' => false, 'text' => L10n::t('No keytab: upload the keytab of the service account.'), 'detail' => ''];
            return $done($steps);
        }
        // joined computer (keytab of msktutil): authenticate as the computer account NAME$, the HTTP/... entries are
        // service principals only; uploaded keytab of a service account: its (first) principal
        $entry = $principals[0];
        foreach ($principals as $p) {
            if (preg_match('/\$@/', $p['principal'])) {
                $entry = $p;
                break;
            }
        }
        $principal = $entry['principal'];
        $realm_ok = substr($principal, -strlen('@' . $ad['realm'])) === '@' . $ad['realm'];
        $steps[] = ['ok' => $realm_ok, 'text' => sprintf(L10n::t('Keytab principal: %s (key version %d).'), $principal,
            $entry['kvno']), 'detail' => $realm_ok ? '' : sprintf(L10n::t('Its realm is not %s.'), $ad['realm'])];
        $conf = tempnam('/tmp', 'sacl_krb5');
        $cc = tempnam('/tmp', 'sacl_cc');
        file_put_contents($conf, self::krb5Conf($ad));
        $env = '/usr/bin/env KRB5_CONFIG=' . escapeshellarg($conf) . ' KRB5CCNAME=' . escapeshellarg('FILE:' . $cc)
            . ' KRB5_KTNAME=' . escapeshellarg('FILE:' . self::KEYTAB) . ' ';
        $run = function ($cmd) {
            $out = [];
            $rc = 0;
            exec($cmd . ' 2>&1', $out, $rc);
            return [$rc, trim(implode("\n", array_slice($out, -5)))];
        };
        list($rc, $out) = $run($env . '/usr/bin/timeout 20 /usr/local/bin/kinit -k ' . escapeshellarg($principal));
        $steps[] = ['ok' => $rc == 0, 'text' => $rc == 0 ? L10n::t('Ticket of the service obtained from a domain controller (kinit -k).')
            : L10n::t('No ticket for the service (kinit -k): check the realm, the domain controllers, the time of the firewall.'),
            'detail' => $rc == 0 ? '' : $out];
        if ($rc == 0) {
            list($rc, $out) = $run($env . '/usr/bin/timeout 20 /usr/local/bin/kvno -k ' . escapeshellarg(self::KEYTAB) . ' '
                . escapeshellarg($principal));
            $valid = $rc == 0 && strpos($out, 'keytab entry valid') !== false;
            $steps[] = ['ok' => $valid, 'text' => $valid ? L10n::t('The keytab matches the account in Active Directory (kvno -k).')
                : L10n::t('The keytab does not match the account in Active Directory (old key version?): create it again.'),
                'detail' => $valid ? '' : $out];
        }
        if ($rc == 0 && $user !== '' && $group !== '') {
            if (!preg_match('/^[A-Za-z0-9._$-]{1,104}$/', $user) || preg_match('#[,"@:\\\\/\[\]|<>+=;?*\r\n]#', $group)) {
                $steps[] = ['ok' => false, 'text' => L10n::t('Invalid user or group name.'), 'detail' => ''];
            } else {
                list($rc, $out) = $run('echo ' . escapeshellarg($user) . ' | /usr/bin/env LDAPSASL_NOCANON=on '
                    . 'KRB5_CONFIG=' . escapeshellarg($conf) . ' KRB5_KTNAME=' . escapeshellarg('FILE:' . self::KEYTAB)
                    . ' KRB5CCNAME=MEMORY:sacl_test /usr/bin/timeout 30 ' . self::GROUP_HELPER . ' -t '
                    . escapeshellarg(bin2hex($group) . '@') . ' -D ' . escapeshellarg($ad['realm']));
                $member = (bool)preg_match('/^OK/m', $out);
                $failed = !preg_match('/^(OK|ERR)/m', $out) || stripos($out, 'Error while binding') !== false;
                $steps[] = ['ok' => !$failed, 'text' => $failed ? L10n::t('Group lookup failed (LDAP through Kerberos).')
                    : sprintf($member ? L10n::t('%s is a member of %s.') : L10n::t('%s is NOT a member of %s.'), $user, $group),
                    'detail' => $failed ? substr($out, 0, 500) : ''];
            }
        }
        @unlink($conf);
        @unlink($cc);
        return $done($steps);
    }

    /**
     * Is a user a member of at least one of these AD groups (same helper and options as Squid)?
     * @return bool|null null when the lookup failed (AD unreachable, keytab missing)
     */
    public static function groupMember(array $ad, $user, array $groups)
    {
        if ($ad['realm'] === '' || !$ad['keytab'] || empty($groups) || !preg_match('/^[a-z0-9._$-]{1,104}$/', $user)) {
            return null;
        }
        $conf = tempnam('/tmp', 'sacl_krb5');
        file_put_contents($conf, self::krb5Conf($ad));
        $list = implode(':', array_map(function ($g) {
            return bin2hex($g) . '@';
        }, $groups));
        $out = [];
        exec('echo ' . escapeshellarg($user) . ' | /usr/bin/env LDAPSASL_NOCANON=on KRB5_CONFIG=' . escapeshellarg($conf)
            . ' KRB5_KTNAME=' . escapeshellarg('FILE:' . self::KEYTAB) . ' KRB5CCNAME=MEMORY:sacl_tester /usr/bin/timeout 30 '
            . self::GROUP_HELPER . ' -t ' . escapeshellarg($list) . ' -D ' . escapeshellarg($ad['realm']) . ' 2>&1', $out);
        @unlink($conf);
        $text = implode("\n", $out);
        if (preg_match('/^OK/m', $text)) {
            return true;
        }
        return preg_match('/^ERR/m', $text) && stripos($text, 'Error while binding') === false ? false : null;
    }

    /**
     * Active temporary access grant matching a client address / user and a host (same rules as temp_check.py).
     * @return array|null the grant
     */
    public static function tempGrant($ip, $user, $host)
    {
        $grants = is_readable(self::GRANTS) ? json_decode(file_get_contents(self::GRANTS), true) : [];
        $host = rtrim(strtolower($host), '.');
        foreach (is_array($grants) ? $grants : [] as $g) {
            if ((int)($g['expires'] ?? 0) <= time()) {
                continue;
            }
            $who = strtolower((string)($g['who'] ?? ''));
            if ($who !== $ip && ($user === '' || $who !== $user)) {
                continue;
            }
            $target = strtolower((string)($g['target'] ?? ''));
            if ($target === '*' || $target === $host || ($target !== '' && $target[0] == '.'
                && ($host === substr($target, 1) || substr($host, -strlen($target)) === $target))) {
                return $g;
            }
        }
        return null;
    }

    /**
     * Run "squid -k parse" on the whole configuration.
     * @return array [ok(bool), errors(string[]), warnings(string[]) about this plugin's ACLs]
     */
    public static function parseCheck()
    {
        if (!is_file(self::SQUID_CONF)) {
            return [true, []];
        }
        $out = [];
        $rc = 0;
        exec('/usr/local/sbin/squid -k parse -f ' . escapeshellarg(self::SQUID_CONF) . ' 2>&1', $out, $rc);
        $errors = [];
        $warnings = [];
        foreach ($out as $line) {
            $text = trim(preg_replace('/^\S+ \S+\| /', '', $line));
            if (strpos($line, 'Processing:') !== false) {
                continue;
            }
            if (preg_match('/(FATAL|ERROR|Bungled)/', $line)) {
                $errors[] = $text;
            } elseif (strpos($line, 'WARNING') !== false && preg_match('/(sacl_|proxypolicies)/', $line)) {
                $warnings[] = $text;
            }
        }
        if ($rc != 0 && empty($errors)) {
            $errors[] = "squid -k parse exited with code {$rc}";
        }
        return [empty($errors) && $rc == 0, $errors, $warnings];
    }

    /**
     * Squid error_directory (from squid.conf), where deny_info pages are looked up.
     */
    public static function errorDirectory()
    {
        $conf = is_readable(self::SQUID_CONF) ? file_get_contents(self::SQUID_CONF) : '';
        if (preg_match('/^\s*error_directory\s+(\S+)/m', $conf, $m) && is_dir($m[1])) {
            return $m[1];
        }
        return '/usr/local/etc/squid/errors/templates';
    }

    const LOCK = '/var/run/proxypolicies.lock';

    /** file (in LIST_DIR) with every address of the firewall, denied as destination through the proxy */
    const SELF_FILE = 'fw_self.addrs';

    /**
     * Addresses the interfaces have now (ifconfig): IPv4 and IPv6, link-local included, scope removed.
     */
    public static function runtimeAddresses()
    {
        $out = [];
        exec('/sbin/ifconfig -a 2>/dev/null', $lines);
        foreach ($lines as $line) {
            if (preg_match('/^\s+inet6?\s+([0-9a-fA-F:.]+)(%\S+)?\s/', $line, $m)
                && filter_var($m[1], FILTER_VALIDATE_IP) !== false) {
                $out[] = strtolower($m[1]);
            }
        }
        return array_values(array_unique($out));
    }

    public static function selfList(array $addrs)
    {
        $all = array_values(array_unique(array_merge($addrs, ['127.0.0.0/8', '::1'])));
        sort($all);
        return implode("\n", $all) . "\n";
    }

    /**
     * newwanip hook: rewrite the address file when the firewall's addresses changed (only that file, so that saved
     * but unapplied settings are never applied by an address change). @return bool changed (Squid must reload)
     */
    public static function refreshSelfFile()
    {
        $file = self::LIST_DIR . '/' . self::SELF_FILE;
        if (!is_file($file)) {
            return false;
        }
        $ctx = self::context();
        $new = self::selfList($ctx['self']);
        if (file_get_contents($file) === $new) {
            return false;
        }
        self::writeFile($file, $new);
        return true;
    }

    /**
     * Exclusive lock shared by Apply and the list downloads (waits up to 120 s). @return resource|null
     */
    public static function lock()
    {
        $fh = fopen(self::LOCK, 'c');
        if ($fh === false) {
            return null;
        }
        for ($i = 0; $i < 240; $i++) {
            if (flock($fh, LOCK_EX | LOCK_NB)) {
                return $fh;
            }
            usleep(500000);
        }
        fclose($fh);
        return null;
    }

    public static function unlock($fh)
    {
        if ($fh) {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /**
     * Write a file atomically (temporary file + rename), mode 644.
     */
    public static function writeFile($file, $content)
    {
        file_put_contents("{$file}.new", $content);
        chmod("{$file}.new", 0644);
        rename("{$file}.new", $file);
    }

    /**
     * Files of LIST_DIR written by the generator. The directory also holds files it does not own (the WPAD web
     * server configuration, written by Wpad::writeServer): never compare or delete those here.
     */
    private static function ownFiles()
    {
        $foreign = [basename(Wpad::CONF)];
        return array_values(array_filter(glob(self::LIST_DIR . '/*') ?: [], function ($f) use ($foreign) {
            return !in_array(basename($f), $foreign, true);
        }));
    }

    private static function copyTree($from_conf, $from_dir, $to_conf, $to_dir)
    {
        @mkdir($to_dir, 0755, true);
        foreach (glob($to_dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        if (is_file($from_conf)) {
            copy($from_conf, $to_conf);
        } elseif (is_file($to_conf)) {
            @unlink($to_conf);
        }
        foreach (glob($from_dir . '/*') ?: [] as $f) {
            copy($f, $to_dir . '/' . basename($f));
            chmod($to_dir . '/' . basename($f), 0644);
        }
    }

    /**
     * Write the generated files, check Squid, roll back on failure. Does NOT reload Squid.
     * @return array status ok|failed, errors, warnings, changed
     */
    public static function apply()
    {
        $lock = self::lock();
        if ($lock === null) {
            return ['status' => 'failed', 'errors' => ['another Apply or list download is still running'], 'warnings' => [],
                'changed' => false];
        }
        try {
            return self::applyLocked();
        } finally {
            self::unlock($lock);
        }
    }

    private static function applyLocked()
    {
        $gen = new Generator();
        $res = $gen->build();
        $bk_conf = self::BACKUP_DIR . '/60-proxypolicies.conf';
        $bk_dir = self::BACKUP_DIR . '/lists';
        @mkdir(self::BACKUP_DIR, 0700, true);

        $old_conf = is_file(self::CONF) ? file_get_contents(self::CONF) : null;
        $old_files = [];
        foreach (self::ownFiles() as $f) {
            $old_files[basename($f)] = file_get_contents($f);
        }
        ksort($old_files);
        $new_files = $res['files'];
        ksort($new_files);
        $changed = $old_conf !== $res['conf'] || $old_files !== $new_files;

        self::copyTree(self::CONF, self::LIST_DIR, $bk_conf, $bk_dir);
        @mkdir(self::LIST_DIR, 0755, true);
        // downloaded lists are referenced by path: make sure each file exists (empty until the first download)
        @mkdir(self::REMOTE_DIR, 0755, true);
        $wanted = [];
        $never = false;
        foreach ($gen->ctx['lists'] as $uuid => $list) {
            if ($list['remote'] !== null) {
                $wanted[] = basename($list['remote'], '.domains');
                if ($list['enabled'] && !is_file(self::REMOTE_DIR . "/{$uuid}.json")) {
                    // never downloaded (new list, reinstall): the caller starts a download now
                    $never = true;
                }
                if (!is_file($list['remote'])) {
                    file_put_contents($list['remote'], '');
                    chmod($list['remote'], 0644);
                }
            }
        }

        foreach (self::ownFiles() as $f) {
            if (!isset($new_files[basename($f)])) {
                @unlink($f);
            }
        }
        foreach ($new_files as $name => $content) {
            self::writeFile(self::LIST_DIR . '/' . $name, $content);
        }
        self::writeFile(self::CONF, $res['conf']);
        // block page: same content in Squid's error directory (looked up by name by deny_info)
        $err_page = self::errorDirectory() . '/' . self::BLOCK_NAME;
        if (isset($new_files['block.html'])) {
            self::writeFile($err_page, $new_files['block.html']);
        }

        list($ok, $errors, $squid_warnings) = self::parseCheck();
        $warnings = array_merge($res['warnings'], $squid_warnings);
        if (!$ok) {
            self::copyTree($bk_conf, $bk_dir, self::CONF, self::LIST_DIR);
            return ['status' => 'failed', 'errors' => $errors, 'warnings' => $warnings, 'changed' => false,
                'message' => 'Squid refused the generated configuration: previous configuration kept, nothing applied.'];
        }
        // files of deleted lists (or lists without URL any more), only once the new configuration is accepted
        foreach (glob(self::REMOTE_DIR . '/*') ?: [] as $f) {
            if (!in_array(preg_replace('/\.(domains|json)$/', '', basename($f)), $wanted)) {
                @unlink($f);
            }
        }
        return ['status' => 'ok', 'errors' => [], 'warnings' => $warnings, 'changed' => $changed, 'download' => $never];
    }
}
