<?php

/*
 * Proxy Policies for Squid (lab plugin): per-network proxy mode, one ordered rule list for transparent and
 * explicit clients, bypass destinations. Settings live in config.xml under //OPNsense/proxypolicies.
 */

namespace OPNsense\ProxyPolicies;

use OPNsense\Base\BaseModel;
use OPNsense\Core\Config;

class ProxyPolicies extends BaseModel
{
    /** description prefix of the PAC entries and firewall aliases owned by this plugin */
    const PAC_TAG = 'proxypolicies';
    /**
     * True when an entry of another component (PAC, alias, DHCP option) was written by this plugin (its description
     * starts with the plugin tag).
     */
    public static function owned($description)
    {
        return strpos((string)$description, self::PAC_TAG) === 0;
    }

    const IPV4_RE = '/^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\/[0-9]{1,2})?$/';

    /**
     * Refuse explicit proxy ports that would open other firewall services (SSH, DNS, web GUI) to the networks.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $port = (string)$this->general->explicit_port;
        // always checked (not only when the port changes): SSH/GUI ports may have changed since
        if (in_array($port, self::reservedPorts())) {
            $messages->appendMessage(new \OPNsense\Base\Messages\Message(
                sprintf(L10n::t('Port %s is used by another firewall service (SSH, DNS, DNS over TLS, web GUI).'), $port),
                $this->general->explicit_port->__reference
            ));
        }
        // WPAD web server port: no clash with firewall services or the proxy ports
        $wpad = (string)$this->general->wpad_port;
        if (in_array($wpad, array_merge(self::reservedPorts(), [$port, '3127', '3128', '3129']))) {
            $messages->appendMessage(new \OPNsense\Base\Messages\Message(
                sprintf(L10n::t('Port %s is already used by the firewall or the proxy: choose another WPAD port.'), $wpad),
                $this->general->wpad_port->__reference
            ));
        }
        foreach ($this->domainlists->domainlist->iterateItems() as $dl) {
            if ($validateFullModel || $dl->domains->isFieldChanged() || $dl->url->isFieldChanged()) {
                $entries = Generator::parseDomains((string)$dl->domains);
                if (empty($entries) && trim((string)$dl->url) === '') {
                    $this->addMessage($messages, $dl->domains, L10n::t('Enter at least one domain, or a URL to download the list from.'));
                }
                $bad = [];
                foreach ($entries as $entry) {
                    if (!preg_match(Generator::DOMAIN_RE, $entry) || strlen($entry) > 253) {
                        $bad[] = $entry;
                    }
                }
                if (!empty($bad)) {
                    $this->addMessage($messages, $dl->domains, sprintf(
                        L10n::t('Invalid entries: %s. One host name (www.example.com) or domain with a leading dot (.example.com = the domain and all its subdomains) per line.'),
                        implode(', ', array_slice(array_map('htmlspecialchars', $bad), 0, 5)) . (count($bad) > 5 ? ', ...' : '')
                    ));
                }
            }
        }
        foreach ($this->clients->client->iterateItems() as $client) {
            if (($validateFullModel || $client->isFieldChanged()) && empty((string)$client->networks)
                && empty((string)$client->macs) && empty((string)$client->dhcp_hosts) && empty((string)$client->aliases)) {
                $this->addMessage($messages, $client->networks,
                    L10n::t('Enter at least one IP address, MAC address, DHCP host or alias.'));
            }
        }
        foreach ($this->schedules->schedule->iterateItems() as $sched) {
            if (($validateFullModel || $sched->isFieldChanged()) && (string)$sched->start === (string)$sched->end) {
                $this->addMessage($messages, $sched->end, L10n::t('Start and end are the same time.'));
            }
        }
        foreach ($this->rules->rule->iterateItems() as $rule) {
            if ($validateFullModel || $rule->isFieldChanged()) {
                if ((string)$rule->any_destination != '1' && empty((string)$rule->domainlists)) {
                    $this->addMessage($messages, $rule->domainlists,
                        L10n::t('Select at least one domain list, or tick "Any destination".'));
                }
                if ((string)$rule->any_destination == '1' && !empty((string)$rule->domainlists)) {
                    $this->addMessage($messages, $rule->any_destination,
                        L10n::t('"Any destination" and domain lists cannot be combined.'));
                }
            }
        }
        foreach ($this->bypasses->bypass->iterateItems() as $bp) {
            $changed = $validateFullModel || $bp->destination->isFieldChanged() || $bp->method->isFieldChanged()
                || $bp->domainlists->isFieldChanged();
            if ($changed) {
                $dests = array_filter(explode(',', (string)$bp->destination));
                if (empty($dests) && empty((string)$bp->domainlists)) {
                    $this->addMessage($messages, $bp->destination, L10n::t('Enter at least one destination or select a domain list.'));
                }
                foreach ($dests as $dest) {
                    if (preg_match('/^[0-9.\/]+$/', $dest) && !preg_match(self::IPV4_RE, $dest)) {
                        // looks like an address but is not a valid one (e.g. 999.1.1.1)
                        $this->addMessage($messages, $bp->destination, sprintf(L10n::t('Invalid IPv4 address or network "%s".'), $dest));
                    } elseif (preg_match(self::IPV4_RE, $dest)) {
                        if (strpos($dest, '/') !== false && (int)explode('/', $dest)[1] < 8) {
                            // a bypass wider than /8 (e.g. 0.0.0.0/0) would silently disable the proxy for whole networks
                            $this->addMessage($messages, $bp->destination,
                                L10n::t('Bypass networks wider than /8 are refused: they would disable the proxy.'));
                        }
                        if ((string)$bp->method == 'proxy') {
                            // Squid only sees names for HTTPS: IPs and networks need the direct method
                            $this->addMessage($messages, $bp->destination, sprintf(
                                L10n::t('"%s" is an address: "Via the proxy" works with names only, use "Direct" for addresses and networks.'), $dest));
                        }
                    }
                }
            }
            if ($validateFullModel || $bp->ports->isFieldChanged()) {
                foreach (array_filter(explode(',', (string)$bp->ports)) as $range) {
                    $parts = array_map('intval', explode('-', $range));
                    if (max($parts) > 65535 || (count($parts) == 2 && $parts[0] > $parts[1])) {
                        $this->addMessage($messages, $bp->ports, sprintf(L10n::t('Invalid port or range "%s" (1-65535, low-high).'), $range));
                    }
                }
            }
        }

        // an address:port also served by the os-squid Forward Proxy page cannot get our listener
        $fwd_eps = self::forwardEndpoints();
        foreach ($this->networks->network->iterateItems() as $net) {
            if (($validateFullModel || $net->isFieldChanged() || $this->general->explicit_port->isFieldChanged())
                && in_array((string)$net->mode, ['explicit', 'both']) && (string)$net->explicit_address === '') {
                $info = self::interfaceNet((string)$net->interface);
                if ($info !== null && isset($fwd_eps["{$info['ip']}:{$this->general->explicit_port}"])) {
                    $this->addMessage($messages, $net->interface, sprintf(
                        L10n::t('%s is also selected in the Squid "Forward Proxy" page on port %s: unselect it there or change the explicit port.'),
                        (string)$net->interface, (string)$this->general->explicit_port));
                }
            }
        }
        // Active Directory authentication: explicit networks only, needs the realm
        foreach ($this->networks->network->iterateItems() as $net) {
            if (($validateFullModel || $net->isFieldChanged()) && (string)$net->auth == 'kerberos') {
                if (!in_array((string)$net->mode, ['explicit', 'both'])) {
                    $this->addMessage($messages, $net->auth,
                        L10n::t('Authentication works with the explicit proxy only: choose "Explicit only" or "Transparent and explicit".'));
                }
                if ((string)$this->auth->realm === '') {
                    $this->addMessage($messages, $net->auth,
                        L10n::t('Set the Active Directory realm first (Settings > Active Directory).'));
                }
            }
        }
        foreach ($this->rules->rule->iterateItems() as $rule) {
            if (($validateFullModel || $rule->isFieldChanged()) && (string)$rule->groups !== ''
                && (string)$rule->mode == 'transparent') {
                $this->addMessage($messages, $rule->groups,
                    L10n::t('Active Directory groups need the explicit proxy (authentication): choose "Explicit" or "Both".'));
            }
        }
        // shared explicit addresses: a free port, one entry per address:port, not served by os-squid
        $seen = [];
        foreach ($this->addresses->address->iterateItems() as $uuid => $addr) {
            $key = (string)$addr->ip . ':' . (string)$addr->port;
            $changed = $validateFullModel || $addr->isFieldChanged();
            if ($changed && in_array((string)$addr->port, self::reservedPorts())) {
                $this->addMessage($messages, $addr->port, sprintf(
                    L10n::t('Port %s is used by another firewall service (SSH, DNS, DNS over TLS, web GUI).'), (string)$addr->port));
            }
            if ($changed && isset($seen[$key])) {
                $this->addMessage($messages, $addr->port, sprintf(L10n::t('%s is already used by another address.'), $key));
            }
            if ($changed && isset($fwd_eps[$key])) {
                $this->addMessage($messages, $addr->ip, sprintf(
                    L10n::t('%s is also used by the Squid "Forward Proxy" page: choose another address or port.'), $key));
            }
            $seen[$key] = true;
        }
        return $messages;
    }

    /**
     * Ports of local firewall services that the explicit proxy port must never use (it would open them to the networks):
     * SSH (actual port), DNS, DNS over TLS, HTTP/HTTPS and the actual web GUI port.
     */
    public static function reservedPorts()
    {
        $cfg = Config::getInstance()->object();
        $ssh = (string)($cfg->system->ssh->port ?? '');
        $webgui = (string)($cfg->system->webgui->port ?? '');
        $ports = ['22', '53', '80', '443', '853', $ssh !== '' ? $ssh : '22'];
        if ($webgui !== '') {
            $ports[] = $webgui;
        }
        return array_values(array_unique($ports));
    }

    /**
     * ModelRelationField caches its option lists in static properties for the whole PHP process: an item created
     * and referenced in the same process is "not in list". Clear that cache (used after creating items in code).
     */
    public static function resetRelationCache()
    {
        foreach (['internalCacheOptionList', 'internalCacheModelStruct'] as $prop) {
            try {
                $ref = new \ReflectionProperty(\OPNsense\Base\FieldTypes\ModelRelationField::class, $prop);
                $ref->setAccessible(true);
                $ref->setValue(null, []);
            } catch (\ReflectionException $e) {
                // property renamed in a newer OPNsense: nothing to reset
            }
        }
    }

    private function addMessage($messages, $field, $text)
    {
        $messages->appendMessage(new \OPNsense\Base\Messages\Message($text, $field->__reference));
    }

    /**
     * Text allowed in every os-squid PAC description field (the strictest mask has no "-", "/" or ":").
     */
    public static function pacText($text)
    {
        return trim(preg_replace('/\s+/', ' ', preg_replace('/[^0-9a-zA-Z .,_]/', ' ', $text)));
    }

    /**
     * IPv4 addresses of the firewall that a shared explicit proxy can listen on: static interface addresses and
     * virtual IPs (loopback excluded). @return array ip => label
     */
    public static function firewallAddresses()
    {
        $cfg = Config::getInstance()->object();
        $out = [];
        foreach ($cfg->interfaces->children() as $ifname => $if) {
            $ip = (string)$if->ipaddr;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos($ip, '127.') !== 0) {
                $out[$ip] = $ip . ' (' . ((string)$if->descr !== '' ? (string)$if->descr : $ifname) . ')';
            }
        }
        foreach ($cfg->virtualip->vip ?? [] as $vip) {
            $ip = (string)$vip->subnet;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && strpos($ip, '127.') !== 0 && !isset($out[$ip])) {
                $label = (string)$vip->descr !== '' ? (string)$vip->descr : (string)$vip->interface;
                $out[$ip] = $ip . ' (' . L10n::t('virtual IP') . ' ' . $label . ')';
            }
        }
        ksort($out, SORT_NATURAL);
        return $out;
    }

    /**
     * "ip:port" endpoints of the os-squid Forward Proxy page (its own listeners on the selected interfaces).
     */
    public static function forwardEndpoints()
    {
        $fwd = Config::getInstance()->object()->OPNsense->proxy->forward ?? null;
        $out = [];
        if ($fwd === null) {
            return $out;
        }
        $port = (string)$fwd->port !== '' ? (string)$fwd->port : '3128';
        foreach (array_filter(explode(',', (string)$fwd->interfaces)) as $if) {
            $info = self::interfaceNet($if);
            if ($info !== null) {
                $out["{$info['ip']}:{$port}"] = $if;
            }
        }
        return $out;
    }

    /**
     * Explicit proxy endpoint of every enabled Explicit/Both network: its interface address and the general port, or the
     * shared address chosen in the network. null = no explicit proxy for that network (shared address disabled or no
     * longer an address of the firewall: fail closed).
     * @return array network uuid => ['ip', 'port', 'host' (FQDN or IP, for the PAC), 'shared' (address name or null)]|null
     */
    public function explicitEndpoints()
    {
        $addrs = [];
        $valid = self::firewallAddresses();
        foreach ($this->addresses->address->iterateItems() as $uuid => $addr) {
            if ((string)$addr->enabled == '1' && isset($valid[(string)$addr->ip])) {
                $addrs[$uuid] = ['ip' => (string)$addr->ip, 'port' => (string)$addr->port,
                    'host' => (string)$addr->fqdn !== '' ? strtolower((string)$addr->fqdn) : (string)$addr->ip,
                    'shared' => (string)$addr->name];
            }
        }
        $out = [];
        foreach ($this->networks->network->iterateItems() as $uuid => $net) {
            if ((string)$net->enabled != '1' || !in_array((string)$net->mode, ['explicit', 'both'])) {
                continue;
            }
            $info = self::interfaceNet((string)$net->interface);
            if ($info === null) {
                continue;
            }
            $ref = (string)$net->explicit_address;
            if ($ref === '') {
                $out[$uuid] = ['ip' => $info['ip'], 'port' => (string)$this->general->explicit_port, 'host' => $info['ip'],
                    'shared' => null];
            } else {
                $out[$uuid] = $addrs[$ref] ?? null;
            }
        }
        return $out;
    }

    /**
     * Static IPv4 address and network (CIDR) of an interface, or null.
     * @return array|null ['ip' => '192.168.10.1', 'bits' => 24, 'net' => '192.168.10.0/24']
     */
    public static function interfaceNet($ifname)
    {
        $cfg = Config::getInstance()->object();
        if (empty($cfg->interfaces->$ifname)) {
            return null;
        }
        $ip = (string)$cfg->interfaces->$ifname->ipaddr;
        $bits = (int)(string)$cfg->interfaces->$ifname->subnet;
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || $bits < 1 || $bits > 32) {
            return null;
        }
        $mask = $bits == 32 ? 0xffffffff : (~((1 << (32 - $bits)) - 1)) & 0xffffffff;
        $net = long2ip(ip2long($ip) & $mask);
        return ['ip' => $ip, 'bits' => $bits, 'net' => "{$net}/{$bits}"];
    }

    /**
     * True when an IPv4 address/network is private, CGNAT or loopback (no outbound NAT needed).
     */
    public static function isPrivate($cidr)
    {
        $ip = explode('/', $cidr)[0];
        foreach (['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8'] as $range) {
            list($rnet, $rbits) = explode('/', $range);
            $mask = (~((1 << (32 - (int)$rbits)) - 1)) & 0xffffffff;
            if ((ip2long($ip) & $mask) == (ip2long($rnet) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Firewall alias name used for an exact host name bypass entry.
     */
    public static function aliasName($uuid)
    {
        return 'sacl_bp_' . substr(str_replace('-', '', $uuid), 0, 12);
    }

    /**
     * Enabled bypass entries, resolved.
     * Each entry: method (proxy|direct), nets (IPv4 CIDRs), hosts (exact names), domains (.example.com),
     * names (hosts + domains, for Squid), alias (firewall alias holding the hosts, direct method only),
     * interfaces (enabled networks in scope; empty selection = all), allow_direct, ports, label.
     */
    public function bypassEntries()
    {
        $all_ifs = [];
        $net_if = [];
        foreach ($this->networks->network->iterateItems() as $uuid => $net) {
            $net_if[$uuid] = (string)$net->interface;
            if ((string)$net->enabled == '1') {
                $all_ifs[] = (string)$net->interface;
            }
        }
        $lists = [];
        foreach ($this->domainlists->domainlist->iterateItems() as $uuid => $dl) {
            if ((string)$dl->enabled == '1') {
                $lists[$uuid] = Generator::parseDomains((string)$dl->domains, true);
            }
        }
        $result = [];
        foreach ($this->bypasses->bypass->iterateItems() as $uuid => $bp) {
            if ((string)$bp->enabled != '1') {
                continue;
            }
            $dests = array_filter(explode(',', (string)$bp->destination));
            foreach (array_filter(explode(',', (string)$bp->domainlists)) as $dluuid) {
                $dests = array_merge($dests, $lists[$dluuid] ?? []);
            }
            $nets = $hosts = $domains = [];
            foreach (array_unique(array_map('strtolower', $dests)) as $dest) {
                if (preg_match(self::IPV4_RE, $dest)) {
                    $nets[] = strpos($dest, '/') === false ? "{$dest}/32" : $dest;
                } elseif ($dest[0] == '.') {
                    $domains[] = $dest;
                } else {
                    $hosts[] = $dest;
                }
            }
            if (empty($nets) && empty($hosts) && empty($domains)) {
                continue;
            }
            $selected = array_filter(explode(',', (string)$bp->networks));
            $ifs = [];
            foreach ($selected as $nuuid) {
                if (isset($net_if[$nuuid]) && in_array($net_if[$nuuid], $all_ifs)) {
                    $ifs[] = $net_if[$nuuid];
                }
            }
            $method = (string)$bp->method == 'direct' ? 'direct' : 'proxy';
            $label = (string)$bp->description;
            if ($label === '') {
                $label = implode(' ', array_slice(array_merge($nets, $hosts, $domains), 0, 3));
            }
            $result[] = [
                'uuid' => $uuid,
                'method' => $method,
                'nets' => $nets,
                'hosts' => $hosts,
                'domains' => $domains,
                'names' => array_merge($hosts, $domains),
                'alias' => ($method == 'direct' && !empty($hosts)) ? self::aliasName($uuid) : null,
                'interfaces' => empty($selected) ? $all_ifs : array_values(array_unique($ifs)),
                'allow_direct' => (string)$bp->allow_direct == '1',
                'ports' => array_filter(explode(',', (string)$bp->ports)),
                'label' => $label,
            ];
        }
        return $result;
    }

    /** applied state (written by Apply once Squid accepted the configuration, read by the firewall hook) */
    const APPLIED = '/var/proxypolicies/applied.json';

    /**
     * Firewall rules wanted by the current settings, as data (registered by plugins.inc.d/proxypolicies.inc from the
     * applied snapshot, so that a filter reload started elsewhere never applies unapplied changes).
     * @return array list of ['kind' => rdr|filter|snat, 'prio' => int, 'rule' => array]; snat rules have no
     *   interface: the default gateway interface is resolved when the rules are loaded.
     */
    public function pfPlan()
    {
        $plan = [];
        if ((string)$this->general->enabled != '1') {
            return $plan;
        }
        $cfg = Config::getInstance()->object();
        if (empty($cfg->OPNsense->proxy) || (string)$cfg->OPNsense->proxy->general->enabled != '1') {
            return $plan;
        }
        $fwd = $cfg->OPNsense->proxy->forward;
        $transparent_ok = (string)$fwd->transparentMode == '1';
        // HTTPS intercept: by os-squid (SSL inspection on) or by this plugin (off + a CA): same test as the generator
        $sslbump_ok = (string)$fwd->sslbump == '1' || !empty((string)$fwd->sslcertificate);
        $http_port = !empty((string)$fwd->port) ? (string)$fwd->port : '3128';
        $https_port = !empty((string)$fwd->sslbumpport) ? (string)$fwd->sslbumpport : '3129';
        $endpoints = $this->explicitEndpoints();
        $bypasses = $this->bypassEntries();
        $wpad_port = (string)$this->general->wpad_port;
        $ref = 'ui/proxypolicies';
        $direct_targets = function ($bp) {
            $targets = [];
            if ($bp['method'] != 'direct') {
                return $targets;
            }
            foreach ($bp['nets'] as $net) {
                $targets[] = ['to' => $net, 'private' => self::isPrivate($net)];
            }
            if ($bp['alias'] !== null) {
                $targets[] = ['to' => $bp['alias'], 'private' => false];
            }
            return $targets;
        };

        foreach ($this->networks->network->iterateItems() as $uuid => $net) {
            if ((string)$net->enabled != '1') {
                continue;
            }
            $intf = (string)$net->interface;
            $mode = (string)$net->mode;
            $info = self::interfaceNet($intf);
            if ($info === null) {
                continue;
            }
            $redirected = ['80' => $http_port];
            if ($sslbump_ok) {
                $redirected['443'] = $https_port;
            }
            if (in_array($mode, ['transparent', 'both']) && $transparent_ok) {
                // "direct" bypass destinations first: not redirected to Squid
                foreach ($bypasses as $bp) {
                    if (!in_array($intf, $bp['interfaces'])) {
                        continue;
                    }
                    foreach ($direct_targets($bp) as $target) {
                        foreach (array_keys($redirected) as $to_port) {
                            $plan[] = ['kind' => 'rdr', 'prio' => 1, 'rule' => [
                                'interface' => $intf, 'nordr' => true, 'ipprotocol' => 'inet', 'protocol' => 'tcp',
                                'from' => $info['net'], 'to' => $target['to'], 'to_port' => (string)$to_port,
                                'descr' => "proxypolicies: bypass {$bp['label']}", '#ref' => $ref]];
                        }
                    }
                }
                foreach ($redirected as $to_port => $local_port) {
                    // 'pass' as a string: ForwardRule does `pass != 'rule'` and true == 'rule' in PHP
                    $plan[] = ['kind' => 'rdr', 'prio' => 2, 'rule' => [
                        'interface' => $intf, 'nordr' => false, 'pass' => 'pass', 'ipprotocol' => 'inet', 'protocol' => 'tcp',
                        'from' => $info['net'], 'to' => '(self)', 'to_not' => true, 'to_port' => (string)$to_port,
                        'target' => '127.0.0.1', 'localport' => $local_port, 'natreflection' => 'disable',
                        'descr' => "proxypolicies: transparent proxy TCP {$to_port}", '#ref' => $ref]];
                }
            }
            // anti-bypass: QUIC (UDP 80/443) and DNS over TLS (853) blocked, except to the firewall itself
            $blocks = [];
            if ((string)$net->block_quic == '1') {
                $blocks[] = ['udp', '80', 'QUIC'];
                $blocks[] = ['udp', '443', 'QUIC'];
            }
            if ((string)$net->block_dot == '1') {
                $blocks[] = ['tcp/udp', '853', 'DNS over TLS'];
            }
            foreach ($blocks as $b) {
                $plan[] = ['kind' => 'filter', 'prio' => 2, 'rule' => [
                    'type' => 'block', 'interface' => $intf, 'ipprotocol' => 'inet', 'protocol' => $b[0], 'direction' => 'in',
                    'from' => $info['net'], 'to' => '(self)', 'to_not' => true, 'to_port' => $b[1],
                    'descr' => "proxypolicies: block {$b[2]}", '#ref' => $ref]];
            }
            // explicit proxy (interface address or shared address); never a local service port
            $ep = $endpoints[$uuid] ?? null;
            if (in_array($mode, ['explicit', 'both']) && $ep !== null && !in_array($ep['port'], self::reservedPorts())) {
                $plan[] = ['kind' => 'filter', 'prio' => 2, 'rule' => [
                    'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'direction' => 'in',
                    'from' => $info['net'], 'to' => $ep['ip'], 'to_port' => (string)$ep['port'],
                    'descr' => 'proxypolicies: explicit proxy', '#ref' => $ref]];
            }
            // WPAD: the plugin's small web server (PAC file only, the web GUI stays closed)
            $w = Wpad::endpoint($this, $uuid);
            if ($w !== null && !in_array($wpad_port, self::reservedPorts())) {
                $plan[] = ['kind' => 'filter', 'prio' => 2, 'rule' => [
                    'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'direction' => 'in',
                    'from' => $info['net'], 'to' => $w['ip'], 'to_port' => $wpad_port,
                    'descr' => 'proxypolicies: WPAD (proxy auto-configuration file)', '#ref' => $ref]];
            }
            // "direct" bypass with "allow direct": pass (+ outbound NAT for public destinations)
            foreach ($bypasses as $bp) {
                if (!$bp['allow_direct'] || !in_array($intf, $bp['interfaces'])) {
                    continue;
                }
                foreach ($direct_targets($bp) as $target) {
                    foreach ($bp['ports'] as $port) {
                        $plan[] = ['kind' => 'filter', 'prio' => 2, 'rule' => [
                            'type' => 'pass', 'interface' => $intf, 'ipprotocol' => 'inet', 'protocol' => 'tcp',
                            'direction' => 'in', 'from' => $info['net'], 'to' => $target['to'],
                            'to_port' => str_replace('-', ':', $port),
                            'descr' => "proxypolicies: direct access to {$bp['label']}", '#ref' => $ref]];
                    }
                    if (!$target['private']) {
                        $plan[] = ['kind' => 'snat', 'prio' => 50, 'rule' => [
                            'ipprotocol' => 'inet', 'source' => ['network' => $info['net']],
                            'destination' => ['address' => $target['to']],
                            'descr' => "proxypolicies: NAT direct access to {$bp['label']}"]];
                    }
                }
            }
        }
        return $plan;
    }

    /**
     * Applied snapshot (array) or null when Apply never ran with this version.
     */
    public static function applied()
    {
        $data = is_readable(self::APPLIED) ? json_decode(file_get_contents(self::APPLIED), true) : null;
        return is_array($data) ? $data : null;
    }

    /**
     * Keep one firewall alias (type host) per "direct" bypass entry holding its exact host names.
     * @return array status, changed, messages
     */
    public static function syncAliases()
    {
        $result = ['status' => 'ok', 'changed' => false, 'messages' => []];
        $mdl = new ProxyPolicies();
        $wanted = [];
        if ((string)$mdl->general->enabled == '1') {
            foreach ($mdl->bypassEntries() as $bp) {
                if ($bp['alias'] !== null) {
                    $wanted[$bp['alias']] = [implode("\n", $bp['hosts']), $bp['label']];
                }
            }
        }
        $alias_mdl = new \OPNsense\Firewall\Alias();
        $existing = [];
        foreach ($alias_mdl->aliases->alias->iterateItems() as $uuid => $alias) {
            if (self::owned($alias->description)) {
                $existing[(string)$alias->name] = [$uuid, (string)$alias->content, (string)$alias->description];
            }
        }
        foreach ($existing as $name => $info) {
            if (!isset($wanted[$name])) {
                $alias_mdl->aliases->alias->del($info[0]);
                $result['changed'] = true;
            } elseif ($info[1] != $wanted[$name][0]
                || $info[2] !== self::pacText(self::PAC_TAG . " auto, bypass {$wanted[$name][1]}")) {
                $alias_mdl->aliases->alias->{$info[0]}->content = $wanted[$name][0];
                $alias_mdl->aliases->alias->{$info[0]}->description = self::pacText(self::PAC_TAG . " auto, bypass {$wanted[$name][1]}");
                $result['changed'] = true;
            }
        }
        foreach ($wanted as $name => $info) {
            if (!isset($existing[$name])) {
                $alias_mdl->aliases->alias->Add()->setNodes([
                    'enabled' => '1', 'name' => $name, 'type' => 'host', 'content' => $info[0],
                    'description' => self::pacText(self::PAC_TAG . " auto, bypass {$info[1]}")
                ]);
                $result['changed'] = true;
            }
        }
        if ($result['changed']) {
            self::saveModel($alias_mdl, $result);
        }
        return $result;
    }

    /**
     * PAC entries this plugin wants: proxies and matches by name, rules in order (references by name).
     */
    public static function pacWanted($mdl, array &$messages)
    {
        $want = ['proxy' => [], 'match' => [], 'rule' => []];
        if ((string)$mdl->general->enabled != '1' || (string)$mdl->general->manage_pac != '1') {
            return $want;
        }
        $endpoints = $mdl->explicitEndpoints();
        $nodates = ['date_from' => 'JAN', 'date_to' => 'DEC', 'weekday_from' => 'MON', 'weekday_to' => 'SUN'];
        $bypasses = $mdl->bypassEntries();
        $rule = function ($descr, array $matches, $proxy) {
            return ['enabled' => '1', 'description' => self::pacText(self::PAC_TAG . " auto, {$descr}"),
                'join_type' => 'and', 'match_type' => 'if', 'matches' => $matches, 'proxies' => [$proxy]];
        };
        foreach ($mdl->networks->network->iterateItems() as $nuuid => $net) {
            $ifname = (string)$net->interface;
            if ((string)$net->enabled != '1' || !in_array((string)$net->mode, ['explicit', 'both'])) {
                continue;
            }
            $info = self::interfaceNet($ifname);
            $ep = $endpoints[$nuuid] ?? null;
            if ($info === null || $ep === null) {
                $messages[] = "{$ifname}: no static IPv4 address or no usable explicit address, skipped in PAC";
                continue;
            }
            $want['proxy']['proxypolicies_direct'] = ['proxy_type' => 'DIRECT', 'url' => '',
                'description' => self::pacText(self::PAC_TAG . ' auto, no proxy')];
            // shared address with a DNS name: the name (Kerberos needs it), else the address
            $want['proxy']["proxypolicies_{$ifname}"] = ['proxy_type' => 'PROXY', 'url' => "{$ep['host']}:{$ep['port']}",
                'description' => self::pacText(self::PAC_TAG . " auto, explicit proxy of {$ifname}")];
            $want['match']["proxypolicies_{$ifname}_local"] = array_merge($nodates, ['match_type' => 'destination_in_net',
                'network' => $info['net'], 'hostname' => '', 'negate' => '0',
                'description' => self::pacText(self::PAC_TAG . " auto, destination in {$ifname} network")]);
            $want['match']["proxypolicies_{$ifname}_clients"] = array_merge($nodates, ['match_type' => 'my_ip_in_net',
                'network' => $info['net'], 'hostname' => '', 'negate' => '0',
                'description' => self::pacText(self::PAC_TAG . " auto, client in {$ifname} network")]);
            $want['rule'][] = $rule("{$ifname} local network direct", ["proxypolicies_{$ifname}_local"], 'proxypolicies_direct');
            // "direct" bypass destinations in scope of this network: DIRECT (before the proxy rule).
            // "via the proxy" entries are handled by Squid and keep using the proxy.
            foreach ($bypasses as $bp) {
                if ($bp['method'] != 'direct' || !in_array($ifname, $bp['interfaces'])) {
                    continue;
                }
                $targets = [];
                foreach ($bp['nets'] as $n) {
                    $targets[] = ['match_type' => 'destination_in_net', 'network' => $n, 'hostname' => '', 'text' => $n];
                }
                foreach ($bp['hosts'] as $h) {
                    $targets[] = ['match_type' => 'hostname_matches', 'network' => '', 'hostname' => $h, 'text' => $h];
                }
                foreach ($bp['domains'] as $d) {
                    $targets[] = ['match_type' => 'dns_domain_is', 'network' => '', 'hostname' => $d, 'text' => $d];
                }
                $short = substr(str_replace('-', '', $bp['uuid']), 0, 12);
                foreach ($targets as $i => $tgt) {
                    $text = $tgt['text'];
                    unset($tgt['text']);
                    $want['match']["proxypolicies_bp_{$short}_{$i}"] = array_merge($nodates, $tgt, ['negate' => '0',
                        'description' => self::pacText(self::PAC_TAG . " auto, bypass {$text}")]);
                    $want['rule'][] = $rule("{$ifname} bypass {$text}", ["proxypolicies_bp_{$short}_{$i}", "proxypolicies_{$ifname}_clients"],
                        'proxypolicies_direct');
                }
            }
            $want['rule'][] = $rule("{$ifname} clients use the explicit proxy", ["proxypolicies_{$ifname}_clients"], "proxypolicies_{$ifname}");
        }
        return $want;
    }

    /**
     * PAC entries owned by this plugin (description starting with "proxypolicies"), same shape as pacWanted, plus uuids.
     */
    private static function pacOwned($pac)
    {
        $have = ['proxy' => [], 'match' => [], 'rule' => []];
        $uuids = ['proxy' => [], 'match' => [], 'rule' => []];
        $names = [];
        foreach (['proxy' => ['proxy_type', 'url', 'description'],
                  'match' => ['date_from', 'date_to', 'weekday_from', 'weekday_to', 'match_type', 'network', 'hostname',
                      'negate', 'description']] as $type => $keys) {
            foreach ($pac->$type->iterateItems() as $uuid => $node) {
                if (!self::owned($node->description)) {
                    continue;
                }
                $fields = [];
                foreach ($keys as $k) {
                    $fields[$k] = (string)$node->$k;
                }
                $have[$type][(string)$node->name] = $fields;
                $uuids[$type][] = $uuid;
                $names[$uuid] = (string)$node->name;
            }
        }
        $refs = function ($csv) use ($names) {
            return array_map(function ($u) use ($names) {
                return $names[$u] ?? $u;
            }, array_values(array_filter(explode(',', $csv))));
        };
        foreach ($pac->rule->iterateItems() as $uuid => $node) {
            if (!self::owned($node->description)) {
                continue;
            }
            $have['rule'][] = ['enabled' => (string)$node->enabled, 'description' => (string)$node->description,
                'join_type' => (string)$node->join_type, 'match_type' => (string)$node->match_type,
                'matches' => $refs((string)$node->matches), 'proxies' => $refs((string)$node->proxies)];
            $uuids['rule'][] = $uuid;
        }
        return [$have, $uuids];
    }

    /**
     * Rewrite the os-squid PAC entries owned by this plugin (description starting with "proxypolicies"), only when they
     * differ from what the networks need (no config.xml write on an unchanged Apply). Entries created by hand are
     * left untouched.
     * @return array status, changed, messages
     */
    public static function syncPac()
    {
        $result = ['status' => 'ok', 'changed' => false, 'messages' => []];
        if (!class_exists('\OPNsense\Proxy\Proxy')) {
            $result['messages'][] = 'os-squid not installed, PAC not managed';
            return $result;
        }
        $mdl = new ProxyPolicies();
        $proxy = new \OPNsense\Proxy\Proxy();
        $pac = $proxy->pac;
        $want = self::pacWanted($mdl, $result['messages']);
        list($have, $uuids) = self::pacOwned($pac);
        ksort($want['proxy']);
        ksort($want['match']);
        ksort($have['proxy']);
        ksort($have['match']);
        if ($want == $have) {
            return $result;
        }
        $result['changed'] = true;

        // 1. drop our previous entries (rules first, they reference matches and proxies)
        foreach (['rule', 'match', 'proxy'] as $type) {
            foreach ($uuids[$type] as $uuid) {
                $pac->$type->del($uuid);
            }
        }
        // 2. recreate them. Rules reference proxies/matches through ModelRelationFields whose option lists are built
        // when the model is loaded, so proxies and matches are saved first, then the rules on a freshly loaded model.
        $ids = [];
        foreach (['proxy', 'match'] as $type) {
            foreach ($want[$type] as $name => $fields) {
                $node = $pac->$type->Add();
                $node->setNodes(array_merge(['name' => $name], $fields));
                $ids[$name] = $node->getAttribute('uuid');
            }
        }
        if (!self::saveModel($proxy, $result)) {
            return $result;
        }
        if (!empty($want['rule'])) {
            // ModelRelationField caches its option list per PHP process, so the proxies/matches created
            // above are unknown to the validator here. The uuids come from this function: skip validation.
            $proxy = new \OPNsense\Proxy\Proxy();
            foreach ($want['rule'] as $rule) {
                $map = function ($list) use ($ids) {
                    return implode(',', array_map(function ($n) use ($ids) {
                        return $ids[$n];
                    }, $list));
                };
                $rule['matches'] = $map($rule['matches']);
                $rule['proxies'] = $map($rule['proxies']);
                $proxy->pac->rule->Add()->setNodes($rule);
            }
            $proxy->serializeToConfig(false, true);
            Config::getInstance()->save();
        }
        return $result;
    }

    /**
     * Validate, serialize and write a model to config.xml; collect errors in $result.
     */
    private static function saveModel($model, &$result)
    {
        $errors = [];
        foreach ($model->performValidation() as $msg) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if (!empty($errors)) {
            $result['status'] = 'failed';
            $result['messages'] = array_merge($result['messages'], $errors);
            return false;
        }
        $model->serializeToConfig();
        Config::getInstance()->save();
        return true;
    }
}
