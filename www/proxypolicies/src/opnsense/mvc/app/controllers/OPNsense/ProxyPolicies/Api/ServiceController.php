<?php

namespace OPNsense\ProxyPolicies\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\ProxyPolicies\Generator;
use OPNsense\ProxyPolicies\L10n;
use OPNsense\ProxyPolicies\OsSquid;
use OPNsense\ProxyPolicies\Wpad;
use OPNsense\ProxyPolicies\ProxyPolicies;

class ServiceController extends ApiControllerBase
{
    /**
     * Apply, in this order so that a refused configuration changes nothing:
     * 1. os-squid settings driven by the plugin (enable, transparent, SSL inspection off, CA, interfaces) + squid.conf;
     * 2. generate the plugin files and check the whole configuration ("squid -k parse"); on error everything of
     *    step 1 and 2 is restored and nothing is reloaded;
     * 3. PAC entries, bypass aliases, WPAD (DHCP option + web server), menu, applied snapshot (firewall rules);
     * 4. reload Squid (only when something changed) and the firewall rules.
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $result = ['status' => 'ok', 'warnings' => []];
        $backend = new Backend();
        $mdl = new ProxyPolicies();

        // settings of other pages (os-squid, Dnsmasq) are only written for users who also have those privileges
        $osq_todo = array_filter(OsSquid::diff($mdl), function ($r) {
            return !$r['ok'];
        });
        if (!empty($osq_todo) && !$this->mayUse('/api/proxy/settings/set')) {
            return ['status' => 'failed', 'message' => L10n::t('Not allowed: changing the Squid settings needs the privilege of the Squid Web Proxy page.')];
        }
        if (!$this->mayUse('/api/dnsmasq/settings/set') && Wpad::dhcpPending($mdl)) {
            return ['status' => 'failed', 'message' => L10n::t('Not allowed: publishing WPAD by DHCP needs the privilege of the Dnsmasq page.')];
        }
        list($osq_changed, $osq_errors, $osq_before) = OsSquid::enforce($mdl);
        $result['osquid'] = ['changed' => $osq_changed, 'errors' => $osq_errors];
        if (!empty($osq_errors)) {
            return ['status' => 'failed', 'message' => L10n::t('The Squid settings needed by the plugin could not be saved: nothing applied.')
                . "\n" . implode("\n", $osq_errors)];
        }
        // os-squid files (squid.conf, CA, wpad.dat): always regenerated so that Squid settings changed elsewhere are included
        $result['proxy_templates'] = trim($backend->configdRun('template reload OPNsense/Proxy'));

        // Squid must reload once the files changed, even when a later step of this Apply (or the Apply itself) stops
        // half-way: the flag stays until a reload succeeded, and the next Apply reloads although its files are unchanged
        $reload_owed = is_file(self::RELOAD_FLAG);
        @mkdir(dirname(self::RELOAD_FLAG), 0755, true);
        @touch(self::RELOAD_FLAG);
        $apply = json_decode(trim($backend->configdRun('proxypolicies apply')), true);
        if (!is_array($apply)) {
            $apply = ['status' => 'failed', 'errors' => ['configd action "proxypolicies apply" did not answer (restart configd)']];
        }
        $result['squid_check'] = $apply;
        if ($apply['status'] != 'ok') {
            // the plugin files were restored by the apply script; restore the os-squid settings too
            if ($osq_changed) {
                OsSquid::write($osq_before);
                $backend->configdRun('template reload OPNsense/Proxy');
            }
            if (isset($apply['changed']) && !$reload_owed) {
                // the apply script answered and restored the previous files: nothing to reload
                @unlink(self::RELOAD_FLAG);
            }
            $result['status'] = 'failed';
            $result['message'] = L10n::t('Squid refused the generated configuration: previous configuration kept, nothing applied.')
                . "\n" . implode("\n", $apply['errors'] ?? []);
            return $result;
        }
        if (!$osq_changed && empty($apply['changed']) && !$reload_owed) {
            @unlink(self::RELOAD_FLAG);
        }

        $pac = ['changed' => false];
        $aliases = ['changed' => false];
        try {
            $this->applyOther($backend, $result, $pac, $aliases);
        } catch (\Throwable $e) {
            // Squid and the firewall are still reloaded below with what was written
            $result['status'] = 'failed';
            $result['message'] = trim(($result['message'] ?? '') . "\n" . L10n::t('Apply stopped on an error: apply again.') . ' ' . $e->getMessage());
        }

        $squid_running = is_file('/var/run/squid/squid.pid');
        if (!$squid_running) {
            // Squid just enabled by the plugin (or stopped): start it
            $result['proxy'] = trim($backend->configdRun('proxy start'));
            @unlink(self::RELOAD_FLAG);
        } elseif ($osq_changed || !empty($apply['changed']) || !empty($pac['changed']) || $reload_owed) {
            // "proxy reload" = squid -k reconfigure, keeps running connections
            $result['proxy'] = trim($backend->configdRun('proxy reload'));
            if (stripos($result['proxy'], 'error') === false && stripos($result['proxy'], 'failed') === false) {
                @unlink(self::RELOAD_FLAG);
            }
        }
        $result['filter'] = trim($backend->configdRun('filter reload'));
        if (!empty($aliases['changed'])) {
            // resolve the host names of the bypass aliases now
            $backend->configdRun('filter refresh_aliases');
        }
        if (!empty($apply['download'])) {
            // a list was never downloaded (empty until then, e.g. a block list): download now, in the background
            $backend->configdRun('proxypolicies fetch', true);
            $result['download'] = 'started';
        }
        return $result;
    }

    /** a reload of Squid is still owed (see reconfigureAction) */
    const RELOAD_FLAG = '/var/proxypolicies/squid.reload';

    /**
     * Apply, after Squid accepted the generated files: PAC, firewall aliases, WPAD (DHCP option, web server), menu,
     * snapshot of the applied state.
     */
    private function applyOther($backend, array &$result, array &$pac, array &$aliases)
    {
        $mdl = new ProxyPolicies();
        $pac = ProxyPolicies::syncPac();
        $result['pac'] = $pac;
        if ($pac['status'] != 'ok') {
            $result['status'] = 'failed';
        }
        if (!empty($pac['changed'])) {
            // wpad.dat is written by the os-squid template
            $backend->configdRun('template reload OPNsense/Proxy');
        }
        $aliases = ProxyPolicies::syncAliases();
        $result['aliases'] = $aliases;
        if ($aliases['status'] != 'ok') {
            $result['status'] = 'failed';
        }
        if (!empty($aliases['changed'])) {
            $backend->configdRun('template reload OPNsense/Filter');
        }
        // WPAD: DHCP option 252 (dnsmasq) and the plugin's PAC web server
        list($dhcp_changed, $dhcp_errors, $dhcp_warnings) = Wpad::syncDhcp($mdl);
        $result['warnings'] = array_merge($result['warnings'], $dhcp_warnings);
        if (!empty($dhcp_errors)) {
            $result['status'] = 'failed';
            $result['message'] = implode("\n", $dhcp_errors);
        }
        if ($dhcp_changed) {
            $backend->configdRun('dnsmasq restart');
        }
        $wpad_changed = Wpad::writeServer($mdl);
        if (!is_file(Wpad::CONF)) {
            $backend->configdRun('proxypolicieswpad stop');
        } elseif ($wpad_changed || !Wpad::running()) {
            $result['wpad'] = trim($backend->configdRun('proxypolicieswpad restart'));
        }
        OsSquid::menu((string)$mdl->general->show_squid_menu == '1');

        // applied snapshot: the firewall hook only loads these rules (see plugins.inc.d/proxypolicies.inc)
        $gen = (new Generator())->build();
        // /var/proxypolicies must be readable by squid (grants of temporary access) and www (WPAD files); backup/ stays 0700
        @mkdir(dirname(ProxyPolicies::APPLIED), 0755, true);
        @chmod(dirname(ProxyPolicies::APPLIED), 0755);
        Generator::writeFile(ProxyPolicies::APPLIED, json_encode([
            'version' => (string)$mdl->getVersion(), 'time' => time(), 'pf' => $mdl->pfPlan(),
            'hash' => self::stateHash($mdl, $gen), 'keytab' => $gen['files']['keytab.stamp'] ?? '',
        ]));
    }

    private function mayUse($url)
    {
        return (new \OPNsense\Core\ACL())->isPageAccessible((string)$this->logged_in_user, $url);
    }

    /**
     * Everything Apply produces, as one hash: Squid files, firewall rules, PAC, os-squid settings, WPAD, menu.
     * "Pending changes" = this hash differs from the one stored by the last Apply.
     */
    private static function stateHash(ProxyPolicies $mdl, array $gen)
    {
        $files = $gen['files'];
        // the keytab stamp is compared on its own (applied.json "keytab"): a password change by the daily job is
        // applied and reloaded by the job itself and must not show as a pending change
        unset($files['keytab.stamp']);
        // the firewall's own addresses: refreshed and reloaded by the address change hook itself
        unset($files[Generator::SELF_FILE]);
        ksort($files);
        $msgs = [];
        return sha1(json_encode([
            $gen['conf'], $files, $mdl->pfPlan(), ProxyPolicies::pacWanted($mdl, $msgs),
            array_map(function ($r) {
                return [$r['field'], $r['wanted'], $r['ok']];
            }, OsSquid::diff($mdl)),
            Wpad::wanted($mdl), Wpad::serverConf($mdl), (string)$mdl->general->show_squid_menu,
        ]));
    }

    /**
     * os-squid settings driven by the plugin: current and wanted values (Settings > Squid engine).
     */
    public function osquidAction()
    {
        $rows = OsSquid::diff();
        $ok = true;
        foreach ($rows as $r) {
            $ok = $ok && $r['ok'];
        }
        $cas = [];
        foreach (OsSquid::authorities() as $ref => $descr) {
            $cas[] = ['ref' => $ref, 'name' => $descr];
        }
        return ['rows' => $rows, 'ok' => $ok, 'authorities' => $cas,
            'wpad' => ['running' => Wpad::running(), 'publications' => array_values(Wpad::wanted())]];
    }

    /**
     * Create the internal CA used by the transparent HTTPS intercept and select it in the plugin settings.
     */
    public function createCaAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        if (!$this->mayUse('/api/trust/ca/add')) {
            return ['status' => 'failed', 'message' => L10n::t('Not allowed: creating a certificate authority needs the privilege of System > Trust.')];
        }
        list($ref, $error) = OsSquid::createAuthority();
        if ($ref === null) {
            return ['status' => 'failed', 'message' => L10n::t('The certificate authority could not be created.') . "\n" . $error];
        }
        $mdl = new ProxyPolicies();
        $mdl->general->ca = $ref;
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        return ['status' => 'ok', 'ref' => $ref, 'message' => L10n::t('Certificate authority created and selected. Press Apply.')];
    }

    /**
     * Generated Squid snippet and domain files (read-only, for troubleshooting).
     */
    public function showAction()
    {
        $files = [];
        // Kerberos settings, block page and WPAD web server belong to the settings: full privilege only
        $full = $this->mayUse('/api/proxypolicies/settings/get');
        $settings = [basename(Generator::KRB5_CONF), basename(Generator::BLOCK_PAGE), basename(Wpad::CONF), 'keytab.stamp'];
        foreach (glob(Generator::LIST_DIR . '/*') ?: [] as $f) {
            if (!$full && in_array(basename($f), $settings, true)) {
                continue;
            }
            $content = is_readable($f) ? file_get_contents($f) : '';
            $files[] = ['file' => $f, 'entries' => substr_count($content, "\n"), 'content' => $content];
        }
        return [
            'file' => Generator::CONF,
            'content' => is_readable(Generator::CONF) ? file_get_contents(Generator::CONF) : '',
            'lists' => $files,
        ];
    }

    /**
     * Prerequisites in the os-squid settings for the networks managed here.
     * @return array of [id, level ok|warning|error, message, fix (bool)]
     */
    private function checks()
    {
        $cfg = Config::getInstance()->object();
        $mdl = new ProxyPolicies();
        $proxy = $cfg->OPNsense->proxy ?? null;
        $fwd = $proxy->forward ?? null;
        $checks = [];
        $add = function ($id, $level, $msg, $fix = false) use (&$checks) {
            $checks[] = ['id' => $id, 'level' => $level, 'message' => L10n::t($msg), 'fix' => $fix];
        };

        $has_int = false;
        $exp_ifs = [];
        $nets = 0;
        foreach ($mdl->networks->network->iterateItems() as $net) {
            if ((string)$net->enabled != '1') {
                continue;
            }
            $nets++;
            if (ProxyPolicies::interfaceNet((string)$net->interface) === null) {
                $checks[] = ['id' => 'net_ip', 'level' => 'error', 'fix' => false, 'message' => sprintf(
                    L10n::t('%s has no static IPv4 address: nothing is generated for it.'), (string)$net->interface)];
            }
            if (in_array((string)$net->mode, ['transparent', 'both'])) {
                $has_int = true;
                $ifname = (string)$net->interface;
                if (!empty($cfg->interfaces->$ifname) && trim((string)$cfg->interfaces->$ifname->ipaddrv6) !== '') {
                    // the redirects are IPv4 only: IPv6 web traffic would bypass the proxy
                    $checks[] = ['id' => 'ipv6', 'level' => 'warning', 'fix' => false, 'message' => sprintf(
                        L10n::t('%s has IPv6: transparent mode only redirects IPv4. Block IPv6 web traffic (TCP 80/443) from this network in the firewall rules, or clients bypass the proxy over IPv6.'),
                        $ifname)];
                }
            }
            if (in_array((string)$net->mode, ['explicit', 'both'])) {
                $exp_ifs[] = (string)$net->interface;
            }
        }
        if ((string)$mdl->general->enabled != '1') {
            $add('enabled', 'warning', 'The plugin is disabled (Settings > General): nothing is generated.');
        }
        // Active Directory
        $auth_nets = [];
        $endpoints = $mdl->explicitEndpoints();
        foreach ($mdl->networks->network->iterateItems() as $nuuid => $net) {
            if ((string)$net->enabled == '1' && (string)$net->auth == 'kerberos') {
                $auth_nets[] = (string)$net->interface;
                $ep = $endpoints[$nuuid] ?? null;
                if ($ep !== null && filter_var($ep['host'], FILTER_VALIDATE_IP)) {
                    $checks[] = ['id' => 'ad_name', 'level' => 'warning', 'fix' => false, 'message' => sprintf(
                        L10n::t('%s uses Active Directory but its proxy has no DNS name: Kerberos needs clients to use the proxy by name. Use a shared address with a DNS name (Objects > Explicit proxy addresses).'),
                        (string)$net->interface)];
                }
            }
        }
        if (!empty($auth_nets)) {
            if (trim((string)$mdl->auth->realm) === '') {
                $add('ad_realm', 'error', 'Active Directory: no realm (Settings > Active Directory). Explicit clients of the networks set to Active Directory are refused.');
            }
            if (!is_file(Generator::KEYTAB)) {
                $add('ad_keytab', 'error', 'Active Directory: no keytab (Settings > Active Directory: join the domain or upload a keytab). It is not part of config.xml backups: join or upload again after a reinstall. Explicit clients of the networks set to Active Directory are refused.');
            }
        }
        if ($proxy === null) {
            $add('squid', 'error', 'The os-squid plugin is not installed (System > Firmware > Plugins).');
            return $checks;
        }
        if ($nets == 0) {
            $add('networks', 'warning', 'No enabled network: add one in the Networks page or start the setup wizard.');
        }
        // os-squid settings driven by the plugin: differences are fixed by Apply
        foreach (OsSquid::diff($mdl) as $row) {
            if (!$row['ok']) {
                $checks[] = ['id' => 'osquid', 'level' => 'warning', 'fix' => false, 'message' => sprintf(
                    L10n::t('Squid setting "%s" will be set by Apply.'), $row['label'])];
            }
        }
        if ($has_int && trim((string)$mdl->general->ca) === '' && trim((string)($fwd->sslcertificate ?? '')) === '') {
            $add('ca', 'error', 'No certificate authority selected (Settings > General): transparent HTTPS is not redirected. Use "Create a CA" (it is only used to read the site name, never installed on clients).', true);
        }
        foreach (Wpad::manualConflicts($mdl) as $if) {
            $checks[] = ['id' => 'wpad', 'level' => 'warning', 'fix' => false, 'message' => sprintf(
                L10n::t('%s: a DHCP option 252 (WPAD) created by hand exists in Dnsmasq: delete it, the plugin publishes its own.'), $if)];
        }
        if (empty($checks)) {
            $add('ok', 'ok', 'All prerequisites are met.');
        }
        return $checks;
    }

    /**
     * Dashboard data: prerequisites, networks, counters, pending changes.
     */
    public function statusAction()
    {
        $mdl = new ProxyPolicies();
        $gen = (new Generator())->build();
        $ctx = $gen['ctx'] ?? Generator::context();
        $wpad = Wpad::wanted($mdl);
        $networks = [];
        foreach ($ctx['networks'] as $nuuid => $net) {
            $ep = $ctx['endpoints'][$nuuid] ?? null;
            $networks[] = [
                'uuid' => $nuuid, 'interface' => $net['if'], 'label' => $net['label'], 'cidr' => $net['cidr'] ?? '-',
                'enabled' => $net['enabled'], 'mode' => L10n::t([
                    'transparent' => 'Transparent only', 'explicit' => 'Explicit only', 'both' => 'Transparent and explicit'
                ][$net['mode']] ?? $net['mode']),
                'default' => L10n::t(['allow' => 'Allow', 'learn' => 'Allow and log (learning mode)'][$net['default']] ?? 'Deny'),
                'default_id' => $net['default'], 'auth' => $net['auth'], 'wpad' => isset($wpad[$net['if']]),
                'explicit' => $ep !== null ? "{$ep['host']}:{$ep['port']}" . ($ep['shared'] !== null ? " ({$ep['shared']})" : '') : '',
            ];
        }
        $count = function ($node) {
            $total = 0;
            $on = 0;
            foreach ($node->iterateItems() as $item) {
                $total++;
                if ((string)$item->enabled == '1') {
                    $on++;
                }
            }
            return ['total' => $total, 'enabled' => $on];
        };
        $applied = ProxyPolicies::applied();
        return [
            'checks' => $this->checks(),
            'networks' => $networks,
            'counts' => [
                'rules' => $count($mdl->rules->rule),
                'clients' => $count($mdl->clients->client),
                'domainlists' => $count($mdl->domainlists->domainlist),
                'bypasses' => $count($mdl->bypasses->bypass),
            ],
            // never applied with this version, or anything Apply produces differs from the last Apply
            'pending' => $applied === null || ($applied['hash'] ?? '') !== self::stateHash($mdl, $gen)
                || ($applied['keytab'] ?? '') !== ($gen['files']['keytab.stamp'] ?? ''),
            'applied' => $applied !== null ? date('Y-m-d H:i', (int)$applied['time']) : '',
            'warnings' => array_merge(array_map([L10n::class, 't'], $gen['warnings']), array_map(function ($e) {
                return sprintf(L10n::t('Alias entry ignored (only IP addresses and networks can be used): %s'), $e);
            }, $ctx['skipped'])),
            'tls' => $ctx['own_tls'] ? 'plugin' : ($ctx['osquid_tls'] ? 'os-squid' : 'none'),
        ];
    }

    /**
     * Raw decision log entries (oldest first), read through configd.
     */
    private function readLog($lines)
    {
        $rows = json_decode(trim((new Backend())->configdRun('proxypolicies log ' . (int)$lines)), true);
        return is_array($rows) ? $rows : [];
    }

    /**
     * Decision reference (as written in the log) -> readable label.
     */
    private function refLabels()
    {
        return \OPNsense\ProxyPolicies\LogReader::refLabels();
    }

    /**
     * Normalise one log row: host (SNI, else URL host), verdict, reference, label.
     */
    private static function logEntry(array $row, array $labels)
    {
        // one normalisation for every page (values come from clients: LogReader keeps plain characters only)
        return \OPNsense\ProxyPolicies\LogReader::entry($row, $labels);
    }

    /**
     * Log viewer: newest first, filters q (text in host/url/client/rule), client, verdict (allow|deny|learn).
     */
    public function logAction()
    {
        $limit = max(10, min(2000, (int)($this->request->get('limit') ?? 200)));
        $q = strtolower(trim((string)$this->request->get('q')));
        $client = trim((string)$this->request->get('client'));
        $verdict = (string)$this->request->get('verdict');
        $labels = $this->refLabels();
        $out = [];
        foreach (array_reverse($this->readLog(20000)) as $row) {
            $e = self::logEntry($row, $labels);
            if ($e['ref'] == 'tls') {
                // transparent HTTPS: the decision is the previous line (SNI known); this one is the data tunnel
                continue;
            }
            if ($client !== '' && $e['client'] !== $client) {
                continue;
            }
            if (in_array($verdict, ['allow', 'deny', 'learn']) && $e['verdict'] !== $verdict) {
                continue;
            }
            if ($q !== '' && strpos(strtolower($e['host'] . ' ' . $e['url'] . ' ' . $e['client'] . ' ' . $e['user'] . ' ' . $e['rule']), $q) === false) {
                continue;
            }
            $out[] = $e;
            if (count($out) >= $limit) {
                break;
            }
        }
        return ['rows' => $out];
    }

    /**
     * Learning mode: names seen on networks whose default action is "learn" (and allowed by that default).
     */
    public function learnedAction()
    {
        $labels = $this->refLabels();
        $ctx = Generator::context();
        $result = [];
        foreach ($this->readLog(50000) as $row) {
            $e = self::logEntry($row, $labels);
            if ($e['verdict'] != 'learn' || $e['host'] === '' || filter_var($e['host'], FILTER_VALIDATE_IP)) {
                continue;
            }
            $if = substr($e['ref'], 2);
            $key = $if . '|' . $e['host'];
            if (!isset($result[$key])) {
                $label = $if;
                foreach ($ctx['networks'] as $n) {
                    if ($n['if'] == $if) {
                        $label = $n['label'];
                    }
                }
                $result[$key] = ['network' => $label, 'host' => $e['host'], 'count' => 0, 'clients' => [], 'last' => ''];
            }
            $result[$key]['count']++;
            $result[$key]['last'] = $e['time'];
            if (!in_array($e['client'], $result[$key]['clients']) && count($result[$key]['clients']) < 5) {
                $result[$key]['clients'][] = $e['client'];
            }
        }
        $rows = array_values($result);
        usort($rows, function ($a, $b) {
            return $b['count'] <=> $a['count'];
        });
        return ['rows' => $rows];
    }

    /**
     * Dashboard statistics over the last log lines: totals, hits per decision, top refused names.
     */
    public function statsAction()
    {
        $labels = $this->refLabels();
        $rows = $this->readLog(20000);
        $hits = [];
        $denied = [];
        $totals = ['allow' => 0, 'deny' => 0, 'learn' => 0];
        $first = null;
        foreach ($rows as $row) {
            $e = self::logEntry($row, $labels);
            if ($e['ref'] == 'tls' && $e['verdict'] == 'allow') {
                continue;
            }
            $first = $first ?? $e['time'];
            if (isset($totals[$e['verdict']])) {
                $totals[$e['verdict']]++;
            }
            if ($e['ref'] !== '') {
                $hits[$e['ref']] = ($hits[$e['ref']] ?? 0) + 1;
            }
            if ($e['verdict'] == 'deny' && $e['host'] !== '') {
                $denied[$e['host']] = ($denied[$e['host']] ?? 0) + 1;
            }
        }
        arsort($denied);
        $top = [];
        foreach (array_slice($denied, 0, 10, true) as $host => $count) {
            $top[] = ['host' => $host, 'count' => $count];
        }
        $per_rule = [];
        $unused = [];
        foreach (Generator::context()['rules'] as $r) {
            $ref = 'r_' . substr(str_replace('-', '', $r['uuid']), 0, 12);
            $per_rule[] = ['ref' => $ref, 'label' => $labels[$ref], 'enabled' => $r['enabled'], 'hits' => $hits[$ref] ?? 0];
            if ($r['enabled'] && empty($hits[$ref])) {
                $unused[] = $labels[$ref];
            }
        }
        return ['since' => $first, 'lines' => count($rows), 'totals' => $totals, 'top_denied' => $top,
            'rules' => $per_rule, 'unused' => $unused];
    }

    /**
     * Policy tester: POST client (IPv4), url or host, mode (transparent|explicit).
     */
    public function testAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $ip = trim((string)$this->request->getPost('client'));
        $target = trim((string)$this->request->getPost('url'));
        $mode = (string)$this->request->getPost('mode') == 'explicit' ? 'explicit' : 'transparent';
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return ['status' => 'failed', 'message' => L10n::t('Enter the IPv4 address of a client.')];
        }
        $host = parse_url(strpos($target, '://') === false ? 'http://' . $target : $target, PHP_URL_HOST);
        if (empty($host)) {
            return ['status' => 'failed', 'message' => L10n::t('Enter a URL or a host name.')];
        }
        $host = strtolower(trim($host, '[]'));
        $user = strtolower(trim((string)$this->request->getPost('user')));
        if ($user !== '' && !preg_match('/^[a-z0-9._$-]{1,104}(@[a-z0-9.-]+)?$/', $user)) {
            return ['status' => 'failed', 'message' => L10n::t('Invalid user name (sAMAccountName, e.g. jdoe).')];
        }
        $res = Generator::simulate(Generator::context(), $ip, $host, $mode, $user);
        $res['status'] = 'ok';
        $res['host'] = $host;
        $res['label'] = $this->refLabels()[$res['ref']] ?? $res['ref'];
        return $res;
    }

    /**
     * Active Directory: keytab status (present, principals, date). The keytab itself is never returned.
     */
    public function keytabAction()
    {
        $res = ['present' => false, 'principals' => [], 'updated' => ''];
        if (is_file(Generator::KEYTAB)) {
            $res['present'] = true;
            $res['updated'] = date('Y-m-d H:i', filemtime(Generator::KEYTAB));
            $res['principals'] = Generator::keytabPrincipals();
        }
        return $res;
    }

    /**
     * Active Directory: store the service keytab sent by the GUI (POST keytab = base64 content). Written outside
     * config.xml (not in backups), mode 640 root:squid. Takes effect on Apply.
     */
    public function keytabUploadAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $data = base64_decode((string)$this->request->getPost('keytab'), true);
        // MIT/AD keytab: version 0x0502, small file
        if ($data === false || strlen($data) < 16 || strlen($data) > 65536 || substr($data, 0, 2) !== "\x05\x02") {
            return ['status' => 'failed', 'message' => L10n::t('This file is not a keytab (created by ktpass or ktutil).')];
        }
        $tmp = Generator::KEYTAB . '.new';
        // never readable by other users, not even for a moment
        $umask = umask(0077);
        $written = @file_put_contents($tmp, $data);
        umask($umask);
        if ($written === false) {
            return ['status' => 'failed', 'message' => L10n::t('Could not write the keytab.')];
        }
        chmod($tmp, 0640);
        @chgrp($tmp, 'squid');
        $principals = Generator::keytabPrincipals($tmp);
        if (empty($principals)) {
            @unlink($tmp);
            return ['status' => 'failed', 'message' => L10n::t('This file is not a keytab (created by ktpass or ktutil).')];
        }
        rename($tmp, Generator::KEYTAB);
        return ['status' => 'ok', 'principals' => $principals];
    }

    /**
     * Active Directory, computer account (msktutil): joined computer, its keytab principals, DNS names of the proxy.
     */
    public function adStatusAction()
    {
        $res = json_decode(trim((new Backend())->configdRun('proxypolicies adstatus')), true);
        return is_array($res) ? $res : ['status' => 'failed', 'message' => 'no answer from configd'];
    }

    /**
     * Active Directory: join the domain (POST user, password) or leave it (same, deletes the computer account).
     * The credentials go to the backend in a file readable by root only, deleted by the backend at once; they are
     * never stored, logged or passed on a command line.
     */
    public function adJoinAction()
    {
        return $this->adRun('adjoin');
    }

    public function adLeaveAction()
    {
        return $this->adRun('adleave');
    }

    private function adRun($action)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $user = trim((string)$this->request->getPost('user'));
        $password = (string)$this->request->getPost('password');
        if ($user === '' || $password === '') {
            return ['status' => 'failed', 'message' => L10n::t('Enter the user name and the password.')];
        }
        $dir = '/var/proxypolicies/adjoin';
        $umask = umask(0077);
        @mkdir($dir, 0700, true);
        // a request left behind by a crash holds a password: never keep one
        foreach (glob($dir . '/*.json') ?: [] as $old) {
            if (time() - (int)@filemtime($old) > 600) {
                @unlink($old);
            }
        }
        $file = $dir . '/' . bin2hex(random_bytes(12)) . '.json';
        $written = file_put_contents($file, json_encode(['user' => $user, 'password' => $password, 'fr' => L10n::isFrench()]));
        umask($umask);
        unset($password);
        if ($written === false) {
            return ['status' => 'failed', 'message' => 'cannot write the request'];
        }
        $res = json_decode(trim((new Backend())->configdpRun("proxypolicies {$action}", [$file], false, 300)), true);
        // the backend deletes the request; never leave it behind (configd error, timeout)
        @unlink($file);
        return is_array($res) ? $res : ['status' => 'failed', 'message' => 'no answer from configd'];
    }

    /**
     * Active Directory: test the saved settings and the keytab (ticket of the service, key version in AD) and,
     * when given, the membership of a user in a group (POST user, group).
     */
    public function kerberosTestAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return Generator::kerberosTest(trim((string)$this->request->getPost('user')), trim((string)$this->request->getPost('group')));
    }

    /**
     * Status of the downloaded domain lists.
     */
    public function listsAction()
    {
        $rows = [];
        foreach (Generator::context()['lists'] as $uuid => $list) {
            if ($list['url'] === '') {
                continue;
            }
            $f = Generator::REMOTE_DIR . "/{$uuid}.json";
            $st = is_readable($f) ? (json_decode(file_get_contents($f), true) ?: []) : [];
            $rows[] = [
                'name' => $list['name'], 'url' => $list['url'], 'enabled' => $list['enabled'],
                'refresh' => $list['refresh'], 'count' => $st['count'] ?? 0,
                'checked' => !empty($st['time']) ? date('Y-m-d H:i', (int)$st['time']) : '',
                'updated' => !empty($st['updated']) ? date('Y-m-d H:i', (int)$st['updated']) : '',
                'error' => $st['error'] ?? '',
            ];
        }
        return ['rows' => $rows];
    }

    /**
     * Download every list with a URL now (does not apply unsaved changes; Squid is reloaded when a file changed).
     */
    public function fetchAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $res = json_decode(trim((new Backend())->configdRun('proxypolicies fetch force')), true);
        return is_array($res) ? $res : ['status' => 'failed', 'message' => 'no answer from configd'];
    }
}
