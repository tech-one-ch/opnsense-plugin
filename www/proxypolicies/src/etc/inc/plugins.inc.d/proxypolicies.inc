<?php

/*
 * Proxy Policies (proxypolicies): firewall rules, WPAD web server service, cron jobs.
 * The firewall rules are computed by ProxyPolicies::pfPlan() at Apply time (once Squid accepted the new configuration) and
 * stored in /var/proxypolicies/applied.json: a filter reload started elsewhere (interface change, alias refresh...) loads
 * the APPLIED rules, never half of unapplied changes. Without a snapshot (first start of 3.0) the live settings are used.
 * Rules: "no rdr" for direct bypass destinations, rdr TCP 80/443 to the intercept ports (transparent), pass to the
 * explicit proxy address, block QUIC / DNS over TLS, pass to the WPAD server, pass + outbound NAT for "allow direct".
 * Sources are always the interface's own network.
 * Every hook catches its own errors (logged): a problem in this plugin, or a core function that changed with an
 * OPNsense update, must never stop a filter reload, the boot or an address change for the whole firewall.
 */

function proxypolicies_log_error($where, $e)
{
    syslog(LOG_ERR, "proxypolicies: {$where}: " . $e->getMessage());
}

function proxypolicies_firewall($fw)
{
    try {
        if (!class_exists('\OPNsense\ProxyPolicies\ProxyPolicies')) {
            return;
        }
        $applied = \OPNsense\ProxyPolicies\ProxyPolicies::applied();
        $plan = $applied !== null ? ($applied['pf'] ?? []) : (new \OPNsense\ProxyPolicies\ProxyPolicies())->pfPlan();
    } catch (\Throwable $e) {
        proxypolicies_log_error('firewall rules not loaded', $e);
        return;
    }
    $nat_if = null;
    foreach ($plan as $entry) {
        try {
            proxypolicies_firewall_entry($fw, $entry, $nat_if);
        } catch (\Throwable $e) {
            proxypolicies_log_error('firewall rule skipped', $e);
        }
    }
}

function proxypolicies_firewall_entry($fw, $entry, &$nat_if)
{
    $rule = $entry['rule'] ?? [];
    $prio = (int)($entry['prio'] ?? 2);
    switch ($entry['kind'] ?? '') {
        case 'rdr':
            $fw->registerDestinationNatRule($prio, $rule);
            break;
        case 'filter':
            $fw->registerFilterRule($prio, $rule);
            break;
        case 'snat':
            if ($nat_if === null) {
                $gw = (new \OPNsense\Routing\Gateways())->getDefaultGW();
                $nat_if = !empty($gw['interface']) ? $gw['interface'] : '';
            }
            if ($nat_if !== '') {
                $fw->registerSourceNatRule($prio, array_merge($rule, ['interface' => $nat_if]));
            }
            break;
    }
}

/**
 * WPAD web server, listed in the services (start / stop / restart) when the plugin configured it.
 */
function proxypolicies_services()
{
    $services = [];
    if (is_file('/usr/local/etc/squid/proxypolicies/wpad-lighttpd.conf')) {
        $services[] = [
            'name' => 'proxypolicies-wpad',
            'description' => 'Proxy Policies WPAD web server',
            'configd' => [
                'start' => ['proxypolicieswpad start'],
                'stop' => ['proxypolicieswpad stop'],
                'restart' => ['proxypolicieswpad restart'],
            ],
            'pidfile' => '/var/run/proxypolicies-wpad.pid',
        ];
    }
    return $services;
}

/**
 * Start the WPAD web server at boot (when configured). When an interface address changes (DHCP, PPPoE, IPv6: one "newwanip" event for both),
 * refresh the list of the firewall's own addresses that the proxy refuses as destination.
 */
function proxypolicies_configure()
{
    return [
        'bootup' => ['proxypolicies_configure_do'],
        'newwanip' => ['proxypolicies_newwanip'],
    ];
}

function proxypolicies_newwanip($verbose = false)
{
    try {
        if (class_exists('\OPNsense\ProxyPolicies\Generator') && \OPNsense\ProxyPolicies\Generator::refreshSelfFile()) {
            // plain exec: no dependency on the legacy shell helpers of the core (mwexec was removed in 26.7.10)
            exec('/usr/local/sbin/configctl proxy reload > /dev/null 2>&1');
        }
    } catch (\Throwable $e) {
        proxypolicies_log_error('address change', $e);
    }
}

function proxypolicies_configure_do($verbose = false)
{
    try {
        if (is_file('/usr/local/etc/squid/proxypolicies/wpad-lighttpd.conf')) {
            exec('/usr/local/opnsense/scripts/proxypolicies/wpad.sh start > /dev/null 2>&1');
        }
    } catch (\Throwable $e) {
        proxypolicies_log_error('WPAD web server start', $e);
    }
}

/**
 * Hourly download of the domain lists that have a URL (each list has its own interval; nothing to do when disabled).
 */
function proxypolicies_cron()
{
    $jobs = [];
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl proxypolicies fetch', '17'];
    // expired temporary access grants (the helper already ignores them): keep the list short
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl proxypolicies temp purge', '23'];
    // joined computer: change its password when due (msktutil auto-update: every 30 days, checked daily)
    $jobs[]['autocron'] = ['/usr/local/sbin/configctl proxypolicies adrotate', '41', '4'];
    return $jobs;
}
