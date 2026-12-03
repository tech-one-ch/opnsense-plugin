#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: write the generated Squid files, check them with "squid -k parse", roll back on error.
 * Prints a JSON result. Called by configd ("proxypolicies apply"); does not reload Squid.
 */

require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');

try {
    $result = \OPNsense\ProxyPolicies\Generator::apply();
} catch (\Throwable $e) {
    $result = ['status' => 'failed', 'errors' => [$e->getMessage()], 'warnings' => [], 'changed' => false];
}
echo json_encode($result) . "\n";
