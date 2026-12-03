#!/usr/local/bin/php
<?php

/*
 * Proxy Policies: (re)write the generated menu overlay (French labels, hidden os-squid menu) from the saved settings.
 * Run by the package after install (the overlay is not a package file) and by Apply (OsSquid::menu).
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\ProxyPolicies\ProxyPolicies;
use OPNsense\ProxyPolicies\OsSquid;

$mdl = new ProxyPolicies();
echo OsSquid::menu((string)$mdl->general->show_squid_menu == '1') ? "menu updated\n" : "menu unchanged\n";
