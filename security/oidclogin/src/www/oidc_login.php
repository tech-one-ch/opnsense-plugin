<?php

/*
 * OIDC Login: login entry point and callback of the OpenID Connect providers (see LoginFlow.php).
 * Not behind the GUI login: no guiconfig.inc / authgui.inc (including authgui.inc runs the password login).
 */

require_once('config.inc');
require_once('auth.inc');

(new \OPNsense\OIDCLogin\LoginFlow())->run();
