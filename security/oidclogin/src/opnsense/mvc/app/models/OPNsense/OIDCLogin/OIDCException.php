<?php

/*
 * OIDC Login: login failure.
 */

namespace OPNsense\OIDCLogin;

/**
 * Login failure. The message is written to the audit log; the user only sees the category:
 * "error" (technical problem: configuration, provider, network), "denied" (the user is not allowed),
 * "expired" (login request unknown or too old: start again).
 */
class OIDCException extends \Exception
{
    public $category;

    public function __construct($message, $category = 'error')
    {
        parent::__construct($message);
        $this->category = $category;
    }
}
