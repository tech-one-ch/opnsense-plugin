<?php

/*
 * OIDC Login: no key of the provider's JWKS matches the token (the keys may have been rotated: the JWKS is
 * fetched again once).
 */

namespace OPNsense\OIDCLogin;

class OIDCKeyException extends OIDCException
{
}
