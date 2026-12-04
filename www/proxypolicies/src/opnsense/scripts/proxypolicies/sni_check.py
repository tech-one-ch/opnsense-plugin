#!/usr/local/bin/python3
"""
Proxy Policies: Squid external ACL helper "proxypolicies_sni" (transparent clients only).
Input lines: "<sni> <request host> <original destination address>"
  HTTPS (ssl_bump step 2): sni = announced name, request host = the IP of the fake CONNECT
  HTTP: sni = "-", request host = the Host header
The name (SNI, else Host) must resolve - system resolver = the firewall DNS, also used by the clients - to the address
the client really contacted. Answer OK / ERR; no name (or an IP equal to the destination) = OK.
Squid caches the answers (ttl=60). The OPNsense Squid build skips its own Host verification, hence this helper.
"""
import ipaddress
import socket
import sys
import urllib.parse


def resolves_to(name, address):
    try:
        infos = socket.getaddrinfo(name, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    return address in {info[4][0] for info in infos}


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def check(sni, host, local):
    address = local.strip('[]').rsplit(':', 1)[0] if local.count(':') == 1 else local.strip('[]')
    name = sni if sni not in ('-', '') else host
    name = name.strip('[]').rstrip('.').lower()
    if name in ('-', ''):
        return True
    if is_ip(name):
        return name == address
    return resolves_to(name, address)


for line in sys.stdin:
    parts = [urllib.parse.unquote(p) for p in line.split()]
    if len(parts) < 3:
        # Squid always sends the three fields ("-" when empty): anything else is refused
        answer = 'ERR message=bad_helper_input'
    else:
        answer = 'OK' if check(parts[0], parts[1], parts[2]) else 'ERR message=name_does_not_resolve_to_address'
    sys.stdout.write(answer + '\n')
    sys.stdout.flush()
