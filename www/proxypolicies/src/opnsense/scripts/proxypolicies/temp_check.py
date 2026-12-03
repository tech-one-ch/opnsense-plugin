#!/usr/local/bin/python3
"""
Proxy Policies: Squid external ACL helper "sacl_temp" (temporary access grants, no Apply needed).

Squid side (concurrency off: one request line in, one answer line out):
  external_acl_type sacl_temp ttl=10 negative_ttl=10 children-max=3 %>a %un %DST %ssl::>sni <this helper>
Input line: "<client ip> <user> <destination host> <sni>" ("-" when empty, values URL-escaped by Squid).
Answer: "OK" when a grant matches, else "ERR".

Grants: /var/proxypolicies/grants.json = [{"id", "who", "target", "expires" (epoch), "comment", "created"}], written by the
GUI (atomic rename). Re-read when its mtime changes. A grant matches when it is not expired AND
(who == client ip OR who == user name (part before "@", lower case)) AND
(target == "*" OR target matches the host: ".x.com" = x.com and its subdomains, "x.com" = exactly x.com).
Host = SNI when known, else the destination host; ":port", "[]" and a trailing dot removed.
The helper never exits on bad input (malformed line or file = ERR / no grants).

  temp_check.py --selftest   run the built-in tests
"""
import json
import os
import sys
import time
import urllib.parse

GRANTS = '/var/proxypolicies/grants.json'


class Grants:
    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.grants = []

    def load(self):
        """(Re)load the grants when the file changed; keep only well-formed entries."""
        try:
            st = os.stat(self.path)
            key = (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            self.mtime = None
            self.grants = []
            return self.grants
        if key == self.mtime:
            return self.grants
        grants = []
        try:
            with open(self.path, 'r', encoding='utf-8') as fh:
                data = json.load(fh)
            if isinstance(data, list):
                for g in data:
                    if not isinstance(g, dict):
                        continue
                    who = str(g.get('who', '')).strip().lower()
                    target = str(g.get('target', '')).strip().lower()
                    try:
                        expires = float(g.get('expires', 0))
                    except (TypeError, ValueError):
                        continue
                    if who and target:
                        grants.append((who, target, expires))
        except (OSError, ValueError, UnicodeError):
            # partial or broken file: no grant (fail closed); retried when the file changes
            grants = []
        self.mtime = key
        self.grants = grants
        return grants


def clean_host(value):
    """Host name from a destination host / SNI: no brackets, no port, no trailing dot, lower case."""
    host = (value or '').strip().lower()
    if host in ('', '-'):
        return ''
    if host.startswith('['):
        end = host.find(']')
        host = host[1:end] if end > 0 else host[1:]
    elif host.count(':') == 1:
        host = host.split(':', 1)[0]
    return host.rstrip('.')


def clean_user(value):
    user = (value or '').strip().lower()
    if user in ('', '-'):
        return ''
    if '\\' in user:
        # DOMAIN\user
        user = user.rsplit('\\', 1)[1]
    return user.split('@', 1)[0]


def target_matches(target, host):
    if target == '*':
        return True
    if not host:
        return False
    if target.startswith('.'):
        return host == target[1:] or host.endswith(target)
    return host == target


def check(fields, grants, now=None):
    """fields = [client, user, dsthost, sni] (already unquoted). True when a grant matches."""
    now = time.time() if now is None else now
    if len(fields) < 3:
        return False
    client = fields[0].strip().lower()
    user = clean_user(fields[1])
    sni = fields[3] if len(fields) > 3 else '-'
    host = clean_host(sni) or clean_host(fields[2])
    for who, target, expires in grants:
        if expires <= now:
            continue
        if who != client and (user == '' or who != user):
            continue
        if target_matches(target, host):
            return True
    return False


def answer(line, store):
    try:
        fields = [urllib.parse.unquote(p) for p in line.split()]
        return 'OK' if check(fields, store.load()) else 'ERR'
    except Exception:  # never crash: Squid would restart helpers and fail the requests
        return 'ERR'


def selftest():
    import tempfile
    now = time.time()
    fd, path = tempfile.mkstemp()
    os.close(fd)
    grants = [
        {'id': 'a', 'who': '192.168.10.10', 'target': '*', 'expires': now + 600},
        {'id': 'b', 'who': 'jdoe', 'target': '.example.com', 'expires': now + 600},
        {'id': 'c', 'who': '192.168.10.11', 'target': 'exact.org', 'expires': now + 600},
        {'id': 'd', 'who': '192.168.10.12', 'target': '*', 'expires': now - 1},
        {'id': 'e', 'who': 'zoe', 'target': 'xn--zrich-kva.ch', 'expires': now + 600},
        'garbage', {'who': 'x'}, {'who': 'y', 'target': '*', 'expires': 'soon'},
    ]
    with open(path, 'w') as fh:
        json.dump(grants, fh)
    store = Grants(path)
    cases = [
        ('192.168.10.10 - www.any.net -', 'OK'),
        ('192.168.10.10 - 1.2.3.4:443 www.any.net', 'OK'),
        ('192.168.10.99 - www.any.net -', 'ERR'),
        ('192.168.10.99 jdoe www.example.com -', 'OK'),
        ('192.168.10.99 JDoe@EXAMPLE.LAN example.com:443 -', 'OK'),
        ('192.168.10.99 jdoe%40EXAMPLE.LAN - www.example.com', 'OK'),
        ('192.168.10.99 EXAMPLE%5Cjdoe badexample.com -', 'ERR'),
        ('192.168.10.99 jdoe www.example.com.evil.net -', 'ERR'),
        ('192.168.10.99 jdoe www.example.com. -', 'OK'),
        ('192.168.10.11 - exact.org -', 'OK'),
        ('192.168.10.11 - www.exact.org -', 'ERR'),
        ('192.168.10.11 - 10.0.0.1 exact.org', 'OK'),
        ('192.168.10.11 - [2001:db8::1]:443 -', 'ERR'),
        ('192.168.10.12 - www.any.net -', 'ERR'),
        ('192.168.10.99 zoe xn--zrich-kva.ch -', 'OK'),
        ('192.168.10.99 - - -', 'ERR'),
        ('', 'ERR'),
        ('garbage', 'ERR'),
        ('%ZZ %%% \x00 \xff', 'ERR'),
        ('192.168.10.10', 'ERR'),
    ]
    failed = 0
    for line, expected in cases:
        got = answer(line, store)
        if got != expected:
            failed += 1
            print('FAIL %r: %s (expected %s)' % (line, got, expected))
    # file rewritten (mtime/size change) -> re-read
    time.sleep(0.01)
    with open(path, 'w') as fh:
        json.dump([{'who': '192.168.10.99', 'target': '*', 'expires': now + 600}], fh)
    if answer('192.168.10.99 - www.any.net -', store) != 'OK' or answer('192.168.10.10 - www.any.net -', store) != 'ERR':
        failed += 1
        print('FAIL reload after change')
    # broken file -> no grant, no crash
    with open(path, 'w') as fh:
        fh.write('[{"who": "192.168.10.99", "target"')
    if answer('192.168.10.99 - www.any.net -', store) != 'ERR':
        failed += 1
        print('FAIL broken file')
    os.unlink(path)
    if answer('192.168.10.99 - www.any.net -', store) != 'ERR':
        failed += 1
        print('FAIL missing file')
    print('selftest: %d cases, %d failed' % (len(cases) + 3, failed))
    return 1 if failed else 0


def main():
    if '--selftest' in sys.argv[1:]:
        sys.exit(selftest())
    path = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else GRANTS
    store = Grants(path)
    stdin = sys.stdin.buffer
    while True:
        try:
            raw = stdin.readline()
        except (OSError, ValueError):
            break
        if not raw:
            break
        line = raw.decode('utf-8', 'replace')
        sys.stdout.write(answer(line, store) + '\n')
        sys.stdout.flush()


if __name__ == '__main__':
    main()
