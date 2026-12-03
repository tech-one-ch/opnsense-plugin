#!/usr/bin/env python3
"""Parity check (dev tool, not installed): the policy tester must give the decision Squid really takes.

For each case: ask the tester (POST service/test), send the real request from a client over SSH, read the decision
Squid logged (log/tail) and compare the reference (rule / check). Exit code 1 when a case differs.

  API=https://firewall/api API_KEY=... API_SECRET=... PROXY=http://proxy.example.lan:3128 \
  CLIENT_A="ssh root@client-a" CLIENT_B="ssh root@client-b" tests/parity.py tests/cases.example.txt

Case file, one per line: client_var client_ip mode url [ad_user]   (# = comment)
  mode explicit = through PROXY (env), with Kerberos when ad_user is set
  (the client must hold a ticket for that user in FILE:/tmp/krb5cc_parity:
   KRB5CCNAME=FILE:/tmp/krb5cc_parity kinit ... before, kdestroy after).
"""
import base64, json, os, shlex, subprocess, sys, time, urllib.parse, urllib.request, ssl

API = os.environ['API'].rstrip('/')  # e.g. https://firewall/api; API_KEY / API_SECRET: an API key of a GUI user
PROXY = os.environ.get('PROXY', '')  # explicit proxy, e.g. http://proxy.example.lan:3128
CTX = ssl._create_unverified_context()


def api(path, data=None):
    req = urllib.request.Request(f'{API}/proxypolicies/{path}', data=urllib.parse.urlencode(data).encode() if data else None)
    if os.environ.get('API_KEY'):
        token = base64.b64encode(f"{os.environ['API_KEY']}:{os.environ.get('API_SECRET', '')}".encode()).decode()
        req.add_header('Authorization', f'Basic {token}')
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
        return json.load(r)


def probe(client_cmd, mode, url, user):
    args = ['curl', '-s', '-o', '/dev/null', '-m', '8', '-k', '-w', '%{http_code}']
    if mode == 'explicit':
        args += ['-x', PROXY] + (['--proxy-negotiate', '-U', ':'] if user else [])
    else:
        args += ['--noproxy', '*']
    remote = ' '.join(shlex.quote(a) for a in args + [url])
    if user:
        remote = 'KRB5CCNAME=FILE:/tmp/krb5cc_parity ' + remote
    out = subprocess.run(shlex.split(client_cmd) + [remote], capture_output=True, text=True, timeout=40)
    return out.stdout.strip()


def logged(client_ip, host, since):
    for _ in range(10):
        rows = api('log/tail?offset=0&limit=200').get('rows', [])
        for r in rows:  # newest first
            if r['client'] == client_ip and r['host'] == host and r['ts'] >= since and r['ref'] not in ('', 'tls'):
                return r['verdict'], r['ref']
        time.sleep(1.5)
    return None, None


def main(path):
    bad = 0
    for line in open(path):
        line = line.split('#')[0].strip()
        if not line:
            continue
        var, ip, mode, url, *user = line.split()
        user = user[0] if user else ''
        t = api('service/test', {'client': ip, 'url': url, 'mode': mode, 'user': user})
        since = time.time() - 1
        code = probe(os.environ[var], mode, url, user)
        host = urllib.parse.urlparse(url).hostname
        v, ref = logged(ip, host, since)
        ok = ref == t.get('ref') or (t.get('verdict') in ('none', 'direct') and ref is None)
        bad += not ok
        print(f"{'OK ' if ok else 'BAD'} {ip} {mode:11} {url:45} tester={t.get('verdict')}:{t.get('ref')} squid={v}:{ref} http={code}")
    print('all cases match' if not bad else f'{bad} case(s) differ')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))
