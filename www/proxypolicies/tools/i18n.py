#!/usr/bin/env python3
"""Proxy Policies translations helper (dev tool, not installed).

  tools/i18n.py missing          list English strings without a French translation (exit code 1 if any)
  tools/i18n.py add FILE.json    merge {"English": "Français", ...} into L10nFr.php (sorted)
"""
import glob, json, os, re, sys

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'opnsense', 'mvc', 'app')
FR = os.path.join(APP, 'models/OPNsense/ProxyPolicies/L10nFr.php')


def strings():
    s = set()
    for f in glob.glob(os.path.join(APP, 'views/OPNsense/ProxyPolicies/*.volt')):
        s |= set(re.findall(r"lang\._\('((?:[^'\\]|\\.)*)'\)", open(f).read()))
    for f in glob.glob(os.path.join(APP, 'controllers/OPNsense/ProxyPolicies/forms/*.xml')):
        t = open(f).read()
        for x in re.findall(r"<(?:label|help)>(.*?)</(?:label|help)>", t, re.S):
            m = re.match(r"<!\[CDATA\[(.*)\]\]>$", x, re.S)
            s.add(m.group(1) if m else x)
    m = open(os.path.join(APP, 'models/OPNsense/ProxyPolicies/ProxyPolicies.xml')).read()
    s |= set(re.findall(r"<ValidationMessage>(.*?)</ValidationMessage>", m, re.S))
    for blk in re.findall(r"<OptionValues>(.*?)</OptionValues>", m, re.S):
        s |= set(re.findall(r">([^<>]+)</", blk))
    for f in glob.glob(os.path.join(APP, 'models/OPNsense/ProxyPolicies/*.php')) + \
            glob.glob(os.path.join(APP, 'controllers/OPNsense/ProxyPolicies/Api/*.php')) + \
            glob.glob(os.path.join(APP, '..', '..', 'scripts', 'proxypolicies', '*.php')):
        s |= set(re.findall(r"L10n::t\(\s*'((?:[^'\\]|\\.)*)'", open(f).read()))
    return {x.replace("\\'", "'").strip() for x in s if x.strip()}


def load():
    src = open(FR).read()
    pairs = re.findall(r"^\s*'((?:[^'\\]|\\.)*)' => '((?:[^'\\]|\\.)*)',$", src, re.M)
    un = lambda x: x.replace("\\'", "'").replace("\\\\", "\\")
    return {un(k): un(v) for k, v in pairs}


def save(d):
    q = lambda x: "'" + x.replace("\\", "\\\\").replace("'", "\\'") + "'"
    body = "\n".join(f"            {q(k)} => {q(v)}," for k, v in sorted(d.items()))
    src = open(FR).read()
    src = re.sub(r"return \[\n.*?\n        \];", lambda _: "return [\n" + body + "\n        ];", src, flags=re.S)
    open(FR, 'w').write(src)


if __name__ == '__main__':
    if sys.argv[1:2] == ['missing']:
        missing = sorted(strings() - set(load()))
        for x in missing:
            print(json.dumps(x, ensure_ascii=False))
        sys.exit(1 if missing else 0)
    elif sys.argv[1:2] == ['add']:
        d = load()
        d.update(json.load(open(sys.argv[2])))
        save(d)
        print(len(d), 'strings')
    else:
        print(__doc__)
