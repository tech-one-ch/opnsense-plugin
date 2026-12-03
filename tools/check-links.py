#!/usr/bin/env python3
"""Check the relative links of every Markdown file of the repository (file exists, heading anchor exists).
External links (http, https, mailto) are not fetched. Exit code 1 when a link is broken.
Usage: tools/check-links.py
"""
import glob
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
LINK = re.compile(r'\[[^\]]*\]\(([^)\s]+)\)')


def anchors(path):
    out = set()
    for title in re.findall(r'^#+\s+(.*)$', open(path, encoding='utf-8').read(), re.M):
        slug = re.sub(r'[^\w\- ]', '', title.strip().lower()).replace(' ', '-')
        out.add(slug)
    return out


def main():
    broken = 0
    for md in sorted(glob.glob(os.path.join(ROOT, '**', '*.md'), recursive=True)):
        rel = os.path.relpath(md, ROOT)
        for target in LINK.findall(open(md, encoding='utf-8').read()):
            if target.startswith(('http://', 'https://', 'mailto:')):
                continue
            path, _, anchor = target.partition('#')
            dest = os.path.normpath(os.path.join(os.path.dirname(md), path)) if path else md
            if not os.path.exists(dest):
                print(f'{rel}: broken link {target}')
                broken += 1
            elif anchor and dest.endswith('.md') and anchor.lower() not in anchors(dest):
                print(f'{rel}: unknown anchor {target}')
                broken += 1
    print(f'{broken} broken link(s)')
    return 1 if broken else 0


if __name__ == '__main__':
    sys.exit(main())
