#!/usr/bin/env python3
"""Extend reviewed release evidence, never infer exploitability from module presence."""
import argparse
import json
import os
import re
import sys
import time
from datetime import datetime
from http.client import IncompleteRead
from html import unescape
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from core_profile import PROJECT, MANIFEST, load_profile, protocol_modules, sha256
from release_checks import parse, require, unique

BASELINE = PROJECT / 'patches/security-baseline.json'
GO = 'https://vuln.go.dev/'
GH = 'https://api.github.com/advisories'
TS = 'https://tailscale.com/security-bulletins'
PLATFORM = re.compile(r'\b(windows|darwin|macos|ios|linux|android|freebsd|wasm|amd64|386|arm32)\b', re.I)


def fetch(url):
    headers = {'User-Agent': 'vpn-cores-security-catalog'}
    if url.startswith(GH) and os.environ.get('GH_TOKEN'):
        headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
    for attempt in range(3):
        try:
            request = Request(url, headers={'User-Agent': headers['User-Agent']})
            if 'Authorization' in headers:
                request.add_unredirected_header('Authorization', headers['Authorization'])
            with urlopen(request, timeout=30) as response:
                require(response.url.startswith('https://'), 'insecure redirect')
                return response.read().decode()
        except (URLError, TimeoutError, ConnectionError, IncompleteRead) as error:
            if attempt == 2 or (isinstance(error, HTTPError) and error.code not in (408, 429, 500, 502, 503, 504)):
                raise
            if isinstance(error, HTTPError):
                error.close()
            time.sleep(2 ** attempt)


def review(*items):
    print('REVIEW', *items, file=sys.stderr)


def version(tag):
    match = re.fullmatch(r'(?:go|v)?(\d+)\.(\d+)\.(\d+)', tag)
    return tuple(map(int, match.groups())) if match else None


def pseudo(tag):
    match = re.fullmatch(r'v?0\.0\.0-(\d{14})-([a-f0-9]{12})', tag)
    if match:
        try:
            return datetime.strptime(match[1], '%Y%m%d%H%M%S'), match[2]
        except ValueError:
            return None


def fixed_at(entry, tag):
    """Require a closed interval on this release line; reject ambiguous regressions."""
    current = version(tag)
    ranges = entry.get('ranges', [])
    if len(ranges) != 1 or ranges[0]['type'] != 'SEMVER' or entry.get('versions'):
        return None
    # Compare only within the exact fork, with independent GHSA confirmation below.
    if not current:
        events = ranges[0]['events']
        if len(events) == 2 and events[0] == {'introduced': '0'} and set(events[1]) == {'fixed'}:
            locked, patched = pseudo(tag), pseudo(events[1]['fixed'])
            if locked and patched and (locked[0] > patched[0] or locked == patched):
                return events[1]['fixed'].removeprefix('v')
        return None
    start = result = previous = None
    for event in ranges[0]['events']:
        if len(event) != 1:
            return None
        kind, value = next(iter(event.items()))
        if kind == 'introduced' and start is None:
            start = (0, 0, 0) if value == '0' else version(value.removesuffix('-0'))
            if not start or (previous and start < previous):
                return None
            if start > current:
                break
        elif kind == 'fixed' and start is not None:
            end = version(value)
            if not end or end <= start or end > current:
                return None
            result = end if end[:2] == current[:2] else None
            previous, start = end, None
        else:
            return None
    return result if start is None or start > current else None


def affected_now(entry, tag):
    """Only a positive interval match invalidates a reviewed fix."""
    current = version(tag)
    if not current:
        return False
    if any(version(v) == current for v in entry.get('versions', [])):
        return True
    for span in entry.get('ranges', []):
        if span['type'] != 'SEMVER':
            continue
        start = None
        for event in span['events']:
            if len(event) != 1:
                break
            kind, value = next(iter(event.items()))
            if kind == 'introduced':
                start = (0, 0, 0) if value == '0' else version(value.removesuffix('-0'))
            elif kind in ('fixed', 'last_affected', 'limit'):
                end = version(value)
                if start and end and start <= current and (current < end or (kind == 'last_affected' and current == end)):
                    return True
                start = None
            else:
                break
        else:
            if start and start <= current:
                return True
    return False


def trusted_fix(url, name):
    if re.fullmatch(r'https://go\.dev/cl/[0-9]+', url):
        return True
    repo = {'stdlib': 'golang/go', 'toolchain': 'golang/go', 'tailscale.com': 'tailscale/tailscale',
            'github.com/tailscale/libtailscale': 'tailscale/libtailscale',
            'github.com/tailscale/wireguard-go': 'tailscale/wireguard-go'}.get(name)
    if name.startswith('golang.org/x/'):
        repo = 'golang/' + name.split('/')[-1]
    return bool(repo and re.fullmatch(r'https://github\.com/' + re.escape(repo) + r'/commit/[a-f0-9]{40}', url))


def applicable(imp, goarch='arm64'):
    return ((not imp.get('goos') or 'openharmony' in imp['goos']) and
            (not imp.get('goarch') or goarch in imp['goarch']))


def linked(entry, binary, goarch='arm64'):
    for imp in entry.get('ecosystem_specific', {}).get('imports', []):
        if not applicable(imp, goarch):
            continue
        prefix = b'\0' + imp['path'].encode() + b'.'
        symbols = set(imp.get('symbols', []))
        if not symbols and prefix in binary:
            return True
        for symbol in tuple(symbols):
            method = re.fullmatch(r'(\w+)\.(\w+)', symbol)
            if method:
                symbols.add(f'(*{method[1]}).{method[2]}')
        if symbols:
            names = {symbol.encode() for symbol in symbols}
            for match in re.finditer(re.escape(prefix) + rb'([^\0]+)(?=\0)', binary):
                if match[1] in names:
                    return True
    return False


def github(modules):
    records = {}
    names = sorted(modules)
    for i in range(0, len(names), 10):
        packages = ','.join(names[i:i+10])
        for page in range(1, 101):
            rows = json.loads(fetch(f'{GH}?ecosystem=go&affects={packages}&per_page=100&page={page}'))
            require(isinstance(rows, list), 'invalid GitHub response')
            for row in rows:
                if row['type'] == 'reviewed' and not row.get('withdrawn_at'):
                    records[row['ghsa_id']] = row
            if len(rows) < 100:
                break
        else:
            raise ValueError('incomplete GitHub advisory inventory')
    return records


def corroborated(row, module, cve, fixed):
    patched = fixed if isinstance(fixed, str) else '.'.join(map(str, fixed))
    return (row['type'] == 'reviewed' and not row.get('withdrawn_at') and
            row.get('cve_id') == cve and not PLATFORM.search(row['summary']) and any(
        item['package']['ecosystem'].lower() == 'go' and item['package']['name'] == module and
        (item.get('first_patched_version') or '').removeprefix('v') == patched and
        item.get('vulnerable_version_range') in ('< ' + patched, '< v' + patched)
        for item in row['vulnerabilities']))


def bulletins(group, html):
    parts = re.split(r'<h3\s+id="(ts-\d{4}-\d{3})"', html, flags=re.I)
    require(len(parts) > 1, 'unrecognized security bulletin page')
    for key, body in zip(parts[1::2], parts[2::2]):
        key = key.upper()
        if key <= 'TS-2026-013':  # Reviewed through this bulletin.
            continue
        text = ' '.join(unescape(re.sub('<[^>]+>', ' ', body.split('</article>')[0])).split())
        fixes = set(re.findall(r'fixed in Tailscale version (\d+\.\d+\.\d+)\b', text, re.I))
        # Narrow positive assertion only. Feature-specific prose needs human review.
        if (len(fixes) == 1 and re.search(r'Who was affected\? All Tailscale clients on all platforms\.', text)
                and not PLATFORM.search(text) and not re.search(
                    r'\b(SSH|Serve|Kubernetes|operator|libtailscale|only|except|unless|if)\b', text, re.I)):
            fixed = version(fixes.pop())
            current = version(group['version'])
            if current and fixed[:2] == current[:2] and fixed <= current:
                group['advisories'].append(key)
                continue
        review(key, TS + '#' + key.lower())


def synchronize(profile, index, binary, goarch='arm64'):
    require(index['schema'] == 1, 'unknown linked inventory')
    modules = unique((m['module'], m['version']) for m in index['modules'])
    for name, tag in {**protocol_modules(profile), 'golang/go': profile['go_version'],
                      'tailscale/libtailscale': profile['libtailscale_commit']}.items():
        require(modules.get(name) == tag, 'missing or stale component: ' + name)
    del modules['golang/go'], modules['tailscale/libtailscale']
    for name, tag in modules.items():
        require(profile['modules'].get(name) == tag and re.fullmatch(r'[\w./~-]+', name),
                'unlocked module: ' + name)
    catalog = parse(BASELINE.read_bytes())
    catalog['coreManifestSha256'] = sha256(MANIFEST.read_bytes())
    groups = {g['id']: g for g in catalog['groups']}
    versions = {'tailscale': profile['tailscale_module'], 'libtailscale': profile['libtailscale_commit'][:7]}
    for group in groups.values():
        tag = versions.get(group['id']) or (profile['go_version'] if group['id'].startswith('go-')
                                            else profile['modules'][group['name']])
        if group['id'] != 'libtailscale':
            require(version(tag) and version(tag) >= version(group['version']), 'baseline downgrade: ' + tag)
        elif tag != group['version']:
            raise ValueError('review libtailscale commit ancestry before updating baseline')
        group['version'] = tag
    bulletins(groups['tailscale'], fetch(TS))
    gh = github(modules)
    targets = {**modules, 'stdlib': profile['go_version'], 'toolchain': profile['go_version']}
    inventory = json.loads(fetch(GO + 'index/modules.json'))
    require({'stdlib', 'toolchain'} <= {m['path'] for m in inventory}, 'incomplete Go inventory')
    # The reviewed snapshot covers reports before GO-2026-6859. Include late edits as well.
    # Withdrawn reports can disappear from the module index. Recheck each pinned ID directly.
    baseline = {}
    for group in groups.values():
        for cve in group['cves']:
            key = catalog['references'][cve]['report']
            source = group['sourceModule']
            baseline.setdefault(key, {})[source] = (profile['go_version'] if source in ('stdlib', 'toolchain')
                                                     else profile['modules'][source])
    candidates = {v['id'] for m in inventory if m['path'] in targets for v in m['vulns']
                  if v['modified'] >= '2026-11-11' or v['id'] > 'GO-2026-6859'}
    seen = set()
    for key in sorted(candidates | baseline.keys()):
        require(re.fullmatch(r'GO-\d{4}-\d{4,}', key), 'invalid Go ID')
        report = json.loads(fetch(GO + 'ID/' + key + '.json'))
        require(report['id'] == key, 'report ID mismatch')
        if key in baseline:
            require(not report.get('withdrawn'), 'withdrawn baseline: ' + key)
            for entry in report.get('affected', []):
                package = entry['package']
                tag = baseline[key].get(package['name'])
                imports = entry.get('ecosystem_specific', {}).get('imports', [])
                if tag and package['ecosystem'] == 'Go' and (not imports or any(applicable(imp, goarch) for imp in imports)):
                    require(not affected_now(entry, tag), f'baseline affected: {key} {package["name"]} {tag}')
            if key not in candidates:
                continue
        aliases = report.get('aliases', [])
        cves = [a for a in aliases if re.fullmatch(r'CVE-\d{4}-\d{4,}', a)]
        urls = [r['url'] for r in report.get('references', []) if r['type'] == 'FIX']
        if (report.get('withdrawn') or report.get('database_specific', {}).get('review_status') != 'REVIEWED'
                or len(cves) != 1 or not urls or PLATFORM.search(report.get('summary', '') + ' ' + report.get('details', ''))):
            review(key)
            continue
        cve = cves[0]
        if cve == 'CVE-2026-56857':
            continue
        for entry in report['affected']:
            package = entry['package']
            name = package['name']
            if package['ecosystem'] != 'Go' or name not in targets:
                continue
            fixed = fixed_at(entry, targets[name])
            fixes = [url for url in urls if trusted_fix(url, name)]
            if not fixes or not fixed or not linked(entry, binary, goarch):
                review(key, name)
                continue
            related = {a for a in aliases if a.startswith('GHSA-')} | {
                a for a, row in gh.items() if row.get('cve_id') == cve and
                any(v['package']['name'] == name for v in row['vulnerabilities'])}
            # The Go index also covers stdlib/toolchain, absent from go version -m.
            for alias in sorted(related - gh.keys()):
                if re.fullmatch(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', alias):
                    try:
                        row = json.loads(fetch(GH + '/' + alias))
                    except HTTPError as error:
                        if error.code != 404:
                            raise
                        error.close()
                    else:
                        require(row['ghsa_id'] == alias, 'GitHub advisory ID mismatch')
                        gh[alias] = row
            if isinstance(fixed, str) and (name != profile['wireguard_module'] or not related):
                review(key, name, 'unconfirmed pseudo-version')
                continue
            if any(a not in gh or not corroborated(gh[a], name, cve, fixed) for a in related):
                review(key, name, 'GHSA mismatch')
                continue
            existing = catalog['references'].get(cve)
            if existing and (existing['report'] != key or not all(trusted_fix(url, name) for url in existing['fixes'])):
                review(key, cve, 'conflicting reference')
                continue
            group = next((g for g in groups.values() if g['sourceModule'] == name and g['id'] != 'tailscale'), None)
            if group is None:
                if name == profile['wireguard_module']:
                    gid, label = 'wireguard', 'WireGuard'
                elif name == 'tailscale.com':
                    gid, label = 'tailscale-module', name
                elif re.fullmatch(r'golang.org/x/[a-z0-9]+', name):
                    gid, label = 'x-' + name.split('/')[-1], name
                else:
                    review(key, name, 'requires reviewed group')
                    continue
                group = dict(id=gid, name=label, version=targets[name], sourceModule=name, cves=[], advisories=[])
                groups[gid] = group
                catalog['groups'].append(group)
            ref = catalog['references'].setdefault(cve, dict(report=key, url='https://pkg.go.dev/vuln/' + key,
                                                             affectedModules=[], fixes=fixes))
            if name not in ref['affectedModules']:
                ref['affectedModules'].append(name)
            if cve not in group['cves']:
                group['cves'].append(cve)
            seen.update(related)
    for key in sorted(gh.keys() - seen):
        if gh[key]['updated_at'] >= '2026-11-11':
            review(key, 'no confirmed Go fix in a supported group')
    return catalog


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--dist', type=Path, default=None)
    parser.add_argument('--goarch', choices=('arm64', 'amd64'), default='arm64')
    args = parser.parse_args()
    dist = args.dist if args.dist is not None else PROJECT / 'dist'
    catalog = synchronize(load_profile(), parse((dist / 'third_party_licenses/index.json').read_bytes()),
                          (dist / 'libvpncore.so').read_bytes(), args.goarch)
    args.output.write_bytes((json.dumps(catalog, ensure_ascii=False, indent=2) + '\n').encode())
    print('SECURITY_CATALOG PASS references=' + str(len(catalog['references'])))


if __name__ == '__main__':
    main()
