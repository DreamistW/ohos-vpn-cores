#!/usr/bin/env python3
"""Offline checks for the release evidence boundary."""
import json
import unittest
from unittest.mock import patch

import security_catalog as sc
from release_checks import check_catalog


def affected(name, path, fixed):
    return dict(package=dict(ecosystem='Go', name=name),
                ranges=[dict(type='SEMVER', events=[{'introduced': '0'}, {'fixed': fixed}])],
                ecosystem_specific=dict(imports=[dict(path=path)]))


class CatalogTest(unittest.TestCase):
    def setUp(self):
        self.profile = sc.load_profile()
        self.wg = self.profile['wireguard_module']
        modules = {**sc.protocol_modules(self.profile), 'golang/go': self.profile['go_version'],
                   'tailscale/libtailscale': self.profile['libtailscale_commit']}
        self.index = dict(schema=1, modules=[dict(module=k, version=v) for k, v in modules.items()])
        self.go = self.profile['go_version'].removeprefix('go')
        self.entry = affected('stdlib', 'encoding/json', self.go)
        self.pinned = {'id': 'GO-2026-6809', 'affected': []}
        self.report = dict(id='GO-2026-7038', aliases=['CVE-2026-97050'], affected=[self.entry],
                           database_specific=dict(review_status='REVIEWED'),
                           references=[dict(type='FIX', url='https://go.dev/cl/870225')])
        self.html = '<h3 id="ts-2026-019">Kubernetes operator fixed in Tailscale version 1.106.3'
        self.binary = b'\0encoding/json.Unmarshal\0'
        self.gh = []

    def fetch(self, url):
        if url == sc.TS:
            return self.html
        if url.startswith(sc.GH + '/'):
            if not self.gh:
                raise sc.HTTPError(url, 404, 'missing', {}, None)
            return json.dumps(self.gh[0])
        if url.startswith(sc.GH):
            return json.dumps([row for row in self.gh if row['vulnerabilities'][0]['package']['name'] != 'stdlib'])
        if url == sc.GO + 'index/modules.json':
            return json.dumps([dict(path=name, vulns=[dict(id=self.report['id'], modified='2026-12-01')])
                               for name in ['stdlib', 'toolchain', self.wg]])
        if url == sc.GO + 'ID/' + self.pinned['id'] + '.json':
            return json.dumps(self.pinned)
        if url != sc.GO + 'ID/' + self.report['id'] + '.json':
            return json.dumps({'id': url.split('/')[-1].removesuffix('.json'), 'affected': []})
        return json.dumps(self.report)

    def generate(self, goarch='arm64'):
        with patch.object(sc, 'fetch', self.fetch), patch.object(sc, 'review'):
            catalog = sc.synchronize(self.profile, self.index, self.binary, goarch)
        check_catalog(json.dumps(catalog).encode(), self.profile, sc.sha256(sc.MANIFEST.read_bytes()))
        return {g['id']: g for g in catalog['groups']}

    def test_historical_stdlib_association_is_not_a_rule(self):
        groups = self.generate()
        self.assertIn('CVE-2026-97050', groups['go-standard']['cves'])
        expected = sc.parse(sc.BASELINE.read_bytes())['groups'][0]
        expected['version'] = self.profile['tailscale_module']
        self.assertEqual(groups['tailscale'], expected)
        self.assertNotIn('wireguard', groups)

    def test_platform_and_package(self):
        imp = self.entry['ecosystem_specific']['imports'][0]
        for change in [dict(goos=['linux']), dict(goarch=['amd64']), dict(path='json')]:
            with patch.dict(imp, change):
                self.assertNotIn('CVE-2026-97050', self.generate()['go-standard']['cves'])
        with patch.dict(imp, dict(goarch=['amd64'])):
            self.assertIn('CVE-2026-97050', self.generate('amd64')['go-standard']['cves'])
            self.assertNotIn('CVE-2026-97050', self.generate('arm64')['go-standard']['cves'])

    def test_reintroduced_or_other_branch(self):
        self.entry = affected('stdlib', 'encoding/json', '1.27.5')
        events = self.entry['ranges'][0]['events']
        self.assertFalse(sc.fixed_at(self.entry, 'go1.28.0'))
        self.assertFalse(sc.fixed_at(self.entry, 'go1.27.4'))
        events.append({'introduced': '1.27.6'})
        self.assertFalse(sc.fixed_at(self.entry, 'go1.27.6'))
        self.assertTrue(sc.fixed_at(self.entry, 'go1.27.5'))

    def test_withdrawal_even_when_missing_from_index(self):
        self.pinned['withdrawn'] = '2026-12-01'
        with self.assertRaisesRegex(ValueError, 'withdrawn baseline'):
            self.generate()

    def test_only_relevant_intervals_block_baseline(self):
        entry = affected('stdlib', 'net/http', '1.26.10')
        self.pinned['affected'] = [entry, affected('golang.org/x/net', 'other', '99.0.0')]
        events = entry['ranges'][0]['events']
        events.append({'introduced': '99.0.0'})
        self.generate()
        events[-1] = {'introduced': self.go}
        with self.assertRaisesRegex(ValueError, 'baseline affected'):
            self.generate()
        entry['ecosystem_specific']['imports'][0]['goos'] = ['windows']
        self.generate()

    def test_exact_function_and_receiver(self):
        imp = self.entry['ecosystem_specific']['imports'][0]
        imp['symbols'] = ['Marshal', 'Decoder.Decode']
        for name in ['MarshalExtra', 'Unmarshal', '(*Other).Decode', 'Decoder.DecodeMore']:
            self.assertFalse(sc.linked(self.entry, b'\0encoding/json.' + name.encode() + b'\0'))
        self.assertNotIn('CVE-2026-97050', self.generate()['go-standard']['cves'])
        for name in ['Marshal', 'Decoder.Decode', '(*Decoder).Decode']:
            self.assertTrue(sc.linked(self.entry, self.binary + b'encoding/json.' + name.encode() + b'\0'))

    def test_fix_repository(self):
        ref = self.report['references'][0]
        ref['url'] = 'https://github.com/golang/net/commit/' + 'a' * 40
        self.assertNotIn('CVE-2026-97050', self.generate()['go-standard']['cves'])
        self.assertTrue(sc.trusted_fix(ref['url'], 'golang.org/x/net'))
        ref['url'] = 'https://github.com/golang/go/commit/' + 'a' * 40
        self.assertIn('CVE-2026-97050', self.generate()['go-standard']['cves'])

    def test_stale_inventory(self):
        self.index['modules'][0]['version'] = 'v1.0.0'
        with self.assertRaises(ValueError):
            self.generate()

    def test_missing_or_contradictory_evidence(self):
        for change in [dict(withdrawn='2026-12-01'), dict(references=[]),
                       dict(aliases=['CVE-2026-97050', 'GHSA-xxxx-xxxx-xxxx'])]:
            with patch.dict(self.report, change):
                self.assertNotIn('CVE-2026-97050', self.generate()['go-standard']['cves'])

    def test_direct_tailscale_source(self):
        self.report['affected'] = [affected('tailscale.com', 'tailscale.com/net/foo',
                                            self.profile['tailscale_module'][1:])]
        self.binary = b'\0tailscale.com/net/foo.Function\0'
        groups = self.generate()
        self.assertEqual(groups['tailscale-module']['sourceModule'], 'tailscale.com')
        self.assertEqual(groups['tailscale']['sourceModule'], 'stdlib')

    def test_go_alias_lookup(self):
        alias = 'GHSA-xxxx-xxxx-xxxx'
        self.report['aliases'].append(alias)
        item = dict(package=dict(ecosystem='go', name='stdlib'), first_patched_version=self.go,
                    vulnerable_version_range='< ' + self.go)
        self.gh = [dict(ghsa_id=alias, cve_id='CVE-2026-97050', type='reviewed',
                        summary='fixture', updated_at='2099-01-01', vulnerabilities=[item])]
        self.assertIn('CVE-2026-97050', self.generate()['go-standard']['cves'])

    def test_transient_failure_limit(self):
        with patch.object(sc, 'urlopen', side_effect=TimeoutError) as request, patch.object(sc.time, 'sleep'):
            with self.assertRaises(TimeoutError):
                sc.fetch(sc.TS)
            self.assertEqual(request.call_count, 3)

    def test_wireguard_requires_exact_fork_and_pseudo_version(self):
        tag = self.profile['wireguard_version'][1:]
        path = self.wg + '/device'
        self.binary = b'\0' + path.encode() + b'.Function\0'
        self.report['aliases'] = ['CVE-2099-9999', 'GHSA-xxxx-xxxx-xxxx']
        item = dict(package=dict(ecosystem='go', name=self.wg), first_patched_version=tag,
                    vulnerable_version_range='< ' + tag)
        self.gh = [dict(ghsa_id='GHSA-xxxx-xxxx-xxxx', cve_id='CVE-2099-9999', type='reviewed',
                        summary='fixture', updated_at='2099-01-01', vulnerabilities=[item])]
        self.report['affected'] = [affected(self.wg, path, tag)]
        self.assertEqual(self.generate()['wireguard']['cves'], ['CVE-2099-9999'])
        previous = '0.0.0-20250101000000-123456789abc'
        item.update(first_patched_version=previous, vulnerable_version_range='< ' + previous)
        self.report['affected'] = [affected(self.wg, path, previous)]
        self.assertIn('wireguard', self.generate())
        item['package']['name'] = 'golang.zx2c4.com/wireguard'
        self.assertNotIn('wireguard', self.generate())
        self.assertFalse(sc.fixed_at(affected(self.wg, path, tag[:-12] + 'aaaaaaaaaaaa'), 'v' + tag))
        self.assertFalse(sc.fixed_at(affected(self.wg, path, tag), 'v' + previous))


if __name__ == '__main__':
    unittest.main()
