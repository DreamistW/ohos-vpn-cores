"""Release ABI, linked module and notice checks shared with the consumer contract."""
import hashlib
import json
import re
import struct

from core_profile import TARGETS

LIB, HEADER = 'libvpncore.so', 'libvpncore.h'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate key: ' + key)
        result[key] = value
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def check_abi(data, header, abi='arm64-v8a'):
    """核对 ABI v1 的完整声明和目标架构动态符号表，不能用字符串命中替代导出。"""
    spec = TARGETS[abi]
    declarations = sorted(re.findall(rb'^extern .*? (?:Go|Tsnet)\w+\(.*?\);', header, re.M))
    require(digest(b'\n'.join(declarations)) == 'fa74a4926cd98d6f9e092ed5a89b99958edc9342511900471089155582dda839'
            and b'typedef void (*ohos_product_callback)(uint64_t token);' in header
            and b'typedef uint64_t (*go_probe_callback)(uint64_t, uint64_t);' in header, 'unexpected ABI v1 header')
    require(data[:7] == b'\x7fELF\x02\x01\x01'
            and struct.unpack_from('<H', data, 16)[0] == 3
            and struct.unpack_from('<H', data, 18)[0] == spec['elf_machine'],
            f'expected {spec["elf_label"]} shared ELF')
    offset, = struct.unpack_from('<Q', data, 40)
    size, count = struct.unpack_from('<HH', data, 58)
    require(size == 64 and offset + count * size <= len(data), 'invalid ELF sections')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * size) for i in range(count)]
    symbols, = [s for s in sections if s[1] == 11]
    strings = sections[symbols[6]]
    require(strings[1] == 3 and symbols[9] == 24 and symbols[5] % 24 == 0
            and all(s[4] + s[5] <= len(data) for s in (strings, symbols)), 'invalid dynsym')
    names = data[strings[4]:strings[4]+strings[5]]
    exports = set()
    for pos in range(symbols[4], symbols[4]+symbols[5], 24):
        index, info, visibility, section = struct.unpack_from('<IBBH', data, pos)
        if info == 0x12 and visibility & 3 == 0 and 0 < section < count and sections[section][2] & 4:
            exports.add(names[index:names.index(b'\0', index)])
    required = {line.split(b'(')[0].split()[-1] for line in declarations}
    require(required <= exports, 'missing ABI exports: ' + str(required - exports))


def check_files(files, build_id, profile, abi='arm64-v8a'):
    """本地 dist 与 Release 共用二进制、依赖和 ABI 校验。"""
    spec = TARGETS[abi]
    sums = parse(files['SHA256SUMS.json'])
    require({LIB, HEADER} <= sums.keys() <= files.keys() - {'SHA256SUMS.json'}, 'invalid checksum inventory')
    for name, expected in sums.items():
        require(digest(files[name]) == expected, 'checksum mismatch: ' + name)
    data = files[LIB]
    require(files['core-build-id.txt'].decode().rstrip('\r\n') == build_id and build_id.encode() in data,
            'build identity mismatch')
    check_abi(data, files[HEADER], abi)
    info = data.index(b'\xff Go buildinf:\x08\x02') + 32
    version = profile['go_version'].encode()
    require(data[info:info+1+len(version)] == bytes([len(version)]) + version, 'Go version mismatch')
    # Go 1.27 的内联 buildinfo 使用 uvarint 长度；ELF 其他段可能另存相同模块列表。
    pos = info + 1 + len(version)
    length = 0
    for shift in range(0, 28, 7):
        byte = data[pos]
        pos += 1
        length |= (byte & 127) << shift
        if byte < 128:
            break
    require(32 < length <= 1 << 20 and pos + length <= len(data), 'invalid Go buildinfo')
    metadata = data[pos+16:pos+length-16]
    require(all(b'build\t' + option + b'\n' in metadata for option in
                (b'GOOS=openharmony', b'GOARCH=' + spec['goarch'].encode(), b'-buildmode=c-shared')), 'wrong Go target')
    modules = unique((k.decode(), v.decode()) for k, v in re.findall(rb'(?m)^dep\t([^\t\r\n]+)\t([^\t\r\n]+)', metadata))
    for name, version in {'tailscale.com': profile['tailscale_module'],
                          profile['wireguard_module']: profile['wireguard_version']}.items():
        require(modules.get(name) == version, 'unexpected module: ' + name)
    for name, version in modules.items():
        require(profile['modules'].get(name) == version, 'dependency mismatch: ' + name)
    return modules


CATALOG = 'security-patch-catalog.json'


def check_catalog(data, profile, profile_sha):
    """发布和恢复均按实际 profile 校验安全清单，拒绝混入其他版本的数据。"""
    require(0 < len(data) <= 2 << 20, 'invalid security catalog size')
    catalog = parse(data)
    require(catalog['schema'] == 1 and catalog['coreManifestSha256'] == profile_sha and
            catalog['provenance'] == 'upstream-release', 'security catalog identity mismatch')
    groups = unique((g['id'], g) for g in catalog['groups'])
    require({'tailscale', 'libtailscale', 'go-standard', 'go-toolchain'} <= groups.keys(),
            'missing security groups')
    versions = {'tailscale': profile['tailscale_module'], 'libtailscale': profile['libtailscale_commit'][:7],
                'go-standard': profile['go_version'], 'go-toolchain': profile['go_version'],
                'wireguard': profile['wireguard_version'], 'wireguard-go': profile['wireguard_version']}
    for key, group in groups.items():
        expected = versions.get(key) or profile['modules'].get(group['name'])
        require(expected and group['version'] == expected, 'security group version mismatch: ' + key)
        for field in ('advisories', 'cves'):
            entries = group[field]
            require(isinstance(entries, list) and len(entries) == len(set(entries)), 'duplicate security entry')
        for cve in group['cves']:
            require(re.fullmatch(r'CVE-\d{4}-\d{4,}', cve) and cve in catalog['references'],
                    'missing security reference: ' + cve)
            ref = catalog['references'][cve]
            source = group['sourceModule']
            repo = {'stdlib': 'golang/go', 'toolchain': 'golang/go', 'tailscale.com': 'tailscale/tailscale',
                    'github.com/tailscale/wireguard-go': 'tailscale/wireguard-go'}.get(source)
            if re.fullmatch(r'golang.org/x/[a-z0-9]+', source):
                repo = 'golang/' + source.split('/')[-1]
            require(repo and source in ref['affectedModules'] and re.fullmatch(r'GO-\d{4}-\d{4,}', ref['report'])
                    and ref['url'] == 'https://pkg.go.dev/vuln/' + ref['report'] and ref['fixes'] and all(
                        re.fullmatch(r'https://go\.dev/cl/[0-9]+', fix) or
                        re.fullmatch('https://github\\.com/' + re.escape(repo) + '/commit/[a-f0-9]{40}', fix)
                        for fix in ref['fixes']), 'wrong security reference source: ' + cve)


def check_notices(files, profile, modules):
    """许可索引必须覆盖实际链接模块，所有许可文本逐文件核对。"""
    root = 'third_party_licenses/'
    require(root + 'index.json' in files, 'missing notice index')
    index = parse(files[root + 'index.json'])
    expected = {**modules, 'golang/go': profile['go_version'], 'tailscale/libtailscale': profile['libtailscale_commit']}
    require(index['schema'] == 1 and unique((m['module'], m['version']) for m in index['modules']) == expected,
            'license inventory mismatch')
    seen = {root + 'index.json'}
    for module in index['modules']:
        prefix = module['module'].replace('/', '__') + '/'
        require(any(n['file'].upper().startswith((prefix.upper() + 'LICENSE', prefix.upper() + 'COPYING'))
                    for n in module['notices']), 'missing license')
        for notice in module['notices']:
            name = root + notice['file']
            require(notice['file'].startswith(prefix) and name not in seen and name in files and digest(files[name]) == notice['sha256'],
                    'license digest mismatch')
            seen.add(name)
    require(seen == {n for n in files if n.startswith(root)}, 'unlisted license file')
