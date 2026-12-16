# SPDX-License-Identifier: MIT
"""Replay locked unified diffs without guessing locations or merging edits."""
import difflib
import re
import subprocess

from core_profile import sha256, target_path


def replay(payload, originals):
    result = {}
    lines = payload.splitlines(keepends=True)
    i = 0
    while i < len(lines):
        if not lines[i+1].startswith(b'+++ b/'):
            raise ValueError('invalid patch header')
        name = lines[i+1][6:-1].decode()
        data = originals[name]
        header = '/dev/null' if data is None else 'a/' + name
        if name in result or lines[i] != f'--- {header}\n'.encode():
            raise ValueError('unexpected file creation or duplicate: ' + name)
        source = (data or b'').splitlines(keepends=True)
        output = []
        cursor = 0
        i += 2
        while i < len(lines) and lines[i].startswith(b'@@ '):
            match = re.match(rb'@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@', lines[i])
            if not match:
                raise ValueError('invalid hunk')
            n, m = (int(x or 1) for x in match.groups())
            old, new = [], []
            i += 1
            while len(old) < n or len(new) < m:
                line = lines[i]
                i += 1
                if line[:1] not in (b' ', b'-', b'+'):
                    raise ValueError('malformed diff')
                if not line.startswith(b'+'):
                    old.append(line[1:])
                if not line.startswith(b'-'):
                    new.append(line[1:])
            if (len(old), len(new)) != (n, m) or (not n) != (data is None):
                raise ValueError('missing context: ' + name)
            hits = [j for j in range(len(source)-n+1) if source[j:j+n] == old]
            if len(hits) != 1 or hits[0] < cursor:
                raise ValueError('conflicting or ambiguous context: ' + name)
            output.extend(source[cursor:hits[0]])
            output.extend(new)
            cursor = hits[0] + n
        result[name] = b''.join(output + source[cursor:])
    if result.keys() != originals.keys():
        raise ValueError('incomplete patch')
    return result


def generate(directory, filename, before, after):
    chunks = []
    files = {}
    for name in sorted(before):
        a, b = before[name], after[name]
        if a == b or not b.endswith(b'\n'):
            raise ValueError('unexpected patch target: ' + name)
        files[name] = {'before': sha256(a) if a is not None else None, 'after': sha256(b)}
        path = target_path(directory, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        if a is not None:
            path.write_bytes(a)
        chunks.extend(difflib.diff_bytes(difflib.unified_diff, (a or b'').splitlines(True), b.splitlines(True),
                                         b'/dev/null' if a is None else ('a/'+name).encode(),
                                         ('b/'+name).encode(), n=6))
    patch = b''.join(chunks)
    if replay(patch, before) != after:
        raise ValueError('patch roundtrip failed')
    subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1'], cwd=directory,
                   input=patch, stdout=subprocess.DEVNULL, check=True)
    if any((directory / k).read_bytes() != v for k, v in after.items()):
        raise ValueError('GNU patch roundtrip failed')
    return {'files': files, 'patch': filename, 'patch_sha256': sha256(patch)}, patch
