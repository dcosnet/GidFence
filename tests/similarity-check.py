#!/usr/bin/env python3
"""Compare gidfence's sources with the grsecurity reference sources.

gidfence is a reimplementation: grsecurity 3.1 (Linux 4.9.24) is a
behaviour reference only. This check looks for text carried over:

  * string literals of 12+ characters present in both;
  * identical non-trivial lines (whitespace-normalized, 25+ characters);
  * runs of 12+ identical C tokens (catches reformatted copies).

Usage: similarity-check.py GIDFENCE_DIR GRSEC_TREE
  GIDFENCE_DIR  security/gidfence of the gidfence kernel tree
  GRSEC_TREE    linux-4.9.24 tree with the grsecurity patch applied

Exit status 0 when nothing is shared, 1 otherwise.
"""
import re
import sys
from pathlib import Path

MIN_LITERAL = 12
MIN_LINE = 25
SHINGLE = 12

TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|[A-Za-z_]\w*|\d+|\S')
LITERAL_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
COMMENT_RE = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)

# Lines any kernel C file has; sharing them proves nothing.
TRIVIAL = re.compile(
    r'^(#include <[^>]+>|return 0;|return -EACCES;|\}|\{|else|'
    r'struct [a-z_]+ \*[a-z_]+;|EXPORT_SYMBOL.*)$')


def sources(root, patterns):
    for pattern in patterns:
        yield from sorted(Path(root).glob(pattern))


PREPROC_RE = re.compile(r'^\s*#\s*(include|ifn?def|endif|else|if|define\s+_\w+_H)\b.*$', re.M)


def code_text(path):
    """Source without comments and without #include/#if lines, which any
    two kernel files share."""
    text = COMMENT_RE.sub(' ', path.read_text(errors='replace'))
    return PREPROC_RE.sub(' ', text)


def literals(text):
    return {m.group(1) for m in LITERAL_RE.finditer(text)
            if len(m.group(1)) >= MIN_LITERAL}


def lines(text):
    found = set()
    for raw in text.splitlines():
        line = ' '.join(raw.split())
        if len(line) >= MIN_LINE and not TRIVIAL.match(line):
            found.add(line)
    return found


def shingles(text):
    toks = TOKEN_RE.findall(text)
    return {tuple(toks[i:i + SHINGLE]) for i in range(len(toks) - SHINGLE + 1)}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    ours = list(sources(sys.argv[1], ['*.c', '*.h']))
    ref = list(sources(sys.argv[2], ['grsecurity/*.c',
                                     'include/linux/gr*.h',
                                     'include/linux/grsecurity.h']))
    if not ours or not ref:
        sys.exit('no sources found; check the two paths')

    ref_text = '\n'.join(code_text(p) for p in ref)
    ref_lit, ref_lines, ref_sh = literals(ref_text), lines(ref_text), shingles(ref_text)

    shared = 0
    for path in ours:
        text = code_text(path)
        hits = [('literal', s) for s in sorted(literals(text) & ref_lit)]
        hits += [('line', s) for s in sorted(lines(text) & ref_lines)]
        hits += [('tokens', ' '.join(s)) for s in sorted(shingles(text) & ref_sh)]
        for kind, what in hits:
            print(f'{path.name}: shared {kind}: {what[:110]}')
        shared += len(hits)

    print(f'compared {len(ours)} gidfence files with {len(ref)} grsecurity files: '
          f'{shared} shared fragments')
    return 1 if shared else 0


if __name__ == '__main__':
    sys.exit(main())
