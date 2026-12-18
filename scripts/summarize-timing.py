#!/usr/bin/env python3
"""Summarize orbien_timing text logs by stage. Reads files or standard input."""
import fileinput
import re
from collections import defaultdict
from statistics import median

ansi = re.compile(r'\x1b\[[0-9;]*m')
event = re.compile(r'\borbien_timing:\s+stage completed\s+stage="([a-z_]+)"\s+elapsed_us=(\d+)\b')
samples = defaultdict(list)
for line in fileinput.input(encoding='utf-8', errors='replace'):
    match = event.search(ansi.sub('', line))
    if match:
        samples[match[1]].append(int(match[2]))

if not samples:
    raise SystemExit('No stage events. Enable RUST_LOG=orbien_timing=debug and use text logs.')
print('stage\tcount\tp50_us\tp95_us\tp99_us')
for stage, values in sorted(samples.items()):
    values.sort()
    n = len(values)
    # Nearest rank, with a one-based rank converted to a zero-based index.
    print(stage, n, median(values), values[(95 * n - 1) // 100],
          values[(99 * n - 1) // 100], sep='\t')
