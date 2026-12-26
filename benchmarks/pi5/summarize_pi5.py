#!/usr/bin/env python3
"""Readable summary of results_pi5.csv (mean ns per call)."""
import csv, sys
from collections import defaultdict

R = defaultdict(dict)
hs = {}
for r in csv.DictReader(open(sys.argv[1])):
    if r['group'] == 'handshake':
        hs[r['label']] = (float(r['mean_ns']), float(r['sd_ns']))
        continue
    R[(r['label'], int(r['payload_bytes']))][(r['algorithm'], r['implementation'], r['operation'])] = \
        (float(r['mean_ns']), float(r['sd_ns']))

cols = [('Ascon-AEAD128', 'ascon-c opt64'), ('AES-128-GCM', 'OpenSSL'), ('ChaCha20-Poly1305', 'OpenSSL'),
        ('AES-128-GCM', 'Mbed TLS (portable C)'), ('ChaCha20-Poly1305', 'Mbed TLS (portable C)')]
short = ['Ascon', 'AES-GCM OpenSSL', 'ChaCha OpenSSL', 'AES-GCM MbedTLS', 'ChaCha MbedTLS']
for label in sorted({k[0] for k in R}):
    print(f'\n[{label}] encrypt / decrypt, ns per call (mean)')
    print(f"{'bytes':>5} " + ''.join(f'{s:>22}' for s in short))
    for p in sorted(k[1] for k in R if k[0] == label):
        row = R[(label, p)]
        cells = []
        for a, i in cols:
            e = row.get((a, i, 'encrypt')); d = row.get((a, i, 'decrypt'))
            cells.append(f'{e[0]:9.1f} / {d[0]:9.1f}  ' if e and d else ' ' * 22)
        print(f'{p:>5} ' + ''.join(cells))
for label, (m, sd) in hs.items():
    print(f'\n[{label}] handshake per side: {m / 1e6:.3f} ms (SD {sd / 1e6:.3f})')
