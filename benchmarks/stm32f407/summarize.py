#!/usr/bin/env python3
"""Print paper-ready tables from results_f407_<variant>.csv."""
import csv, sys
from collections import defaultdict

rows = list(csv.DictReader(open(sys.argv[1])))
aead = defaultdict(dict)
for r in rows:
    if r["group"] == "aead":
        aead[int(r["payload_bytes"])][(r["algorithm"], r["operation"])] = r

algs = ["Ascon-AEAD128", "ChaCha20-Poly1305", "AES-128-GCM"]
print("AEAD on STM32F407 @168 MHz, cycles (mean +- SD, n=1000); us = mean/168")
print(f"{'bytes':>5} | " + " | ".join(f"{a+' enc':>24} {a+' dec':>24}" for a in ["Ascon", "ChaCha20-P1305", "AES-GCM"]))
for p in sorted(aead):
    cells = []
    for a in algs:
        for op in ("encrypt", "decrypt"):
            r = aead[p][(a, op)]
            cells.append(f"{float(r['mean_cycles']):>9.0f} +-{float(r['sd_cycles']):>5.1f} ({float(r['mean_us']):>6.2f}us)")
    print(f"{p:>5} | " + " ".join(cells))

print("\nHandshake, per side (cycles, mean +- SD)")
for r in rows:
    if r["group"] in ("handshake", "setkey"):
        ms = float(r["mean_us"]) / 1000
        print(f"  {r['algorithm']:<18} {r['operation']:<28} {float(r['mean_cycles']):>12.0f} "
              f"+- {float(r['sd_cycles']):>8.1f}  = {ms:8.3f} ms  (n={r['n']}, min {r['min']}, max {r['max']})")
