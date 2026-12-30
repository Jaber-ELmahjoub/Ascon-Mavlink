#!/usr/bin/env python3
"""Fig. 10: payload-size distribution of the telemetry frames in a VSG log.
usage: python3 fig_payload_distribution.py ../validation/hardware/session_32B/vsg_run.log out.png"""
import re, sys, collections, statistics
import numpy as np, matplotlib
matplotlib.use('Agg'); import matplotlib.pyplot as plt
log, out = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else 'fig_payload_distribution.png')
sz = [int(m) - 12 for m in re.findall(r'\[vehicle\] out (\d+) ', open(log, errors='replace').read())]  # frame minus 10-B header and 2-B CRC
n = len(sz); c = collections.Counter(sz); pct = lambda x: sum(s <= x for s in sz) / n * 100
med = int(statistics.median(sz))
print(f'frames={n} median={med} <=33:{pct(33):.1f}% <=52:{pct(52):.1f}% max={max(sz)}')
plt.rcParams.update({'font.family': 'DejaVu Serif', 'font.size': 12})
X = 64; xs = np.arange(0, X + 1)
fig, ax = plt.subplots(figsize=(15.3, 3.4))
ax.bar(xs, [c.get(x, 0) for x in xs], width=0.8, color='#1f4e79', label='Frames per payload size', zorder=3)
ax.set_xlim(-0.8, X + 0.8); ax.set_xticks(range(0, X + 1, 4)); ax.set_xlabel('MAVLink payload (bytes)'); ax.set_ylabel('Telemetry frames'); ax.grid(axis='y', alpha=0.35, zorder=0)
bx = ax.twinx(); bx.step(xs, [pct(x) for x in xs], where='mid', color='#c55a11', lw=2.2, label='Cumulative share of frames', zorder=4); bx.set_ylim(0, 105); bx.set_ylabel('Cumulative share (%)')
for x, t in [(med, f'median {med} B\n{pct(med):.1f} %'), (33, f'≤ 33 B\n{pct(33):.1f} %'), (52, f'≤ 52 B\n{pct(52):.1f} %')]:
    ax.axvline(x, color='#444', ls='--', lw=1.1, zorder=2)
    bx.text(x - 1.6 if x == med else x + 0.6, 84, t, fontsize=11, va='bottom', ha='right' if x == med else 'left')
bx.text(X + 0.3, 62, f'{100 - pct(52):.2f} % of frames\nabove 52 B\n(max {max(sz)} B)', ha='right', fontsize=11)
h1, l1 = ax.get_legend_handles_labels(); h2, l2 = bx.get_legend_handles_labels(); ax.legend(h1 + h2, l1 + l2, loc='upper left', frameon=False)
fig.tight_layout(); fig.savefig(out, dpi=200)
