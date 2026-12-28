#!/usr/bin/env python3
"""Live pilot results from the saved files (no copy-paste).
Usage: python3 analyze_pilot.py board_log_<..>.txt attack_log_<..>.csv
Attack flows = group 0 (from the Mac, except the board's MQTT link). Normal traffic = group 1.
Attack windows = 2-5 after each sync (attack starts 10 s after the sync and lasts 15 s); quiet = 0, 1, 6."""
import csv, sys, collections
CLASSES = ['HTTP_Flood', 'ICMP_Flood', 'MQTT_Flood', 'Normal', 'Port_Scanning', 'TCP_Flood', 'UDP_Flood']
TRUE = {'udp': 'UDP_Flood', 'tcp': 'TCP_Flood', 'mqtt': 'MQTT_Flood', 'icmp': 'ICMP_Flood', 'http': 'HTTP_Flood', 'scan': 'Port_Scanning'}
MODELS = ['DT', 'MLP', 'LGBM', 'XGB']
board_log, attack_log = sys.argv[1], sys.argv[2]
runs = {r['name']: r for r in csv.DictReader(open(attack_log))}

C = collections.defaultdict(lambda: [0] * 7)          # (name, window, model, group) -> class counts
W = {}                                                 # (name, window) -> W fields
cur = {}                                               # board run number -> run name
resets = 0
for line in open(board_log, errors='replace'):
    parts = line.strip().split(' ', 1)
    if len(parts) < 2: continue
    v = parts[1].split(',')
    if v[0] == 'S' and len(v) >= 4: cur[v[1]] = v[3]
    elif v[0] == 'W' and len(v) >= 16 and v[1] in cur:
        W[(cur[v[1]], int(v[2]))] = [float(x) for x in v[3:16]]
    elif v[0] == 'C' and len(v) == 12 and v[1] in cur:
        C[(cur[v[1]], int(v[2]), v[3], int(v[4]))] = [int(x) for x in v[5:12]]
    elif 'rst:' in parts[1] or 'live pilot |' in parts[1]: resets += 1
print(f'board starts seen in the log: {resets} (1 = no reset during the test)\n')

print('ATTACK FLOWS (windows 2-5): alarm = any attack class; right = correct attack name')
print(f"{'run':<12}{'sent':>9}{'board got':>10}{'got %':>7}{'flows':>7}" + ''.join(f'{m:>15}' for m in MODELS) + '   most common answer (DT/MLP/LGBM/XGB)')
fa = collections.Counter(); fq = collections.Counter(); nq = na = 0
for name, r in runs.items():
    true = TRUE[r['kind']]
    sent = r['sent'] or '-'
    got = sum(W.get((name, w), [0] * 13)[2] for w in range(2, 6))
    flows = sum(W.get((name, w), [0] * 13)[0] for w in range(2, 6))
    cells, top = '', []
    for m in MODELS:
        tot = [sum(C[(name, w, m, 0)][k] for w in range(2, 6)) for k in range(7)]
        n = sum(tot)
        alarm = (n - tot[3]) / n * 100 if n else float('nan')
        right = tot[CLASSES.index(true)] / n * 100 if n else float('nan')
        cells += f'{alarm:6.1f}/{right:5.1f}%  '
        top.append(CLASSES[max(range(7), key=lambda k: tot[k])] if n else '-')
    pct = f'{got / int(sent) * 100:6.2f}' if sent != '-' and int(sent) else '     -'
    print(f'{name:<12}{sent:>9}{got:>10.0f}{pct:>7}{flows:>7}  {cells} {"/".join(top)}')
    for w in range(0, 7):
        for m in MODELS:
            c = C[(name, w, m, 1)]
            if sum(c) == 0: continue
            bad = sum(c) - c[3]
            if 2 <= w <= 5: fa[m] += bad; na += sum(c) if m == 'DT' else 0
            else: fq[m] += bad; nq += sum(c) if m == 'DT' else 0
print('\n(alarm % / right %) per model.')
print('\nFALSE ALARMS on the board\'s own normal MQTT flow:')
print('  quiet windows :', {m: f'{fq[m]}/{nq}' for m in MODELS})
print('  attack windows:', {m: f'{fa[m]}/{na}' for m in MODELS})
heap = [W[k][5] for k in W]
print(f'\nminimum free heap seen: {min(heap):.0f} B' if heap else '')
full = [k for k in W if W[k][0] >= 1024]
print(f'windows with the flow table full (1,024 flows): {len(full)}')
busy = [W[k] for k in W if W[k][0] >= 100]
if busy:
    per = lambda i: sum(b[i] for b in busy) / sum(b[0] for b in busy)
    print(f'cost per flow in busy windows (us): features {per(6):.1f}, DT {per(7):.1f}, MLP {per(8):.1f}, LGBM {per(9):.1f}, XGB {per(10):.1f}')
