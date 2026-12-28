#!/usr/bin/env python3
"""Turn the F lines of an own-capture board log into a labelled training table (CSV).
Usage: python3 extract_own_capture.py board_log_<..>.txt attack_log_<..>.csv  -> own_capture_flows_<date>.csv
Label rule: group 1 (the board's own MQTT link) = Normal; group 0 (from the Mac, sync packets excluded) = the run's
attack, in any window: the Mac sends nothing else to the board. (A sync that reaches the board late shifts the windows,
so the first attack packets can fall in window 1: seen once, tcp_flood_r1, sync ~70 ms late.)
'flows_in_group_window' = how many flows that group had in that window (from the C lines), so each logged
flow can be weighted later (logged flows are a sample of at most 32 per window)."""
import csv, re, sys, collections
CLASS = {'udp': 'UDP_Flood', 'tcp': 'TCP_Flood', 'mqtt': 'MQTT_Flood', 'icmp': 'ICMP_Flood', 'http': 'HTTP_Flood', 'scan': 'Port_Scanning'}
names = [m.group(1) for m in re.finditer(r'// \d+: (\S+)', open('model_common.h').read())]
assert len(names) == 32, len(names)
board_log, attack_log = sys.argv[1], sys.argv[2]
runs = {r['name']: r for r in csv.DictReader(open(attack_log))}
cur, rows, bad = {}, [], 0
groupsize = collections.Counter()
for line in open(board_log, errors='replace'):
    p = line.strip().split(' ', 1)
    if len(p) < 2: continue
    t, v = p[0], p[1].split(',')
    if v[0] == 'S' and len(v) >= 4: cur[v[1]] = v[3]; continue
    if v[0] == 'C' and len(v) == 12 and v[3] == 'DT' and v[1] in cur:
        groupsize[(cur[v[1]], int(v[2]), int(v[4]))] = sum(int(x) for x in v[5:12]); continue
    if v[0] != 'F': continue
    if len(v) != 13 + 32 or v[1] not in cur: bad += 1; continue
    try: feats = [float(x) for x in v[13:]]
    except ValueError: bad += 1; continue
    name, w, g = cur[v[1]], int(v[2]), int(v[3])
    kind = runs[name]['kind']
    rep = int(name.rsplit('_r', 1)[1]) if '_r' in name else 0
    label = 'Normal' if g == 1 else CLASS[kind]
    rows.append(dict(mac_time=t, run=name, repeat=rep, attack=kind, window=w, group=g, proto=v[4], orig_ip=v[5], orig_port=v[6],
                     resp_ip=v[7], resp_port=v[8], DT_ff=v[9], MLP_ff=v[10], LGBM_ff=v[11], XGB_ff=v[12], label=label,
                     **dict(zip(names, feats))))
for r in rows: r['flows_in_group_window'] = groupsize.get((r['run'], r['window'], r['group']), '')
out = 'own_capture_flows_' + re.search(r'(\d{4}-\d{2}-\d{2}_\d{4})', board_log).group(1) + '.csv'
with open(out, 'w', newline='') as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print(f'{len(rows)} flows -> {out}   (skipped damaged F lines: {bad})')
c = collections.Counter((r['label'], r['repeat']) for r in rows)
labels = sorted({r['label'] for r in rows})
print('label'.ljust(15) + ''.join(f'r{k:<6}' for k in range(1, 6)))
for l in labels: print(l.ljust(15) + ''.join(f'{c[(l, k)]:<7}' for k in range(1, 6)))
unk = [r for r in rows if r['label'] == 'unknown']
if unk: print('unknown examples:', collections.Counter((r['run'].rsplit('_r', 1)[0], r['window'], r['proto'], r['resp_port']) for r in unk).most_common(8))
