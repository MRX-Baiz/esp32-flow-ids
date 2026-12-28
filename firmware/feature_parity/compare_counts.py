"""Quick check (Mac, no Zeek): per flow, packets / header / payload / flags seen by the Mac capture vs the board.
Usage: python3 compare_counts.py <pcap> <board_log.csv>
Mac packets are grouped by 5-tuple; directions as the board prints them (orig = sender of the first packet)."""
import struct, sys, collections
pc, log = sys.argv[1], sys.argv[2]
f = open(pc, "rb"); f.read(24)
pk = []
while True:
    h = f.read(16)
    if len(h) < 16: break
    ts, us, cap, orig = struct.unpack("<IIII", h); d = f.read(cap)
    if d[12:14] != b"\x08\x00": continue
    ihl = (d[14] & 15) * 4; l4 = 14 + ihl; p = d[23]; iplen = struct.unpack(">H", d[16:18])[0]
    src = ".".join(map(str, d[26:30])); dst = ".".join(map(str, d[30:34]))
    flags = 0; hdr = 8
    if p in (6, 17):
        sp, dp = struct.unpack(">HH", d[l4:l4 + 4])
        if p == 6: hdr = (d[l4 + 12] >> 4) * 4; flags = d[l4 + 13]
    elif p == 1:
        ty, co = d[l4], d[l4 + 1]; sp, dp = (8, 0) if ty in (0, 8) else (ty, co)
        if ty == 0: sp, dp = 0, 8   # echo reply: swapped so it joins its request (as Zeek and the board do)
    else: continue
    pk.append((ts + us / 1e6, p, src, sp, dst, dp, hdr, iplen - ihl - hdr, flags))
syncs = [x for x in pk if x[1] == 17 and x[5] == 9999]
# board windows: test k = [sync_k, sync_k + 5 s)
mac = []
for k, s in enumerate(syncs):
    t0 = s[0]; flows = collections.OrderedDict()
    for t, p, a, ap, b, bp, hdr, pay, fl in pk:
        if not (t0 < t < t0 + 5) or (p == 17 and (bp == 9999 or ap == 9999)): continue
        key = (p, frozenset([(a, ap), (b, bp)])) if p != 1 else (p, frozenset([a, b, ap, bp]))
        if key not in flows: flows[key] = dict(o=(a, ap), r=(b, bp), p=p, nF=0, nB=0, hF=0, hB=0, payF=0, payB=0, syn=0, ack=0, fin=0, rst=0, pshF=0, pshB=0)
        x = flows[key]; fw = (a, ap) == x["o"]; s_ = "F" if fw else "B"
        x["n" + s_] += 1; x["h" + s_] += hdr; x["pay" + s_] += pay
        x["syn"] += bool(fl & 2); x["ack"] += bool(fl & 16); x["fin"] += bool(fl & 1); x["rst"] += bool(fl & 4); x["psh" + s_] += bool(fl & 8)
    mac.append(flows)
# board log: window-0 lines after each S line; S lines matched to Mac syncs by time (the board may miss a sync)
seg = []; cur = None
for line in open(log):
    v = line.strip().split(",")
    if v[0] == "S": cur = []; seg.append((int(v[1]) / 1e6, cur))
    elif v[0] == "F" and cur is not None and v[1] == "0" and v[6] != "9999": cur.append(v)
off = seg[0][0] - syncs[0][0]
board = [None] * len(syncs)
for bt, lines in seg:
    k = min(range(len(syncs)), key=lambda j: abs(syncs[j][0] + off - bt))
    if abs(syncs[k][0] + off - bt) < 0.5: board[k] = lines
H = open(log).readline().strip().split(",")
ix = {n: i for i, n in enumerate(H)}
names = ["fwd_pkts_tot", "bwd_pkts_tot", "fwd_header_size_tot", "bwd_header_size_tot", "fwd_pkts_payload.tot", "bwd_pkts_payload.tot",
         "flow_SYN_flag_count", "flow_ACK_flag_count", "flow_FIN_flag_count", "flow_RST_flag_count", "fwd_PSH_flag_count", "bwd_PSH_flag_count"]
keys = ["nF", "nB", "hF", "hB", "payF", "payB", "syn", "ack", "fin", "rst", "pshF", "pshB"]
tests = [s[2] for s in syncs]
ok = bad = 0
for k in range(len(syncs)):
    print(f"test {k + 1}")
    bl = board[k]
    if bl is None: print("  board did not see this test's sync packet: its flows fell in another window"); continue
    for key, x in mac[k].items():
        m = [x[q] for q in keys]
        match = [v for v in bl if int(v[2]) == x["p"] and ({(v[3], int(v[4])), (v[5], int(v[6]))} == set(key[1]) if x["p"] != 1 else {v[3], v[5], int(v[4]), int(v[6])} == set(key[1]))]
        b = [int(float(match[0][ix[n]])) for n in names] if match else None
        same = b == m
        ok += same; bad += not same
        print(f"  {'OK  ' if same else 'DIFF'} proto {x['p']} {x['o'][0]}:{x['o'][1]} -> {x['r'][0]}:{x['r'][1]}  mac {m}" + ("" if same else f"\n        board {b}"))
print(f"flows equal: {ok}, different: {bad}   (fields: {', '.join(keys)})")
