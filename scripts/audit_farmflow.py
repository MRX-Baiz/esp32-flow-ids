#!/usr/bin/env python3
"""Audit of the Farm-Flow CSV files.

Question: do duplicates change the published-style scores?

What this script does (all outputs go to --out):
  01_files.csv               every CSV found, size, data rows (approx), SHA-256 of the chosen file
  02_columns.csv             column list: dtype, unique values, missing, constant, integer-valued, role guess
  03_class_counts.csv        class counts vs the published Table 3 (Ferreira et al. 2025, p. 10)
  03b_binary_vs_label.csv    does the binary column agree with the multiclass label?
  04_duplicates.csv          exact and near-duplicate counts per class and per key variant
  05_leakage.csv             model-free leakage: share of test rows whose vector is also in train (random split)
  06_label_ip_per_class.csv  label construction: source/destination IP columns per class
  06_label_ip_summary.csv    how well the IP alone predicts the label
  07_shortcuts.csv           single-column shortcut scan (depth-3 tree on one column, held-out macro-F1)
  08_quick_score.csv         optional (--quick-score): macro-F1 on raw vs deduplicated data
  audit_report.md            human-readable summary and the main numbers
  run_info.json              arguments, versions, input SHA-256, timings

Runs locally and in Google Colab. See --help.
Seeds are fixed. No number is written that does not come from the data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

# Published class counts: Ferreira et al. 2025, Table 3, p. 10.
PUBLISHED_COUNTS = {
    "Arp_Spoofing": 2967,
    "BotNet_DDOS": 64,
    "HTTP_Flood": 265025,
    "ICMP_Flood": 76849,
    "MQTT_Flood": 132506,
    "Normal": 27458,
    "Port_Scanning": 126700,
    "TCP_Flood": 381765,
    "UDP_Flood": 296553,
}
PUBLISHED_TOTAL_TEXT = 1_309_887   # text, p. 10
PUBLISHED_TOTAL_TABLE3 = 1_282_429  # "Total" row of Table 3 (equals the malicious flows only)
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ----------------------------------------------------------------------------- input

def maybe_mount_drive(flag: bool) -> None:
    if not flag:
        return
    try:
        from google.colab import drive  # type: ignore
        drive.mount("/content/drive")
    except ImportError:
        log("--mount-drive ignored: not running in Colab")


def sha256_file(path: Path, chunk: int = 1 << 22) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def count_data_rows(path: Path) -> int:
    n = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 22), b""):
            n += block.count(b"\n")
    return max(n - 1, 0)  # minus the header line; approximate if there is no trailing newline


def pick_file(data: str, file_name: str | None):
    p = Path(data).expanduser()
    if p.is_file():
        return p, [p]
    if not p.is_dir():
        sys.exit(f"--data not found: {p}")
    csvs = sorted(p.rglob("*.csv"))
    if not csvs:
        sys.exit(f"no .csv file under {p} (unzip farm-flow.zip first)")
    if file_name:
        # exact file name first: "08_August_Farm-Flows.csv" must not match "Farm-Flows.csv"
        match = [c for c in csvs if c.name == file_name] or [c for c in csvs if str(c).endswith("/" + file_name)]
        if not match:
            sys.exit(f"--file {file_name} not found; CSVs seen: {[c.name for c in csvs]}")
        return match[0], csvs
    return max(csvs, key=lambda c: c.stat().st_size), csvs


# ----------------------------------------------------------------------------- columns

def detect_columns(df: pd.DataFrame, uniq: dict, args) -> dict:
    cols = list(df.columns)
    label = args.label_col
    if not label:
        cands = []
        for c in cols:
            if df[c].dtype == object and 1 < uniq[c] <= 30:
                vals = {str(v).strip().lower() for v in df[c].dropna().unique()}
                if "normal" in vals:
                    cands.append(c)
        label = cands[0] if cands else None
    if not label or label not in df.columns:
        sys.exit("Could not find the multiclass label column. Pass --label-col NAME. Columns: "
                 + ", ".join(map(str, cols[:40])) + (" ..." if len(cols) > 40 else ""))

    binary = args.binary_col
    if not binary:
        two = []
        for c in cols:
            if c == label or uniq[c] != 2:
                continue
            vals = {str(v).strip().lower() for v in df[c].dropna().unique()}
            if vals <= {"0", "1", "0.0", "1.0", "true", "false"}:
                two.append(c)
        named = [c for c in two if any(t in c.lower() for t in ("traffic", "attack", "label", "malicious"))]
        binary = (named or two or [None])[0]

    if args.ip_cols is not None:
        ips = [c.strip() for c in args.ip_cols.split(",") if c.strip()]
    else:
        ips = []
        for c in cols:
            if c in (label, binary):
                continue
            if df[c].dtype == object:
                s = df[c].dropna().astype(str).iloc[:5000]
                if len(s) and s.map(lambda v: bool(IPV4.match(v))).mean() >= 0.9:
                    ips.append(c)
            elif any(t in c.lower() for t in ("orig_h", "resp_h", "src_ip", "dst_ip", "srcip", "dstip")):
                ips.append(c)
    return {"label": label, "binary": binary, "ips": ips}


def is_num(s: pd.Series) -> bool:
    return pd.api.types.is_numeric_dtype(s) or pd.api.types.is_bool_dtype(s)


def to_float(s: pd.Series) -> np.ndarray:
    return pd.to_numeric(s, errors="coerce").to_numpy(dtype=float, na_value=np.nan)


def column_table(df: pd.DataFrame, uniq: dict, det: dict) -> pd.DataFrame:
    rows = []
    for c in df.columns:
        s = df[c]
        numeric = is_num(s)
        integer_valued = False
        if numeric:
            v = to_float(s)
            v = v[~np.isnan(v)]
            integer_valued = bool(len(v) == 0 or (np.all(np.isfinite(v)) and np.all(v == np.round(v))))
        name = str(c).lower()
        if c == det["label"]:
            role = "label_multiclass"
        elif c == det["binary"]:
            role = "label_binary"
        elif c in det["ips"]:
            role = "ip"
        elif uniq[c] <= 1:
            role = "constant"
        elif numeric:
            role = "numeric"
        else:
            role = "categorical"
        hint = ""
        if re.search(r"(^|[._])(ts|uid|time|timestamp)($|[._])", name):
            hint = "time_or_id_name"
        elif "port" in name or name.endswith("_p"):
            hint = "port_name"
        first = s.dropna()
        rows.append({
            "column": c, "dtype": str(s.dtype), "n_unique": uniq[c], "n_missing": int(s.isna().sum()),
            "constant": uniq[c] <= 1, "integer_valued": integer_valued, "role": role, "name_hint": hint,
            "example": str(first.iloc[0]) if len(first) else "",
        })
    return pd.DataFrame(rows)


# ----------------------------------------------------------------------------- keys (duplicates)

def round_sig(a: np.ndarray, k: int) -> np.ndarray:
    """Round each value to k significant digits (NaN and infinities untouched)."""
    a = np.asarray(a, dtype=float)
    out = a.copy()
    with np.errstate(divide="ignore", invalid="ignore"):
        mag = np.floor(np.log10(np.abs(a)))
    ok = np.isfinite(mag) & np.isfinite(a)
    dec = np.clip(k - 1 - mag[ok], -300, 300)
    scale = 10.0 ** dec
    out[ok] = np.round(a[ok] * scale) / scale
    return out


def hash_frame(frame: pd.DataFrame) -> np.ndarray:
    return pd.util.hash_pandas_object(frame, index=False).to_numpy()


def build_keys(df: pd.DataFrame, det: dict, levels: list[int], col_tab: pd.DataFrame):
    label_cols = [c for c in (det["label"], det["binary"]) if c]
    non_label = [c for c in df.columns if c not in label_cols]
    no_ip = [c for c in non_label if c not in det["ips"]]
    num = [c for c in no_ip if is_num(df[c])]
    cat = [c for c in no_ip if c not in num]
    int_cols = [c for c in num if bool(col_tab.loc[col_tab.column == c, "integer_valued"].iloc[0])]
    keys = {}
    log(f"hashing exact keys on {len(non_label)} columns (all non-label) and {len(no_ip)} columns (no IP)")
    keys[("all_non_label", "exact")] = hash_frame(df[non_label])
    keys[("no_ip", "exact")] = hash_frame(df[no_ip])
    if int_cols:
        keys[("no_ip", "integer_cols_only")] = hash_frame(df[int_cols])
    for k in levels:
        log(f"near-duplicate key: {k} significant digits")
        r = pd.DataFrame({c: round_sig(to_float(df[c]), k) for c in num}, index=df.index)
        if cat:
            r = pd.concat([r, df[cat]], axis=1)
        keys[("no_ip", f"sig{k}")] = hash_frame(r)
        del r
    info = {"non_label": len(non_label), "no_ip": len(no_ip), "numeric": len(num),
            "categorical": len(cat), "integer_cols": len(int_cols)}
    return keys, info


def dup_table(h: np.ndarray, y_codes: np.ndarray, names: list, variant: str, level: str) -> pd.DataFrame:
    t = pd.DataFrame({"h": h, "y": y_codes})
    t["within_dup"] = t.duplicated(subset=["h", "y"], keep="first")
    t["conflict"] = t.groupby("h")["y"].transform("nunique") > 1
    g = t.groupby("y").agg(rows=("h", "size"), redundant_rows=("within_dup", "sum"),
                           rows_in_conflict=("conflict", "sum"))
    g.index = [names[i] for i in g.index]
    g.loc["ALL"] = [len(t), int(t["within_dup"].sum()), int(t["conflict"].sum())]
    g["unique_vectors"] = g["rows"] - g["redundant_rows"]
    g["redundant_pct"] = 100.0 * g["redundant_rows"] / g["rows"]
    g["conflict_pct"] = 100.0 * g["rows_in_conflict"] / g["rows"]
    g.insert(0, "level", level)
    g.insert(0, "variant", variant)
    g.index.name = "class"
    return g.reset_index()


# ----------------------------------------------------------------------------- split helpers

def strat_split(idx: np.ndarray, y: np.ndarray, test_size: float, seed: int):
    from sklearn.model_selection import train_test_split
    try:
        return train_test_split(idx, test_size=test_size, stratify=y, random_state=seed)
    except ValueError:
        return train_test_split(idx, test_size=test_size, random_state=seed)


def leakage_rates(keys: dict, y_codes: np.ndarray, names: list, seeds: int) -> pd.DataFrame:
    idx = np.arange(len(y_codes))
    rows = []
    for seed in range(seeds):
        tr, te = strat_split(idx, y_codes, 0.25, seed)
        for (variant, level), h in keys.items():
            hit = np.isin(h[te], h[tr])
            rows.append({"seed": seed, "variant": variant, "level": level, "class": "ALL",
                         "test_rows": len(te), "pct": 100.0 * float(hit.mean())})
            for k, nm in enumerate(names):
                m = y_codes[te] == k
                if m.any():
                    rows.append({"seed": seed, "variant": variant, "level": level, "class": nm,
                                 "test_rows": int(m.sum()), "pct": 100.0 * float(hit[m].mean())})
    r = pd.DataFrame(rows)
    out = r.groupby(["variant", "level", "class"]).agg(
        test_in_train_pct_mean=("pct", "mean"), test_in_train_pct_sd=("pct", "std"),
        test_rows=("test_rows", "mean")).reset_index()
    return out


# ----------------------------------------------------------------------------- label construction

def ip_analysis(df: pd.DataFrame, y_codes: np.ndarray, names: list, y_bin: np.ndarray | None, ips: list):
    per_class, summary = [], []
    n = len(df)
    for c in ips:
        codes, uniques = pd.factorize(df[c].astype(str))
        n_ip = len(uniques)
        if n_ip > 200_000:
            summary.append({"column": c, "n_unique_ips": n_ip, "note": "skipped: more than 200,000 unique values"})
            continue
        ct = pd.crosstab(codes, y_codes)
        purity = 100.0 * float(ct.max(axis=1).sum()) / n
        multi = ct.gt(0).sum(axis=1) > 1
        row = {"column": c, "n_unique_ips": n_ip,
               "ip_only_purity_multiclass_pct": purity,
               "ips_in_multiple_classes": int(multi.sum()),
               "rows_with_mixed_ips_pct": 100.0 * float(ct[multi].to_numpy().sum()) / n,
               "majority_class_baseline_pct": 100.0 * float(np.bincount(y_codes).max()) / n}
        if y_bin is not None:
            ctb = pd.crosstab(codes, y_bin)
            row["ip_only_purity_binary_pct"] = 100.0 * float(ctb.max(axis=1).sum()) / n
        summary.append(row)
        for k, nm in enumerate(names):
            if k not in ct.columns:
                continue
            col = ct[k]
            present = col[col > 0]
            per_class.append({"column": c, "class": nm, "rows": int(col.sum()),
                              "n_unique_ips": int(len(present)),
                              "top_ip": str(uniques[int(present.idxmax())]),
                              "top_ip_share_pct": 100.0 * float(present.max()) / float(col.sum())})
    return pd.DataFrame(per_class), pd.DataFrame(summary)


def encode_series(s: pd.Series) -> np.ndarray:
    if is_num(s):
        return to_float(s)
    codes, _ = pd.factorize(s.astype(str))
    return codes.astype(float)


def encode_matrix(df: pd.DataFrame, cols: list) -> np.ndarray:
    parts = [np.nan_to_num(encode_series(df[c]), nan=-1.0, posinf=1e18, neginf=-1e18) for c in cols]
    return np.column_stack(parts).astype(np.float32)


def shortcut_scan(df, cols, y_codes, y_bin, seed, cap=200_000, threshold=0.8) -> pd.DataFrame:
    from sklearn.metrics import f1_score
    from sklearn.tree import DecisionTreeClassifier
    rng = np.random.RandomState(seed)
    idx = np.arange(len(df))
    if len(idx) > cap:
        idx = rng.choice(idx, cap, replace=False)
    tr, te = strat_split(idx, y_codes[idx], 0.5, seed)
    rows = []
    for c in cols:
        x = np.nan_to_num(encode_series(df[c]), nan=-1.0, posinf=1e18, neginf=-1e18).reshape(-1, 1)
        rec = {"column": c, "n_unique": int(df[c].nunique(dropna=True))}
        for task, y in (("multiclass", y_codes), ("binary", y_bin)):
            if y is None:
                continue
            clf = DecisionTreeClassifier(max_depth=3, random_state=seed).fit(x[tr], y[tr])
            rec[f"{task}_macro_f1"] = float(f1_score(y[te], clf.predict(x[te]), average="macro"))
        rows.append(rec)
    t = pd.DataFrame(rows).sort_values("multiclass_macro_f1", ascending=False).reset_index(drop=True)
    t["shortcut_flag"] = t["multiclass_macro_f1"] >= threshold
    return t


# ----------------------------------------------------------------------------- optional quick score

def quick_score(X, y_multi, y_bin, keys, seeds, cap, models, drop_mask) -> pd.DataFrame:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score, f1_score
    from sklearn.tree import DecisionTreeClassifier
    n = len(y_multi)
    protos = {"raw": np.ones(n, dtype=bool)}
    for lvl in ("exact", "sig3"):
        k = keys.get(("no_ip", lvl))
        if k is not None:
            protos["dedup_" + lvl] = ~pd.Series(k).duplicated(keep="first").to_numpy()
    rows = []
    for pname, pmask in protos.items():
        idx_all = np.flatnonzero(pmask & ~drop_mask)
        for seed in range(seeds):
            rng = np.random.RandomState(seed)
            idx = idx_all
            if cap:
                sel = []
                for k in np.unique(y_multi[idx]):
                    ii = idx[y_multi[idx] == k]
                    sel.append(rng.choice(ii, min(cap, len(ii)), replace=False))
                idx = np.concatenate(sel)
            tr, te = strat_split(idx, y_multi[idx], 0.25, seed)
            for task, y in (("multiclass", y_multi), ("binary", y_bin)):
                if y is None:
                    continue
                for m in models:
                    clf = (DecisionTreeClassifier(random_state=seed) if m == "dt"
                           else RandomForestClassifier(n_estimators=30, n_jobs=-1, random_state=seed))
                    clf.fit(X[tr], y[tr])
                    p = clf.predict(X[te])
                    rows.append({"protocol": pname, "task": task, "model": m, "seed": seed,
                                 "n_train": len(tr), "n_test": len(te),
                                 "macro_f1": float(f1_score(y[te], p, average="macro")),
                                 "accuracy": float(accuracy_score(y[te], p))})
        log(f"quick score done for protocol {pname}")
    r = pd.DataFrame(rows)
    s = r.groupby(["task", "model", "protocol"]).agg(
        macro_f1_mean=("macro_f1", "mean"), macro_f1_sd=("macro_f1", "std"),
        accuracy_mean=("accuracy", "mean"), n_train=("n_train", "mean"), n_test=("n_test", "mean")).reset_index()
    out = []
    for (task, model), g in s.groupby(["task", "model"]):
        base = g[g.protocol == "raw"].iloc[0]
        for _, row in g.iterrows():
            d = base.macro_f1_mean - row.macro_f1_mean
            sd = max(np.nan_to_num(base.macro_f1_sd), np.nan_to_num(row.macro_f1_sd))
            rec = row.to_dict()
            rec["raw_minus_protocol_macro_f1"] = d
            rec["exceeds_2sd"] = bool(row.protocol != "raw" and d > 2 * sd)
            out.append(rec)
    return pd.DataFrame(out)


# ----------------------------------------------------------------------------- report

def md_table(df, fmt="{:.2f}") -> str:
    if df is None or len(df) == 0:
        return "_none_\n"
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    for _, r in df.iterrows():
        cells = []
        for v in r.values:
            if isinstance(v, (float, np.floating)):
                cells.append("" if np.isnan(v) else fmt.format(v))
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Audit of the Farm-Flow CSV files")
    ap.add_argument("--data", required=True, help="CSV file, or folder holding the unzipped dataset (Drive paths work)")
    ap.add_argument("--file", default=None, help="CSV name to use when --data is a folder (default: the largest CSV)")
    ap.add_argument("--out", default=None, help="output folder (default: <script folder>/output)")
    ap.add_argument("--label-col", default=None, help="multiclass label column (default: auto-detect)")
    ap.add_argument("--binary-col", default=None, help="binary label column (default: auto-detect)")
    ap.add_argument("--ip-cols", default=None, help="comma-separated IP columns (default: auto-detect; '' = none)")
    ap.add_argument("--seeds", type=int, default=5, help="seeds for the leakage measure")
    ap.add_argument("--sig-levels", default="6,3,2", help="significant digits for near-duplicate keys")
    ap.add_argument("--na-values", default="-,(empty)",
                    help="comma list of text markers read as missing (Zeek writes '-' for 'no value'); '' = none")
    ap.add_argument("--sample-rows", type=int, default=0, help="development only: random sample of N rows")
    ap.add_argument("--shortcut-threshold", type=float, default=0.8)
    ap.add_argument("--quick-score", action="store_true", help="also train quick models on raw vs deduplicated data")
    ap.add_argument("--quick-seeds", type=int, default=3)
    ap.add_argument("--quick-models", default="dt", help="comma list: dt, rf")
    ap.add_argument("--quick-cap-per-class", type=int, default=0, help="0 = use all rows")
    ap.add_argument("--quick-drop", default="botnet", help="drop classes whose name contains this text (paper 2 excluded Bot Net)")
    ap.add_argument("--mount-drive", action="store_true", help="mount Google Drive when running in Colab")
    args = ap.parse_args(argv)

    t0 = time.time()
    started = time.strftime("%Y-%m-%d %H:%M:%S")
    maybe_mount_drive(args.mount_drive)
    here = Path(globals().get("__file__", ".")).resolve().parent
    out = Path(args.out).expanduser() if args.out else here / "output"
    out.mkdir(parents=True, exist_ok=True)

    path, csvs = pick_file(args.data, args.file)
    log(f"input file: {path} ({path.stat().st_size / 1e6:.1f} MB)")
    digest = sha256_file(path)
    inv = pd.DataFrame([{"file": str(c), "size_mb": c.stat().st_size / 1e6,
                         "data_rows_approx": count_data_rows(c),
                         "chosen": c == path, "sha256": digest if c == path else ""} for c in csvs])
    inv.to_csv(out / "01_files.csv", index=False)

    log("reading CSV")
    na_list = [v for v in args.na_values.split(",") if v != ""]
    df = pd.read_csv(path, low_memory=False, na_values=na_list or None)
    log(f"text markers read as missing: {na_list}")
    if args.sample_rows and len(df) > args.sample_rows:
        df = df.sample(args.sample_rows, random_state=0).reset_index(drop=True)
        log(f"DEVELOPMENT SAMPLE of {len(df)} rows: results are not for reporting")
    log(f"{len(df):,} rows x {df.shape[1]} columns")

    uniq = {c: int(df[c].nunique(dropna=True)) for c in df.columns}
    det = detect_columns(df, uniq, args)
    log(f"label={det['label']} binary={det['binary']} ip_cols={det['ips']}")
    col_tab = column_table(df, uniq, det)
    col_tab.to_csv(out / "02_columns.csv", index=False)

    # labels as integer codes
    y_codes, y_uniques = pd.factorize(df[det["label"]].astype(str))
    names = [str(u) for u in y_uniques]
    y_bin = None
    if det["binary"]:
        y_bin = pd.factorize(df[det["binary"]].astype(str))[0]
    else:
        y_bin = np.array([0 if nm.strip().lower() == "normal" else 1 for nm in df[det["label"]].astype(str)])
        log("no binary column found: derived (Normal vs attack) from the multiclass label")

    # class counts vs published
    cc = df[det["label"]].astype(str).value_counts().rename_axis("class").reset_index(name="rows")
    pub = pd.DataFrame({"class": list(PUBLISHED_COUNTS), "published_table3": list(PUBLISHED_COUNTS.values())})
    cc = cc.merge(pub, on="class", how="outer").fillna({"rows": 0})
    cc["rows"] = cc["rows"].astype(int)
    cc["diff_vs_published"] = cc["rows"] - cc["published_table3"]
    cc.to_csv(out / "03_class_counts.csv", index=False)
    if det["binary"]:
        pd.crosstab(df[det["binary"]], df[det["label"]].astype(str).str.strip().str.lower() == "normal",
                    rownames=[det["binary"]], colnames=["label_is_Normal"]).to_csv(out / "03b_binary_vs_label.csv")

    keys, kinfo = build_keys(df, det, [int(x) for x in args.sig_levels.split(",") if x.strip()], col_tab)
    dups = pd.concat([dup_table(h, y_codes, names, v, l) for (v, l), h in keys.items()], ignore_index=True)
    dups.to_csv(out / "04_duplicates.csv", index=False)
    log("duplicate tables written")

    leak = leakage_rates(keys, y_codes, names, args.seeds)
    leak.to_csv(out / "05_leakage.csv", index=False)

    ip_class, ip_sum = (pd.DataFrame(), pd.DataFrame())
    if det["ips"]:
        ip_class, ip_sum = ip_analysis(df, y_codes, names, y_bin, det["ips"])
    ip_class.to_csv(out / "06_label_ip_per_class.csv", index=False)
    ip_sum.to_csv(out / "06_label_ip_summary.csv", index=False)

    feat_cols = [c for c in df.columns if c not in (det["label"], det["binary"]) and c not in det["ips"]]
    log("single-column shortcut scan")
    short = shortcut_scan(df, [c for c in df.columns if c not in (det["label"], det["binary"])],
                          y_codes, y_bin, 0, threshold=args.shortcut_threshold)
    short.to_csv(out / "07_shortcuts.csv", index=False)

    quick = None
    if args.quick_score:
        log("quick score (this can take a while on the full data)")
        X = encode_matrix(df, feat_cols)
        drop_mask = np.array([bool(args.quick_drop) and args.quick_drop.lower() in nm.lower() for nm in names])[y_codes]
        quick = quick_score(X, y_codes, y_bin, keys, args.quick_seeds, args.quick_cap_per_class,
                            [m.strip() for m in args.quick_models.split(",") if m.strip()], drop_mask)
        quick.to_csv(out / "08_quick_score.csv", index=False)

    # ---------------------------------------------------------------- report
    def pick(variant, level, cls="ALL", col="redundant_pct"):
        r = dups[(dups.variant == variant) & (dups.level == level) & (dups["class"] == cls)]
        return float(r[col].iloc[0]) if len(r) else float("nan")

    def pick_leak(variant, level):
        r = leak[(leak.variant == variant) & (leak.level == level) & (leak["class"] == "ALL")]
        return (float(r.test_in_train_pct_mean.iloc[0]), float(r.test_in_train_pct_sd.iloc[0])) if len(r) else (float("nan"),) * 2

    lines = ["# Farm-Flow audit report\n",
             f"Run started {started}. Input `{path.name}`, SHA-256 `{digest}`. "
             f"{len(df):,} rows x {df.shape[1]} columns. Seeds for leakage: {args.seeds}.\n"]
    if args.sample_rows:
        lines.append(f"**DEVELOPMENT SAMPLE of {args.sample_rows} rows. Do not report these numbers.**\n")
    lines += ["## 1. Class counts vs the published Table 3 (paper 2, p. 10)\n", md_table(cc),
              f"Rows in file: **{len(df):,}**. Published text: {PUBLISHED_TOTAL_TEXT:,}. "
              f"Published Table 3 'Total' row: {PUBLISHED_TOTAL_TABLE3:,} (malicious only).\n"]
    lines += ["## 2. Columns\n",
              f"Detected: multiclass label `{det['label']}`, binary label `{det['binary']}`, IP columns {det['ips'] or 'none'}. "
              f"Key variants: all non-label = {kinfo['non_label']} columns; no-IP = {kinfo['no_ip']} "
              f"({kinfo['numeric']} numeric, {kinfo['categorical']} categorical, {kinfo['integer_cols']} integer-valued).\n",
              "Full list in `02_columns.csv`. Constant columns: "
              + (", ".join(col_tab[col_tab.constant].column.astype(str)) or "none") + ". "
              "Columns with a time or id name: "
              + (", ".join(col_tab[col_tab.name_hint == "time_or_id_name"].column.astype(str)) or "none") + ". "
              "Port-like columns: "
              + (", ".join(col_tab[col_tab.name_hint == "port_name"].column.astype(str)) or "none") + ".\n"]
    lines += ["## 3. Duplicates and conflicts\n",
              "`redundant_rows` = rows identical (same key) to an earlier row of the same class. "
              "`rows_in_conflict` = rows whose key also appears under another class.\n",
              md_table(dups[dups["class"] == "ALL"].drop(columns=["class"])),
              "Per class (no-IP exact key):\n",
              md_table(dups[(dups.variant == "no_ip") & (dups.level == "exact")].drop(columns=["variant", "level"])),
              "Per class for every level is in `04_duplicates.csv`.\n"]
    lines += ["## 4. Leakage under a plain random 75/25 split (no model)\n",
              "Share of test rows whose key also occurs in the training part (mean over seeds):\n",
              md_table(leak[leak["class"] == "ALL"].drop(columns=["class"])),
              "Per class in `05_leakage.csv`.\n"]
    lines += ["## 5. Label construction (IP-based labels)\n",
              "Paper 2 (p. 10) says labels were built from IP addresses. If IP columns exist, an IP alone may predict the label.\n",
              md_table(ip_sum) if len(ip_sum) else "_No IP columns in the file._\n",
              md_table(ip_class) if len(ip_class) else ""]
    lines += ["## 6. Single-column shortcuts (depth-3 tree on one column, held-out macro-F1)\n",
              f"Flag threshold {args.shortcut_threshold}. Top 15:\n", md_table(short.head(15), "{:.3f}")]
    if quick is not None:
        lines += ["## 7. Quick score: raw vs deduplicated (indicative, not the final benchmark)\n",
                  f"Classes containing '{args.quick_drop}' dropped. `raw_minus_protocol_macro_f1` > 0 means raw data scores higher.\n",
                  md_table(quick, "{:.4f}")]

    e_all = pick("no_ip", "exact"); s3_all = pick("no_ip", "sig3")
    le, ls = pick_leak("no_ip", "exact"); l3, l3s = pick_leak("no_ip", "sig3")
    lines += ["## Main numbers\n",
              f"- Exact duplicate rows (no-IP key, all classes): **{e_all:.2f}%**. Near-duplicates at 3 significant digits: **{s3_all:.2f}%**.\n",
              f"- Test rows already seen in training under a random split: exact **{le:.2f}% (sd {ls:.2f})**, 3 digits **{l3:.2f}% (sd {l3s:.2f})**.\n",
              f"- Rows whose key appears under two classes (exact, no-IP): **{pick('no_ip', 'exact', col='conflict_pct'):.2f}%**.\n",
              "- Column `exceeds_2sd`: the raw score exceeds the deduplicated score by more than twice the across-seed SD. "
              "Run with `--quick-score` to get it.\n",
              "- Limits: near-duplicates use rounding (values near a rounding boundary can be missed); no distance-based search. "
              "64-bit hashes: collision chance is negligible at this size.\n"]
    (out / "audit_report.md").write_text("\n".join(lines), encoding="utf-8")

    info = {"args": vars(args), "started": started, "elapsed_s": round(time.time() - t0, 1),
            "input_file": str(path), "input_sha256": digest, "rows": int(len(df)), "columns": int(df.shape[1]),
            "detected": det, "key_info": kinfo,
            "versions": {"python": sys.version.split()[0], "pandas": pd.__version__, "numpy": np.__version__,
                         "platform": platform.platform()}}
    try:
        import sklearn
        info["versions"]["scikit-learn"] = sklearn.__version__
    except ImportError:
        pass
    (out / "run_info.json").write_text(json.dumps(info, indent=2, default=str), encoding="utf-8")
    log(f"done in {time.time() - t0:.0f} s. Report: {out / 'audit_report.md'}")
    print(f"\nMain numbers: exact dup {e_all:.2f}% | near(3 digits) {s3_all:.2f}% | "
          f"test-in-train exact {le:.2f}% | near {l3:.2f}%")


if __name__ == "__main__":
    main()
