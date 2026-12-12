"""Load EMBER2018 and build a leakage-resistant temporal/family split.

Split design
  test  = the official EMBER2018 test set (the newest samples)
  train/val = official train set, assigned by time while keeping known
              AVClass families together
  test      = official test set, excluding families seen during development
Unlabeled samples (label -1) are dropped. Duplicates (same sha256 or identical
feature vector) are removed. Test rows identical to a development row, or
belonging to a known development family, are dropped to avoid family leakage.
Samples with no usable family label are treated as single-member groups.
"""
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

N_FEAT = 2381
# EMBER v2 feature layout: name -> (start, end)
GROUPS = {
    "byte_histogram": (0, 256),
    "byte_entropy_hist": (256, 512),
    "strings": (512, 616),
    "general_file_info": (616, 626),
    "header_info": (626, 688),
    "section_info": (688, 943),
    "imports": (943, 2223),
    "exports": (2223, 2351),
    "data_directories": (2351, 2381),
}
FEATURE_SETS = {  # A = header/structural, B = raw-byte statistics
    "A": slice(512, 2381),
    "B": slice(0, 512),
    "AB": slice(0, 2381),
}
IMPORTS = slice(943, 2223)
FILE_SIZE_COL = 616
VAL_MONTHS = 2


def _read_xy(data_dir, name):
    d = Path(data_dir)
    path = d / f"X_{name}.dat"
    n = path.stat().st_size // (4 * N_FEAT)
    X = np.memmap(path, dtype=np.float32, mode="r", shape=(n, N_FEAT))
    y = np.asarray(np.memmap(d / f"y_{name}.dat", dtype=np.float32, mode="r", shape=(n,))).astype(int)
    return X, y


def _read_metadata(data_dir, ytr, yte):
    md = pd.read_csv(Path(data_dir) / "metadata.csv")
    if "sha256" not in md.columns:
        md = md.rename(columns={md.columns[0]: "sha256"})
    if "subset" in md.columns:
        md_tr, md_te = md[md.subset == "train"], md[md.subset == "test"]
    else:  # fall back: train rows first, then test rows
        md_tr, md_te = md.iloc[: len(ytr)], md.iloc[len(ytr):]
    if len(md_tr) != len(ytr) or len(md_te) != len(yte) \
            or not np.array_equal(md_tr.label.values.astype(int), ytr) \
            or not np.array_equal(md_te.label.values.astype(int), yte):
        raise RuntimeError("metadata.csv rows do not line up with X_*.dat / y_*.dat")
    return md_tr.reset_index(drop=True), md_te.reset_index(drop=True)


def _row_hashes(X, rows, chunk=50_000):
    out = np.empty(len(rows), dtype=np.uint64)
    for s in range(0, len(rows), chunk):
        block = np.asarray(X[rows[s:s + chunk]])
        for i, r in enumerate(block):
            out[s + i] = int.from_bytes(hashlib.blake2b(r.tobytes(), digest_size=8).digest(), "little")
    return out


def _frame(X, y, md):
    rows = np.flatnonzero(y != -1)
    avclass = (md["avclass"].astype("string").fillna("").str.strip().str.lower()
               if "avclass" in md.columns else pd.Series("", index=md.index))
    unknown = avclass.isin({"", "-", "?", "unknown", "unk", "none", "nan"})
    # Unknown-family samples get a unique group, so only observed family labels
    # affect the grouping constraint.
    group = avclass.where(~unknown, md.sha256.astype(str))
    df = pd.DataFrame({
        "row": rows,
        "sha256": md.sha256.values[rows],
        "month": md.appeared.astype(str).str[:7].values[rows],
        "avclass": md["avclass"].values[rows] if "avclass" in md.columns else None,
        "group": group.values[rows],
        "label": y[rows],
        "h": _row_hashes(X, rows),
    })
    return df


def load_splits(data_dir="data/ember2018", seed=42, max_train=200_000, log=print):
    """Return {'train','val','test'} -> dict(X, y, sha256, month, avclass) and a counts DataFrame."""
    Xtr, ytr = _read_xy(data_dir, "train")
    Xte, yte = _read_xy(data_dir, "test")
    md_tr, md_te = _read_metadata(data_dir, ytr, yte)
    tr, te = _frame(Xtr, ytr, md_tr), _frame(Xte, yte, md_te)
    n0 = (len(tr), len(te))

    # --- deduplication (before splitting) ---
    tr = tr.drop_duplicates("sha256").drop_duplicates("h")
    te = te.drop_duplicates("sha256").drop_duplicates("h")
    te = te[~te.h.isin(set(tr.h))]
    te = te[~te.sha256.isin(set(tr.sha256))]
    log(f"labeled rows train/test: {n0} -> after dedup: {(len(tr), len(te))}")

    # --- time-based split of the official train subset, family-aware ---
    months = sorted(tr.month.unique())
    val_m = months[-VAL_MONTHS:]
    val_groups = set(tr.loc[tr.month.isin(val_m), "group"])
    va = tr[tr.group.isin(val_groups)]
    tr = tr[~tr.group.isin(val_groups)]

    # The official test set is retained as a temporal holdout, but development
    # families must not also occur in it. Unknown-family rows are unaffected.
    dev_groups = set(tr.group) | set(va.group)
    before_family_filter = len(te)
    te = te[~te.group.isin(dev_groups)]
    log(f"train months: {months[0]}..{months[-VAL_MONTHS-1]} | val anchor months: {val_m} | "
        f"family-aware validation rows: {len(va)} | removed test family overlaps: "
        f"{before_family_filter - len(te)} | "
        f"test months: {sorted(te.month.unique())}")

    # --- optional subsample (RAM), fixed seed ---
    rng = np.random.default_rng(seed)
    if max_train and len(tr) > max_train:
        tr = tr.iloc[np.sort(rng.choice(len(tr), max_train, replace=False))]
    if max_train and len(va) > max_train // 4:
        va = va.iloc[np.sort(rng.choice(len(va), max_train // 4, replace=False))]

    out = {}
    for name, df, X in (("train", tr, Xtr), ("val", va, Xtr), ("test", te, Xte)):
        df = df.sort_values("row")
        out[name] = dict(X=np.asarray(X[df.row.values]), y=df.label.values,
                         sha256=df.sha256.values, month=df.month.values, avclass=df.avclass.values)
    counts = pd.DataFrame({
        k: {"n": len(v["y"]), "benign": int((v["y"] == 0).sum()), "malicious": int((v["y"] == 1).sum()),
            # pandas 3 may expose these values as ArrowStringArray, which has
            # no .min()/.max(); Python's built-ins work across string arrays.
            "first_month": min(map(str, v["month"])) if len(v["month"]) else None,
            "last_month": max(map(str, v["month"])) if len(v["month"]) else None}
        for k, v in out.items()
    }).T
    return out, counts
