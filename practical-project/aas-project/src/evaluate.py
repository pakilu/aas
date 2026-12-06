"""Evaluate on the untouched test set, then run the shift, evasion and error analyses."""
import argparse
import json
import time
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)

from data import FEATURE_SETS, FILE_SIZE_COL, GROUPS, IMPORTS, load_splits

RES = Path("results")


def metrics(y, s, thr):
    p = (s >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(precision=precision_score(y, p, zero_division=0), recall=recall_score(y, p, zero_division=0),
                f1=f1_score(y, p, zero_division=0), roc_auc=roc_auc_score(y, s),
                pr_auc=average_precision_score(y, s), fpr=fp / max(fp + tn, 1),
                tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp))


def md_table(df, cols, fmt="{:.4f}"):
    lines = ["| " + " | ".join(cols) + " |", "|:--|" + ":-:|" * (len(cols) - 1)]
    for _, r in df.iterrows():
        lines.append("| " + " | ".join(r[c] if isinstance(r[c], str) else fmt.format(r[c]) for c in cols) + " |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data/ember2018")
    ap.add_argument("--models", default="models")
    ap.add_argument("--max-train", type=int, default=None,
                    help="override the value saved by train.py")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    RES.mkdir(exist_ok=True)

    saved_config = json.load(open(Path(a.models) / "config.json"))
    split_seed = saved_config.get("seed", a.seed)
    split_max_train = (a.max_train if a.max_train is not None
                       else saved_config.get("max_train", 200_000))
    if split_seed != a.seed:
        print(f"using training seed {split_seed} from config.json")
    S, _ = load_splits(a.data_dir, split_seed, split_max_train or None)
    cfg = saved_config["models"]
    clfs = {n: joblib.load(Path(a.models) / f"{n}.pkl") for n in cfg}

    def score(n, X):
        return clfs[n].predict_proba(X[:, FEATURE_SETS[cfg[n]["set"]]])[:, 1]

    te, va = S["test"], S["val"]
    s_te = {n: score(n, te["X"]) for n in cfg}
    s_va = {n: score(n, va["X"]) for n in cfg}

    # ---------- 1. main results table (test set, thresholds fixed on validation) ----------
    maj = int(np.bincount(S["train"]["y"]).argmax())
    rows = [dict(model="Majority baseline", set="-", **metrics(te["y"], np.full(len(te["y"]), float(maj)), 0.5))]
    for n in cfg:
        rows.append(dict(model=n, set=cfg[n]["set"], **metrics(te["y"], s_te[n], cfg[n]["thr"])))
    df = pd.DataFrame(rows)
    df.to_csv(RES / "results_table.csv", index=False)
    (RES / "results_table.md").write_text(
        md_table(df, ["model", "set", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr"]) + "\n")
    print(df[["model", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr"]].round(4).to_string(index=False))

    # best model chosen on VALIDATION PR-AUC, never on test
    best = max(cfg, key=lambda n: average_precision_score(va["y"], s_va[n]))
    thr = cfg[best]["thr"]
    print("best model (by validation PR-AUC):", best)

    # ---------- 2. confusion matrix of the best model ----------
    m = metrics(te["y"], s_te[best], thr)
    cm = np.array([[m["tn"], m["fp"]], [m["fn"], m["tp"]]])
    fig, ax = plt.subplots(figsize=(4, 3.5))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center")
    ax.set_xticks([0, 1], ["benign", "malicious"])
    ax.set_yticks([0, 1], ["benign", "malicious"])
    ax.set_xlabel("predicted")
    ax.set_ylabel("true")
    ax.set_title(f"{best} (test)")
    fig.tight_layout()
    fig.savefig(RES / "confusion_matrix.png", dpi=150)

    # ---------- 3. distribution shift: recall / FPR per month at the fixed threshold ----------
    months = np.concatenate([va["month"], te["month"]])
    y_all = np.concatenate([va["y"], te["y"]])
    s_all = np.concatenate([s_va[best], s_te[best]])
    drift = []
    for mo in sorted(set(months)):
        k = months == mo
        pos, neg = (y_all[k] == 1), (y_all[k] == 0)
        drift.append(dict(month=mo, split="test" if mo in set(te["month"]) else "val", n=int(k.sum()),
                          recall=float((s_all[k][pos] >= thr).mean()) if pos.any() else np.nan,
                          fpr=float((s_all[k][neg] >= thr).mean()) if neg.any() else np.nan))
    dd = pd.DataFrame(drift)
    dd.to_csv(RES / "drift_by_month.csv", index=False)
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.plot(dd.month, dd.recall, "o-", label="recall (TPR)")
    ax.plot(dd.month, dd.fpr, "s-", label="false positive rate")
    ax.set_title(f"{best}: fixed threshold, validation then test months")
    ax.legend()
    ax.tick_params(axis="x", rotation=45)
    fig.tight_layout()
    fig.savefig(RES / "drift_by_month.png", dpi=150)

    # ---------- 4. evasion: import injection (attacker can only ADD imports) ----------
    tr = S["train"]
    pres = tr["X"][:, IMPORTS] > 0
    gap = pres[tr["y"] == 0].mean(0) - pres[tr["y"] == 1].mean(0)  # bins typical of benign, rare in malware
    order = IMPORTS.start + np.argsort(-gap)
    mal = te["X"][te["y"] == 1]
    ks = [0, 10, 25, 50, 100, 200, 400]
    ev = []
    for n in [x for x in cfg if x.startswith("lgbm")]:
        for k in ks:
            Xm = mal.copy()
            Xm[:, order[:k]] += 1
            ev.append(dict(model=n, k_added_imports=k, recall=float((score(n, Xm) >= cfg[n]["thr"]).mean())))
    ev = pd.DataFrame(ev)
    ev.to_csv(RES / "evasion_import_injection.csv", index=False)
    fig, ax = plt.subplots(figsize=(5.5, 3.5))
    for n, g in ev.groupby("model"):
        ax.plot(g.k_added_imports, g.recall, "o-", label=n)
    ax.set_xlabel("import bins added to each malware sample")
    ax.set_ylabel("recall at fixed threshold")
    ax.legend()
    fig.tight_layout()
    fig.savefig(RES / "evasion_import_injection.png", dpi=150)

    # ---------- 5. error analysis: worst false positives / false negatives ----------
    def dump(idx, name):
        pd.DataFrame({"sha256": te["sha256"][idx], "month": te["month"][idx], "score": s_te[best][idx],
                      "file_size": te["X"][idx, FILE_SIZE_COL], "avclass": te["avclass"][idx]}
                     ).to_csv(RES / name, index=False)

    fp_idx = np.flatnonzero(te["y"] == 0)
    fn_idx = np.flatnonzero(te["y"] == 1)
    dump(fp_idx[np.argsort(-s_te[best][fp_idx])[:30]], "errors_false_positives.csv")
    dump(fn_idx[np.argsort(s_te[best][fn_idx])[:30]], "errors_false_negatives.csv")

    # ---------- 6. feature importance per group (shortcut check) + cost ----------
    gain = clfs["lgbm_AB"].booster_.feature_importance("gain")
    gi = {g: gain[s:e].sum() / gain.sum() for g, (s, e) in GROUPS.items()}
    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.barh(list(gi), list(gi.values()))
    ax.set_xlabel("share of total gain (lgbm_AB)")
    fig.tight_layout()
    fig.savefig(RES / "feature_importance_groups.png", dpi=150)

    t0 = time.perf_counter()
    score("lgbm_AB", te["X"])
    ms = (time.perf_counter() - t0) / len(te["y"]) * 1000
    json.dump({"best_model": best, "ms_per_sample_lgbm_AB": ms, "importance_by_group": gi},
              open(RES / "summary.json", "w"), indent=2)
    print(f"inference lgbm_AB: {ms:.4f} ms/sample. All outputs in results/")


if __name__ == "__main__":
    main()
