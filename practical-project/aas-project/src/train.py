"""Train the baseline and the models on the time-based split; pick thresholds on validation only."""
import argparse
import json
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from data import FEATURE_SETS, load_splits

MODELS = {"logreg_AB": "AB", "lgbm_A": "A", "lgbm_B": "B", "lgbm_AB": "AB"}
TARGET_FPR = 0.01  # operating point: at most ~1% of benign files flagged


def threshold_at_fpr(y, s, fpr=TARGET_FPR):
    """Return a threshold whose empirical benign FPR is at most ``fpr``.

    A quantile combined with ``>=`` can exceed the requested FPR when several
    benign samples have exactly the threshold score.  Selecting the cutoff by
    rank and moving it to the next representable float avoids that tie issue.
    """
    benign = np.sort(np.asarray(s)[np.asarray(y) == 0])[::-1]
    if len(benign) == 0:
        raise ValueError("cannot select an FPR threshold without benign samples")
    allowed = int(np.floor(fpr * len(benign)))
    if allowed == 0:
        return float(np.nextafter(benign[0], np.inf))
    return float(np.nextafter(benign[allowed - 1], np.inf))


def empirical_fpr(y, s, threshold):
    y = np.asarray(y)
    s = np.asarray(s)
    benign = y == 0
    return float(np.mean(s[benign] >= threshold)) if benign.any() else 0.0


def make_model(name, seed):
    if name.startswith("lgbm"):
        return lgb.LGBMClassifier(n_estimators=1000, learning_rate=0.05, num_leaves=64,
                                  colsample_bytree=0.5, subsample=0.8, subsample_freq=1,
                                  random_state=seed, n_jobs=-1, verbose=-1)
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=seed))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", default="data/ember2018")
    ap.add_argument("--out", default="models")
    ap.add_argument("--max-train", type=int, default=200_000, help="0 = use everything")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    S, counts = load_splits(a.data_dir, a.seed, a.max_train or None)
    print(counts)
    Path("results").mkdir(exist_ok=True)
    counts.to_csv("results/split_counts.csv")
    out = Path(a.out)
    out.mkdir(exist_ok=True)

    cfg = {}
    for name, fs in MODELS.items():
        cols = FEATURE_SETS[fs]
        Xtr, ytr = S["train"]["X"][:, cols], S["train"]["y"]
        Xva, yva = S["val"]["X"][:, cols], S["val"]["y"]
        clf = make_model(name, a.seed)
        if name.startswith("lgbm"):  # early stopping on the (later) validation months
            clf.fit(Xtr, ytr, eval_set=[(Xva, yva)], eval_metric="auc",
                    callbacks=[lgb.early_stopping(50, verbose=False)])
        else:
            clf.fit(Xtr, ytr)
        val_scores = clf.predict_proba(Xva)[:, 1]
        thr = threshold_at_fpr(yva, val_scores)
        cfg[name] = {"set": fs, "thr": thr,
                     "validation_fpr": empirical_fpr(yva, val_scores, thr)}
        joblib.dump(clf, out / f"{name}.pkl")
        print(f"{name}: feature set {fs}, threshold {thr:.4f}, "
              f"validation FPR {cfg[name]['validation_fpr']:.4f}")
    json.dump({"seed": a.seed, "max_train": a.max_train,
               "data_dir": str(Path(a.data_dir)), "models": cfg},
              open(out / "config.json", "w"), indent=2)


if __name__ == "__main__":
    main()
