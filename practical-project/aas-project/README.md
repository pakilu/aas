# Passive Malware Detection on EMBER2018: Time-Based Evaluation and Import-Injection Evasion

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

This `README.md` is the report of the project.

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Pärli Kilusk | 138131 | parli.kilusk@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138131.

## 1. Abstract

TODO (150-250 words, write last): problem, method (LightGBM and logistic regression on header/structural vs. byte-level EMBER features, time-based split), main result (numbers from the table in section 5), shift and evasion findings.

## 2. Introduction and Threat Model

* **Problem:** classify a Windows PE file as malicious or benign without executing it, using only static features.
* **Threat model:**
  * *Attacker:* a malware author who knows static ML detectors exist and wants a working sample to go undetected.
  * *Knowledge:* knows what typical benign software looks like (imports, strings), but has no access to the model or its scores (black-box).
  * *Capabilities:* can add content that does not break the file (extra imports, appended bytes, extra strings). Removing functionality is not allowed.
  * *Error costs:* this is an endpoint or email-gateway pre-filter. A false negative allows malware through and is the more serious security cost; a false positive blocks legitimate software and creates operational/support cost. The operating point is therefore fixed at **at most 1% false positive rate** on validation data, while recall is maximised under that constraint.
* **Objectives:** (1) a family-aware temporal evaluation; (2) comparison of two feature sets and two model families; (3) measurement of performance drift over time; and (4) measurement of feature-level import-injection evasion.

## 3. Related Work

The project follows the EMBER benchmark of Anderson and Roth (2018), uses LightGBM as a strong tabular baseline, and contrasts engineered PE features with byte-statistics features. The threat-model discussion is also informed by Raff et al. (2018), *Malware Detection by Eating a Whole EXE*. This project adds family-aware temporal evaluation and a feature-level import-injection experiment rather than claiming a valid modified-PE attack.

## 4. Data and Method

* **Data:** EMBER2018 (feature version 2), about 1M PE files, vectorized into 2381 features per file. Only labeled samples are used (the unlabeled ones are dropped).
* **Split (time-based and family-aware):**
  * duplicates removed (same SHA-256, or identical feature vector); test rows identical to a development row are dropped;
  * known AVClass families are kept in one development split: families appearing in the final two train months are assigned wholly to validation, and all other families to train;
  * test = official EMBER2018 test set after removing known families seen in train or validation;
  * thresholds and early stopping use validation only; the test set is used once, at the end;
  * training set subsampled to at most 200,000 rows for RAM (seed 42). Samples with no usable family label are treated as single-member groups.
  * Counts per split: see `results/split_counts.csv` and paste the generated values into the final report.
* **Features:** EMBER's vectorizer. We group them in two sets:
  * **A (header/structural, 1869 features):** string statistics, general file info, PE header, sections, hashed imports, exports, data directories;
  * **B (byte-level, 512 features):** byte histogram and byte-entropy histogram;
  * **AB:** both (2381 features).
* **Models:** majority-class baseline; logistic regression (standardised, AB); LightGBM on A, B and AB.
* **Operating point:** score threshold chosen on validation so that empirical FPR is at most 1%.

## 5. Results

Test set (official EMBER2018 test, after deduplication and development-family filtering), thresholds fixed on validation.

The generated table is in `results/results_table.md`; paste its values here after running the experiment.

* Confusion matrix of the best model: `results/confusion_matrix.png`
  ![confusion matrix](results/confusion_matrix.png)
* Feature importance by group (shortcut check): `results/feature_importance_groups.png`
* Error analysis: TODO. Inspect `results/errors_false_positives.csv` and `results/errors_false_negatives.csv`. What do they have in common (tiny files, installers, packed)? What would each cost?
* Cost: inference time per sample is in `results/summary.json` (feature extraction is precomputed in EMBER and not measured).

## 6. Attack or Defence

* **Distribution shift:** `results/drift_by_month.png` shows recall and FPR per month at the fixed threshold, from development months into the test months. Interpret any change as evidence of temporal drift only after checking the per-month sample counts.
  ![drift](results/drift_by_month.png)
* **Evasion (feature-level import injection):** for each malicious test sample we add +1 to the *k* hashed import bins that are most typical of benign files and rarest in malware (selected on train only). The attacker can only add imports, never remove them. Result: `results/evasion_import_injection.png`.
  ![evasion](results/evasion_import_injection.png)
  Limitation: this perturbs EMBER features, not real PE files, so it is an approximation of what a real attacker can do. The byte-only model (B) does not use import features, so it is unaffected by construction; a real byte-level attack (appending bytes) is not tested here.
  Interpret the attack using the clean recall and attacked recall at each perturbation size. Because the perturbation changes feature vectors rather than PE files, report it as an approximation and do not claim that the resulting samples execute or preserve functionality.

## 7. Conclusion and Future Work

State the measured results after running the pipeline, then discuss the limits: EMBER provides extracted features rather than raw files; the data is from 2018; the evasion experiment is feature-level only; and the temporal holdout is limited. Future work includes real PE modification, adversarial retraining, raw-byte models, and newer EMBER data.

## Installation

Python 3.12 or higher. Use a virtual environment.

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: .\venv\Scripts\Activate
pip install -r requirements.txt
pip install --no-deps git+https://github.com/elastic/ember.git   # only needed to vectorize the dataset
```

Note: the `ember` repository pins an old LIEF (0.9.0) that does not install on recent Python versions. We only use `ember` to turn the already-extracted raw features into vectors, which does not call LIEF, so any installable `lief` version is enough for the import. If the import still fails, run the download step in a Python 3.8 environment or the Docker image from the EMBER repository; the rest of the project does not need `ember`.

## Dataset Setup

* **Source:** [EMBER2018](https://github.com/elastic/ember) (Anderson & Roth, 2018), `ember_dataset_2018_2.tar.bz2`.
* The script downloads it, checks the SHA-256, extracts it and creates the vectorized files and `metadata.csv` (plan for 20+ GB of free disk and some time):

```bash
python scripts/download_data.py
```

## Usage and Reproducing the Results

Seed 42. Record the training and evaluation runtime on the machine used for the final run.

```bash
python src/train.py --data-dir data/ember2018 --seed 42 --max-train 200000
python src/evaluate.py --data-dir data/ember2018 --models models
```

`evaluate.py` reads the seed and `--max-train` value saved by `train.py`, so both commands use exactly the same split. Pass `--max-train 0` to `train.py` only if sufficient RAM is available; evaluation then inherits that value from the saved configuration.

`train.py` writes the models and thresholds to `models/`, and `evaluate.py` writes the results table, figures and error lists to `results/`. Use `--max-train 0` to train on all data if you have the RAM (about 6 GB for the features alone).

## Use of AI Assistants and References

* **AI assistance:** 

AI assistance was used to review the project structure, identify implementation issues, improve the data-splitting protocol, and check reproducibility. The author selected the topic, ran the experiments, inspected the results, and wrote the final interpretation.

* **References:** H. S. Anderson and P. Roth, *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models*, arXiv:1804.04637 (2018); K. Raff et al., *Malware Detection by Eating a Whole EXE*, 2018; LightGBM; scikit-learn; pandas; and matplotlib.

## License

MIT License, see [LICENSE](LICENSE).
